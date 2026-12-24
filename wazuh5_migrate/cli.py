"""Command line entry point."""

from __future__ import annotations

import argparse
import datetime
import json
import os
import re
import sys
from typing import Dict, List, Optional

from . import TARGET_RELEASE, __version__
from .decoders import DecoderConverter, load_decoders, root_decoder, root_decoder_name
from .fieldmap import load_field_map
from .model import CONVERTED, UNSUPPORTED, Result
from .regexcheck import RegexChecker
from .report import build_json, build_markdown, dedupe_titles
from .rules import RuleConverter, load_rules
from .yamlout import dump_stream

EXIT_OK = 0
EXIT_ATTENTION = 1
EXIT_ERROR = 2

#: An integration title becomes the integration's name in the Engine, which
#: cannot contain spaces or any of \ / : * ? " < > | (Wazuh 5.0 docs). The same
#: string is repeated in `logsource.product` and in `wazuh.integration.name`, so
#: a title the API would refuse is refused here instead of at rule creation.
INTEGRATION_TITLE = re.compile(r"^[A-Za-z0-9._-]+$")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="wazuh5-migrate",
        description="Convert Wazuh 4.x custom rules and decoders to the Wazuh 5.0 format.",
    )
    parser.add_argument(
        "--rules",
        metavar="DIR",
        help="directory holding the Wazuh 4.x rules (*.xml, scanned recursively)",
    )
    parser.add_argument(
        "--decoders",
        metavar="DIR",
        help="directory holding the Wazuh 4.x decoders (*.xml, scanned recursively)",
    )
    parser.add_argument(
        "-o",
        "--out",
        metavar="DIR",
        default="migrated",
        help="output directory (default: ./migrated)",
    )
    parser.add_argument(
        "--integration",
        metavar="TITLE",
        default="custom-migrated",
        help="title of the 5.x integration the rules belong to; written to logsource.product "
        "(default: custom-migrated)",
    )
    parser.add_argument(
        "--event-integration",
        metavar="NAME",
        default=None,
        help="name of the integration whose decoders stamp wazuh.integration.name on the events, "
        "written to the detection. Default: the same as --integration. Set it when the events are "
        "decoded by another integration, such as a stock one like system-auth",
    )
    parser.add_argument(
        "--field-map",
        metavar="FILE",
        help="JSON object of extra {\"4x.field\": \"wcs.path\"} mappings",
    )
    parser.add_argument(
        "--rule-ids",
        choices=("stable", "random"),
        default="stable",
        help="stable: a UUIDv5 derived from the source file and rule id, so output diffs cleanly "
        "(default). random: a fresh UUIDv4 for every run.",
    )
    parser.add_argument(
        "--json-report",
        metavar="FILE",
        help="also write the report as JSON here (default: <out>/migration-report.json)",
    )
    parser.add_argument("--version", action="version", version="wazuh5-migrate %s" % __version__)
    return parser


def _write(path: str, text: str) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(text)


def _group_documents(results: List[Result]) -> Dict[str, List[dict]]:
    grouped: Dict[str, List[dict]] = {}
    for result in results:
        if result.document is None:
            continue
        stem = os.path.splitext(result.source)[0].replace(os.sep, "_")
        grouped.setdefault(stem, []).append(result.document)
    return grouped


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.rules and not args.decoders:
        parser.error("give --rules, --decoders or both")

    for label, directory in (("--rules", args.rules), ("--decoders", args.decoders)):
        if directory and not os.path.isdir(directory):
            sys.stderr.write("error: %s %s is not a directory\n" % (label, directory))
            return EXIT_ERROR

    event_integration = args.event_integration or args.integration
    for label, title in (("--integration", args.integration), ("--event-integration", event_integration)):
        if not INTEGRATION_TITLE.match(title):
            sys.stderr.write(
                "error: %s %r is not a valid integration title: the title becomes the integration's "
                "name in the Engine, which cannot contain spaces or any of \\ / : * ? \" < > |\n"
                % (label, title)
            )
            return EXIT_ERROR

    field_map = None
    if args.field_map:
        try:
            field_map = load_field_map(args.field_map)
        except (OSError, ValueError) as error:
            sys.stderr.write("error: %s: %s\n" % (args.field_map, error))
            return EXIT_ERROR

    results: List[Result] = []
    rule_files = 0
    decoder_files = 0
    checker = RegexChecker(defer=True)
    title_renames: List[Dict[str, str]] = []

    try:
        if args.rules:
            rule_files = len(
                [name for _root, _dirs, files in os.walk(args.rules) for name in files if name.lower().endswith(".xml")]
            )
            rules, rule_errors = load_rules(args.rules)
            for relative, message in rule_errors:
                results.append(
                    Result(
                        kind="rule",
                        source=relative,
                        line=0,
                        ident="(file)",
                        title=relative,
                        status=UNSUPPORTED,
                        reasons=["the file could not be read, so none of its rules are in this report: %s" % message],
                    )
                )
            converter = RuleConverter(
                rules,
                integration=args.integration,
                event_integration=event_integration,
                field_map=field_map,
                stable_ids=args.rule_ids == "stable",
                checker=checker,
            )
            # Two passes over the same rules: the first records every pattern the
            # conversion emits, so the compatibility check runs as one batch, and
            # the second converts with the answers in hand.
            for rule in rules:
                converter.convert(rule)
            checker.resolve(checker.pending)
            checker.defer = False
            for rule in rules:
                results.append(converter.convert(rule))
        if args.decoders:
            decoder_files = len(
                [
                    name
                    for _root, _dirs, files in os.walk(args.decoders)
                    for name in files
                    if name.lower().endswith(".xml")
                ]
            )
            decoders, decoder_errors = load_decoders(args.decoders)
            for relative, message in decoder_errors:
                results.append(
                    Result(
                        kind="decoder",
                        source=relative,
                        line=0,
                        ident="(file)",
                        title=relative,
                        status=UNSUPPORTED,
                        reasons=["the file could not be read, so none of its decoders are in this report: %s" % message],
                    )
                )
            decoder_converter = DecoderConverter(
                decoders,
                stable_ids=args.rule_ids == "stable",
                field_map=field_map,
                root_name=root_decoder_name(args.integration),
            )
            for decoder in decoders:
                results.append(decoder_converter.convert(decoder))

        # A space is loaded into the Engine through one root decoder, so the run
        # always writes one and the report says to set it as the space's root.
        root = root_decoder(args.integration, stable_ids=args.rule_ids == "stable")
        results.append(
            Result(
                kind="decoder",
                source="root-decoder",
                line=0,
                ident=root["name"],
                title="root decoder for %s" % args.integration,
                status=CONVERTED,
                notes=[
                    "set this as the space's root decoder before promoting: 5.x loads a space "
                    "through one root decoder, which must be enabled, have no parents and live in "
                    "the same space. Every generated decoder without a 4.x parent lists this one in "
                    "its `parents`, and a decoder that named a stock parent is attached to it too, "
                    "because a custom decoder cannot hang off a standard decoder.",
                    "it parses the syslog prefix (priority, timestamp, hostname, program, pid) the "
                    "way the standard syslog decoder does and leaves the rest of the line in "
                    "`message`, so a child that checks `$process.name` or parses `message` sees an "
                    "event. A line with no syslog header is kept whole as `message`.",
                ],
                document=root,
            )
        )
    except ValueError as error:
        sys.stderr.write("error: %s\n" % error)
        return EXIT_ERROR

    generated = datetime.datetime.now().astimezone().strftime("%Y-%m-%d %H:%M %Z")

    title_renames = dedupe_titles(results)

    for kind in ("rule", "decoder"):
        subset = [result for result in results if result.kind == kind]
        for stem, documents in sorted(_group_documents(subset).items()):
            folder = "rules" if kind == "rule" else "decoders"
            _write(os.path.join(args.out, folder, stem + ".yaml"), dump_stream(documents))

    markdown = build_markdown(
        results,
        rules_dir=args.rules or "-",
        decoders_dir=args.decoders or "",
        integration=args.integration,
        event_integration=event_integration,
        version=__version__,
        target=TARGET_RELEASE,
        generated=generated,
        rule_files=rule_files,
        decoder_files=decoder_files,
        root_name=root_decoder_name(args.integration),
        regex_summary=checker.summary() if args.rules else None,
        title_renames=title_renames,
    )
    _write(os.path.join(args.out, "MIGRATION-REPORT.md"), markdown)

    payload = build_json(
        results,
        rules_dir=args.rules or "-",
        decoders_dir=args.decoders or "",
        integration=args.integration,
        event_integration=event_integration,
        version=__version__,
        target=TARGET_RELEASE,
        generated=generated,
        root_name=root_decoder_name(args.integration),
        regex_summary=checker.summary() if args.rules else None,
        title_renames=title_renames,
    )
    json_path = args.json_report or os.path.join(args.out, "migration-report.json")
    _write(json_path, json.dumps(payload, indent=2, ensure_ascii=False) + "\n")

    summary = payload["summary"]
    print("wazuh5-migrate %s -> %s" % (__version__, TARGET_RELEASE))
    for kind in ("rules", "decoders"):
        counts = summary[kind]
        if not any(counts.values()):
            continue
        print(
            "  %-8s converted %d, needs manual work %d, unsupported %d, dropped %d"
            % (kind, counts["converted"], counts["needs_manual_work"], counts["unsupported"], counts["dropped"])
        )
    print("  report   %s" % os.path.join(args.out, "MIGRATION-REPORT.md"))
    if args.rules and checker.summary()["checked"]:
        counts = checker.summary()
        print(
            "  regex    %d pattern(s) checked with %s: %d pass, %d fail, %d unverified"
            % (
                counts["checked"],
                counts["engine"],
                counts["passed"],
                counts["failed"],
                counts["outside_subset"],
            )
        )
    if title_renames:
        print("  titles   %d repeated title(s) made unique" % len(title_renames))
    print("  rules    %s" % os.path.join(args.out, "rules"))
    if args.decoders:
        print("  decoders %s" % os.path.join(args.out, "decoders"))
    if payload["attention_required"]:
        print("  result   attention needed, see the report")
        return EXIT_ATTENTION
    print("  result   clean")
    return EXIT_OK
