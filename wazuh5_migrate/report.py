"""Build MIGRATION-REPORT.md and the machine-readable report."""

from __future__ import annotations

from typing import Dict, List, Optional

from .model import CONVERTED, DROPPED, NEEDS_WORK, STATUS_LABELS, UNSUPPORTED, Result

#: Behaviour differences the rule format cannot carry, from Wazuh's migration
#: guide and the 5.0 release notes.
BEHAVIOUR_NOTES = [
    "`ignore` (flood suppression) does not exist in 5.x: a rule that fired once per window now "
    "creates a finding for every matching event.",
    "`frequency` / `timeframe` correlation is gone. A brute-force rule that escalated to level 10 in "
    "4.x becomes one low finding per attempt in 5.x; count findings with an Alerting monitor instead.",
    "A rule below `log_alert_level` (3 by default in 4.x) raised no alert. In 5.x the event is still "
    "stored and matched, and whether a finding is written depends on the detector's configuration.",
    "4.x `<match>` ignored case; 5.x `contains` does not. Check every converted `message|contains` "
    "for the spellings your logs actually use.",
    "Detection compares only the first 10922 characters of `message`, and a log line longer than "
    "4096 bytes does not reach the indexed `message` field at all.",
    "The WCS is closed: a field path that does not exist is rejected when the rule is created. Fields "
    "this tool could not map are listed as needing manual work rather than guessed.",
    "5.x rules are self-contained, so one event can now produce findings from several rules. 4.x "
    "stopped at the deepest matching rule.",
    "4.x `<regex>` ran on the raw log with OS_Regex, which is not PCRE2: `.` and `\\.` mean the "
    "opposite of each other, and `\\p`, `\\w` and `\\s` cover different characters. Patterns were "
    "translated where the mapping is exact, and listed as needing manual work where it is not.",
    "4.x group names are not Sigma tags. Only groups already shaped as `namespace.name` are kept in "
    "`tags`; the rest are named in this report, because the Content Manager refuses a tag with no dot.",
    "A space is loaded into the Engine through one root decoder (enabled, no parents, same space). "
    "This run writes one for the integration, hangs every generated decoder off it, and parses the "
    "syslog prefix there; set it as the space's root decoder before promoting.",
    "4.x `<match>` is OS_Match, where `^` and `$` are anchors. They are kept as `startswith`, "
    "`endswith` or an exact value; emitting the anchor as part of a `contains` value produced rules "
    "that could never match.",
    "A regex is validated by the Indexer's Java engine, not by Python's. Every emitted pattern is "
    "compiled with `java.util.regex` when a Java runtime is available, and against a documented "
    "conservative subset when it is not; a pattern that fails makes its rule need manual work instead "
    "of being written as a rule the Content Manager refuses.",
    "The Content Manager refuses a second rule with an existing title. Repeated 4.x descriptions are "
    "made unique by appending the 4.x rule id, and every rename is listed in this report.",
]


def dedupe_titles(results: List[Result]) -> List[Dict[str, str]]:
    """Make every written rule title unique, and say what was renamed.

    The Content Manager rejects a rule whose ``metadata.title`` already exists, so
    a stock ruleset (which repeats descriptions such as "Windows audit failure") is
    refused part way through an import. The first rule keeps its title; each later
    one gets the 4.x rule id appended, which is readable and does not change when
    the ruleset is scanned again.
    """

    taken: Dict[str, str] = {}
    renames: List[Dict[str, str]] = []
    for result in results:
        if result.kind != "rule" or result.document is None:
            continue
        metadata = result.document.get("metadata")
        if not isinstance(metadata, dict):
            continue
        title = str(metadata.get("title") or "")
        if not title:
            continue
        if title not in taken:
            taken[title] = result.ident
            continue
        candidate = "%s (4.x rule %s)" % (title, result.ident)
        counter = 2
        while candidate in taken:
            candidate = "%s (4.x rule %s, %d)" % (title, result.ident, counter)
            counter += 1
        taken[candidate] = result.ident
        metadata["title"] = candidate
        renames.append(
            {"id": result.ident, "source": result.source, "from": title, "to": candidate}
        )
        result.title = candidate
    return renames


def _counts(results: List[Result]) -> Dict[str, Dict[str, int]]:
    summary = {
        "rules": {CONVERTED: 0, NEEDS_WORK: 0, UNSUPPORTED: 0, DROPPED: 0},
        "decoders": {CONVERTED: 0, NEEDS_WORK: 0, UNSUPPORTED: 0, DROPPED: 0},
    }
    for result in results:
        summary[result.kind + "s"][result.status] += 1
    return summary


def _reason(result: Result) -> str:
    if result.reasons:
        return result.reasons[0]
    if result.status == CONVERTED:
        return "Converted without open questions"
    return ""


def _table(results: List[Result], ident_header: str) -> List[str]:
    lines = [
        "| %s | Status | Source | Reason |" % ident_header,
        "|---|---|---|---|",
    ]
    for result in results:
        reason = _reason(result).replace("|", "\\|")
        if len(reason) > 160:
            reason = reason[:157] + "..."
        where = "%s:%d" % (result.source, result.line) if result.line else result.source
        lines.append(
            "| %s | %s | %s | %s |"
            % (result.ident, STATUS_LABELS[result.status], where, reason or "-")
        )
    return lines


def _details(results: List[Result], heading: str, ident_label: str) -> List[str]:
    lines: List[str] = []
    for result in results:
        if result.status == CONVERTED and not result.notes:
            continue
        lines.append("### %s %s: %s" % (ident_label, result.ident, result.title))
        lines.append("")
        where = "%s:%d" % (result.source, result.line) if result.line else result.source
        lines.append("- Source: `%s`" % where)
        lines.append("- Status: **%s**" % STATUS_LABELS[result.status])
        if result.reasons:
            lines.append("- Why:")
            for reason in result.reasons:
                lines.append("  - %s" % reason)
        if result.notes:
            lines.append("- Check:")
            for note in result.notes:
                lines.append("  - %s" % note)
        lines.append("")
    return lines


def build_markdown(
    results: List[Result],
    rules_dir: str,
    decoders_dir: str,
    integration: str,
    version: str,
    target: str,
    generated: str,
    rule_files: int,
    decoder_files: int,
    event_integration: str = "",
    root_name: str = "",
    regex_summary: Optional[Dict[str, object]] = None,
    title_renames: Optional[List[Dict[str, str]]] = None,
) -> str:
    rules = [result for result in results if result.kind == "rule"]
    decoders = [result for result in results if result.kind == "decoder"]
    summary = _counts(results)

    lines: List[str] = []
    lines.append("# Wazuh 4.x to %s migration report" % target)
    lines.append("")
    lines.append(
        "Generated by wazuh5-migrate %s on %s. Format reference: Wazuh's own migration guide "
        "(`docs/guide/migration/rules-4x-to-5x.md`) and the 5.0 rule reference." % (version, generated)
    )
    lines.append("")
    lines.append("## What was scanned")
    lines.append("")
    lines.append("| Input | Path | Files | Objects |")
    lines.append("|---|---|---|---|")
    lines.append("| Rules | `%s` | %d | %d |" % (rules_dir, rule_files, len(rules)))
    if decoders_dir:
        lines.append("| Decoders | `%s` | %d | %d |" % (decoders_dir, decoder_files, len(decoders)))
    lines.append("")
    lines.append("Target integration: `%s` (written to `logsource.product`)." % integration)
    lines.append("")
    lines.append(
        "`wazuh.integration.name` is written as `%s`: the integration whose decoders stamp the "
        "events. It is the same as the target integration unless `--event-integration` says "
        "otherwise. A rule whose name does not match the integration that decoded the event never "
        "matches." % (event_integration or integration)
    )
    lines.append("")
    lines.append("## Summary")
    lines.append("")
    lines.append("| Status | Rules | Decoders |")
    lines.append("|---|---|---|")
    for status in (CONVERTED, NEEDS_WORK, UNSUPPORTED, DROPPED):
        lines.append(
            "| %s | %d | %d |"
            % (STATUS_LABELS[status], summary["rules"][status], summary["decoders"][status])
        )
    lines.append("")
    attention = sum(summary[kind][status] for kind in ("rules", "decoders") for status in (NEEDS_WORK, UNSUPPORTED))
    if attention:
        lines.append(
            "%d object(s) need a human before this ruleset can go live. Rules and decoders that need "
            "manual work are written with `enabled: false` so a partial conversion cannot start "
            "producing findings by accident." % attention
        )
    else:
        lines.append("Everything converted without open questions.")
    lines.append("")

    if regex_summary is not None:
        lines.append("## Regex compatibility")
        lines.append("")
        lines.append(
            "The Indexer validates every rule pattern with the JVM's regex engine, which refuses some "
            "patterns that pass Python's `re` (the stock 4.14 ruleset has 42 of them, all the "
            "`%{S-1-5-21...}` SID forms of `0220-msauth_rules.xml`). Each emitted pattern was checked "
            "with " + str(regex_summary["engine"]) + "."
        )
        lines.append("")
        lines.append("| Result | Patterns |")
        lines.append("|---|---|")
        lines.append("| Pass | %d |" % regex_summary["passed"])
        lines.append("| Refused, so the rule needs manual work | %d |" % regex_summary["failed"])
        lines.append(
            "| Outside the conservative subset, needs a check by hand | %d |"
            % regex_summary["outside_subset"]
        )
        lines.append("| Checked | %d |" % regex_summary["checked"])
        lines.append("")
        if not regex_summary["java"]:
            lines.append(
                "No Java runtime was found, so the conservative subset check ran instead. It accepts "
                "plain literals, `.`, character classes, groups, alternation, `^` and `$`, the escapes "
                "`\\d \\D \\w \\W \\s \\S \\b \\B \\t \\n \\r \\f \\xHH`, lookaround and the "
                "quantifiers `* + ? {n} {n,} {n,m}`; anything else (a `{` that is not a repetition, "
                "`(?P<name>...)`, `(?#...)`, POSIX classes, `\\p{...}`, `\\Q...\\E`, `\\v`, `\\z`, "
                "`\\G`) is reported as unverified rather than assumed good. Install a JRE and rerun to "
                "check every pattern with the real engine."
            )
            lines.append("")

    if title_renames:
        lines.append("## Titles made unique")
        lines.append("")
        lines.append(
            "The Content Manager refuses a rule whose title already exists, so %d rule(s) whose 4.x "
            "description repeated an earlier one were renamed: the first rule keeps the title and "
            "each later one gets the 4.x rule id appended. Renaming is stable across runs because the "
            "scan order is fixed." % len(title_renames)
        )
        lines.append("")
        lines.append("| Rule | Source | Title written |")
        lines.append("|---|---|---|")
        for rename in title_renames:
            suffix = " (4.x rule %s)" % rename["id"]
            written = rename["to"]
            body = written[: -len(suffix)] if written.endswith(suffix) else written
            if len(body) > 90:
                body = body[:87] + "..."
            title = (body + suffix).replace("|", "\\|")
            lines.append("| %s | %s | %s |" % (rename["id"], rename["source"], title))
        lines.append("")

    lines.append("## Rules")
    lines.append("")
    if rules:
        lines.extend(_table(rules, "Rule"))
    else:
        lines.append("No rules were found.")
    lines.append("")

    lines.append("## Decoders")
    lines.append("")
    if decoders:
        lines.extend(_table(decoders, "Decoder"))
    else:
        lines.append("No decoders were scanned.")
    lines.append("")

    lines.append("## Details")
    lines.append("")
    lines.extend(_details(rules, "Rules", "Rule"))
    lines.extend(_details(decoders, "Decoders", "Decoder"))
    if not any(result.status != CONVERTED or result.notes for result in results):
        lines.append("Nothing to add: every object converted without notes.")
        lines.append("")

    lines.append("## Behaviour that changes and the rule format cannot carry")
    lines.append("")
    for note in BEHAVIOUR_NOTES:
        lines.append("- %s" % note)
    lines.append("")

    lines.append("## Next steps")
    lines.append("")
    lines.append(
        "1. Create a custom integration in the Draft space; its `metadata.title` must be `%s`, "
        "because `logsource.product` must match it." % integration
    )
    lines.append(
        "2. Set the root decoder: promote needs one per space, enabled, with no parents and in the "
        "same space. Use the root decoder this run wrote%s unless the space already has one. It "
        "parses the syslog prefix into `message`, `process.name`, `host.hostname` and "
        "`event.start`, and every generated decoder lists it in `parents`, so the tree is "
        "connected and events reach the decoders below it."
        % (
            " (`decoders/root-decoder.yaml`, `%s`)" % root_name
            if root_name
            else " (`decoders/root-decoder.yaml`)"
        )
    )
    lines.append(
        "3. Create each rule with `POST /_plugins/_content_manager/rules` and "
        "`{\"integration\": \"<integration-uuid>\", \"resource\": <one YAML document>}`. Wazuh assigns "
        "its own rule UUID and replaces the `id` this tool wrote."
    )
    lines.append("4. Promote to the Test space, then check each rule with `logtest` (`message.detection.matches`).")
    lines.append("5. Promote to Custom and add the integration to a detector. A detector holds at most 50 rules.")
    lines.append("6. Fix everything listed as needing manual work, then set `enabled: true` on it.")
    lines.append("")
    return "\n".join(lines)


def build_json(
    results: List[Result],
    rules_dir: str,
    decoders_dir: str,
    integration: str,
    version: str,
    target: str,
    generated: str,
    event_integration: str = "",
    root_name: str = "",
    regex_summary: Optional[Dict[str, object]] = None,
    title_renames: Optional[List[Dict[str, str]]] = None,
) -> dict:
    summary = _counts(results)
    return {
        "tool": "wazuh5-migrate",
        "version": version,
        "target": target,
        "generated": generated,
        "integration": integration,
        "event_integration": event_integration or integration,
        "root_decoder": root_name or None,
        "inputs": {"rules": rules_dir, "decoders": decoders_dir or None},
        "summary": summary,
        "regex_check": regex_summary,
        "title_renames": title_renames or [],
        "attention_required": any(result.needs_attention for result in results),
        "results": [result.as_dict() for result in results],
    }
