"""Convert Wazuh 4.x XML decoders to Wazuh 5.0 engine decoders.

The 5.x decoder is a YAML asset of an integration, and its format is different
in kind, not only in syntax: 4.x used regex capture groups in ``<order>``
order, 5.x uses logpar expressions (``parse|message``) that name the field each
group lands in.  Only the regular expressions that map cleanly onto logpar are
converted; anything else is reported so a human can rewrite it, because a
silently mangled decoder loses events without any error.
"""

from __future__ import annotations

import os
import re
import uuid
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from . import fieldmap, xmlread
from .model import CONVERTED, NEEDS_WORK, UNSUPPORTED, Result

#: Capture groups that map onto a logpar field without guessing.
SIMPLE_GROUPS = {
    r"\S+",
    r"\s+",
    r"\d+",
    r"\w+",
    r"[0-9]+",
    r"[^ ]+",
    r".+",
    r".*",
    r".*?",
}

#: 4.x decoder features with no usable 5.x equivalent.
HARD_UNSUPPORTED = {
    "plugin_decoder": "plugin decoders do not exist in 5.x; parse JSON with the parse_json helper",
    "fts": "first-time-seen was stateful and is removed in 5.x",
    "ftscomment": "first-time-seen was stateful and is removed in 5.x",
    "var": "multi-line accumulation is stateful and is removed in 5.x",
}

#: 4.x decoder settings that only need a note, because 5.x has no such option but
#: nothing is lost in the conversion.
NOTES_ONLY = {
    "json_null_field": "JSON null handling is not configurable in 5.x; JSON types are kept as they are",
    "json_array_structure": "JSON array handling is not configurable in 5.x; JSON types are kept as they are",
    "use_own_name": "every 5.x asset has its own name, so there is nothing to opt into",
}

_REGEX_META = set("\\^$.[]()*+?{}|")
_PCRE2_LITERAL_ESCAPES = _REGEX_META | set("-/#")
_OSREGEX_LITERAL_ESCAPES = set("$()\\|<")


def _check_quote(text: str) -> str:
    """Quote a literal for the Engine expression before escaping it for YAML."""
    return "'" + text.replace("\\", "\\\\").replace("'", "\\'") + "'"


def _regex_char(char: str, fold_ascii: bool) -> str:
    # The legacy matchers fold ASCII letters only. RE2's (?i) can also fold
    # Unicode letters, so spell the ASCII pairs out instead.
    if fold_ascii and char.isascii() and char.isalpha():
        return "[%s%s]" % (char.lower(), char.upper())
    return "\\" + char if char in _REGEX_META else char


def _literal_check(pattern: str, dialect: str, field: str) -> Optional[str]:
    """Build a native Engine check for anchored literals and fixed digit atoms.

    Branches are ORed. Return None for anything outside that subset, even when
    another branch was convertible. Dropping a branch changes which events match.
    """
    if dialect not in ("osregex", "osmatch", "pcre2") or any(ord(ch) < 32 for ch in pattern):
        return None
    escapes = (_OSREGEX_LITERAL_ESCAPES | {"d"}) if dialect == "osregex" else _PCRE2_LITERAL_ESCAPES
    special = {
        "pcre2": _REGEX_META,
        "osregex": set("\\^$()*+"),
        "osmatch": set("\\^$!"),
    }[dialect]
    branches: List[List[Tuple[str, bool]]] = [[]]
    i = 0
    while i < len(pattern):
        char = pattern[i]
        if char == "\\":
            i += 1
            if dialect == "osmatch" or i >= len(pattern) or pattern[i] not in escapes:
                return None
            branches[-1].append((pattern[i], True))
        elif char == "|":
            branches.append([])
        else:
            branches[-1].append((char, False))
        i += 1

    terms: List[str] = []
    for branch in branches:
        starts = bool(branch and branch[0] == ("^", False))
        ends = bool(branch and branch[-1] == ("$", False))
        content = branch[int(starts):len(branch) - int(ends)]
        if not content or any(char in special and not escaped for char, escaped in content):
            return None
        literal = "".join(char for char, _escaped in content)
        fold_ascii = dialect != "pcre2" and any(ch.isascii() and ch.isalpha() for ch in literal)
        has_digit_atom = dialect == "osregex" and ("d", True) in content
        pcre2_end = dialect == "pcre2" and ends
        if fold_ascii or pcre2_end or has_digit_atom:
            # PCRE2's $ also matches immediately before a final newline, unlike RE2's $.
            end = r"\n?$" if pcre2_end else "$" if ends else ""
            body = "".join(
                "[0-9]" if dialect == "osregex" and (char, escaped) == ("d", True)
                else _regex_char(char, fold_ascii)
                for char, escaped in content
            )
            expr = ("^" if starts else "") + body + end
            term = "regex_match($%s, %s)" % (field, _check_quote(expr))
        elif starts and ends:
            term = "$%s == %s" % (field, _check_quote(literal))
        else:
            helper = "starts_with" if starts else "ends_with" if ends else "contains"
            term = "%s($%s, %s)" % (helper, field, _check_quote(literal))
        if term not in terms:
            terms.append(term)
    # The Engine parses a closing parenthesis inside a quoted argument, but
    # the decoder schema's single-helper check does not. Its AND form does.
    if len(terms) == 1 and terms[0].startswith(("regex_match(", "starts_with(", "ends_with(", "contains(")):
        if ")" in terms[0][:-1]:
            return "exists($%s) AND %s" % (field, terms[0])
    return " OR ".join(terms)


def _filter_check(decoder: Decoder4x, tag: str, default_type: str, field: str, problems: List[str]) -> Optional[str]:
    parts = [(attrib, text) for child_tag, attrib, text in decoder.children if child_tag == tag]
    if not parts:
        return None
    if any(attrib.get("offset") for attrib, _text in parts):
        problems.append("<%s> uses an offset; write a 5.x check against the correct message segment by hand" % tag)
        return None
    # 4.x concatenates repeated tags and takes the type from the last one.
    pattern = "".join(text for _attrib, text in parts)
    dialect = parts[-1][0].get("type", default_type)
    if tag == "program_name" and not pattern and dialect in ("osmatch", "pcre2"):
        # Empty OS_Match and PCRE2 program-name patterns already accept any name.
        return None
    expr = _literal_check(pattern, dialect, field)
    if expr is None:
        problems.append(
            "<%s> %r is outside the supported literal/anchor/alternation and fixed-digit subset for %s; "
            "write its 5.x check by hand before enabling the decoder" % (tag, pattern, dialect)
        )
    return expr


@dataclass
class Decoder4x:
    name: str
    children: List[Tuple[str, Dict[str, str], str]] = field(default_factory=list)
    source: str = ""
    line: int = 0

    def first(self, tag: str) -> Optional[str]:
        for child_tag, _attrib, text in self.children:
            if child_tag == tag and text:
                return text
        return None

    def texts(self, tag: str) -> List[str]:
        return [text for child_tag, _attrib, text in self.children if child_tag == tag and text]

    def attribs(self, tag: str) -> List[Dict[str, str]]:
        return [attrib for child_tag, attrib, _text in self.children if child_tag == tag]


def find_line(text: str, name: str) -> int:
    pattern = re.compile(r"<decoder\b[^>]*\bname\s*=\s*[\"']%s[\"']" % re.escape(name))
    match = pattern.search(text)
    if not match:
        return 0
    return text.count("\n", 0, match.start()) + 1


def parse_decoder_file(path: str, relative: str) -> List[Decoder4x]:
    with open(path, "r", encoding="utf-8", errors="replace") as handle:
        raw = handle.read()
    root = xmlread.parse(raw, relative)

    decoders: List[Decoder4x] = []

    def walk(element) -> None:
        for child in element:
            if child.tag == "decoder":
                name = (child.get("name") or "").strip()
                decoder = Decoder4x(name=name, source=relative, line=find_line(raw, name))
                filter_only = child.find("prematch") is not None and not any(
                    (part.text or "").strip() for part in child.findall("regex")
                )
                for part in child:
                    text = part.text or ""
                    if not (filter_only and part.tag in ("prematch", "program_name")):
                        text = text.strip()
                    decoder.children.append((part.tag, dict(part.attrib), text))
                decoders.append(decoder)
            else:
                walk(child)

    walk(root)
    return decoders


def load_decoders(directory: str) -> Tuple[List[Decoder4x], List[Tuple[str, str]]]:
    """Read every ``*.xml`` under ``directory``; also return the files that failed."""

    decoders: List[Decoder4x] = []
    errors: List[Tuple[str, str]] = []
    for current, _dirs, files in os.walk(directory):
        for name in sorted(files):
            if not name.lower().endswith(".xml"):
                continue
            path = os.path.join(current, name)
            relative = os.path.relpath(path, directory)
            try:
                decoders.extend(parse_decoder_file(path, relative))
            except (ValueError, OSError) as error:
                errors.append((relative, str(error)))
    return decoders, errors


def _tokenize_regex(pattern: str) -> Optional[List[Tuple[str, str]]]:
    """Split a simple regex into ("literal", text) and ("group", inner) tokens.

    Returns None when the pattern uses a construct that logpar cannot express.
    """

    tokens: List[Tuple[str, str]] = []
    literal: List[str] = []
    index = 0
    length = len(pattern)
    while index < length:
        char = pattern[index]
        if char == "\\":
            if index + 1 >= length:
                return None
            literal.append(pattern[index : index + 2])
            index += 2
            continue
        if char == "(":
            depth = 1
            cursor = index + 1
            while cursor < length and depth:
                if pattern[cursor] == "\\":
                    cursor += 2
                    continue
                if pattern[cursor] == "(":
                    depth += 1
                elif pattern[cursor] == ")":
                    depth -= 1
                cursor += 1
            if depth:
                return None
            inner = pattern[index + 1 : cursor - 1]
            if inner.startswith("?:"):
                inner = inner[2:]
            elif inner.startswith("?"):
                return None
            if literal:
                tokens.append(("literal", "".join(literal)))
                literal = []
            tokens.append(("group", inner))
            index = cursor
            continue
        if char in "[]":
            cursor = index + 1
            while cursor < length:
                if pattern[cursor] == "\\":
                    cursor += 2
                    continue
                if pattern[cursor] == "]":
                    break
                cursor += 1
            if cursor >= length:
                return None
            literal.append(pattern[index : cursor + 1])
            index = cursor + 1
            continue
        if char in "*+?{|":
            return None
        if char == "^" and index == 0:
            index += 1
            continue
        if char == "$" and index == length - 1:
            index += 1
            continue
        if char == ".":
            # A bare dot is a wildcard; only accept it as part of a group.
            return None
        literal.append(char)
        index += 1
    if literal:
        tokens.append(("literal", "".join(literal)))
    return tokens


def _leading_literal(tokens: List[Tuple[str, str]]) -> str:
    """The literal text a token list requires before its first capture group.

    A ``<prematch>`` and a ``<regex>`` that starts with the same text describe
    the same characters at the same offset, so the leading literal is what says
    whether the prematch is already part of the expression.
    """

    text = ""
    for kind, value in tokens:
        if kind != "literal":
            break
        text += value
    return text


def _logpar_literal(text: str) -> Optional[str]:
    """A literal is safe in logpar when it has no logpar metacharacters."""

    if any(char in text for char in "<>?()"):
        return None
    return text.replace("\\", "")


class DecoderConverter:
    def __init__(
        self,
        decoders: List[Decoder4x],
        stable_ids: bool = True,
        field_map: Optional[Dict[str, str]] = None,
        root_name: Optional[str] = None,
    ) -> None:
        self.decoders = decoders
        self.stable_ids = stable_ids
        self.names = {decoder.name for decoder in decoders}
        #: Name of the root decoder this run writes. A decoder with no 4.x
        #: ``<parent>`` hangs off it, so the tree has one entry point that is
        #: actually connected to the decoders below it.
        self.root_name = root_name
        #: `--field-map` applies to decoder `<order>` names as well as to rule
        #: elements, so the user's entries are merged over the decoder table.
        self.field_map = dict(fieldmap.DECODER_FIELD_MAP)
        if field_map:
            self.field_map.update(field_map)

    def _uuid(self, decoder: Decoder4x) -> str:
        if self.stable_ids:
            return str(uuid.uuid5(uuid.NAMESPACE_URL, "hades-wazuh-migrate:decoder:%s:%s" % (decoder.source, decoder.name)))
        return str(uuid.uuid4())

    def convert(self, decoder: Decoder4x) -> Result:
        problems: List[str] = []
        notes: List[str] = []

        for tag, _attrib, _text in decoder.children:
            if tag in HARD_UNSUPPORTED:
                problems.append(HARD_UNSUPPORTED[tag])
            elif tag in NOTES_ONLY:
                notes.append(NOTES_ONLY[tag])
        if any(tag in HARD_UNSUPPORTED for tag, _attrib, _text in decoder.children):
            return Result(
                kind="decoder",
                source=decoder.source,
                line=decoder.line,
                ident=decoder.name or "(unnamed)",
                title=decoder.name or "(unnamed decoder)",
                status=UNSUPPORTED,
                reasons=problems,
                notes=notes,
            )

        name = decoder.name
        if not name:
            return Result(
                kind="decoder",
                source=decoder.source,
                line=decoder.line,
                ident="(unnamed)",
                title="(unnamed decoder)",
                status=UNSUPPORTED,
                reasons=["<decoder> without a name attribute"],
            )

        document: Dict[str, object] = {
            "name": "decoder/%s/0" % name,
            "id": self._uuid(decoder),
            "enabled": True,
            "metadata": {
                "title": name,
                "description": "Migrated from Wazuh 4.x decoder %s (%s)" % (name, decoder.source),
                "author": "migrated by wazuh5-migrate",
                "compatibility": ["Wazuh 5.0"],
            },
        }

        parents = decoder.texts("parent")
        targets: List[str] = []
        stock_parents: List[str] = []
        for parent in parents:
            if parent in self.names:
                target = "decoder/%s/0" % parent
                if target not in targets:
                    targets.append(target)
            elif parent not in stock_parents:
                stock_parents.append(parent)
        if stock_parents:
            if targets:
                notes.append(
                    "parent decoder(s) %s are not in the scanned directories (stock decoders) and were "
                    "left out: a custom decoder cannot hang off a standard decoder in 5.x. This "
                    "decoder keeps its other parent(s) %s"
                    % (", ".join(repr(parent) for parent in stock_parents), ", ".join(targets))
                )
            elif self.root_name:
                notes.append(
                    "parent decoder(s) %s are not in the scanned directories (stock decoders), and a "
                    "custom decoder cannot hang off a standard decoder in 5.x. This decoder is "
                    "attached to the root decoder this tool wrote (%s) instead: give it a check of "
                    "its own, because a decoder under the root sees every event"
                    % (", ".join(repr(parent) for parent in stock_parents), self.root_name)
                )
        if not targets and self.root_name:
            targets.append(self.root_name)
        if targets:
            document["parents"] = targets

        regex = decoder.first("regex")
        program_name = decoder.first("program_name")
        if not regex and decoder.attribs("prematch"):
            message_check = _filter_check(decoder, "prematch", "osregex", "message", problems)
            program_check = _filter_check(decoder, "program_name", "osmatch", "process.name", problems)
            if message_check and program_check:
                document["check"] = "(%s) AND (%s)" % (program_check, message_check)
            elif message_check and not problems:
                document["check"] = message_check
        elif program_name:
            document["check"] = "$process.name == '%s'" % program_name.replace("'", "")

        parse_lines: List[str] = []
        prematch = decoder.first("prematch")
        prefix = ""
        if prematch and regex:
            cleaned = prematch[1:] if prematch.startswith("^") else prematch
            cleaned = cleaned.replace("\\", "")
            if any(char in cleaned for char in "<>?()[]|*+."):
                problems.append(
                    "prematch %r uses regex syntax; write it as a literal at the start of the "
                    "parse expression or as a check by hand" % prematch
                )
            else:
                prefix = cleaned

        order = decoder.first("order")
        if regex:
            tokens = _tokenize_regex(regex)
            fields = [part for part in re.split(r"[,\s]+", (order or "").strip()) if part]
            if tokens is None:
                problems.append(
                    "regex %r uses constructs logpar cannot express (alternation, quantifiers or a bare dot); "
                    "rewrite it as a parse expression by hand" % regex
                )
            else:
                groups = [inner for kind, inner in tokens if kind == "group"]
                if not groups:
                    problems.append(
                        "regex %r has no capture group, so it extracts nothing; decide what the decoder should set" % regex
                    )
                elif len(groups) != len(fields):
                    problems.append(
                        "regex has %d capture group(s) but <order> names %d field(s); fix the pairing by hand"
                        % (len(groups), len(fields))
                    )
                else:
                    # 4.x matched the prematch and the regex as two separate
                    # patterns over the same log, so a decoder is free to repeat
                    # the prematch text at the start of its regex (stock and
                    # hand-written decoders both do). Pasting the two together
                    # would then require that text twice, so the prematch is
                    # only written when the regex does not already start with it.
                    if prefix and _leading_literal(tokens).replace("\\", "").startswith(prefix):
                        notes.append(
                            "prematch %r is already the start of <regex>, so it is not repeated in the "
                            "parse expression: 4.x matched the two separately, and writing both would "
                            "require the text twice" % prematch
                        )
                        prefix = ""
                    expression = self._expression(tokens, fields, notes, problems)
                    if expression is not None:
                        parse_lines.append(prefix + expression if prefix else expression)
        elif order:
            problems.append("<order> without <regex>: the extraction has to be written by hand")

        if parse_lines:
            document["parse|message"] = parse_lines
        elif not problems:
            notes.append(
                "the decoder only sets a check; add a parse|message expression if it should extract fields"
            )

        normalize = self._normalize(decoder)
        if normalize:
            document["normalize"] = normalize

        if decoder.first("type"):
            notes.append(
                "type %r dropped: 5.x decoders have no type; classify the event with event.category "
                "and let the integration's category pick the index" % decoder.first("type")
            )

        status = NEEDS_WORK if problems else CONVERTED
        if status == NEEDS_WORK:
            document["enabled"] = False
        return Result(
            kind="decoder",
            source=decoder.source,
            line=decoder.line,
            ident=name,
            title=name,
            status=status,
            reasons=problems,
            notes=notes,
            document=document,
        )

    def _expression(
        self,
        tokens: List[Tuple[str, str]],
        fields: List[str],
        notes: List[str],
        problems: List[str],
    ) -> Optional[str]:
        parts: List[str] = []
        field_index = 0
        for kind, value in tokens:
            if kind == "literal":
                literal = _logpar_literal(value)
                if literal is None:
                    problems.append(
                        "literal %r contains a logpar metacharacter (<, >, ?, ( or )); write the "
                        "expression by hand" % value
                    )
                    return None
                parts.append(literal)
                continue
            inner = value.strip()
            if inner not in SIMPLE_GROUPS:
                problems.append(
                    "capture group (%s) is not one of the plain groups this tool maps to a field; "
                    "rewrite it as a logpar field by hand" % value
                )
                return None
            name = fields[field_index]
            field_index += 1
            target = self.field_map.get(name)
            if target is None:
                target = "_%s" % name
                notes.append(
                    "decoder field %r has no WCS path; it became the temporary field %r, which the "
                    "Engine drops before enrichment" % (name, target)
                )
            parts.append("<%s>" % target)
        return "".join(part for part in parts if part)

    @staticmethod
    def _normalize(decoder: Decoder4x) -> List[dict]:
        """Static assignments from <order> defaults are not in 4.x, so only a
        literal <regex> tail is carried over; nothing is invented here."""

        return []


def root_decoder_name(integration: str) -> str:
    """The name of the root decoder this tool writes for an integration."""

    slug = re.sub(r"[^a-z0-9._-]+", "-", integration.lower()).strip("-") or "integration"
    return "decoder/%s-root/0" % slug


#: The syslog prefix, parsed the way the standard decoder parses it.
#:
#: In 4.x the manager pre-decoded a syslog line before any decoder ran, so a
#: custom decoder could test ``<program_name>`` and parse the rest of the line.
#: 5.x has no pre-decoding stage: the raw line arrives in ``event.original`` and
#: nothing sets ``message`` or ``process.name`` until a decoder parses them. A
#: child decoder that checks ``$process.name`` and parses ``message`` therefore
#: never sees an event unless its parent parsed the header first.
#:
#: These expressions are the standard ``decoder/syslog/0`` parse list, copied
#: from the shipped ruleset: the standard space's ``tmp.*`` fields are
#: ``_``-prefixed temporaries here, which a user space may write, and the program
#: name, hostname and priority are mapped to WCS fields by the normalize block
#: below. The last expression accepts any other line, so the root never rejects
#: an event and no log is dropped before a child decoder sees it.
SYSLOG_PREFIX_EXPRESSIONS = [
    # <13>Oct 13 16:01:22 host program[pid]: message  (RFC3164, optional PRI)
    r"<?_syslog.priority/between/</\>><event.start/%b %d %T>?<event.start/%b %d %Y %T>"
    r"(? <_syslog.hostname/alphanumeric/.-_>)<?~/ignore/ >"
    r"<?_syslog.program/alphanumeric/->(?[<process.pid>])<?~/ignore/ >: <message>",
    # <13>2026-10-13T16:01:22Z host program[pid]: message
    r"<?_syslog.priority/between/</\>><event.start/ISO8601Z>"
    r"(? <_syslog.hostname/alphanumeric/.-_>)<?~/ignore/ >"
    r"<?_syslog.program/alphanumeric/->(?[<process.pid>])<?~/ignore/ >: <message>",
    # <13>2026:10:13-16:01:22 host program[pid]: message
    r"<?_syslog.priority/between/</\>><event.start/%Y:%m:%d-%H:%M:%S> "
    r"<_syslog.hostname/alphanumeric/.-_> <_syslog.program/alphanumeric/->(?[<process.pid>]): <message>",
    # Oct 13 16:01:22 host program: message  (no PRI)
    r"<event.start/SYSLOG> <_syslog.hostname/fqdn><?~/ignore/ >(?: )<message>",
    # Any other line: keep it as the message so a decoder can still parse it.
    r"<message>",
]


def root_decoder(integration: str, stable_ids: bool = True) -> Dict[str, object]:
    """A root decoder for the space, which promotion requires.

    Wazuh 5.0 loads a space into the Engine through exactly one root decoder:
    it has to be enabled, have no ``parents``, and live in the same space. Every
    event starts there, so the root is also where the syslog header has to be
    parsed: without it the decoders below it check a ``process.name`` that no one
    set and parse a ``message`` that does not exist yet, and no event reaches a
    rule.
    """

    name = root_decoder_name(integration)
    seed = "hades-wazuh-migrate:decoder:root:%s" % integration
    ident = str(uuid.uuid5(uuid.NAMESPACE_URL, seed)) if stable_ids else str(uuid.uuid4())
    return {
        "name": name,
        "id": ident,
        "enabled": True,
        "metadata": {
            "title": "%s root decoder" % integration,
            "description": (
                "Root decoder for the %s integration: the entry point of the decoder tree. It parses "
                "the syslog prefix into event.start, message and process.name the way the standard "
                "syslog decoder does, and leaves any other line as message. Set it as the space's "
                "root decoder before promoting." % integration
            ),
            "author": "migrated by wazuh5-migrate",
            "compatibility": ["Wazuh 5.0"],
        },
        # The root accepts every event; the children narrow it down.
        "check": [{"event.original": "exists()"}],
        "parse|event.original": list(SYSLOG_PREFIX_EXPRESSIONS),
        "normalize": [
            {
                "check": [{"_syslog.program": "exists()"}],
                "map": [{"process.name": "$_syslog.program"}],
            },
            {
                "check": [{"_syslog.hostname": "exists()"}],
                "map": [{"host.hostname": "$_syslog.hostname"}],
            },
            {
                "check": [{"_syslog.priority": "exists()"}],
                "map": [{"log.syslog.priority": "$_syslog.priority"}],
            },
        ],
    }
