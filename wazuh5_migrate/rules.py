"""Convert Wazuh 4.x XML rules to Wazuh 5.0 Sigma-format YAML.

The conversion follows Wazuh's migration guide step by step:

* severity: the numeric 4.x level is mapped to the 5.x keyword with the
  guide's own table;
* chaining: ``if_sid`` / ``if_group`` are flattened into one self-contained
  rule, because 5.x rules cannot chain;
* correlation (``frequency``, ``timeframe``, ``same_*``, ``if_matched_*``) has
  no 5.x equivalent and is reported for manual work;
* grouping rules (level 0 or ``noalert``) are dropped, since in 5.x the
  integration replaces the binding they existed to provide.
"""

from __future__ import annotations

import os
import re
import uuid
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from . import fieldmap, regexcheck, xmlread
from .model import CONVERTED, DROPPED, NEEDS_WORK, UNSUPPORTED, Result

#: 4.x numeric level -> 5.x keyword (migration guide, "Map severity levels").
LEVEL_KEYWORDS = (
    (3, "informational"),
    (6, "low"),
    (9, "medium"),
    (13, "high"),
    (16, "critical"),
)

#: 4.x level below which Wazuh 4.x raised no alert by default.
QUIET_LEVEL = 3

#: Elements that express correlation, which 5.x has no rule-level equivalent for.
CORRELATION_ELEMENTS = {
    "if_matched_sid": "correlation (if_matched_sid) has no 5.x rule equivalent",
    "if_matched_group": "correlation (if_matched_group) has no 5.x rule equivalent",
    "if_matched_regex": "correlation (if_matched_regex) has no 5.x rule equivalent",
    "if_fts": "first-time-seen logic has no 5.x equivalent",
    "global_frequency": "global frequency counting has no 5.x equivalent",
}
CORRELATION_PREFIXES = ("same_", "different_")

#: Elements whose only purpose is a condition 5.x cannot express: the rule has
#: nothing left to convert, so nothing is written for it.
HARD_UNSUPPORTED = {
    "list": "CDB list lookups are not evaluated at rule level in 5.x; move the list to a KVDB used by the decoder",
    "check_diff": "check_diff has no 5.x equivalent",
}

#: Time-based conditions: the rule still detects something, so it is converted
#: without the condition and reported for manual work.
TIME_CONDITIONS = {
    "time": "time-of-day conditions have no 5.x equivalent and were dropped",
    "weekday": "weekday conditions have no 5.x equivalent and were dropped",
}

#: Kept for callers that want the whole set.
NO_EQUIVALENT = dict(HARD_UNSUPPORTED, **TIME_CONDITIONS)

#: Elements whose content is metadata rather than detection.
METADATA_ELEMENTS = {
    "description",
    "group",
    "mitre",
    "info",
    "options",
    "var",
    "category",
    "decoded_as",
}

#: 4.x elements compared against a decoded field, and the detection key they use.
SIMPLE_FIELD_ELEMENTS = (
    "srcip",
    "dstip",
    "srcport",
    "dstport",
    "protocol",
    "user",
    "srcuser",
    "dstuser",
    "system_name",
    "hostname",
    "program_name",
    "action",
    "status",
    "id",
    "url",
    "data",
    "extra_data",
    "location",
    "srcgeoip",
    "dstgeoip",
)

_REGEX_META = re.compile(r"[\\^$.\[\]()*+?{}|]")

#: A tag the Content Manager accepts: a dotted ``namespace.name`` pair. A tag
#: with no dot is not a valid Sigma tag and the rule is refused.
SIGMA_TAG = re.compile(r"^[a-z0-9_-]+\.[a-z0-9_.-]+$")

#: OS_Regex escapes with an unambiguous PCRE2 equivalent (4.x regex syntax page).
#: ``\p`` is the punctuation class in OS_Regex and no property in PCRE2, ``\w``
#: there also covers ``-`` and ``@``, and ``\s`` is only the ASCII space.
OSREGEX_ESCAPES = {
    "p": r"[^\w\s]",
    "w": r"[A-Za-z0-9_@-]",
    "s": " ",
    "d": r"\d",
    "t": r"\t",
    "W": r"[^A-Za-z0-9_@-]",
    "D": r"[^0-9]",
    "S": r"[^ ]",
}

#: Characters OS_Regex requires escaped. In PCRE2 they are literal, or keep the
#: escape when the character itself is still special there.
OSREGEX_LITERAL_ESCAPES = set("$()\\|<")

#: Characters that make an OS_Regex pattern something other than plain text.
#: A bare dot is not one of them: in OS_Regex ``.`` is a literal dot.
_OSREGEX_SYNTAX = set("\\^$|()[]*+?{}")


def osregex_to_pcre(pattern: str) -> Tuple[Optional[str], List[str]]:
    """Translate the OS_Regex idioms that map onto PCRE2 without ambiguity.

    OS_Regex and PCRE2 disagree on the meaning of ``.`` and ``\\.`` (the opposite
    of each other), and on ``\\p``, ``\\w`` and ``\\s``. Anything else is reported
    instead of guessed at, because a wrong guess changes which events match.
    """

    out: List[str] = []
    problems: List[str] = []
    index = 0
    while index < len(pattern):
        char = pattern[index]
        if char == "\\":
            if index + 1 >= len(pattern):
                problems.append("the OS_Regex pattern %r ends in a lone backslash" % pattern)
                return None, problems
            nxt = pattern[index + 1]
            if nxt in OSREGEX_ESCAPES:
                out.append(OSREGEX_ESCAPES[nxt])
            elif nxt == ".":
                # In OS_Regex an escaped dot is the wildcard.
                out.append(".")
            elif nxt in OSREGEX_LITERAL_ESCAPES:
                out.append("\\" + nxt if nxt in "$()\\|" else nxt)
            else:
                problems.append(
                    "the escaped sequence \\%s in the OS_Regex pattern %r has no unambiguous "
                    "PCRE2 equivalent" % (nxt, pattern)
                )
                return None, problems
            index += 2
            continue
        if char == "{" or char == "}":
            # OS_Regex has no repetition braces (the syntax table lists only
            # ``+`` and ``*``), so a brace is a literal there. PCRE2 reads it as
            # a quantifier and the Indexer's Java engine refuses the pattern
            # outright, so the literal brace is escaped.
            out.append("\\" + char)
            index += 1
            continue
        # In OS_Regex a bare dot is a literal dot, which PCRE2 reads as a wildcard.
        out.append("\\." if char == "." else char)
        index += 1
    return "".join(out), problems


def strip_empty_alternatives(pattern: str) -> Tuple[str, int]:
    """Drop empty alternatives from a PCRE2 pattern.

    A trailing or doubled ``|`` leaves an alternative that matches the empty
    string, so in PCRE2 the whole pattern then matches every value.
    """

    parts: List[str] = []
    current: List[str] = []
    escaped = False
    in_class = False
    dropped = 0
    for char in pattern:
        if escaped:
            current.append(char)
            escaped = False
            continue
        if char == "\\":
            current.append(char)
            escaped = True
            continue
        if char == "[":
            in_class = True
        elif char == "]":
            in_class = False
        elif char == "|" and not in_class:
            if "".join(current):
                parts.append("".join(current))
            else:
                dropped += 1
            current = []
            continue
        current.append(char)
    if "".join(current):
        parts.append("".join(current))
    else:
        dropped += 1
    return "|".join(parts), dropped


def _literal_text(pattern: str) -> Optional[str]:
    """The plain text an OS_Regex pattern matches, or None when it has syntax."""

    if any(char in _OSREGEX_SYNTAX for char in pattern):
        return None
    return pattern


@dataclass
class Cond:
    """One field condition inside a Sigma detection.

    ``pool`` says how 4.x combined this condition with the rule's others. Every
    ``<match>`` and ``<regex>`` in a rule shared one alternative pool (any one of
    them fires the rule), and the alternatives inside a single named element such
    as ``<id>^632$|^4728$</id>`` are alternatives of each other as well. Two
    different named elements, and a ``<field>``, had to hold together with them.
    A condition with no pool is one of those ANDed conditions.
    """

    key: str
    value: object
    negate: bool = False
    pool: Optional[str] = None


def match_anchor(value: str) -> Tuple[str, str]:
    """Split an OS_Match value into its anchor kind and the bare text.

    ``<match>`` is OS_Match, where only ``^``, ``$``, ``|`` and ``!`` are special.
    A value of ``^sshd`` is therefore an anchored prefix, not the literal string
    ``^sshd``: emitting it as an equality or a ``contains`` value produces a rule
    that can never match.
    """

    starts = value.startswith("^")
    ends = value.endswith("$") and not value.endswith("\\$")
    body = value[1:] if starts else value
    if ends:
        body = body[:-1]
    if not body:
        return "contains", value
    if starts and ends:
        return "exact", body
    if starts:
        return "startswith", body
    if ends:
        return "endswith", body
    return "contains", value


#: OS_Match anchor kind -> the Sigma detection key that expresses it.
MATCH_KEYS = {
    "exact": "message",
    "startswith": "message|startswith",
    "endswith": "message|endswith",
    "contains": "message|contains",
}


@dataclass
class Rule4x:
    sid: str
    level: int
    attrs: Dict[str, str]
    children: List[Tuple[str, Dict[str, str], str]] = field(default_factory=list)
    groups: List[str] = field(default_factory=list)
    source: str = ""
    line: int = 0

    def texts(self, tag: str) -> List[str]:
        return [text for child_tag, _attrib, text in self.children if child_tag == tag and text]

    def first(self, tag: str) -> Optional[str]:
        values = self.texts(tag)
        return values[0] if values else None

    def attribs(self, tag: str) -> List[Dict[str, str]]:
        return [attrib for child_tag, attrib, _text in self.children if child_tag == tag]

    @property
    def is_grouping(self) -> bool:
        """True for a rule that existed only to be a parent (dropped in 5.x)."""

        if self.level == 0:
            return True
        noalert = self.attrs.get("noalert", "0").strip().lower()
        return noalert in {"1", "yes", "true"}

    @property
    def description(self) -> str:
        return self.first("description") or ""

    @property
    def title(self) -> str:
        text = self.description.strip() or "Migrated 4.x rule %s" % self.sid
        return text


def level_keyword(level: int) -> str:
    for ceiling, keyword in LEVEL_KEYWORDS:
        if level <= ceiling:
            return keyword
    return "critical"


def find_line(text: str, sid: str, start: int = 0) -> int:
    """Line number of ``<rule id="sid"`` so the report can point at the source."""

    pattern = re.compile(r"<rule\b[^>]*\bid\s*=\s*[\"']%s[\"']" % re.escape(sid))
    match = pattern.search(text, start)
    if not match:
        return 0
    return text.count("\n", 0, match.start()) + 1


def _split_list(value: str) -> List[str]:
    return [part for part in re.split(r"[,\s]+", value.strip()) if part]


def parse_rule_file(path: str, relative: str) -> List[Rule4x]:
    """Read every ``<rule>`` in one XML file, with its enclosing groups."""

    with open(path, "r", encoding="utf-8", errors="replace") as handle:
        raw = handle.read()
    root = xmlread.parse(raw, relative)

    rules: List[Rule4x] = []

    def walk(element, groups: List[str]) -> None:
        tag = element.tag
        if tag == "group":
            name = element.get("name", "")
            extra = [part for part in _split_list(name)]
            walk_children(element, groups + extra)
            return
        if tag == "rule":
            attrs = dict(element.attrib)
            try:
                level = int(attrs.get("level", "0"))
            except ValueError:
                level = 0
            rule = Rule4x(
                sid=attrs.get("id", "").strip(),
                level=level,
                attrs=attrs,
                groups=list(groups),
                source=relative,
                line=find_line(raw, attrs.get("id", "").strip()),
            )
            for child in element:
                text = (child.text or "").strip()
                rule.children.append((child.tag, dict(child.attrib), text))
                # One level of nesting, so <mitre><id>T1110</id></mitre> keeps its ids.
                for grandchild in child:
                    rule.children.append(
                        ("%s.%s" % (child.tag, grandchild.tag), dict(grandchild.attrib), (grandchild.text or "").strip())
                    )
            rules.append(rule)
            return
        walk_children(element, groups)

    def walk_children(element, groups: List[str]) -> None:
        for child in element:
            walk(child, groups)

    walk(root, [])
    return rules


def load_rules(directory: str) -> Tuple[List[Rule4x], List[Tuple[str, str]]]:
    """Read every ``*.xml`` under ``directory``.

    Returns the rules and the files that could not be read, as
    ``(relative path, message)``. A file that cannot be parsed is reported
    rather than skipped, because skipping it would quietly drop its rules from
    the migration.
    """

    rules: List[Rule4x] = []
    errors: List[Tuple[str, str]] = []
    for current, _dirs, files in os.walk(directory):
        for name in sorted(files):
            if not name.lower().endswith(".xml"):
                continue
            path = os.path.join(current, name)
            relative = os.path.relpath(path, directory)
            try:
                rules.extend(parse_rule_file(path, relative))
            except (ValueError, OSError) as error:
                errors.append((relative, str(error)))
    return rules, errors


class RuleConverter:
    """Convert one rule set."""

    def __init__(
        self,
        rules: List[Rule4x],
        integration: str,
        field_map: Optional[Dict[str, str]] = None,
        stable_ids: bool = True,
        event_integration: Optional[str] = None,
        checker: Optional[regexcheck.RegexChecker] = None,
    ) -> None:
        self.rules = rules
        self.integration = integration
        #: The integration whose decoders stamp `wazuh.integration.name` on the
        #: event. It is not always the integration the rule is filed under: a
        #: migrated sshd rule is filed under the user's integration but its
        #: events are decoded by the stock `system-auth` one.
        self.event_integration = event_integration or integration
        self.field_map = dict(fieldmap.RULE_FIELD_MAP)
        if field_map:
            self.field_map.update(field_map)
        self.stable_ids = stable_ids
        self.checker = checker or regexcheck.RegexChecker()
        self.by_sid: Dict[str, Rule4x] = {}
        self.by_group: Dict[str, List[Rule4x]] = {}
        for rule in rules:
            self.by_sid.setdefault(rule.sid, rule)
            for group in rule.groups:
                self.by_group.setdefault(group, []).append(rule)

    # -- detection building ------------------------------------------------

    def _own_conditions(
        self, rule: Rule4x, problems: List[str], notes: List[str]
    ) -> List[Cond]:
        conditions: List[Cond] = []
        named_index = 0
        for tag, attrib, text in rule.children:
            if tag in ("match", "regex"):
                conditions.extend(self._text_condition(tag, attrib, text, problems, notes))
            elif tag == "field":
                condition = self._decoded_field(attrib, text, problems, notes)
                if condition is not None:
                    conditions.append(condition)
            elif tag in SIMPLE_FIELD_ELEMENTS:
                conditions.extend(
                    self._named_condition(
                        tag, attrib, text, problems, notes, pool="named:%d" % named_index
                    )
                )
                named_index += 1
        keys = {condition.key for condition in conditions}
        if "message|re" in keys and "message|re|i" in keys:
            # The two modifiers now live in separate selections that are ORed, so
            # nothing has to be rewritten here; the note says why they split.
            notes.append(
                "this rule mixes a case-insensitive (?i) pattern with a case-sensitive one; each "
                "became its own selection and the selections are ORed"
            )
        return conditions

    def _osregex_pattern(
        self, text: str, problems: List[str], notes: List[str], label: str
    ) -> Optional[str]:
        """Translate one OS_Regex pattern to PCRE2, or report why it cannot be."""

        pattern, translation_problems = osregex_to_pcre(text)
        if pattern is None:
            problems.extend(translation_problems)
            return None
        if "{" in text or "}" in text:
            notes.append(
                "the %s pattern %r used braces, which OS_Regex reads as literal text; they were "
                "escaped for PCRE2, where a bare brace is a repetition" % (label, text)
            )
        pattern, dropped = strip_empty_alternatives(pattern)
        if dropped:
            notes.append(
                "an empty alternative (a trailing or doubled '|') was dropped from the %s pattern "
                "%r: in PCRE2 it matches every value" % (label, text)
            )
        if not pattern:
            problems.append(
                "the %s pattern %r is only empty alternatives, so it matches everything" % (label, text)
            )
            return None
        try:
            re.compile(pattern)
        except re.error as error:
            problems.append(
                "the %s pattern %r does not compile as PCRE2 (%s); rewrite it by hand"
                % (label, text, error)
            )
            return None
        if not self._java_compatible(pattern, label, problems):
            return None
        return pattern

    def _java_compatible(self, pattern: str, label: str, problems: List[str]) -> bool:
        """Check one emitted pattern against the Indexer's Java regex engine."""

        verdict = self.checker.check(pattern)
        if verdict.ok:
            return True
        if verdict.status == regexcheck.JAVA_FAIL:
            problems.append(
                "the %s pattern %r is refused by the Indexer's Java regex engine (%s); the rule "
                "would be rejected when it is created, so rewrite the pattern by hand"
                % (label, pattern, verdict.reason)
            )
        else:
            problems.append(
                "the %s pattern %r is outside the conservative Java-compatibility subset this tool "
                "checks when no Java runtime is available (%s); check it with Java installed, or "
                "rewrite it by hand" % (label, pattern, verdict.reason)
            )
        return False

    def _inline_group(
        self, pattern: str, problems: List[str], label: str
    ) -> Optional[Tuple[str, str]]:
        """Return ``(pattern, modifier)`` with a leading ``(?i)`` turned into ``re|i``.

        5.x refuses any inline group that starts with ``(?``, so ``(?i)`` has to
        become the ``i`` flag and anything else has to be rewritten by hand. The
        caller reports the flag only when it writes a ``re`` key: a pattern that
        ends up as ``contains`` does not need it, because a plain value already
        matches whatever its case.
        """

        if pattern.startswith("(?i)"):
            return pattern[4:], "re|i"
        if "(?" in pattern:
            problems.append(
                "the %s pattern %r contains an inline group, which 5.x refuses when the rule is "
                "created; use the re|i flag instead of (?i) and a plain group instead of (?:"
                % (label, pattern)
            )
            return None
        return pattern, "re"

    def _text_condition(
        self, tag: str, attrib: Dict[str, str], text: str, problems: List[str], notes: List[str]
    ) -> List[Cond]:
        negate = attrib.get("negate", "no").strip().lower() in {"yes", "true", "1"}
        if tag == "match":
            return self._match_conditions(text, negate, notes)

        # <regex> was OS_Regex against the raw log, and OS_Regex is not PCRE2.
        if _literal_text(text) is not None:
            notes.append(
                "4.x <regex> %r contained no OS_Regex syntax, so it became message|contains "
                "instead of a regular expression" % text
            )
            return [Cond("message|contains", text, negate, "text")]
        pattern = self._osregex_pattern(text, problems, notes, "4.x <regex>")
        if pattern is None:
            return []
        flagged = self._inline_group(pattern, problems, "4.x <regex>")
        if flagged is None:
            return []
        pattern, modifier = flagged
        if _literal_text(pattern) is not None:
            notes.append(
                "after translation the OS_Regex pattern %r is plain text, so it became "
                "message|contains" % text
            )
            return [Cond("message|contains", pattern, negate, "text")]
        if modifier != "re":
            notes.append(
                "the inline (?i) group in the 4.x <regex> pattern was replaced by the re|i flag, "
                "which 5.x accepts"
            )
        notes.append(
            "4.x <regex> ran on the raw log with OS_Regex; it became message|%s, so check the "
            "pattern with logtest" % modifier
        )
        return [Cond("message|" + modifier, pattern, negate, "text")]

    def _match_conditions(self, text: str, negate: bool, notes: List[str]) -> List[Cond]:
        """Turn one 4.x <match> into Sigma conditions that keep its anchors.

        OS_Match treats ``^``, ``$`` and ``|`` as syntax, so ``^sshd`` is a prefix
        and ``^a$`` is an exact value. Emitting the raw text as ``contains`` (or as
        an equality value) produces a rule that never matches anything, which is
        what a reviewer saw on a stock 4.x ruleset.
        """

        alternatives = [part.strip() for part in text.split("|") if part.strip()] or [text]
        grouped: Dict[str, List[str]] = {}
        kinds: Dict[str, str] = {}
        for value in alternatives:
            kind, body = match_anchor(value)
            key = MATCH_KEYS[kind]
            kinds[key] = kind
            grouped.setdefault(key, []).append(body)
        if len(kinds) > 1:
            notes.append(
                "4.x <match> %r mixes anchored and plain alternatives; each group became its own "
                "selection and the selections are ORed, so the alternatives still behave as "
                "alternatives" % text
            )
        if any(kind != "contains" for kind in kinds.values()):
            notes.append(
                "4.x <match> anchors are kept: %s. 4.x <match> ignored case and these modifiers do "
                "not, so check the spelling against your logs with logtest"
                % ", ".join(sorted("%s -> %s" % (kind, key) for key, kind in kinds.items()))
            )
        else:
            notes.append(
                "4.x <match> ignored case and searched the raw log; message|contains is "
                "case-sensitive and matches the decoded text, so check it with logtest"
            )
        conditions: List[Cond] = []
        for key, values in grouped.items():
            conditions.append(Cond(key, values if len(values) > 1 else values[0], negate, "text"))
        return conditions

    def _named_condition(
        self,
        tag: str,
        attrib: Dict[str, str],
        text: str,
        problems: List[str],
        notes: List[str],
        pool: Optional[str] = None,
    ) -> List[Cond]:
        """One 4.x element such as ``<id>``, ``<srcip>`` or ``<extra_data>``.

        A named element is compared with OS_Match, so ``|`` separates
        alternatives and ``^``/``$`` anchor them: ``<id>^632$|^4728$</id>`` means
        the event code is one of those two, and ``<extra_data>^Microsoft
        Antimalware</extra_data>`` is a prefix. Emitting the raw text as an
        equality value produced a rule that never matched anything.
        """

        target = self.field_map.get(tag)
        if not target:
            problems.append("4.x element <%s> has no WCS mapping in this tool" % tag)
            return []
        if not text.strip():
            problems.append(
                "4.x element <%s /> is empty, which meant that the field is present; 5.x has no "
                "documented presence condition at rule level, so write this one by hand" % tag
            )
            return []
        negate = attrib.get("negate", "no").strip().lower() in {"yes", "true", "1"}
        alternatives: List[str] = []
        for part in text.split("|"):
            alternatives.extend([item for item in part.split(",") if item.strip()])
        alternatives = alternatives or [text]
        if tag in ("srcip", "dstip") and any("/" in value for value in alternatives):
            values = alternatives
            return [
                Cond(
                    target + "|cidr",
                    values if len(values) > 1 else values[0],
                    negate,
                    pool,
                )
            ]
        grouped: Dict[str, List[str]] = {}
        kinds: Dict[str, str] = {}
        for value in alternatives:
            kind, body = match_anchor(value.strip())
            key = target if kind in ("contains", "exact") else target + "|" + kind
            kinds[key] = kind
            grouped.setdefault(key, []).append(body)
        anchored = sorted(kind for kind in kinds.values() if kind in ("startswith", "endswith"))
        if anchored:
            notes.append(
                "4.x <%s> %r is an OS_Match value: its alternatives and anchors became %s, because "
                "writing them as one equality value produced a rule that could never match"
                % (tag, text, ", ".join(sorted(set(kinds.values()))))
            )
        conditions: List[Cond] = []
        for key, values in grouped.items():
            conditions.append(
                Cond(key, values if len(values) > 1 else values[0], negate, pool)
            )
        return conditions

    def _decoded_field(
        self, attrib: Dict[str, str], text: str, problems: List[str], notes: List[str]
    ) -> Optional[Cond]:
        name = (attrib.get("name") or "").strip()
        if not name:
            problems.append("<field> without a name attribute")
            return None
        if not text.strip():
            problems.append(
                "<field name=%r /> is empty, which meant that the field is present; 5.x has no "
                "documented presence condition at rule level, so write this one by hand" % name
            )
            return None
        negate = attrib.get("negate", "no").strip().lower() in {"yes", "true", "1"}
        if name in fieldmap.NOT_SEARCHABLE:
            problems.append(
                "field %r exists in the WCS but is not searchable, so a condition on it never matches" % name
            )
            return None
        target = self.field_map.get(name)
        if target is None and name in fieldmap.KNOWN_WCS_PATHS:
            target = name
        if target is None:
            problems.append(
                "field name %r is a decoder field with no WCS path known to this tool; "
                "find its path with logtest and add it with --field-map" % name
            )
            return None
        kind = (attrib.get("type") or "osregex").strip().lower()
        if name in ("srcip", "dstip") and "/" in text:
            return Cond(target + "|cidr", text, negate)
        if kind == "osmatch":
            notes.append(
                "field %r used 4.x osmatch, which ignored case; contains does not" % name
            )
            return Cond(target + "|contains", text, negate)
        label = "field %r" % name
        pattern = text
        if kind != "pcre2":
            translated = self._osregex_pattern(text, problems, notes, label)
            if translated is None:
                return None
            pattern = translated
        flagged = self._inline_group(pattern, problems, label)
        if flagged is None:
            return None
        pattern, modifier = flagged
        if modifier != "re":
            notes.append(
                "the inline (?i) group in the %s pattern was replaced by the re|i flag, which 5.x "
                "accepts" % label
            )
        if kind == "pcre2" and not self._java_compatible(pattern, label, problems):
            return None
        return Cond("%s|%s" % (target, modifier), pattern, negate)

    def _own_node(self, own: List[Cond]) -> Tuple:
        """Build one rule's own conditions into a condition tree.

        4.x ORed the alternatives inside a pool and ANDed everything else, which
        one selection map cannot say. Each pool becomes its own selection per
        modifier and the selections of a pool are ORed; the pools and the plain
        conditions are ANDed, and a negated condition is excluded with ``not``.
        """

        positive = [condition for condition in own if not condition.negate]
        plain = [condition for condition in positive if condition.pool is None]
        pools: Dict[str, Dict[str, List[Cond]]] = {}
        order: List[str] = []
        for condition in positive:
            if condition.pool is None:
                continue
            if condition.pool not in pools:
                pools[condition.pool] = {}
                order.append(condition.pool)
            pools[condition.pool].setdefault(condition.key, []).append(condition)

        nodes: List[Tuple] = []
        if plain:
            nodes.append(("leaf", [(self._selection(plain), False)]))
        for name in order:
            selections = [
                ("leaf", [(self._selection(conditions), False)])
                for conditions in pools[name].values()
            ]
            nodes.append(selections[0] if len(selections) == 1 else ("or", selections))
        for condition in own:
            if condition.negate:
                nodes.append(("leaf", [(self._selection([condition]), True)]))
        if not nodes:
            return ("true",)
        if len(nodes) == 1:
            return nodes[0]
        return ("and", nodes)

    def _node_for(
        self, rule: Rule4x, stack: Tuple[str, ...] = (), depth: int = 0
    ) -> Tuple[Tuple, List[str], List[str]]:
        """Return (condition tree, problems, notes) for one rule."""

        problems: List[str] = []
        notes: List[str] = []
        if depth > 20:
            return ("true",), ["if_sid chain deeper than 20 rules; flatten it by hand"], notes
        if rule.sid in stack:
            return ("true",), ["circular if_sid chain through rule %s" % rule.sid], notes

        for tag, _attrib, _text in rule.children:
            if tag in CORRELATION_ELEMENTS:
                problems.append(CORRELATION_ELEMENTS[tag])
            elif tag.startswith(CORRELATION_PREFIXES):
                problems.append(
                    "correlation (%s) has no 5.x rule equivalent; count the findings with an Alerting monitor" % tag
                )
            elif tag in TIME_CONDITIONS:
                problems.append(TIME_CONDITIONS[tag])
            elif tag in HARD_UNSUPPORTED:
                problems.append(HARD_UNSUPPORTED[tag])

        own = self._own_conditions(rule, problems, notes)
        parts: List[Tuple] = []
        if own:
            parts.append(self._own_node(own))

        branches: List[Tuple] = []

        for sid in self._parent_ids(rule):
            parent = self.by_sid.get(sid)
            if parent is None:
                notes.append(
                    "parent rule %s is not in the scanned directories (stock rule); the "
                    "integration binding replaces it, so its conditions were not merged" % sid
                )
                continue
            node, parent_problems, parent_notes = self._node_for(parent, stack + (rule.sid,), depth + 1)
            problems.extend("parent rule %s: %s" % (sid, text) for text in parent_problems)
            notes.extend("parent rule %s: %s" % (sid, text) for text in parent_notes)
            if node[0] != "true":
                branches.append(node)

        for group in self._group_ids(rule):
            members = [member for member in self.by_group.get(group, []) if member.sid != rule.sid]
            if not members:
                problems.append(
                    "if_group %r is not defined by any rule in the scanned directories; "
                    "5.x has no group chaining, so write its condition by hand" % group
                )
                continue
            for member in members:
                if member.is_grouping:
                    continue
                node, member_problems, member_notes = self._node_for(
                    member, stack + (rule.sid,), depth + 1
                )
                problems.extend(
                    "rule %s in group %r: %s" % (member.sid, group, text) for text in member_problems
                )
                notes.extend(
                    "rule %s in group %r: %s" % (member.sid, group, text) for text in member_notes
                )
                if node[0] != "true":
                    branches.append(node)

        if rule.first("if_level"):
            problems.append("if_level has no 5.x equivalent; the rule must name its own conditions")

        if branches:
            parts.append(branches[0] if len(branches) == 1 else ("or", branches))
        if not parts:
            return ("true",), problems, notes
        if len(parts) == 1:
            return parts[0], problems, notes
        return ("and", parts), problems, notes

    def _parent_ids(self, rule: Rule4x) -> List[str]:
        ids: List[str] = []
        for value in rule.texts("if_sid"):
            ids.extend(_split_list(value))
        return ids

    def _group_ids(self, rule: Rule4x) -> List[str]:
        names: List[str] = []
        for value in rule.texts("if_group"):
            names.extend(_split_list(value))
        return names

    @staticmethod
    def _selection(conditions: List[Cond]) -> Dict[str, object]:
        """Fold conditions into one selection map, keeping duplicate keys apart."""

        selection: Dict[str, object] = {}
        for condition in conditions:
            if condition.key in selection:
                existing = selection[condition.key]
                merged = list(existing) if isinstance(existing, list) else [existing]
                if isinstance(condition.value, list):
                    merged.extend(condition.value)
                else:
                    merged.append(condition.value)
                selection[condition.key] = merged
            else:
                selection[condition.key] = condition.value
        return selection

    # -- rendering ---------------------------------------------------------

    def render(self, node: Tuple) -> Tuple[Dict[str, dict], str]:
        selections: Dict[str, dict] = {}
        used: Dict[Tuple[str, bool], str] = {}
        counters = {"selection": 0, "filter": 0}

        def add(selection: Dict[str, object], negate: bool) -> str:
            marker = (repr(sorted((key, repr(value)) for key, value in selection.items())), negate)
            if marker in used:
                return used[marker]
            base = "filter" if negate else "selection"
            counters[base] += 1
            name = base if counters[base] == 1 else "%s_%d" % (base, counters[base])
            selections[name] = selection
            used[marker] = name
            return name

        def walk(current: Tuple) -> str:
            kind = current[0]
            if kind == "leaf":
                parts = []
                for selection, negate in current[1]:
                    name = add(selection, negate)
                    parts.append("not " + name if negate else name)
                return " and ".join(parts) if parts else ""
            if kind == "and":
                rendered = [walk(child) for child in current[1]]
                rendered = [text for text in rendered if text]
                return " and ".join(rendered)
            if kind == "or":
                rendered = [walk(child) for child in current[1]]
                rendered = [text for text in rendered if text]
                if len(rendered) == 1:
                    return rendered[0]
                return "(" + " or ".join(rendered) + ")"
            return ""

        condition = walk(node)
        if condition.startswith("(") and condition.endswith(")"):
            condition = condition[1:-1]
        return selections, condition

    def _bind_integration(self, selections: Dict[str, dict], condition: str) -> str:
        """AND the integration binding into the condition as its own selection.

        Mutating an existing selection would lose the binding under an ``or``
        (only one branch has to hold), so the binding always gets a selection of
        its own and is ANDed around the whole condition.
        """

        name = "selection_integration"
        while name in selections:
            name += "_"
        selections[name] = {"wazuh.integration.name": self.event_integration}
        if not condition:
            return name
        if " " in condition:
            return "(%s) and %s" % (condition, name)
        return "%s and %s" % (condition, name)

    def _rule_uuid(self, rule: Rule4x) -> str:
        if self.stable_ids:
            return str(uuid.uuid5(uuid.NAMESPACE_URL, "hades-wazuh-migrate:%s:%s" % (rule.source, rule.sid)))
        return str(uuid.uuid4())

    def _compliance(self, rule: Rule4x, notes: List[str]) -> Dict[str, List[str]]:
        compliance: Dict[str, List[str]] = {}
        for tag in self._group_tags(rule):
            for prefix, key in fieldmap.COMPLIANCE_PREFIXES:
                if not tag.startswith(prefix):
                    continue
                value = tag[len(prefix):]
                if key is None:
                    notes.append(
                        "compliance tag %r has no 5.x framework key; it was left out" % tag
                    )
                    break
                if key == "gdpr":
                    value = re.sub(r"^(I|II|III|IV|V|VI|VII|VIII|IX|X|XI|XII)_", "", value)
                if value:
                    compliance.setdefault(key, [])
                    if value not in compliance[key]:
                        compliance[key].append(value)
                break
        return compliance

    @staticmethod
    def _group_tags(rule: Rule4x) -> List[str]:
        tags: List[str] = []
        for group in rule.groups:
            if group and group not in tags:
                tags.append(group)
        for value in rule.texts("group"):
            for tag in _split_list(value):
                if tag and tag not in tags:
                    tags.append(tag)
        return tags

    def _mitre(self, rule: Rule4x, notes: List[str]) -> Optional[Dict[str, dict]]:
        ids: List[str] = []
        for tag in ("mitre.id", "mitre"):
            for value in rule.texts(tag):
                for item in _split_list(value):
                    if item and item not in ids:
                        ids.append(item)
        if not ids:
            return None
        techniques = [value for value in ids if "." not in value]
        subtechniques = [value for value in ids if "." in value]
        block: Dict[str, dict] = {}
        if techniques:
            block["technique"] = {"id": techniques}
        if subtechniques:
            block["subtechnique"] = {"id": subtechniques}
        notes.append(
            "MITRE technique ids were kept without tactic or names: 4.x carried technique ids only, "
            "and 5.x wants the parent tactic too (add tactic.id/name if you need it in findings)"
        )
        return block

    # -- public ------------------------------------------------------------

    def convert(self, rule: Rule4x) -> Result:
        notes: List[str] = []
        problems: List[str] = []

        if rule.is_grouping:
            return Result(
                kind="rule",
                source=rule.source,
                line=rule.line,
                ident=rule.sid,
                title=rule.title,
                status=DROPPED,
                reasons=[
                    "grouping rule (level %d%s): 5.x rules cannot chain, so it is not migrated; "
                    "its conditions are merged into the rules that name it"
                    % (rule.level, ", noalert" if "noalert" in rule.attrs else "")
                ],
            )

        node, chain_problems, chain_notes = self._node_for(rule)
        problems.extend(chain_problems)
        notes.extend(chain_notes)

        blocking = [
            HARD_UNSUPPORTED[tag] for tag, _attrib, _text in rule.children if tag in HARD_UNSUPPORTED
        ]
        if blocking:
            return Result(
                kind="rule",
                source=rule.source,
                line=rule.line,
                ident=rule.sid,
                title=rule.title,
                status=UNSUPPORTED,
                reasons=blocking,
                notes=notes,
            )

        if rule.level < QUIET_LEVEL:
            notes.append(
                "4.x level %d raised no alert by default (log_alert_level 3); in 5.x the rule "
                "is %s and a detector only reports what it is configured to report"
                % (rule.level, level_keyword(rule.level))
            )
        if rule.attrs.get("ignore"):
            notes.append(
                "ignore=%s dropped: 5.x has no per-rule flood suppression, so the rule fires on "
                "every matching event" % rule.attrs["ignore"]
            )
        if rule.attrs.get("maxsize"):
            notes.append(
                "maxsize=%s dropped: 5.x has no per-rule event size filter" % rule.attrs["maxsize"]
            )
        if rule.attrs.get("overwrite", "").lower() == "yes":
            notes.append(
                "overwrite=yes dropped: 5.x rules are independent documents and stock content "
                "cannot be overwritten"
            )
        if "$(" in rule.description:
            notes.append(
                "the description uses $(field) placeholders; 5.x interpolates {{ field.path }} only "
                "in metadata.title and only for WCS fields"
            )
        if rule.first("decoded_as"):
            notes.append(
                "decoded_as %r is replaced by the integration binding (logsource.product = %r)"
                % (rule.first("decoded_as"), self.integration)
            )
        if rule.first("options"):
            notes.append(
                "options (%s) are configured outside the rule in 5.x" % rule.first("options")
            )

        selections, condition = self.render(node)
        if not condition:
            return Result(
                kind="rule",
                source=rule.source,
                line=rule.line,
                ident=rule.sid,
                title=rule.title,
                status=NEEDS_WORK if problems else UNSUPPORTED,
                reasons=problems
                + [
                    "no detection condition is left after conversion, so the rule cannot become a "
                    "self-contained 5.x rule until the conditions above are written by hand"
                ],
                notes=notes,
            )

        condition = self._bind_integration(selections, condition)

        description = rule.description.strip() or rule.title
        document: Dict[str, object] = {
            "id": self._rule_uuid(rule),
            "enabled": not problems,
            "status": "experimental",
            "level": level_keyword(rule.level),
            "metadata": {
                "title": rule.title,
                "author": "migrated by wazuh5-migrate",
                "description": description,
                "references": ["Migrated from Wazuh 4.x rule %s (%s)" % (rule.sid, rule.source)],
            },
            "logsource": {"product": self.integration},
            "detection": dict({"condition": condition}, **selections),
        }
        category = rule.first("category")
        if category:
            document["logsource"]["category"] = category
        service = rule.first("program_name") or rule.first("decoded_as")
        if service:
            document["logsource"]["service"] = service

        mitre = self._mitre(rule, notes)
        if mitre:
            document["mitre"] = mitre
        compliance = self._compliance(rule, notes)
        if compliance:
            document["compliance"] = compliance
        raw_tags = [
            tag
            for tag in self._group_tags(rule)
            if not any(tag.startswith(prefix) for prefix, _key in fieldmap.COMPLIANCE_PREFIXES)
        ]
        tags = [tag for tag in raw_tags if SIGMA_TAG.match(tag)]
        dropped_tags = [tag for tag in raw_tags if tag not in tags]
        if dropped_tags:
            notes.append(
                "4.x group tag(s) %s are not Sigma namespace.name tags, so they were left out of "
                "`tags`: the Content Manager refuses a tag without a dot. Keep them in "
                "metadata.description if they matter"
                % ", ".join(repr(tag) for tag in dropped_tags)
            )
        if tags:
            document["tags"] = tags

        if problems:
            status = NEEDS_WORK
        else:
            status = CONVERTED
        return Result(
            kind="rule",
            source=rule.source,
            line=rule.line,
            ident=rule.sid,
            title=rule.title,
            status=status,
            reasons=problems,
            notes=notes,
            document=document,
        )
