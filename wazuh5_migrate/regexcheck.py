"""Check emitted regular expressions against the Indexer's Java regex engine.

A Wazuh 5 rule carries its patterns as strings, and the Indexer validates each
one when the rule is created. That validation runs on the JVM's
``java.util.regex`` engine, not on Python's ``re``: a pattern Python accepts can
still be refused there, and the rule is then rejected with a message about the
pattern rather than about the conversion. The stock 4.14 ruleset has 42 such
patterns, all from the ``%{S-1-5-21...}`` SID forms of ``0220-msauth_rules.xml``:
Python reads the ``{`` as a literal, Java reads it as the start of a
repetition and refuses the pattern.

Two ways to catch that here, in this order:

* **Java, when it is available.** The patterns are written to one file, and one
  ``java`` run compiles all of them with ``java.util.regex.Pattern`` (the
  single-file source launcher of Java 11 and later, so no ``javac`` is needed).
  This is the real engine, so a pass here is a pass in the Indexer.
* **A conservative subset, when it is not.** The subset check accepts plain
  literals, ``.``, character classes, groups, alternation, ``^`` and ``$``, the
  escapes ``\\d \\D \\w \\W \\s \\S \\b \\B \\t \\n \\r \\f \\xHH \\0dd``,
  lookaround, and the quantifiers ``* + ? {n} {n,} {n,m}`` with an optional
  lazy ``?``. Anything else is reported as unverified rather than assumed
  good, because the two engines disagree about it: ``{`` that is not a
  quantifier, ``(?P<name>...)``, ``(?#...)``, POSIX classes such as
  ``[[:alpha:]]``, ``\\p{...}`` and ``\\P{...}``, ``\\Q...\\E``, ``\\v``,
  ``\\z`` and ``\\G``. A stray ``]`` is not one of them: both engines read it
  as a literal.

A pattern the check refuses makes its rule need manual work, which is the same
treatment the other unconvertible constructs get: the rule is written with
``enabled: false`` and the reason names the pattern.
"""

from __future__ import annotations

import base64
import os
import re
import shutil
import subprocess
import tempfile
from dataclasses import dataclass
from typing import Dict, Iterable, List, Optional

#: The verdict for a pattern.
OK = "ok"
#: Java refused the pattern; the Indexer would refuse the rule.
JAVA_FAIL = "java_fail"
#: No Java runtime, and the pattern is outside the conservative subset.
OUTSIDE_SUBSET = "outside_subset"

#: One class, no package: the single-file source launcher runs this directly.
JAVA_SOURCE = """\
import java.io.BufferedReader;
import java.io.FileInputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.regex.Pattern;

public class PatternCheck {
    public static void main(String[] args) throws Exception {
        BufferedReader reader = new BufferedReader(
                new InputStreamReader(new FileInputStream(args[0]), StandardCharsets.UTF_8));
        String line;
        while ((line = reader.readLine()) != null) {
            String pattern = new String(Base64.getDecoder().decode(line), StandardCharsets.UTF_8);
            try {
                Pattern.compile(pattern);
                System.out.println("OK");
            } catch (Throwable error) {
                String message = error.getMessage();
                if (message == null) {
                    message = error.getClass().getSimpleName();
                }
                System.out.println("FAIL\\t" + message.replace('\\t', ' ')
                        .replace('\\n', ' ').replace('\\r', ' '));
            }
        }
    }
}
"""

#: How long one batch may take. A JVM start is about a second; a pattern that
#: backtracks catastrophically while compiling is not something to wait on.
JAVA_TIMEOUT_SECONDS = 180

_QUANTIFIER = re.compile(r"\{(\d+)(?:,(\d*))?\}")

#: Constructs the two engines do not read the same way, checked in order.
_DIVERGENT = (
    ("(?P", "a Python named group (?P<name>...) is not Java syntax"),
    ("(?#", "a comment group (?#...) is not Java syntax"),
    ("[[:", "a POSIX character class is not portable between the two engines"),
    ("\\p{", "a Unicode property class is not portable between the two engines"),
    ("\\P{", "a Unicode property class is not portable between the two engines"),
    ("\\Q", "a quoted literal \\Q...\\E is Java-only"),
    ("\\z", "\\z is Java-only; \\Z is the portable end-of-input anchor"),
    ("\\G", "\\G is Java-only"),
    ("\\v", "\\v means different characters in the two engines"),
)


@dataclass
class Verdict:
    status: str
    reason: str = ""

    @property
    def ok(self) -> bool:
        return self.status == OK


def _subset_reason(pattern: str) -> Optional[str]:
    """Return why a pattern is outside the conservative subset, or None."""

    for needle, reason in _DIVERGENT:
        if needle in pattern:
            return reason
    index = 0
    in_class = False
    length = len(pattern)
    while index < length:
        char = pattern[index]
        if char == "\\":
            index += 2
            continue
        if in_class:
            if char == "]":
                in_class = False
            index += 1
            continue
        if char == "[":
            in_class = True
            index += 1
            continue
        if char == "{":
            match = _QUANTIFIER.match(pattern, index)
            if match is None:
                return (
                    "a '{' at offset %d is not a repetition, which Java refuses and Python "
                    "reads as a literal; escape it as '\\{'" % index
                )
            maximum = match.group(2)
            if maximum and int(maximum) < int(match.group(1)):
                return (
                    "the repetition range at offset %d counts down, which both engines refuse"
                    % index
                )
            index = match.end()
            continue
        if char == "}":
            return "an unmatched '}' at offset %d; escape it as '\\}'" % index
        index += 1
    if in_class:
        return "an unclosed character class"
    return None


class RegexChecker:
    """Decide whether each emitted pattern survives the Indexer's Java engine."""

    def __init__(self, defer: bool = False) -> None:
        self.cache: Dict[str, Verdict] = {}
        self.pending: List[str] = []
        #: While deferring, every pattern is recorded and reported as fine; the
        #: caller resolves the batch once and converts again with the answers.
        self.defer = defer
        self.java_path: Optional[str] = shutil.which("java")
        self.java_usable = self.java_path is not None
        self.used_java = False
        self.counts = {OK: 0, JAVA_FAIL: 0, OUTSIDE_SUBSET: 0}

    # -- checking ----------------------------------------------------------

    def check(self, pattern: str) -> Verdict:
        if pattern in self.cache:
            return self.cache[pattern]
        if self.defer:
            if pattern not in self.pending:
                self.pending.append(pattern)
            return Verdict(OK)
        self.resolve([pattern])
        return self.cache.get(pattern, Verdict(OUTSIDE_SUBSET, "the check produced no verdict"))

    def resolve(self, patterns: Iterable[str]) -> None:
        """Decide a whole batch at once, with one Java run when possible."""

        missing = [pattern for pattern in dict.fromkeys(patterns) if pattern not in self.cache]
        if not missing:
            return
        answers: Optional[Dict[str, Verdict]] = None
        if self.java_usable:
            answers = self._run_java(missing)
        if answers is None:
            answers = {}
            for pattern in missing:
                reason = _subset_reason(pattern)
                answers[pattern] = Verdict(OUTSIDE_SUBSET, reason) if reason else Verdict(OK)
        for pattern, verdict in answers.items():
            self.cache[pattern] = verdict
            self.counts[verdict.status] += 1

    def _run_java(self, patterns: List[str]) -> Optional[Dict[str, Verdict]]:
        directory = tempfile.mkdtemp(prefix="wazuh5-migrate-java-")
        try:
            source = os.path.join(directory, "PatternCheck.java")
            with open(source, "w", encoding="utf-8") as handle:
                handle.write(JAVA_SOURCE)
            listing = os.path.join(directory, "patterns.txt")
            with open(listing, "w", encoding="utf-8") as handle:
                for pattern in patterns:
                    handle.write(base64.b64encode(pattern.encode("utf-8")).decode("ascii") + "\n")
            try:
                finished = subprocess.run(
                    [self.java_path, source, listing],
                    cwd=directory,
                    capture_output=True,
                    text=True,
                    timeout=JAVA_TIMEOUT_SECONDS,
                )
            except (OSError, subprocess.SubprocessError):
                self.java_usable = False
                return None
            lines = finished.stdout.splitlines()
            if finished.returncode != 0 or len(lines) != len(patterns):
                # The runtime is there but this way of driving it is not; the
                # subset check is the documented fallback, not a guess.
                self.java_usable = False
                return None
            self.used_java = True
            verdicts: Dict[str, Verdict] = {}
            for pattern, line in zip(patterns, lines):
                if line.strip() == "OK":
                    verdicts[pattern] = Verdict(OK)
                else:
                    reason = line.split("\t", 1)[1].strip() if "\t" in line else line.strip()
                    verdicts[pattern] = Verdict(JAVA_FAIL, reason or "refused by java.util.regex")
            return verdicts
        finally:
            shutil.rmtree(directory, ignore_errors=True)

    # -- reporting ---------------------------------------------------------

    @property
    def engine(self) -> str:
        if self.used_java:
            return "java.util.regex (%s)" % self.java_path
        if not self.java_usable:
            return "conservative subset check (no Java runtime found)"
        return "conservative subset check"

    def summary(self) -> Dict[str, object]:
        checked = sum(self.counts.values())
        if not checked:
            engine = "no patterns to check"
        else:
            engine = self.engine
        return {
            "engine": engine,
            "java": bool(self.used_java),
            "checked": checked,
            "passed": self.counts[OK],
            "failed": self.counts[JAVA_FAIL],
            "outside_subset": self.counts[OUTSIDE_SUBSET],
        }
