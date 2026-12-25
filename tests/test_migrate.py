"""Tests for the converter.

Run from the repository root:

    python -m unittest discover -s tests -v
"""

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FIXTURES = os.path.join(ROOT, "tests", "fixtures")


def run(*args):
    """Run the CLI the way a user would: as a module, from the repo root."""

    return subprocess.run(
        [sys.executable, "-m", "wazuh5_migrate"] + list(args),
        cwd=ROOT,
        capture_output=True,
        text=True,
    )


class FullRunTest(unittest.TestCase):
    """One run over the representative fixture set."""

    @classmethod
    def setUpClass(cls):
        cls.out = tempfile.mkdtemp(prefix="wazuh5-migrate-")
        cls.proc = run(
            "--rules",
            os.path.join(FIXTURES, "rules"),
            "--decoders",
            os.path.join(FIXTURES, "decoders"),
            "--out",
            cls.out,
            "--integration",
            "custom-integration",
        )
        with open(os.path.join(cls.out, "MIGRATION-REPORT.md"), encoding="utf-8") as handle:
            cls.report = handle.read()
        with open(os.path.join(cls.out, "migration-report.json"), encoding="utf-8") as handle:
            cls.data = json.load(handle)
        cls.status = {
            (item["kind"], item["id"]): item["status"] for item in cls.data["results"]
        }
        with open(os.path.join(cls.out, "rules", "local_rules.yaml"), encoding="utf-8") as handle:
            cls.rules_yaml = handle.read()
        with open(os.path.join(cls.out, "decoders", "custom_decoders.yaml"), encoding="utf-8") as handle:
            cls.decoders_yaml = handle.read()

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.out, ignore_errors=True)

    def test_exit_status_is_non_zero_when_work_remains(self):
        self.assertEqual(self.proc.returncode, 1, self.proc.stderr)
        self.assertIn("attention needed", self.proc.stdout)

    def test_summary_counts(self):
        self.assertEqual(
            self.data["summary"]["rules"],
            {"converted": 4, "needs_manual_work": 5, "unsupported": 1, "dropped": 1},
        )
        self.assertEqual(
            self.data["summary"]["decoders"],
            {"converted": 2, "needs_manual_work": 1, "unsupported": 1, "dropped": 0},
        )
        self.assertTrue(self.data["attention_required"])

    def test_every_rule_has_a_status(self):
        expected = {
            "100100": "dropped",
            "100101": "converted",
            "100102": "converted",
            "100103": "needs_manual_work",
            "100104": "needs_manual_work",
            "100105": "needs_manual_work",
            "100106": "converted",
            "100107": "unsupported",
            "100108": "converted",
            "100109": "needs_manual_work",
            "100110": "needs_manual_work",
        }
        actual = {key[1]: value for key, value in self.status.items() if key[0] == "rule"}
        self.assertEqual(actual, expected)

    def test_decoder_statuses(self):
        expected = {
            "myapp": "converted",
            "myapp-child": "needs_manual_work",
            "json-alerts": "unsupported",
        }
        actual = {
            key[1]: value
            for key, value in self.status.items()
            if key[0] == "decoder" and not key[1].endswith("-root/0")
        }
        self.assertEqual(actual, expected)

    def test_report_lists_every_rule_and_decoder(self):
        for ident in ("100100", "100101", "100107", "100109"):
            self.assertIn("| %s |" % ident, self.report)
        for name in ("myapp", "myapp-child", "json-alerts"):
            self.assertIn("| %s |" % name, self.report)
        self.assertIn("| Converted | 4 | 2 |", self.report)
        self.assertIn("| Needs manual work | 5 | 1 |", self.report)

    def test_report_explains_the_reason_for_each_problem(self):
        self.assertIn("office365.Operation", self.report)
        self.assertIn("correlation (if_matched_sid)", self.report)
        self.assertIn("if_group 'authentication_failed'", self.report)
        self.assertIn("CDB list lookups", self.report)
        self.assertIn("plugin decoders do not exist in 5.x", self.report)

    def test_severity_follows_the_official_table(self):
        # level 10 -> high, 6 -> low, 3 -> informational, 2 -> informational
        self.assertIn("level: high", self.rules_yaml)
        self.assertIn("level: low", self.rules_yaml)
        self.assertIn("level: informational", self.rules_yaml)
        self.assertNotIn("level: critical", self.rules_yaml)

    def test_if_sid_parent_conditions_are_flattened(self):
        # 100106 inherits 100101's <match> and keeps its own <srcip>.
        self.assertIn(
            "condition: '(selection and selection_2) and selection_integration'", self.rules_yaml
        )
        self.assertIn("source.ip: '203.0.113.5'", self.rules_yaml)
        self.assertIn("message|contains: invalid user", self.rules_yaml)

    def test_negated_field_becomes_a_filter(self):
        self.assertIn(
            "condition: '(selection and not filter) and selection_integration'", self.rules_yaml
        )
        self.assertIn("source.ip|cidr: 10.0.0.0/8", self.rules_yaml)

    def test_root_decoder_is_written(self):
        path = os.path.join(self.out, "decoders", "root-decoder.yaml")
        self.assertTrue(os.path.exists(path))
        with open(path, encoding="utf-8") as handle:
            root = handle.read()
        self.assertIn("name: decoder/custom-integration-root/0", root)
        self.assertNotIn("parents:", root)
        self.assertIn("root decoder", self.report)

    def test_rules_that_need_work_are_written_disabled(self):
        documents = [block for block in self.rules_yaml.split("---") if block.strip()]
        disabled = [block for block in documents if "enabled: false" in block]
        # 100110 keeps its <match> but not the unmapped <field>, so it is written disabled.
        self.assertEqual(len(disabled), 1)
        self.assertIn("custom.thing", self.report)
        for block in documents:
            self.assertIn("enabled:", block)

    def test_decoder_becomes_a_logpar_expression(self):
        self.assertIn("name: decoder/myapp/0", self.decoders_yaml)
        self.assertIn("parse|message:", self.decoders_yaml)
        self.assertIn("user=<user.name> action=<event.action> from <source.ip>", self.decoders_yaml)
        self.assertIn("check: '$process.name == ''myapp'''", self.decoders_yaml)

    def test_dropped_grouping_rule_writes_no_document(self):
        self.assertNotIn("100100", self.rules_yaml)
        self.assertIn("grouping rule (level 0)", self.report)


class CleanRunTest(unittest.TestCase):
    """A ruleset with nothing outstanding exits 0, so it can gate CI."""

    def test_clean_ruleset_exits_zero(self):
        out = tempfile.mkdtemp(prefix="wazuh5-migrate-clean-")
        try:
            proc = run("--rules", os.path.join(FIXTURES, "clean"), "--out", out)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn("result   clean", proc.stdout)
            with open(os.path.join(out, "migration-report.json"), encoding="utf-8") as handle:
                data = json.load(handle)
            self.assertEqual(data["summary"]["rules"]["converted"], 1)
            self.assertFalse(data["attention_required"])
        finally:
            shutil.rmtree(out, ignore_errors=True)


class BrokenFileTest(unittest.TestCase):
    """A file that cannot be parsed is reported, never skipped silently."""

    def test_unreadable_file_is_reported(self):
        out = tempfile.mkdtemp(prefix="wazuh5-migrate-broken-")
        try:
            proc = run("--rules", os.path.join(FIXTURES, "broken"), "--out", out)
            self.assertEqual(proc.returncode, 1, proc.stderr)
            with open(os.path.join(out, "MIGRATION-REPORT.md"), encoding="utf-8") as handle:
                report = handle.read()
            self.assertIn("| (file) | Unsupported | bad.xml |", report)
            self.assertIn("mismatched tag", report)
            self.assertIn("none of its rules are in this report", report)
        finally:
            shutil.rmtree(out, ignore_errors=True)


class ErrorTest(unittest.TestCase):
    def test_missing_directory_exits_two(self):
        proc = run("--rules", "/nonexistent-rules-dir")
        self.assertEqual(proc.returncode, 2)
        self.assertIn("not a directory", proc.stderr)

    def test_no_input_is_a_usage_error(self):
        proc = run()
        self.assertEqual(proc.returncode, 2)
        self.assertIn("--rules", proc.stderr)


class UnitTest(unittest.TestCase):
    def test_level_mapping_covers_the_whole_range(self):
        sys.path.insert(0, ROOT)
        from wazuh5_migrate.rules import level_keyword

        expected = {
            0: "informational",
            1: "informational",
            3: "informational",
            4: "low",
            6: "low",
            7: "medium",
            9: "medium",
            10: "high",
            13: "high",
            14: "critical",
            16: "critical",
        }
        for level, keyword in expected.items():
            self.assertEqual(level_keyword(level), keyword, level)

    def test_yaml_writer_quotes_what_it_must(self):
        sys.path.insert(0, ROOT)
        from wazuh5_migrate.yamlout import dump

        text = dump({"a": "[Ii]llegal", "b": "true", "c": "plain text", "d": "10.2.4", "e": 5})
        self.assertIn("a: '[Ii]llegal'", text)
        self.assertIn("b: 'true'", text)
        self.assertIn("c: plain text", text)
        self.assertIn("d: '10.2.4'", text)
        self.assertIn("e: 5", text)

    def test_simple_regex_tokenizer_rejects_complex_patterns(self):
        sys.path.insert(0, ROOT)
        from wazuh5_migrate.decoders import _tokenize_regex

        self.assertIsNotNone(_tokenize_regex(r"(\S+) from (\S+)"))
        self.assertIsNone(_tokenize_regex(r"\d{3}-\d{4}"))
        self.assertIsNone(_tokenize_regex(r"\S+ from \S+"))
        # Alternation is caught one step later, when a group is mapped to a field.
        self.assertEqual(
            _tokenize_regex(r"(a|b) from (\S+)"), [("group", "a|b"), ("literal", " from "), ("group", "\\S+")]
        )


class ReviewFixTest(unittest.TestCase):
    """Regression tests for the five findings from the Wazuh community review.

    The stock rule files are fixtures: 2503 (two patterns ending in a bare "|")
    and 5303 ("\\p" and a quantified anchor "^+") come from the shipped 4.14
    ruleset, so the tests pin what those two really convert to.
    """

    @classmethod
    def setUpClass(cls):
        cls.stock = tempfile.mkdtemp(prefix="wazuh5-migrate-stock-")
        cls.stock_proc = run(
            "--rules",
            os.path.join(FIXTURES, "stock"),
            "--out",
            cls.stock,
            "--integration",
            "sshd",
            "--event-integration",
            "system-auth",
        )
        with open(os.path.join(cls.stock, "MIGRATION-REPORT.md"), encoding="utf-8") as handle:
            cls.stock_report = handle.read()
        with open(os.path.join(cls.stock, "migration-report.json"), encoding="utf-8") as handle:
            cls.stock_data = json.load(handle)
        cls.stock_yaml = ""
        for name in sorted(os.listdir(os.path.join(cls.stock, "rules"))):
            with open(os.path.join(cls.stock, "rules", name), encoding="utf-8") as handle:
                cls.stock_yaml += handle.read()

        cls.branches = tempfile.mkdtemp(prefix="wazuh5-migrate-branches-")
        cls.branches_proc = run(
            "--rules",
            os.path.join(FIXTURES, "branches"),
            "--out",
            cls.branches,
            "--integration",
            "branchtest",
            "--event-integration",
            "system-auth",
        )
        with open(os.path.join(cls.branches, "rules", "or_rule.yaml"), encoding="utf-8") as handle:
            cls.branches_yaml = handle.read()

        cls.tags = tempfile.mkdtemp(prefix="wazuh5-migrate-tags-")
        cls.tags_proc = run("--rules", os.path.join(FIXTURES, "rules"), "--out", cls.tags)
        with open(os.path.join(cls.tags, "MIGRATION-REPORT.md"), encoding="utf-8") as handle:
            cls.tags_report = handle.read()
        with open(os.path.join(cls.tags, "rules", "local_rules.yaml"), encoding="utf-8") as handle:
            cls.tags_yaml = handle.read()

    @classmethod
    def tearDownClass(cls):
        for path in (cls.stock, cls.branches, cls.tags):
            shutil.rmtree(path, ignore_errors=True)

    @staticmethod
    def _result(data, ident):
        for item in data["results"]:
            if item["id"] == ident:
                return item
        raise AssertionError("%s is not in the report" % ident)

    @staticmethod
    def _tag_values(text):
        values = []
        inside = False
        for line in text.splitlines():
            if line.strip() == "tags:":
                inside = True
                continue
            if inside and line.startswith("  - "):
                values.append(line[4:].strip().strip("'"))
            elif inside and line.strip():
                inside = False
        return values

    # 1. Tags
    def test_no_generated_tag_lacks_a_dot(self):
        tags = self._tag_values(self.tags_yaml)
        self.assertEqual(tags, [], "every 4.x group in this fixture is undotted")
        for tag in tags:
            self.assertRegex(tag, r"^[a-z0-9_-]+\.[a-z0-9_.-]+$")

    def test_dropped_group_tags_are_listed_in_the_report(self):
        self.assertIn("authentication_failed", self.tags_report)
        self.assertIn("not Sigma namespace.name tags", self.tags_report)

    # 2. wazuh.integration.name
    def test_event_integration_is_written_to_every_rule(self):
        self.assertIn("wazuh.integration.name: system-auth", self.stock_yaml)
        self.assertIn("product: sshd", self.stock_yaml)
        self.assertEqual(
            self.stock_yaml.count("wazuh.integration.name: system-auth"),
            self.stock_yaml.count("enabled:"),
        )

    def test_integration_binding_survives_an_or_branch(self):
        self.assertIn(" or selection_", self.branches_yaml)
        self.assertIn("and selection_integration", self.branches_yaml)
        self.assertEqual(
            self.branches_yaml.count("wazuh.integration.name: system-auth"),
            self.branches_yaml.count("enabled:"),
        )

    def test_an_invalid_integration_title_is_refused(self):
        proc = run("--rules", os.path.join(FIXTURES, "clean"), "--integration", "My Rules")
        self.assertEqual(proc.returncode, 2)
        self.assertIn("not a valid integration title", proc.stderr)
        proc = run("--rules", os.path.join(FIXTURES, "clean"), "--event-integration", "has space")
        self.assertEqual(proc.returncode, 2)
        self.assertIn("--event-integration", proc.stderr)

    # 3. --field-map
    def test_field_map_reaches_decoder_order_fields(self):
        out = tempfile.mkdtemp(prefix="wazuh5-migrate-fieldmap-")
        try:
            proc = run(
                "--decoders",
                os.path.join(FIXTURES, "fieldmap", "decoders"),
                "--field-map",
                os.path.join(FIXTURES, "fieldmap", "map.json"),
                "--out",
                out,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            with open(os.path.join(out, "decoders", "kv.yaml"), encoding="utf-8") as handle:
                text = handle.read()
            self.assertIn("<user.name> <source.ip> <event.action>", text)
            self.assertNotIn("_myfield", text)
        finally:
            shutil.rmtree(out, ignore_errors=True)

    # 4. OS_Regex
    def test_a_trailing_pipe_is_not_emitted(self):
        self.assertIn("'^refused connect from'", self.stock_yaml)
        self.assertNotIn("^refused connect from|", self.stock_yaml)
        self.assertNotIn("|'", self.stock_yaml)
        self.assertIsNone(re.search(r"\|re(?:\|i)?: .*\|$", self.stock_yaml, re.MULTILINE))
        self.assertIn("empty alternative", self.stock_report)

    def test_an_osregex_pattern_that_is_not_pcre2_needs_work(self):
        rule = self._result(self.stock_data, "5303")
        self.assertEqual(rule["status"], "needs_manual_work")
        self.assertTrue(any("does not compile as PCRE2" in reason for reason in rule["reasons"]))
        self.assertNotIn("\\proot", self.stock_yaml)
        # The part of the same rule that does translate is kept.
        self.assertIn("session opened for user root", self.stock_yaml)

    def test_an_osregex_literal_becomes_contains(self):
        # The third <regex> of 2503 has no OS_Regex syntax at all.
        self.assertIn("'Connection from [^ ]+ denied'", self.stock_yaml)

    def test_pcre2_inline_flag_becomes_the_re_i_modifier(self):
        self.assertIn("process.command_line|re|i:", self.stock_yaml)
        self.assertNotIn("(?i)", self.stock_yaml)
        rule = self._result(self.stock_data, "92011")
        self.assertEqual(rule["status"], "needs_manual_work")
        self.assertTrue(any("inline group" in reason for reason in rule["reasons"]))

    # 5. Root decoder
    def test_a_rules_only_run_still_writes_the_root_decoder(self):
        path = os.path.join(self.stock, "decoders", "root-decoder.yaml")
        self.assertTrue(os.path.exists(path))
        with open(path, encoding="utf-8") as handle:
            root = handle.read()
        self.assertIn("name: decoder/sshd-root/0", root)
        self.assertNotIn("parents:", root)
        self.assertIn("Set the root decoder", self.stock_report)

    def test_a_stock_parent_is_explained(self):
        self.assertIn("cannot hang off a standard decoder", self.stock_report)


class RegexEdgeCaseTest(unittest.TestCase):
    """The corners of the OS_Regex to PCRE2 translation."""

    @classmethod
    def setUpClass(cls):
        cls.out = tempfile.mkdtemp(prefix="wazuh5-migrate-regex-")
        cls.proc = run("--rules", os.path.join(FIXTURES, "regex"), "--out", cls.out)
        with open(os.path.join(cls.out, "migration-report.json"), encoding="utf-8") as handle:
            cls.data = json.load(handle)
        with open(os.path.join(cls.out, "rules", "edge_cases.yaml"), encoding="utf-8") as handle:
            cls.yaml = handle.read()

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.out, ignore_errors=True)

    def _result(self, ident):
        for item in self.data["results"]:
            if item["id"] == ident:
                return item
        raise AssertionError("%s is not in the report" % ident)

    def test_a_case_insensitive_literal_needs_no_regex_at_all(self):
        rule = self._result("500001")
        self.assertEqual(rule["status"], "converted")
        self.assertIn("message|contains:", self.yaml)
        self.assertNotIn("(?i)", self.yaml)
        self.assertNotIn("re|i", self.yaml)
        self.assertFalse(any("re|i" in note for note in rule["notes"]))

    def test_a_pattern_of_only_empty_alternatives_needs_work(self):
        rule = self._result("500002")
        self.assertEqual(rule["status"], "needs_manual_work")
        self.assertTrue(any("only empty alternatives" in reason for reason in rule["reasons"]))

    def test_osregex_escaped_dots_become_pcre2_wildcards(self):
        rule = self._result("500003")
        self.assertEqual(rule["status"], "converted")
        # "\." is any character in OS_Regex, so the backslash has to go.
        self.assertIn("source.ip|re: '^10.0.0.\\d+$'", self.yaml)


class SecondReviewFixTest(unittest.TestCase):
    """Regression tests for the four findings of the v0.1.1 retest.

    The fixtures are shaped after the stock 4.14 ruleset: 0220-msauth's SID
    pattern with literal braces, a repeated description as in 0580-win-security,
    anchored <match> values, and the three ways a 4.x decoder can sit in the tree.
    """

    @classmethod
    def setUpClass(cls):
        cls.paths = {}
        cls.out = {}
        cls.data = {}
        for name in ("anchors", "javaregex", "titles"):
            out = tempfile.mkdtemp(prefix="wazuh5-migrate-%s-" % name)
            proc = run("--rules", os.path.join(FIXTURES, name), "--out", out, "--integration", name)
            cls.paths[name] = proc
            cls.out[name] = out
            with open(os.path.join(out, "migration-report.json"), encoding="utf-8") as handle:
                cls.data[name] = json.load(handle)
        with open(
            os.path.join(cls.out["anchors"], "rules", "anchored_rules.yaml"), encoding="utf-8"
        ) as handle:
            cls.anchors_yaml = handle.read()
        with open(os.path.join(cls.out["titles"], "rules", "duplicate_titles.yaml"), encoding="utf-8") as handle:
            cls.titles_yaml = handle.read()
        with open(os.path.join(cls.out["titles"], "MIGRATION-REPORT.md"), encoding="utf-8") as handle:
            cls.titles_report = handle.read()
        with open(os.path.join(cls.out["javaregex"], "MIGRATION-REPORT.md"), encoding="utf-8") as handle:
            cls.java_report = handle.read()

        cls.decoders_out = tempfile.mkdtemp(prefix="wazuh5-migrate-decoderroot-")
        cls.decoders_proc = run(
            "--decoders",
            os.path.join(FIXTURES, "decoderroot"),
            "--out",
            cls.decoders_out,
            "--integration",
            "decoderroot",
        )
        with open(
            os.path.join(cls.decoders_out, "decoders", "decoders.yaml"), encoding="utf-8"
        ) as handle:
            cls.decoders_yaml = handle.read()
        with open(
            os.path.join(cls.decoders_out, "decoders", "root-decoder.yaml"), encoding="utf-8"
        ) as handle:
            cls.root_yaml = handle.read()
        with open(
            os.path.join(cls.decoders_out, "MIGRATION-REPORT.md"), encoding="utf-8"
        ) as handle:
            cls.decoders_report = handle.read()

    @classmethod
    def tearDownClass(cls):
        for path in list(cls.out.values()) + [cls.decoders_out]:
            shutil.rmtree(path, ignore_errors=True)

    @staticmethod
    def _blocks(text):
        return [block for block in text.split("---") if block.strip()]

    def _result(self, name, ident):
        for item in self.data[name]["results"]:
            if item["id"] == ident:
                return item
        raise AssertionError("%s is not in the %s report" % (ident, name))

    # 1. The root decoder is the parent of the generated decoders, and it parses
    #    the syslog prefix so an event has a message and a program name at all.
    def test_a_decoder_without_a_parent_hangs_off_the_generated_root(self):
        self.assertIn(
            "parents:\n  - decoder/decoderroot-root/0\ncheck: '$process.name == ''app-top'''",
            self.decoders_yaml,
        )

    def test_a_local_parent_chain_is_kept(self):
        self.assertIn("parents:\n  - decoder/app-top/0", self.decoders_yaml)

    def test_a_stock_parent_is_replaced_by_the_root(self):
        # A custom decoder cannot hang off a standard decoder, so sshd-extra is
        # attached to the root and the report says why.
        start = self.decoders_yaml.index("name: decoder/sshd-extra/0")
        block = self.decoders_yaml[start:].split("---")[0]
        self.assertIn("decoder/decoderroot-root/0", block)
        self.assertNotIn("decoder/sshd/0", block)
        self.assertIn("attached to the root decoder this tool wrote", self.decoders_report)

    def test_every_generated_decoder_names_a_parent(self):
        for block in self._blocks(self.decoders_yaml):
            self.assertIn("parents:", block, block[:120])

    def test_the_root_parses_the_syslog_prefix(self):
        self.assertIn("parse|event.original:", self.root_yaml)
        self.assertIn("<event.start/SYSLOG>", self.root_yaml)
        self.assertIn("(?[<process.pid>])", self.root_yaml)
        self.assertIn("<_syslog.program/alphanumeric/->", self.root_yaml)
        # The program name and hostname become WCS fields, and a line with no
        # header is still kept whole so no event is rejected.
        self.assertIn("process.name: '$_syslog.program'", self.root_yaml)
        self.assertIn("host.hostname: '$_syslog.hostname'", self.root_yaml)
        self.assertIn("  - '<message>'\n", self.root_yaml)
        self.assertNotIn("parents:", self.root_yaml)

    # 2. Anchored <match> values.
    def test_an_anchored_match_becomes_startswith(self):
        self.assertIn("message|startswith: sshd", self.anchors_yaml)
        self.assertNotIn("'^sshd'", self.anchors_yaml)
        self.assertNotIn("contains: '^sshd'", self.anchors_yaml)

    def test_an_anchored_whole_value_becomes_an_exact_match(self):
        self.assertIn("message: exact value", self.anchors_yaml)

    def test_an_anchored_suffix_becomes_endswith(self):
        self.assertIn("message|endswith: denied", self.anchors_yaml)

    def test_every_alternative_of_an_anchored_match_keeps_its_anchor(self):
        block = self._blocks(self.anchors_yaml)[2]
        self.assertIn("message|startswith:", block)
        self.assertIn("  - alpha", block)
        self.assertIn("  - beta", block)

    def test_mixed_anchors_become_two_selections_that_are_ored(self):
        block = self._blocks(self.anchors_yaml)[4]
        self.assertIn("message|startswith: start", block)
        self.assertIn("message|contains: middle", block)
        self.assertIn("(selection or selection_2) and selection_integration", block)

    def test_an_anchored_named_element_becomes_startswith(self):
        # <extra_data> maps to message and is compared with OS_Match, so its
        # anchor has to survive the same way a <match> anchor does.
        self.assertIn("message|startswith: Microsoft Antimalware", self.anchors_yaml)
        self.assertNotIn("'^Microsoft Antimalware'", self.anchors_yaml)

    def test_alternatives_inside_a_named_element_stay_alternatives(self):
        block = self._blocks(self.anchors_yaml)[6]
        self.assertIn("event.code:", block)
        self.assertIn("  - '632'", block)
        self.assertIn("  - '4728'", block)
        self.assertNotIn("$", block)

    def test_a_mixed_named_element_splits_by_anchor(self):
        block = self._blocks(self.anchors_yaml)[7]
        self.assertIn("event.outcome|startswith: NOTICE", block)
        self.assertIn("event.outcome: INFO", block)
        self.assertIn("(selection or selection_2)", block)

    def test_alternatives_and_another_element_are_anded(self):
        # The two exact alternatives share one key, so they stay one selection
        # with a list value (an OR in Sigma) and the other element is ANDed.
        block = self._blocks(self.anchors_yaml)[8]
        self.assertIn("user.name: root", block)
        self.assertIn("condition: '(selection and selection_2) and selection_integration'", block)
        self.assertIn("  - '632'", block)
        self.assertIn("  - '4728'", block)

    # 3. The Indexer's Java regex engine.
    def test_a_literal_brace_is_escaped_for_the_java_engine(self):
        rule = self._result("javaregex", "610001")
        self.assertEqual(rule["status"], "converted")
        with open(
            os.path.join(self.out["javaregex"], "rules", "java_rules.yaml"), encoding="utf-8"
        ) as handle:
            text = handle.read()
        self.assertIn("message|re: 'ID: +%\\{S-1-1-0\\}| ID: +S-1-1-0 '", text)
        self.assertTrue(any("used braces" in note for note in rule["notes"]))

    def test_the_report_counts_the_pattern_check(self):
        summary = self.data["javaregex"]["regex_check"]
        self.assertEqual(summary["checked"], summary["passed"] + summary["failed"] + summary["outside_subset"])
        self.assertGreaterEqual(summary["checked"], 2)
        self.assertIn("## Regex compatibility", self.java_report)

    def test_a_pattern_java_refuses_makes_the_rule_need_work(self):
        rule = self._result("javaregex", "610002")
        self.assertEqual(rule["status"], "needs_manual_work")
        # With a Java runtime the reason is the engine's own message; without one
        # the conservative subset refuses the same pattern, and the reason says so.
        self.assertTrue(
            any(
                "Java regex engine" in reason or "conservative Java-compatibility subset" in reason
                for reason in rule["reasons"]
            ),
            rule["reasons"],
        )

    def test_the_subset_check_refuses_a_literal_brace(self):
        sys.path.insert(0, ROOT)
        from wazuh5_migrate.regexcheck import _subset_reason

        self.assertIsNotNone(_subset_reason("ID: +%{S-1-1-0}"))
        self.assertIsNone(_subset_reason("ID: +%\\{S-1-1-0\\}"))
        self.assertIsNone(_subset_reason("a{2,3}"))
        self.assertIsNotNone(_subset_reason("[[:alpha:]]"))
        self.assertIsNotNone(_subset_reason("x{3,1}"))

    def test_without_java_the_subset_check_takes_over(self):
        # In-process, so the Java lookup can be disabled: the documented fallback
        # has to report the pattern rather than assume it is fine.
        sys.path.insert(0, ROOT)
        import contextlib
        import io

        from wazuh5_migrate import cli, regexcheck

        original = regexcheck.shutil.which
        regexcheck.shutil.which = lambda name: None
        out = tempfile.mkdtemp(prefix="wazuh5-migrate-nojava-")
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                code = cli.main(
                    ["--rules", os.path.join(FIXTURES, "javaregex"), "--out", out, "--integration", "nojava"]
                )
            self.assertEqual(code, 1)
            with open(os.path.join(out, "migration-report.json"), encoding="utf-8") as handle:
                data = json.load(handle)
            self.assertFalse(data["regex_check"]["java"])
            self.assertIn("conservative subset", data["regex_check"]["engine"])
            rule = [item for item in data["results"] if item["id"] == "610002"][0]
            self.assertEqual(rule["status"], "needs_manual_work")
            self.assertTrue(
                any("conservative Java-compatibility subset" in reason for reason in rule["reasons"]),
                rule["reasons"],
            )
        finally:
            regexcheck.shutil.which = original
            shutil.rmtree(out, ignore_errors=True)

    def test_osregex_braces_are_literals(self):
        sys.path.insert(0, ROOT)
        from wazuh5_migrate.rules import osregex_to_pcre

        pattern, problems = osregex_to_pcre("ID: +%{S-1-1-0}")
        self.assertEqual(problems, [])
        self.assertEqual(pattern, "ID: +%\\{S-1-1-0\\}")

    def test_java_refuses_a_brace_that_python_reads_as_literal(self):
        sys.path.insert(0, ROOT)
        from wazuh5_migrate.regexcheck import JAVA_FAIL, RegexChecker

        checker = RegexChecker()
        if not checker.java_usable:
            self.skipTest("no Java runtime")
        self.assertEqual(checker.check("ID: +%{S-1-1-0}").status, JAVA_FAIL)
        self.assertTrue(checker.check("ID: +%\\{S-1-1-0\\}").ok)

    # 4. Duplicate titles.
    def test_a_repeated_title_is_made_unique_with_the_rule_id(self):
        self.assertIn("title: Windows audit failure\n", self.titles_yaml)
        self.assertIn("title: Windows audit failure (4.x rule 620002)", self.titles_yaml)
        self.assertIn("title: Windows audit failure (4.x rule 620003)", self.titles_yaml)

    def test_every_written_title_is_unique(self):
        titles = [
            line.split("title: ", 1)[1]
            for line in self.titles_yaml.splitlines()
            if line.startswith("  title: ")
        ]
        self.assertEqual(len(titles), len(set(titles)), titles)

    def test_the_renames_are_listed_in_the_report_and_the_json(self):
        renames = self.data["titles"]["title_renames"]
        self.assertEqual([item["id"] for item in renames], ["620002", "620003"])
        self.assertEqual(renames[0]["from"], "Windows audit failure")
        self.assertIn("## Titles made unique", self.titles_report)
        self.assertIn("| 620002 |", self.titles_report)


class PrematchRepeatTest(unittest.TestCase):
    """A <prematch> that repeats the start of the <regex> is written once.

    4.x matched the prematch and the regex as two separate patterns over the
    same log, so a decoder may repeat the prematch text at the start of its
    regex. Pasting both into one logpar expression made the text appear twice,
    so the generated decoder could never match. The stock 4.14.2 ruleset has
    six decoders shaped like this (0140-kernel's apparmor, 0180-openbsd's
    smtpd-client, 0220-postfix's postfix-too-many-errors and others).
    """

    @classmethod
    def setUpClass(cls):
        cls.out = tempfile.mkdtemp(prefix="wazuh5-migrate-prematch-")
        cls.proc = run(
            "--decoders",
            os.path.join(FIXTURES, "prematch"),
            "--out",
            cls.out,
            "--integration",
            "prematch",
        )
        with open(os.path.join(cls.out, "decoders", "decoders.yaml"), encoding="utf-8") as handle:
            cls.decoders_yaml = handle.read()
        with open(os.path.join(cls.out, "MIGRATION-REPORT.md"), encoding="utf-8") as handle:
            cls.report = handle.read()
        with open(os.path.join(cls.out, "migration-report.json"), encoding="utf-8") as handle:
            cls.data = json.load(handle)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.out, ignore_errors=True)

    @staticmethod
    def _blocks(text):
        return [block for block in text.split("---") if block.strip()]

    def _parse_line(self, name):
        for block in self._blocks(self.decoders_yaml):
            if "name: decoder/%s/0" % name not in block:
                continue
            lines = block.splitlines()
            for index, line in enumerate(lines):
                if line.startswith("parse|message:"):
                    return lines[index + 1][4:].strip().strip("'")
        raise AssertionError("no parse expression for %s" % name)

    # The reported bug: the prematch text appeared twice.
    def test_a_prematch_the_regex_already_starts_with_is_not_written_twice(self):
        self.assertTrue(self._parse_line("apparmor").startswith('apparmor="<'), self._parse_line("apparmor"))
        self.assertEqual(self._parse_line("smtpd-client"), "client <source.ip>")
        self.assertNotIn("apparmor=apparmor", self.decoders_yaml)
        self.assertNotIn("clientclient", self.decoders_yaml)

    # The other half of the fix: the normal case must keep the prematch.
    def test_a_prematch_the_regex_does_not_start_with_is_still_written(self):
        self.assertEqual(self._parse_line("kv"), "user=<user.name> action=<event.action>")

    def test_no_parse_expression_repeats_its_own_prematch(self):
        from wazuh5_migrate.decoders import load_decoders

        decoders, errors = load_decoders(os.path.join(FIXTURES, "prematch"))
        self.assertEqual(errors, [])
        checked = 0
        for decoder in decoders:
            prematch = decoder.first("prematch")
            if not prematch or not decoder.first("regex"):
                continue
            text = prematch[1:] if prematch.startswith("^") else prematch
            text = text.replace("\\", "")
            self.assertFalse(self._parse_line(decoder.name).startswith(text + text), decoder.name)
            checked += 1
        self.assertEqual(checked, 3)

    def test_the_report_says_why_the_prematch_is_written_once(self):
        self.assertIn("is already the start of <regex>", self.report)
        statuses = [item["status"] for item in self.data["results"] if item["id"] != "decoder/prematch-root/0"]
        self.assertEqual(statuses, ["converted", "converted", "converted"])


class PrematchOnlyTest(unittest.TestCase):
    def _convert(self, xml):
        from wazuh5_migrate.decoders import DecoderConverter, parse_decoder_file

        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "decoders.xml")
            with open(path, "w", encoding="utf-8") as handle:
                handle.write('<decoder name="sample">' + xml + "</decoder>")
            decoders = parse_decoder_file(path, "decoders.xml")
        return DecoderConverter(decoders).convert(decoders[0])

    def test_filter_only_prefix_has_a_check_and_no_parse(self):
        from wazuh5_migrate.yamlout import dump

        result = self._convert('<prematch type="pcre2">^login: </prematch>')
        self.assertEqual(result.status, "converted")
        self.assertTrue(result.document["enabled"])
        self.assertNotIn("parse|message", result.document)
        self.assertIn("check: 'starts_with($message, ''login: '')'\n", dump(result.document))

    def test_literal_alternatives_keep_their_own_anchors_and_are_ored(self):
        result = self._convert('<prematch>^100|200$|^300$|400|^500\\|</prematch>')
        self.assertEqual(result.document["check"],
                         "starts_with($message, '100') OR ends_with($message, '200') OR "
                         "$message == '300' OR contains($message, '400') OR starts_with($message, '500|')")

    def test_osregex_prefix_preserves_ascii_case_folding(self):
        import re

        result = self._convert('<prematch>^wazuh:</prematch>')
        pattern = "^[wW][aA][zZ][uU][hH]:"
        self.assertEqual(result.document["check"], "regex_match($message, '%s')" % pattern)
        self.assertIsNotNone(re.search(pattern, 'Wazuh: event'))
        self.assertIsNone(re.search(pattern, 'not a wazuh: event'))
        self.assertIsNone(re.search(pattern, 'waZuh unrelated'))

    def test_repeated_parts_are_concatenated_and_program_name_is_anded(self):
        result = self._convert('<program_name>^123$</program_name>'
                               '<prematch>^10|</prematch><prematch>20$</prematch>')
        self.assertEqual(result.document["check"],
                         "($process.name == '123') AND (starts_with($message, '10') OR ends_with($message, '20'))")

    def test_pcre2_end_anchor_also_accepts_a_single_final_newline(self):
        result = self._convert('<prematch type="pcre2">^end$</prematch>')
        self.assertEqual(result.document["check"], r"regex_match($message, '^end\\n?$')")

    def test_a_literal_parenthesis_stays_inside_the_check_argument(self):
        result = self._convert(r'<prematch type="pcre2">^id\):</prematch>')
        self.assertEqual(result.document["check"], "exists($message) AND starts_with($message, 'id):')")

    def test_literal_quotes_and_backslashes_survive_expression_escaping(self):
        from wazuh5_migrate.yamlout import dump

        result = self._convert(r"<prematch type='pcre2'>^it's\\</prematch>")
        self.assertEqual(result.document["check"], r"starts_with($message, 'it\'s\\')")
        self.assertIn(r"check: 'starts_with($message, ''it\''s\\'')'", dump(result.document))

    def test_osregex_fixed_digit_atoms_and_empty_program_name(self):
        result = self._convert(r'<program_name/><prematch>^\d\d: </prematch>')
        self.assertEqual(result.status, "converted")
        self.assertEqual(result.document["check"], "regex_match($message, '^[0-9][0-9]: ')")

    def test_empty_complex_and_offset_filters_disable_the_decoder(self):
        for xml in ('<prematch/>', '<prematch>^$</prematch>', '<prematch>^123|</prematch>',
                    r'<prematch>^123|^\d+</prematch>', '<prematch type="pcre2">(x|y)</prematch>',
                    '<prematch offset="after_parent">^123</prematch>'):
            with self.subTest(xml=xml):
                result = self._convert(xml + '<program_name>app</program_name>')
                self.assertEqual(result.status, "needs_manual_work")
                self.assertFalse(result.document["enabled"])
                self.assertNotIn("check", result.document)
                self.assertIn("<prematch>", result.reasons[0])

    def test_normal_decoder_keeps_legacy_program_check_and_logpar(self):
        result = self._convert('<program_name>svc</program_name><prematch>^user=</prematch>'
                               r'<regex>^user=(\S+)</regex><order>user</order>')
        self.assertEqual(result.status, "converted")
        self.assertEqual(result.document["check"], "$process.name == 'svc'")
        self.assertEqual(result.document["parse|message"], ['user=<user.name>'])


if __name__ == "__main__":
    unittest.main()
