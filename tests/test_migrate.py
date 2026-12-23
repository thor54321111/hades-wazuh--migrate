"""Tests for the converter.

Run from the repository root:

    python -m unittest discover -s tests -v
"""

import json
import os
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
            {"converted": 1, "needs_manual_work": 1, "unsupported": 1, "dropped": 0},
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
        actual = {key[1]: value for key, value in self.status.items() if key[0] == "decoder"}
        self.assertEqual(actual, expected)

    def test_report_lists_every_rule_and_decoder(self):
        for ident in ("100100", "100101", "100107", "100109"):
            self.assertIn("| %s |" % ident, self.report)
        for name in ("myapp", "myapp-child", "json-alerts"):
            self.assertIn("| %s |" % name, self.report)
        self.assertIn("| Converted | 4 | 1 |", self.report)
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
        self.assertIn("condition: selection and selection_2", self.rules_yaml)
        self.assertIn("source.ip: '203.0.113.5'", self.rules_yaml)
        self.assertIn("message|contains: invalid user", self.rules_yaml)

    def test_negated_field_becomes_a_filter(self):
        self.assertIn("condition: selection and not filter", self.rules_yaml)
        self.assertIn("source.ip|cidr: 10.0.0.0/8", self.rules_yaml)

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


if __name__ == "__main__":
    unittest.main()
