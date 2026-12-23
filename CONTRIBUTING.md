# Contributing

## Ground rule

The output format is not ours to invent. Every shape this tool writes has to
come from Wazuh's own documentation, and a change that adds a field, a
modifier or a mapping should say which page it came from:

- `docs/guide/migration/rules-4x-to-5x.md` in the Wazuh repository (rules)
- `docs/guide/migration/xml-decoders-migration.md` in the Wazuh repository
  (decoders)
- <https://documentation.wazuh.com/current/user-manual/data-analysis/rules.html>
- <https://wazuh.github.io/wazuh-indexer-plugins/ref/modules/ruleset-management/rules.html>
- the 4.x syntax pages, for what a 4.x element means:
  <https://documentation.wazuh.com/4.14/user-manual/ruleset/ruleset-xml-syntax/rules.html>

If a construct cannot be confirmed, the tool reports it as needing manual work.
A guess that produces a rule the Indexer rejects, or a rule that silently never
matches, is worse than a report entry.

## Setup

No dependencies. Python 3.9 or newer.

```bash
git clone https://github.com/thor54321111/hades-wazuh-migrate.git
cd hades-wazuh-migrate
python -m unittest discover -s tests -v
```

Run the tool without installing it:

```bash
python -m wazuh5_migrate --rules tests/fixtures/rules --decoders tests/fixtures/decoders --out /tmp/out --integration test
```

## Layout

```
wazuh5_migrate/
  cli.py        argument parsing, file writing, exit codes
  rules.py      4.x rule parsing, if_sid/if_group flattening, 5.x document build
  decoders.py   4.x decoder parsing, regex to logpar conversion
  fieldmap.py   4.x to WCS mappings, compliance prefixes
  report.py     MIGRATION-REPORT.md and the JSON report
  yamlout.py    the YAML writer (PyYAML is not in the standard library)
  xmlread.py    tolerant XML reading (4.x files are not always well formed)
  model.py      the result object and the statuses
tests/
  fixtures/     small 4.x rulesets, one case each
  test_migrate.py
```

## Adding a case

1. Add the smallest 4.x snippet that shows the case to `tests/fixtures/rules/`
   or `tests/fixtures/decoders/`.
2. Add an assertion in `tests/test_migrate.py`. Assert on the status in the JSON
   report and, where it matters, on the generated YAML text.
3. If the fixture changes the counts, update `test_summary_counts` and the two
   table assertions in `test_report_lists_every_rule_and_decoder`.

Statuses mean:

- `converted`: no open questions.
- `needs_manual_work`: written, with `enabled: false`, plus a reason.
- `unsupported`: nothing written, plus a reason.
- `dropped`: a 4.x grouping rule. Correct to drop, not a problem.

Only `needs_manual_work` and `unsupported` make the tool exit 1.

## Adding a field mapping

`fieldmap.py` holds the 4.x to WCS table. Add an entry with the documentation
link in the commit message. For a mapping that is specific to one environment,
use `--field-map` instead of changing the table.

## Style

- Standard library only. This is a tool people run on a manager host, and
  `pip install` of dependencies is often not possible there.
- No bare `except`. An unreadable file should give a message with the path and
  a non-zero exit, not a traceback.
- Comments explain why, not what.
