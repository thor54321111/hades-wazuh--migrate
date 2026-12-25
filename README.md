# wazuh5-migrate

Convert a Wazuh 4.x rules and decoders directory to 5.0 YAML, with a report of what needs a human.

[![tests](https://github.com/thor54321111/hades-wazuh-migrate/actions/workflows/tests.yml/badge.svg)](https://github.com/thor54321111/hades-wazuh-migrate/actions/workflows/tests.yml)

## Why

Wazuh 5.0 moved rule evaluation out of the manager and into the indexer, and switched rules from XML to Sigma-format YAML. A 4.x manager loaded `/var/ossec/etc/rules/*.xml` and matched every event against it. 5.0 does not read those files at all: the manager's engine only decodes and normalizes events, and detection happens in the indexer, where detectors match YAML rules stored in `wazuh-threatintel-rules`. There is no in-place upgrade from 4.x either, so the custom rules that took years to write do not come along by themselves.

## What this does

Point it at a rules directory and a decoders directory, and it writes the 5.0 format plus a report of everything it could not convert and why. It reads files and writes files: no Wazuh manager, no export bundle, no network. It exits non-zero when something needs a human, so it can gate CI.

It is not a replacement for Wazuh's own `wazuh-migrate.sh`, which moves a whole deployment (agents, users, dashboards, alerts, archives) and converts the ruleset as one step of the import. Use that for the migration itself. Use this when you want to see what the conversion does to your rules before you stop anything, when the rules live in a git repo rather than on a manager, or when you want the conversion checked on every commit. See [Relation to wazuh-migrate.sh](#relation-to-wazuh-migratesh).

## What it converts

For rules (`--rules`):

- maps the 4.x numeric `level` (0-16) to the 5.x keyword (`informational`,
  `low`, `medium`, `high`, `critical`) with the table from Wazuh's migration
  guide;
- flattens `if_sid` chains into one self-contained rule, merging the conditions
  of the parent rules, including parents that live in another file in the
  scanned directory;
- resolves `if_group` against the rules it scanned and merges those conditions;
- maps 4.x field names to Wazuh Common Schema paths (`srcip` to `source.ip`,
  `program_name` to `process.name`, and so on) and turns `negate="yes"` into the
  Sigma `selection and not filter` idiom;
- converts `match` to `message|contains` and IP conditions to `|cidr`. `match`
  is OS_Match, so `^` and `$` are anchors there: `^sshd` becomes
  `message|startswith`, `denied$` becomes `message|endswith`, and `^exact$`
  becomes an equality value. The same applies to a named element such as
  `<extra_data>`, which is compared with OS_Match as well. Writing the anchor as
  part of a `contains` value produced a rule that could never match, which is
  what a stock 4.x ruleset is full of;
- translates `<regex>` from OS_Regex to PCRE2 where the mapping is exact: `.` and
  `\.` mean the opposite of each other, `\p` is the punctuation class, `\w` also
  covers `-` and `@`, and `\s` is only the space. It drops empty alternatives (a
  trailing `|` matches every value in PCRE2), turns a pattern with no syntax left
  into `message|contains`, turns a leading `(?i)` into the `re|i` flag, and
  reports the patterns it cannot translate instead of emitting something the
  Indexer refuses or silently widens;
- checks every emitted regular expression against the Indexer's regex engine,
  which is Java, not Python's `re`. With a Java runtime on the machine each
  pattern is compiled with `java.util.regex`; without one, a documented
  conservative subset check runs and anything outside it is reported as
  unverified instead of assumed good. A pattern the engine refuses makes its
  rule need manual work, with the engine's own message as the reason, instead of
  being written as a rule the Content Manager rejects;
- makes repeated titles unique. The Content Manager refuses a rule whose title
  already exists, so the first rule keeps a repeated 4.x description and each
  later one gets the 4.x rule id appended (`Windows audit failure (4.x rule
  620002)`). Every rename is listed in the report;
- carries `description` into `metadata.title` and `metadata.description`,
  `<mitre>` into `mitre.technique`, `<category>` / `<program_name>` into
  `logsource`, and the 4.x `<group>` names into `tags` only when they are already
  dotted `namespace.name` tags. A tag with no dot is not a valid Sigma tag and
  the Content Manager refuses the rule, so the other group names are listed in
  the report instead of being written;
- drops 4.x grouping rules (level 0 or `noalert`), because 5.x rules cannot
  chain and the integration replaces what those rules existed for;
- reports `frequency`, `timeframe`, `same_*`, `different_*`, `if_matched_*`,
  `time`, `weekday` and CDB `<list>` lookups, none of which have a 5.x
  equivalent.

For decoders (`--decoders`):

- converts a 4.x decoder to a 5.x engine decoder (`name: decoder/<name>/0`,
  `parents`, `metadata`, `check`);
- turns `<program_name>` into `check: $process.name == '...'`;
- turns `<regex>` plus `<order>` into a `parse|message` logpar expression, but
  only when the pattern is made of plain capture groups and literal text;
- uses `<prematch>` as the literal anchor of that expression, and writes it only
  when the `<regex>` does not already start with the same text. 4.x matched the
  prematch and the regex as two separate patterns, so decoders (stock ones
  included) often repeat the text; writing both into one logpar expression
  required it twice, and the generated decoder could never match;
- turns a `<prematch>` without `<regex>` into a native Engine `check` on
  `message`. Literal alternatives are ORed, their anchors are kept, and a
  program-name filter, if present, must also match. Case-insensitive legacy
  literals use an ASCII case-folded check. Fixed OS_Regex digit atoms (`\d`)
  are also kept. More complex patterns or offsets are disabled and reported
  for manual work instead of being emitted as enabled decoders without a filter;
- maps 4.x decoder field names to WCS paths, and uses `_`-prefixed temporary
  fields for names it cannot map. The same `--field-map` file extends this table
  as well as the rule one, so a name in `<order>` can be mapped from the command
  line;
- reports plugin decoders, first-time-seen, and anything with no 5.x
  equivalent;
- writes a root decoder for the integration (`decoders/root-decoder.yaml`) and
  hangs the generated decoders off it, so the tree is connected: a decoder with
  no 4.x `<parent>` lists the root in its `parents`, a decoder whose parent is in
  the scan keeps that parent, and a decoder whose parent is a stock decoder is
  attached to the root instead, because a custom decoder cannot hang off a
  standard one. A space is loaded into the Engine through exactly one root
  decoder, so set it as the space's root decoder before promoting;
- parses the syslog prefix in the root decoder. 4.x pre-decoded the header
  (timestamp, hostname, program name) before any decoder ran; 5.x does not, so a
  child that checks `$process.name` and parses `message` saw nothing. The root
  carries the standard `decoder/syslog/0` parse expressions for the RFC3164,
  ISO8601 and `%Y:%m:%d-%H:%M:%S` shapes, maps the program name to
  `process.name`, the hostname to `host.hostname` and the priority to
  `log.syslog.priority`, and keeps any other line whole as `message` so no event
  is rejected.

Output, per input file:

- `rules/<file>.yaml` and `decoders/<file>.yaml`, one YAML document per rule or
  decoder, ready for `POST /_plugins/_content_manager/rules`;
- `MIGRATION-REPORT.md`, the human report;
- `migration-report.json`, the same data for CI.

Every object gets one status: `converted`, `needs_manual_work`, `unsupported`,
or `dropped` (a 4.x grouping rule, which is correct to drop). Rules and decoders
that need manual work are written with `enabled: false`, so a half-converted
rule cannot start producing findings by accident.

## Install

Python 3.9 or newer. No dependencies.

```bash
git clone https://github.com/thor54321111/hades-wazuh-migrate.git
cd hades-wazuh-migrate
pip install .
```

That gives you the `wazuh5-migrate` command. To run it without installing,
from the repository root:

```bash
python -m wazuh5_migrate --rules /path/to/rules
```

## Usage

```bash
wazuh5-migrate --rules /var/ossec/etc/rules \
               --decoders /var/ossec/etc/decoders \
               --out ./migrated \
               --integration my-integration
```

Copy the rules and decoders off the 4.x manager first, or point it at a git
checkout. It only reads them.

| Option | Meaning |
|---|---|
| `--rules DIR` | directory of 4.x rules (`*.xml`, scanned recursively) |
| `--decoders DIR` | directory of 4.x decoders (`*.xml`, scanned recursively) |
| `-o, --out DIR` | output directory (default `./migrated`) |
| `--integration TITLE` | title of the 5.x integration the rules are filed under. It is written to `logsource.product`, which the Indexer requires to match the integration's `metadata.title`. Default `custom-migrated` |
| `--event-integration NAME` | name of the integration whose decoders stamp `wazuh.integration.name` on the event, written to the detection. Default: the same as `--integration`. Set it when the events are decoded by another integration, such as a stock one like `system-auth` |
| `--field-map FILE` | JSON object of extra `{"4x.field": "wcs.path"}` mappings, for rule elements and decoder `<order>` fields this tool does not know |
| `--rule-ids stable\|random` | `stable` (default) writes a UUIDv5 derived from the source file and rule id, so two runs produce identical output. `random` writes a fresh UUIDv4 |
| `--json-report FILE` | where to write the JSON report (default `<out>/migration-report.json`) |

Exit codes: `0` everything converted, `1` something needs manual work or is
unsupported, `2` bad usage or an unreadable input.

The two integration options answer different questions. `--integration` is the
integration you file the rules under: `logsource.product` has to equal its
title or the API refuses the rule. `--event-integration` is the integration
whose decoders stamp `wazuh.integration.name` on the event, and the detection
only matches events that carry that name. They are the same unless the logs are
still decoded by a stock integration: a migrated sshd rule is filed under your
title, but its events carry `system-auth`, so `--event-integration system-auth`
is what keeps it matching. Both values have to be usable as an integration name
in the Engine, which cannot contain spaces or any of `\ / : * ? " < > |`.

A space is loaded into the Engine through exactly one root decoder: enabled, no
parents, in the same space. Every run writes one (`decoders/root-decoder.yaml`),
because a 4.x decoder that named a stock parent cannot be promoted on its own
and a custom decoder cannot hang off a standard one. Set it as the space's root
decoder before promoting, unless the space already has one. The generated
decoders list it in `parents`, and it is where the syslog header is parsed, so an
event arrives at a child decoder with `message` and `process.name` already set.

```bash
# in CI: fail the build when a new rule needs a human
wazuh5-migrate --rules rules/ --out build/migrated --integration my-integration
```

## Example

This is the real output of the run in `tests/`, over a small fixture ruleset
that contains one of each case. The integration is named `sshd` here.

```text
$ wazuh5-migrate --rules tests/fixtures/rules --decoders tests/fixtures/decoders --out /tmp/final --integration sshd
wazuh5-migrate 0.1.4 -> Wazuh 5.0
  rules    converted 4, needs manual work 5, unsupported 1, dropped 1
  decoders converted 2, needs manual work 1, unsupported 1, dropped 0
  report   /tmp/final/MIGRATION-REPORT.md
  rules    /tmp/final/rules
  decoders /tmp/final/decoders
  result   attention needed, see the report
```

`MIGRATION-REPORT.md`:

```markdown
## Summary

| Status | Rules | Decoders |
|---|---|---|
| Converted | 4 | 2 |
| Needs manual work | 5 | 1 |
| Unsupported | 1 | 1 |
| Dropped (grouping rule) | 1 | 0 |

## Rules

| Rule | Status | Source | Reason |
|---|---|---|---|
| 100100 | Dropped (grouping rule) | base_grouping.xml:2 | grouping rule (level 0): 5.x rules cannot chain, so it is not migrated; its conditions are merged into the rules that name it |
| 100101 | Converted | local_rules.xml:2 | Converted without open questions |
| 100102 | Converted | local_rules.xml:12 | Converted without open questions |
| 100103 | Needs manual work | local_rules.xml:19 | field name 'office365.Operation' is a decoder field with no WCS path known to this tool; find its path with logtest and add it with --field-map |
| 100104 | Needs manual work | local_rules.xml:25 | correlation (if_matched_sid) has no 5.x rule equivalent |
| 100105 | Needs manual work | local_rules.xml:30 | if_group 'authentication_failed' is not defined by any rule in the scanned directories; 5.x has no group chaining, so write its condition by hand |
| 100106 | Converted | local_rules.xml:35 | Converted without open questions |
| 100107 | Unsupported | local_rules.xml:41 | CDB list lookups are not evaluated at rule level in 5.x; move the list to a KVDB used by the decoder |
| 100108 | Converted | local_rules.xml:46 | Converted without open questions |
| 100109 | Needs manual work | local_rules.xml:52 | weekday conditions have no 5.x equivalent and were dropped |
| 100110 | Needs manual work | local_rules.xml:58 | field name 'custom.thing' is a decoder field with no WCS path known to this tool; find its path with logtest and add it with --field-map |
```

Every object that is not a clean conversion also gets a block explaining why,
and a `Check:` list for things a human has to confirm. Rule 100106 is the
interesting one: its own condition is a `<srcip>`, and the `invalid user` match
comes from its parent rule 100101 in the same directory, so the converted rule
carries both:

```yaml
id: f9cd57af-0fb6-5c79-b66b-3bc6be800160
enabled: true
status: experimental
level: informational
metadata:
  title: 'SSH: Non-existent user from a known bad address.'
  author: migrated by wazuh5-migrate
  description: 'SSH: Non-existent user from a known bad address.'
  references:
    - Migrated from Wazuh 4.x rule 100106 (local_rules.xml)
logsource:
  product: sshd
detection:
  condition: '(selection and selection_2) and selection_integration'
  selection:
    source.ip: '203.0.113.5'
  selection_2:
    message|contains: invalid user
  selection_integration:
    wazuh.integration.name: sshd
```

A rule with `negate="yes"` becomes a filter, and a CIDR becomes `|cidr`:

```yaml
detection:
  condition: '(selection and not filter) and selection_integration'
  selection:
    message|contains: Failed password
  filter:
    source.ip|cidr: 10.0.0.0/8
  selection_integration:
    wazuh.integration.name: sshd
```

The binding is a selection of its own rather than a field added to an existing
one, so it survives a condition with an `or` in it: a rule that inherits two
parents keeps matching only its own integration, instead of matching nothing.

A decoder becomes a logpar expression:

```yaml
name: decoder/myapp/0
id: a13ec679-4330-5073-a9ef-1b40b7e2adb7
enabled: true
metadata:
  title: myapp
  description: Migrated from Wazuh 4.x decoder myapp (custom_decoders.xml)
  author: migrated by wazuh5-migrate
  compatibility:
    - Wazuh 5.0
check: '$process.name == ''myapp'''
parse|message:
  - user=<user.name> action=<event.action> from <source.ip>
```

## How a rule is put back together

4.x rules chain: rule 100106 fires only if rule 100101 matched first. 5.x rules
are self-contained, so the chain has to become one condition. This tool walks
`if_sid` and `if_group` upwards, merges the conditions it finds, and combines
them with the rule's own. Where a parent cannot be merged, the rule is reported
instead of being silently widened:

- parent not in the scanned directories: treated as a stock rule. The
  integration binding replaces it, so its conditions are not merged and the
  report says so.
- parent in the scanned directories but not fully convertible: the child
  inherits the problem, because a child of a broken rule is broken too.
- `if_group` with no matching rule in the scanned directories: reported for
  manual work, because the group's condition is not knowable from the input.

Field names are mapped with the table in Wazuh's migration guide. The WCS is a
closed schema and the Indexer rejects a rule that names a field it does not
know, so a decoder field this tool cannot map is reported, never guessed.
`--field-map` is how you teach it your own decoder fields:

```json
{"office365.Operation": "event.code", "custom.thing": "event.reason"}
```

## What it cannot do yet

- **Correlation.** `frequency`, `timeframe`, `same_*`, `different_*`,
  `if_matched_*` and `global_frequency` have no 5.x rule equivalent. The rule is
  converted without the correlation and reported. Counting the findings of the
  base rule with an Alerting monitor is the documented replacement, and this
  tool does not write the monitor for you.
- **MITRE tactics.** 4.x carried technique ids only. The converted `mitre` block
  keeps `technique.id` and, for `T1110.001`-style ids, `subtechnique.id`, with
  no `name` and no `tactic`. Wazuh wants the parent tactic too; add it by hand
  if findings need it.
- **Decoder regexes.** Only plain capture groups (`(\S+)`, `(\d+)`, `(\w+)`,
  `(.*)`) with literal text convert to logpar. Alternation, quantifiers, a bare
  dot, and optional segments are reported, not guessed at.
- **CDB lists.** `<list>` lookups are reported. Moving the list to a KVDB and
  calling it from the decoder is a decoder change, and this tool does not make
  it.
- **Field validation against the live schema.** The mapping table comes from the
  migration guide, not from a full copy of the WCS field reference. A field the
  guide does not mention is reported as unknown even if it is valid; add it with
  `--field-map`.
- **Logpar and the live Engine.** The generated decoders are checked for the
  shape the Engine's decoder schema expects, but no logpar expression is run
  through an Engine here, so only `logtest` proves it matches your logs. The
  syslog prefix in the root decoder is a copy of the standard decoder's parse
  list; if your events carry a header shape it does not cover, add an expression
  there.
- **Java without a runtime.** Without a JRE the regex check falls back to the
  conservative subset, which catches the constructs the two engines read
  differently but not every semantic difference. Install a JRE for the real
  verdict.
- **Upload.** It writes files. It does not call the Content Manager API, so you
  create the integration and POST the documents yourself.
- **Rule `id`.** Wazuh assigns its own UUID when a rule is created and replaces
  whatever is in the document. The `id` written here is a UUIDv5 placeholder,
  chosen so two runs produce identical output; if a future validator insists on
  version 4, use `--rule-ids random`.
- **4.x `$(field)` in descriptions.** 5.x interpolates `{{ field.path }}` only
  in `metadata.title` and only for WCS fields, so the placeholders are left as
  text and noted in the report.
- **What 4.x did implicitly.** `ignore` (flood control), `maxsize`, and
  `log_alert_level` behaviour do not exist per rule in 5.x. They are listed in
  the report under "Behaviour that changes" so nobody is surprised after the
  cutover.

## Roadmap

1. `--api` mode that creates the integration in the draft space and posts each
   document, then reports which rules the Indexer rejected and why.
2. Generate the Alerting monitor JSON for `frequency` / `timeframe` rules,
   instead of only reporting them.
3. Optional-segment and alternation support in the decoder converter.
4. Validate `detection` field paths against the full WCS field reference, and
   flag paths that exist but are not searchable.
5. `--fail-on` to choose which statuses break the build, for repos that want to
   allow unsupported rules during a transition.

## Development

```bash
python -m unittest discover -s tests -v
```

The fixtures in `tests/fixtures/` cover one case each: a grouping rule, a
converted rule, a rule whose parent is in another file, a negated field, an
unmapped decoder field, correlation, a missing group, a CDB list, a low level, a
weekday condition, a rule with no conditions, an unparsable file, and three
decoders (convertible, complex regex, plugin). 19 tests assert on the report and
the generated YAML, including that `needs_manual_work` rules are written
disabled, that an unreadable file is reported rather than skipped, and that the
exit status is 1 when anything is outstanding.

## Relation to wazuh-migrate.sh

Wazuh ships `wazuh-migrate.sh` with `export` and `import` commands for the
migration, and the import converts custom rules, decoders and CDB lists. It
works on a running 4.x deployment: the export needs the manager stopped, and the
result is an encrypted bundle you import into 5.0. The import converts the ruleset
as its own step, writes its own conversion reports under
`/root/wazuh-migrate/import/reports/`, and can leave converted rules switched off
until you turn them on.

This tool exists for the part before that: a conversion you can run on a laptop
or in CI, on a directory, with a report you can read in a pull request. The
output is not a Wazuh import bundle, and it does not decide anything about
agents, settings or history.

Wazuh's own guide for the whole migration:
<https://documentation.wazuh.com/current/migration-guide/index.html>.

## Who built this

Mohamed Ahmed - security engineer in Egypt. He built HADES, a self-hosted SIEM, and
wrote this converter for the Wazuh rulesets he works with.
[LinkedIn](https://www.linkedin.com/in/mohamed-ahmed-768566452).

Not affiliated with Wazuh, Inc. Wazuh is a trademark of Wazuh, Inc.

## License

MIT. See [LICENSE](LICENSE).
