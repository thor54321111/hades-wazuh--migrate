Convert a Wazuh 4.x rules and decoders directory to 5.0 YAML, with a report of what needs a human.

## Why

Wazuh 5.0 moved rule evaluation out of the manager and into the indexer, and switched rules from XML to Sigma-format YAML. A 4.x manager loaded `/var/ossec/etc/rules/*.xml` and matched every event against it. 5.0 does not read those files at all: the manager's engine only decodes and normalizes events, and detection happens in the indexer, where detectors match YAML rules stored in `wazuh-threatintel-rules`. There is no in-place upgrade from 4.x either, so the custom rules that took years to write do not come along by themselves.

## What this does

Point it at a rules directory and a decoders directory, and it writes the 5.0 format plus a report of everything it could not convert and why. It reads files and writes files: no Wazuh manager, no export bundle, no network. It exits non-zero when something needs a human, so it can gate CI.

It is not a replacement for Wazuh's own `wazuh-migrate.sh`, which moves a whole deployment (agents, users, dashboards, alerts, archives) and converts the ruleset as one step of the import. Use that for the migration itself. Use this when you want to see what the conversion does to your rules before you stop anything, when the rules live in a git repo rather than on a manager, or when you want the conversion checked on every commit. See [Relation to wazuh-migrate.sh](#relation-to-wazuh-migratesh).
