"""Convert Wazuh 4.x custom rules and decoders to the Wazuh 5.0 format.

The conversion rules in this package follow Wazuh's own migration documentation:

* docs/guide/migration/rules-4x-to-5x.md
* docs/guide/migration/xml-decoders-migration.md
* https://documentation.wazuh.com/current/user-manual/data-analysis/rules.html
* https://wazuh.github.io/wazuh-indexer-plugins/ref/modules/ruleset-management/rules.html
"""

__version__ = "0.1.4"

#: The release whose format this tool writes.
TARGET_RELEASE = "Wazuh 5.0"
