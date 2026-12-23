"""4.x field names to Wazuh Common Schema paths.

Every entry comes from the table "4.x detection elements -> 5.x detection
equivalents" in Wazuh's own migration guide
(docs/guide/migration/rules-4x-to-5x.md).  Nothing here is inferred: a 4.x
decoder field that is not in this table is reported for manual work instead of
being guessed at, because the WCS is a closed schema and the Indexer rejects a
rule that references a field it does not know.

Extend the table for your own rules with ``--field-map my-map.json``, a JSON
object of ``{"4x.field.name": "wcs.path"}``.
"""

from __future__ import annotations

from typing import Dict

#: 4.x rule element name -> WCS field path.
RULE_FIELD_MAP: Dict[str, str] = {
    "srcip": "source.ip",
    "dstip": "destination.ip",
    "srcport": "source.port",
    "dstport": "destination.port",
    "protocol": "network.protocol",
    "srcgeoip": "source.geo.country_iso_code",
    "dstgeoip": "destination.geo.country_iso_code",
    "user": "user.name",
    "srcuser": "source.user.name",
    "dstuser": "destination.user.name",
    "system_name": "host.name",
    "hostname": "observer.hostname",
    "program_name": "process.name",
    "action": "event.action",
    "status": "event.outcome",
    "id": "event.code",
    "url": "url.original",
    "data": "message",
    "extra_data": "message",
    "location": "wazuh.protocol.location",
}

#: 4.x decoder field name (the names listed in <order>) -> WCS field path.
#: A name that is not here becomes a ``_``-prefixed temporary field, which the
#: Engine keeps for the decoder's own use instead of writing it to the event.
DECODER_FIELD_MAP: Dict[str, str] = {
    "user": "user.name",
    "srcuser": "source.user.name",
    "dstuser": "destination.user.name",
    "srcip": "source.ip",
    "dstip": "destination.ip",
    "srcport": "source.port",
    "dstport": "destination.port",
    "protocol": "network.protocol",
    "srcgeoip": "source.geo.country_iso_code",
    "dstgeoip": "destination.geo.country_iso_code",
    "program_name": "process.name",
    "system_name": "host.name",
    "hostname": "host.name",
    "action": "event.action",
    "status": "event.outcome",
    "id": "event.code",
    "url": "url.original",
    "data": "message",
    "extra_data": "message",
}

#: WCS paths this tool recognises as already valid, so a rule that was written
#: against a WCS path is passed through untouched.  These are the paths used in
#: Wazuh's 5.0 documentation examples.
KNOWN_WCS_PATHS = frozenset(
    {
        "@timestamp",
        "agent.id",
        "agent.name",
        "destination.geo.country_iso_code",
        "destination.ip",
        "destination.port",
        "destination.user.name",
        "dns.question.name",
        "event.action",
        "event.category",
        "event.code",
        "event.kind",
        "event.outcome",
        "event.severity",
        "file.name",
        "file.path",
        "host.hostname",
        "host.name",
        "http.request.method",
        "log.level",
        "message",
        "network.protocol",
        "observer.hostname",
        "process.command_line",
        "process.name",
        "process.parent.name",
        "process.thread.name",
        "registry.path",
        "service.name",
        "source.geo.country_iso_code",
        "source.ip",
        "source.port",
        "source.user.name",
        "url.original",
        "user.name",
        "wazuh.agent.host.name",
        "wazuh.agent.id",
        "wazuh.integration.name",
        "wazuh.protocol.location",
        "winlog.event_id",
    }
)

#: WCS fields that exist but are not searchable, so a rule on them never matches.
NOT_SEARCHABLE = frozenset({"event.original"})

#: 4.x compliance tag prefixes, longest first, mapped to the 5.x compliance key.
COMPLIANCE_PREFIXES = (
    ("nist_800_171_", "nist_800_171"),
    ("nist_800_53_", "nist_800_53"),
    ("iso_27001_", "iso_27001"),
    ("pci_dss_", "pci_dss"),
    ("fedramp_", "fedramp"),
    ("cmmc_", "cmmc"),
    ("hipaa_", "hipaa"),
    ("nis2_", "nis2"),
    ("gdpr_", "gdpr"),
    ("tsc_", "tsc"),
    ("gpg13_", None),  # not available in 5.x
)


def load_field_map(path: str) -> Dict[str, str]:
    """Read a user field map.

    The entries are returned as written, not merged: the same file is applied to
    both tables, ``RULE_FIELD_MAP`` for rule elements and ``DECODER_FIELD_MAP``
    for the names in a decoder's ``<order>``.
    """

    import json

    with open(path, "r", encoding="utf-8") as handle:
        data = json.load(handle)
    if not isinstance(data, dict):
        raise ValueError("field map must be a JSON object of {\"4x.name\": \"wcs.path\"}")
    merged: Dict[str, str] = {}
    for key, value in data.items():
        if not isinstance(value, str) or not value:
            raise ValueError("field map value for %r must be a non-empty string" % key)
        merged[str(key)] = value
    return merged
