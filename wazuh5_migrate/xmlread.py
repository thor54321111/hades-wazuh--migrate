"""Tolerant XML reading for Wazuh 4.x ruleset files.

Wazuh's own ruleset files are not always well-formed XML: a file can hold
several top-level ``<decoder>`` or ``<group>`` elements with no single root, and
the manager's parser accepts that.  ElementTree does not, so the text is wrapped
in a synthetic root before parsing.  The wrapper adds no newline, so line numbers
still point at the real line in the file.
"""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET

_PROLOG = re.compile(r"^\s*<\?xml[^>]*\?>", re.IGNORECASE)
_DOCTYPE = re.compile(r"<!DOCTYPE[^>]*>", re.IGNORECASE)


def parse(raw: str, relative: str) -> ET.Element:
    """Parse a ruleset file that may hold several top-level elements."""

    text = raw.lstrip("\ufeff")
    text = _PROLOG.sub("", text, count=1)
    text = _DOCTYPE.sub("", text, count=1)
    try:
        return ET.fromstring("<wazuh5-migrate-root>%s</wazuh5-migrate-root>" % text)
    except ET.ParseError as error:
        raise ValueError("%s: %s" % (relative, error))
