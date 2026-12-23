"""Shared result model."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

#: Converted and ready to review.
CONVERTED = "converted"
#: Partly converted: a human has to finish it. Written with enabled: false.
NEEDS_WORK = "needs_manual_work"
#: No usable 5.x equivalent. Nothing is written for it.
UNSUPPORTED = "unsupported"
#: Deliberately not migrated (4.x grouping rules). Nothing to do.
DROPPED = "dropped"

STATUS_LABELS = {
    CONVERTED: "Converted",
    NEEDS_WORK: "Needs manual work",
    UNSUPPORTED: "Unsupported",
    DROPPED: "Dropped (grouping rule)",
}

#: Statuses that need a human before the result can go live.
ATTENTION_STATUSES = (NEEDS_WORK, UNSUPPORTED)


@dataclass
class Result:
    """One converted (or not converted) 4.x object."""

    kind: str  # "rule" or "decoder"
    source: str  # path relative to the input directory
    line: int
    ident: str  # 4.x rule id or decoder name
    title: str
    status: str
    reasons: List[str] = field(default_factory=list)
    notes: List[str] = field(default_factory=list)
    document: Optional[Dict[str, Any]] = None

    @property
    def needs_attention(self) -> bool:
        return self.status in ATTENTION_STATUSES

    def as_dict(self) -> Dict[str, Any]:
        return {
            "kind": self.kind,
            "source": self.source,
            "line": self.line,
            "id": self.ident,
            "title": self.title,
            "status": self.status,
            "reasons": list(self.reasons),
            "notes": list(self.notes),
        }
