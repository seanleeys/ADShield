"""Finding dataclass — the universal result container for every check."""

from __future__ import annotations
from dataclasses import dataclass, field
from enum import Enum
from typing import List, Optional


class Severity(str, Enum):
    CRITICAL = "Critical"
    HIGH     = "High"
    MEDIUM   = "Medium"
    LOW      = "Low"
    INFO     = "Info"


# Severity → numeric weight used for domain health scoring
SEVERITY_WEIGHT: dict[Severity, int] = {
    Severity.CRITICAL: 30,
    Severity.HIGH:     15,
    Severity.MEDIUM:   10,
    Severity.LOW:       2,
    Severity.INFO:      0,
}


@dataclass
class Finding:
    id: str                          # e.g. "ACC-001"
    title: str                       # Short human-readable title
    severity: Severity
    description: str                 # What the check found
    affected_objects: List[str] = field(default_factory=list)   # DNs / names
    remediation: str = ""            # Guidance text
    remediation_ps: str = ""         # PowerShell fix snippet (executable for AUTO)
    references: List[str] = field(default_factory=list)         # URLs / CVEs
    raw_data: Optional[object] = field(default=None, repr=False) # raw query result
    remediation_type: str = "MANUAL"  # "AUTO" or "MANUAL"
    remediation_impact: str = ""      # One-line impact description shown before execution

    # ------------------------------------------------------------------ #
    def to_dict(self) -> dict:
        return {
            "id":                 self.id,
            "title":              self.title,
            "severity":           self.severity.value,
            "description":        self.description,
            "affected_objects":   self.affected_objects,
            "affected_count":     len(self.affected_objects),
            "remediation":        self.remediation,
            "remediation_ps":     self.remediation_ps,
            "remediation_type":   self.remediation_type,
            "remediation_impact": self.remediation_impact,
            "references":         self.references,
        }

    # Convenience -------------------------------------------------------- #
    @property
    def weight(self) -> int:
        return SEVERITY_WEIGHT[self.severity]

    def __str__(self) -> str:
        return f"[{self.severity.value}] {self.id}: {self.title}"
