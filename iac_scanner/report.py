"""Finding and Report data structures shared by all checks.

Every check module produces a list of `Finding` objects. The CLI collects
them into a `Report`, which knows how to sort, filter, and render itself
as text or JSON.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from enum import IntEnum
from typing import Dict, List, Optional


class Severity(IntEnum):
    """Ordered so that comparisons (>=, <) work for --min-severity filtering."""

    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    def __str__(self) -> str:  # pragma: no cover - trivial
        return self.name

    @classmethod
    def from_str(cls, value: str) -> "Severity":
        try:
            return cls[value.strip().upper()]
        except KeyError as exc:
            valid = ", ".join(s.name.lower() for s in cls)
            raise ValueError(f"invalid severity '{value}', expected one of: {valid}") from exc


# ANSI colors used only for the text renderer; disabled when not a tty or NO_COLOR is set.
_SEVERITY_COLOR = {
    Severity.CRITICAL: "\033[1;41;97m",  # white on red, bold
    Severity.HIGH: "\033[1;31m",  # red
    Severity.MEDIUM: "\033[1;33m",  # yellow
    Severity.LOW: "\033[1;36m",  # cyan
    Severity.INFO: "\033[1;37m",  # white
}
_RESET = "\033[0m"


@dataclass
class Finding:
    """A single detected misconfiguration."""

    check_id: str
    title: str
    severity: Severity
    resource_type: str
    resource_name: str
    file_path: str
    line: int
    description: str
    remediation: str = ""

    @property
    def address(self) -> str:
        if self.resource_type and self.resource_name:
            return f"{self.resource_type}.{self.resource_name}"
        return self.resource_name or self.resource_type or "<file>"

    def to_dict(self) -> Dict:
        return {
            "check_id": self.check_id,
            "title": self.title,
            "severity": self.severity.name,
            "resource": self.address,
            "file": self.file_path,
            "line": self.line,
            "description": self.description,
            "remediation": self.remediation,
        }

    def render_text(self, color: bool = False) -> str:
        sev = self.severity.name
        if color:
            sev = f"{_SEVERITY_COLOR[self.severity]}{sev:<8}{_RESET}"
        else:
            sev = f"{sev:<8}"
        header = f"[{sev}] {self.check_id}  {self.title}"
        loc = f"    resource: {self.address}"
        loc2 = f"    location: {self.file_path}:{self.line}"
        desc = f"    detail:   {self.description}"
        lines = [header, loc, loc2, desc]
        if self.remediation:
            lines.append(f"    fix:      {self.remediation}")
        return "\n".join(lines)


class Report:
    """A collection of findings from one or more scanned files."""

    def __init__(self, findings: Optional[List[Finding]] = None):
        self.findings: List[Finding] = list(findings) if findings else []
        self.files_scanned: int = 0

    def add(self, finding: Finding) -> None:
        self.findings.append(finding)

    def extend(self, findings: List[Finding]) -> None:
        self.findings.extend(findings)

    def filter_min_severity(self, minimum: Severity) -> "Report":
        report = Report([f for f in self.findings if f.severity >= minimum])
        report.files_scanned = self.files_scanned
        return report

    def sorted_findings(self) -> List[Finding]:
        return sorted(
            self.findings,
            key=lambda f: (-int(f.severity), f.file_path, f.line, f.check_id),
        )

    def summary_counts(self) -> Dict[Severity, int]:
        counts = {s: 0 for s in Severity}
        for f in self.findings:
            counts[f.severity] += 1
        return counts

    def highest_severity(self) -> Optional[Severity]:
        if not self.findings:
            return None
        return max(f.severity for f in self.findings)

    # -- renderers ---------------------------------------------------

    def to_json(self, indent: int = 2) -> str:
        payload = {
            "files_scanned": self.files_scanned,
            "finding_count": len(self.findings),
            "summary": {s.name: c for s, c in self.summary_counts().items()},
            "findings": [f.to_dict() for f in self.sorted_findings()],
        }
        return json.dumps(payload, indent=indent)

    def to_text(self, color: bool = False) -> str:
        lines = []
        findings = self.sorted_findings()
        if not findings:
            lines.append(f"Scanned {self.files_scanned} file(s). No issues found.")
            return "\n".join(lines)

        current_file = None
        for finding in findings:
            if finding.file_path != current_file:
                if current_file is not None:
                    lines.append("")
                current_file = finding.file_path
                lines.append(current_file)
                lines.append("-" * len(current_file))
            lines.append(finding.render_text(color=color))
            lines.append("")

        counts = self.summary_counts()
        summary_bits = ", ".join(
            f"{s.name.lower()}={counts[s]}" for s in reversed(list(Severity)) if counts[s]
        )
        lines.append(
            f"Scanned {self.files_scanned} file(s), found {len(findings)} issue(s) ({summary_bits})."
        )
        return "\n".join(lines)
