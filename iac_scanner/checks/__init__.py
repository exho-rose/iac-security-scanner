"""Check registry.

Each check module exposes a `run(ctx: ScanContext) -> List[Finding]`
function. `ALL_CHECKS` is the list the CLI iterates over; add a module here
to wire a new check family into the scanner.
"""
from typing import List

from iac_scanner.parser import ScanContext
from iac_scanner.report import Finding

from . import encryption, iam, s3, secrets, security_group

ALL_CHECKS = [
    s3.run,
    iam.run,
    security_group.run,
    encryption.run,
    secrets.run,
]


def run_all(ctx: ScanContext) -> List[Finding]:
    findings: List[Finding] = []
    for check in ALL_CHECKS:
        findings.extend(check(ctx))
    return findings
