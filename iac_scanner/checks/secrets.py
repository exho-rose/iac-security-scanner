"""Hardcoded credential checks.

Runs against the raw file text, line by line, independent of resource
blocks -- credentials show up in variable defaults, locals, provider
blocks, and resource attributes alike. This is a heuristic scanner, same
as any regex-based secret detector: it trades some false positives/negatives
for not needing entropy analysis or a network call to a secrets API.

- SEC001: literal AWS access key ID (AKIA.../ASIA...).
- SEC002: literal value assigned to a secret-shaped attribute name
  (password, secret, token, api_key, private_key, aws_secret_access_key...).
- SEC003: an embedded PEM private key block.
"""
from __future__ import annotations

import re
from typing import List, Optional

from iac_scanner.parser import ScanContext, find_single_label_blocks
from iac_scanner.report import Finding, Severity

_ACCESS_KEY_RE = re.compile(r"\b((?:AKIA|ASIA)[0-9A-Z]{16})\b")

_AWS_SECRET_KEY_LINE_RE = re.compile(
    r'(?i)\b(aws_secret_access_key|secret_access_key)\s*=\s*"([A-Za-z0-9/+=]{40})"'
)

_GENERIC_SECRET_LINE_RE = re.compile(
    r'(?i)\b(password|passwd|pwd|secret(?:[_-]?key)?|client[_-]?secret|token|'
    r'api[_-]?key|access[_-]?key|private[_-]?key)\b'
    r'\s*=\s*"([^"\n]*)"'
)

_PEM_HEADER_RE = re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")

# `variable "db_password" { default = "literal" }` -- a common way secrets end
# up hardcoded that the generic attribute-name scan above won't catch, since
# the attribute on that line is `default`, not `password`.
_SECRETY_VAR_NAME_RE = re.compile(r"(?i)(password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key)")
_DEFAULT_VALUE_RE = re.compile(r'\bdefault\s*=\s*"([^"\n]*)"')

# Values that look like a literal secret but obviously aren't one.
_PLACEHOLDER_VALUES = {
    "",
    "changeme",
    "change_me",
    "change-me",
    "replaceme",
    "replace_me",
    "todo",
    "xxx",
    "xxxx",
    "example",
    "placeholder",
    "<sensitive>",
}


def _is_placeholder(value: str) -> bool:
    stripped = value.strip()
    if stripped.lower() in _PLACEHOLDER_VALUES:
        return True
    # Pure interpolation, e.g. "${var.password}" -- not a literal secret.
    if stripped.startswith("${") and stripped.endswith("}"):
        return True
    return False


def _is_comment(line: str) -> bool:
    stripped = line.strip()
    return stripped.startswith("#") or stripped.startswith("//")


def run(ctx: ScanContext) -> List[Finding]:
    findings: List[Finding] = []
    lines = ctx.raw_text.splitlines()

    for lineno, line in enumerate(lines, start=1):
        if _is_comment(line):
            continue

        for match in _ACCESS_KEY_RE.finditer(line):
            block = ctx.find_enclosing(lineno)
            findings.append(
                Finding(
                    check_id="SEC001",
                    title="Hardcoded AWS access key ID",
                    severity=Severity.CRITICAL,
                    resource_type=block.resource_type if block else "",
                    resource_name=block.resource_name if block else "<file>",
                    file_path=ctx.file_path,
                    line=lineno,
                    description=f"Literal AWS access key ID found: {match.group(1)[:6]}****************.",
                    remediation="Remove the literal key, rotate it in IAM, and use a credentials provider/env var.",
                )
            )

        secret_key_match = _AWS_SECRET_KEY_LINE_RE.search(line)
        if secret_key_match:
            block = ctx.find_enclosing(lineno)
            findings.append(
                Finding(
                    check_id="SEC001",
                    title="Hardcoded AWS secret access key",
                    severity=Severity.CRITICAL,
                    resource_type=block.resource_type if block else "",
                    resource_name=block.resource_name if block else "<file>",
                    file_path=ctx.file_path,
                    line=lineno,
                    description=f"Literal value assigned to {secret_key_match.group(1)} looks like an AWS secret key.",
                    remediation="Remove the literal key, rotate it in IAM, and use a credentials provider/env var.",
                )
            )
            continue  # avoid double-reporting via the generic pattern below

        generic_match = _GENERIC_SECRET_LINE_RE.search(line)
        if generic_match:
            attr_name, value = generic_match.group(1), generic_match.group(2)
            if attr_name.lower() in ("private_key",) and _PEM_HEADER_RE.search(value):
                pass  # handled by SEC003 below
            elif not _is_placeholder(value):
                block = ctx.find_enclosing(lineno)
                findings.append(
                    Finding(
                        check_id="SEC002",
                        title="Hardcoded credential literal",
                        severity=Severity.HIGH,
                        resource_type=block.resource_type if block else "",
                        resource_name=block.resource_name if block else "<file>",
                        file_path=ctx.file_path,
                        line=lineno,
                        description=f'Attribute "{attr_name}" is assigned a literal string value instead of a variable reference.',
                        remediation=f'Move the value out of source (e.g. var.{attr_name}, a secrets manager, or an env var) and remove it from version control.',
                    )
                )

        if _PEM_HEADER_RE.search(line):
            block = ctx.find_enclosing(lineno)
            findings.append(
                Finding(
                    check_id="SEC003",
                    title="Embedded private key material",
                    severity=Severity.CRITICAL,
                    resource_type=block.resource_type if block else "",
                    resource_name=block.resource_name if block else "<file>",
                    file_path=ctx.file_path,
                    line=lineno,
                    description="A PEM private key block is embedded directly in the Terraform source.",
                    remediation="Remove the key from source control, rotate it, and load it via a secrets manager.",
                )
            )

    findings.extend(_check_variable_defaults(ctx))
    return findings


def _check_variable_defaults(ctx: ScanContext) -> List[Finding]:
    """Flag `variable "*_password*" { default = "literal" }` style hardcoding."""
    findings: List[Finding] = []
    for var_name, start_line, raw_text in find_single_label_blocks(ctx.raw_text, "variable"):
        if not _SECRETY_VAR_NAME_RE.search(var_name):
            continue
        default_match = _DEFAULT_VALUE_RE.search(raw_text)
        if not default_match or _is_placeholder(default_match.group(1)):
            continue
        line = start_line + raw_text.count("\n", 0, default_match.start())
        findings.append(
            Finding(
                check_id="SEC002",
                title="Hardcoded credential literal",
                severity=Severity.HIGH,
                resource_type="variable",
                resource_name=var_name,
                file_path=ctx.file_path,
                line=line,
                description=f'variable "{var_name}" has a non-empty literal default value.',
                remediation="Remove the default (or set it to null) and pass the value via a secrets manager / -var-file kept out of version control.",
            )
        )
    return findings
