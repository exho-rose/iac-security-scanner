"""IAM wildcard checks.

- IAM001: a policy statement's Action/actions is (or includes) "*".
- IAM002: a policy statement's Resource/resources is (or includes) "*".

IAM policies are almost always authored with `jsonencode({...})` or a
heredoc JSON string, neither of which python-hcl2 turns into a usable
nested dict (jsonencode is an opaque function call as far as the HCL
grammar is concerned). Rather than write a bespoke JSON-in-HCL-expression
parser, this check runs targeted regexes over the raw source text of each
relevant block. That covers:

  * resource "aws_iam_policy" / aws_iam_role_policy / aws_iam_user_policy /
    aws_iam_group_policy  ->  `policy = jsonencode({ ... Action = "*" ... })`
    or `policy = <<EOF ... "Action": "*" ... EOF`
  * data "aws_iam_policy_document"  ->  `statement { actions = ["*"] ... }`

Only an exact "*" is flagged (not service-scoped wildcards like "s3:*"),
matching the spec: full wildcard action/resource, which is the
highest-impact IAM misconfiguration (a raw "Effect: Allow, Action: *,
Resource: *" statement grants full account admin).
"""
from __future__ import annotations

import re
from typing import List

from iac_scanner.parser import ResourceBlock, ScanContext
from iac_scanner.report import Finding, Severity

_POLICY_RESOURCE_TYPES = (
    "aws_iam_policy",
    "aws_iam_role_policy",
    "aws_iam_user_policy",
    "aws_iam_group_policy",
)

# Matches Action = "*" / "Action": "*" / actions = ["*"] / Action = ["s3:Get", "*"]
_ACTION_RE = re.compile(
    r'["\']?\bActions?["\']?\s*[:=]\s*(\[[^\]]*"\*"[^\]]*\]|"\*")',
    re.IGNORECASE,
)
_RESOURCE_RE = re.compile(
    r'["\']?\bResources?["\']?\s*[:=]\s*(\[[^\]]*"\*"[^\]]*\]|"\*")',
    re.IGNORECASE,
)


def _line_of(block: ResourceBlock, match_start: int) -> int:
    return block.line + block.raw_text.count("\n", 0, match_start)


def _scan_block(block: ResourceBlock, ctx: ScanContext) -> List[Finding]:
    findings: List[Finding] = []

    for action_match in _ACTION_RE.finditer(block.raw_text):
        findings.append(
            Finding(
                check_id="IAM001",
                title="IAM policy statement allows wildcard Action",
                severity=Severity.CRITICAL,
                resource_type=("data." + block.resource_type if block.kind == "data" else block.resource_type),
                resource_name=block.resource_name,
                file_path=ctx.file_path,
                line=_line_of(block, action_match.start()),
                description=(
                    f'{block.address} contains an Action/actions value of "*", '
                    "granting every AWS API action."
                ),
                remediation="Scope Action to the specific API calls the principal needs.",
            )
        )

    for resource_match in _RESOURCE_RE.finditer(block.raw_text):
        findings.append(
            Finding(
                check_id="IAM002",
                title="IAM policy statement allows wildcard Resource",
                severity=Severity.CRITICAL,
                resource_type=("data." + block.resource_type if block.kind == "data" else block.resource_type),
                resource_name=block.resource_name,
                file_path=ctx.file_path,
                line=_line_of(block, resource_match.start()),
                description=(
                    f'{block.address} contains a Resource/resources value of "*", '
                    "applying the statement to every resource in the account."
                ),
                remediation="Scope Resource to specific ARNs instead of \"*\".",
            )
        )

    return findings


def run(ctx: ScanContext) -> List[Finding]:
    findings: List[Finding] = []

    for block in ctx.resources_of_type(*_POLICY_RESOURCE_TYPES):
        findings.extend(_scan_block(block, ctx))

    for block in ctx.data_of_type("aws_iam_policy_document"):
        findings.extend(_scan_block(block, ctx))

    return findings
