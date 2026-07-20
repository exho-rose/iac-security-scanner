"""Unencrypted storage checks.

- ENC001: aws_s3_bucket has no server-side encryption configured, either
  inline (`server_side_encryption_configuration` block, pre-provider-v4
  style) or via a separate `aws_s3_bucket_server_side_encryption_configuration`
  resource referencing it.
- ENC002: aws_ebs_volume without `encrypted = true`.
- ENC003: aws_db_instance (RDS) without `storage_encrypted = true`.
"""
from __future__ import annotations

from typing import List

from iac_scanner.parser import ResourceBlock, ScanContext
from iac_scanner.report import Finding, Severity


def _bucket_local_names(block: ResourceBlock) -> List[str]:
    name = block.resource_name
    return [f"aws_s3_bucket.{name}.id", f"aws_s3_bucket.{name}.bucket", f"aws_s3_bucket.{name}"]


def _references_bucket(value, block: ResourceBlock) -> bool:
    if not isinstance(value, str):
        return False
    return any(ref in value for ref in _bucket_local_names(block)) or value == block.attr("bucket")


def _has_inline_sse(bucket: ResourceBlock) -> bool:
    return len(bucket.blocks("server_side_encryption_configuration")) > 0


def _check_s3(ctx: ScanContext) -> List[Finding]:
    findings: List[Finding] = []
    buckets = ctx.resources_of_type("aws_s3_bucket")
    sse_resources = ctx.resources_of_type("aws_s3_bucket_server_side_encryption_configuration")

    for bucket in buckets:
        if _has_inline_sse(bucket):
            continue
        matching_sse = any(_references_bucket(sse.attr("bucket"), bucket) for sse in sse_resources)
        if matching_sse:
            continue
        findings.append(
            Finding(
                check_id="ENC001",
                title="S3 bucket without server-side encryption",
                severity=Severity.MEDIUM,
                resource_type="aws_s3_bucket",
                resource_name=bucket.resource_name,
                file_path=ctx.file_path,
                line=bucket.line,
                description=(
                    f"{bucket.address} has no server_side_encryption_configuration block "
                    "and no matching aws_s3_bucket_server_side_encryption_configuration resource."
                ),
                remediation=(
                    "Add an aws_s3_bucket_server_side_encryption_configuration resource "
                    '(sse_algorithm = "aws:kms" or "AES256").'
                ),
            )
        )
    return findings


def _check_ebs(ctx: ScanContext) -> List[Finding]:
    findings: List[Finding] = []
    for vol in ctx.resources_of_type("aws_ebs_volume"):
        if vol.attr("encrypted") is True:
            continue
        findings.append(
            Finding(
                check_id="ENC002",
                title="EBS volume not encrypted",
                severity=Severity.HIGH,
                resource_type="aws_ebs_volume",
                resource_name=vol.resource_name,
                file_path=ctx.file_path,
                line=vol.line,
                description=f"{vol.address} does not set encrypted = true.",
                remediation="Set encrypted = true (optionally with a customer-managed kms_key_id).",
            )
        )
    return findings


def _check_rds(ctx: ScanContext) -> List[Finding]:
    findings: List[Finding] = []
    for db in ctx.resources_of_type("aws_db_instance"):
        if db.attr("storage_encrypted") is True:
            continue
        findings.append(
            Finding(
                check_id="ENC003",
                title="RDS instance storage not encrypted",
                severity=Severity.HIGH,
                resource_type="aws_db_instance",
                resource_name=db.resource_name,
                file_path=ctx.file_path,
                line=db.line,
                description=f"{db.address} does not set storage_encrypted = true.",
                remediation="Set storage_encrypted = true. Existing instances require a snapshot/restore.",
            )
        )
    return findings


def run(ctx: ScanContext) -> List[Finding]:
    return _check_s3(ctx) + _check_ebs(ctx) + _check_rds(ctx)
