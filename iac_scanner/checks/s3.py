"""S3 public-exposure checks.

- S3001: bucket (or aws_s3_bucket_acl) uses a canned ACL that grants access
  to the public or to any authenticated AWS user.
- S3002: bucket has no matching aws_s3_bucket_public_access_block, or one
  exists but doesn't block/restrict everything.

Covers both the pre-provider-v4 style (`acl` set directly on
`aws_s3_bucket`) and the current split-resource style
(`aws_s3_bucket_acl` / `aws_s3_bucket_public_access_block` referencing the
bucket via its `bucket` attribute).
"""
from __future__ import annotations

from typing import List, Optional

from iac_scanner.parser import ResourceBlock, ScanContext
from iac_scanner.report import Finding, Severity

PUBLIC_ACLS = {
    "public-read-write": Severity.CRITICAL,
    "public-read": Severity.HIGH,
    "authenticated-read": Severity.MEDIUM,
}

PAB_FLAGS = (
    "block_public_acls",
    "block_public_policy",
    "ignore_public_acls",
    "restrict_public_buckets",
)


def _bucket_local_names(block: ResourceBlock) -> List[str]:
    """All the ways another block might reference this bucket by address."""
    name = block.resource_name
    return [
        f"aws_s3_bucket.{name}.id",
        f"aws_s3_bucket.{name}.bucket",
        f"aws_s3_bucket.{name}",
    ]


def _references_bucket(value, block: ResourceBlock) -> bool:
    if not isinstance(value, str):
        return False
    return any(ref in value for ref in _bucket_local_names(block)) or value == block.attr(
        "bucket"
    )


def _check_acl(value: Optional[str], resource_type: str, block: ResourceBlock, ctx: ScanContext):
    if not isinstance(value, str):
        return None
    acl = value.strip().strip('"')
    if acl in PUBLIC_ACLS:
        severity = PUBLIC_ACLS[acl]
        return Finding(
            check_id="S3001",
            title="S3 bucket ACL grants public or authenticated-user access",
            severity=severity,
            resource_type=resource_type,
            resource_name=block.resource_name,
            file_path=ctx.file_path,
            line=block.line,
            description=(
                f'{block.address} sets acl = "{acl}", which grants access to '
                + ("anyone on the internet" if "public" in acl else "any authenticated AWS account")
                + "."
            ),
            remediation='Set acl = "private" and use bucket policies / IAM for controlled access.',
        )
    return None


def run(ctx: ScanContext) -> List[Finding]:
    findings: List[Finding] = []

    buckets = ctx.resources_of_type("aws_s3_bucket")
    acl_resources = ctx.resources_of_type("aws_s3_bucket_acl")
    pab_resources = ctx.resources_of_type("aws_s3_bucket_public_access_block")

    # S3001: inline acl = "..." on aws_s3_bucket itself.
    for bucket in buckets:
        finding = _check_acl(bucket.attr("acl"), "aws_s3_bucket", bucket, ctx)
        if finding:
            findings.append(finding)

    # S3001: separate aws_s3_bucket_acl resource.
    for acl_res in acl_resources:
        finding = _check_acl(acl_res.attr("acl"), "aws_s3_bucket_acl", acl_res, ctx)
        if finding:
            findings.append(finding)

    # S3002: public access block coverage, one bucket at a time.
    for bucket in buckets:
        matching_pab = None
        for pab in pab_resources:
            if _references_bucket(pab.attr("bucket"), bucket):
                matching_pab = pab
                break

        if matching_pab is None:
            findings.append(
                Finding(
                    check_id="S3002",
                    title="S3 bucket has no public access block",
                    severity=Severity.MEDIUM,
                    resource_type="aws_s3_bucket",
                    resource_name=bucket.resource_name,
                    file_path=ctx.file_path,
                    line=bucket.line,
                    description=(
                        f"No aws_s3_bucket_public_access_block resource was found "
                        f"referencing {bucket.address}."
                    ),
                    remediation=(
                        "Add an aws_s3_bucket_public_access_block resource with all four "
                        "block/ignore/restrict flags set to true."
                    ),
                )
            )
            continue

        disabled_flags = [flag for flag in PAB_FLAGS if matching_pab.attr(flag) is not True]
        if disabled_flags:
            findings.append(
                Finding(
                    check_id="S3002",
                    title="S3 public access block does not fully restrict public access",
                    severity=Severity.HIGH,
                    resource_type="aws_s3_bucket_public_access_block",
                    resource_name=matching_pab.resource_name,
                    file_path=ctx.file_path,
                    line=matching_pab.line,
                    description=(
                        f"{matching_pab.address} is missing or has set to false: "
                        + ", ".join(disabled_flags)
                        + f" (bucket: {bucket.address})."
                    ),
                    remediation=f"Set {', '.join(disabled_flags)} = true.",
                )
            )

    return findings
