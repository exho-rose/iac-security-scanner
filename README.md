# iac-security-scanner

A command-line static analysis tool that scans Terraform (`.tf`) files for common
AWS misconfigurations: public S3 exposure, over-permissive IAM policies, security
groups open to the internet on sensitive ports, unencrypted storage, and hardcoded
credentials. It's meant to run in a pre-commit hook or a CI job, on top of (not
instead of) `terraform validate` / `tflint` — this only looks at security posture,
not correctness.

## Checks

| Check ID | Name | What it catches |
|---|---|---|
| `S3001` | Public S3 ACL | `aws_s3_bucket` / `aws_s3_bucket_acl` with `acl` set to `public-read`, `public-read-write`, or `authenticated-read` |
| `S3002` | Missing/weak public access block | No `aws_s3_bucket_public_access_block` for a bucket, or one exists with any of the four block/ignore/restrict flags not `true` |
| `IAM001` | Wildcard IAM Action | A policy statement (via `jsonencode`, heredoc JSON, or `aws_iam_policy_document`) with `Action`/`actions` equal to or including `"*"` |
| `IAM002` | Wildcard IAM Resource | Same, for `Resource`/`resources` equal to or including `"*"` |
| `SG001` | Sensitive port open to the internet | Security group ingress from `0.0.0.0/0` or `::/0` covering a sensitive port (22, 3389, 3306, 5432, 1433, 27017, 6379, 9200, 445, 21, 23) |
| `SG002` | All ports open to the internet | Ingress rule with protocol `-1` or a `0-65535` port range from `0.0.0.0/0`/`::/0` |
| `ENC001` | Unencrypted S3 bucket | `aws_s3_bucket` with no `server_side_encryption_configuration` (inline or as a separate resource) |
| `ENC002` | Unencrypted EBS volume | `aws_ebs_volume` without `encrypted = true` |
| `ENC003` | Unencrypted RDS storage | `aws_db_instance` without `storage_encrypted = true` |
| `SEC001` | Hardcoded AWS credentials | Literal `AKIA…`/`ASIA…` access key ID, or a 40-char value assigned to a `secret_access_key`-shaped attribute |
| `SEC002` | Hardcoded credential literal | `password`/`secret`/`token`/`api_key`/etc. assigned a literal (non-reference, non-placeholder) string, including `variable` blocks with a secret-shaped name and a literal `default` |
| `SEC003` | Embedded private key | A `-----BEGIN ... PRIVATE KEY-----` block in the source |

Each finding has a severity (`CRITICAL` / `HIGH` / `MEDIUM` / `LOW` / `INFO`), a
resource address, a file:line, a one-line description, and a remediation hint.

## Installation

```bash
git clone <this-repo>
cd iac-security-scanner
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
```

For development (running the test suite):

```bash
pip install -r requirements-dev.txt
```

There's also a `pyproject.toml`, so `pip install -e .` gives you an `iac-scanner`
console script instead of having to type `python -m iac_scanner`.

## Usage

```bash
# Scan a single file
python -m iac_scanner examples/vulnerable.tf

# Scan a directory recursively (skips .terraform/)
python -m iac_scanner ./infra

# JSON output, for feeding into another tool / CI step
python -m iac_scanner ./infra --format json

# Only show HIGH and CRITICAL findings
python -m iac_scanner ./infra --min-severity high

# Write the report to a file instead of stdout
python -m iac_scanner ./infra --format json --output report.json

# CI mode: always exit 0 (report only, don't fail the build)
python -m iac_scanner ./infra --exit-zero

# Change what severity causes a non-zero exit (default: high)
python -m iac_scanner ./infra --fail-severity critical
```

Exit codes: `0` clean (or below `--fail-severity`), `1` findings at/above
`--fail-severity`, `2` no `.tf` files found at the given path.

### Sample output

Run against [`examples/vulnerable.tf`](examples/vulnerable.tf):

```
[CRITICAL] SEC001  Hardcoded AWS access key ID
    resource: <file>
    location: examples/vulnerable.tf:11
    detail:   Literal AWS access key ID found: AKIAIO****************.
    fix:      Remove the literal key, rotate it in IAM, and use a credentials provider/env var.

[CRITICAL] IAM001  IAM policy statement allows wildcard Action
    resource: aws_iam_policy.admin_everything
    location: examples/vulnerable.tf:45
    detail:   aws_iam_policy.admin_everything contains an Action/actions value of "*", granting every AWS API action.
    fix:      Scope Action to the specific API calls the principal needs.

[HIGH    ] S3001  S3 bucket ACL grants public or authenticated-user access
    resource: aws_s3_bucket.reports
    location: examples/vulnerable.tf:17
    detail:   aws_s3_bucket.reports sets acl = "public-read", which grants access to anyone on the internet.
    fix:      Set acl = "private" and use bucket policies / IAM for controlled access.

Scanned 1 file(s), found 19 issue(s) (critical=8, high=8, medium=3).
```

Full output (all 19 findings): [`examples/sample_output.md`](examples/sample_output.md).

## How it works

Attribute values (booleans, CIDR lists, ACL strings, etc.) are parsed with
[`python-hcl2`](https://github.com/amplify-education/python-hcl2) into a plain
Python dict, keyed by resource address. That covers the structural checks —
S3 ACLs, public access block flags, security group ingress, encryption flags.

IAM policy documents are almost always built with `jsonencode({...})` or a
heredoc JSON string. `jsonencode(...)` is an opaque function call as far as
the HCL grammar goes, so `python-hcl2` won't turn it into a nested dict, and
writing a full expression evaluator for it isn't worth it for this tool. Instead,
the IAM and secret checks run targeted regexes directly against the raw source
text of each relevant block — the same approach most fast HCL-based scanners
fall back on for free-form expressions. To make that give useful line numbers,
`iac_scanner/parser.py` does its own brace-matching pass over the file to slice
out each top-level `resource`/`data`/`variable` block's exact source span (a
small, string-literal-aware brace counter — not a full tokenizer, but correct
for real-world `.tf` files), and every finding is reported with the source line
it actually came from.

This hybrid is deliberate: use the real parser where the shape is well-defined,
fall back to regex where the input is arbitrary. It also means a syntax error in
one file's `jsonencode` block doesn't take down structural checks in the rest of
that file, since the two paths are independent.

## Project layout

```
iac_scanner/
  __main__.py       CLI entrypoint (argparse)
  parser.py         HCL parsing + raw-text block extraction
  report.py         Finding / Report / Severity
  checks/
    s3.py           S3001, S3002
    iam.py          IAM001, IAM002
    security_group.py  SG001, SG002
    encryption.py   ENC001-003
    secrets.py      SEC001-003
tests/              pytest, one file per check family + integration tests
examples/           vulnerable.tf + sample_output.md
```

## Known limitations

This is a static, single-file-at-a-time scanner — it doesn't evaluate
`count`/`for_each`/`dynamic` blocks, doesn't resolve variables across files, and
doesn't understand modules. The secret checks are regex heuristics (same
trade-off as any grep-based secret scanner): expect occasional false positives
on oddly-named variables, and don't rely on it as your only secret-detection
layer — pair it with a real secret scanner and pre-commit hooks. IAM wildcard
detection is line/regex-based over each block's raw text rather than a full
policy evaluator, so deeply nested or programmatically generated policies
(`for` expressions building `Action` lists, etc.) may not be caught.
