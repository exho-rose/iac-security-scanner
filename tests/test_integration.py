"""End-to-end tests: run the real check registry against the example
vulnerable.tf shipped in examples/, and against a purely compliant fixture.
"""
import subprocess
import sys
from pathlib import Path

from iac_scanner.checks import run_all
from iac_scanner.parser import parse_file

REPO_ROOT = Path(__file__).resolve().parent.parent
VULNERABLE_TF = REPO_ROOT / "examples" / "vulnerable.tf"

EXPECTED_CHECK_IDS = {
    "S3001",
    "S3002",
    "IAM001",
    "IAM002",
    "SG001",
    "SG002",
    "ENC001",
    "ENC002",
    "ENC003",
    "SEC001",
    "SEC002",
    "SEC003",
}


def test_vulnerable_example_triggers_every_check():
    ctx = parse_file(str(VULNERABLE_TF))
    findings = run_all(ctx)
    found_ids = {f.check_id for f in findings}
    assert EXPECTED_CHECK_IDS.issubset(found_ids)
    assert len(findings) >= len(EXPECTED_CHECK_IDS)


def test_vulnerable_example_compliant_section_is_clean():
    ctx = parse_file(str(VULNERABLE_TF))
    findings = run_all(ctx)
    good_resource_findings = [
        f for f in findings if f.resource_name in ("good", "good_pab", "good_sse")
    ]
    assert good_resource_findings == []


def test_fully_compliant_file_produces_no_findings(scan):
    ctx = scan(
        """
        resource "aws_s3_bucket" "good" {
          bucket = "good-bucket"
        }
        resource "aws_s3_bucket_acl" "good_acl" {
          bucket = aws_s3_bucket.good.id
          acl    = "private"
        }
        resource "aws_s3_bucket_public_access_block" "good_pab" {
          bucket                  = aws_s3_bucket.good.id
          block_public_acls       = true
          block_public_policy     = true
          ignore_public_acls      = true
          restrict_public_buckets = true
        }
        resource "aws_s3_bucket_server_side_encryption_configuration" "good_sse" {
          bucket = aws_s3_bucket.good.id
          rule {
            apply_server_side_encryption_by_default {
              sse_algorithm = "AES256"
            }
          }
        }
        resource "aws_security_group" "good" {
          name = "good-sg"
          ingress {
            from_port   = 443
            to_port     = 443
            protocol    = "tcp"
            cidr_blocks = ["0.0.0.0/0"]
          }
        }
        resource "aws_ebs_volume" "good" {
          availability_zone = "us-east-1a"
          size              = 10
          encrypted         = true
        }
        resource "aws_db_instance" "good" {
          engine            = "postgres"
          instance_class    = "db.t3.micro"
          storage_encrypted = true
          password          = var.db_password
        }
        """
    )
    assert run_all(ctx) == []


def test_cli_runs_against_vulnerable_example_and_exits_nonzero():
    result = subprocess.run(
        [sys.executable, "-m", "iac_scanner", str(VULNERABLE_TF)],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
    )
    assert result.returncode == 1
    assert "CRITICAL" in result.stdout
    assert "issue(s)" in result.stdout


def test_cli_json_output_is_valid_and_matches_expected_checks():
    import json

    result = subprocess.run(
        [sys.executable, "-m", "iac_scanner", str(VULNERABLE_TF), "--format", "json"],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
    )
    payload = json.loads(result.stdout)
    found_ids = {f["check_id"] for f in payload["findings"]}
    assert EXPECTED_CHECK_IDS.issubset(found_ids)


def test_cli_exit_zero_flag_forces_success():
    result = subprocess.run(
        [sys.executable, "-m", "iac_scanner", str(VULNERABLE_TF), "--exit-zero"],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0


def test_cli_min_severity_filters_output():
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "iac_scanner",
            str(VULNERABLE_TF),
            "--format",
            "json",
            "--min-severity",
            "critical",
        ],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
    )
    import json

    payload = json.loads(result.stdout)
    assert all(f["severity"] == "CRITICAL" for f in payload["findings"])


def test_cli_on_clean_directory_exits_zero(tmp_path):
    clean_tf = tmp_path / "clean.tf"
    clean_tf.write_text(
        """
        resource "aws_ebs_volume" "good" {
          availability_zone = "us-east-1a"
          size              = 10
          encrypted         = true
        }
        """
    )
    result = subprocess.run(
        [sys.executable, "-m", "iac_scanner", str(tmp_path)],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0
    assert "No issues found" in result.stdout


def test_cli_no_tf_files_exits_with_error(tmp_path):
    result = subprocess.run(
        [sys.executable, "-m", "iac_scanner", str(tmp_path)],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
    )
    assert result.returncode == 2
