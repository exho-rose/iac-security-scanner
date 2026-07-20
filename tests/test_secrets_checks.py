from iac_scanner.checks import secrets


def test_aws_access_key_id_flagged(scan):
    ctx = scan(
        """
        provider "aws" {
          access_key = "AKIAIOSFODNN7EXAMPLE"
          secret_key = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
          region     = "us-east-1"
        }
        """
    )
    findings = secrets.run(ctx)
    codes = [f.check_id for f in findings]
    assert "SEC001" in codes


def test_hardcoded_db_password_flagged(scan):
    ctx = scan(
        """
        resource "aws_db_instance" "bad" {
          username = "admin"
          password = "SuperSecret123!"
        }
        """
    )
    findings = [f for f in secrets.run(ctx) if f.check_id == "SEC002"]
    assert len(findings) == 1
    assert findings[0].resource_name == "bad"


def test_variable_password_default_flagged(scan):
    ctx = scan(
        """
        variable "db_password" {
          type    = string
          default = "SuperSecret123!"
        }
        """
    )
    findings = [f for f in secrets.run(ctx) if f.check_id == "SEC002"]
    assert len(findings) == 1
    assert findings[0].resource_name == "db_password"


def test_embedded_private_key_flagged(scan):
    ctx = scan(
        """
        resource "tls_private_key" "leaked" {
          private_key_pem = "-----BEGIN RSA PRIVATE KEY-----
        MIIEpAIBAAKCAQEA1c7...redacted...
        -----END RSA PRIVATE KEY-----"
        }
        """
    )
    findings = [f for f in secrets.run(ctx) if f.check_id == "SEC003"]
    assert len(findings) == 1


def test_password_referencing_variable_produces_no_finding(scan):
    ctx = scan(
        """
        resource "aws_db_instance" "good" {
          username = "admin"
          password = var.db_password
        }
        """
    )
    findings = [f for f in secrets.run(ctx) if f.check_id in ("SEC001", "SEC002")]
    assert findings == []


def test_password_interpolation_reference_produces_no_finding(scan):
    ctx = scan(
        """
        resource "aws_db_instance" "good" {
          username = "admin"
          password = "${var.db_password}"
        }
        """
    )
    findings = [f for f in secrets.run(ctx) if f.check_id in ("SEC001", "SEC002")]
    assert findings == []


def test_commented_out_secret_is_ignored(scan):
    ctx = scan(
        """
        resource "aws_db_instance" "good" {
          username = "admin"
          # password = "SuperSecret123!"
          password = var.db_password
        }
        """
    )
    findings = secrets.run(ctx)
    assert findings == []


def test_empty_string_password_produces_no_finding(scan):
    ctx = scan(
        """
        variable "optional_password" {
          default = ""
        }
        """
    )
    findings = secrets.run(ctx)
    assert findings == []


def test_non_secret_variable_default_produces_no_finding(scan):
    ctx = scan(
        """
        variable "region" {
          default = "us-east-1"
        }
        """
    )
    findings = secrets.run(ctx)
    assert findings == []
