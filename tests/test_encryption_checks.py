from iac_scanner.checks import encryption


def test_s3_bucket_without_sse_flagged(scan):
    ctx = scan(
        """
        resource "aws_s3_bucket" "bad" {
          bucket = "bad-bucket"
        }
        """
    )
    findings = [f for f in encryption.run(ctx) if f.check_id == "ENC001"]
    assert len(findings) == 1


def test_s3_bucket_with_inline_sse_produces_no_finding(scan):
    ctx = scan(
        """
        resource "aws_s3_bucket" "good" {
          bucket = "good-bucket"
          server_side_encryption_configuration {
            rule {
              apply_server_side_encryption_by_default {
                sse_algorithm = "AES256"
              }
            }
          }
        }
        """
    )
    findings = [f for f in encryption.run(ctx) if f.check_id == "ENC001"]
    assert findings == []


def test_s3_bucket_with_separate_sse_resource_produces_no_finding(scan):
    ctx = scan(
        """
        resource "aws_s3_bucket" "good" {
          bucket = "good-bucket"
        }
        resource "aws_s3_bucket_server_side_encryption_configuration" "good_sse" {
          bucket = aws_s3_bucket.good.id
          rule {
            apply_server_side_encryption_by_default {
              sse_algorithm = "aws:kms"
            }
          }
        }
        """
    )
    findings = [f for f in encryption.run(ctx) if f.check_id == "ENC001"]
    assert findings == []


def test_ebs_volume_without_encryption_flagged(scan):
    ctx = scan(
        """
        resource "aws_ebs_volume" "bad" {
          availability_zone = "us-east-1a"
          size              = 10
        }
        """
    )
    findings = [f for f in encryption.run(ctx) if f.check_id == "ENC002"]
    assert len(findings) == 1
    assert findings[0].severity.name == "HIGH"


def test_ebs_volume_explicit_false_flagged(scan):
    ctx = scan(
        """
        resource "aws_ebs_volume" "bad" {
          availability_zone = "us-east-1a"
          size              = 10
          encrypted         = false
        }
        """
    )
    findings = [f for f in encryption.run(ctx) if f.check_id == "ENC002"]
    assert len(findings) == 1


def test_ebs_volume_encrypted_true_produces_no_finding(scan):
    ctx = scan(
        """
        resource "aws_ebs_volume" "good" {
          availability_zone = "us-east-1a"
          size              = 10
          encrypted         = true
        }
        """
    )
    findings = [f for f in encryption.run(ctx) if f.check_id == "ENC002"]
    assert findings == []


def test_rds_without_storage_encrypted_flagged(scan):
    ctx = scan(
        """
        resource "aws_db_instance" "bad" {
          engine    = "postgres"
          instance_class = "db.t3.micro"
        }
        """
    )
    findings = [f for f in encryption.run(ctx) if f.check_id == "ENC003"]
    assert len(findings) == 1


def test_rds_with_storage_encrypted_produces_no_finding(scan):
    ctx = scan(
        """
        resource "aws_db_instance" "good" {
          engine             = "postgres"
          instance_class     = "db.t3.micro"
          storage_encrypted  = true
        }
        """
    )
    findings = [f for f in encryption.run(ctx) if f.check_id == "ENC003"]
    assert findings == []
