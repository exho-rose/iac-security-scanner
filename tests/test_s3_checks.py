from iac_scanner.checks import s3


def test_public_read_acl_flagged(scan):
    ctx = scan(
        """
        resource "aws_s3_bucket" "bad" {
          bucket = "my-bad-bucket"
          acl    = "public-read"
        }
        """
    )
    findings = s3.run(ctx)
    s3001 = [f for f in findings if f.check_id == "S3001"]
    assert len(s3001) == 1
    assert s3001[0].severity.name == "HIGH"
    assert s3001[0].resource_name == "bad"


def test_public_read_write_acl_is_critical(scan):
    ctx = scan(
        """
        resource "aws_s3_bucket" "worse" {
          bucket = "my-worse-bucket"
          acl    = "public-read-write"
        }
        """
    )
    findings = [f for f in s3.run(ctx) if f.check_id == "S3001"]
    assert len(findings) == 1
    assert findings[0].severity.name == "CRITICAL"


def test_separate_acl_resource_flagged(scan):
    ctx = scan(
        """
        resource "aws_s3_bucket" "bucket" {
          bucket = "my-bucket"
        }
        resource "aws_s3_bucket_acl" "bucket_acl" {
          bucket = aws_s3_bucket.bucket.id
          acl    = "public-read"
        }
        """
    )
    findings = [f for f in s3.run(ctx) if f.check_id == "S3001"]
    assert len(findings) == 1
    assert findings[0].resource_type == "aws_s3_bucket_acl"


def test_private_acl_produces_no_s3001_finding(scan):
    ctx = scan(
        """
        resource "aws_s3_bucket" "good" {
          bucket = "my-good-bucket"
          acl    = "private"
        }
        resource "aws_s3_bucket_public_access_block" "good_pab" {
          bucket                  = aws_s3_bucket.good.id
          block_public_acls       = true
          block_public_policy     = true
          ignore_public_acls      = true
          restrict_public_buckets = true
        }
        """
    )
    findings = s3.run(ctx)
    assert not any(f.check_id == "S3001" for f in findings)
    assert not any(f.check_id == "S3002" for f in findings)


def test_missing_public_access_block_flagged(scan):
    ctx = scan(
        """
        resource "aws_s3_bucket" "lonely" {
          bucket = "lonely-bucket"
        }
        """
    )
    findings = [f for f in s3.run(ctx) if f.check_id == "S3002"]
    assert len(findings) == 1
    assert findings[0].severity.name == "MEDIUM"


def test_public_access_block_with_disabled_flag(scan):
    ctx = scan(
        """
        resource "aws_s3_bucket" "b" {
          bucket = "b"
        }
        resource "aws_s3_bucket_public_access_block" "pab" {
          bucket                  = aws_s3_bucket.b.id
          block_public_acls       = true
          block_public_policy     = false
          ignore_public_acls      = true
          restrict_public_buckets = true
        }
        """
    )
    findings = [f for f in s3.run(ctx) if f.check_id == "S3002"]
    assert len(findings) == 1
    assert findings[0].severity.name == "HIGH"
    assert "block_public_policy" in findings[0].description


def test_fully_enabled_public_access_block_produces_no_finding(scan):
    ctx = scan(
        """
        resource "aws_s3_bucket" "b" {
          bucket = "b"
        }
        resource "aws_s3_bucket_public_access_block" "pab" {
          bucket                  = aws_s3_bucket.b.id
          block_public_acls       = true
          block_public_policy     = true
          ignore_public_acls      = true
          restrict_public_buckets = true
        }
        """
    )
    findings = [f for f in s3.run(ctx) if f.check_id == "S3002"]
    assert findings == []
