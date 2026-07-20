########################################################################
# vulnerable.tf
#
# Intentionally misconfigured Terraform used to exercise every check in
# iac-security-scanner. Do not deploy this. A small "compliant" section
# is included at the bottom for contrast.
########################################################################

provider "aws" {
  region     = "us-east-1"
  access_key = "AKIAIOSFODNN7EXAMPLE"
  secret_key = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
}

# --- S3: public ACL, no public access block, no encryption -----------

resource "aws_s3_bucket" "reports" {
  bucket = "acme-reports-bucket"
  acl    = "public-read"
}

# --- S3: public access block present but not fully locked down -------

resource "aws_s3_bucket" "uploads" {
  bucket = "acme-uploads-bucket"
}

resource "aws_s3_bucket_public_access_block" "uploads_pab" {
  bucket                  = aws_s3_bucket.uploads.id
  block_public_acls       = true
  block_public_policy     = false
  ignore_public_acls      = true
  restrict_public_buckets = false
}

# --- IAM: wildcard Action + Resource in a jsonencode policy -----------

resource "aws_iam_policy" "admin_everything" {
  name = "admin-everything"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = "*"
        Resource = "*"
      }
    ]
  })
}

# --- IAM: wildcard actions via aws_iam_policy_document -----------------

data "aws_iam_policy_document" "ci_deploy" {
  statement {
    effect    = "Allow"
    actions   = ["*"]
    resources = ["arn:aws:s3:::acme-reports-bucket/*"]
  }
}

# --- Security groups: SSH + RDP + all-ports open to the internet ------

resource "aws_security_group" "web" {
  name        = "web-sg"
  description = "Web tier"

  ingress {
    description = "SSH from anywhere"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  ingress {
    description = "RDP from anywhere"
    from_port   = 3389
    to_port     = 3389
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  ingress {
    description = "App traffic, fine"
    from_port   = 8443
    to_port     = 8443
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/16"]
  }
}

resource "aws_security_group" "legacy_allow_all" {
  name        = "legacy-allow-all"
  description = "Left over from a debugging session, never locked back down"

  ingress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

# --- Unencrypted storage ----------------------------------------------

resource "aws_ebs_volume" "data" {
  availability_zone = "us-east-1a"
  size              = 100
}

resource "aws_db_instance" "orders" {
  identifier        = "orders-db"
  engine            = "postgres"
  instance_class    = "db.t3.medium"
  allocated_storage = 50
  username          = "orders_admin"
  password          = "Winter2024!"
}

# --- Hardcoded credentials --------------------------------------------

variable "db_password" {
  description = "Database password"
  type        = string
  default     = "Winter2024!"
}

resource "tls_private_key" "deploy_key" {
  algorithm       = "RSA"
  private_key_pem = "-----BEGIN RSA PRIVATE KEY-----
MIIEowIBAAKCAQEAtotallyfakekeymaterialusedonlyfordemodemodemodemodemo
-----END RSA PRIVATE KEY-----"
}

########################################################################
# Compliant resources, for contrast -- these should produce no findings.
########################################################################

resource "aws_s3_bucket" "good" {
  bucket = "acme-good-bucket"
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
      sse_algorithm = "aws:kms"
    }
  }
}

resource "aws_security_group" "good" {
  name        = "good-sg"
  description = "Locked down to the office CIDR only"

  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["203.0.113.4/32"]
  }
}

resource "aws_ebs_volume" "good" {
  availability_zone = "us-east-1a"
  size              = 100
  encrypted         = true
}
