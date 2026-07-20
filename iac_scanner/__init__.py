"""iac-security-scanner: a static analysis CLI for Terraform (.tf) files.

Scans HCL configuration for common AWS infrastructure misconfigurations:
public S3 exposure, over-permissive IAM policies, wide-open security
groups, unencrypted storage, and hardcoded credentials.
"""

__version__ = "0.1.0"
