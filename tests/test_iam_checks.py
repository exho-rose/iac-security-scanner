from iac_scanner.checks import iam


def test_wildcard_action_and_resource_in_jsonencode_policy(scan):
    ctx = scan(
        """
        resource "aws_iam_policy" "bad" {
          name = "bad"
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
        """
    )
    findings = iam.run(ctx)
    codes = {f.check_id for f in findings}
    assert codes == {"IAM001", "IAM002"}
    assert all(f.severity.name == "CRITICAL" for f in findings)


def test_wildcard_in_heredoc_json_policy(scan):
    ctx = scan(
        '''
        resource "aws_iam_role_policy" "bad" {
          name = "bad"
          role = "some-role"
          policy = <<EOF
        {
          "Version": "2012-10-17",
          "Statement": [
            {
              "Effect": "Allow",
              "Action": "*",
              "Resource": "*"
            }
          ]
        }
        EOF
        }
        '''
    )
    findings = iam.run(ctx)
    codes = {f.check_id for f in findings}
    assert "IAM001" in codes
    assert "IAM002" in codes


def test_wildcard_action_list_in_policy_document(scan):
    ctx = scan(
        """
        data "aws_iam_policy_document" "bad" {
          statement {
            effect    = "Allow"
            actions   = ["*"]
            resources = ["arn:aws:s3:::my-bucket/*"]
          }
        }
        """
    )
    findings = iam.run(ctx)
    assert {f.check_id for f in findings} == {"IAM001"}


def test_scoped_actions_and_resources_produce_no_finding(scan):
    ctx = scan(
        """
        data "aws_iam_policy_document" "good" {
          statement {
            effect    = "Allow"
            actions   = ["s3:GetObject", "s3:PutObject"]
            resources = ["arn:aws:s3:::my-bucket/*"]
          }
        }
        resource "aws_iam_policy" "good" {
          name = "good"
          policy = jsonencode({
            Version = "2012-10-17"
            Statement = [
              {
                Effect   = "Allow"
                Action   = ["s3:GetObject"]
                Resource = ["arn:aws:s3:::my-bucket/*"]
              }
            ]
          })
        }
        """
    )
    findings = iam.run(ctx)
    assert findings == []


def test_service_scoped_wildcard_is_not_flagged(scan):
    """`s3:*` is a service-scoped wildcard, not a full "*" -- out of scope for this check."""
    ctx = scan(
        """
        data "aws_iam_policy_document" "scoped" {
          statement {
            effect    = "Allow"
            actions   = ["s3:*"]
            resources = ["arn:aws:s3:::my-bucket/*"]
          }
        }
        """
    )
    findings = iam.run(ctx)
    assert findings == []
