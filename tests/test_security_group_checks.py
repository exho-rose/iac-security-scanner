from iac_scanner.checks import security_group as sg


def test_ssh_open_to_world_flagged(scan):
    ctx = scan(
        """
        resource "aws_security_group" "bad" {
          name = "bad"
          ingress {
            from_port   = 22
            to_port     = 22
            protocol    = "tcp"
            cidr_blocks = ["0.0.0.0/0"]
          }
        }
        """
    )
    findings = sg.run(ctx)
    assert len(findings) == 1
    f = findings[0]
    assert f.check_id == "SG001"
    assert f.severity.name == "CRITICAL"
    assert "22" in f.description


def test_rdp_open_to_world_is_critical(scan):
    ctx = scan(
        """
        resource "aws_security_group" "bad" {
          name = "bad"
          ingress {
            from_port   = 3389
            to_port     = 3389
            protocol    = "tcp"
            cidr_blocks = ["0.0.0.0/0"]
          }
        }
        """
    )
    findings = sg.run(ctx)
    assert len(findings) == 1
    assert findings[0].severity.name == "CRITICAL"


def test_port_range_covering_sensitive_port_flagged(scan):
    ctx = scan(
        """
        resource "aws_security_group" "bad" {
          name = "bad"
          ingress {
            from_port   = 0
            to_port     = 1024
            protocol    = "tcp"
            cidr_blocks = ["0.0.0.0/0"]
          }
        }
        """
    )
    findings = sg.run(ctx)
    codes = {f.check_id for f in findings}
    assert "SG001" in codes
    ports_hit = {p for f in findings if f.check_id == "SG001" for p in (22, 21, 23, 445) if str(p) in f.description}
    assert ports_hit  # at least one sensitive port in the range was reported


def test_all_ports_open_is_sg002(scan):
    ctx = scan(
        """
        resource "aws_security_group" "bad" {
          name = "bad"
          ingress {
            from_port   = 0
            to_port     = 65535
            protocol    = "tcp"
            cidr_blocks = ["0.0.0.0/0"]
          }
        }
        """
    )
    findings = sg.run(ctx)
    assert len(findings) == 1
    assert findings[0].check_id == "SG002"
    assert findings[0].severity.name == "CRITICAL"


def test_any_protocol_all_traffic_is_sg002(scan):
    ctx = scan(
        """
        resource "aws_security_group" "bad" {
          name = "bad"
          ingress {
            from_port   = 0
            to_port     = 0
            protocol    = "-1"
            cidr_blocks = ["0.0.0.0/0"]
          }
        }
        """
    )
    findings = sg.run(ctx)
    assert len(findings) == 1
    assert findings[0].check_id == "SG002"


def test_ipv6_public_cidr_flagged(scan):
    ctx = scan(
        """
        resource "aws_security_group" "bad" {
          name = "bad"
          ingress {
            from_port        = 22
            to_port          = 22
            protocol         = "tcp"
            ipv6_cidr_blocks = ["::/0"]
          }
        }
        """
    )
    findings = sg.run(ctx)
    assert len(findings) == 1
    assert findings[0].check_id == "SG001"


def test_security_group_rule_resource_flagged(scan):
    ctx = scan(
        """
        resource "aws_security_group_rule" "bad" {
          type              = "ingress"
          from_port         = 22
          to_port            = 22
          protocol          = "tcp"
          cidr_blocks       = ["0.0.0.0/0"]
          security_group_id = "sg-123456"
        }
        """
    )
    findings = sg.run(ctx)
    assert len(findings) == 1
    assert findings[0].resource_type == "aws_security_group_rule"


def test_restricted_cidr_produces_no_finding(scan):
    ctx = scan(
        """
        resource "aws_security_group" "good" {
          name = "good"
          ingress {
            from_port   = 22
            to_port     = 22
            protocol    = "tcp"
            cidr_blocks = ["10.0.0.0/16"]
          }
        }
        """
    )
    assert sg.run(ctx) == []


def test_non_sensitive_port_open_to_world_produces_no_finding(scan):
    ctx = scan(
        """
        resource "aws_security_group" "good" {
          name = "good"
          ingress {
            from_port   = 8443
            to_port     = 8443
            protocol    = "tcp"
            cidr_blocks = ["0.0.0.0/0"]
          }
        }
        """
    )
    assert sg.run(ctx) == []
