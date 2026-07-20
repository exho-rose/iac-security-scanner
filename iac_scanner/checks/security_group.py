"""Security group checks.

- SG001: ingress rule opens a specific sensitive port (or a range that
  includes one) to 0.0.0.0/0 or ::/0.
- SG002: ingress rule opens ALL ports (0-65535, or protocol "-1") to
  0.0.0.0/0 or ::/0 -- strictly worse than SG001, called out separately.

Handles three ways ingress rules show up in Terraform:
  * `ingress { ... }` blocks nested directly in aws_security_group
  * standalone `aws_security_group_rule` resources (type = "ingress")
  * standalone `aws_vpc_security_group_ingress_rule` resources (the newer,
    provider v5+ split-resource style using ip_protocol/cidr_ipv4)
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional

from iac_scanner.parser import ResourceBlock, ScanContext
from iac_scanner.report import Finding, Severity

SENSITIVE_PORTS: Dict[int, str] = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    445: "SMB",
    1433: "MSSQL",
    3306: "MySQL/MariaDB",
    3389: "RDP",
    5432: "PostgreSQL",
    6379: "Redis",
    9200: "Elasticsearch",
    27017: "MongoDB",
}

PUBLIC_CIDRS = {"0.0.0.0/0"}
PUBLIC_IPV6_CIDRS = {"::/0"}


def _to_int(value: Any) -> Optional[int]:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _is_public(cidrs: List[str], cidrs_v6: List[str]) -> bool:
    return any(c in PUBLIC_CIDRS for c in cidrs) or any(c in PUBLIC_IPV6_CIDRS for c in cidrs_v6)


def _matched_ports(from_port: Optional[int], to_port: Optional[int]) -> List[int]:
    if from_port is None or to_port is None or from_port > to_port:
        return []
    return [p for p in SENSITIVE_PORTS if from_port <= p <= to_port]


def _is_all_ports(from_port: Optional[int], to_port: Optional[int], protocol: Optional[str]) -> bool:
    if protocol in ("-1", -1):
        return True
    if from_port is None or to_port is None:
        return False
    return from_port <= 0 and to_port >= 65535


def _finding_for_rule(
    resource_type: str,
    block: ResourceBlock,
    ctx: ScanContext,
    line: int,
    from_port: Optional[int],
    to_port: Optional[int],
    protocol: Optional[str],
    cidrs: List[str],
    cidrs_v6: List[str],
) -> List[Finding]:
    if not _is_public(cidrs, cidrs_v6):
        return []

    findings: List[Finding] = []
    port_desc = f"{from_port}-{to_port}" if from_port != to_port else str(from_port)

    if _is_all_ports(from_port, to_port, protocol):
        findings.append(
            Finding(
                check_id="SG002",
                title="Security group allows all ports from the internet",
                severity=Severity.CRITICAL,
                resource_type=resource_type,
                resource_name=block.resource_name,
                file_path=ctx.file_path,
                line=line,
                description=(
                    f"{block.address} allows ingress on all ports "
                    f"({port_desc}, protocol={protocol!r}) from 0.0.0.0/0 or ::/0."
                ),
                remediation="Restrict to specific ports and a scoped CIDR range or security group.",
            )
        )
        return findings

    for port in sorted(_matched_ports(from_port, to_port)):
        findings.append(
            Finding(
                check_id="SG001",
                title="Security group allows public ingress on a sensitive port",
                severity=Severity.CRITICAL if port in (22, 3389) else Severity.HIGH,
                resource_type=resource_type,
                resource_name=block.resource_name,
                file_path=ctx.file_path,
                line=line,
                description=(
                    f"{block.address} allows ingress on port {port} ({SENSITIVE_PORTS[port]}) "
                    f"from 0.0.0.0/0 or ::/0 (rule range: {port_desc})."
                ),
                remediation=(
                    f"Restrict port {port} to a specific, known CIDR range, "
                    "or front it with a bastion/VPN."
                ),
            )
        )
    return findings


def _check_inline_ingress(block: ResourceBlock, ctx: ScanContext) -> List[Finding]:
    findings: List[Finding] = []
    for rule in block.blocks("ingress"):
        from_port = _to_int(rule.get("from_port"))
        to_port = _to_int(rule.get("to_port"))
        protocol = rule.get("protocol")
        cidrs = rule.get("cidr_blocks") or []
        cidrs_v6 = rule.get("ipv6_cidr_blocks") or []
        if not isinstance(cidrs, list):
            cidrs = [cidrs]
        if not isinstance(cidrs_v6, list):
            cidrs_v6 = [cidrs_v6]
        findings.extend(
            _finding_for_rule(
                "aws_security_group", block, ctx, block.line, from_port, to_port, protocol, cidrs, cidrs_v6
            )
        )
    return findings


def _check_security_group_rule(block: ResourceBlock, ctx: ScanContext) -> List[Finding]:
    rule_type = block.attr("type")
    if rule_type != "ingress":
        return []
    from_port = _to_int(block.attr("from_port"))
    to_port = _to_int(block.attr("to_port"))
    protocol = block.attr("protocol")
    cidrs = block.attr("cidr_blocks") or []
    cidrs_v6 = block.attr("ipv6_cidr_blocks") or []
    if not isinstance(cidrs, list):
        cidrs = [cidrs]
    if not isinstance(cidrs_v6, list):
        cidrs_v6 = [cidrs_v6]
    return _finding_for_rule(
        "aws_security_group_rule", block, ctx, block.line, from_port, to_port, protocol, cidrs, cidrs_v6
    )


def _check_vpc_ingress_rule(block: ResourceBlock, ctx: ScanContext) -> List[Finding]:
    from_port = _to_int(block.attr("from_port"))
    to_port = _to_int(block.attr("to_port"))
    protocol = block.attr("ip_protocol")
    cidr = block.attr("cidr_ipv4")
    cidr_v6 = block.attr("cidr_ipv6")
    cidrs = [cidr] if cidr else []
    cidrs_v6 = [cidr_v6] if cidr_v6 else []
    return _finding_for_rule(
        "aws_vpc_security_group_ingress_rule",
        block,
        ctx,
        block.line,
        from_port,
        to_port,
        protocol,
        cidrs,
        cidrs_v6,
    )


def run(ctx: ScanContext) -> List[Finding]:
    findings: List[Finding] = []

    for block in ctx.resources_of_type("aws_security_group"):
        findings.extend(_check_inline_ingress(block, ctx))

    for block in ctx.resources_of_type("aws_security_group_rule"):
        findings.extend(_check_security_group_rule(block, ctx))

    for block in ctx.resources_of_type("aws_vpc_security_group_ingress_rule"):
        findings.extend(_check_vpc_ingress_rule(block, ctx))

    return findings
