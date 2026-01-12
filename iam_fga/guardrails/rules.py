from __future__ import annotations

from typing import Dict, List, Any

WILDCARD_ACTIONS = {"*", "iam:*", "sts:*"}
WILDCARD_RESOURCE = "*"

RESOURCE_STAR_ALLOWED_ACTION_PREFIXES = {
    "cloudwatch:Get", "cloudwatch:List",
    "logs:Describe", "logs:List", "logs:Get",
}


def _flatten(val: Any) -> List[str]:
    if isinstance(val, str):
        return [val]
    return list(val or [])


def rule_no_wildcard_actions(policy: Dict[str, Any]) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    for i, stmt in enumerate(policy.get("Statement", [])):
        for action in _flatten(stmt.get("Action")):
            if action in WILDCARD_ACTIONS or action.endswith(":*"):
                findings.append({
                    "rule": "no_wildcard_actions",
                    "severity": "HIGH",
                    "message": f"Wildcard action not allowed: {action}",
                    "statement_index": i,
                })
    return findings


def rule_no_resource_star(policy: Dict[str, Any]) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    for i, stmt in enumerate(policy.get("Statement", [])):
        actions = _flatten(stmt.get("Action"))
        resources = _flatten(stmt.get("Resource"))
        if WILDCARD_RESOURCE in resources:
            ok = all(any(a.startswith(p) for p in RESOURCE_STAR_ALLOWED_ACTION_PREFIXES) for a in actions)
            if not ok:
                findings.append({
                    "rule": "no_resource_star",
                    "severity": "HIGH",
                    "message": "Resource '*' detected. Scope to ARNs where possible.",
                    "statement_index": i,
                })
    return findings


def rule_trust_requires_org(trust: Dict[str, Any]) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    for i, stmt in enumerate(trust.get("Statement", [])):
        cond = stmt.get("Condition", {})
        org = (cond.get("StringEquals") or {}).get("aws:PrincipalOrgID")
        if not org:
            findings.append({
                "rule": "trust_requires_principal_org_id",
                "severity": "CRITICAL",
                "message": "Trust policy missing aws:PrincipalOrgID restriction.",
                "statement_index": i,
            })
    return findings


def rule_trust_requires_mfa(trust: Dict[str, Any]) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    for i, stmt in enumerate(trust.get("Statement", [])):
        cond = stmt.get("Condition", {})
        mfa = (cond.get("Bool") or {}).get("aws:MultiFactorAuthPresent")
        if not mfa:
            findings.append({
                "rule": "trust_requires_mfa",
                "severity": "MEDIUM",
                "message": "Consider requiring MFA for sts:AssumeRole (recommended for privileged roles).",
                "statement_index": i,
            })
    return findings


ALL_RULES = [
    ("policy", rule_no_wildcard_actions),
    ("policy", rule_no_resource_star),
    ("trust", rule_trust_requires_org),
    ("trust", rule_trust_requires_mfa),
]
