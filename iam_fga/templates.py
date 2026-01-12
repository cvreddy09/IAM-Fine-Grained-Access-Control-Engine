from __future__ import annotations

from typing import Dict, List, Optional


def trust_policy(org_id: str, require_mfa: bool = True, allowed_principal_arns: Optional[List[str]] = None) -> Dict:
    """
    Trust policy for cross-account role assumption:
    - Restricts assume role to principals in the same AWS Organization (aws:PrincipalOrgID)
    - Optional allowlist of principal ARNs (aws:PrincipalArn)
    - Optional MFA requirement
    """
    stmt: Dict = {
        "Sid": "AllowAssumeRoleFromOrg",
        "Effect": "Allow",
        "Principal": {"AWS": "*"},
        "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"aws:PrincipalOrgID": org_id}},
    }

    if allowed_principal_arns:
        stmt["Condition"].setdefault("ArnLike", {})
        stmt["Condition"]["ArnLike"]["aws:PrincipalArn"] = allowed_principal_arns

    if require_mfa:
        stmt["Condition"].setdefault("Bool", {})
        stmt["Condition"]["Bool"]["aws:MultiFactorAuthPresent"] = "true"

    return {"Version": "2012-10-17", "Statement": [stmt]}


def permission_policy(service: str, actions: List[str], resource_arns: List[str], tags: Dict[str, str]) -> Dict:
    """
    ABAC permission policy:
    Allow actions only on resources with matching ResourceTag conditions.
    """
    tag_conditions = {
        "StringEquals": {
            "aws:ResourceTag/Project": tags["Project"],
            "aws:ResourceTag/Environment": tags["Environment"],
            "aws:ResourceTag/Owner": tags["Owner"],
        }
    }

    return {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "ABACLeastPrivilege",
                "Effect": "Allow",
                "Action": actions or [],
                "Resource": resource_arns,
                "Condition": tag_conditions,
            }
        ],
    }


def boundary_policy() -> Dict:
    """
    Permission boundary: deny common privilege escalation primitives + org/account admin.
    Then allow everything else (boundary pattern).
    """
    return {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "DenyPrivilegeEscalation",
                "Effect": "Deny",
                "Action": [
                    "iam:AttachRolePolicy",
                    "iam:PutRolePolicy",
                    "iam:CreatePolicy",
                    "iam:CreatePolicyVersion",
                    "iam:SetDefaultPolicyVersion",
                    "iam:PassRole",
                    "sts:AssumeRoleWithSAML",
                    "sts:AssumeRoleWithWebIdentity",
                ],
                "Resource": "*",
            },
            {
                "Sid": "DenyOrgAndAccountAdmin",
                "Effect": "Deny",
                "Action": ["organizations:*", "account:*"],
                "Resource": "*",
            },
            {"Sid": "AllowAllElse", "Effect": "Allow", "Action": "*", "Resource": "*"},
        ],
    }
