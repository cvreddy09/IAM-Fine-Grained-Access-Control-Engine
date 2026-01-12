from __future__ import annotations

from typing import Dict, Any

from iam_fga.models import PolicyIntent, Bundle
from iam_fga.templates import trust_policy, permission_policy, boundary_policy
from iam_fga.utils import to_arn


def _normalize(payload: Dict[str, Any]) -> PolicyIntent:
    actions = payload.get("actions") or []
    if isinstance(actions, str):
        actions = [a.strip() for a in actions.split(",") if a.strip()]

    resources = payload.get("resources") or []
    if isinstance(resources, str):
        resources = [r.strip() for r in resources.split(",") if r.strip()]

    return PolicyIntent(
        role_name=payload["role_name"],
        org_id=payload["org_id"],
        account_id=payload["account_id"],
        region=payload.get("region", "us-east-1"),
        project=payload.get("project", "xyz"),
        environment=payload.get("environment", "dev"),
        owner=payload.get("owner", "unknown"),
        service=payload.get("service", "dynamodb"),
        actions=actions,
        resources=resources,
        require_mfa=bool(payload.get("require_mfa", True)),
        allowed_principal_arns=payload.get("allowed_principal_arns"),
    )


def compile_bundle(payload: Dict[str, Any]) -> Dict[str, Any]:
    """
    Compile input intent into deployable IAM JSON docs.
    Returns: {trust, policy, boundary}
    """
    intent = _normalize(payload)

    resource_arns = [to_arn(intent.service, intent.account_id, intent.region, r) for r in (intent.resources or [])]
    if not resource_arns:
        resource_arns = ["*"]

    trust = trust_policy(
        org_id=intent.org_id,
        require_mfa=intent.require_mfa,
        allowed_principal_arns=intent.allowed_principal_arns,
    )

    policy = permission_policy(
        service=intent.service,
        actions=intent.actions or [],
        resource_arns=resource_arns,
        tags={"Project": intent.project, "Environment": intent.environment, "Owner": intent.owner},
    )

    boundary = boundary_policy()

    bundle = Bundle(trust=trust, policy=policy, boundary=boundary)
    return {"trust": bundle.trust, "policy": bundle.policy, "boundary": bundle.boundary}
