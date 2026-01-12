from __future__ import annotations

from dataclasses import dataclass
from typing import List, Optional, Dict


@dataclass
class PolicyIntent:
    """
    Human-friendly input model. Often derived from tickets/JIT portals.

    This is intentionally readable and minimal for a GitHub demo.
    """
    role_name: str
    org_id: str
    account_id: str
    region: str = "us-east-1"

    # ABAC tags
    project: str = "xyz"
    environment: str = "dev"
    owner: str = "unknown"

    # Permissions
    service: str = "dynamodb"
    actions: List[str] = None
    resources: List[str] = None

    # Trust guardrails
    require_mfa: bool = True
    allowed_principal_arns: Optional[List[str]] = None


@dataclass
class Bundle:
    """Output artifacts for a role."""
    trust: Dict
    policy: Dict
    boundary: Dict
