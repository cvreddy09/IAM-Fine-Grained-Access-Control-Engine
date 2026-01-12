from __future__ import annotations

from typing import Dict, Any, List
from iam_fga.guardrails.rules import ALL_RULES


def lint_bundle(bundle: Dict[str, Any]) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    for target, rule in ALL_RULES:
        findings.extend(rule(bundle[target]))
    return findings
