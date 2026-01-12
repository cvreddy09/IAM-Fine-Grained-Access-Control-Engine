from iam_fga.compiler import compile_bundle
from iam_fga.guardrails.linter import lint_bundle


def test_compile_and_lint_ok():
    payload = {
        "role_name": "DevRole",
        "org_id": "o-1234567890",
        "account_id": "111122223333",
        "region": "us-east-1",
        "project": "xyz",
        "environment": "dev",
        "owner": "alice",
        "service": "dynamodb",
        "actions": ["dynamodb:GetItem", "dynamodb:Query"],
        "resources": ["table/xyz-*"],
        "require_mfa": True,
        "allowed_principal_arns": ["arn:aws:iam::*:role/parentrole"],
    }
    bundle = compile_bundle(payload)
    findings = lint_bundle(bundle)
    assert all(f["severity"] != "CRITICAL" for f in findings)


def test_linter_flags_wildcards():
    payload = {
        "role_name": "BadRole",
        "org_id": "o-1234567890",
        "account_id": "111122223333",
        "region": "us-east-1",
        "project": "xyz",
        "environment": "dev",
        "owner": "alice",
        "service": "dynamodb",
        "actions": ["dynamodb:*"],
        "resources": ["*"],
        "require_mfa": False,
    }
    bundle = compile_bundle(payload)
    findings = lint_bundle(bundle)
    assert any(f["rule"] == "no_wildcard_actions" for f in findings)
    assert any(f["rule"] == "no_resource_star" for f in findings)
