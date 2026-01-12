from __future__ import annotations

import argparse
import json
import os
from typing import Dict, Any

from iam_fga.compiler import compile_bundle
from iam_fga.guardrails.linter import lint_bundle


def _write_json(path: str, obj: Dict[str, Any]) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(obj, f, indent=2, sort_keys=True)


def cmd_generate(args: argparse.Namespace) -> int:
    payload = {
        "role_name": args.role_name,
        "org_id": args.org_id,
        "account_id": args.account_id,
        "region": args.region,
        "project": args.project,
        "environment": args.environment,
        "owner": args.owner,
        "service": args.service,
        "actions": args.actions.split(",") if args.actions else [],
        "resources": args.resources.split(",") if args.resources else [],
        "require_mfa": not args.no_mfa,
        "allowed_principal_arns": args.allowed_principal_arns.split(",") if args.allowed_principal_arns else None,
    }
    bundle = compile_bundle(payload)
    findings = lint_bundle(bundle)

    out_dir = args.out_dir
    _write_json(os.path.join(out_dir, f"{args.role_name}.trust.json"), bundle["trust"])
    _write_json(os.path.join(out_dir, f"{args.role_name}.policy.json"), bundle["policy"])
    _write_json(os.path.join(out_dir, f"{args.role_name}.boundary.json"), bundle["boundary"])
    _write_json(os.path.join(out_dir, f"{args.role_name}.findings.json"), {"findings": findings})

    print(f"✅ Wrote bundle to: {out_dir}")
    if findings:
        print("⚠️ Findings:")
        for f in findings:
            print(f" - [{f['severity']}] {f['rule']}: {f['message']}")
    else:
        print("✅ No findings")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="iam-fga", description="IAM policy generator + linter (fine-grained access)")
    sub = p.add_subparsers(dest="cmd", required=True)

    g = sub.add_parser("generate", help="Generate trust/policy/boundary JSON and lint them")
    g.add_argument("--role-name", required=True)
    g.add_argument("--org-id", required=True)
    g.add_argument("--account-id", required=True)
    g.add_argument("--region", default="us-east-1")

    g.add_argument("--project", default="icr")
    g.add_argument("--environment", default="dev")
    g.add_argument("--owner", default="unknown")

    g.add_argument("--service", default="dynamodb")
    g.add_argument("--actions", required=True, help="Comma-separated actions, e.g. dynamodb:GetItem,dynamodb:Query")
    g.add_argument("--resources", required=True, help="Comma-separated resources, e.g. table/ICR-*")

    g.add_argument("--allowed-principal-arns", help="Optional allowlist for aws:PrincipalArn (comma-separated)")
    g.add_argument("--no-mfa", action="store_true", help="Disable MFA condition (not recommended)")
    g.add_argument("--out-dir", default="dist")

    g.set_defaults(func=cmd_generate)
    return p


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
