IAM Fine-Grained Access Control Engine (Policy-as-Code) — AWS

cloud security / IAM project that demonstrates fine-grained access control using ABAC (tags), permission boundaries, and org-restricted cross-account AssumeRole patterns.  
It includes a small Flask API + CLI that compiles “human-friendly” policy intent into IAM JSON, runs guardrails checks (no wildcards, MFA conditions, org restrictions), and outputs deployable policies.

What you get
- Policy templates (ABAC + permission boundary + trust policies)
- Flask API to generate policies from inputs
- CLI to lint/validate policies (least-privilege guardrails)
- Example payloads + unit tests

Quickstart
```bash
python -m venv .venv
source .venv/bin/activate  # windows: .venv\Scripts\activate
pip install -r requirements.txt

python -m iam_fga.cli generate --role-name DevRole --org-id o-xxxxxxxxxx --account-id 111122223333 \
  --region us-east-1 --project xyz --environment dev --owner vunnath \
  --service dynamodb --actions dynamodb:GetItem,dynamodb:Query --resources table/xyz-*
```

Run API:
```bash
python app.py
curl -s http://localhost:5000/v1/policies/generate -H "Content-Type: application/json" -d @examples/request_generate_devrole.json
```

