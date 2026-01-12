from flask import Flask, request, jsonify
from iam_fga.compiler import compile_bundle
from iam_fga.guardrails.linter import lint_bundle

app = Flask(__name__)

@app.get("/health")
def health():
    return {"status": "ok"}

@app.post("/v1/policies/generate")
def generate():
    payload = request.get_json(force=True)
    bundle = compile_bundle(payload)
    findings = lint_bundle(bundle)
    return jsonify({"bundle": bundle, "findings": findings})

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)
