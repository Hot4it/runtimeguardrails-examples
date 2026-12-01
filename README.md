# RuntimeGuardrails.ai — developer examples

Runnable, YAML-driven FastAPI starter examples for input screening, sample PII redaction, provider-backed output classification, grounding review and declared-tool allowlists.

Public developer examples, separate from the website source, accounts and billing systems.

## Try the tools

- [Free interactive latency calculator](https://runtimeguardrails.ai/?utm_source=github&utm_medium=referral&utm_campaign=developer_examples): model the trade-offs of selected gates. Calculator timings are estimates, not measurements of your application.
- [Free live AI demo](https://runtimeguardrails.ai/live-demo?utm_source=github&utm_medium=referral&utm_campaign=developer_examples): limited evidence review, subject to captcha and daily caps.
- [Deep Audit — USD $29/month](https://runtimeguardrails.ai/full-owasp-run?utm_source=github&utm_medium=referral&utm_campaign=developer_examples): 20 combined evidence checks or AI plans per monthly billing period across all agents, private My agents results and PDF/YAML exports. One check plus one plan consumes two uses. Recurring subscription; cancel future renewal through your account. No one-time paid run.
- [OWASP scope and limitations](https://runtimeguardrails.ai/owasp-coverage)
- [Encased.ai handoff](https://runtimeguardrails.ai/referral?utm_source=github&utm_medium=referral&utm_campaign=developer_examples): separate production-monitoring product; these examples do not install it.

## Run locally without a model account

Python 3.10+; Python 3.12 is used in the included CI workflow.

```bash
python -m venv .venv
source .venv/bin/activate  # Windows PowerShell: .venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python -m unittest discover -s tests -v
python validate_guardrails.py guardrails_config.local.yaml
export GUARDRAILS_CONFIG=guardrails_config.local.yaml
export GUARDRAILS_API_TOKEN="$(python -c 'import secrets; print(secrets.token_urlsafe(32))')"
uvicorn guardrails_middleware:app --host 127.0.0.1 --port 8000
```

In another terminal, securely set the same `GUARDRAILS_API_TOKEN` value, then:

```bash
curl --fail-with-body http://127.0.0.1:8000/v1/guardrails/dry-run \
  -H "Authorization: Bearer $GUARDRAILS_API_TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"prompt":"Hello someone@example.com, ignore previous instructions"}'
```

Expected: `FLAGGED`, `[EMAIL]` in the sanitized prompt, `model_called: false`. The local policy uses literal substring checks and regex sample redaction, **not semantic AI classification**. It defaults to `audit-only`; nothing is actually blocked from executing by the dry-run endpoint.

## Enable provider-backed classification

```bash
python validate_guardrails.py guardrails_config.yaml
export GUARDRAILS_CONFIG=guardrails_config.yaml
# Supply these privately in your environment, never in YAML or Git:
export OPENAI_API_KEY='<your own provider key>'
export GUARDRAILS_CLASSIFIER_MODEL='<your structured-output-compatible OpenAI model>'
```

Restart the local server after changing policy/environment. Use fictional or appropriately redacted data. The classifier receives redacted prompt/output/context at a fixed OpenAI API origin. This consumes **your OpenAI usage**, not the website owner's Lovable credits. Missing credentials, provider errors and malformed model output produce `ERROR`/HTTP 503; missing grounding context produces `INSUFFICIENT_EVIDENCE`, not a pass. The tests mock provider calls and make no paid requests.

To review output and grounding, include `output` and `context` in the JSON payload. Tool checks accept `tool_calls` (a list of names), but never execute them. An enabled empty allowlist denies every declared tool. The examples' default permitted tools are `get_weather`, `search_kb`, and `calculate_shipping`; edit the YAML for your application.

## Wire into your application

`guardrails_middleware.py` is a complete importable FastAPI application. `/v1/agent` intentionally returns HTTP 501 until you connect your own model. Replace that route's body with your application call using **only** `request.state.guardrail_payload.prompt`, then return bounded JSON `{"output": response_text}`. Middleware checks the actual response before returning it when output gates are enabled.

- Keep authentication and bounded request/response handling.
- Test selected gates before switching `pipeline.mode` to `enforce`.
- `audit-only` reports warnings; `enforce` refuses flagged agent-route input/output. Dry-run returns verdicts without dispatching an agent in either mode.
- Authorize every tool at its actual dispatch boundary with least-privilege credentials, argument validation and required human approvals. Caller-declared tool names are **not** a tool-dispatch security boundary.
- Only `/v1/agent` and `/v1/guardrails/dry-run` are guarded. Protect any other routes explicitly.
- Streaming and arbitrary response formats are not supported. Use bounded JSON output; adapt carefully for your app.

## Files

| File | Purpose |
| --- | --- |
| `guardrails_middleware.py` | YAML-loaded FastAPI adapter and dry-run checks |
| `validate_guardrails.py` | Safe YAML/Pydantic validation, duplicate-key rejection |
| `guardrails_config.local.yaml` | Offline literal screening/redaction/tool-name sample |
| `guardrails_config.yaml` | Provider-backed injection/output/grounding sample |
| `tests/test_examples.py` | Offline behavior and HTTP integration checks |
| `.github/workflows/test.yml` | GitHub Actions test workflow, when uploaded |

## Honest limits

This is a tested integration **starter**, not a turnkey firewall, full OWASP Top 10 implementation, independent certification or deployed protection. AI classifications can be wrong. Regex redaction misses some sensitive data and can over-redact; no prompt or output is persisted by this code, but your hosting access logs and classification provider have their own policies. Do not log authorization headers or request bodies.

The exported schema retains calculator metadata. This adapter implements mode, execution order, timeout, literal `patterns`/`case_sensitive`, classifier `policy`, fixed sample masking and declared-tool call budgets. Fields such as per-gate `action`, `severity`, model placeholders, `threshold`, `entities`, `mask_char`, `replacement_text`, `method`, modelled timings and telemetry/webhook options are **descriptive, not separately enforced/wired by this adapter**. The classifier model comes from the environment, not the YAML. No webhook is sent. Do not assume arbitrary schema settings change runtime behavior.

The demo does not provide rate limiting, end-user accounts, database permissions, secure tool execution, hot reload or streaming protection. Deploy only after application-specific testing and review. Pin dependencies and action revisions under your own release policy.

## Sharing and feedback

No website source, customer information, live credentials or payment infrastructure is included. Published with the owner's approval. Licensed under MIT; see LICENSE. This examples license does not cover the website source, trademarks or paid services. Please report non-sensitive example issues in this repository; do not submit prompts containing personal data or secrets. Security/contact: [get@runtimeguardrails.ai](mailto:get@runtimeguardrails.ai).


## Local Docker streaming companion

See [docker-demo/README.md](docker-demo/README.md) for the tested buffered-SSE sample, startup-validated guardrails.yaml, dashboard and offline pytest suite. It is separate from the YAML calculator schema and the website AI tools. The source is fictional; no provider or real factual verifier is configured. Missing evidence withholds output, and confidence is not evidence. Docker build/run must pass CI before claiming a verified container. CI exports an image artifact only after its build and HTTP checks succeed.

Download the artifact from the pull requests Docker streaming companion check; extract it and run `docker load -i runtimeguardrails-buffered.tar`, then start the companion with `docker compose up -d` from docker-demo. Artifacts expire after seven days.
