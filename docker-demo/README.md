# Buffered SSE local Docker demo

Extract the ZIP into a NEW empty directory (sixteen files, including .dockerignore).
Individual hidden-file downloads may lose the leading dot; restore .dockerignore.
Requires Docker Engine + Compose v2. This is not the website source.

Run offline Python tests first (Python 3.13; test packages are NOT in the image):

    python -m venv .venv
    .venv/bin/python -m pip install -r requirements-test.txt
    .venv/bin/python -m pytest test_buffered_demo.py -v

On Windows use .venv\Scripts\python.exe instead of .venv/bin/python.
Tests cover request refusal, split-token redaction, evidence-required fallback,
non-boolean confidence rejection, invalid policy, malformed streams and tool
payload rejection. The fixture verifier is not a real factual verification engine.
No tool dispatch, phone/SSN coverage, live token filtering or overhead-header claim.

    docker compose up --build -d
    curl http://127.0.0.1:8000/health
    curl http://127.0.0.1:8000/status
    curl http://127.0.0.1:8000/metrics
    curl -N -X POST http://127.0.0.1:8000/demo/stream -H 'Content-Type: application/json' -d '{"prompt":"Hello"}'
    docker compose logs guardrails-demo
    docker compose down

Open http://127.0.0.1:8000/dashboard for live process-local observations and a
prompt form. Counts refresh every 2 seconds and reset on restart; no prompt or
response is persisted. It shows configured sample controls, not website protection.
Missing evidence verifier is explicit. No model confidence score is accepted as proof.
This local HTTP service rejects untrusted hosts and cross-origin browser requests.

guardrails.yaml is the canonical Docker policy; Compose mounts it read-only at
/app/stream_policy.yaml, the strict loader's path. For tests without Docker:

    cp guardrails.yaml stream_policy.yaml

Both copies shipped in this ZIP start identical; after editing guardrails.yaml,
copy it to stream_policy.yaml again before Python tests. Docker uses only
guardrails.yaml, never the calculator's different guardrails_config.yaml schema.
Direct release URLs:
https://runtimeguardrails.ai/downloads/runtimeguardrails-docker-demo.zip
https://runtimeguardrails.ai/downloads/guardrails.yaml

This examples package is licensed under MIT; see LICENSE. This license does
not grant rights to the RuntimeGuardrails.ai website, brand or paid service.

Valid prompts produce an evidence-required fallback because no verifier is
configured. Invalid JSON returns 400; the sample injection rule returns 403.
The health endpoint is liveness only, not protection or evidence readiness.
There is no provider, prompt storage, tool execution or paid access path.

The policy is mounted read-only and loaded once at startup. After valid edits:

    docker compose restart guardrails-demo

Invalid policy stops startup; no weaker defaults are substituted. This is NOT
the separate calculator hot-reload example. One worker avoids implying shared
process-local approval stores or metrics; distributed state needs transactions.

This binds only to loopback. Do not expose externally without authentication,
rate limits, TLS, authorized evidence sources, provider timeouts and a reviewed
deployment. Logs suppress access URLs; never put secrets in images or YAML.
Pin image digests, scan dependencies, and lock transitive versions for production.
The image was built with Buildah and its image filesystem service was run with
the published policy: injection returned 403 and missing evidence withheld the
benign answer. Docker Engine / Compose execution remains unverified here.
Download the built image from https://runtimeguardrails.ai/guardrail-status.

    docker load -i runtimeguardrails-buffered.tar

To use that loaded image rather than rebuild, add the following under the
guardrails-demo service in compose.yaml, then run docker compose up -d --no-build:

    image: runtimeguardrails-buffered:local

Keep the loopback port, read-only policy, dropped capabilities and other limits.
The image contains no provider credentials or evidence verifier. Architecture:
linux/amd64; rebuild from the ZIP for other platforms.
