# Verification record

- Python 3.13 in the preparation environment; the included CI workflow targets Python 3.12 and has not run on GitHub yet.
- 28 offline unittest checks passed, including FastAPI HTTP requests through the middleware, authentication, 50,000-byte request limit, 8,000-character prompt limit, audit/enforce behavior, actual output inspection and declared-tool limits.
- Both full and local YAML examples passed the standalone validator.
- No real model requests, paid AI use, tools or customer data were used.
- Provider-backed classification was exercised with mock clear/error responses; real-provider classification is not verified by this package's tests.
- Exact installed dependency versions are in requirements-tested.txt. requirements.txt contains supported major-version ranges; pin and re-test before production.
- Current dependency set emits a FastAPI/httpx deprecation warning; all requests/tests pass. Revisit the supported TestClient transport when upgrading dependencies.
- Local fixes relative to the website-generated starter: mask SSNs before card-number patterns and require the card pattern to end on a digit, avoiding partial masking of adjacent sample identifiers.
- Public release: https://github.com/Hot4it/runtimeguardrails-examples. Eleven inspected files uploaded on December 1, 2026; no website source, credentials or customer data included. No redistribution license granted yet.
