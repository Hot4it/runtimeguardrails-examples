"""Local-only fictional buffered stream with real process-local observations.
No provider, evidence verifier, website protection or confidence scoring.
"""
from pathlib import Path
import threading
from fastapi.responses import JSONResponse, HTMLResponse, Response
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from buffered_sse import create_demo_app, load_stream_policy
from stream_telemetry import StreamMetrics, monitored_sse

settings = load_stream_policy("stream_policy.yaml")
metrics = StreamMetrics()
lock = threading.Lock()
input_counts = {"blocked": 0, "invalid": 0}

def stream_factory(source, **options):
    return monitored_sse(source, metrics=metrics, **options)

app = create_demo_app(settings=settings, stream_factory=stream_factory)
app.add_middleware(TrustedHostMiddleware, allowed_hosts=["localhost", "127.0.0.1"])

@app.middleware("http")
async def observe_request(request, call_next):
    origin = request.headers.get("origin")
    if origin and origin != str(request.base_url).rstrip("/"):
        return JSONResponse({"error": "Cross-origin requests refused"}, status_code=403)
    response = await call_next(request)
    response.headers["Cache-Control"] = "no-store"
    response.headers["X-Content-Type-Options"] = "nosniff"
    if request.method == "POST" and request.url.path == "/demo/stream":
        with lock:
            if response.status_code == 403:
                input_counts["blocked"] += 1
            elif response.status_code == 400:
                input_counts["invalid"] += 1
    return response

@app.get("/health")
async def health():
    return {"status": "alive", "evidence_verifier": "not_configured", "demo_only": True}

@app.get("/status")
async def status():
    return {"source": "fictional_local", "policy_load": "startup_only",
        "input_filter": "fixed_sample_regex", "pii_redaction": "sample_email_api_key",
        "stream_mode": "buffered", "evidence_required": settings.require_evidence,
        "evidence_verifier": "not_configured", "confidence_threshold": "not_used_as_evidence",
        "max_response_bytes": settings.max_response_bytes,
        "max_text_characters": settings.max_text_characters,
        "total_timeout_seconds": settings.total_timeout_seconds,
        "evidence_timeout_seconds": settings.evidence_timeout_seconds,
        "website_protection": False}

@app.get("/metrics")
async def observed_metrics():
    with lock:
        inputs = dict(input_counts)
    return {"scope": "this_process_since_start", "inputs": inputs, "streams": metrics.snapshot()}

@app.get("/dashboard")
async def dashboard():
    return HTMLResponse(Path("dashboard.html").read_text(), headers={
        "Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'"})

@app.get("/dashboard.js")
async def dashboard_js():
    return Response(Path("dashboard.js").read_text(), media_type="application/javascript")

@app.get("/dashboard.css")
async def dashboard_css():
    return Response(Path("dashboard.css").read_text(), media_type="text/css")
