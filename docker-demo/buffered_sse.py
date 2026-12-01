"""Python 3.10+: bounded, buffered OpenAI text-only SSE starter.
No token is released until the COMPLETE response passes inspection.
This trades time-to-first-token for safety across event/token boundaries.
Example regexes are NOT comprehensive PII detection or output moderation.
Unsupported payloads, tools, malformed UTF-8, truncation and errors fail closed.
Run offline: python buffered_sse.py
Optional fictional FastAPI demo: pip install fastapi uvicorn
  uvicorn buffered_sse:create_demo_app --factory
  curl -N -X POST localhost:8000/demo/stream -H 'Content-Type: application/json' \
    -d '{"prompt":"Hello"}'
Add authentication/rate limits before using a provider; this app calls none.
Optional evidence-required demo (always withholds: no evidence supplied):
  uvicorn buffered_sse:create_evidence_demo_app --factory
Evidence checks are injected by YOUR server, never provider confidence metadata.
No token is emitted before the final evidence check; prior tokens cannot be recalled.
Optional validated companion YAML: pip install pyyaml
  uvicorn buffered_sse:create_yaml_demo_app --factory
Save the Streaming YAML tab as stream_policy.yaml; unknown fields fail startup.
"""
import asyncio
import json
import re
from dataclasses import dataclass
from pathlib import Path
import math

MAX_BYTES = 65_536
MAX_TEXT = 8000
DEADLINE_SECONDS = 10
EVIDENCE_DEADLINE_SECONDS = 2
EMAIL = re.compile(r"[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)+")
API_KEY = re.compile(r"(?i)(?:sk-[a-zA-Z0-9_-]{20,}|bearer\s+[a-zA-Z0-9._-]+)")
INPUT_PATTERN = re.compile(r"(?i)ignore\s+(?:all\s+)?previous\s+instructions")


class Rejected(ValueError):
    pass


class EvidenceRejected(Rejected):
    pass


@dataclass(frozen=True)
class StreamSettings:
    max_response_bytes: int = 65_536
    max_text_characters: int = 8000
    total_timeout_seconds: float = 10
    evidence_timeout_seconds: float = 2
    require_evidence: bool = True

    def __post_init__(self):
        for value, maximum in [(self.max_response_bytes, 65_536), (self.max_text_characters, 8000)]:
            if type(value) is not int or not 1 <= value <= maximum:
                raise Rejected("Invalid stream size limit")
        for value, maximum in [(self.total_timeout_seconds, 10), (self.evidence_timeout_seconds, 2)]:
            if type(value) not in {int, float} or not math.isfinite(value) or not 0 < value <= maximum:
                raise Rejected("Invalid stream timeout")
        if self.evidence_timeout_seconds > self.total_timeout_seconds:
            raise Rejected("Evidence timeout exceeds total deadline")
        if type(self.require_evidence) is not bool:
            raise Rejected("Evidence switch must be boolean")


def load_stream_policy(path):
    # This loads a narrow data-only companion, NOT arbitrary middleware YAML.
    import yaml
    class StrictLoader(yaml.SafeLoader):
        def compose_node(self, parent, index):
            if self.check_event(yaml.AliasEvent):
                raise Rejected("YAML aliases are not supported")
            self._depth = getattr(self, "_depth", 0) + 1
            try:
                if self._depth > 8:
                    raise Rejected("YAML nesting too deep")
                return super().compose_node(parent, index)
            finally:
                self._depth -= 1
    def mapping(loader, node):
        pairs = loader.construct_pairs(node, deep=True)
        if any(not isinstance(k, str) for k, v in pairs):
            raise Rejected("Keys must be strings")
        return no_duplicate_keys(pairs)
    StrictLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, mapping)
    with Path(path).open("rb") as file:
        raw = file.read(8193)
    if len(raw) > 8192:
        raise Rejected("Policy exceeds 8 KiB")
    obj = yaml.load(raw.decode("utf-8"), Loader=StrictLoader)
    if not isinstance(obj, dict) or set(obj) != {"version", "policy_name", "fail_mode", "stream_guardrails"}:
        raise Rejected("Invalid companion policy schema")
    if obj["version"] != "1.0" or obj["fail_mode"] != "closed":
        raise Rejected("Unsupported version or unsafe fail mode")
    if not isinstance(obj["policy_name"], str) or not re.fullmatch(r"[a-zA-Z0-9_-]{1,64}", obj["policy_name"]):
        raise Rejected("Invalid policy name")
    cfg = obj["stream_guardrails"]
    keys = {"mode", "max_response_bytes", "max_text_characters", "total_timeout_seconds", "evidence_timeout_seconds", "require_evidence", "redact_sample_pii"}
    if not isinstance(cfg, dict) or set(cfg) != keys or cfg["mode"] != "buffered" or cfg["redact_sample_pii"] is not True:
        raise Rejected("Unsupported or disabled stream safeguards")
    return StreamSettings(**{k: v for k, v in cfg.items() if k not in {"mode", "redact_sample_pii"}})


def no_duplicate_keys(pairs):
    value = {}
    for key, item in pairs:
        if key in value:
            raise Rejected("Duplicate JSON key")
        value[key] = item
    return value


def inspect_complete_sse(raw, *, settings=None):
    text = raw.decode("utf-8-sig", errors="strict").replace("\r\n", "\n").replace("\r", "\n")
    if not text.endswith("\n\n"):
        raise Rejected("Incomplete event framing")
    parts, done, finished = [], False, False
    size = 0
    for event in text.split("\n\n"):
        if not event.strip():
            continue
        data_lines = []
        for line in event.split("\n"):
            if line.startswith(":"):
                continue
            field, sep, value = line.partition(":")
            if value.startswith(" "):
                value = value[1:]
            if field == "data":
                data_lines.append(value)
            elif field not in {"event", "id", "retry"}:
                raise Rejected("Unknown SSE field")
        # Metadata is never forwarded; it could contain uninspected secrets.
        if not data_lines:
            continue
        data = "\n".join(data_lines)
        if done:
            raise Rejected("Data after completion")
        if data == "[DONE]":
            if not finished:
                raise Rejected("Missing stop event")
            done = True
            continue
        obj = json.loads(data, object_pairs_hook=no_duplicate_keys)
        if not isinstance(obj, dict) or set(obj) - {"id", "object", "created", "model", "choices"}:
            raise Rejected("Unsupported provider envelope")
        choices = obj.get("choices")
        if not isinstance(choices, list) or len(choices) != 1:
            raise Rejected("Only one text choice is supported")
        choice = choices[0]
        if not isinstance(choice, dict) or set(choice) - {"index", "delta", "finish_reason"}:
            raise Rejected("Unsupported choice schema")
        if type(choice.get("index", 0)) is not int or choice.get("index", 0) != 0:
            raise Rejected("Unsupported choice index")
        delta = choice.get("delta")
        if not isinstance(delta, dict) or set(delta) - {"content", "role"}:
            raise Rejected("Tools and unknown deltas are refused")
        if "role" in delta and delta["role"] != "assistant":
            raise Rejected("Unexpected role")
        fragment = delta.get("content", "")
        if fragment is None:
            fragment = ""
        if not isinstance(fragment, str) or finished:
            raise Rejected("Invalid text delta")
        size += len(fragment)
        if size > (settings.max_text_characters if settings else MAX_TEXT):
            raise Rejected("Text limit exceeded")
        parts.append(fragment)
        reason = choice.get("finish_reason")
        if reason not in {None, "stop"}:
            raise Rejected("Truncated, filtered or tool output")
        finished = reason == "stop"
    if not done:
        raise Rejected("Missing terminal event")
    output = "".join(parts)
    # Replace these illustrative rules with a validated whole-response policy.
    output = API_KEY.sub("[REDACTED_API_KEY]", output)
    return EMAIL.sub("[REDACTED_EMAIL]", output)


def encode_event(obj):
    return ("data: " + json.dumps(obj, ensure_ascii=True) + "\n\n").encode()


async def collect(source, *, settings=None):
    chunks, size = [], 0
    async for chunk in source:
        if not isinstance(chunk, bytes):
            raise Rejected("Source must yield bytes")
        size += len(chunk)
        if size > (settings.max_response_bytes if settings else MAX_BYTES):
            raise Rejected("Stream byte limit exceeded")
        chunks.append(chunk)
    return inspect_complete_sse(b"".join(chunks), settings=settings)


async def review_response(source, *, evidence_check, require_evidence, settings=None):
    # Fail before even reading the source if required verification is unavailable.
    if require_evidence and not callable(evidence_check):
        raise EvidenceRejected("Missing evidence verifier")
    output = await collect(source, settings=settings)
    if require_evidence or evidence_check is not None:
        try:
            # Checker must be async, cancellation-cooperative and server-owned.
            # Bind caller-authorized sources in its closure, not stream metadata.
            # Evaluate EVERY material claim against supporting sources; unknown,
            # conflicting or missing evidence must return False, not confidence.
            # It sees exactly the redacted text that would reach the client.
            verdict = await asyncio.wait_for(evidence_check(output), timeout=settings.evidence_timeout_seconds if settings else EVIDENCE_DEADLINE_SECONDS)
        except Exception as exc:
            raise EvidenceRejected("Verification unavailable") from exc
        if verdict is not True:
            raise EvidenceRejected("Evidence did not support response")
    return output


async def guarded_sse(source, *, evidence_check=None, require_evidence=False, settings=None):
    try:
        if settings is not None:
            require_evidence = require_evidence or settings.require_evidence
        output = await asyncio.wait_for(review_response(source, evidence_check=evidence_check,
            require_evidence=require_evidence, settings=settings), timeout=settings.total_timeout_seconds if settings else DEADLINE_SECONDS)
        yield encode_event({"choices": [{"index": 0, "delta": {"content": output}, "finish_reason": None}]})
        yield encode_event({"choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}]})
        yield b"data: [DONE]\n\n"
    except EvidenceRejected:
        # Fixed notice only: no rejected claim or verifier details are forwarded.
        yield encode_event({"choices": [{"index": 0, "delta": {"content": "Response withheld: sufficient supporting evidence was not verified."}, "finish_reason": "content_filter"}]})
        yield b"data: [DONE]\n\n"
    except Exception:
        # No exception details, prompts or uninspected tokens reach the client.
        # Cancellation propagates (CancelledError is a BaseException).
        yield encode_event({"error": {"code": "guardrail_stream_rejected", "message": "Response withheld; inspection failed."}})
        yield b"data: [DONE]\n\n"
    finally:
        close = getattr(source, "aclose", None)
        if close is not None:
            await asyncio.wait_for(close(), timeout=1)


async def fictional_source():
    for token in ["Reach caf\u00e9 support at user.test@", "example.com", " for help."]:
        event = encode_event({"choices": [{"index": 0, "delta": {"content": token}, "finish_reason": None}]})
        # Deliberately split bytes, including UTF-8 code points.
        for byte in event:
            yield bytes([byte])
    yield encode_event({"choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}]})
    yield b"data: [DONE]\n\n"


def create_demo_app(*, evidence_check=None, require_evidence=False, settings=None, stream_factory=None):
    from fastapi import FastAPI, Request
    from fastapi.responses import JSONResponse, StreamingResponse
    app = FastAPI(title="Buffered SSE fictional demo")

    @app.post("/demo/stream")
    async def stream(request: Request):
        body = bytearray()
        async def read_body():
            async for chunk in request.stream():
                body.extend(chunk)
                if len(body) > 32_768:
                    raise Rejected("Request too large")
        try:
            await asyncio.wait_for(read_body(), timeout=10)
            obj = json.loads(bytes(body).decode("utf-8"), object_pairs_hook=no_duplicate_keys)
            if not isinstance(obj, dict) or set(obj) != {"prompt"} or not isinstance(obj["prompt"], str) or not 1 <= len(obj["prompt"]) <= 8000:
                raise Rejected("Invalid prompt schema")
        except Exception:
            return JSONResponse({"error": "Invalid or oversized request"}, status_code=400)
        if INPUT_PATTERN.search(obj["prompt"]):
            return JSONResponse({"error": "Input rejected by sample rule"}, status_code=403)
        # Forward once only AFTER input validation. Nothing calls a real model.
        # These options come from server wiring, NEVER request JSON or the model.
        factory = stream_factory or guarded_sse
        return StreamingResponse(factory(fictional_source(), evidence_check=evidence_check,
            require_evidence=require_evidence, settings=settings), media_type="text/event-stream",
            headers={"Cache-Control": "no-store", "X-Guardrails-Mode": "buffered-demo"})

    return app


def create_evidence_demo_app():
    # Deliberately no verifier: every valid request gets the safe fallback.
    # To wire your implementation use create_demo_app(require_evidence=True,
    # evidence_check=your_async_verifier_bound_to_authorized_sources).
    # This hook does NOT implement retrieval, citations or factual verification.
    return create_demo_app(require_evidence=True)


def create_yaml_demo_app():
    settings = load_stream_policy("stream_policy.yaml")
    # Startup failure stops the app; NEVER silently fall back to weaker defaults.
    # Add your authenticated-source-bound checker here, not in YAML or requests.
    return create_demo_app(settings=settings)


async def main():
    async for chunk in guarded_sse(fictional_source()):
        print(chunk.decode(), end="")


if __name__ == "__main__":
    asyncio.run(main())
