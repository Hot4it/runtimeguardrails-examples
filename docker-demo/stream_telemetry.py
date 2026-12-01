"""Python 3.10+ companion: save beside downloaded buffered_sse.py.
Run: python stream_telemetry.py (fictional source; no model calls).
Optional JSON logs: configure your OWN logger/collector; none is enabled here.
Prometheus text is returned by metrics.render(), not a public HTTP endpoint.
Expose it only through your authenticated/internal monitoring boundary.
Counters are process-local and reset on restart; aggregate workers externally.
Duration includes source generation, inspection, evidence review and consumer
backpressure. It is NOT isolated guardrail overhead or a latency guarantee.
No prompts, output, IDs, policy labels, URLs, tokens or error details are logged.
"""
import asyncio
import json
import math
import threading
import time
from buffered_sse import guarded_sse, fictional_source

STATUSES = ("accepted", "evidence_rejected", "inspection_rejected", "cancelled", "incomplete", "error")
BUCKETS = (0.01, 0.1, 1.0, 5.0, 10.0, 30.0)


class StreamMetrics:
    def __init__(self):
        self._lock = threading.Lock()
        self._counts = dict.fromkeys(STATUSES, 0)
        self._buckets = [0] * len(BUCKETS)
        self._sum = 0.0

    def record(self, status, seconds):
        if status not in STATUSES or type(seconds) not in {int, float} or not math.isfinite(seconds) or seconds < 0:
            raise ValueError("Invalid bounded metric")
        with self._lock:
            self._counts[status] += 1
            self._sum += seconds
            for i, bound in enumerate(BUCKETS):
                if seconds <= bound:
                    self._buckets[i] += 1

    def snapshot(self):
        with self._lock:
            return {"outcomes": dict(self._counts), "total_duration_seconds": self._sum,
                    "total_streams": sum(self._counts.values())}

    def render(self):
        with self._lock:
            counts, buckets, total = dict(self._counts), list(self._buckets), self._sum
        count = sum(counts.values())
        lines = ["# HELP rg_stream_outcomes_total Observed stream lifecycle outcomes.",
                 "# TYPE rg_stream_outcomes_total counter"]
        for status in STATUSES:
            lines.append('rg_stream_outcomes_total{status="' + status + '"} ' + str(counts[status]))
        lines.extend(["# HELP rg_stream_duration_seconds Total observed stream lifecycle duration, not guardrail overhead.",
                      "# TYPE rg_stream_duration_seconds histogram"])
        for bound, value in zip(BUCKETS, buckets):
            lines.append('rg_stream_duration_seconds_bucket{le="' + str(bound) + '"} ' + str(value))
        lines.extend(['rg_stream_duration_seconds_bucket{le="+Inf"} ' + str(count),
                      "rg_stream_duration_seconds_sum " + str(total),
                      "rg_stream_duration_seconds_count " + str(count)])
        return "\n".join(lines) + "\n"


def json_audit_sink(logger):
    # Bind only your app-owned logger. Configure retention and collector access.
    def emit(record):
        logger.info(json.dumps(record, allow_nan=False, separators=(",", ":")))
    return emit


async def monitored_sse(source, *, metrics, audit_sink=None, clock=time.perf_counter,
                        evidence_check=None, require_evidence=False, settings=None):
    start = clock()
    outcome = "incomplete"
    terminal_outcome = None
    stream = guarded_sse(source, evidence_check=evidence_check,
                         require_evidence=require_evidence, settings=settings)
    try:
        async for chunk in stream:
            # Parse ONLY the adapter's fixed envelope, never persist content.
            # A content word such as "error" does not determine the verdict.
            if chunk == b"data: [DONE]\n\n":
                outcome = terminal_outcome or "incomplete"
            else:
                obj = json.loads(chunk.decode()[6:].strip())
                if "error" in obj:
                    terminal_outcome = "inspection_rejected"
                else:
                    reason = obj["choices"][0].get("finish_reason")
                    if reason == "content_filter":
                        terminal_outcome = "evidence_rejected"
                    elif reason == "stop":
                        terminal_outcome = "accepted"
            yield chunk  # Byte-identical guarded response, no bypass or retry.
    except asyncio.CancelledError:
        outcome = "cancelled"
        raise
    except Exception:
        outcome = "error"
        raise
    finally:
        try:
            await stream.aclose()
        except asyncio.CancelledError:
            outcome = "cancelled"
            raise
        except Exception:
            outcome = "error"
            raise
        finally:
            seconds = max(0.0, clock() - start)
            metrics.record(outcome, seconds)
            if audit_sink is not None:
                record = {"event": "stream_finished", "status": outcome,
                          "total_duration_ms": round(seconds * 1000, 3)}
                try:
                    audit_sink(record)
                except Exception:
                    # An unavailable log collector must not rerun a tool/model,
                    # leak exception text or change an inspected verdict.
                    pass


async def main():
    metrics = StreamMetrics()
    async for chunk in monitored_sse(fictional_source(), metrics=metrics):
        print(chunk.decode(), end="")
    print(metrics.render())
    # FastAPI route wiring after YOUR input/auth checks:
    # return StreamingResponse(monitored_sse(provider_source, metrics=metrics,
    #   require_evidence=True, evidence_check=authorized_evidence_checker),
    #   media_type="text/event-stream", headers={"Cache-Control":"no-store"})
    # Do not add a duration header after streaming starts: headers are sent first.
    # Calculator Hot reload / FastAPI state tabs have the separate watcher example.
    # This SSE YAML companion is startup-only; do not mix their policy schemas.


if __name__ == "__main__":
    asyncio.run(main())
