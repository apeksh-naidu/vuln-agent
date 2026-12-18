"""
API routes for the Vuln-Agent dashboard (FastAPI).
Mirrors the Flask endpoints but uses async FastAPI patterns.
"""

import json
import os
import threading
import traceback
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

from fastapi import APIRouter, BackgroundTasks, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import StreamingResponse
from pydantic import BaseModel

from .sse import sse_manager

# ── Paths ─────────────────────────────────────────────────────────────
BASE_DIR = Path(__file__).resolve().parent.parent.parent
HISTORY_FILE = BASE_DIR / "history" / "analysis_history.json"

router = APIRouter()

# Thread pool for running the synchronous LangGraph workflow
_executor = ThreadPoolExecutor(max_workers=2)

# Cancellation signal — set by /api/cancel, cleared at the start of each new run
_cancel_event = threading.Event()

# Stores raw_data from the most recent run so human-decision can replay it
_last_raw_data: list[dict] = []
_last_model_config: dict[str, str] = {}

ALLOWED_MODELS = {
    "gemini-2.5-flash-lite",
    "gemini-2.5-flash",
    "gemini-2.5-pro",
    "gemini-3-flash-preview",
    "gemini-3-pro-preview",
    "deep-research-preview-04-2026",
    "gemma-3-1b-it",
    "gemma-3-4b-it",
    "gemma-3-12b-it",
    "gemma-3-27b-it",
    "gemma-3n-e4b-it",
    "gemma-3n-e2b-it",
    "gemma-4-26b-a4b-it",
    "gemma-4-31b-it",
}
DEFAULT_ANALYSIS_MODEL = "gemini-2.5-pro"
DEFAULT_VALIDATION_MODEL = "gemini-2.5-flash-lite"


# ── Pydantic models ───────────────────────────────────────────────────

class RunRequest(BaseModel):
    vuln_data: str | list | None = None
    analysis_model: str | None = None
    validation_model: str | None = None


class DecisionRequest(BaseModel):
    decision: str = ""
    analysis_model: str | None = None
    validation_model: str | None = None


def _resolve_model_choice(model: str | None, fallback: str) -> str:
    if not model:
        return fallback
    if model not in ALLOWED_MODELS:
        raise HTTPException(
            status_code=400,
            detail=(
                f"Unsupported model '{model}'. Allowed: "
                + ", ".join(sorted(ALLOWED_MODELS))
            ),
        )
    return model


# ── History helpers ───────────────────────────────────────────────────

def _load_history() -> list[dict]:
    if HISTORY_FILE.exists():
        with open(HISTORY_FILE) as f:
            return json.load(f)
    return []


def _add_to_history(entry: dict):
    history = _load_history()
    history.insert(0, entry)
    history = history[:5]
    HISTORY_FILE.parent.mkdir(parents=True, exist_ok=True)
    with open(HISTORY_FILE, "w") as f:
        json.dump(history, f, indent=2)


# ── Routes ────────────────────────────────────────────────────────────

@router.get("/api/status")
async def api_status():
    return sse_manager.current_state


@router.post("/api/cancel")
async def api_cancel():
    """Signal the running workflow to stop at the next safe checkpoint."""
    _cancel_event.set()
    sse_manager.broadcast({
        "stage": "cancelled",
        "message": "Analysis cancelled by user.",
        "timestamp": datetime.now(timezone.utc).isoformat(),
    })
    return {"status": "cancelling"}


@router.get("/api/history")
async def api_history():
    return _load_history()


@router.get("/api/stream")
async def api_stream(request: Request):
    """SSE endpoint — one persistent connection per dashboard client."""
    q = sse_manager.add_client()

    async def generator():
        try:
            async for chunk in sse_manager.event_generator(q):
                if await request.is_disconnected():
                    break
                yield chunk
        finally:
            sse_manager.remove_client(q)

    return StreamingResponse(
        generator(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "X-Accel-Buffering": "no",
            "Connection": "keep-alive",
        },
    )


@router.post("/api/run")
async def api_run(body: RunRequest, background_tasks: BackgroundTasks):
    """Start a new analysis run in a background thread."""
    from src.sanitizer import InputSanitizer

    sanitizer = InputSanitizer()

    api_key = os.environ.get("GOOGLE_API_KEY", "")
    if not api_key:
        raise HTTPException(
            status_code=400,
            detail="GOOGLE_API_KEY not set. Add it to your .env file and restart the server.",
        )

    vuln_input = body.vuln_data
    if not vuln_input:
        raise HTTPException(status_code=400, detail="No vulnerability data provided.")

    if isinstance(vuln_input, str):
        try:
            vuln_input = json.loads(vuln_input)
        except json.JSONDecodeError as exc:
            raise HTTPException(status_code=400, detail=f"Invalid JSON: {exc}") from exc

    raw_data = vuln_input if isinstance(vuln_input, list) else [vuln_input]
    run_id = str(uuid.uuid4())

    analysis_model = _resolve_model_choice(
        body.analysis_model,
        _last_model_config.get("analysis_model", DEFAULT_ANALYSIS_MODEL),
    )
    validation_model = _resolve_model_choice(
        body.validation_model,
        _last_model_config.get("validation_model", DEFAULT_VALIDATION_MODEL),
    )

    _last_model_config.update({
        "analysis_model": analysis_model,
        "validation_model": validation_model,
    })

    # Sanitize — emit status so the pipeline shows the step
    sse_manager.broadcast({
        "stage": "sanitizing",
        "message": "Sanitizing input: checking for prompt injections and secrets...",
        "run_id": run_id,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    })

    check = sanitizer.validate_json_input(raw_data)
    if not check["valid"]:
        sse_manager.broadcast({
            "stage": "error",
            "message": f"Sanitization failed: {check['error']}",
            "run_id": run_id,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        })
        raise HTTPException(status_code=400, detail=check["error"])

    scan_stats = check.get("scan_stats", {})
    sse_manager.broadcast({
        "stage": "sanitized",
        "message": (
            f"Input clean — deep-scanned {scan_stats.get('strings_scanned', '?')} "
            "fields, no injections or secrets detected"
        ),
        "run_id": run_id,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    })

    def _run_workflow():
        global _last_raw_data
        _cancel_event.clear()
        from src.graph import VulnAgentWorkflow, WorkflowCancelledError

        try:
            wf = VulnAgentWorkflow(
                api_key=api_key,
                model=analysis_model,
                validator_model=validation_model,
                status_callback=sse_manager.broadcast,
                cancel_event=_cancel_event,
            )
            result = wf.run(raw_data)
            _last_raw_data = raw_data

            sse_manager.broadcast({
                "stage": "complete",
                "message": "Workflow complete",
                "run_id": run_id,
                "result": {
                    "normalized_data": result.get("normalized_data", []),
                    "analysis": result.get("analysis_result"),
                    "validation": result.get("validation_result"),
                    "cost_analysis": result.get("cost_analysis_result"),
                    "remediation": result.get("remediation_result"),
                    "remediation_research": result.get("remediation_research_result"),
                },
                "error": result.get("error"),
                "timestamp": datetime.now(timezone.utc).isoformat(),
            })

            _add_to_history({
                "run_id": run_id,
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "vulnerabilities_count": len(result.get("normalized_data", [])),
                "validation_status": result.get("validation_result", {}).get(
                    "validation_status", "unknown"
                ),
                "error": result.get("error"),
                "summary": result.get("analysis_result", {}).get("summary", {}),
            })

        except WorkflowCancelledError:
            pass  # /api/cancel already broadcast the "cancelled" stage
        except Exception as exc:  # pylint: disable=broad-except
            sse_manager.broadcast({
                "stage": "error",
                "message": f"Workflow error: {exc}",
                "run_id": run_id,
                "error": traceback.format_exc(),
                "timestamp": datetime.now(timezone.utc).isoformat(),
            })

    background_tasks.add_task(lambda: _executor.submit(_run_workflow))

    return {"run_id": run_id, "status": "started"}


@router.post("/api/upload")
async def api_upload(
    file: UploadFile = File(...),
    background_tasks: BackgroundTasks = BackgroundTasks(),
    analysis_model: str | None = Form(None),
    validation_model: str | None = Form(None),
):
    """Accept a CSV or Excel vulnerability export, parse it, and run the workflow."""
    from src.sanitizer import InputSanitizer
    from src.ingestion import parse_bytes

    api_key = os.environ.get("GOOGLE_API_KEY", "")
    if not api_key:
        raise HTTPException(
            status_code=400,
            detail="GOOGLE_API_KEY not set. Add it to your .env file and restart the server.",
        )

    allowed_suffixes = {".csv", ".xlsx", ".xls"}
    suffix = Path(file.filename or "").suffix.lower()
    if suffix not in allowed_suffixes:
        raise HTTPException(
            status_code=400,
            detail=f"Unsupported file type '{suffix}'. Upload a .csv or .xlsx file.",
        )

    content = await file.read()
    if len(content) > 10 * 1024 * 1024:  # 10 MB guard
        raise HTTPException(status_code=413, detail="File too large (max 10 MB).")

    try:
        raw_data = parse_bytes(content, file.filename or "upload.csv")
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Failed to parse file: {exc}") from exc

    if not raw_data:
        raise HTTPException(status_code=400, detail="No vulnerability rows found in the uploaded file.")

    sanitizer = InputSanitizer()
    run_id = str(uuid.uuid4())

    analysis_model = _resolve_model_choice(
        analysis_model,
        _last_model_config.get("analysis_model", DEFAULT_ANALYSIS_MODEL),
    )
    validation_model = _resolve_model_choice(
        validation_model,
        _last_model_config.get("validation_model", DEFAULT_VALIDATION_MODEL),
    )

    _last_model_config.update({
        "analysis_model": analysis_model,
        "validation_model": validation_model,
    })

    sse_manager.broadcast({
        "stage": "sanitizing",
        "message": f"Sanitizing {len(raw_data)} rows from '{file.filename}'…",
        "run_id": run_id,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    })

    check = sanitizer.validate_json_input(raw_data)
    if not check["valid"]:
        sse_manager.broadcast({
            "stage": "error",
            "message": f"Sanitization failed: {check['error']}",
            "run_id": run_id,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        })
        raise HTTPException(status_code=400, detail=check["error"])

    scan_stats = check.get("scan_stats", {})
    sse_manager.broadcast({
        "stage": "sanitized",
        "message": (
            f"File clean — deep-scanned {scan_stats.get('strings_scanned', '?')} "
            "fields, no injections or secrets detected"
        ),
        "run_id": run_id,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    })

    def _run_upload_workflow():
        global _last_raw_data
        _cancel_event.clear()
        from src.graph import VulnAgentWorkflow, WorkflowCancelledError

        try:
            wf = VulnAgentWorkflow(
                api_key=api_key,
                model=analysis_model,
                validator_model=validation_model,
                status_callback=sse_manager.broadcast,
                cancel_event=_cancel_event,
            )
            result = wf.run(raw_data)
            _last_raw_data = raw_data

            sse_manager.broadcast({
                "stage": "complete",
                "message": "Workflow complete",
                "run_id": run_id,
                "result": {
                    "normalized_data": result.get("normalized_data", []),
                    "analysis": result.get("analysis_result"),
                    "validation": result.get("validation_result"),
                    "cost_analysis": result.get("cost_analysis_result"),
                    "remediation": result.get("remediation_result"),
                    "remediation_research": result.get("remediation_research_result"),
                },
                "error": result.get("error"),
                "timestamp": datetime.now(timezone.utc).isoformat(),
            })

            _add_to_history({
                "run_id": run_id,
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "vulnerabilities_count": len(result.get("normalized_data", [])),
                "validation_status": result.get("validation_result", {}).get(
                    "validation_status", "unknown"
                ),
                "error": result.get("error"),
                "summary": result.get("analysis_result", {}).get("summary", {}),
            })

        except WorkflowCancelledError:
            pass  # /api/cancel already broadcast the "cancelled" stage
        except Exception as exc:  # pylint: disable=broad-except
            sse_manager.broadcast({
                "stage": "error",
                "message": f"Workflow error: {exc}",
                "run_id": run_id,
                "error": traceback.format_exc(),
                "timestamp": datetime.now(timezone.utc).isoformat(),
            })

    background_tasks.add_task(lambda: _executor.submit(_run_upload_workflow))
    return {"run_id": run_id, "status": "started", "rows_parsed": len(raw_data)}


@router.post("/api/human-decision")
async def api_human_decision(body: DecisionRequest, background_tasks: BackgroundTasks):
    """Validate and broadcast a human-in-the-loop decision."""
    from src.sanitizer import InputSanitizer

    sanitizer = InputSanitizer()
    decision_text = body.decision

    sanitized = sanitizer.sanitize_hitl_input(decision_text)
    if not sanitized["safe"]:
        raise HTTPException(status_code=400, detail=sanitized["reason"])

    # Use the LLM to classify the decision intent (proceed / reanalysis / invalid)
    decision_check = sanitizer.classify_hitl_decision(
        sanitized["cleaned_input"],
        api_key=os.environ.get("GOOGLE_API_KEY", ""),
    )

    if body.analysis_model or body.validation_model:
        analysis_model = _resolve_model_choice(
            body.analysis_model,
            _last_model_config.get("analysis_model", DEFAULT_ANALYSIS_MODEL),
        )
        validation_model = _resolve_model_choice(
            body.validation_model,
            _last_model_config.get("validation_model", DEFAULT_VALIDATION_MODEL),
        )
        _last_model_config.update({
            "analysis_model": analysis_model,
            "validation_model": validation_model,
        })

    intent = decision_check.get("intent", "invalid")

    # Invalid input — rejected by LLM classifier
    if intent == "invalid":
        return {
            "accepted": False,
            "reason": decision_check.get("message", "Unrecognized decision. Please clarify your intent."),
        }

    # Reanalysis — check if the LLM judge approved the reason
    if intent == "reanalysis":
        if decision_check.get("needs_justification"):
            return {
                "accepted": False,
                "needs_input": True,
                "message": decision_check["message"],
            }
        if not decision_check.get("approved"):
            return {
                "accepted": False,
                "reason": decision_check.get("message", "Re-analysis request denied."),
            }

    sse_manager.broadcast({
        "stage": "human_decided",
        "message": f"Human decision: {sanitized['cleaned_input'][:100]}",
        "timestamp": datetime.now(timezone.utc).isoformat(),
    })

    is_reanalysis = (intent == "reanalysis" and decision_check.get("approved"))

    if is_reanalysis:
        replay_data = _last_raw_data
        if not replay_data:
            raise HTTPException(status_code=400, detail="No previous run data to reanalyze.")

        api_key = os.environ.get("GOOGLE_API_KEY", "")
        rerun_id = str(uuid.uuid4())

        analysis_model = _last_model_config.get("analysis_model", DEFAULT_ANALYSIS_MODEL)
        validation_model = _last_model_config.get("validation_model", DEFAULT_VALIDATION_MODEL)

        def _rerun_workflow():
            _cancel_event.clear()
            from src.graph import VulnAgentWorkflow, WorkflowCancelledError
            try:
                sse_manager.broadcast({
                    "stage": "reanalyzing",
                    "message": "Re-analysis requested — rerunning full pipeline...",
                    "run_id": rerun_id,
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                })
                wf = VulnAgentWorkflow(
                    api_key=api_key,
                    model=analysis_model,
                    validator_model=validation_model,
                    status_callback=sse_manager.broadcast,
                    cancel_event=_cancel_event,
                )
                # Thread the operator's validated justification into the analysis prompts
                hitl_reason = (
                    decision_check.get("justification")
                    or decision_check.get("explanation")
                    or ""
                )
                result = wf.run(replay_data, hitl_context=hitl_reason)
                sse_manager.broadcast({
                    "stage": "complete",
                    "message": "Re-analysis complete",
                    "run_id": rerun_id,
                    "result": {
                        "normalized_data": result.get("normalized_data", []),
                        "analysis": result.get("analysis_result"),
                        "validation": result.get("validation_result"),
                        "cost_analysis": result.get("cost_analysis_result"),
                        "remediation": result.get("remediation_result"),
                        "remediation_research": result.get("remediation_research_result"),
                    },
                    "error": result.get("error"),
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                })
            except WorkflowCancelledError:
                pass  # /api/cancel already broadcast the "cancelled" stage
            except Exception as exc:  # pylint: disable=broad-except
                sse_manager.broadcast({
                    "stage": "error",
                    "message": f"Re-analysis error: {exc}",
                    "run_id": rerun_id,
                    "error": traceback.format_exc(),
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                })

        background_tasks.add_task(lambda: _executor.submit(_rerun_workflow))

    return {
        "accepted": True,
        "action": "reanalyze" if is_reanalysis else "proceed",
        "decision": sanitized["cleaned_input"],
    }
