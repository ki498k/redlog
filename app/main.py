from datetime import datetime
from json import dumps
from typing import Any, Dict, Optional

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, PlainTextResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field, ValidationError
from starlette.datastructures import UploadFile

from app.correlator import analyze_events
from app.parsers import parse_logs
from app.reporter import render_json_report, render_markdown_report
from app.models import AnalysisReport
from app.samples import (
    SAMPLE_AUTH_LOG,
    SAMPLE_FIREWALL_LOG,
    SAMPLE_MIXED_LOG,
    SAMPLE_NGINX_LOG,
)


MAX_UPLOAD_BYTES = 5 * 1024 * 1024


class AnalyzeRequest(BaseModel):
    raw_log: str
    burst_threshold: int = Field(default=5, ge=1)
    window_seconds: int = Field(default=60, ge=1)


app = FastAPI(title="RedLog")
_latest_report: Optional[AnalysisReport] = None

SAMPLES: Dict[str, str] = {
    "mixed": SAMPLE_MIXED_LOG,
    "auth": SAMPLE_AUTH_LOG,
    "nginx": SAMPLE_NGINX_LOG,
    "firewall": SAMPLE_FIREWALL_LOG,
}


@app.get("/api/health")
async def health() -> Dict[str, Any]:
    return {
        "status": "ok",
        "service": "RedLog",
        "timestamp": datetime.now().isoformat(),
    }


@app.get("/api/samples")
async def get_samples() -> Dict[str, str]:
    return SAMPLES


@app.post("/api/analyze")
async def analyze(request: Request) -> Dict[str, Any]:
    global _latest_report

    burst_threshold = 5
    window_seconds = 60
    raw_log: str
    content_type = request.headers.get("content-type", "").lower()

    if content_type.startswith("application/json"):
        try:
            payload = await request.json()
            parsed = AnalyzeRequest.model_validate(payload)
        except (ValidationError, ValueError):
            return JSONResponse(
                status_code=422,
                content={"detail": "Invalid analyze request"},
            )
        raw_log = parsed.raw_log
        burst_threshold = parsed.burst_threshold
        window_seconds = parsed.window_seconds
        if len(raw_log.encode("utf-8", errors="replace")) > MAX_UPLOAD_BYTES:
            return JSONResponse(
                status_code=413,
                content={"detail": "Raw log exceeds the 5 MB limit"},
            )
    elif content_type.startswith("multipart/form-data"):
        form = await request.form()
        try:
            burst_threshold = int(str(form.get("burst_threshold", "5")))
            window_seconds = int(str(form.get("window_seconds", "60")))
        except ValueError:
            return JSONResponse(
                status_code=422,
                content={"detail": "Threshold and window values must be integers"},
            )
        if burst_threshold < 1 or window_seconds < 1:
            return JSONResponse(
                status_code=422,
                content={"detail": "Threshold and window values must be at least 1"},
            )
        upload = form.get("file")
        if upload is None:
            return JSONResponse(
                status_code=400,
                content={"detail": "Multipart request requires a file field"},
            )
        if not isinstance(upload, UploadFile):
            return JSONResponse(
                status_code=400,
                content={"detail": "Invalid multipart file"},
            )
        data = await upload.read(MAX_UPLOAD_BYTES + 1)
        if len(data) > MAX_UPLOAD_BYTES:
            return JSONResponse(
                status_code=413,
                content={"detail": "Upload exceeds the 5 MB limit"},
            )
        raw_log = data.decode("utf-8", errors="replace")
    else:
        return JSONResponse(
            status_code=415,
            content={"detail": "Use application/json or multipart/form-data"},
        )

    events, skipped_lines = parse_logs(raw_log)
    try:
        report = analyze_events(
            events,
            total_lines=len(raw_log.splitlines()),
            skipped_lines=skipped_lines,
            burst_threshold=burst_threshold,
            window_seconds=window_seconds,
        )
    except ValueError as error:
        return JSONResponse(status_code=422, content={"detail": str(error)})
    _latest_report = report
    return report.model_dump(mode="json")


@app.get("/api/export/json")
async def export_json(lang: str = "en") -> Response:
    if _latest_report is None:
        return JSONResponse(
            status_code=404,
            content={"detail": "Analyze a log before exporting"},
        )
    rendered = render_json_report(_latest_report, lang)
    content = dumps(rendered, ensure_ascii=False)
    return Response(
        content=content,
        media_type="application/json",
        headers={
            "Content-Disposition": 'attachment; filename="redlog-report.json"'
        },
    )


@app.get("/api/export/md")
async def export_markdown(lang: str = "en") -> Response:
    if _latest_report is None:
        return JSONResponse(
            status_code=404,
            content={"detail": "Analyze a log before exporting"},
        )
    rendered = render_markdown_report(_latest_report, lang)
    return PlainTextResponse(
        rendered,
        media_type="text/markdown",
        headers={
            "Content-Disposition": 'attachment; filename="redlog-report.md"'
        },
    )


@app.get("/", include_in_schema=False)
async def root() -> Dict[str, str]:
    return {"status": "RedLog API", "health": "/api/health"}


app.mount(
    "/",
    StaticFiles(directory="app/static", html=True),
    name="static",
)
