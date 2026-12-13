"""VulnMind AI web API (Phase 6, Day 16).

Endpoints:
    GET    /health              open; tells you the service is running
    POST   /analyze             upload a report (.json or .xml), analyze it, save it
    GET    /analyses            list saved analyses (newest first, paged)
    GET    /analyses/{id}       fetch one saved analysis
    DELETE /analyses/{id}       delete one saved analysis

Safety rules built in:
    * Every route except /health needs the X-API-Key header. If the server has
      no key configured, protected routes refuse all requests (deny by default).
    * The key and the upload size are checked BEFORE the file body is read.
    * The upload size is capped, only .json and .xml are accepted, and the
      client's file name is never used: the file is saved under a fixed name
      in a private temporary folder that is deleted afterwards.
    * Reports go through the same parsing, scope checks and validation as the
      command line (app.engines.pipeline.run_analysis).
    * Error messages never include server paths or internal details.
    * Every request is written to the audit log (logger 'vulnmind.audit').

Run it:
    uvicorn app.api.main:create_server_app --factory --host 127.0.0.1 --port 8080
"""

from __future__ import annotations

import hmac
import logging
import os
import tempfile
from pathlib import Path
from typing import Any, Awaitable, Callable

from fastapi import FastAPI, File, HTTPException, Query, Request, UploadFile
from fastapi.responses import JSONResponse, Response

from app.core.logging_config import setup_logging
from app.core.scope import DEFAULT_SCOPE_FILE, ScopeConfigError, ScopeError
from app.core.storage import ANALYSIS_ID_PATTERN, DEFAULT_DB_PATH, AnalysisStore
from app.engines.analyzer import MAX_REPORT_SIZE_BYTES, AnalyzerError
from app.engines.pipeline import run_analysis

API_VERSION = "0.1.0"
LOG_DIR = Path(__file__).resolve().parents[2] / "logs"
MIN_API_KEY_LENGTH = 16
ALLOWED_SUFFIXES = (".json", ".xml")
PUBLIC_PATHS = frozenset({"/health"})
MULTIPART_OVERHEAD_BYTES = 64 * 1024  # room for the form headers around the file
MAX_PAGE_SIZE = 100

logger = logging.getLogger(__name__)
audit = logging.getLogger("vulnmind.audit")


def _client(request: Request) -> str:
    return request.client.host if request.client else "unknown"


def create_app(
    api_key: str | None = None,
    scope_file: Path = DEFAULT_SCOPE_FILE,
    max_upload_bytes: int = MAX_REPORT_SIZE_BYTES,
    db_path: Path = DEFAULT_DB_PATH,
) -> FastAPI:
    """Build the API.

    Args:
        api_key: the secret clients must send. Defaults to the VULNMIND_API_KEY
            environment variable. If neither is set, protected routes answer 503.
        scope_file: the authorized-assets list used for Nmap and ZAP reports.
        max_upload_bytes: the largest report file accepted.
        db_path: the SQLite file that stores the analysis history.

    Raises:
        ValueError: if a key is configured but is too short to be safe.
        StorageError: if the history database cannot be opened.
    """
    key = (api_key if api_key is not None else os.environ.get("VULNMIND_API_KEY", "")).strip()
    if key and len(key) < MIN_API_KEY_LENGTH:
        raise ValueError(f"VULNMIND_API_KEY must be at least {MIN_API_KEY_LENGTH} characters long.")
    if not key:
        logger.warning("VULNMIND_API_KEY is not set: protected routes will refuse every request.")

    store = AnalysisStore(db_path)

    # The built-in interactive docs are switched off: they would be an extra open surface.
    app = FastAPI(title="VulnMind AI", version=API_VERSION, docs_url=None, redoc_url=None, openapi_url=None)

    @app.middleware("http")
    async def guard(request: Request, call_next: Callable[[Request], Awaitable[Response]]) -> Response:
        """Check the key and the declared size before any request body is read."""
        client, path = _client(request), request.url.path
        denied: Response | None = None
        if path not in PUBLIC_PATHS:
            supplied = request.headers.get("x-api-key", "")
            if not key:
                denied = JSONResponse({"detail": "API key is not configured on the server."}, status_code=503)
            elif not hmac.compare_digest(supplied.encode("utf-8"), key.encode("utf-8")):
                audit.warning("api auth failed client=%s method=%s", client, request.method)
                denied = JSONResponse(
                    {"detail": "Invalid or missing API key."},
                    status_code=401,
                    headers={"WWW-Authenticate": "ApiKey"},
                )
            elif request.method == "POST":
                declared = request.headers.get("content-length")
                if declared is None or not declared.isdigit():
                    denied = JSONResponse({"detail": "Content-Length header is required."}, status_code=411)
                elif int(declared) > max_upload_bytes + MULTIPART_OVERHEAD_BYTES:
                    audit.warning("api upload too large client=%s declared=%s", client, declared)
                    denied = JSONResponse({"detail": "Upload is too large."}, status_code=413)
        response = denied if denied is not None else await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Cache-Control"] = "no-store"
        return response

    @app.exception_handler(Exception)
    async def unexpected_error(request: Request, exc: Exception) -> JSONResponse:
        logger.exception("Unhandled error on %s", request.url.path)
        return JSONResponse({"detail": "Internal server error."}, status_code=500)

    @app.get("/health")
    def health() -> dict[str, str]:
        """Open check that the service is running."""
        return {"status": "ok", "version": API_VERSION}

    @app.post("/analyze")
    def analyze(request: Request, file: UploadFile = File(...)) -> dict[str, Any]:
        """Analyze an uploaded report (no AI involved), save it, and return it."""
        client = _client(request)
        suffix = Path(file.filename or "").suffix.lower()
        if suffix not in ALLOWED_SUFFIXES:
            raise HTTPException(415, "Only .json and .xml reports are accepted.")

        data = file.file.read(max_upload_bytes + 1)
        if len(data) > max_upload_bytes:
            audit.warning("api upload too large client=%s", client)
            raise HTTPException(413, "Upload is too large.")
        if not data:
            raise HTTPException(400, "The uploaded file is empty.")

        with tempfile.TemporaryDirectory(prefix="vulnmind_") as folder:
            saved = Path(folder) / f"upload{suffix}"  # fixed name: the client's name is never used
            saved.write_bytes(data)
            try:
                result = run_analysis(saved, scope_file)
            except ScopeConfigError:
                logger.error("Scope configuration problem while handling an upload")
                raise HTTPException(500, "Server scope configuration error.") from None
            except ScopeError as exc:
                audit.warning("api upload refused (out of scope) client=%s", client)
                raise HTTPException(403, str(exc)) from None
            except AnalyzerError as exc:
                # The Nmap and ZAP parsers keep the original scope error as the cause.
                if isinstance(exc.__cause__, ScopeError):
                    audit.warning("api upload refused (out of scope) client=%s", client)
                    raise HTTPException(403, str(exc)) from None
                audit.info("api upload rejected client=%s bytes=%d", client, len(data))
                raise HTTPException(422, str(exc)) from None

        report = result.to_dict()
        meta = store.save(report, source_type=suffix.lstrip("."))
        audit.info(
            "api analyze ok client=%s type=%s bytes=%d findings=%d id=%s",
            client,
            suffix,
            len(data),
            result.summary["total_findings"],
            meta["analysis_id"],
        )
        return {**meta, **report}

    @app.get("/analyses")
    def list_analyses(
        limit: int = Query(20, ge=1, le=MAX_PAGE_SIZE),
        offset: int = Query(0, ge=0, le=100_000),
    ) -> dict[str, Any]:
        """Summaries of saved analyses, newest first."""
        return {
            "total": store.count(),
            "limit": limit,
            "offset": offset,
            "items": store.list_analyses(limit=limit, offset=offset),
        }

    @app.get("/analyses/{analysis_id}")
    def get_analysis(analysis_id: str) -> dict[str, Any]:
        """One saved analysis, with its full result."""
        record = store.get_analysis(analysis_id) if ANALYSIS_ID_PATTERN.match(analysis_id) else None
        if record is None:
            raise HTTPException(404, "Analysis not found.")
        return record

    @app.delete("/analyses/{analysis_id}", status_code=204)
    def delete_analysis(analysis_id: str) -> Response:
        """Delete one saved analysis."""
        if not ANALYSIS_ID_PATTERN.match(analysis_id) or not store.delete_analysis(analysis_id):
            raise HTTPException(404, "Analysis not found.")
        audit.info("api analysis deleted id=%s", analysis_id)
        return Response(status_code=204)

    return app


def create_server_app(log_dir: Path = LOG_DIR, db_path: Path = DEFAULT_DB_PATH) -> FastAPI:
    """Entry point for running the server: logs (including the audit trail) go
    to logs/vulnmind.log, then the app is built from environment settings."""
    setup_logging(log_dir)
    return create_app(db_path=db_path)
