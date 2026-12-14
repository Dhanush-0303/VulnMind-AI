"""VulnMind AI web API (Phase 6, Day 32).

Endpoints (every route except /health needs an X-API-Key header):
    GET    /health              open; tells you the service is running
    POST   /analyze             upload a report (.json or .xml), analyze it, save it
    GET    /analyses            list YOUR saved analyses (newest first, paged)
    GET    /analyses/{id}       fetch one of YOUR saved analyses
    DELETE /analyses/{id}       delete one of YOUR saved analyses
    POST   /targets             claim a domain you own; returns the token to publish
    POST   /targets/verify      check the published proof and mark the domain verified
    GET    /targets             list YOUR claimed domains and their status
    DELETE /targets/{hostname}  remove one of YOUR claims

Users and keys are managed with manage_users.py. Each user sees only their own history.

Safety rules built in:
    * Keys are checked against hashes in the database. No key, a wrong key or a
      revoked key gets a 401 before the body is read.
    * Rate limits: each user has a request budget and a smaller upload budget per
      minute. Addresses that keep sending bad keys are blocked for a minute.
      Over-limit requests get 429 with a Retry-After header.
    * The upload size is checked before the file body is read, and capped.
    * Only .json and .xml are accepted. The client's file name is never used:
      the file is saved under a fixed name in a private temporary folder.
    * Reports go through the same parsing, scope checks and validation as the
      command line (app.engines.pipeline.run_analysis).
    * Other users' analyses look exactly like missing ones (404).
    * Domains must be proven (a token file on the site) before they count as yours.
      Verification is per user and limited to a few attempts per minute.
    * Error messages never include server paths or internal details.
    * Every request is written to the audit log (logger 'vulnmind.audit').

Run it:
    uvicorn app.api.main:create_server_app --factory --host 127.0.0.1 --port 8080
"""

from __future__ import annotations

import logging
import math
import tempfile
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any, Awaitable

from fastapi import FastAPI, File, HTTPException, Query, Request, UploadFile
from fastapi.responses import FileResponse, JSONResponse, Response
from pydantic import BaseModel, Field
from starlette.concurrency import run_in_threadpool

from app.core.logging_config import setup_logging
from app.core.ownership import (
    Fetcher,
    OwnershipError,
    TargetClaim,
    TargetRegistry,
    VerificationFailedError,
    fetch_verification_file,
    verification_instructions,
)
from app.core.rate_limit import WINDOW_SECONDS, RateLimitSettings, SlidingWindowLimiter
from app.core.scope import DEFAULT_SCOPE_FILE, InvalidTargetError, ScopeConfigError, ScopeError
from app.core.storage import ANALYSIS_ID_PATTERN, DEFAULT_DB_PATH, AnalysisStore
from app.engines.analyzer import MAX_REPORT_SIZE_BYTES, AnalyzerError
from app.engines.compare import compare_analyses
from app.engines.pipeline import run_analysis
from app.reports.pdf_report import build_combined_pdf, build_pdf

API_VERSION = "0.2.0"
LOG_DIR = Path(__file__).resolve().parents[2] / "logs"
ANALYZE_PATH = "/analyze"
ALLOWED_SUFFIXES = (".json", ".xml")
PUBLIC_PATHS = frozenset({"/health", "/dashboard", "/dashboard/app.js", "/dashboard/style.css"})
WEB_DIR = Path(__file__).resolve().parents[1] / "web"
# The dashboard page may run its own script and stylesheet files, and nothing else.
DASHBOARD_CSP = (
    "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
    "img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
)
MULTIPART_OVERHEAD_BYTES = 64 * 1024  # room for the form headers around the file
MAX_PAGE_SIZE = 100
MAX_COMBINED_REPORTS = 10
VERIFY_ATTEMPTS_PER_MINUTE = 5  # verification makes an outbound request, so it is limited more tightly
# Sent with every response, including errors and /health. Browsers only honour
# Strict-Transport-Security over HTTPS, but sending it costs nothing.
SECURITY_HEADERS = {
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
    "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
    "Referrer-Policy": "no-referrer",
    "X-Frame-Options": "DENY",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
}

logger = logging.getLogger(__name__)
audit = logging.getLogger("vulnmind.audit")


def _client(request: Request) -> str:
    return request.client.host if request.client else "unknown"


def _owner(request: Request) -> int:
    """The user the middleware authenticated. Only called on protected routes."""
    return int(request.state.user_id)


def _user_name(request: Request) -> str:
    return str(getattr(request.state, "user_name", "-"))


def _too_many(wait_seconds: float, detail: str) -> JSONResponse:
    return JSONResponse(
        {"detail": detail},
        status_code=429,
        headers={"Retry-After": str(math.ceil(wait_seconds))},
    )


class TargetRequest(BaseModel):
    """Body for registering or verifying a target."""

    hostname: str = Field(min_length=1, max_length=253)


def _claim_view(claim: TargetClaim) -> dict[str, Any]:
    """What the API shows about a claim. The token is only shown while it is still needed."""
    view: dict[str, Any] = {
        "hostname": claim.hostname,
        "verified": claim.verified,
        "verified_at": claim.verified_at,
        "created_at": claim.created_at,
    }
    if not claim.verified:
        view["instructions"] = verification_instructions(claim)
    return view


def create_app(
    scope_file: Path = DEFAULT_SCOPE_FILE,
    max_upload_bytes: int = MAX_REPORT_SIZE_BYTES,
    db_path: Path = DEFAULT_DB_PATH,
    settings: RateLimitSettings = RateLimitSettings(),
    clock: Callable[[], float] = time.monotonic,
    target_fetcher: Fetcher | None = None,
) -> FastAPI:
    """Build the API.

    Args:
        scope_file: the authorized-assets list used for Nmap and ZAP reports.
        max_upload_bytes: the largest report file accepted.
        db_path: the SQLite file holding users and the analysis history.
        settings: how many requests, uploads and failed logins are allowed per minute.
        clock: time source for the rate limits (tests pass a fake one).
        target_fetcher: how ownership proofs are fetched (tests pass a fake one).

    Raises:
        StorageError: if the database cannot be opened.
    """
    store = AnalysisStore(db_path)
    requests_limiter = SlidingWindowLimiter(settings.requests_per_minute, WINDOW_SECONDS, clock)
    uploads_limiter = SlidingWindowLimiter(settings.uploads_per_minute, WINDOW_SECONDS, clock)
    failed_logins = SlidingWindowLimiter(settings.failed_logins_per_minute, WINDOW_SECONDS, clock)
    verify_limiter = SlidingWindowLimiter(VERIFY_ATTEMPTS_PER_MINUTE, WINDOW_SECONDS, clock)
    targets = TargetRegistry(
        Path(db_path).with_name("targets.db"),
        fetcher=target_fetcher or fetch_verification_file,
    )

    # The built-in interactive docs are switched off: they would be an extra open surface.
    app = FastAPI(title="VulnMind AI", version=API_VERSION, docs_url=None, redoc_url=None, openapi_url=None)

    def _rate_limit(request: Request, user_name: str) -> Response | None:
        """Apply the per-user budgets. Returns a 429 response, or None if the request may proceed."""
        wait = requests_limiter.take(user_name)
        if wait is not None:
            audit.warning("api rate limited user=%s", user_name)
            return _too_many(wait, "Too many requests. Slow down.")
        if request.method == "POST" and request.url.path == ANALYZE_PATH:
            wait = uploads_limiter.take(user_name)
            if wait is not None:
                audit.warning("api upload rate limited user=%s", user_name)
                return _too_many(wait, "Too many uploads. Slow down.")
        return None

    @app.middleware("http")
    async def guard(request: Request, call_next: Callable[[Request], Awaitable[Response]]) -> Response:
        """Block abusive addresses, authenticate the key, apply rate limits and check
        the declared size, all before any request body is read."""
        client, path = _client(request), request.url.path
        denied: Response | None = None
        if path not in PUBLIC_PATHS:
            blocked_for = failed_logins.wait_time(client)
            if blocked_for is not None:
                audit.warning("api login blocked client=%s", client)
                denied = _too_many(blocked_for, "Too many failed key attempts. Try again later.")
            else:
                supplied = request.headers.get("x-api-key", "")
                user = await run_in_threadpool(store.authenticate, supplied)
                if user is None:
                    failed_logins.add(client)
                    audit.warning("api auth failed client=%s method=%s", client, request.method)
                    denied = JSONResponse(
                        {"detail": "Invalid or missing API key."},
                        status_code=401,
                        headers={"WWW-Authenticate": "ApiKey"},
                    )
                else:
                    request.state.user_id = user.user_id
                    request.state.user_name = user.name
                    denied = _rate_limit(request, user.name)
                    if denied is None and request.method == "POST":
                        declared = request.headers.get("content-length")
                        if declared is None or not declared.isdigit():
                            denied = JSONResponse({"detail": "Content-Length header is required."}, status_code=411)
                        elif int(declared) > max_upload_bytes + MULTIPART_OVERHEAD_BYTES:
                            audit.warning(
                                "api upload too large client=%s user=%s declared=%s", client, user.name, declared
                            )
                            denied = JSONResponse({"detail": "Upload is too large."}, status_code=413)
        response = denied if denied is not None else await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Cache-Control"] = "no-store"
        for name, value in SECURITY_HEADERS.items():
            response.headers.setdefault(name, value)
        return response

    @app.exception_handler(Exception)
    async def unexpected_error(request: Request, exc: Exception) -> JSONResponse:
        logger.exception("Unhandled error on %s", request.url.path)
        return JSONResponse({"detail": "Internal server error."}, status_code=500)

    @app.get("/dashboard")
    def dashboard() -> FileResponse:
        """The dashboard page. It holds no data: the browser asks the API for everything, with the key."""
        return FileResponse(
            WEB_DIR / "dashboard.html",
            media_type="text/html; charset=utf-8",
            headers={"Content-Security-Policy": DASHBOARD_CSP},
        )

    @app.get("/dashboard/app.js")
    def dashboard_script() -> FileResponse:
        return FileResponse(WEB_DIR / "app.js", media_type="text/javascript; charset=utf-8")

    @app.get("/dashboard/style.css")
    def dashboard_style() -> FileResponse:
        return FileResponse(WEB_DIR / "style.css", media_type="text/css; charset=utf-8")

    @app.get("/health")
    def health() -> dict[str, str]:
        """Open check that the service is running."""
        return {"status": "ok", "version": API_VERSION}

    @app.post(ANALYZE_PATH)
    def analyze(request: Request, file: UploadFile = File(...)) -> dict[str, Any]:
        """Analyze an uploaded report (no AI involved), save it for this user, and return it."""
        client, owner_id, user = _client(request), _owner(request), _user_name(request)
        suffix = Path(file.filename or "").suffix.lower()
        if suffix not in ALLOWED_SUFFIXES:
            raise HTTPException(415, "Only .json and .xml reports are accepted.")

        data = file.file.read(max_upload_bytes + 1)
        if len(data) > max_upload_bytes:
            audit.warning("api upload too large client=%s user=%s", client, user)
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
                audit.warning("api upload refused (out of scope) client=%s user=%s", client, user)
                raise HTTPException(403, str(exc)) from None
            except AnalyzerError as exc:
                # The Nmap and ZAP parsers keep the original scope error as the cause.
                if isinstance(exc.__cause__, ScopeError):
                    audit.warning("api upload refused (out of scope) client=%s user=%s", client, user)
                    raise HTTPException(403, str(exc)) from None
                audit.info("api upload rejected client=%s user=%s bytes=%d", client, user, len(data))
                raise HTTPException(422, str(exc)) from None

        report = result.to_dict()
        meta = store.save(report, source_type=suffix.lstrip("."), owner_id=owner_id)
        audit.info(
            "api analyze ok client=%s user=%s type=%s bytes=%d findings=%d id=%s",
            client,
            user,
            suffix,
            len(data),
            result.summary["total_findings"],
            meta["analysis_id"],
        )
        return {**meta, **report}

    @app.get("/analyses")
    def list_analyses(
        request: Request,
        limit: int = Query(20, ge=1, le=MAX_PAGE_SIZE),
        offset: int = Query(0, ge=0, le=100_000),
    ) -> dict[str, Any]:
        """Summaries of the caller's saved analyses, newest first."""
        owner_id = _owner(request)
        return {
            "total": store.count(owner_id),
            "limit": limit,
            "offset": offset,
            "items": store.list_analyses(owner_id, limit=limit, offset=offset),
        }

    @app.get("/analyses/{analysis_id}")
    def get_analysis(analysis_id: str, request: Request) -> dict[str, Any]:
        """One of the caller's saved analyses, with its full result."""
        record = None
        if ANALYSIS_ID_PATTERN.match(analysis_id):
            record = store.get_analysis(analysis_id, _owner(request))
        if record is None:
            raise HTTPException(404, "Analysis not found.")
        return record

    @app.get("/compare")
    def compare(
        request: Request,
        baseline: str = Query(..., pattern=r"^[0-9a-f]{32}$"),
        current: str = Query(..., pattern=r"^[0-9a-f]{32}$"),
    ) -> dict[str, Any]:
        """What changed from the baseline analysis to the current one (both must be the caller's)."""
        if baseline == current:
            raise HTTPException(422, "Choose two different analyses.")
        owner_id = _owner(request)
        before = store.get_analysis(baseline, owner_id)
        after = store.get_analysis(current, owner_id)
        if before is None or after is None:
            raise HTTPException(404, "Analysis not found.")
        result = compare_analyses(before, after)
        audit.info(
            "api compare user=%s baseline=%s current=%s", _user_name(request), baseline, current
        )
        return result

    @app.get("/reports/combined.pdf")
    def combined_report(request: Request, ids: list[str] = Query(...)) -> Response:
        """One PDF covering 2 to 10 of the caller's saved analyses."""
        unique = list(dict.fromkeys(ids))  # drop repeats, keep the order chosen
        if not 2 <= len(unique) <= MAX_COMBINED_REPORTS:
            raise HTTPException(422, f"Choose between 2 and {MAX_COMBINED_REPORTS} different analyses.")
        if any(not ANALYSIS_ID_PATTERN.match(analysis_id) for analysis_id in unique):
            raise HTTPException(422, "Invalid analysis id.")
        owner_id = _owner(request)
        records = []
        for analysis_id in unique:
            record = store.get_analysis(analysis_id, owner_id)
            if record is None:
                raise HTTPException(404, "Analysis not found.")
            records.append(record)
        pdf = build_combined_pdf(records)
        audit.info("api combined report user=%s count=%d", _user_name(request), len(records))
        return Response(
            content=pdf,
            media_type="application/pdf",
            headers={"Content-Disposition": 'attachment; filename="vulnmind-combined-report.pdf"'},
        )

    @app.get("/analyses/{analysis_id}/report.pdf")
    def analysis_report(analysis_id: str, request: Request) -> Response:
        """A PDF report for one of the caller's saved analyses."""
        record = None
        if ANALYSIS_ID_PATTERN.match(analysis_id):
            record = store.get_analysis(analysis_id, _owner(request))
        if record is None:
            raise HTTPException(404, "Analysis not found.")
        pdf = build_pdf(record)
        audit.info("api report generated user=%s id=%s", _user_name(request), analysis_id)
        return Response(
            content=pdf,
            media_type="application/pdf",
            headers={"Content-Disposition": f'attachment; filename="analysis-{analysis_id}.pdf"'},
        )

    @app.delete("/analyses/{analysis_id}", status_code=204)
    def delete_analysis(analysis_id: str, request: Request) -> Response:
        """Delete one of the caller's saved analyses."""
        owner_id = _owner(request)
        if not ANALYSIS_ID_PATTERN.match(analysis_id) or not store.delete_analysis(analysis_id, owner_id):
            raise HTTPException(404, "Analysis not found.")
        audit.info("api analysis deleted user=%s id=%s", _user_name(request), analysis_id)
        return Response(status_code=204)

    @app.post("/targets", status_code=201)
    def register_target(body: TargetRequest, request: Request) -> dict[str, Any]:
        """Claim a domain you own. Returns the token to publish as proof."""
        try:
            claim = targets.register(_owner(request), body.hostname)
        except InvalidTargetError as exc:
            raise HTTPException(422, str(exc)) from None
        except OwnershipError as exc:
            raise HTTPException(409, str(exc)) from None
        return _claim_view(claim)

    @app.post("/targets/verify")
    def verify_target(body: TargetRequest, request: Request) -> dict[str, Any]:
        """Check the published proof and mark the domain as verified."""
        owner_id = _owner(request)
        wait = verify_limiter.take(_user_name(request))
        if wait is not None:
            audit.warning("api verify rate limited user=%s", _user_name(request))
            raise HTTPException(
                429,
                "Too many verification attempts. Slow down.",
                headers={"Retry-After": str(math.ceil(wait))},
            )
        try:
            claim = targets.verify(owner_id, body.hostname)
        except InvalidTargetError as exc:
            raise HTTPException(422, str(exc)) from None
        except VerificationFailedError as exc:
            raise HTTPException(422, str(exc)) from None
        except OwnershipError as exc:
            raise HTTPException(409, str(exc)) from None
        return _claim_view(claim)

    @app.get("/targets")
    def list_targets(request: Request) -> dict[str, Any]:
        """The caller's claimed domains and whether each is verified."""
        return {"items": [_claim_view(claim) for claim in targets.list_targets(_owner(request))]}

    @app.delete("/targets/{hostname}", status_code=204)
    def delete_target(hostname: str, request: Request) -> Response:
        """Remove one of the caller's claims."""
        try:
            removed = targets.remove(_owner(request), hostname)
        except InvalidTargetError:
            removed = False
        if not removed:
            raise HTTPException(404, "Target not found.")
        return Response(status_code=204)

    return app


def create_server_app(log_dir: Path = LOG_DIR, db_path: Path = DEFAULT_DB_PATH) -> FastAPI:
    """Entry point for running the server: logs (including the audit trail) go
    to logs/vulnmind.log, then the app is built with the default settings."""
    setup_logging(log_dir)
    return create_app(db_path=db_path)
