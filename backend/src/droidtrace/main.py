from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from uuid import uuid4

import structlog
from fastapi import FastAPI, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.middleware.base import RequestResponseEndpoint
from starlette.middleware.trustedhost import TrustedHostMiddleware

from droidtrace.api.errors import (
    ApiFailure,
    ErrorCode,
    ErrorDetail,
)
from droidtrace.api.v1 import (
    ai,
    analysis,
    artifacts,
    cases,
    comparison,
    dynamic_traces,
    graph,
    health,
    intel,
    internal_worker,
    operations,
    provenance,
    reports,
    retention,
    scoring,
    session,
)
from droidtrace.core.audit_context import RequestAttribution, set_attribution
from droidtrace.core.config import get_settings
from droidtrace.core.logging import get_logger, setup_logging
from droidtrace.core.reconciler import Reconciler
from droidtrace.db.session import check_db_connection, close_db
from droidtrace.queue.redis_queue import build_queue
from droidtrace.services import request_metrics
from droidtrace.services.authorization import assert_deployment_safe
from droidtrace.services.errors import (
    DestructiveOperationDenied,
    InvalidCredentialError,
    InvalidStateTransition,
    LeaseLostError,
    OperationConflictError,
    OperationNotPermittedError,
    QueueUnavailableError,
    ResourceConflictError,
    ResourceNotFoundError,
    ServiceError,
)

settings = get_settings()
logger = get_logger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    setup_logging()
    logger.info(
        "starting_application", version=settings.APP_VERSION, environment=settings.ENVIRONMENT
    )
    # A deployment that would serve case data without authentication is
    # refused here, at startup, rather than at request time: a request-time
    # refusal would mean the deployment was already serving.
    assert_deployment_safe()
    await check_db_connection()
    logger.info("database_connection_verified")

    # The dispatch queue and the reconciler are the two halves of the job
    # machinery. The queue is a transport; the reconciler is what makes the
    # system self-healing (republishing undispatched work, reclaiming
    # expired leases, applying deadlines and finalising cancellations).
    queue = build_queue(str(settings.redis_url))
    analysis.set_queue(queue)
    reconciler = Reconciler(queue)
    reconciler.start()
    app.state.queue = queue
    app.state.reconciler = reconciler

    yield

    await reconciler.stop()
    await close_db()
    logger.info("application_shutdown")


app = FastAPI(
    title=settings.APP_NAME,
    version=settings.APP_VERSION,
    description="DroidTrace — Android Security & Forensic Analysis Platform API",
    docs_url="/docs" if settings.DEBUG else None,
    redoc_url="/redoc" if settings.DEBUG else None,
    openapi_url=f"{settings.API_PREFIX}/openapi.json" if settings.DEBUG else None,
    lifespan=lifespan,
)

#: A wildcard origin with credentials would let any site on the network
#: make credentialed requests to the API. The two are not used together.
ALLOW_CREDENTIALS = "*" not in settings.CORS_ORIGINS

app.add_middleware(
    TrustedHostMiddleware,
    allowed_hosts=settings.TRUSTED_HOSTS,
)
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.CORS_ORIGINS,
    allow_credentials=ALLOW_CREDENTIALS,
    allow_methods=["GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS"],
    allow_headers=["*"],
)


@app.middleware("http")
async def add_request_id(request: Request, call_next: RequestResponseEndpoint) -> Response:
    """Give every request a correlation id, and echo it back.

    The id is the one the client sent when it sent one, and a generated
    one otherwise. It appears in the response header, in every error
    envelope and in the log, so a client can quote it and the operator
    can find the entry.
    """
    # The correlation id is echoed back and appears in the log, so it is
    # bounded: a client that sends a megabyte of "request id" must not
    # be able to put a megabyte into every log line and every response.
    request_id = (request.headers.get("X-Request-ID") or uuid4().hex)[:64]
    structlog.contextvars.bind_contextvars(request_id=request_id)
    request.state.correlation_id = request_id
    # The attribution travels with the request, so that the audit rows
    # the services write can say where the request came from.
    set_attribution(
        RequestAttribution(
            ip_address=request.client.host if request.client else None,
            user_agent=request.headers.get("User-Agent"),
        )
    )
    response: Response = await call_next(request)
    response.headers["X-Request-ID"] = request_id
    return response


@app.middleware("http")
async def record_http_metrics(request: Request, call_next: RequestResponseEndpoint) -> Response:
    """Measure what the API actually served, for the operations metrics.

    The instrumentation is bounded and honest: the recorded label is the
    route *template* (never a concrete path or case id), and the scraper's
    own endpoint is never recorded. Instrumentation follows
    ``METRICS_ENABLED``, so the overhead exists only when the scrape surface
    exists. A request that fails so hard that no response was produced is
    counted under ``5xx`` — from an operator's point of view the API
    answered with a server problem.
    """
    enabled = get_settings().METRICS_ENABLED
    request_metrics.set_enabled(enabled)
    started = request_metrics.start_request() if enabled else 0.0
    response: Response | None = None
    try:
        response = await call_next(request)
        return response
    finally:
        if enabled:
            request_metrics.record(
                request.scope.get("route"),
                request.method,
                response.status_code if response is not None else None,
                started,
            )


def _correlation_id(request: Request) -> str:
    """The correlation id of the current request."""
    return getattr(request.state, "correlation_id", "") or ""


def _envelope(
    request: Request,
    *,
    status_code: int,
    code: ErrorCode,
    message: str,
    retryable: bool = False,
    details: list[ErrorDetail] | None = None,
    headers: dict[str, str] | None = None,
    provider_code: str | None = None,
) -> JSONResponse:
    """The one shape every failing response uses.

    ``provider_code`` is present only when the failure came from an external
    dependency that has its own vocabulary (an AI provider, for example).
    ``code`` stays this API's own identifier either way.
    """
    body = {
        "code": code.value,
        "message": message,
        "detail": message,
        "correlation_id": _correlation_id(request),
        "retryable": retryable,
        "provider_code": provider_code,
        "details": [detail.model_dump(mode="json") for detail in (details or [])],
    }
    return JSONResponse(status_code=status_code, content=body, headers=headers or {})


@app.exception_handler(ApiFailure)
async def api_failure_handler(request: Request, exc: ApiFailure) -> JSONResponse:
    """A failure the API layer raised deliberately."""
    if exc.internal_detail:
        logger.warning(
            "api_failure",
            code=exc.code.value,
            internal_detail=exc.internal_detail,
            path=request.url.path,
        )
    return _envelope(
        request,
        status_code=exc.status_code,
        code=exc.code,
        message=exc.message,
        retryable=exc.retryable,
        details=exc.details,
        headers=exc.headers,
        provider_code=exc.provider_code,
    )


#: How each service-layer failure is named in the API's vocabulary.
_SERVICE_ERROR_CODES: tuple[tuple[type[ServiceError], ErrorCode, bool], ...] = (
    (ResourceNotFoundError, ErrorCode.OBJECT_NOT_FOUND, False),
    (OperationNotPermittedError, ErrorCode.FORBIDDEN, False),
    (DestructiveOperationDenied, ErrorCode.POLICY_REFUSED, False),
    (OperationConflictError, ErrorCode.CONFLICT, False),
    (ResourceConflictError, ErrorCode.CONFLICT, False),
    (InvalidStateTransition, ErrorCode.CONFLICT, False),
    (LeaseLostError, ErrorCode.CONFLICT, True),
    (QueueUnavailableError, ErrorCode.SERVICE_UNAVAILABLE, True),
    (InvalidCredentialError, ErrorCode.INVALID_CREDENTIAL, False),
)


@app.exception_handler(ServiceError)
async def service_error_handler(request: Request, exc: ServiceError) -> JSONResponse:
    """Map a service-layer failure onto its HTTP representation.

    The service layer does not depend on FastAPI, so domain failures travel
    as :class:`ServiceError` and are translated here.
    """
    code = ErrorCode.INTERNAL_ERROR
    retryable = False
    for error_type, candidate, candidate_retryable in _SERVICE_ERROR_CODES:
        if isinstance(exc, error_type):
            code = candidate
            retryable = candidate_retryable
            break
    provider_code = getattr(exc, "provider_code", None)
    if provider_code:
        # A failure carrying an external dependency's own code is named by
        # its status, not reported as an unexplained internal error: the
        # client is told which vocabulary the second code belongs to.
        code = _STATUS_CODES.get(exc.status_code, ErrorCode.INTERNAL_ERROR)
        retryable = bool(getattr(exc, "retryable", retryable))
    return _envelope(
        request,
        status_code=exc.status_code,
        code=code,
        message=exc.detail,
        retryable=retryable,
        provider_code=provider_code,
    )


#: How a bare HTTP status is named in the API's vocabulary.
_STATUS_CODES: dict[int, ErrorCode] = {
    400: ErrorCode.INVALID_PARAMETER,
    401: ErrorCode.UNAUTHENTICATED,
    403: ErrorCode.FORBIDDEN,
    404: ErrorCode.OBJECT_NOT_FOUND,
    405: ErrorCode.NOT_FOUND,
    409: ErrorCode.CONFLICT,
    413: ErrorCode.PAYLOAD_TOO_LARGE,
    422: ErrorCode.VALIDATION_ERROR,
    429: ErrorCode.RATE_LIMITED,
    502: ErrorCode.SERVICE_UNAVAILABLE,
    503: ErrorCode.SERVICE_UNAVAILABLE,
}


@app.exception_handler(StarletteHTTPException)
async def http_exception_handler(request: Request, exc: StarletteHTTPException) -> JSONResponse:
    """A bare HTTP error, brought into the same envelope.

    The routes raise ``HTTPException`` for the simple cases; the envelope
    makes them indistinguishable from the structured failures, so a client
    has one thing to parse.
    """
    message = exc.detail if isinstance(exc.detail, str) else "Request failed."
    code = _STATUS_CODES.get(exc.status_code, ErrorCode.INTERNAL_ERROR)
    retryable = exc.status_code in (429, 502, 503)
    return _envelope(
        request,
        status_code=exc.status_code,
        code=code,
        message=message,
        retryable=retryable,
        headers=dict(exc.headers or {}),
    )


@app.exception_handler(RequestValidationError)
async def validation_error_handler(request: Request, exc: RequestValidationError) -> JSONResponse:
    """A malformed request, with the offending fields named.

    The field detail is safe: it names the location and what is wrong with
    it, and echoes the rejected value only when that value is a scalar.
    A body, a path or a credential is never echoed back.
    """
    details: list[ErrorDetail] = []
    for error in exc.errors():
        location = ".".join(str(part) for part in error.get("loc", ())) or "(body)"
        value = error.get("input")
        echoed = None
        if isinstance(value, str | int | float | bool) and len(str(value)) <= 256:
            echoed = str(value)
        details.append(
            ErrorDetail(
                location=location,
                message=str(error.get("msg", "invalid value")),
                value=echoed,
            )
        )
    return _envelope(
        request,
        status_code=422,
        code=ErrorCode.VALIDATION_ERROR,
        message="The request could not be accepted: one or more fields are invalid.",
        details=details,
    )


@app.exception_handler(Exception)
async def global_exception_handler(request: Request, exc: Exception) -> JSONResponse:
    """An unexpected failure.

    The client is told that the request failed and given the correlation
    id; the exception itself goes to the log. A stack trace, a host path,
    a database message or raw tool output never reaches the client.
    """
    logger.error("unhandled_exception", exc_info=exc, path=request.url.path)
    return _envelope(
        request,
        status_code=500,
        code=ErrorCode.INTERNAL_ERROR,
        message="Internal server error.",
    )


app.include_router(health.router, prefix=settings.API_PREFIX)
app.include_router(health.probes_router)
app.include_router(cases.router, prefix=settings.API_PREFIX)
app.include_router(artifacts.router, prefix=settings.API_PREFIX)
app.include_router(provenance.router, prefix=settings.API_PREFIX)
app.include_router(retention.router, prefix=settings.API_PREFIX)
app.include_router(intel.router, prefix=settings.API_PREFIX)
app.include_router(analysis.router, prefix=settings.API_PREFIX)
app.include_router(dynamic_traces.router, prefix=settings.API_PREFIX)
app.include_router(graph.router, prefix=settings.API_PREFIX)
app.include_router(comparison.router, prefix=settings.API_PREFIX)
app.include_router(scoring.router, prefix=settings.API_PREFIX)
app.include_router(ai.router, prefix=settings.API_PREFIX)
app.include_router(reports.router, prefix=settings.API_PREFIX)
app.include_router(session.router, prefix=settings.API_PREFIX)
app.include_router(internal_worker.router, prefix=settings.API_PREFIX)
app.include_router(operations.operator_router, prefix=settings.API_PREFIX)
app.include_router(operations.router)


@app.get("/", include_in_schema=False)
async def root() -> dict[str, str]:
    return {
        "name": settings.APP_NAME,
        "version": settings.APP_VERSION,
        "status": "running",
        "docs": "/docs" if settings.DEBUG else "disabled",
    }
