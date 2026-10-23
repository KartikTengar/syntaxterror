"""Service-layer error types.

The service layer must not depend on FastAPI, so domain failures are raised as
these exceptions and translated into HTTP responses by the API routers.
"""


class ServiceError(Exception):
    """Base class for service failures that map onto an HTTP response."""

    status_code: int = 500

    def __init__(self, detail: str) -> None:
        super().__init__(detail)
        self.detail = detail


class ResourceNotFoundError(ServiceError):
    """The requested resource does not exist."""

    status_code = 404


class OperationConflictError(ServiceError):
    """The operation conflicts with the current state of the resource."""

    status_code = 400


class ResourceConflictError(ServiceError):
    """The request is valid but conflicts with the current state of the resource.

    Distinct from :class:`OperationConflictError`: a *request* problem is a
    400, while a *state* problem — claiming a task that another worker
    already holds, retrying a job that has nothing to retry — is a 409.
    """

    status_code = 409


class OperationNotPermittedError(ServiceError):
    """The caller is not permitted to perform the operation."""

    status_code = 403


class DestructiveOperationDenied(OperationNotPermittedError):  # noqa: N818 - reads as a decision, not an error type
    """A destructive operation was refused by policy.

    ``reason`` is a stable machine-readable marker so audit records and tests
    can distinguish "disabled by configuration" from "not authenticated" and
    "insufficient role".
    """

    def __init__(self, reason: str, detail: str) -> None:
        super().__init__(detail)
        self.reason = reason


class InvalidCredentialError(ServiceError):
    """A credential was presented and was not accepted.

    Distinct from a request that carried no credential at all: the caller
    tried to authenticate and failed, which is a different fact and a
    different code in the API's vocabulary.
    """

    status_code = 401


class PartialDeletionError(ServiceError):
    """A destructive operation deleted part of its target and then failed.

    The service keeps the database consistent with the artifact store: rows of
    objects whose bytes were removed are dropped, and rows of objects whose
    bytes are still present are kept.
    """

    status_code = 500

    def __init__(self, detail: str, failures: list[dict[str, str]]) -> None:
        super().__init__(detail)
        self.failures = failures


class InvalidStateTransition(ServiceError):  # noqa: N818 - reads as a decision, not an error type
    """A job or task was asked to move to a state it cannot reach.

    The state machine is explicit (see :mod:`droidtrace.services.job_state`),
    so an invalid transition is reported instead of silently overwriting the
    current state.
    """

    status_code = 409

    def __init__(self, detail: str, current: str, target: str) -> None:
        super().__init__(detail)
        self.current = current
        self.target = target


class LeaseLostError(ServiceError):
    """A worker tried to update a task it no longer owns.

    The worker lost its lease (it crashed, it stalled, or the task was taken
    over by another worker). Its update is refused so that two workers can
    never write to the same active execution state.
    """

    status_code = 409

    def __init__(self, detail: str) -> None:
        super().__init__(detail)


class QueueUnavailableError(ServiceError):
    """The dispatch queue could not be reached.

    The job itself is durably recorded; only the hand-off to the queue
    failed. The reconciler republishes it, so this is a degraded condition
    rather than a lost job.
    """

    status_code = 503
