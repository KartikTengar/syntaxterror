"""The API error contract (Phase 11 Slice A).

One error shape for the whole API, so that a client can *act* on an error
rather than parse prose. The envelope is:

.. code-block:: json

    {
      "code": "case_not_found",
      "message": "Case not found.",
      "detail": "Case not found.",
      "correlation_id": "01J…",
      "retryable": false,
      "details": []
    }

The rules behind it:

* **``code`` is stable.** It is a machine-readable identifier that a
  client may branch on. It never changes meaning, and a new code is added
  rather than an existing one being redefined.
* **``message`` is safe.** It is written for a human who is allowed to see
  it, and it never contains a stack trace, a host path, a credential, a
  database error or raw tool stderr. The *detail* of a failure that only
  the operator may see goes to the log, keyed by the correlation id.
* **``correlation_id`` ties the response to the log.** The client can quote
  it and the operator can find the entry, without the client ever being
  told anything sensitive.
* **``retryable`` says whether trying again can help.** It is ``true``
  only where the same request can be repeated with a different outcome —
  a transient dependency failure, a lock timeout, a queue that is
  momentarily unreachable. It is ``false`` for a bad request, a missing
  object and a policy refusal: repeating those produces the same answer.
* **``details`` carries the field-level information** of a validation
  failure, and nothing else.

``detail`` is kept alongside the new fields because the existing frontend
reads it and because it is what FastAPI's own validation handler produces.
It carries the same safe message as ``message``; the two are not allowed
to disagree.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum

from pydantic import BaseModel, ConfigDict, Field


class ErrorCode(str, Enum):
    """The stable machine-readable identifiers of the API's errors.

    A client branches on these. They are part of the API contract: a code
    never changes meaning, and a new situation gets a new code rather
    than a re-interpretation of an old one.
    """

    #: The request was malformed: a missing field, a wrong type, an
    #: unparseable value.
    VALIDATION_ERROR = "validation_error"
    #: A body or query parameter was outside its documented range.
    INVALID_PARAMETER = "invalid_parameter"
    #: The route does not exist.
    NOT_FOUND = "not_found"
    #: The object does not exist *or* the caller may not see it. The two
    #: are deliberately indistinguishable.
    OBJECT_NOT_FOUND = "object_not_found"
    #: The object exists but the caller's role does not permit the action.
    FORBIDDEN = "forbidden"
    #: The caller presented no usable credential.
    UNAUTHENTICATED = "unauthenticated"
    #: The credential presented was not accepted.
    INVALID_CREDENTIAL = "invalid_credential"
    #: The action conflicts with the object's current state.
    CONFLICT = "conflict"
    #: The request was refused by a policy of this deployment.
    POLICY_REFUSED = "policy_refused"
    #: The request body or upload exceeded the configured limit.
    PAYLOAD_TOO_LARGE = "payload_too_large"
    #: The caller exceeded a rate limit. The request may succeed later.
    RATE_LIMITED = "rate_limited"
    #: A dependency was momentarily unavailable; the same request may
    #: succeed later.
    SERVICE_UNAVAILABLE = "service_unavailable"
    #: Something failed that the caller may not know about. The detail is
    #: in the log, keyed by the correlation id.
    INTERNAL_ERROR = "internal_error"


class ErrorDetail(BaseModel):
    """One field-level piece of a validation failure."""

    model_config = ConfigDict(extra="forbid")

    #: Where the problem is: ``body.name``, ``query.limit``, ``path.case_id``.
    location: str = Field(min_length=1, max_length=256)
    #: What is wrong with it.
    message: str = Field(min_length=1, max_length=1024)
    #: The value that was rejected, when it is safe to echo. A secret, a
    #: path or a body is never echoed.
    value: str | None = Field(default=None, max_length=256)


class ApiError(BaseModel):
    """The error envelope every failing response uses."""

    model_config = ConfigDict(extra="forbid")

    #: The stable, machine-readable identifier.
    code: ErrorCode
    #: The safe, human-readable message.
    message: str = Field(min_length=1, max_length=1024)
    #: The same safe message under FastAPI's historical key. The frontend
    #: reads this field and it must never disagree with ``message``.
    detail: str = Field(min_length=1, max_length=1024)
    #: The identifier that ties this response to the server log.
    correlation_id: str = Field(default="", max_length=64)
    #: Whether repeating the same request can change the outcome.
    retryable: bool = False
    #: The field-level detail of a validation failure.
    details: list[ErrorDetail] = Field(default_factory=list)

    def to_response(self) -> dict[str, object]:
        """The body of the response, as a plain dictionary."""
        return self.model_dump(mode="json")


@dataclass
class ApiFailure(Exception):  # noqa: N818 - reads as a failure, not an error type
    """A failure that the API turns into an :class:`ApiError`.

    The service layer raises domain errors; the API layer raises these.
    They carry the machine-readable code and the safe message, and they
    carry the *operator* detail separately, because that detail must reach
    the log and must not reach the client.
    """

    code: ErrorCode
    message: str
    status_code: int = 400
    retryable: bool = False
    details: list[ErrorDetail] = field(default_factory=list)
    #: The operator-facing detail. It is logged and never returned.
    internal_detail: str | None = None
    headers: dict[str, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        super().__init__(self.message)

    def to_error(self, correlation_id: str) -> ApiError:
        """The client-facing envelope of this failure."""
        return ApiError(
            code=self.code,
            message=self.message,
            detail=self.message,
            correlation_id=correlation_id,
            retryable=self.retryable,
            details=list(self.details),
        )


#: The error responses every operation declares.
#:
#: They are attached to the routers, so that the published contract says
#: what a caller may receive from *any* route, not only from the ones that
#: happen to raise. A client that reads the contract therefore learns the
#: error shape once and applies it everywhere.
ERROR_RESPONSES: dict[int | str, dict[str, object]] = {
    400: {"model": ApiError, "description": "The request was refused as invalid."},
    401: {"model": ApiError, "description": "The credential was missing or refused."},
    403: {"model": ApiError, "description": "The caller's role does not permit the action."},
    404: {
        "model": ApiError,
        "description": (
            "The object does not exist, or belongs to another case. The two are "
            "deliberately indistinguishable."
        ),
    },
    409: {"model": ApiError, "description": "The action conflicts with the object's state."},
    413: {"model": ApiError, "description": "The request body exceeded the limit."},
    422: {"model": ApiError, "description": "One or more fields are invalid."},
    429: {"model": ApiError, "description": "Too many requests; the limit is a policy."},
    500: {"model": ApiError, "description": "The request failed unexpectedly."},
    503: {"model": ApiError, "description": "A dependency was unavailable; the retry may work."},
}


__all__ = [
    "ERROR_RESPONSES",
    "ApiError",
    "ApiFailure",
    "ErrorCode",
    "ErrorDetail",
]
