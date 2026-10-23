"""The authorization policy layer (Phase 11).

This module is the **single place** where the answer to "may this caller
act on this object?" is decided. It exists because a random, unguessable
UUID is not an authorization decision: the identifiers are handed out to
clients, they appear in URLs, they end up in logs and in screenshots, and
a UUID that leaks is a UUID that works.

The model is deliberately small, because a small model can be enforced
everywhere:

* **A case has an owner.** The principal that created it is recorded on
  the row. The owner may read and act on the case; nobody else may,
  except an admin.
* **An admin may reach every case.** The admin role is the escape hatch
  for an operator: a case that nobody owns any more, a case that has to
  be handed over, an investigation that has to be taken over.
* **A role narrows what a principal may *do*.** A viewer reads; an
  analyst reads and acts; an automation principal acts on the machine
  interface. A principal never gets more than its role allows, and a
  principal with no role at all gets nothing.
* **A record of another case is not found, not forbidden.** The two are
  deliberately indistinguishable, so a caller cannot use the API to
  discover which case ids exist.

The decisions are made in the service layer, not only in the routes: a
route that forgets the check is a hole, and a service that forgets it is a
hole that a future caller can walk through. The route dependency
:func:`require_case_access` and the service helpers
:func:`authorize_case` and :func:`authorize_case_write` are two faces of
the same policy, and the tests exercise both.

The local development mode is ADR-006's "local mode": a single implicit
user with no credential. It owns everything it creates, so the local
workflow is unchanged — and it is refused outright on a deployment that
claims to be production (see :func:`assert_deployment_safe`).
"""

from __future__ import annotations

import enum
import secrets
from dataclasses import dataclass
from typing import Annotated, Any
from uuid import UUID

from fastapi import Depends, HTTPException, Security, status
from fastapi.security import APIKeyHeader
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from droidtrace.core.config import get_settings
from droidtrace.core.logging import get_logger
from droidtrace.db.models import AnalysisRun, Case, EngineRun
from droidtrace.db.session import get_db
from droidtrace.services.errors import (
    DestructiveOperationDenied,
    InvalidCredentialError,
    OperationNotPermittedError,
    ResourceNotFoundError,
    ServiceError,
)

logger = get_logger(__name__)

API_KEY_HEADER = "X-API-Key"

#: The environments in which the *local* convenience mode applies.
#:
#: The list is an allow-list on purpose: an environment name that is not
#: on it is treated as a **hosted** deployment. A deployment that called
#: itself "prod" and configured no credential would otherwise start and
#: serve every case to any anonymous caller, and the mistake would be a
#: spelling.
LOCAL_ENVIRONMENTS = frozenset({"development", "local", "test"})


def is_local_environment(environment: str | None = None) -> bool:
    """Whether this deployment is a local workstation.

    The comparison is case-insensitive and whitespace-tolerant, because
    ``Production`` and ``production`` are the same deployment.
    """
    value = environment if environment is not None else get_settings().ENVIRONMENT
    return value.strip().lower() in LOCAL_ENVIRONMENTS


class Role(str, enum.Enum):
    """Roles from ADR-006 section 3."""

    ADMIN = "admin"
    ANALYST = "analyst"
    VIEWER = "viewer"
    AUTOMATION = "automation"


class Action(str, enum.Enum):
    """What a caller wants to do.

    The actions are the vocabulary of the policy. A route asks for one of
    them, and the policy decides.
    """

    #: Read the case and everything under it.
    READ = "read"
    #: Change the case or something under it.
    WRITE = "write"
    #: Add something to the case: an artifact, an analysis, a comparison.
    CREATE = "create"
    #: Remove something from the case.
    DELETE = "delete"
    #: Archive the case: it stops being listed, its evidence stays, and the
    #: owner can bring it back. Archiving is not destroying evidence, and
    #: it is not a deletion.
    ARCHIVE = "archive"
    #: Take the case out of the deployment: a permanent deletion, a backup.
    EXPORT = "export"


#: What each role may do. A role is a *capability set*, not a rank: an
#: automation principal may act on the machine interface and nothing else,
#: and no role inherits from another.
ROLE_ACTIONS: dict[Role, frozenset[Action]] = {
    Role.ADMIN: frozenset(Action),
    Role.ANALYST: frozenset(
        {Action.READ, Action.WRITE, Action.CREATE, Action.EXPORT, Action.ARCHIVE}
    ),
    Role.VIEWER: frozenset({Action.READ}),
    Role.AUTOMATION: frozenset({Action.READ, Action.CREATE}),
}

#: The roles a key gets when ``API_KEY_ROLES`` does not name it.
#:
#: It is *not* administrator. A key that is not named has the rights of an
#: analyst over the cases it owns — nothing more — and an administrator
#: is granted by naming the key. Forgetting an entry must not hand a key
#: the whole deployment.
DEFAULT_API_KEY_ROLES = frozenset({Role.ANALYST.value})

#: The actions that destroy or take evidence out of the deployment. They
#: are never granted by a role alone: the deployment has to enable them
#: *and* the principal has to be an admin.
DESTRUCTIVE_ACTIONS = frozenset({Action.DELETE})


@dataclass(frozen=True)
class Principal:
    """The identity behind a request."""

    user_id: str
    roles: frozenset[str]
    auth_method: str
    authenticated: bool

    def has_role(self, role: Role | str) -> bool:
        """True when the principal holds the given role."""
        value = role.value if isinstance(role, Role) else str(role)
        return value in self.roles

    def may(self, action: Action) -> bool:
        """Whether any of the principal's roles permits the action.

        A principal with no role permits nothing. That is deliberate: a
        credential that was accepted but carries no role is not an
        invitation.
        """
        for role in self.roles:
            try:
                permitted = ROLE_ACTIONS[Role(role)]
            except (KeyError, ValueError):
                continue
            if action in permitted:
                return True
        return False


LOCAL_PRINCIPAL = Principal(
    user_id="local-user",
    roles=frozenset({Role.ANALYST.value}),
    auth_method="local-implicit",
    authenticated=False,
)


def parse_api_keys(raw: str) -> dict[str, str]:
    """Parse ``API_KEYS`` into a ``{name: key}`` mapping.

    Entries are comma separated. An entry may be ``name:key`` to give the key
    a stable identity for audit records; a bare key is named ``api-key``.
    """
    parsed: dict[str, str] = {}
    for entry in raw.split(","):
        entry = entry.strip()
        if not entry:
            continue
        name, _, key = entry.partition(":")
        if not key:
            # "name:" with nothing after it is a configuration mistake.
            # Treating it as the literal key "name:" would make a
            # half-written configuration into a valid credential.
            if ":" in entry:
                continue
            name, key = "api-key", entry
        name = name.strip() or "api-key"
        if key:
            parsed[name] = key
    return parsed


def parse_api_key_roles(raw: str) -> dict[str, frozenset[str]]:
    """Parse ``API_KEY_ROLES`` into a ``{name: roles}`` mapping.

    Entries are comma separated and take the form ``name=role[,role…]``.
    A key that is not named here keeps the default roles
    (:data:`DEFAULT_API_KEY_ROLES`), so an existing deployment is
    unaffected by the setting existing at all. The default is *not*
    administrator: the roles an operator grants are the ones they wrote
    down.
    """
    parsed: dict[str, frozenset[str]] = {}
    for entry in raw.split(","):
        entry = entry.strip()
        if not entry:
            continue
        name, _, roles = entry.partition("=")
        name = name.strip()
        if not name:
            continue
        # An entry with no roles is an explicit "this key has no
        # permissions". It must not fall back to the default roles, which
        # would turn an attempt to strip a key's rights into a grant of
        # administrator rights.
        parsed[name] = frozenset(role.strip() for role in roles.split(",") if role.strip())
    return parsed


def match_api_key(presented: str, keys: dict[str, str]) -> str | None:
    """Return the name of the matching key, or None."""
    for name, key in keys.items():
        if secrets.compare_digest(presented, key):
            return name
    return None


#: The security scheme of the API, as FastAPI publishes it.
#:
#: The header is *optional*: a deployment in local mode accepts a request
#: with no credential at all. The scheme is declared so that a client can
#: discover how to authenticate, and so that the published contract says
#: plainly that the credential is an API key rather than a session cookie.
API_KEY_SCHEME = APIKeyHeader(name=API_KEY_HEADER, auto_error=False)


async def get_current_principal(
    presented: str | None = Security(API_KEY_SCHEME),
) -> Principal:
    """Resolve the principal for the current request.

    * No ``X-API-Key`` header -> the implicit local user (ADR-006 local mode).
    * A header that matches a configured key -> an authenticated principal
      with that key's roles.
    * A header that does not match, or any header when no keys are configured
      -> 401. An unrecognised credential is never silently downgraded.
    """
    settings = get_settings()
    keys = parse_api_keys(settings.API_KEYS)

    if not presented:
        if not is_local_environment():
            # A hosted deployment does not have an implicit user. The
            # deployment may be perfectly well configured — it may have
            # several keys — and a request that presents none of them is
            # still a request without a credential.
            logger.warning("api_key_missing", auth_method="local-implicit")
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="This deployment requires an API key.",
                headers={"WWW-Authenticate": "ApiKey"},
            )
        return LOCAL_PRINCIPAL

    if not keys:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="API key authentication is not configured on this deployment.",
            headers={"WWW-Authenticate": "ApiKey"},
        )

    name = match_api_key(presented, keys)
    if name is None:
        logger.warning("api_key_rejected", auth_method="api-key")
        # The caller *tried* to authenticate and failed. That is a
        # different fact from a request that carried no credential, and
        # the API's vocabulary keeps the two apart.
        raise InvalidCredentialError("Invalid API key.")

    configured_roles = parse_api_key_roles(settings.API_KEY_ROLES).get(name)
    if configured_roles is None:
        # A key that is not named has the default roles. The default is
        # deliberately **not** administrator: forgetting an entry in
        # API_KEY_ROLES must never hand a key the whole deployment. An
        # administrator is granted by naming the key.
        roles = DEFAULT_API_KEY_ROLES
    else:
        # A named key has exactly the roles it was given. An empty set is
        # an explicit "this key may do nothing", and it must not fall
        # back to the default — that would turn an attempt to strip a
        # key's rights into a grant of them.
        roles = configured_roles
    return Principal(
        user_id=name,
        roles=roles,
        auth_method="api-key",
        authenticated=True,
    )


def case_access_failure(
    principal: Principal,
    case: Case | None,
    action: Action,
) -> ServiceError | None:
    """The policy decision for one case and one action, as a failure.

    ``None`` means the action is permitted. Anything else is the failure
    the caller must be given.

    The decision is made **once**, here, and the two callers translate it:

    * the service layer turns it into a :class:`ServiceError`, because the
      service layer does not depend on FastAPI;
    * the API layer turns it into an :class:`HTTPException`.

    Two things are deliberate:

    * A case that is missing and a case that belongs to somebody else
      produce the **same** failure. A caller must not be able to learn
      that a case id exists by being told that it may not be reached.
    * A *soft-deleted* case is not treated as absent. The column means two
      things in this codebase — an archive, and a retention hold — and both
      keep the evidence readable by the people who may read it: the
      retention workflow has to see what it is holding, and the archive has
      to be reversible. What a soft-deleted case loses is its place in the
      *listing*, not its existence.
    """
    if case is None:
        return ResourceNotFoundError("Case not found")

    if not principal.has_role(Role.ADMIN) and case.created_by != principal.user_id:
        # The ownership is checked **before** the role, so a case that is
        # not the caller's is "not found" for every role. A 403 here
        # would confirm that the case exists, which is exactly what the
        # not-found is there to prevent.
        return ResourceNotFoundError("Case not found")

    if not principal.may(action):
        return OperationNotPermittedError(
            f"Your role does not permit the '{action.value}' action on a case."
        )

    return None


def enforce_case_access(
    principal: Principal,
    case: Case | None,
    action: Action,
) -> Case:
    """The policy decision, as a service-layer failure.

    The service layer calls this, so that a service is never reachable
    without the check — a route that forgets the dependency is a hole, and
    a service that forgets it is a hole that a future caller can walk
    through.
    """
    failure = case_access_failure(principal, case, action)
    if failure is not None:
        raise failure
    assert case is not None
    return case


def authorize_case(
    principal: Principal,
    case: Case | None,
    action: Action,
) -> Case:
    """The policy decision for one case and one action, as an HTTP failure.

    It raises :class:`HTTPException` with a **404** when the case is
    missing or belongs to somebody else, and a **403** only when the case
    *is* the caller's and the caller's role does not permit the action. In
    that second case the caller already knows the case exists, so there is
    nothing to hide.
    """
    failure = case_access_failure(principal, case, action)
    if failure is None:
        assert case is not None
        return case
    status_code = (
        status.HTTP_404_NOT_FOUND
        if isinstance(failure, ResourceNotFoundError)
        else status.HTTP_403_FORBIDDEN
    )
    raise HTTPException(status_code=status_code, detail=failure.detail)


def authorize_case_write(principal: Principal, case: Case | None) -> Case:
    """The policy decision for changing a case."""
    return authorize_case(principal, case, Action.WRITE)


def require_destructive_permission(principal: Principal, operation: str) -> None:
    """Raise :class:`DestructiveOperationDenied` unless the policy allows it.

    This is the single policy decision for destructive operations. It is
    called from the service layer (not only from the HTTP route) so that any
    future caller is bound by the same rules.
    """
    settings = get_settings()

    if not settings.DESTRUCTIVE_OPERATIONS_ENABLED:
        raise DestructiveOperationDenied(
            "disabled",
            f"{operation} is disabled on this deployment "
            "(DESTRUCTIVE_OPERATIONS_ENABLED is false).",
        )

    if not principal.authenticated:
        raise DestructiveOperationDenied(
            "unauthenticated",
            f"{operation} requires an authenticated principal.",
        )

    if not principal.has_role(Role.ADMIN):
        raise DestructiveOperationDenied(
            "forbidden",
            f"{operation} requires the '{Role.ADMIN.value}' role.",
        )


def assert_deployment_safe() -> None:
    """Refuse a configuration that would be unsafe in production.

    A local workstation may run without credentials, because it is one
    person on one machine. A **hosted** deployment may not: an API with no
    authentication is an API that anyone on the network can use, and
    "the environment variable was not set" is not a security control.

    The deployment therefore fails loudly at startup rather than serving
    traffic unauthenticated. The refusal is a start-up error, not a
    request-time error, because a request-time error would mean the
    deployment was already serving.
    """
    settings = get_settings()
    if is_local_environment(settings.ENVIRONMENT):
        return
    if not parse_api_keys(settings.API_KEYS):
        raise RuntimeError(
            "refusing to start: this deployment is configured as "
            f"'{settings.ENVIRONMENT}' but no API_KEYS are configured. A hosted "
            "deployment without authentication is not safe to serve. Set API_KEYS, or "
            "set ENVIRONMENT to 'development' for a local workstation."
        )
    if settings.CORS_ORIGINS == ["*"]:
        raise RuntimeError(
            "refusing to start: CORS_ORIGINS is '*' on a hosted deployment. A "
            "wildcard origin with credentials is not a safe policy. List the "
            "origins explicitly."
        )
    if settings.DEBUG:
        raise RuntimeError(
            "refusing to start: DEBUG is enabled on a hosted deployment. It "
            "publishes the interactive documentation and the OpenAPI document, "
            "which is a map of the API surface. Set DEBUG=false in production."
        )
    insecure_secrets = {
        "SECRET_KEY": {
            "dev-secret-key-change-in-production",
            "dev-secret-key-change-in-production-use-secrets",
        },
        "POSTGRES_PASSWORD": {"changeme", "changeme_use_secrets_in_production"},
        "REDIS_PASSWORD": {"changeme", "changeme_use_secrets_in_production"},
    }
    for field, defaults in insecure_secrets.items():
        value = str(getattr(settings, field) or "")
        if value in defaults:
            raise RuntimeError(
                f"refusing to start: {field} still has its development default. "
                "Set it from a secret manager or a Docker secret."
            )
    if len(settings.SECRET_KEY) < 32:
        raise RuntimeError(
            "refusing to start: SECRET_KEY is shorter than 32 characters. "
            "Use a generated secret (for example: openssl rand -hex 32)."
        )
    if not settings.POSTGRES_PASSWORD:
        raise RuntimeError("refusing to start: POSTGRES_PASSWORD is empty.")
    if not settings.REDIS_PASSWORD:
        raise RuntimeError(
            "refusing to start: REDIS_PASSWORD is empty on a hosted deployment; "
            "the queue must not be reachable without authentication."
        )
    if not settings.WORKER_API_TOKEN:
        raise RuntimeError(
            "refusing to start: WORKER_API_TOKEN is empty. A hosted deployment "
            "must authenticate the internal worker interface."
        )
    if settings.METRICS_ENABLED and not settings.METRICS_TOKEN:
        raise RuntimeError(
            "refusing to start: METRICS_ENABLED is true but METRICS_TOKEN is empty. "
            "The metrics surface is internal and must be authenticated when hosted."
        )
    if settings.ARTIFACT_STORE_TYPE == "minio":
        if settings.MINIO_ACCESS_KEY == "minioadmin" or settings.MINIO_SECRET_KEY in {
            "changeme",
            "changeme_use_secrets_in_production",
        }:
            raise RuntimeError(
                "refusing to start: the MinIO/S3 credentials still use their development "
                "defaults. Set them from Docker secrets."
            )
    if settings.DESTRUCTIVE_OPERATIONS_ENABLED:
        # Destruction needs an administrator, and an administrator is
        # granted by naming a key. If no key is an administrator, the
        # destructive operations are enabled and unreachable, which is a
        # deployment that believes it can destroy evidence and cannot.
        roles = parse_api_key_roles(settings.API_KEY_ROLES)
        administrators = [
            name
            for name in parse_api_keys(settings.API_KEYS)
            if Role.ADMIN.value in (roles.get(name) or DEFAULT_API_KEY_ROLES)
        ]
        if not administrators:
            raise RuntimeError(
                "refusing to start: destructive operations are enabled but no "
                "API key holds the 'admin' role. Destruction requires an "
                "administrator, and an administrator is granted by naming a "
                "key in API_KEY_ROLES (for example 'ops=admin')."
            )


def visible_case_ids(principal: Principal) -> Any:
    """The cases the caller may see.

    An administrator sees every case; everybody else sees the cases they
    own.
    """
    if principal.has_role(Role.ADMIN):
        return select(Case.id)
    return select(Case.id).where(Case.created_by == principal.user_id)


def restrict_to_visible_engine_runs(principal: Principal, statement: Any) -> Any:
    """Restrict a statement over engine runs to the caller's cases.

    An engine run has no case of its own: it belongs to an analysis run,
    and the analysis run belongs to the case. The link is followed here,
    so that a caller cannot count another principal's work. The
    restriction is applied **in the query**, before the pagination.
    """
    if principal.has_role(Role.ADMIN):
        return statement
    return statement.where(
        EngineRun.analysis_run_id.in_(
            select(AnalysisRun.id).where(AnalysisRun.case_id.in_(visible_case_ids(principal)))
        )
    )


def restrict_to_visible_cases(principal: Principal, statement: Any, model: Any) -> Any:
    """Restrict a statement to the records of the cases the caller may see.

    The restriction is applied **in the query**, before the pagination, so
    the total is the caller's total and a page cannot leak the existence of
    another principal's records. The model's ``case_id`` column is the
    link to the case that owns the record.
    """
    if principal.has_role(Role.ADMIN):
        return statement
    return statement.where(model.case_id.in_(visible_case_ids(principal)))


async def require_object_access(
    db: AsyncSession,
    *,
    case_id: UUID,
    principal: Principal,
    action: Action = Action.READ,
) -> Case:
    """The case that owns an object, when the caller may act on it.

    The routes that address an object by its own id — an artifact, a job, a
    comparison, a score — use this. The object's *own* case is the one that
    is authorized, never the case the caller named in the query, so a
    nested id from another case cannot be reached by naming the right
    outer id.
    """
    case = await db.get(Case, case_id)
    return authorize_case(principal, case, action)


async def require_case_access(
    case_id: UUID,
    principal: Annotated[Principal, Depends(get_current_principal)],
    db: AsyncSession = Depends(get_db),
) -> Case:
    """The case the caller may read, or a 404.

    This is the dependency that every case-scoped route uses. A route that
    takes a case id takes it through here, so the check cannot be forgotten
    by accident in a new route.
    """
    case = await db.get(Case, case_id)
    return authorize_case(principal, case, Action.READ)


async def require_case_write_access(
    case_id: UUID,
    principal: Annotated[Principal, Depends(get_current_principal)],
    db: AsyncSession = Depends(get_db),
) -> Case:
    """The case the caller may change, or a 404/403."""
    case = await db.get(Case, case_id)
    return authorize_case(principal, case, Action.WRITE)


async def require_read_permission(
    principal: Annotated[Principal, Depends(get_current_principal)],
) -> Principal:
    """The principal, when it may read at all.

    A credential that carries no role is not an invitation. A principal
    with no role may not read an object, and it may not *list* either:
    without this, a key with no role would still receive the list of the
    cases it owns — an empty list today, and a list of somebody else's
    the moment the ownership rules change.
    """
    if not principal.may(Action.READ):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Your role does not permit reading.",
        )
    return principal


CurrentPrincipal = Annotated[Principal, Depends(get_current_principal)]
ReadPrincipal = Annotated[Principal, Depends(require_read_permission)]
CaseAccess = Annotated[Case, Depends(require_case_access)]
CaseWriteAccess = Annotated[Case, Depends(require_case_write_access)]

__all__ = [
    "API_KEY_HEADER",
    "Action",
    "CaseAccess",
    "CaseWriteAccess",
    "CurrentPrincipal",
    "DESTRUCTIVE_ACTIONS",
    "LOCAL_PRINCIPAL",
    "Principal",
    "ROLE_ACTIONS",
    "Role",
    "assert_deployment_safe",
    "authorize_case",
    "authorize_case_write",
    "DEFAULT_API_KEY_ROLES",
    "case_access_failure",
    "enforce_case_access",
    "get_current_principal",
    "match_api_key",
    "LOCAL_ENVIRONMENTS",
    "is_local_environment",
    "parse_api_key_roles",
    "parse_api_keys",
    "ReadPrincipal",
    "require_case_access",
    "require_read_permission",
    "require_case_write_access",
    "require_object_access",
    "restrict_to_visible_cases",
    "restrict_to_visible_engine_runs",
    "visible_case_ids",
    "require_destructive_permission",
]
