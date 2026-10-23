"""The session endpoint (Phase 12).

It answers exactly one question: **who does the API think I am?**

The authorization model of ADR-014 identifies a caller by the *name* of the
API key it presented. There is no user directory, no account and no
person behind a key — and this endpoint must not invent one. It reports the
key's name, the roles the deployment granted that key, and the method that
was used, and it reports nothing else.

Why it exists
--------------
A frontend has to be able to say "you are signed in as the key *ops*, with
the roles *analyst*" — and it has to be able to say it without inventing a
name, an avatar or a role. Without an endpoint that reports the principal,
a client would have to guess, and a guess is exactly the kind of fiction
this project refuses. The endpoint makes the identity *observable* rather
than *fabricated*.

What it deliberately does not do
--------------------------------
* It does not reveal any other principal. The caller learns about itself.
* It does not grant anything. The roles it reports are the roles the
  deployment already granted the key, and the report is **advisory**: a
  client may use it to decide which control to offer, but the API still
  checks every action, and a client that ignores this endpoint entirely
  loses nothing but convenience.
* It does not accept a credential. It reports the credential the request
  already carried.
"""

from __future__ import annotations

from fastapi import APIRouter
from pydantic import BaseModel, Field

from droidtrace.api.errors import ERROR_RESPONSES
from droidtrace.core.config import get_settings
from droidtrace.services.authorization import (
    Action,
    CurrentPrincipal,
    Principal,
    is_local_environment,
)

router = APIRouter(
    prefix="/session",
    tags=["session"],
    responses=ERROR_RESPONSES,
)


class SessionResponse(BaseModel):
    """Who the API believes the caller is.

    ``user_id`` is the *name* of the presented API key, or the name of the
    implicit local principal. It is an identifier of a credential, not of a
    person, and a client that renders it as a person is misreporting the
    identity model.
    """

    #: The identity of the credential — the API key's name.
    user_id: str
    #: The roles the deployment granted the credential.
    roles: list[str] = Field(default_factory=list)
    #: How the caller was identified: ``api-key`` or ``local-implicit``.
    auth_method: str
    #: Whether a credential was actually presented.
    authenticated: bool
    #: The actions this principal may perform, as advisory hints.
    permitted_actions: list[str] = Field(default_factory=list)
    #: Whether this deployment is a local workstation or a hosted one.
    deployment: str
    #: The largest artifact the deployment accepts, in bytes.
    max_upload_bytes: int
    #: The engines the deployment will accept a request for.
    analysis_engines: list[str] = Field(default_factory=list)
    #: The engines this deployment can really run, with their versions.
    analysis_engine_catalogue: dict[str, str] = Field(default_factory=dict)


def _permitted_actions(principal: Principal) -> list[str]:
    return sorted(action.value for action in Action if principal.may(action))


@router.get("", response_model=SessionResponse)
async def get_session(principal: CurrentPrincipal) -> SessionResponse:
    """Report the caller's own identity and roles.

    A local deployment answers for its implicit principal, so the page can
    say "local development principal" instead of inventing a user. A hosted
    deployment answers for the key that was presented.
    """
    settings = get_settings()
    return SessionResponse(
        user_id=principal.user_id,
        roles=sorted(principal.roles),
        auth_method=principal.auth_method,
        authenticated=principal.authenticated,
        permitted_actions=_permitted_actions(principal),
        deployment="local" if is_local_environment() else "hosted",
        max_upload_bytes=settings.MAX_UPLOAD_SIZE,
        analysis_engines=settings.analysis_engines,
        analysis_engine_catalogue=settings.analysis_engine_catalogue,
    )
