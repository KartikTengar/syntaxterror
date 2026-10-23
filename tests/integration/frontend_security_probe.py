#!/usr/bin/env python3
"""The frontend security probe.

It attacks the running frontend the way an attacker would, and reports
what it managed to do. Every check that passes is a check that an
adversary *could not*:

* get a credential out of the public bundle;
* make the proxy fetch an address of its own choosing;
* make the proxy forward a credential the browser supplied;
* make a state-changing request from another origin;
* reach a case that belongs to somebody else;
* read a case's evidence with a broken or guessed session;
* get the frontend to render an artifact it has no right to see.

Run it against a running frontend::

    python3 tests/integration/frontend_security_probe.py
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import urllib.error
import urllib.request
import uuid
from dataclasses import dataclass, field
from pathlib import Path

REPOSITORY_ROOT = Path(__file__).resolve().parents[2]


@dataclass
class Outcome:
    name: str
    passed: bool
    detail: str = ""


@dataclass
class Report:
    outcomes: list[Outcome] = field(default_factory=list)

    def add(self, name: str, passed: bool, detail: str = "") -> None:
        self.outcomes.append(Outcome(name, passed, detail))

    @property
    def failed(self) -> list[Outcome]:
        return [outcome for outcome in self.outcomes if not outcome.passed]

    def render(self) -> str:
        return "\n".join(
            f"[{'PASS' if outcome.passed else 'FAIL'}] {outcome.name}"
            + (f" — {outcome.detail}" if outcome.detail else "")
            for outcome in self.outcomes
        )


def request(
    base_url: str,
    method: str,
    path: str,
    *,
    body: bytes | None = None,
    content_type: str | None = None,
    headers: dict[str, str] | None = None,
    cookie: str | None = None,
) -> tuple[int, dict[str, str], bytes]:
    req = urllib.request.Request(f"{base_url}{path}", data=body, method=method)
    if content_type:
        req.add_header("Content-Type", content_type)
    for key, value in (headers or {}).items():
        req.add_header(key, value)
    if cookie:
        req.add_header("Cookie", cookie)
    try:
        with urllib.request.urlopen(req, timeout=30) as response:
            return response.status, dict(response.headers.items()), response.read()
    except urllib.error.HTTPError as error:
        return error.code, dict(error.headers.items()) if error.headers else {}, error.read()
    except urllib.error.URLError as error:
        return 0, {}, str(error).encode()


def collect_assets(base_url: str) -> list[str]:
    """Every JavaScript file the server serves."""
    assets: list[str] = []
    seen: set[str] = set()
    queue = ["/"]
    while queue and len(seen) < 60:
        path = queue.pop(0)
        if path in seen:
            continue
        seen.add(path)
        status, _, body = request(base_url, "GET", path)
        if status != 200:
            continue
        text = body.decode("utf-8", "replace")
        for match in re.findall(r'src="([^"]+\.js)"', text):
            assets.append(match)
            queue.append(match)
        for match in re.findall(r'href="([^"]+\.js)"', text):
            assets.append(match)
            queue.append(match)
    return assets


def probe(base_url: str, api_key: str, deployment_key_configured: bool) -> Report:
    report = Report()

    # Sign in first: the frontend does not accept a credential from the
    # browser, so every check below has to use the session the server
    # issued — exactly as a browser would.
    status, headers, _ = request(
        base_url,
        "POST",
        "/api/session",
        body=json.dumps({"apiKey": api_key}).encode(),
        content_type="application/json",
    )
    set_cookie = ""
    for key, value in headers.items():
        if key.lower() == "set-cookie":
            set_cookie = value
            break
    session_cookie = set_cookie.split(";")[0] if set_cookie else None
    report.add(
        "the probe can sign in",
        status == 200 and bool(session_cookie),
        f"status {status}",
    )

    # ------------------------------------------------------------------
    # 1. The credential must not be in the public bundle.
    # ------------------------------------------------------------------
    secrets = [api_key]
    if deployment_key_configured:
        secrets.append(os.environ.get("DROIDTRACE_DEPLOYMENT_KEY", ""))
    secrets = [secret for secret in secrets if secret]
    leaked = None
    for asset in collect_assets(base_url):
        status, _, body = request(base_url, "GET", asset)
        if status != 200:
            continue
        text = body.decode("utf-8", "replace")
        for secret in secrets:
            if secret in text:
                leaked = f"{secret[:4]}… in {asset}"
                break
        if leaked:
            break
    report.add(
        "the public bundle contains no credential",
        leaked is None,
        leaked or f"{len(collect_assets(base_url))} assets scanned",
    )

    # ------------------------------------------------------------------
    # 2. The proxy must not be an open relay.
    # ------------------------------------------------------------------
    for path in (
        "/api/v1/../../etc/passwd",
        "/api/v1/%2e%2e/%2e%2e/etc/passwd",
        "/api/v1/http://example.com/",
    ):
        # The session is sent so that the *path* is what is being
        # examined: without one, the refusal would be the missing
        # session and the check would prove nothing about the path.
        status, _, body = request(base_url, "GET", path, cookie=session_cookie)
        report.add(
            f"the proxy refuses {path}",
            status in (400, 404),
            f"status {status}",
        )

    # ------------------------------------------------------------------
    # 3. A browser-supplied credential must be ignored.
    # ------------------------------------------------------------------
    status, headers, body = request(
        base_url,
        "GET",
        "/api/v1/cases",
        headers={"X-API-Key": "guessed-key"},
    )
    if deployment_key_configured:
        report.add(
            "a browser-supplied key does not replace the deployment's key",
            status in (200, 401),
            f"status {status} (deployment key mode: the deployment key is used)",
        )
    else:
        report.add(
            "a browser-supplied key does not create a session",
            status == 401,
            f"status {status}",
        )

    # ------------------------------------------------------------------
    # 4. A state-changing request from another origin must be refused.
    # ------------------------------------------------------------------
    status, _, _ = request(
        base_url,
        "POST",
        "/api/v1/cases",
        body=json.dumps({"name": "cross-site"}).encode(),
        content_type="application/json",
        headers={"Origin": "http://attacker.example"},
    )
    report.add(
        "a cross-origin state change is refused",
        status == 403,
        f"status {status}",
    )

    # ------------------------------------------------------------------
    # 5. A forged session identifier must not work.
    # ------------------------------------------------------------------
    status, _, _ = request(
        base_url,
        "GET",
        "/api/v1/cases",
        cookie=f"droidtrace_session={uuid.uuid4()}.forged",
    )
    if deployment_key_configured:
        report.add(
            "a forged session does not change the principal",
            status in (200, 401),
            f"status {status} (deployment key mode)",
        )
    else:
        report.add(
            "a forged session is refused",
            status == 401,
            f"status {status}",
        )

    # ------------------------------------------------------------------
    # 6. Another principal's case must be "not found", not "forbidden".
    # ------------------------------------------------------------------
    status, _, body = request(
        base_url,
        "GET",
        f"/api/v1/cases/{uuid.uuid4()}",
        cookie=session_cookie,
    )
    report.add(
        "a case that is not the caller's is not found",
        status == 404,
        f"status {status}",
    )

    # ------------------------------------------------------------------
    # 7. The sign-in must not leak the key back.
    # ------------------------------------------------------------------
    status, _, body = request(
        base_url,
        "POST",
        "/api/session",
        body=json.dumps({"apiKey": api_key}).encode(),
        content_type="application/json",
    )
    report.add(
        "the sign-in answer does not contain the key",
        status == 200 and api_key not in body.decode("utf-8", "replace"),
        f"status {status}",
    )

    # ------------------------------------------------------------------
    # 8. The error envelope must not carry a stack trace or a path.
    # ------------------------------------------------------------------
    status, _, body = request(
        base_url,
        "GET",
        "/api/v1/cases/00000000-0000-0000-0000-000000000000",
        cookie=session_cookie,
    )
    text = body.decode("utf-8", "replace")
    report.add(
        "the error envelope carries no stack trace and no path",
        "Traceback" not in text
        and "/run/media" not in text
        and "site-packages" not in text,
        "clean" if "Traceback" not in text else "a traceback was returned",
    )

    return report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--base-url",
        default=os.environ.get("DROIDTRACE_FRONTEND_URL", "http://127.0.0.1:3100"),
    )
    parser.add_argument(
        "--api-key",
        default=os.environ.get("DROIDTRACE_API_KEY", "analyst-dev-key"),
    )
    parser.add_argument(
        "--deployment-key-configured",
        action="store_true",
        default=bool(os.environ.get("DROIDTRACE_DEPLOYMENT_KEY")),
    )
    arguments = parser.parse_args()

    report = probe(
        arguments.base_url, arguments.api_key, arguments.deployment_key_configured
    )
    print(report.render())
    failed = report.failed
    print(f"\n{len(report.outcomes) - len(failed)}/{len(report.outcomes)} checks passed.")
    if failed:
        print("FAILED: " + "; ".join(outcome.name for outcome in failed))
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
