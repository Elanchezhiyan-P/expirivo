"""Shared web plumbing: errors, rendering, dependencies, CSRF, sessions and middleware."""

from __future__ import annotations

import hmac
import logging
import secrets as pysecrets
from dataclasses import dataclass
from datetime import date, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from fastapi import Depends, Form, Header, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from jinja2 import Environment, FileSystemLoader, select_autoescape
from sqlalchemy.orm import Session
from starlette.middleware.base import BaseHTTPMiddleware

from .. import __version__, demo, repo, tenancy
from .. import constants as c
from ..engine import Status
from ..models import User
from ..security import equal_token, hash_token

log = logging.getLogger("expirivo.web")

SESSION_COOKIE = "__Host-expirivo_session"
CSRF_COOKIE = "__Host-expirivo_csrf"
OIDC_COOKIE = "__Host-expirivo_oidc"

TEMPLATES_DIR = Path(__file__).resolve().parent.parent / "templates"
STATIC_DIR = Path(__file__).resolve().parent.parent / "static"

CSP = (
    "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; "
    "connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
)


def _asset_version() -> str:
    """Changes whenever a static file changes, so browsers never keep a stale stylesheet or script."""
    files = [p for p in STATIC_DIR.rglob("*") if p.is_file()] if STATIC_DIR.is_dir() else []
    newest = max((p.stat().st_mtime_ns for p in files), default=0)
    return f"{__version__}-{newest // 1_000_000_000:x}"


ASSET_VERSION = _asset_version()

FLASH = {
    "created": "Item created.",
    "saved": "Changes saved.",
    "deleted": "Item deleted.",
    "channel": "Channel saved.",
    "chdel": "Channel deleted.",
    "user": "User created.",
    "userupd": "User updated.",
    "thr": "Default thresholds saved.",
    "probe": "Probing started. Reload in a few seconds to see results.",
    "probedel": "Target removed.",
    "tokendel": "Token revoked.",
    "loggedout": "You have been signed out.",
    "profile": "Profile saved.",
    "renewed": "Item renewed.",
    "snoozed": "Alerts snoozed.",
    "unsnoozed": "Snooze removed.",
    "imported": "Items imported.",
    "digest": "Digest settings saved.",
    "feed": "Calendar link created.",
    "archived": "Item archived. Alerts are paused; restore it from the Archive view.",
    "restored": "Item restored.",
    "bulkarchived": "Selected items archived.",
    "bulkrestored": "Selected items restored.",
    "ownermail": "Owner emails updated.",
    "bulkdeleted": "Selected archived items deleted.",
    "bulksnoozed": "Selected items snoozed.",
    "bulkunsnoozed": "Snooze removed from the selected items.",
    "bulkowner": "Owner updated on the selected items.",
    "bulknone": "Select at least one item first.",
    "feeddeleted": "Calendar link deleted. Subscriptions using it stop updating.",
    "sessionrev": "Session signed out.",
    "filtersaved": "Filter saved.",
    "filterdel": "Filter removed.",
    "twofaoff": "Two-factor sign-in turned off.",
    "twofareset": "Two-factor sign-in reset for that user.",
    "pwchanged": "Password changed. Your other sessions were signed out.",
}


# --------------------------------------------------------------- templates


def _fmt_date(d: date) -> str:
    return f"{d.day} {d:%b %Y}"


def _fmt_time(t: datetime) -> str:
    return t.astimezone(c_utc()).strftime("%Y-%m-%d %H:%M UTC")


def c_utc():  # noqa: ANN201
    from datetime import UTC

    return UTC


def make_env() -> Environment:
    env = Environment(
        loader=FileSystemLoader(TEMPLATES_DIR),
        autoescape=select_autoescape(["html"]),
        trim_blocks=True,
        lstrip_blocks=True,
    )
    env.filters.update(
        {
            "fmt_date": _fmt_date,
            "iso_date": lambda d: d.isoformat(),
            "fmt_time": _fmt_time,
            "type_label": c.type_label,
            "status_text": lambda s: Status(s).label,
            "thr": lambda v: c.format_thresholds(list(v)),
            "thr_label": lambda t: "expired" if t == 0 else f"{t} days",
        }
    )
    env.globals["types"] = c.ITEM_TYPES
    return env


ENV = make_env()


def render_template(template: str, /, **ctx: Any) -> str:
    return ENV.get_template(template).render(**ctx)


# ------------------------------------------------------------------ errors


class AppError(Exception):
    def __init__(self, status: int, heading: str, message: str) -> None:
        super().__init__(heading)
        self.status, self.heading, self.message = status, heading, message


class RedirectTo(Exception):  # noqa: N818 - control flow, not an error
    def __init__(self, url: str) -> None:
        super().__init__(url)
        self.url = url


def is_htmx(request: Request) -> bool:
    return request.headers.get("hx-request") == "true"


def redirect(request: Request, url: str) -> Response:
    """A redirect that also works for HTMX requests (which need HX-Redirect)."""
    if is_htmx(request):
        return Response(status_code=204, headers={"HX-Redirect": url})
    return RedirectResponse(url, status_code=303)


def page_context(request: Request, /, title: str = "", active: str = "", **data: Any) -> dict[str, Any]:
    ok = request.query_params.get("ok", "")
    return {
        "request": request,
        "title": title,
        "active": active,
        "user": getattr(request.state, "user", None),
        "csrf": getattr(request.state, "csrf", ""),
        "flash": FLASH.get(ok, ""),
        "orgs": getattr(request.state, "orgs", []),
        "org_id": getattr(request.state, "org_id", None),
        "version": __version__,
        "asset_v": ASSET_VERSION,
        **data,
    }


def render(
    request: Request, template: str, /, title: str = "", active: str = "", status: int = 200, **data: Any
) -> HTMLResponse:
    return HTMLResponse(render_template(template, **page_context(request, title, active, **data)), status_code=status)


def fragment(request: Request, template: str, /, status: int = 200, **data: Any) -> HTMLResponse:
    """Render a partial template (an HTMX response)."""
    return HTMLResponse(render_template(template, **page_context(request, **data)), status_code=status)


def error_response(request: Request, status: int, heading: str, message: str) -> HTMLResponse:
    if is_htmx(request):
        resp = fragment(request, "_alert.html", status=status, heading=heading, message=message)
        resp.headers["HX-Retarget"] = "#messages"
        resp.headers["HX-Reswap"] = "innerHTML"
        return resp
    return render(request, "error.html", heading, status=status, heading=heading, message=message)


# ------------------------------------------------------------ dependencies


def audit(db: Session, user: User | None, action: str, target: str = "", detail: str = "") -> None:
    """Record who did what. Never pass secret values in target or detail."""
    repo.add_audit(db, user.username if user else "", action, target, detail)


def get_db(request: Request):  # noqa: ANN201
    """A session per request. Handlers commit explicitly; this only closes it."""
    session = request.app.state.factory()
    tenancy.set_scope(session, None)  # sees no organisation's data until the caller is known
    try:
        yield session
    finally:
        session.close()


def client_ip(request: Request) -> str:
    if request.app.state.cfg.trust_proxy:
        xff = request.headers.get("x-forwarded-for", "")
        if xff:
            # The rightmost entry is the one appended by our own proxy.
            return xff.split(",")[-1].strip()
    return request.client.host if request.client else "unknown"


def is_secure(request: Request) -> bool:
    if request.url.scheme == "https":
        return True
    return request.app.state.cfg.trust_proxy and request.headers.get("x-forwarded-proto", "").lower() == "https"


def optional_user(request: Request, db: Session = Depends(get_db)) -> User | None:
    token = request.cookies.get(SESSION_COOKIE, "")
    hashed = hash_token(token) if token else ""
    user = repo.get_session_user(db, hashed) if token else None
    if user is not None:
        orgs = repo.user_organisations(db, user.id)
        row = repo.get_session(db, hashed)
        member_of = [i for i, _ in orgs]
        org_id = row.org_id if row and row.org_id in member_of else next(iter(member_of), None)
        tenancy.set_scope(db, org_id)
        request.state.orgs, request.state.org_id = orgs, org_id
    request.state.user = user
    return user


def require_user(request: Request, user: User | None = Depends(optional_user), db: Session = Depends(get_db)) -> User:
    if user is None:
        raise RedirectTo("/login")
    if not user.role:
        raise AppError(403, "No organisation", "Your account is not a member of any organisation.")
    if demo.is_guest(user):
        if not (request.app.state.cfg.demo and demo.only_sample_data(db)):
            raise RedirectTo("/login")
        # Guests share one account: no changes, and no page that lists its sessions or credentials.
        if request.method not in ("GET", "HEAD") or request.url.path.startswith("/account"):
            raise AppError(403, "Read-only demo", "The demo can be looked around but not changed.")
    return user


def require_editor(user: User = Depends(require_user)) -> User:
    if not user.can_edit:
        raise AppError(403, "Read-only account", "Your account can look at items but not change them.")
    return user


def require_admin(user: User = Depends(require_user)) -> User:
    if not user.is_admin:
        raise AppError(403, "Not allowed", "This action needs an administrator.")
    return user


def same_origin(request: Request) -> bool:
    if request.headers.get("sec-fetch-site", "") not in ("", "same-origin", "none"):
        return False
    origin = request.headers.get("origin", "")
    if origin and origin != "null":
        host = urlsplit(origin).netloc.lower()
        if host != request.headers.get("host", "").lower():
            return False
    return True


def csrf_protect(request: Request, csrf_token: str = Form(""), x_csrf_token: str | None = Header(None)) -> None:
    """Double-submit CSRF check for every state-changing UI request (forms and HTMX)."""
    cookie = request.cookies.get(CSRF_COOKIE, "")
    if not cookie:
        raise AppError(403, "Request blocked", "Your form expired. Reload the page and try again.")
    if not same_origin(request):
        raise AppError(403, "Request blocked", "Cross-site request rejected.")
    if not equal_token(x_csrf_token or csrf_token, cookie):
        raise AppError(403, "Request blocked", "Security token missing or invalid. Reload the page and try again.")


# -------------------------------------------------------------- middleware


@dataclass
class Gate:
    """Remembers that setup is complete so the user count is not queried on every request."""

    done: bool = False


class SecurityMiddleware(BaseHTTPMiddleware):
    """Security headers, the CSRF cookie, and the first-run setup gate."""

    async def dispatch(self, request: Request, call_next):  # noqa: ANN001, ANN201
        path = request.url.path
        is_api = path.startswith("/api/")
        new_csrf = ""
        if not is_api:
            token = request.cookies.get(CSRF_COOKIE, "")
            if len(token) < 40:
                token = new_csrf = pysecrets.token_urlsafe(32)
            request.state.csrf = token
            gate_redirect = await self._setup_gate(request, path)
            if gate_redirect is not None:
                return self._finish(request, gate_redirect, new_csrf)
        response = await call_next(request)
        return self._finish(request, response, new_csrf)

    async def _setup_gate(self, request: Request, path: str) -> Response | None:
        state = request.app.state
        if state.gate.done or path in ("/setup", "/healthz") or path.startswith("/static/"):
            return None
        session = state.factory()
        try:
            from starlette.concurrency import run_in_threadpool

            n = await run_in_threadpool(repo.count_users, session)
        finally:
            session.close()
        if n == 0:
            return redirect(request, "/setup")
        state.gate.done = True
        return None

    def _finish(self, request: Request, response: Response, new_csrf: str) -> Response:
        h = response.headers
        h["Content-Security-Policy"] = CSP
        h["X-Content-Type-Options"] = "nosniff"
        h["X-Frame-Options"] = "DENY"
        h["Referrer-Policy"] = "same-origin"
        h["Permissions-Policy"] = "camera=(), microphone=(), geolocation=(), payment=()"
        h["Cross-Origin-Opener-Policy"] = "same-origin"
        h["Cross-Origin-Resource-Policy"] = "same-origin"
        if is_secure(request):
            h["Strict-Transport-Security"] = "max-age=31536000"
        if not request.url.path.startswith("/static/"):
            h["Cache-Control"] = "no-store"
            h.append("Vary", "HX-Request")
        if new_csrf:
            response.set_cookie(CSRF_COOKIE, new_csrf, path="/", httponly=True, secure=True, samesite="lax")
        return response


def set_session_cookie(response: Response, token: str, ttl: int) -> None:
    response.set_cookie(SESSION_COOKIE, token, path="/", httponly=True, secure=True, samesite="lax", max_age=ttl)


def clear_cookie(response: Response, name: str) -> None:
    response.set_cookie(name, "", path="/", httponly=True, secure=True, samesite="lax", max_age=0)


def constant_time_equal(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode(), b.encode())
