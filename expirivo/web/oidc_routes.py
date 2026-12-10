"""OpenID Connect login routes."""

from __future__ import annotations

import re
from email.utils import parseaddr

from fastapi import APIRouter, Depends, Request
from fastapi.responses import RedirectResponse
from sqlalchemy.orm import Session

from .. import repo
from ..models import User
from ..oidc import Claims, OidcError
from ..security import equal_token
from .core import OIDC_COOKIE, clear_cookie, get_db, optional_user, redirect, render
from .ui import start_session

router = APIRouter()
_UNSAFE = re.compile(r"[^A-Za-z0-9._-]+")


def _fail(request: Request, status: int, message: str):  # noqa: ANN202
    resp = render(
        request,
        "login.html",
        "Sign in",
        status=status,
        username="",
        error=message,
        oidc_name=request.app.state.oidc.name if request.app.state.oidc else "",
    )
    clear_cookie(resp, OIDC_COOKIE)
    return resp


def derive_username(cl: Claims) -> str:
    base = cl.username
    if not base and cl.email:
        base = parseaddr(cl.email)[1].split("@", 1)[0]
    base = _UNSAFE.sub("-", base).strip("-.")[:60]
    return base if len(base) >= 3 else "user-" + base


def resolve_user(request: Request, db: Session, cl: Claims) -> tuple[User | None, str]:
    """Existing link, then the single local user with the same *verified* email, then auto-create if enabled."""
    refused = "No Expirivo account is linked to this identity. Ask an administrator for access."
    user = repo.get_user_by_identity(db, cl.issuer, cl.subject)
    if user:
        return (None, "This account is disabled.") if user.disabled else (user, "")
    if cl.email_verified and cl.email:
        local = repo.get_user_by_unique_email(db, cl.email)
        if local:
            if local.disabled:
                return None, "This account is disabled."
            repo.link_identity(db, cl.issuer, cl.subject, local.id)
            db.commit()
            return local, ""
    if not request.app.state.oidc_auto_create:
        return None, refused
    new = repo.create_oidc_user(db, derive_username(cl), cl.email, cl.issuer, cl.subject)
    db.commit()
    return new, ""


@router.get("/auth/oidc/login")
def oidc_login(request: Request, _u: User | None = Depends(optional_user)):
    st = request.app.state
    if st.oidc is None:
        from .core import AppError

        raise AppError(404, "Page not found", "Single sign-on is not configured.")
    from .core import client_ip

    key = f"oidc:{client_ip(request)}"
    if st.oidc_limiter.blocked(key)[0]:
        return _fail(request, 429, "Too many sign-in attempts. Try again in a minute.")
    st.oidc_limiter.fail(key)  # counts every start; the limit is generous
    try:
        url, state = st.oidc.start()
    except OidcError:
        return _fail(request, 502, "Single sign-on is unavailable right now.")
    resp = RedirectResponse(url, status_code=302)
    resp.set_cookie(OIDC_COOKIE, state, path="/", httponly=True, secure=True, samesite="lax", max_age=600)
    return resp


@router.get("/auth/oidc/callback")
def oidc_callback(request: Request, db: Session = Depends(get_db), _u: User | None = Depends(optional_user)):
    from .core import AppError

    st = request.app.state
    if st.oidc is None:
        raise AppError(404, "Page not found", "Single sign-on is not configured.")
    q = request.query_params
    state, code = q.get("state", ""), q.get("code", "")
    if not equal_token(state, request.cookies.get(OIDC_COOKIE, "")):
        return _fail(request, 400, "Sign-in session not recognised. Start again.")
    if q.get("error") or not code:
        return _fail(request, 401, "Single sign-on was cancelled or refused.")
    try:
        claims = st.oidc.finish(state, code)
    except OidcError:
        return _fail(request, 401, "Single sign-on could not be verified.")
    user, message = resolve_user(request, db, claims)
    if user is None:
        return _fail(request, 403, message)
    resp = redirect(request, "/")
    clear_cookie(resp, OIDC_COOKIE)
    start_session(request, db, user, resp)
    return resp
