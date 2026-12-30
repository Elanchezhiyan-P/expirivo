"""JSON API for external integrations. Bearer tokens only: cookies and CSRF do not apply."""

from __future__ import annotations

import json
import re
from datetime import date, datetime
from urllib.parse import urlsplit

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse, Response
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool

from .. import constants as c
from .. import repo, tenancy
from ..engine import STATUSES, days_until, status_for_days
from ..models import ApiToken, Item
from ..repo import ItemData, ListFilter
from ..security import equal_hash, hash_token
from .core import client_ip, get_db

router = APIRouter(prefix="/api/v1")
TOKEN_PREFIX = "exp_"
EXTERNAL_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,100}$")
MAX_BODY = 64 << 10


class ApiError(Exception):
    def __init__(self, status: int, message: str, headers: dict | None = None) -> None:
        super().__init__(message)
        self.status, self.message, self.headers = status, message, headers or {}


def api_error_response(exc: ApiError) -> JSONResponse:
    return JSONResponse({"error": exc.message}, status_code=exc.status, headers=exc.headers)


def _today(request: Request) -> date:
    s = request.app.state
    return s.clock().astimezone(s.cfg.zone).date()


def authenticate(scope: str):  # noqa: ANN201
    def dep(request: Request, db: Session = Depends(get_db)) -> ApiToken:
        st = request.app.state
        key = f"api:{client_ip(request)}"
        blocked, wait = st.api_limiter.blocked(key)
        if blocked:
            raise ApiError(429, "too many failed authentication attempts", {"Retry-After": str(int(wait) + 1)})
        header = request.headers.get("authorization", "")
        token = header.removeprefix("Bearer ").strip()
        if not header.startswith("Bearer ") or not token.startswith(TOKEN_PREFIX):
            st.api_limiter.fail(key)
            raise ApiError(401, "missing or malformed bearer token", {"WWW-Authenticate": 'Bearer realm="expirivo"'})
        hashed = hash_token(token)
        tok = repo.get_api_token_by_hash(db, hashed)
        if tok is None or not equal_hash(tok.token_hash, hashed):
            st.api_limiter.fail(key)
            raise ApiError(401, "invalid token", {"WWW-Authenticate": 'Bearer realm="expirivo", error="invalid_token"'})
        if scope == c.SCOPE_WRITE and tok.scope != c.SCOPE_WRITE:
            raise ApiError(403, "this token is read-only")
        tenancy.set_scope(db, tok.org_id)
        repo.touch_api_token(db, tok)
        db.commit()
        return tok

    return dep


read_auth = Depends(authenticate(c.SCOPE_READ))
write_auth = Depends(authenticate(c.SCOPE_WRITE))


def to_json(item: Item, today: date) -> dict:
    d = days_until(item.expiry_date, today)
    out = {
        "id": item.id,
        "name": item.name,
        "type": item.type,
        "owner": item.owner,
        "tags": item.tags,
        "expires_on": item.expiry_date.isoformat(),
        "days_left": d,
        "status": status_for_days(d).value,
        "source": item.source,
        "notes": item.notes,
        "renewal_link": item.renewal_link,
        "thresholds": item.threshold_list,
        "created_at": _iso(item.created_at),
        "updated_at": _iso(item.updated_at),
    }
    if item.external_id:
        out["external_id"] = item.external_id
    return out


def _iso(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


@router.get("/summary", dependencies=[read_auth])
def summary(request: Request, db: Session = Depends(get_db)):
    t = _today(request)
    counts = repo.status_counts(db, t)
    out: dict = {"date": t.isoformat(), "total": sum(counts.values())}
    for s in STATUSES:
        out[s.value] = counts[s]
    return out


@router.get("/items", dependencies=[read_auth])
def items(request: Request, db: Session = Depends(get_db)):
    q, t = request.query_params, _today(request)
    f = ListFilter(
        q=q.get("q", "").strip(),
        type=q.get("type", ""),
        tag=q.get("tag", ""),
        owner=q.get("owner", ""),
        sort=q.get("sort", "expiry"),
        today=t,
    )
    if not c.valid_type(f.type):
        f.type = ""
    f.status = next((s for s in STATUSES if s.value == q.get("status")), None)
    if f.sort not in ("expiry", "-expiry", "name", "-name"):
        f.sort = "expiry"
    f.page = _int(q.get("page"), 1, 1)
    f.page_size = min(_int(q.get("per_page"), 50, 1), 100)
    rows, total = repo.list_items(db, f)
    return {"items": [to_json(i, t) for i in rows], "total": total, "page": f.page, "per_page": f.page_size}


def _int(value: str | None, default: int, minimum: int) -> int:
    try:
        return max(int(value or default), minimum)
    except ValueError:
        return default


@router.get("/items/{item_id}", dependencies=[read_auth])
def item(item_id: int, request: Request, db: Session = Depends(get_db)):
    if item_id < 1:
        raise ApiError(400, "id must be a positive integer")
    found = repo.get_item(db, item_id)
    if found is None:
        raise ApiError(404, "item not found")
    return to_json(found, _today(request))


_FIELDS = {"name", "type", "owner", "tags", "expires_on", "notes", "renewal_link", "thresholds"}


def validate_input(body: object) -> ItemData:
    if not isinstance(body, dict):
        raise ApiError(400, "invalid JSON body: expected an object")
    extra = set(body) - _FIELDS
    if extra:
        raise ApiError(400, f"invalid JSON body: unknown field {sorted(extra)[0]!r}")
    name = str(body.get("name") or "").strip()
    typ = str(body.get("type") or "")
    owner = str(body.get("owner") or "").strip()
    notes = str(body.get("notes") or "").strip()
    link = str(body.get("renewal_link") or "").strip()
    if not name or len(name) > 200:
        raise ApiError(422, "name is required (max 200 characters)")
    if not c.valid_type(typ):
        raise ApiError(422, "type must be one of " + ", ".join(c.ITEM_TYPES))
    if len(owner) > 100:
        raise ApiError(422, "owner is too long (max 100 characters)")
    if len(notes) > 2000:
        raise ApiError(422, "notes are too long (max 2000 characters)")
    try:
        expiry = datetime.strptime(str(body.get("expires_on")), c.DATE_FORMAT).date()  # noqa: DTZ007
        if not 2000 <= expiry.year <= 2200:
            raise ValueError
    except ValueError:
        raise ApiError(422, "expires_on must be a date as YYYY-MM-DD") from None
    if link:
        u = urlsplit(link)
        if u.scheme not in ("http", "https") or not u.netloc or len(link) > 500:
            raise ApiError(422, "renewal_link must be an http(s) URL (max 500 characters)")
    tags = body.get("tags") or []
    if not isinstance(tags, list) or len(tags) > 20 or any(len(str(t)) > 40 for t in tags):
        raise ApiError(422, "tags must be a list of at most 20 tags of at most 40 characters")
    thr = body.get("thresholds") or []
    if not isinstance(thr, list) or any(
        not isinstance(t, int) or isinstance(t, bool) or not 1 <= t <= 365 for t in thr
    ):
        raise ApiError(422, "thresholds must be whole days between 1 and 365")
    return ItemData(
        name=name,
        type=typ,
        owner=owner,
        notes=notes,
        renewal_link=link,
        expiry_date=expiry,
        tags=[str(t) for t in tags],
        thresholds=sorted(set(thr), reverse=True),
    )


@router.put("/items/{external_id}")
async def put_item(external_id: str, request: Request, token: ApiToken = write_auth):
    """Create or update (idempotently) the API-managed item with this external id."""
    if not EXTERNAL_ID_RE.match(external_id):
        raise ApiError(400, "external id must be 1-100 characters from A-Z a-z 0-9 . _ : -")
    raw = await request.body()
    if len(raw) > MAX_BODY:
        raise ApiError(400, "request body is too large")
    try:
        body = json.loads(raw)
    except ValueError as e:
        raise ApiError(400, f"invalid JSON body: {e}") from e
    data = validate_input(body)
    data.external_id = external_id
    t = _today(request)

    def work() -> tuple[dict, bool]:
        with request.app.state.factory() as db:
            tenancy.set_scope(db, token.org_id)
            found, created = repo.upsert_external(db, c.SOURCE_API, data)
            db.commit()
            return to_json(found, t), created

    out, created = await run_in_threadpool(work)
    return JSONResponse(out, status_code=201 if created else 200)


@router.delete("/items/{external_id}", dependencies=[write_auth])
def delete_item(external_id: str, db: Session = Depends(get_db)):
    found = repo.get_item_by_external(db, c.SOURCE_API, external_id)
    if found is None:
        raise ApiError(404, "no API-managed item with this external id")
    repo.delete_item(db, found)
    db.commit()
    return Response(status_code=204)
