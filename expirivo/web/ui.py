"""Browser UI routes (cookies, CSRF). The JSON API lives in api.py."""

from __future__ import annotations

import logging
import threading
from collections import Counter
from dataclasses import dataclass, field
from datetime import date, datetime
from urllib.parse import urlencode

from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from sqlalchemy.orm import Session

from .. import constants as c
from .. import demo, notify, repo, secretbox, tenancy
from ..engine import STATUSES, Status, effective_thresholds
from ..models import User
from ..repo import ConflictError, ListFilter
from ..scheduler import (
    SETTING_DEFAULT_THRESHOLDS,
    SETTING_DIGEST_DAY,
    SETTING_DIGEST_ENABLED,
    SETTING_OWNER_EMAILS,
    default_thresholds,
)
from ..security import hash_token, new_token
from ..sources.rdap import validate_domain
from ..sources.tlsprobe import validate_target
from .core import (
    ENV,
    SESSION_COOKIE,
    AppError,
    audit,
    clear_cookie,
    client_ip,
    csrf_protect,
    fragment,
    get_db,
    is_htmx,
    optional_user,
    redirect,
    render,
    require_admin,
    require_editor,
    require_user,
    set_session_cookie,
)
from .views import (
    CURRENCY_RE,
    DISPOSABLE_EMAIL_DOMAINS,
    PAGE_SIZE,
    AccountForm,
    ChannelForm,
    ItemForm,
    name_errors,
    username_base,
    validate_account,
    view_item,
    view_items,
)

log = logging.getLogger("expirivo.web")
router = APIRouter()
# For the live email check in the browser, so the lists live in one place.
ENV.globals.update(
    disposable_domains=" ".join(sorted(DISPOSABLE_EMAIL_DOMAINS)),
)
protected = [Depends(csrf_protect)]


def today(request: Request) -> date:
    s = request.app.state
    return s.clock().astimezone(s.cfg.zone).date()


# ------------------------------------------------------------------- auth


def _setup_done(request: Request, db: Session) -> bool:
    state = request.app.state
    if state.gate.done:
        return True
    if repo.count_users(db) > 0:
        state.gate.done = True
    return state.gate.done


@router.get("/healthz")
def healthz(request: Request, db: Session = Depends(get_db)) -> Response:
    try:
        db.execute(__import__("sqlalchemy").text("SELECT 1"))
    except Exception:  # noqa: BLE001
        return Response(
            '{"status":"unavailable"}',
            status_code=503,
            media_type="application/json",
            headers={"Cache-Control": "no-store"},
        )
    return Response('{"status":"ok"}', media_type="application/json", headers={"Cache-Control": "no-store"})


def _free_username(db: Session, email: str) -> str:
    """An unused account name derived from the email, so the forms need not ask for one."""
    base = username_base(email)
    name, n = base, 1
    while name.lower() == demo.USERNAME or repo.get_user_by_username(db, name):
        n += 1
        name = f"{base}-{n}"
    return name


@router.get("/setup")
def setup_form(request: Request, db: Session = Depends(get_db), _u: User | None = Depends(optional_user)):
    if _setup_done(request, db):
        return redirect(request, "/login")
    return render(request, "setup.html", "Set up Expirivo", form=AccountForm())


@router.post("/setup", dependencies=protected)
def setup_submit(
    request: Request,
    username: str = Form(""),
    email: str = Form(""),
    password: str = Form(""),
    confirm: str = Form(""),
    first_name: str = Form(""),
    last_name: str = Form(""),
    db: Session = Depends(get_db),
    _u: User | None = Depends(optional_user),
):
    if _setup_done(request, db):
        raise AppError(403, "Setup already completed", "An administrator account already exists.")
    email = email.strip()
    # The form has no username field: it is derived from the email.
    form = AccountForm(username=username.strip() or _free_username(db, email), email=email)
    form.first_name, form.last_name = first_name.strip(), last_name.strip()
    form.errors = validate_account(form.username, form.email, password, confirm, True)
    form.errors.update(name_errors(form.first_name, form.last_name, True))
    if form.errors:
        return render(request, "setup.html", "Set up Expirivo", status=422, form=form)
    st = request.app.state
    new_key = ""
    if not st.box.ready:
        # First run without a configured key: create one now, outside the database.
        path = secretbox.key_path(st.cfg.master_key_file)
        new_key = secretbox.generate_key()
        try:
            secretbox.write_key_file(path, new_key)
        except OSError as e:
            log.error("cannot write master key file %s: %s", path, e)
            form.errors = {
                "form": f"Cannot create the master key file at {path} ({e.strerror or e}). "
                "Make that location writable, or set EXPIRIVO_MASTER_KEY or EXPIRIVO_MASTER_KEY_FILE."
            }
            return render(request, "setup.html", "Set up Expirivo", status=500, form=form)
        st.box.install(secretbox.decode_key(new_key))
    try:
        tenancy.set_scope(db, repo.default_org_id(db))
        admin = repo.create_first_admin(db, form.username, form.email, st.hasher.hash(password))
        admin.first_name, admin.last_name = form.first_name, form.last_name
        db.commit()
    except ConflictError as e:
        db.rollback()
        raise AppError(403, "Setup already completed", "An administrator account already exists.") from e
    st.gate.done = True
    if new_key:
        return render(
            request,
            "setup_key.html",
            "Save your master key",
            master_key=new_key,
            key_path=str(secretbox.key_path(st.cfg.master_key_file).resolve()),
        )
    return redirect(request, "/login")


def _login_page(request: Request, status: int = 200, username: str = "", error: str = "") -> HTMLResponse:
    prov = request.app.state.oidc
    return render(
        request,
        "login.html",
        "Sign in",
        status=status,
        username=username,
        error=error,
        oidc_name=prov.name if prov else "",
        demo=request.app.state.cfg.demo,
    )


@router.get("/login")
def login_form(request: Request, user: User | None = Depends(optional_user)):
    if user and not demo.is_guest(user):
        return redirect(request, "/")
    return _login_page(request)


@router.post("/demo", dependencies=protected)
def demo_login(request: Request, db: Session = Depends(get_db), _u: User | None = Depends(optional_user)):
    st = request.app.state
    if not st.cfg.demo:
        raise AppError(404, "Not found", "Guest access is not enabled.")
    guest = demo.guest_user(db, datetime.now(st.cfg.zone).date())
    if guest is None:
        db.rollback()
        raise AppError(403, "Demo unavailable", "This installation holds real data, so guest access is off.")
    resp = redirect(request, "/")
    start_session(request, db, guest, resp)
    return resp


def start_session(request: Request, db: Session, user: User, response: Response, action: str = "") -> None:
    """Sign the user in to their first organisation, recording ``action`` in its audit log."""
    org_id = next((i for i, _ in repo.user_organisations(db, user.id)), None)
    tenancy.set_scope(db, org_id)
    if action and org_id is not None:
        audit(db, user, action)
    token, hashed = new_token()
    repo.create_session(
        db,
        hashed,
        user.id,
        request.app.state.cfg.session_ttl,
        ip=client_ip(request),
        user_agent=request.headers.get("user-agent", ""),
        org_id=org_id,
    )
    db.commit()
    set_session_cookie(response, token, request.app.state.cfg.session_ttl)


@router.post("/login", dependencies=protected)
def login_submit(
    request: Request,
    username: str = Form(""),
    password: str = Form(""),
    db: Session = Depends(get_db),
    _u: User | None = Depends(optional_user),
):
    st = request.app.state
    username = username.strip()
    # A username never contains "@", but try it first for accounts created by single sign-on.
    user = repo.get_user_by_username(db, username)
    if user is None and "@" in username:
        user = repo.get_user_by_unique_email(db, username)
    # Count failures per account, so signing in by email and by username share one limit.
    keys = [f"ip:{client_ip(request)}", f"user:{(user.username if user else username).lower()}"]
    for k in keys:
        blocked, wait = st.limiter.blocked(k)
        if blocked:
            resp = _login_page(request, 429, username, "Too many failed attempts. Try again in a few minutes.")
            resp.headers["Retry-After"] = str(int(wait) + 1)
            return resp

    def fail() -> HTMLResponse:
        for k in keys:
            st.limiter.fail(k)
        return _login_page(request, 401, username, "Invalid email or password.")

    if user is None or user.disabled:
        st.hasher.dummy_verify(password)
        return fail()
    ok, rehash = st.hasher.verify(password, user.password_hash)
    if not ok:
        return fail()
    if rehash:
        user.password_hash = st.hasher.hash(password)
        db.commit()
    for k in keys:
        st.limiter.reset(k)
    if user.totp_enabled:
        from .extra import begin_two_factor

        return begin_two_factor(request, db, user)
    resp = redirect(request, "/")
    start_session(request, db, user, resp, "login")
    return resp


@router.post("/org/switch", dependencies=protected)
def org_switch(
    request: Request,
    org_id: int = Form(0),
    db: Session = Depends(get_db),
    user: User = Depends(require_user),
):
    """Look at another organisation the person belongs to."""
    row = repo.get_session(db, hash_token(request.cookies.get(SESSION_COOKIE, "")))
    if row is None or org_id not in [i for i, _ in request.state.orgs]:
        raise AppError(404, "Not found", "That organisation does not exist.")
    row.org_id = org_id
    db.commit()
    return redirect(request, "/")


# ---------------------------------------------------------------- account


def _account_page(request: Request, db: Session, user: User, status: int = 200, **data):
    from .extra import device_label

    current = hash_token(request.cookies.get(SESSION_COOKIE, ""))
    sessions = [
        {
            "id": row.token_hash,
            "device": device_label(row.user_agent),
            "ip": row.ip,
            "started": row.created_at,
            "current": row.token_hash == current,
        }
        for row in repo.list_user_sessions(db, user.id)
    ]
    return render(
        request,
        "account.html",
        "Account",
        "account",
        status=status,
        has_password=bool(user.password_hash),
        email_editable=request.app.state.oidc is None,
        profile_errors=data.pop("profile_errors", {}),
        password_errors=data.pop("password_errors", {}),
        email_value=data.pop("email_value", user.email),
        sessions=sessions,
        totp_enabled=user.totp_enabled,
        totp_pending=bool(user.totp_secret_enc) and not user.totp_enabled,
        recovery_left=len(repo.get_recovery_hashes(db, user.id)) if user.totp_enabled else 0,
        **data,
    )


@router.get("/account")
def account(request: Request, db: Session = Depends(get_db), user: User = Depends(require_user)):
    return _account_page(request, db, user)


@router.post("/account/profile", dependencies=protected)
def account_profile(
    request: Request,
    email: str = Form(""),
    first_name: str | None = Form(None),
    last_name: str | None = Form(None),
    currency: str | None = Form(None),
    db: Session = Depends(get_db),
    user: User = Depends(require_user),
):
    email = email.strip()
    first = user.first_name if first_name is None else first_name.strip()
    last = user.last_name if last_name is None else last_name.strip()
    code = user.currency if currency is None else currency.strip().upper()
    same_email = email.lower() == (user.email or "").lower()
    # With single sign-on enabled the email is how a person is matched to their account,
    # so only an administrator may change it.
    if request.app.state.oidc is not None and not same_email:
        raise AppError(
            403, "Not allowed", "Email addresses are managed by an administrator when single sign-on is enabled."
        )
    errs = validate_account("valid_name", email, "", "", False)
    errs = {k: v for k, v in errs.items() if k == "email"}
    if same_email:
        errs = {}  # an address the account already has stays, even from a provider no longer accepted
    if not errs and repo.email_in_use(db, email, user.id):
        errs["email"] = "Another account already uses this email address."
    errs.update(name_errors(first, last, False))
    if code and not CURRENCY_RE.fullmatch(code):
        errs["currency"] = "Use a 3 letter currency code such as USD."
    if errs:
        return _account_page(request, db, user, 422, profile_errors=errs, email_value=email)
    user.first_name, user.last_name, user.currency = first, last, code
    user.email = email
    audit(db, user, "account.profile" if same_email else "account.email")
    db.commit()
    return redirect(request, "/account?ok=profile")


@router.post("/account/password", dependencies=protected)
def account_password(
    request: Request,
    current_password: str = Form(""),
    password: str = Form(""),
    confirm: str = Form(""),
    db: Session = Depends(get_db),
    user: User = Depends(require_user),
):
    st = request.app.state
    if not user.password_hash:
        raise AppError(403, "Not allowed", "This account signs in through single sign-on and has no local password.")
    key = f"pw:{user.id}"
    blocked, wait = st.limiter.blocked(key)
    if blocked:
        resp = _account_page(
            request,
            db,
            user,
            429,
            password_errors={"current_password": "Too many failed attempts. Try again in a few minutes."},
        )
        resp.headers["Retry-After"] = str(int(wait) + 1)
        return resp
    ok, _ = st.hasher.verify(current_password, user.password_hash)
    if not ok:
        st.limiter.fail(key)
        return _account_page(
            request, db, user, 422, password_errors={"current_password": "The current password is not correct."}
        )
    errs = {
        k: v
        for k, v in validate_account("valid_name", "", password, confirm, True).items()
        if k in ("password", "confirm")
    }
    if not errs and password == current_password:
        errs["password"] = "Choose a password that is different from the current one."
    if errs:
        return _account_page(request, db, user, 422, password_errors=errs)
    st.limiter.reset(key)
    user.password_hash = st.hasher.hash(password)
    keep = hash_token(request.cookies.get(SESSION_COOKIE, ""))
    repo.delete_other_sessions(db, user.id, keep)
    audit(db, user, "account.password")
    db.commit()
    return redirect(request, "/account?ok=pwchanged")


@router.post("/logout", dependencies=protected)
def logout(request: Request, db: Session = Depends(get_db), _u: User | None = Depends(optional_user)):
    token = request.cookies.get(SESSION_COOKIE, "")
    if token:
        repo.delete_session(db, hash_token(token))
        db.commit()
    resp = redirect(request, "/login")
    clear_cookie(resp, SESSION_COOKIE)
    return resp


# -------------------------------------------------------------- dashboard


@router.get("/")
def dashboard(
    request: Request, env: str = "", db: Session = Depends(get_db), user: User = Depends(require_user)
) -> Response:
    """Home answers one question: what needs doing, soonest first."""
    t = today(request)
    env = env if env in c.ENVIRONMENTS else ""
    active = view_items(repo.all_items(db), t)
    envs = [e for e in c.ENVIRONMENTS if any(v.item.attrs.get("environment") == e for v in active)]
    if env:
        active = [v for v in active if v.item.attrs.get("environment") == env]
    active.sort(key=lambda v: (v.item.expiry_date, v.item.name.lower()))
    counts = Counter(v.status for v in active)
    expired, due7, due30 = (counts[s] for s in STATUSES[:3])
    hour = request.app.state.clock().astimezone(request.app.state.cfg.zone).hour
    greeting = "Good morning" if hour < 12 else "Good afternoon" if hour < 18 else "Good evening"
    summary = repo.expiry_summary(db, t)
    return render(
        request,
        "dashboard.html",
        "Home",
        "dashboard",
        greeting=greeting,
        env=env,
        envs=envs,
        total=len(active),
        tracked=repo.status_counts(db, t),
        urgent=expired + due7,
        expired_count=expired,
        due7_count=due7,
        due30_count=due30,
        healthy_count=counts[STATUSES[3]],
        attention=[v for v in active if v.status in STATUSES[:3]][:10],
        up_next=next((v for v in active if v.days >= 0), None),
        spend_year=[] if env else summary["spend_year"],
        spend_90=summary["spend_90"],
    )


# ------------------------------------------------------------------ items


async def _item_form_fields(
    request: Request,
    name: str = Form(""),
    type: str = Form("certificate"),
    owner: str = Form(""),  # noqa: A002
    tags: str = Form(""),
    expiry_date: str = Form(""),
    notes: str = Form(""),
    renewal_link: str = Form(""),
    thresholds: str = Form(""),
    owner_email: str = Form(""),
    cost: str = Form(""),
    currency: str = Form(""),
) -> ItemForm:
    posted = await request.form()
    attrs = {k[5:]: str(val) for k, val in posted.items() if k.startswith("attr_")}
    return ItemForm(
        attrs=attrs,
        name=name,
        type=type,
        owner=owner,
        tags=tags,
        expiry_date=expiry_date,
        notes=notes,
        renewal_link=renewal_link,
        thresholds=thresholds,
        owner_email=owner_email,
        cost=cost,
        currency=currency,
    )


def parse_filter(request: Request, t: date, user: User | None = None) -> ListFilter:
    """The list filter described by the query string (also used by the CSV export)."""
    q = request.query_params
    f = ListFilter(
        q=q.get("q", "").strip(),
        type=q.get("type", ""),
        tag=q.get("tag", ""),
        owner=q.get("owner", ""),
        sort=q.get("sort", "expiry"),
        page_size=PAGE_SIZE,
        today=t,
    )
    if not c.valid_type(f.type):
        f.type = ""
    f.status = next((s for s in STATUSES if s.value == q.get("status")), None)
    f.archived = q.get("archived") == "1"
    if q.get("mine") == "1" and user is not None:
        f.mine_names = [n for n in (user.username.lower(), user.email.lower(), user.display_name.lower()) if n]
    if f.sort not in repo.SORTS:
        f.sort = "expiry"
    try:
        f.page = max(int(q.get("page", "1")), 1)
    except ValueError:
        f.page = 1
    return f


BOARD_LIMIT = 100
LANES = (
    ("overdue", "Overdue", "Already expired"),
    ("week", "This week", "Within 7 days"),
    ("month", "This month", "8 to 30 days"),
    ("later", "Later", "More than 30 days"),
)


def _lanes(views: list) -> list[dict]:
    """Group item views into the urgency lanes of the board view."""
    buckets: dict[str, list] = {key: [] for key, _, _ in LANES}
    for v in views:
        key = "overdue" if v.days < 0 else "week" if v.days <= 7 else "month" if v.days <= 30 else "later"
        buckets[key].append(v)
    return [{"key": k, "label": label, "hint": hint, "views": buckets[k]} for k, label, hint in LANES]


def _drop_unused_currency(form: ItemForm, user: User) -> None:
    """The form offers the person's default currency; without a cost there is nothing to keep it for."""
    if not form.cost.strip() and form.currency.strip().upper() == user.currency:
        form.currency = ""


def _fill_owner_email(db: Session, form: ItemForm) -> None:
    """If the owner names a user who has an email address and none was typed, use theirs."""
    if form.owner.strip() and not form.owner_email.strip():
        form.owner_email = repo.resolve_owner_email(db, form.owner)


@router.get("/items")
def item_list(request: Request, db: Session = Depends(get_db), user: User = Depends(require_user)):
    q = request.query_params
    t = today(request)
    f = parse_filter(request, t, user)
    board = q.get("view") == "board"
    if board:  # the board shows one screenful per lane instead of pages
        f.page, f.page_size, f.sort = 1, BOARD_LIMIT, "expiry"
    items, total = repo.list_items(db, f)
    pages = max((total + PAGE_SIZE - 1) // PAGE_SIZE, 1)
    if not board and f.page > pages:  # out of range: show the last page
        f.page = pages
        items, total = repo.list_items(db, f)
    owners, tag_list = repo.facets(db)
    base = {k: q[k] for k in ("q", "type", "tag", "owner", "status", "mine", "archived", "view") if q.get(k)}
    base["sort"] = f.sort

    def url(page: int) -> str:
        return "/items?" + urlencode({**base, "page": page})

    filter_query = urlencode({k: v for k, v in base.items() if k != "sort" or v != "expiry"})
    sort_links = {}
    for key, label in (("name", "Item"), ("owner", "Owner"), ("expiry", "Time left")):
        nxt = f"-{key}" if f.sort == key else key
        arrow = " \u25b2" if f.sort == key else " \u25bc" if f.sort == f"-{key}" else ""
        sort_links[key] = {"label": label, "url": "/items?" + urlencode({**base, "sort": nxt}), "arrow": arrow}

    ctx = {
        "items": view_items(items, t),
        "total": total,
        "q": f.q,
        "type_": f.type,
        "tag": f.tag,
        "owner": f.owner,
        "status_filter": f.status.value if f.status else "",
        "sort": f.sort,
        "owners": owners,
        "tag_list": tag_list,
        "page": f.page,
        "pages": pages,
        "prev_url": url(f.page - 1) if f.page > 1 else "",
        "next_url": url(f.page + 1) if f.page < pages else "",
        "statuses": STATUSES,
        "filtered": bool(f.q or f.type or f.tag or f.owner or f.status or f.mine_names or f.archived),
        "archived_view": f.archived,
        "view": "board" if board else "list",
        "lanes": _lanes(view_items(items, t)) if board else [],
        "board_cut": board and total > BOARD_LIMIT,
        "mine": bool(f.mine_names),
        "sort_links": sort_links,
        "filter_query": filter_query,
        "saved_filters": repo.list_saved_filters(db, user.id),
        "return_to": "/items" + ("?" + request.url.query if request.url.query else ""),
        "export_url": "/items/export.csv" + ("?" + filter_query if filter_query else ""),
    }
    if is_htmx(request):
        return fragment(request, "_items_board.html" if board else "_items_table.html", **ctx)
    return render(request, "items.html", "Items", "items", **ctx)


def _form_ctx(db: Session, user: User) -> dict:
    """Suggestions for the item form: existing tags, and owner names (you, other people, then owners in use)."""
    owners, tags = repo.facets(db)
    users = [u for u in repo.list_users(db) if not u.disabled]
    others = sorted({*(u.display_name for u in users if u.id != user.id), *owners}, key=str.lower)
    people = [{"name": u.display_name, "username": u.username, "email": u.email} for u in users if u.email]
    return {
        "all_tags": tags,
        "owner_self": user.display_name,
        "owner_options": [o for o in others if o != user.display_name],
        "owner_people": people,
        "type_fields": c.TYPE_FIELDS,
        "common_fields": c.COMMON_FIELDS,
        "name_hints": c.NAME_HINTS,
    }


def _form_response(
    request: Request, form: ItemForm, title: str, status: int = 200, ctx: dict | None = None
) -> HTMLResponse:
    ctx = ctx or {}
    if is_htmx(request):
        return fragment(request, "_item_form.html", status=status, form=form, **ctx)
    return render(request, "item_form.html", title, "items", status=status, form=form, **ctx)


@router.get("/items/new")
def item_new(request: Request, db: Session = Depends(get_db), user: User = Depends(require_editor)):
    form = ItemForm()
    src = request.query_params.get("copy", "")
    if src.isdigit() and (original := repo.get_item(db, int(src))) is not None:
        form = ItemForm.from_item(original)  # a duplicate: same fields, saved as a new item
        form.id, form.editing, form.name = 0, False, f"{original.name} (copy)"[:200]
    form.currency = form.currency or user.currency
    ctx = _form_ctx(db, user)
    if is_htmx(request):
        return fragment(request, "_item_form_modal.html", form=form, **ctx)
    return render(request, "item_form.html", "New item", "items", form=form, **ctx)


@router.post("/items", dependencies=protected)
def item_create(
    request: Request,
    form: ItemForm = Depends(_item_form_fields),
    db: Session = Depends(get_db),
    user: User = Depends(require_editor),
):
    _fill_owner_email(db, form)
    _drop_unused_currency(form, user)
    data = form.validate()
    if data is None:
        return _form_response(request, form, "New item", 422, _form_ctx(db, user))
    item = repo.create_item(db, data, c.SOURCE_UI)
    audit(db, user, "item.create", item.name)
    db.commit()
    return redirect(request, f"/items/{item.id}?ok=created")


def _load_item(db: Session, item_id: int):  # noqa: ANN202
    item = repo.get_item(db, item_id)
    if item is None:
        raise AppError(404, "Item not found", "That item does not exist.")
    return item


def _require_ui_item(item, verb: str) -> None:  # noqa: ANN001
    if item.source != c.SOURCE_UI:
        raise AppError(403, "Read-only item", f"This item is managed by {item.source} and cannot be {verb} here.")


@router.get("/items/{item_id}")
def item_detail(item_id: int, request: Request, db: Session = Depends(get_db), user: User = Depends(require_user)):
    item = _load_item(db, item_id)
    v = view_item(item, today(request))
    thresholds = effective_thresholds(item.threshold_list, default_thresholds(db))
    return render(
        request,
        "item_detail.html",
        item.name,
        "items",
        v=v,
        details=[
            (spec["label"], item.attrs[spec["key"]])
            for spec in [*c.TYPE_FIELDS.get(item.type, []), *c.COMMON_FIELDS]
            if (item.attrs or {}).get(spec["key"])
        ],
        thresholds=thresholds,
        custom=bool(item.threshold_list),
        alerts=repo.list_alerts(db, item.id),
        renewals=repo.list_renewals(db, item.id),
        snoozed=bool(item.snoozed_until and item.snoozed_until >= today(request)),
        read_only=item.source != c.SOURCE_UI,
    )


@router.get("/items/{item_id}/edit")
def item_edit(item_id: int, request: Request, db: Session = Depends(get_db), user: User = Depends(require_editor)):
    item = _load_item(db, item_id)
    _require_ui_item(item, "edited")
    form = ItemForm.from_item(item)
    form.currency = form.currency or user.currency
    ctx = _form_ctx(db, user)
    if is_htmx(request):
        return fragment(request, "_item_form_modal.html", form=form, **ctx)
    return render(request, "item_form.html", f"Edit {item.name}", "items", form=form, **ctx)


@router.post("/items/{item_id}", dependencies=protected)
def item_update(
    item_id: int,
    request: Request,
    form: ItemForm = Depends(_item_form_fields),
    db: Session = Depends(get_db),
    user: User = Depends(require_editor),
):
    item = _load_item(db, item_id)
    _require_ui_item(item, "edited")
    form.id, form.editing = item.id, True
    _fill_owner_email(db, form)
    _drop_unused_currency(form, user)
    data = form.validate()
    if data is None:
        return _form_response(request, form, f"Edit {item.name}", 422, _form_ctx(db, user))
    repo.update_item(db, item, data)
    audit(db, user, "item.update", item.name)
    db.commit()
    return redirect(request, f"/items/{item.id}?ok=saved")


@router.post("/items/{item_id}/archive", dependencies=protected)
def item_archive(item_id: int, request: Request, db: Session = Depends(get_db), user: User = Depends(require_editor)):
    item = _load_item(db, item_id)
    _require_ui_item(item, "archived")
    repo.set_archived(db, item, True)
    audit(db, user, "item.archive", item.name)
    db.commit()
    return redirect(request, "/items?ok=archived")


@router.post("/items/{item_id}/restore", dependencies=protected)
def item_restore(item_id: int, request: Request, db: Session = Depends(get_db), user: User = Depends(require_editor)):
    item = _load_item(db, item_id)
    _require_ui_item(item, "restored")
    repo.set_archived(db, item, False)
    audit(db, user, "item.restore", item.name)
    db.commit()
    return redirect(request, f"/items/{item.id}?ok=restored")


@router.get("/items/{item_id}/delete")
def item_delete_confirm(
    item_id: int, request: Request, db: Session = Depends(get_db), user: User = Depends(require_admin)
):
    item = _load_item(db, item_id)
    _require_ui_item(item, "deleted")
    if is_htmx(request):
        return fragment(request, "_item_delete_modal.html", item=item)
    return render(request, "item_delete.html", f"Delete {item.name}", "items", item=item)


@router.post("/items/{item_id}/delete", dependencies=protected)
def item_delete(item_id: int, request: Request, db: Session = Depends(get_db), user: User = Depends(require_admin)):
    item = _load_item(db, item_id)
    _require_ui_item(item, "deleted")
    audit(db, user, "item.delete", item.name)
    repo.delete_item(db, item)
    db.commit()
    return redirect(request, "/items?ok=deleted")


# --------------------------------------------------------------- settings


def _settings_page(request: Request, db: Session, status: int = 200, thresholds: str | None = None, error: str = ""):
    if thresholds is None:
        thresholds = c.format_thresholds(default_thresholds(db))
    return render(
        request,
        "settings.html",
        "Settings",
        "settings",
        status=status,
        thresholds=thresholds,
        thresholds_error=error,
        channels=repo.list_channels(db),
        owner_emails=repo.get_setting(db, SETTING_OWNER_EMAILS, "1") != "0",
        has_smtp=any(ch.kind == c.CHANNEL_SMTP and ch.enabled for ch in repo.list_channels(db)),
        digest_enabled=repo.get_setting(db, SETTING_DIGEST_ENABLED) == "1",
        digest_day=int(repo.get_setting(db, SETTING_DIGEST_DAY, "0") or 0),
        weekdays=["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"],
    )


@router.get("/settings")
def settings(request: Request, db: Session = Depends(get_db), user: User = Depends(require_admin)):
    return _settings_page(request, db)


@router.post("/settings/thresholds", dependencies=protected)
def settings_thresholds(
    request: Request, thresholds: str = Form(""), db: Session = Depends(get_db), user: User = Depends(require_admin)
):
    try:
        parsed = c.parse_thresholds(thresholds)
        if not parsed:
            raise c.ThresholdError("enter at least one threshold, for example 30,14,7,1")
    except c.ThresholdError as e:
        return _settings_page(request, db, 422, thresholds, str(e))
    repo.set_setting(db, SETTING_DEFAULT_THRESHOLDS, c.format_thresholds(parsed))
    audit(db, user, "settings.thresholds", c.format_thresholds(parsed))
    db.commit()
    return redirect(request, "/settings?ok=thr")


# --------------------------------------------------------------- channels


def _channel_form_from(ch) -> ChannelForm:  # noqa: ANN001
    cfg = ch.config or {}
    return ChannelForm(
        kind=ch.kind,
        id=ch.id,
        name=ch.name,
        enabled=ch.enabled,
        editing=True,
        host=cfg.get("host", ""),
        port=cfg.get("port", "587"),
        security=cfg.get("security", "starttls"),
        username=cfg.get("username", ""),
        from_addr=cfg.get("from", ""),
        to=cfg.get("to", ""),
        cc=cfg.get("cc", ""),
        bcc=cfg.get("bcc", ""),
        owners=cfg.get("owners", ""),
        secret_saved=bool(ch.secret_enc),
    )


def _channel_response(request: Request, form: ChannelForm, title: str, status: int = 200) -> HTMLResponse:
    if is_htmx(request):
        return fragment(request, "_channel_form.html", status=status, form=form)
    return render(request, "channel_form.html", title, "settings", status=status, form=form)


@router.get("/settings/channels/new")
def channel_new(request: Request, kind: str = c.CHANNEL_WEBHOOK, user: User = Depends(require_admin)):
    if kind not in (c.CHANNEL_SMTP, c.CHANNEL_WEBHOOK):
        kind = c.CHANNEL_WEBHOOK
    form = ChannelForm(kind=kind)
    if is_htmx(request):
        return fragment(request, "_channel_form_modal.html", form=form)
    return render(request, "channel_form.html", "New channel", "settings", form=form)


def _load_channel(db: Session, channel_id: int):  # noqa: ANN202
    ch = repo.get_channel(db, channel_id)
    if ch is None:
        raise AppError(404, "Channel not found", "That channel does not exist.")
    return ch


@router.get("/settings/channels/{channel_id}/edit")
def channel_edit(channel_id: int, request: Request, db: Session = Depends(get_db), user: User = Depends(require_admin)):
    form = _channel_form_from(_load_channel(db, channel_id))
    if is_htmx(request):
        return fragment(request, "_channel_form_modal.html", form=form)
    return render(request, "channel_form.html", "Edit channel", "settings", form=form)


def _parse_channel(request: Request, form: ChannelForm, fields: dict, existing) -> tuple[dict, str] | None:  # noqa: ANN001
    """Validate a channel form. Returns (config, secret_enc) when valid, else None (errors on the form)."""
    form.errors = {}
    form.name = fields["name"].strip()
    form.enabled = fields["enabled"] == "on"
    if not form.name or len(form.name) > 80:
        form.errors["name"] = "Enter a name of up to 80 characters."
    secret, config = "", {}
    if form.kind == c.CHANNEL_WEBHOOK:
        secret = fields["webhook_url"].strip()
        if not secret and existing is None:
            form.errors["webhook_url"] = "Enter the webhook URL."
        elif secret:
            err = notify.validate_webhook_url(secret)
            if err:
                form.errors["webhook_url"] = err
    else:
        form.host, form.port = fields["host"].strip(), fields["port"].strip()
        form.security, form.username = fields["security"], fields["username"].strip()
        form.from_addr, form.to = fields["from_addr"].strip(), fields["to"].strip()
        form.cc, form.bcc = fields["cc"].strip(), fields["bcc"].strip()
        secret = fields["password"]
        if not form.host:
            form.errors["host"] = "Enter the SMTP host."
        if not (form.port.isdigit() and 1 <= int(form.port) <= 65535):
            form.errors["port"] = "Enter a port between 1 and 65535."
        if form.security not in (notify.SMTP_STARTTLS, notify.SMTP_TLS, notify.SMTP_NONE):
            form.errors["security"] = "Choose a connection security mode."
        if form.username and form.security == notify.SMTP_NONE:
            form.errors["security"] = "Credentials cannot be sent without TLS."
        try:
            notify.parse_addresses(form.from_addr)
        except ValueError:
            form.errors["from_addr"] = "Enter a valid sender address."
        try:
            notify.parse_addresses(form.to)
        except ValueError as e:
            form.errors["to"] = str(e)
        for key, value in (("cc", form.cc), ("bcc", form.bcc)):
            try:
                notify.parse_addresses(value, allow_empty=True)
            except ValueError as e:
                form.errors[key] = str(e)
        config = {
            "host": form.host,
            "port": form.port,
            "security": form.security,
            "username": form.username,
            "from": form.from_addr,
            "to": form.to,
            "cc": form.cc,
            "bcc": form.bcc,
        }
    form.owners = ", ".join(o.strip() for o in fields["owners"].replace(";", ",").split(",") if o.strip())
    if len(form.owners) > 400:
        form.errors["owners"] = "Use at most 400 characters."
    config["owners"] = form.owners
    if form.errors:
        return None
    if secret:
        return config, request.app.state.box.seal(secret)
    return config, existing.secret_enc if existing is not None else ""


def _channel_fields(
    name: str = Form(""),
    enabled: str = Form(""),
    webhook_url: str = Form(""),
    host: str = Form(""),
    port: str = Form(""),
    security: str = Form(""),
    username: str = Form(""),
    from_addr: str = Form(""),
    to: str = Form(""),
    cc: str = Form(""),
    bcc: str = Form(""),
    owners: str = Form(""),
    password: str = Form(""),
) -> dict:
    return {
        "name": name,
        "enabled": enabled,
        "webhook_url": webhook_url,
        "host": host,
        "port": port,
        "security": security,
        "username": username,
        "from_addr": from_addr,
        "to": to,
        "cc": cc,
        "bcc": bcc,
        "owners": owners,
        "password": password,
    }


@router.post("/settings/channels", dependencies=protected)
def channel_create(
    request: Request,
    kind: str = Form(""),
    fields: dict = Depends(_channel_fields),
    db: Session = Depends(get_db),
    user: User = Depends(require_admin),
):
    if kind not in (c.CHANNEL_SMTP, c.CHANNEL_WEBHOOK):
        raise AppError(400, "Bad request", "Unknown channel kind.")
    form = ChannelForm(kind=kind)
    parsed = _parse_channel(request, form, fields, None)
    if parsed:
        try:
            repo.create_channel(db, form.name, kind, parsed[0], parsed[1], form.enabled)
            audit(db, user, "channel.create", form.name)
            db.commit()
            return redirect(request, "/settings?ok=channel")
        except ConflictError:
            db.rollback()
            form.errors["name"] = "A channel with this name already exists."
    return _channel_response(request, form, "New channel", 422)


@router.post("/settings/channels/{channel_id}", dependencies=protected)
def channel_update(
    channel_id: int,
    request: Request,
    fields: dict = Depends(_channel_fields),
    db: Session = Depends(get_db),
    user: User = Depends(require_admin),
):
    ch = _load_channel(db, channel_id)
    form = ChannelForm(kind=ch.kind, id=ch.id, editing=True, secret_saved=bool(ch.secret_enc))
    parsed = _parse_channel(request, form, fields, ch)
    if parsed:
        try:
            repo.update_channel(db, ch, form.name, parsed[0], parsed[1], form.enabled)
            audit(db, user, "channel.update", form.name)
            db.commit()
            return redirect(request, "/settings?ok=channel")
        except ConflictError:
            db.rollback()
            form.errors["name"] = "A channel with this name already exists."
    return _channel_response(request, form, "Edit channel", 422)


@router.post("/settings/channels/{channel_id}/delete", dependencies=protected)
def channel_delete(
    channel_id: int, request: Request, db: Session = Depends(get_db), user: User = Depends(require_admin)
):
    repo_ch = repo.get_channel(db, channel_id)
    if repo_ch:
        audit(db, user, "channel.delete", repo_ch.name)
        repo.delete_channel(db, repo_ch)
        db.commit()
    return redirect(request, "/settings?ok=chdel")


@router.post("/settings/channels/{channel_id}/test", dependencies=protected)
def channel_test(channel_id: int, request: Request, db: Session = Depends(get_db), user: User = Depends(require_admin)):
    ch = _load_channel(db, channel_id)
    st = request.app.state
    try:
        notifier = notify.build(ch, st.box, allow_private=st.cfg.allow_private_targets)
        notifier.send(
            notify.Message(
                subject="[Expirivo] Test notification",
                body="This is a test message from Expirivo. If you can read it, this channel works.",
                test=True,
                item_name="Test item",
                days_left=30,
                threshold=30,
            )
        )
        ok, message = True, "Test message sent."
    except Exception as e:  # noqa: BLE001 - shown to the admin; never includes secrets
        ok, message = False, f"Test failed: {e}"
    if is_htmx(request):
        return fragment(request, "_test_result.html", ok=ok, message=message)
    raise AppError(200, "Test result", message)


# ------------------------------------------------------------------ users


@dataclass
class UsersView:
    form: AccountForm = field(default_factory=AccountForm)
    row_error: str = ""


def _users_page(request: Request, db: Session, status: int = 200, form: AccountForm | None = None, row_error: str = ""):
    return render(
        request,
        "users.html",
        "Users",
        "settings",
        status=status,
        users=repo.list_users(db),
        form=form or AccountForm(),
        row_error=row_error,
    )


@router.get("/settings/users")
def users(request: Request, db: Session = Depends(get_db), user: User = Depends(require_admin)):
    return _users_page(request, db)


@router.post("/settings/users", dependencies=protected)
def user_create(
    request: Request,
    username: str = Form(""),
    email: str = Form(""),
    role: str = Form(""),
    password: str = Form(""),
    confirm: str = Form(""),
    first_name: str = Form(""),
    last_name: str = Form(""),
    db: Session = Depends(get_db),
    user: User = Depends(require_admin),
):
    email = email.strip()
    form = AccountForm(username=username.strip() or _free_username(db, email), email=email)
    form.first_name, form.last_name = first_name.strip(), last_name.strip()
    form.errors = validate_account(form.username, form.email, password, confirm, True)
    form.errors.update(name_errors(form.first_name, form.last_name, True))
    if role not in c.ROLES:
        form.errors["role"] = "Choose a role."
    if "email" not in form.errors and repo.email_in_use(db, form.email, 0):
        form.errors["email"] = "Another account already uses this email address."
    if form.errors:
        return _users_page(request, db, 422, form)
    try:
        new = repo.create_user(db, form.username, form.email, request.app.state.hasher.hash(password), role)
        new.first_name, new.last_name = form.first_name, form.last_name
        audit(db, user, "user.create", form.username, role)
        db.commit()
    except ConflictError:
        db.rollback()
        form.errors["username"] = "That username is taken."
        return _users_page(request, db, 422, form)
    return redirect(request, "/settings/users?ok=user")


def _target_user(db: Session, user_id: int) -> User:
    u = repo.get_member(db, user_id)
    if u is None:
        raise AppError(404, "User not found", "That user does not exist.")
    return u


def require_own_account(db: Session, u: User) -> None:
    """An administrator must not take over or lock an account that another organisation also relies on."""
    if repo.is_shared_account(db, u.id):
        raise AppError(403, "Not allowed", "This person also belongs to another organisation.")


def _last_admin(db: Session, u: User) -> bool:
    return u.role == c.ROLE_ADMIN and not u.disabled and repo.count_active_admins(db) <= 1


@router.post("/settings/users/{user_id}/role", dependencies=protected)
def user_role(
    user_id: int,
    request: Request,
    role: str = Form(""),
    db: Session = Depends(get_db),
    user: User = Depends(require_admin),
):
    u = _target_user(db, user_id)
    if role not in c.ROLES:
        raise AppError(400, "Bad request", "Unknown role.")
    if role != u.role and u.role == c.ROLE_ADMIN and _last_admin(db, u):
        return _users_page(request, db, 409, row_error="At least one active administrator is required.")
    repo.set_role(db, u, role)
    audit(db, user, "user.role", u.username, role)
    db.commit()
    return redirect(request, "/settings/users?ok=userupd")


@router.post("/settings/users/{user_id}/status", dependencies=protected)
def user_status(
    user_id: int,
    request: Request,
    disabled: str = Form(""),
    db: Session = Depends(get_db),
    user: User = Depends(require_admin),
):
    u = _target_user(db, user_id)
    require_own_account(db, u)
    disable = disabled == "1"
    if disable and _last_admin(db, u):
        return _users_page(request, db, 409, row_error="At least one active administrator is required.")
    repo.set_user_disabled(db, u, disable)
    audit(db, user, "user.disable" if disable else "user.enable", u.username)
    db.commit()
    return redirect(request, "/settings/users?ok=userupd")


@router.post("/settings/users/{user_id}/password", dependencies=protected)
def user_password(
    user_id: int,
    request: Request,
    password: str = Form(""),
    confirm: str = Form(""),
    db: Session = Depends(get_db),
    user: User = Depends(require_admin),
):
    u = _target_user(db, user_id)
    require_own_account(db, u)
    errs = validate_account(u.username, "", password, confirm, True)
    if "password" in errs or "confirm" in errs:
        return _users_page(
            request, db, 422, row_error=f"Password for {u.username}: {errs.get('password') or errs.get('confirm')}"
        )
    u.password_hash = request.app.state.hasher.hash(password)
    repo.delete_user_sessions(db, u.id)
    audit(db, user, "user.password_reset", u.username)
    db.commit()
    return redirect(request, "/settings/users?ok=userupd")


# ---------------------------------------------------------------- targets


@dataclass
class TargetKind:
    kind: str
    source: str
    path: str
    nav: str
    title: str
    blurb: str
    notice: str
    label: str
    placeholder: str
    empty: str
    validate: object
    normalize: object


TLS_KIND = TargetKind(
    c.TARGET_TLS,
    c.SOURCE_TLS,
    "/settings/probes",
    "probes",
    "TLS probe targets",
    "Expirivo connects to these TLS endpoints, reads the leaf certificate expiry date and keeps an item up to date "
    "for each. Items created this way are read-only. Probes run about once an hour.",
    "Probes connect to the hosts you list from the Expirivo server. Only administrators can manage them, and "
    "private, loopback and link-local addresses are blocked unless the operator allows them.",
    "Host and port",
    "example.com:443",
    "Add a host and port, for example example.com:443.",
    validate_target,
    str.lower,
)
RDAP_KIND = TargetKind(
    c.TARGET_RDAP,
    c.SOURCE_RDAP,
    "/settings/domains",
    "domains",
    "Domains (RDAP)",
    "Expirivo asks the registry (through RDAP) when each domain registration expires and keeps an item up to date "
    "for it. Items created this way are read-only. Domains are checked a few times a day. Some country-code "
    "registries do not offer RDAP; the result column says so.",
    "Lookups go to registry servers published by IANA, not to addresses you enter. Only administrators can "
    "manage this list.",
    "Domain name",
    "example.com",
    "Add a domain name, for example example.com.",
    validate_domain,
    lambda s: s.lower().removesuffix("."),
)
MAX_TARGETS = 200


@dataclass
class TargetForm:
    value: str = ""
    owner: str = ""
    tags: str = ""
    errors: dict[str, str] = field(default_factory=dict)


def refresh_async(request: Request, source: str) -> None:
    org_id = request.state.org_id
    sched = request.app.state.scheduler
    if sched is None:
        return

    def run() -> None:
        try:
            sched.refresh_by_name(source, org_id)
        except Exception as e:  # noqa: BLE001 - the scheduler also records failures on each target
            log.warning("background refresh failed source=%s err=%s", source, e)

    threading.Thread(target=run, daemon=True).start()


def _targets_page(request: Request, db: Session, k: TargetKind, status: int = 200, form: TargetForm | None = None):
    return render(
        request,
        "probes.html",
        k.title,
        "sources",
        status=status,
        k=k,
        targets=repo.list_targets(db, k.kind),
        form=form or TargetForm(),
    )


def _register_target_routes(k: TargetKind) -> None:
    @router.get(k.path, name=f"targets_{k.kind}")
    def listing(request: Request, db: Session = Depends(get_db), user: User = Depends(require_admin)):
        return _targets_page(request, db, k)

    @router.post(k.path, dependencies=protected, name=f"targets_create_{k.kind}")
    def create(
        request: Request,
        value: str = Form(""),
        owner: str = Form(""),
        tags: str = Form(""),
        db: Session = Depends(get_db),
        user: User = Depends(require_admin),
    ):
        form = TargetForm(value=value.strip(), owner=owner.strip(), tags=tags)
        norm = k.normalize(form.value)
        err = k.validate(norm)
        if err:
            form.errors["value"] = err
        if len(form.owner) > 100:
            form.errors["owner"] = "Use at most 100 characters."
        if repo.count_targets(db, k.kind) >= MAX_TARGETS:
            form.errors["value"] = "The limit of 200 targets is reached."
        if form.errors:
            return _targets_page(request, db, k, 422, form)
        try:
            repo.create_target(db, k.kind, norm, form.owner, tags.split(","))
            db.commit()
        except ConflictError:
            db.rollback()
            form.errors["value"] = "This target already exists."
            return _targets_page(request, db, k, 422, form)
        refresh_async(request, k.source)
        return redirect(request, k.path + "?ok=probe")

    @router.post(k.path + "/refresh", dependencies=protected, name=f"targets_refresh_{k.kind}")
    def refresh(request: Request, user: User = Depends(require_admin)):
        refresh_async(request, k.source)
        return redirect(request, k.path + "?ok=probe")

    @router.post(k.path + "/{target_id}/delete", dependencies=protected, name=f"targets_delete_{k.kind}")
    def delete(target_id: int, request: Request, db: Session = Depends(get_db), user: User = Depends(require_admin)):
        t = repo.get_target(db, target_id)
        if t and t.kind == k.kind:
            repo.delete_target(db, t)
            db.commit()
        refresh_async(request, k.source)
        return redirect(request, k.path + "?ok=probedel")


for _k in (TLS_KIND, RDAP_KIND):
    _register_target_routes(_k)


@router.get("/sources")
def sources_page(request: Request, db: Session = Depends(get_db), user: User = Depends(require_admin)) -> Response:
    """Every way expiry dates can arrive without being typed."""
    cfg = request.app.state.cfg
    # Entra and the inventory file are configured on the server, so only its own organisation has them.
    own = request.state.org_id == repo.default_org_id(db)
    return render(
        request,
        "sources.html",
        "Sources",
        "sources",
        hosts=repo.count_targets(db, c.TARGET_TLS),
        domains=repo.count_targets(db, c.TARGET_RDAP),
        tokens=len(repo.list_api_tokens(db)),
        entra=own and bool(cfg.entra_tenant_id and cfg.entra_client_id),
        inventory=own and bool(cfg.inventory_file),
    )


# ----------------------------------------------------------------- tokens

TOKEN_PREFIX = "exp_"


def _tokens_page(request: Request, db: Session, status: int = 200, **extra):  # noqa: ANN003
    data = {
        "tokens": repo.list_api_tokens(db),
        "new_token": "",
        "new_name": "",
        "name": "",
        "scope": c.SCOPE_READ,
        "errors": {},
    }
    data.update(extra)
    return render(request, "tokens.html", "API tokens", "settings", status=status, **data)


@router.get("/settings/tokens")
def tokens(request: Request, db: Session = Depends(get_db), user: User = Depends(require_admin)):
    return _tokens_page(request, db)


@router.post("/settings/tokens", dependencies=protected)
def token_create(
    request: Request,
    name: str = Form(""),
    scope: str = Form(""),
    db: Session = Depends(get_db),
    user: User = Depends(require_admin),
):
    name = name.strip()
    errors = {}
    if not name or len(name) > 80:
        errors["name"] = "Enter a name of up to 80 characters, for example the system that will use it."
    if scope not in (c.SCOPE_READ, c.SCOPE_WRITE):
        errors["scope"] = "Choose a scope."
    if errors:
        return _tokens_page(request, db, 422, name=name, scope=scope, errors=errors)
    raw, _ = new_token()
    secret = TOKEN_PREFIX + raw
    repo.create_api_token(db, name, hash_token(secret), scope, user.id)
    audit(db, user, "token.create", name, scope)
    db.commit()
    return _tokens_page(request, db, new_token=secret, new_name=name)


@router.post("/settings/tokens/{token_id}/delete", dependencies=protected)
def token_delete(token_id: int, request: Request, db: Session = Depends(get_db), user: User = Depends(require_admin)):
    repo.delete_api_token(db, token_id)
    audit(db, user, "token.delete", str(token_id))
    db.commit()
    return redirect(request, "/settings/tokens?ok=tokendel")


__all__ = ["RedirectResponse", "Status", "router"]
