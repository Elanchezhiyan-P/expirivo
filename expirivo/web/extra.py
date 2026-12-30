"""More browser routes: renew, snooze, CSV import and export, calendar feed, digest, audit log, health,
two-factor sign-in and the list of signed-in devices."""

from __future__ import annotations

import csv
import io
import logging
import re
import secrets
import time
from datetime import date, datetime, timedelta
from urllib.parse import parse_qsl, urlencode, urlsplit

import segno
from fastapi import APIRouter, Depends, File, Form, Request, UploadFile
from fastapi.responses import HTMLResponse, JSONResponse, Response
from sqlalchemy.orm import Session

from .. import constants as c
from .. import repo, tenancy, totp
from ..constants import DATE_FORMAT
from ..ical import build_ics
from ..models import User
from ..repo import ListFilter
from ..scheduler import (
    SETTING_DIGEST_DAY,
    SETTING_DIGEST_ENABLED,
    SETTING_DIGEST_LAST,
    SETTING_OWNER_EMAILS,
)
from ..security import hash_token, new_token
from .core import (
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
)
from .ui import _load_item, _require_ui_item, parse_filter, require_own_account, start_session, today
from .views import ItemForm, cost_input, view_items

log = logging.getLogger("expirivo.web")
router = APIRouter()
protected = [Depends(csrf_protect)]

TWOFA_COOKIE = "__Host-expirivo_2fa"
TWOFA_TTL = 300
FEED_KEY = c.SETTING_FEED_TOKEN
IMPORT_MAX_BYTES = 1_000_000
IMPORT_MAX_ROWS = 2000
IMPORT_COLUMNS = [
    "name",
    "type",
    "expiry_date",
    "owner",
    "tags",
    "renewal_link",
    "thresholds",
    "notes",
    "owner_email",
    "cost",
    "currency",
]
AUDIT_PAGE = 50


# ------------------------------------------------------------- renew, snooze


def _renew_ctx(item, request: Request, new_expiry: str = "", error: str = "") -> dict:  # noqa: ANN001
    base = max(item.expiry_date, today(request))
    return {
        "item": item,
        "base": base.isoformat(),
        "new_expiry": new_expiry or (base + timedelta(days=365)).isoformat(),
        "error": error,
    }


@router.get("/items/{item_id}/renew")
def renew_form(item_id: int, request: Request, db: Session = Depends(get_db), user: User = Depends(require_editor)):
    item = _load_item(db, item_id)
    _require_ui_item(item, "renewed")
    ctx = _renew_ctx(item, request)
    if is_htmx(request):
        return fragment(request, "_item_renew_modal.html", **ctx)
    return render(request, "item_renew.html", f"Renew {item.name}", "items", **ctx)


@router.post("/items/{item_id}/renew", dependencies=protected)
def renew(
    item_id: int,
    request: Request,
    new_expiry: str = Form(""),
    db: Session = Depends(get_db),
    user: User = Depends(require_editor),
):
    item = _load_item(db, item_id)
    _require_ui_item(item, "renewed")
    error = ""
    parsed = None
    try:
        parsed = datetime.strptime(new_expiry.strip(), DATE_FORMAT).date()  # noqa: DTZ007
    except ValueError:
        error = "Enter a date as YYYY-MM-DD."
    if parsed and not error:
        if parsed <= item.expiry_date:
            error = f"Choose a date after the current expiry date ({item.expiry_date.isoformat()})."
        elif parsed.year > 2200:
            error = "Enter a year up to 2200."
    if error or parsed is None:
        ctx = _renew_ctx(item, request, new_expiry, error)
        if is_htmx(request):
            return fragment(request, "_item_renew_form.html", status=422, **ctx)
        return render(request, "item_renew.html", f"Renew {item.name}", "items", status=422, **ctx)
    old = item.expiry_date
    repo.renew_item(db, item, parsed, user.username)
    audit(db, user, "item.renew", item.name, f"{old.isoformat()} to {parsed.isoformat()}")
    db.commit()
    return redirect(request, f"/items/{item.id}?ok=renewed")


@router.post("/items/{item_id}/snooze", dependencies=protected)
def snooze(
    item_id: int,
    request: Request,
    days: int = Form(7),
    db: Session = Depends(get_db),
    user: User = Depends(require_editor),
):
    item = _load_item(db, item_id)
    until = today(request) + timedelta(days=min(max(days, 1), 90))
    repo.snooze_item(db, item, until)
    audit(db, user, "item.snooze", item.name, f"until {until.isoformat()}")
    db.commit()
    return redirect(request, f"/items/{item.id}?ok=snoozed")


@router.post("/items/{item_id}/unsnooze", dependencies=protected)
def unsnooze(item_id: int, request: Request, db: Session = Depends(get_db), user: User = Depends(require_editor)):
    item = _load_item(db, item_id)
    repo.snooze_item(db, item, None)
    audit(db, user, "item.unsnooze", item.name)
    db.commit()
    return redirect(request, f"/items/{item.id}?ok=unsnoozed")


# ------------------------------------------------------------ CSV export, import


def _cell(value: str) -> str:
    """Stop spreadsheets from running a cell that starts like a formula."""
    return "'" + value if value[:1] in ("=", "+", "-", "@", "\t", "\r") else value


@router.get("/items/export.csv")
def export_csv(request: Request, db: Session = Depends(get_db), user: User = Depends(require_user)):
    f = parse_filter(request, today(request), user)
    f.page, f.page_size = 1, 100_000
    items, _ = repo.list_items(db, f)
    out = io.StringIO()
    w = csv.writer(out, lineterminator="\r\n")
    w.writerow([*IMPORT_COLUMNS, "source"])
    for i in items:
        w.writerow(
            [
                _cell(i.name),
                i.type,
                i.expiry_date.isoformat(),
                _cell(i.owner),
                _cell(", ".join(i.tags)),
                _cell(i.renewal_link),
                i.thresholds,
                _cell(i.notes),
                _cell(i.owner_email),
                cost_input(i.cost_minor),
                i.currency,
                i.source,
            ]
        )
    name = f"expirivo-items-{today(request):%Y%m%d}.csv"
    return Response(
        out.getvalue(),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{name}"', "Cache-Control": "no-store"},
    )


@router.get("/items/import/template.csv")
def import_template(user: User = Depends(require_user)):
    body = (
        ",".join(IMPORT_COLUMNS)
        + "\r\n"
        + 'api.example.com,certificate,2027-03-01,Platform team,"production, web",,,,team@example.com,1200,USD\r\n'
    )
    return Response(
        body,
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="expirivo-import-template.csv"'},
    )


@router.get("/items/import")
def import_page(request: Request, user: User = Depends(require_editor)):
    return render(request, "import.html", "Import items", "items", result=None, errors=[])


def _type_key(raw: str) -> str:
    raw = raw.strip()
    if not raw:
        return "other"
    low = raw.lower().replace(" ", "_")
    for key in c.ITEM_TYPES:
        if low == key or raw.lower() == c.type_label(key).lower():
            return key
    return raw


@router.post("/items/import", dependencies=protected)
def import_items(
    request: Request,
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
    user: User = Depends(require_editor),
):
    raw = file.file.read(IMPORT_MAX_BYTES + 1)
    errors: list[str] = []
    if len(raw) > IMPORT_MAX_BYTES:
        errors.append("The file is larger than 1 MB.")
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        text = ""
        errors.append("The file must be UTF-8 text (save it as CSV UTF-8).")
    rows: list[dict[str, str]] = []
    if not errors:
        reader = csv.DictReader(io.StringIO(text))
        headers = [(h or "").strip().lower() for h in (reader.fieldnames or [])]
        reader.fieldnames = headers
        if "name" not in headers or "expiry_date" not in headers:
            errors.append("The first row must be a header that includes at least: name, expiry_date.")
        else:
            for row in reader:
                rows.append({(k or ""): (v or "") for k, v in row.items() if k})
                if len(rows) > IMPORT_MAX_ROWS:
                    errors.append(f"Import at most {IMPORT_MAX_ROWS} rows at a time.")
                    break
    existing = {(i.name.lower(), i.type, i.expiry_date) for i in repo.all_items(db) if i.source == c.SOURCE_UI}
    valid = []
    skipped = 0
    if not errors:
        for n, row in enumerate(rows, start=2):  # row 1 is the header
            if not any(v.strip() for v in row.values()):
                continue
            form = ItemForm(
                name=row.get("name", ""),
                type=_type_key(row.get("type", "")),
                owner=row.get("owner", ""),
                tags=row.get("tags", "").replace(";", ",").replace("|", ","),
                expiry_date=row.get("expiry_date", ""),
                notes=row.get("notes", ""),
                renewal_link=row.get("renewal_link", ""),
                thresholds=re.sub(r"[;|\s]+", ",", row.get("thresholds", "").strip()),
                owner_email=row.get("owner_email", ""),
                cost=row.get("cost", ""),
                currency=row.get("currency", ""),
            )
            data = form.validate()
            if data is None:
                for field_name, msg in form.errors.items():
                    errors.append(f"Row {n}: {field_name}: {msg}")
                continue
            key = (data.name.lower(), data.type, data.expiry_date)
            if key in existing:
                skipped += 1
                continue
            existing.add(key)
            valid.append(data)
    if errors:
        return render(
            request,
            "import.html",
            "Import items",
            "items",
            status=422,
            result=None,
            errors=errors[:25],
            more=max(len(errors) - 25, 0),
        )
    for data in valid:
        repo.create_item(db, data, c.SOURCE_UI)
    audit(db, user, "items.import", f"{len(valid)} items", f"{skipped} duplicates skipped")
    db.commit()
    return render(
        request, "import.html", "Import items", "items", result={"added": len(valid), "skipped": skipped}, errors=[]
    )


# ---------------------------------------------------------- saved filters


@router.post("/items/filters", dependencies=protected)
def filter_save(
    request: Request,
    name: str = Form(""),
    query: str = Form(""),
    db: Session = Depends(get_db),
    user: User = Depends(require_user),
):
    name = name.strip()[:60]
    allowed = ("q", "type", "tag", "owner", "status", "sort")
    from urllib.parse import parse_qsl, urlencode

    clean = urlencode([(k, v) for k, v in parse_qsl(query[:500]) if k in allowed and v])
    if not name:
        raise AppError(400, "Name needed", "Enter a name for the saved filter.")
    repo.save_filter(db, user.id, name, clean)
    db.commit()
    return redirect(request, f"/items?{clean}&ok=filtersaved" if clean else "/items?ok=filtersaved")


@router.post("/items/filters/{filter_id}/delete", dependencies=protected)
def filter_delete(filter_id: int, request: Request, db: Session = Depends(get_db), user: User = Depends(require_user)):
    repo.delete_saved_filter(db, user.id, filter_id)
    db.commit()
    return redirect(request, "/items?ok=filterdel")


# ------------------------------------------------- quick search, bulk actions

BULK_MAX = 200
BULK_FLASH = {
    "delete": "bulkdeleted",
    "snooze7": "bulksnoozed",
    "snooze30": "bulksnoozed",
    "unsnooze": "bulkunsnoozed",
    "archive": "bulkarchived",
    "restore": "bulkrestored",
}


@router.get("/search.json")
def search_json(request: Request, q: str = "", db: Session = Depends(get_db), user: User = Depends(require_user)):
    """Item names for the command palette."""
    q = q.strip()[:80]
    out: list[dict] = []
    if q:
        t = today(request)
        items, _ = repo.list_items(db, ListFilter(q=q, page_size=8, today=t))
        for v in view_items(items, t):
            out.append(
                {
                    "name": v.item.name,
                    "type": c.type_label(v.item.type),
                    "when": v.days_text,
                    "status": v.status.value,
                    "url": f"/items/{v.item.id}",
                }
            )
    return JSONResponse(out, headers={"Cache-Control": "no-store"})


def _return_url(raw: str, ok: str) -> str:
    """Back to the list the user came from; only paths under /items are accepted."""
    parts = urlsplit(raw)
    path = parts.path if parts.path == "/items" and not parts.netloc and not parts.scheme else "/items"
    query = [(k, v) for k, v in parse_qsl(parts.query) if k != "ok"] if path == parts.path else []
    query.append(("ok", ok))
    return f"{path}?{urlencode(query)}"


@router.post("/items/bulk", dependencies=protected)
def bulk_items(
    request: Request,
    ids: list[int] = Form(default=[]),
    action: str = Form(""),
    owner: str = Form(""),
    return_to: str = Form("/items"),
    db: Session = Depends(get_db),
    user: User = Depends(require_editor),
):
    ids = list(dict.fromkeys(ids))[:BULK_MAX]
    if not ids:
        return redirect(request, _return_url(return_to, "bulknone"))
    if action not in (*BULK_FLASH, "owner"):
        raise AppError(400, "Unknown action", "That bulk action does not exist.")
    if action == "delete" and not user.is_admin:
        raise AppError(403, "Not allowed", "Deleting items needs an administrator.")
    t = today(request)
    items = [i for i in (repo.get_item(db, n) for n in ids) if i is not None]
    if action in ("delete", "owner", "archive", "restore"):  # items kept in step with a source are not edited here
        items = [i for i in items if i.source == c.SOURCE_UI]
    if action in ("delete", "restore"):  # permanent deletion and restoring only apply to archived items
        items = [i for i in items if i.archived]
    elif action == "archive":
        items = [i for i in items if not i.archived]
    if action == "owner":
        owner = " ".join(owner.split())[:100]  # the column holds 100
    for item in items:
        if action == "delete":
            audit(db, user, "item.delete", item.name, "bulk")
            repo.delete_item(db, item)
        elif action in ("snooze7", "snooze30"):
            until = t + timedelta(days=7 if action == "snooze7" else 30)
            repo.snooze_item(db, item, until)
            audit(db, user, "item.snooze", item.name, f"until {until.isoformat()} (bulk)")
        elif action == "unsnooze":
            repo.snooze_item(db, item, None)
            audit(db, user, "item.unsnooze", item.name, "bulk")
        elif action in ("archive", "restore"):
            repo.set_archived(db, item, action == "archive")
            audit(db, user, f"item.{action}", item.name, "bulk")
        else:
            repo.set_owner(db, item, owner)
            audit(db, user, "item.update", item.name, f"owner set to {owner or 'none'} (bulk)")
    db.commit()
    return redirect(request, _return_url(return_to, BULK_FLASH.get(action, "bulkowner")))


# ----------------------------------------------------------- calendar view

MONTH_CHIPS = 3


def _month_start(raw: str, fallback: date) -> date:
    try:
        y, m = (int(x) for x in raw.split("-"))
        d = date(y, m, 1)
    except (ValueError, TypeError):
        return fallback.replace(day=1)
    return d if 2000 <= d.year <= 2200 else fallback.replace(day=1)


def _shift_month(d: date, delta: int) -> date:
    idx = d.year * 12 + d.month - 1 + delta
    return date(idx // 12, idx % 12 + 1, 1)


@router.get("/schedule")
def schedule_page(request: Request, db: Session = Depends(get_db), user: User = Depends(require_user)):
    """A month calendar of every expiry date, with a panel for the chosen day."""
    t = today(request)
    first = _month_start(request.query_params.get("m", ""), t)
    grid_start = first - timedelta(days=first.weekday())  # weeks start on Monday
    weeks = (first.weekday() + (_shift_month(first, 1) - first).days + 6) // 7  # 4 to 6 rows, not always 6
    grid_end = grid_start + timedelta(days=weeks * 7 - 1)
    views = view_items(repo.items_between(db, grid_start, grid_end), t)
    by_day: dict[date, list] = {}
    for v in views:
        by_day.setdefault(v.item.expiry_date, []).append(v)
    try:
        chosen = datetime.strptime(request.query_params.get("d", ""), DATE_FORMAT).date()  # noqa: DTZ007
    except ValueError:
        chosen = None
    in_month = [d for d in sorted(by_day) if d.month == first.month and d.year == first.year]
    if chosen is None or not (grid_start <= chosen <= grid_end):
        chosen = t if (t.month, t.year) == (first.month, first.year) else (in_month[0] if in_month else first)
    cells = []
    for i in range(weeks * 7):
        d = grid_start + timedelta(days=i)
        day_items = by_day.get(d, [])
        cells.append(
            {
                "date": d,
                "iso": d.isoformat(),
                "num": d.day,
                "other": d.month != first.month,
                "today": d == t,
                "selected": d == chosen,
                "chips": day_items[:MONTH_CHIPS],
                "more": max(len(day_items) - MONTH_CHIPS, 0),
                "count": len(day_items),
            }
        )
    upcoming = [] if by_day.get(chosen) else view_items(repo.list_items(db, ListFilter(page_size=4, today=t))[0], t)
    month_q = first.strftime("%Y-%m")
    return render(
        request,
        "schedule.html",
        "Calendar",
        "schedule",
        month_label=first.strftime("%B %Y"),
        weekdays=["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"],
        cells=cells,
        chosen=chosen,
        panel=by_day.get(chosen, []),
        upcoming=upcoming,
        prev_url=f"/schedule?m={_shift_month(first, -1).strftime('%Y-%m')}",
        next_url=f"/schedule?m={_shift_month(first, 1).strftime('%Y-%m')}",
        today_url="/schedule",
        month_q=month_q,
        month_total=sum(len(v) for d, v in by_day.items() if d.month == first.month and d.year == first.year),
    )


# ------------------------------------------------------- alert history


ALERT_PAGE = 30


@router.get("/settings/alerts")
def alerts_page(request: Request, db: Session = Depends(get_db), user: User = Depends(require_admin)):
    status = request.query_params.get("status", "")
    status = status if status in (c.ALERT_SENT, c.ALERT_FAILED) else ""
    try:
        page = max(int(request.query_params.get("page", "1")), 1)
    except ValueError:
        page = 1
    rows, total = repo.alert_page(db, status, page, ALERT_PAGE)
    pages = max((total + ALERT_PAGE - 1) // ALERT_PAGE, 1)

    def url(p: int) -> str:
        return "/settings/alerts?" + urlencode({**({"status": status} if status else {}), "page": p})

    return render(
        request,
        "alerts.html",
        "Alert history",
        "settings",
        rows=rows,
        total=total,
        status_filter=status,
        page=page,
        pages=pages,
        prev_url=url(page - 1) if page > 1 else "",
        next_url=url(page + 1) if page < pages else "",
    )


@router.post("/settings/owner-emails", dependencies=protected)
def owner_emails_save(
    request: Request,
    enabled: str = Form(""),
    db: Session = Depends(get_db),
    user: User = Depends(require_admin),
):
    repo.set_setting(db, SETTING_OWNER_EMAILS, "1" if enabled else "0")
    audit(db, user, "settings.owner_emails", "on" if enabled else "off")
    db.commit()
    return redirect(request, "/settings?ok=ownermail")


# --------------------------------------------------------------- calendar


def _feed_token(db: Session, request: Request, create: bool = False) -> str:
    box = request.app.state.box
    sealed = repo.get_setting(db, FEED_KEY)
    if sealed:
        return box.open(sealed)
    if not create:
        return ""
    token = secrets.token_urlsafe(24)
    repo.set_setting(db, FEED_KEY, box.seal(token))
    return token


def _base(request: Request) -> str:
    cfg = request.app.state.cfg
    return cfg.base_url or f"{request.url.scheme}://{request.headers.get('host', request.url.netloc)}"


@router.get("/settings/calendar")
def calendar_page(request: Request, db: Session = Depends(get_db), user: User = Depends(require_admin)):
    token = _feed_token(db, request)
    return render(
        request,
        "calendar.html",
        "Calendar",
        "settings",
        feed_url=f"{_base(request)}/calendar/{token}.ics" if token else "",
    )


@router.post("/settings/calendar", dependencies=protected)
def calendar_regenerate(request: Request, db: Session = Depends(get_db), user: User = Depends(require_admin)):
    token = secrets.token_urlsafe(24)
    repo.set_setting(db, FEED_KEY, request.app.state.box.seal(token))
    audit(db, user, "calendar.regenerate")
    db.commit()
    return redirect(request, "/settings/calendar?ok=feed")


@router.post("/settings/calendar/delete", dependencies=protected)
def calendar_delete(request: Request, db: Session = Depends(get_db), user: User = Depends(require_admin)):
    if repo.delete_setting(db, FEED_KEY):
        audit(db, user, "calendar.delete")
        db.commit()
    return redirect(request, "/settings/calendar?ok=feeddeleted")


@router.get("/calendar/{token}.ics")
def calendar_feed(token: str, request: Request, db: Session = Depends(get_db)):
    box = request.app.state.box
    org_id = next(
        (
            row.org_id
            for row in repo.settings_everywhere(db, FEED_KEY)
            if secrets.compare_digest(token.encode(), box.open(row.value).encode())
        ),
        None,
    )
    if org_id is None:
        raise AppError(404, "Page not found", "That page does not exist.")
    tenancy.set_scope(db, org_id)
    body = build_ics(repo.all_items(db), request.app.state.cfg.base_url, request.app.state.clock())
    return Response(body, media_type="text/calendar; charset=utf-8", headers={"Cache-Control": "no-store"})


# ----------------------------------------------------------------- digest


@router.post("/settings/digest", dependencies=protected)
def digest_save(
    request: Request,
    enabled: str = Form(""),
    day: int = Form(0),
    db: Session = Depends(get_db),
    user: User = Depends(require_admin),
):
    repo.set_setting(db, SETTING_DIGEST_ENABLED, "1" if enabled else "0")
    repo.set_setting(db, SETTING_DIGEST_DAY, str(min(max(day, 0), 6)))
    repo.set_setting(db, SETTING_DIGEST_LAST, "")
    audit(db, user, "digest.save", "enabled" if enabled else "disabled")
    db.commit()
    return redirect(request, "/settings?ok=digest")


# -------------------------------------------------------------- audit, health


@router.get("/settings/audit")
def audit_page(request: Request, db: Session = Depends(get_db), user: User = Depends(require_admin)):
    try:
        page = max(int(request.query_params.get("page", "1")), 1)
    except ValueError:
        page = 1
    rows, total = repo.list_audit(db, AUDIT_PAGE, (page - 1) * AUDIT_PAGE)
    pages = max((total + AUDIT_PAGE - 1) // AUDIT_PAGE, 1)
    return render(
        request,
        "audit.html",
        "Audit log",
        "settings",
        rows=rows,
        total=total,
        page=page,
        pages=pages,
        prev_url=f"/settings/audit?page={page - 1}" if page > 1 else "",
        next_url=f"/settings/audit?page={page + 1}" if page < pages else "",
    )


@router.get("/settings/health")
def health_page(request: Request, db: Session = Depends(get_db), user: User = Depends(require_admin)):
    st = request.app.state
    sched = st.scheduler
    summary = sched.org_summaries.get(request.state.org_id) if sched else None
    channels = repo.list_channels(db)
    last = repo.channel_last_alerts(db)
    return render(
        request,
        "health.html",
        "Health",
        "settings",
        last_run=sched.last_run_at if sched else None,
        summary=summary,
        interval=int(sched.interval) if sched else 0,
        scheduler_on=sched is not None,
        channel_rows=[{"channel": ch, "last": last.get(ch.id)} for ch in channels],
        failed=repo.recent_failed_alerts(db),
        target_errors=repo.targets_with_errors(db),
        database=db.get_bind().dialect.name,
    )


# --------------------------------------------------------------- sessions


def device_label(ua: str) -> str:
    if not ua:
        return "Unknown device"
    browser = next(
        (
            n
            for k, n in (
                ("Edg/", "Edge"),
                ("OPR/", "Opera"),
                ("Firefox/", "Firefox"),
                ("Chrome/", "Chrome"),
                ("Safari/", "Safari"),
            )
            if k in ua
        ),
        "Browser",
    )
    system = next(
        (
            n
            for k, n in (
                ("Windows", "Windows"),
                ("Android", "Android"),
                ("iPhone", "iPhone"),
                ("iPad", "iPad"),
                ("Mac OS", "macOS"),
                ("Linux", "Linux"),
            )
            if k in ua
        ),
        "",
    )
    return f"{browser} on {system}" if system else browser


@router.post("/account/sessions/{session_id}/revoke", dependencies=protected)
def session_revoke(
    session_id: str, request: Request, db: Session = Depends(get_db), user: User = Depends(require_user)
):
    if session_id == hash_token(request.cookies.get(SESSION_COOKIE, "")):
        raise AppError(400, "Not allowed", "Use Sign out to end the session you are using now.")
    repo.delete_user_session_by_id(db, user.id, session_id)
    db.commit()
    return redirect(request, "/account?ok=sessionrev")


@router.post("/account/sessions/revoke-others", dependencies=protected)
def sessions_revoke_others(request: Request, db: Session = Depends(get_db), user: User = Depends(require_user)):
    repo.delete_other_sessions(db, user.id, hash_token(request.cookies.get(SESSION_COOKIE, "")))
    audit(db, user, "sessions.revoke_others")
    db.commit()
    return redirect(request, "/account?ok=sessionrev")


# ------------------------------------------------------------- two-factor


def _qr_svg(uri: str) -> str:
    return segno.make(uri, error="l").svg_inline(scale=5, border=4, dark="#0b1322", light="#ffffff")


def _twofa_setup_page(request: Request, user: User, secret: str, error: str = "", status: int = 200):
    uri = totp.provisioning_uri(secret, user.username)
    return render(
        request,
        "twofa_setup.html",
        "Two-factor sign-in",
        "account",
        status=status,
        qr=_qr_svg(uri),
        secret=secret,
        error=error,
    )


@router.post("/account/2fa/start", dependencies=protected)
def twofa_start(request: Request, db: Session = Depends(get_db), user: User = Depends(require_user)):
    if not user.password_hash:
        raise AppError(403, "Not allowed", "This account signs in through single sign-on.")
    if user.totp_enabled:
        raise AppError(400, "Already on", "Two-factor sign-in is already turned on.")
    secret = totp.new_secret()
    repo.set_totp(db, user, request.app.state.box.seal(secret), False)
    db.commit()
    return redirect(request, "/account/2fa")


@router.get("/account/2fa")
def twofa_setup(request: Request, db: Session = Depends(get_db), user: User = Depends(require_user)):
    if user.totp_enabled or not user.totp_secret_enc:
        return redirect(request, "/account")
    return _twofa_setup_page(request, user, request.app.state.box.open(user.totp_secret_enc))


@router.post("/account/2fa/enable", dependencies=protected)
def twofa_enable(
    request: Request,
    code: str = Form(""),
    db: Session = Depends(get_db),
    user: User = Depends(require_user),
):
    if user.totp_enabled or not user.totp_secret_enc:
        return redirect(request, "/account")
    secret = request.app.state.box.open(user.totp_secret_enc)
    step = totp.verify(secret, code)
    if step is None:
        return _twofa_setup_page(
            request, user, secret, "That code is not correct. Check the time on your phone and try again.", 422
        )
    codes = totp.new_recovery_codes()
    repo.set_totp(db, user, user.totp_secret_enc, True, step)
    repo.set_recovery_hashes(db, user.id, [totp.hash_recovery(x) for x in codes])
    audit(db, user, "2fa.enable")
    db.commit()
    return render(request, "twofa_codes.html", "Recovery codes", "account", codes=codes)


@router.post("/account/2fa/disable", dependencies=protected)
def twofa_disable(
    request: Request,
    current_password: str = Form(""),
    db: Session = Depends(get_db),
    user: User = Depends(require_user),
):
    st = request.app.state
    key = f"pw:{user.id}"
    blocked, wait = st.limiter.blocked(key)
    if blocked:
        raise AppError(429, "Too many attempts", "Try again in a few minutes.")
    ok, _ = st.hasher.verify(current_password, user.password_hash)
    if not ok:
        st.limiter.fail(key)
        raise AppError(403, "Not allowed", "The current password is not correct.")
    st.limiter.reset(key)
    repo.set_totp(db, user, "", False)
    repo.set_recovery_hashes(db, user.id, [])
    audit(db, user, "2fa.disable")
    db.commit()
    return redirect(request, "/account?ok=twofaoff")


@router.post("/settings/users/{user_id}/2fa/reset", dependencies=protected)
def twofa_admin_reset(
    user_id: int, request: Request, db: Session = Depends(get_db), user: User = Depends(require_admin)
):
    target = repo.get_member(db, user_id)
    if target is None:
        raise AppError(404, "User not found", "That user does not exist.")
    require_own_account(db, target)
    repo.set_totp(db, target, "", False)
    repo.set_recovery_hashes(db, target.id, [])
    audit(db, user, "2fa.reset", target.username)
    db.commit()
    return redirect(request, "/settings/users?ok=twofareset")


def begin_two_factor(request: Request, db: Session, user: User) -> Response:
    """Called after the password was correct for a user who has two-factor on: no session is created yet."""
    token, hashed = new_token()
    repo.start_pending_2fa(db, hashed, user.id, time.time() + TWOFA_TTL)
    db.commit()
    resp = redirect(request, "/login/2fa")
    resp.set_cookie(TWOFA_COOKIE, token, path="/", httponly=True, secure=True, samesite="lax", max_age=TWOFA_TTL)
    return resp


def _pending_user(request: Request, db: Session) -> tuple[User | None, str]:
    token = request.cookies.get(TWOFA_COOKIE, "")
    if not token:
        return None, ""
    hashed = hash_token(token)
    uid = repo.get_pending_2fa(db, hashed, time.time())
    return (repo.get_user(db, uid) if uid else None), hashed


@router.get("/login/2fa")
def login_2fa_form(request: Request, db: Session = Depends(get_db), _u: User | None = Depends(optional_user)):
    user, _ = _pending_user(request, db)
    if user is None:
        return redirect(request, "/login")
    return render(request, "login_2fa.html", "Verify it is you", error="")


@router.post("/login/2fa", dependencies=protected)
def login_2fa_submit(
    request: Request,
    code: str = Form(""),
    db: Session = Depends(get_db),
    _u: User | None = Depends(optional_user),
):
    st = request.app.state
    user, hashed = _pending_user(request, db)
    if user is None or user.disabled or not user.totp_enabled:
        return redirect(request, "/login")
    keys = [f"2fa:ip:{client_ip(request)}", f"2fa:user:{user.id}"]
    for k in keys:
        blocked, wait = st.limiter.blocked(k)
        if blocked:
            resp = render(
                request,
                "login_2fa.html",
                "Verify it is you",
                status=429,
                error="Too many attempts. Try again in a few minutes.",
            )
            resp.headers["Retry-After"] = str(int(wait) + 1)
            return resp
    code = code.strip()
    secret = st.box.open(user.totp_secret_enc)
    step = totp.verify(secret, code, user.totp_last_step)
    used_recovery = False
    if step is None:
        digest = totp.hash_recovery(code)
        hashes = repo.get_recovery_hashes(db, user.id)
        if digest in hashes:
            hashes.remove(digest)
            repo.set_recovery_hashes(db, user.id, hashes)
            used_recovery = True
    if step is None and not used_recovery:
        for k in keys:
            st.limiter.fail(k)
        return render(request, "login_2fa.html", "Verify it is you", status=401, error="That code is not correct.")
    if step is not None:
        repo.set_totp(db, user, user.totp_secret_enc, True, step)
    for k in keys:
        st.limiter.reset(k)
    repo.end_pending_2fa(db, hashed)
    db.commit()
    resp = redirect(request, "/")
    clear_cookie(resp, TWOFA_COOKIE)
    start_session(request, db, user, resp, "login.recovery_code" if used_recovery else "login")
    return resp


__all__ = ["HTMLResponse", "date", "router"]
