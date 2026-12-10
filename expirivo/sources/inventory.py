"""Declarative YAML inventory. Its items are read-only in the UI; the file is the source of truth."""

from __future__ import annotations

import re
from datetime import date, datetime
from pathlib import Path
from urllib.parse import urlsplit

import yaml

from .. import constants as c
from ..repo import ItemData
from . import SourceResult

ID_RE = re.compile(r"^[A-Za-z0-9._:/-]{1,100}$")


class InventoryError(ValueError):
    """The inventory file is invalid; the message lists every problem."""


def _as_date(value) -> date | None:  # noqa: ANN001
    if isinstance(value, datetime):
        return value.date()
    if isinstance(value, date):
        return value
    try:
        return datetime.strptime(str(value).strip(), c.DATE_FORMAT).date()  # noqa: DTZ007
    except ValueError:
        return None


def parse(text: str) -> list[ItemData]:
    """Validate inventory YAML. Any problem rejects the whole file."""
    try:
        doc = yaml.safe_load(text) or {}
    except yaml.YAMLError as e:
        raise InventoryError(f"parse inventory: {e}") from e
    if not isinstance(doc, dict) or not isinstance(doc.get("items", []), list):
        raise InventoryError("inventory must be a mapping with an 'items' list")
    errors: list[str] = []
    seen: set[str] = set()
    out: list[ItemData] = []
    for i, e in enumerate(doc.get("items", []), start=1):
        e = e if isinstance(e, dict) else {}
        ident = str(e.get("id") or "").strip()
        label = f"item {i}" + (f" ({ident})" if ident else "")

        def bad(msg: str, label: str = label) -> None:
            errors.append(f"{label}: {msg}")

        if not ID_RE.match(ident):
            bad("id is required: 1-100 characters from A-Z a-z 0-9 . _ : / -")
        elif ident in seen:
            bad("duplicate id")
        seen.add(ident)
        name = str(e.get("name") or "").strip()
        if not name or len(name) > 200:
            bad("name is required (max 200 characters)")
        typ = str(e.get("type") or "")
        if not c.valid_type(typ):
            bad("type must be one of " + ", ".join(c.ITEM_TYPES))
        expiry = _as_date(e.get("expires"))
        if expiry is None:
            bad("expires must be a date as YYYY-MM-DD")
        link = str(e.get("renewal_link") or "")
        if link:
            u = urlsplit(link)
            if u.scheme not in ("http", "https") or not u.netloc:
                bad("renewal_link must be an http(s) URL")
        thr = e.get("thresholds") or []
        if not isinstance(thr, list) or any(not isinstance(t, int) or not 1 <= t <= 365 for t in thr):
            bad("thresholds must be whole days between 1 and 365")
            thr = []
        tags = e.get("tags") or []
        notes, owner = str(e.get("notes") or ""), str(e.get("owner") or "").strip()
        if not isinstance(tags, list) or len(tags) > 20 or len(notes) > 2000 or len(owner) > 100:
            bad("too many tags (20), notes longer than 2000 or owner longer than 100 characters")
            tags = []
        if expiry is not None:
            out.append(
                ItemData(
                    name=name,
                    type=typ,
                    expiry_date=expiry,
                    owner=owner,
                    tags=[str(t) for t in tags],
                    notes=notes,
                    renewal_link=link,
                    thresholds=sorted(set(thr), reverse=True),
                    external_id=ident,
                )
            )
    if errors:
        raise InventoryError("\n".join(errors))
    return out


class InventorySource:
    name = "inventory"
    min_interval = None

    def __init__(self, path: str) -> None:
        self.path = path

    def discover(self) -> SourceResult:
        try:
            text = Path(self.path).read_text(encoding="utf-8")
        except OSError as e:
            raise InventoryError(f"read inventory: {e}") from e
        return SourceResult(items=parse(text))
