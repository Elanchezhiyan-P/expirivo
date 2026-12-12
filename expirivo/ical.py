"""A read-only iCalendar (RFC 5545) feed: one all-day event per item, on its expiry date."""

from __future__ import annotations

from datetime import datetime, timedelta

from . import constants as c
from .models import Item


def _escape(text: str) -> str:
    return text.replace("\\", "\\\\").replace(";", "\;").replace(",", "\\,").replace("\r", "").replace("\n", "\\n")


def _fold(line: str) -> list[str]:
    """Lines are limited to 75 octets; continuation lines start with one space."""
    raw = line.encode()
    if len(raw) <= 75:
        return [line]
    out: list[str] = []
    cur = ""
    limit = 75
    for ch in line:
        if len((cur + ch).encode()) > limit:
            out.append(cur)
            cur, limit = ch, 74
        else:
            cur += ch
    out.append(cur)
    return [out[0], *(" " + part for part in out[1:])]


def build_ics(items: list[Item], base_url: str, now: datetime) -> str:
    stamp = now.strftime("%Y%m%dT%H%M%SZ")
    lines = ["BEGIN:VCALENDAR", "VERSION:2.0", "PRODID:-//Expirivo//Expiry tracker//EN", "CALSCALE:GREGORIAN"]
    lines.append("X-WR-CALNAME:Expirivo expiries")
    for item in items:
        end = item.expiry_date + timedelta(days=1)
        desc = f"{c.type_label(item.type)}. Owner: {item.owner or '-'}."
        if item.renewal_link:
            desc += f" Renewal: {item.renewal_link}"
        lines += [
            "BEGIN:VEVENT",
            f"UID:item-{item.id}@expirivo",
            f"DTSTAMP:{stamp}",
            f"DTSTART;VALUE=DATE:{item.expiry_date:%Y%m%d}",
            f"DTEND;VALUE=DATE:{end:%Y%m%d}",
            f"SUMMARY:{_escape('Expires: ' + item.name)}",
            f"DESCRIPTION:{_escape(desc)}",
            "TRANSP:TRANSPARENT",
        ]
        if base_url:
            lines.append(f"URL:{base_url}/items/{item.id}")
        lines.append("END:VEVENT")
    lines.append("END:VCALENDAR")
    folded = [part for line in lines for part in _fold(line)]
    return "\r\n".join(folded) + "\r\n"
