"""RDAP: read domain registration expiry dates, finding the registry through the IANA bootstrap file."""

from __future__ import annotations

import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, date, datetime

from sqlalchemy.orm import Session, sessionmaker

from .. import constants as c
from .. import repo
from ..netguard import request
from ..repo import ItemData
from . import SourceResult

DEFAULT_BOOTSTRAP = "https://data.iana.org/rdap/dns.json"
BOOTSTRAP_TTL = 24 * 3600
DOMAIN_RE = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


def validate_domain(name: str) -> str | None:
    if len(name) > 253 or not DOMAIN_RE.match(name):
        return "enter a domain name such as example.com (letters, digits and hyphens, no scheme or port)"
    return None


class RdapSource:
    name = c.SOURCE_RDAP
    min_interval = 6 * 3600.0
    per_org = True

    def __init__(
        self, factory: sessionmaker[Session], allow_private: bool = False, bootstrap_url: str = DEFAULT_BOOTSTRAP
    ) -> None:
        self.factory, self.allow_private, self.bootstrap_url = factory, allow_private, bootstrap_url
        self._lock = threading.Lock()
        self._services: dict[str, list[str]] | None = None
        self._fetched = 0.0

    def _get_json(self, url: str):  # noqa: ANN202
        try:
            resp = request(
                "GET",
                url,
                allow_private=self.allow_private,
                timeout=20,
                headers={"Accept": "application/rdap+json, application/json"},
            )
        except (OSError, ValueError) as e:
            raise OSError(str(e)) from e
        if resp.status == 404:
            raise OSError("not found")
        if resp.status == 429:
            raise OSError("rate limited by the registry, will retry later")
        if resp.status != 200:
            raise OSError(f"HTTP {resp.status}")
        return resp.json()

    def _bootstrap(self) -> dict[str, list[str]]:
        with self._lock:
            if self._services is not None and time.monotonic() - self._fetched < BOOTSTRAP_TTL:
                return self._services
            try:
                doc = self._get_json(self.bootstrap_url)
            except OSError as e:
                if self._services is not None:
                    return self._services  # keep serving a stale registry rather than failing
                raise OSError(f"rdap bootstrap: {e}") from e
            services: dict[str, list[str]] = {}
            for svc in doc.get("services", []):
                if len(svc) == 2:
                    for tld in svc[0]:
                        services[tld.lower()] = svc[1]
            self._services, self._fetched = services, time.monotonic()
            return services

    def lookup(self, domain: str) -> date:
        err = validate_domain(domain)
        if err:
            raise ValueError(err)
        bases = self._bootstrap().get(domain.rsplit(".", 1)[1])
        if not bases:
            raise OSError(f"no RDAP service is published for .{domain.rsplit('.', 1)[1]}")
        base = next((b for b in bases if b.startswith("https://")), bases[0])
        if not base.endswith("/"):
            base += "/"
        try:
            doc = self._get_json(f"{base}domain/{domain}")
        except OSError as e:
            raise OSError(f"lookup {domain}: {e}") from e
        for ev in doc.get("events", []):
            if str(ev.get("eventAction", "")).lower() == "expiration":
                try:
                    return datetime.fromisoformat(ev["eventDate"].replace("Z", "+00:00")).astimezone(UTC).date()
                except (ValueError, KeyError) as e:
                    raise OSError(f"unreadable expiration date {ev.get('eventDate')!r}") from e
        raise OSError("the registry does not publish an expiration date for this domain")

    def discover(self, factory: sessionmaker[Session] | None = None) -> SourceResult:
        factory = factory or self.factory  # the scheduler passes one scoped to an organisation
        with factory() as db:
            targets = [(t.id, t.value, t.owner, t.tag_list) for t in repo.list_targets(db, c.TARGET_RDAP)]

        def one(t):  # noqa: ANN001, ANN202
            try:
                return t, self.lookup(t[1]), ""
            except (OSError, ValueError) as e:
                return t, None, str(e)

        with ThreadPoolExecutor(4) as pool:
            results = list(pool.map(one, targets))
        out = SourceResult()
        with factory() as db:
            for (tid, value, owner, tags), expiry, err in results:
                if expiry is None:
                    out.keep.append(value)
                else:
                    out.items.append(
                        ItemData(
                            name=f"{value} domain registration",
                            type="domain",
                            expiry_date=expiry,
                            owner=owner,
                            tags=["rdap", *tags],
                            notes="Registration expiry read from RDAP.",
                            external_id=value,
                        )
                    )
                repo.record_target_result(db, tid, err)
            db.commit()
        return out
