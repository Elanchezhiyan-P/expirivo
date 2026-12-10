"""Microsoft Entra ID: client secrets and certificates of app registrations, through Microsoft Graph.

Only metadata is read. Graph never returns existing secret values, and the credential
``hint`` field (the first characters of a secret) is deliberately ignored.
"""

from __future__ import annotations

import re
import time
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from urllib.parse import quote, urlencode

import httpx

from .. import constants as c
from ..repo import ItemData
from . import SourceResult

AUTH_BASE = "https://login.microsoftonline.com"
GRAPH_BASE = "https://graph.microsoft.com"
# Credentials expired longer ago than this are usually replaced leftovers and would only be noise.
EXPIRED_GRACE = timedelta(days=7)
MAX_PAGES = 200
MAX_TRIES = 3
MAX_WAIT = 30.0
TENANT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.-]*$")


class EntraError(OSError):
    """A Graph or sign-in problem with an actionable message."""


class EntraSource:
    name = c.SOURCE_ENTRA
    min_interval = 3600.0

    def __init__(
        self,
        tenant_id: str,
        client_id: str,
        client_secret: str,
        *,
        auth_base: str = AUTH_BASE,
        graph_base: str = GRAPH_BASE,
        now: Callable[[], datetime] | None = None,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self.tenant_id, self.client_id, self.client_secret = tenant_id, client_id, client_secret
        self.auth_base, self.graph_base = auth_base.rstrip("/"), graph_base.rstrip("/")
        self.now = now or (lambda: datetime.now(UTC))
        self.sleep = sleep

    def validate(self) -> None:
        if len(self.tenant_id) > 253 or not TENANT_RE.match(self.tenant_id):
            raise ValueError("entra tenant id must be a tenant GUID or domain name")
        if not self.client_id or not self.client_secret:
            raise ValueError("entra client id and client secret are required")

    # -- HTTP -------------------------------------------------------------

    def _do(self, method: str, url: str, *, bearer: str = "", data: dict | None = None) -> tuple[int, dict]:
        for attempt in range(1, MAX_TRIES + 1):
            headers = {"Accept": "application/json"}
            if bearer:
                headers["Authorization"] = f"Bearer {bearer}"
            try:
                resp = httpx.request(method, url, headers=headers, data=data, timeout=30, trust_env=False)
            except httpx.HTTPError as e:
                raise EntraError(type(e).__name__) from e
            if resp.status_code in (429, 503) and attempt < MAX_TRIES:
                try:
                    wait = float(resp.headers.get("Retry-After", ""))
                except ValueError:
                    wait = float(attempt)
                self.sleep(min(max(wait, 0.0), MAX_WAIT))
                continue
            try:
                body = resp.json()
            except ValueError:
                body = {}
            return resp.status_code, body if isinstance(body, dict) else {}
        raise EntraError("throttled by Microsoft Graph")  # pragma: no cover

    def _token(self) -> str:
        form = {
            "client_id": self.client_id,
            "client_secret": self.client_secret,
            "scope": f"{self.graph_base}/.default",
            "grant_type": "client_credentials",
        }
        url = f"{self.auth_base}/{quote(self.tenant_id, safe='')}/oauth2/v2.0/token"
        status, body = self._do("POST", url, data=form)
        token = body.get("access_token")
        if status != 200 or not token:
            msg = body.get("error") or f"HTTP {status}"
            if body.get("error_description"):
                msg += ": " + str(body["error_description"]).splitlines()[0][:200]
            raise EntraError(f"entra sign-in failed ({msg}). Check tenant id, client id and client secret")
        return token

    def _applications(self, token: str) -> list[dict]:
        query = urlencode(
            {
                "$select": "id,appId,displayName,passwordCredentials,keyCredentials",
                "$expand": "owners($select=userPrincipalName,mail,displayName)",
                "$top": "100",
            }
        )
        nxt = f"{self.graph_base}/v1.0/applications?{query}"
        apps: list[dict] = []
        pages = 0
        while nxt:
            pages += 1
            if pages > MAX_PAGES:
                raise EntraError("entra: too many result pages")
            # Never send the token to a host other than the Graph endpoint.
            if not nxt.startswith(self.graph_base + "/"):
                raise EntraError("entra: refusing to follow a next link outside the Graph endpoint")
            status, body = self._do("GET", nxt, bearer=token)
            if status in (401, 403):
                raise EntraError(
                    f"entra graph refused the request (HTTP {status}): "
                    "grant the Application.Read.All application permission and admin consent"
                )
            if status != 200:
                raise EntraError(f"entra graph returned HTTP {status}")
            apps.extend(body.get("value", []))
            nxt = body.get("@odata.nextLink", "")
        return apps

    # -- mapping ----------------------------------------------------------

    def discover(self) -> SourceResult:
        self.validate()
        apps = self._applications(self._token())
        cutoff = self.now().astimezone(UTC) - EXPIRED_GRACE
        out = SourceResult()
        for app in apps:
            owner = _owner(app)
            for kind, typ, creds in (
                ("client secret", "client_secret", app.get("passwordCredentials") or []),
                ("certificate", "certificate", app.get("keyCredentials") or []),
            ):
                for cred in creds:
                    try:
                        end = datetime.fromisoformat(str(cred.get("endDateTime")).replace("Z", "+00:00"))
                    except ValueError:
                        continue
                    key = cred.get("keyId") or ""
                    if not key or end.astimezone(UTC) < cutoff:
                        continue
                    display = cred.get("displayName") or ""
                    name = (
                        f'{app.get("displayName")} - {kind} "{display}"'
                        if display
                        else (f"{app.get('displayName')} - {kind} (key {key[:8]})")
                    )
                    out.items.append(
                        ItemData(
                            name=name[:200],
                            type=typ,
                            owner=owner,
                            tags=["entra"],
                            expiry_date=end.astimezone(UTC).date(),
                            external_id=f"entra:{app.get('id')}:{key}",
                            notes=(
                                f"Entra ID app registration {app.get('displayName')} (application id "
                                f"{app.get('appId')}), credential key id {key}. Metadata only."
                            ),
                            renewal_link=(
                                "https://portal.azure.com/#view/Microsoft_AAD_RegisteredApps/"
                                f"ApplicationMenuBlade/~/Credentials/appId/{quote(str(app.get('appId')), safe='')}"
                            ),
                        )
                    )
        return out


def _owner(app: dict) -> str:
    for o in app.get("owners") or []:
        for key in ("userPrincipalName", "mail", "displayName"):
            if o.get(key):
                return str(o[key])[:100]
    return ""
