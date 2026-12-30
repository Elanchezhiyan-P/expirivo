"""TLS probe: connect to host:port targets and read the leaf certificate's NotAfter date."""

from __future__ import annotations

import socket
import ssl
from concurrent.futures import ThreadPoolExecutor
from datetime import date

from cryptography import x509
from sqlalchemy.orm import Session, sessionmaker

from .. import constants as c
from .. import repo
from ..netguard import resolve
from ..repo import ItemData
from . import SourceResult

TIMEOUT = 10.0
MAX_PARALLEL = 8


def validate_target(value: str) -> str | None:
    """Return an error message for an invalid host:port, else None."""
    host, sep, port = value.rpartition(":")
    if not sep or not host:
        return "use host:port, for example example.com:443"
    host = host.strip("[]")
    if not host or len(host) > 253 or any(ch in host for ch in " /\\@?#"):
        return "enter a host name or IP address without a scheme or path"
    if not port.isdigit() or str(int(port)) != port or not 1 <= int(port) <= 65535:
        return "port must be a number between 1 and 65535"
    return None


def probe(hostport: str, allow_private: bool = False) -> date:
    """Return the leaf certificate's expiry date.

    The chain is deliberately not verified: the goal is to read the date, and an
    untrusted, expired or mismatched certificate must still be reported.
    """
    host, _, port = hostport.rpartition(":")
    host = host.strip("[]")
    ip = resolve(host, int(port), allow_private)[0]
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE  # noqa: S502 - reading NotAfter only; see docstring
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    try:
        with (
            socket.create_connection((ip, int(port)), timeout=TIMEOUT) as raw,
            ctx.wrap_socket(raw, server_hostname=host) as tls,
        ):
            der = tls.getpeercert(binary_form=True)
    except (OSError, ssl.SSLError) as e:
        raise OSError(f"connect: {e.args[-1] if e.args else e}") from e
    if not der:
        raise OSError("server presented no certificate")
    return x509.load_der_x509_certificate(der).not_valid_after_utc.date()


class TlsProbeSource:
    name = c.SOURCE_TLS
    min_interval = 3600.0
    per_org = True

    def __init__(self, factory: sessionmaker[Session], allow_private: bool = False) -> None:
        self.factory, self.allow_private = factory, allow_private

    def discover(self, factory: sessionmaker[Session] | None = None) -> SourceResult:
        factory = factory or self.factory  # the scheduler passes one scoped to an organisation
        with factory() as db:
            targets = [(t.id, t.value, t.owner, t.tag_list) for t in repo.list_targets(db, c.TARGET_TLS)]

        def one(t):  # noqa: ANN001, ANN202
            try:
                return t, probe(t[1], self.allow_private), ""
            except (OSError, ValueError) as e:
                return t, None, str(e)

        with ThreadPoolExecutor(MAX_PARALLEL) as pool:
            results = list(pool.map(one, targets))
        out = SourceResult()
        with factory() as db:
            for (tid, value, owner, tags), expiry, err in results:
                if expiry is None:
                    out.keep.append(value)
                else:
                    out.items.append(
                        ItemData(
                            name=f"{value} certificate",
                            type="certificate",
                            expiry_date=expiry,
                            owner=owner,
                            tags=["tls-probe", *tags],
                            notes=f"Discovered by TLS probe of {value}.",
                            external_id=value,
                        )
                    )
                repo.record_target_result(db, tid, err)
            db.commit()
        return out
