"""Pluggable item discovery.

A source returns the items it found plus ``keep``: external ids it could not look
up this time (for example a TLS endpoint that is briefly down). Existing items for
those ids are retained instead of being deleted. A source that raises changes
nothing, so a typo in the inventory or a Graph outage never deletes items.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Protocol

from ..repo import ItemData


@dataclass
class SourceResult:
    items: list[ItemData] = field(default_factory=list)
    keep: list[str] = field(default_factory=list)


class Source(Protocol):
    #: Must equal the item source constant it owns (for example "tls-probe").
    name: str
    #: Remote sources are not run on every scheduler tick; None means every tick.
    min_interval: float | None

    def discover(self) -> SourceResult: ...
