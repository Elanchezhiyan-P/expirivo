"""Guest access to a demo instance: a password-less, read-only user and sample items.

Guest access is offered only while every item in the database is sample data, so turning it on
by mistake on a real installation does not expose that installation's items.
"""

from __future__ import annotations

from datetime import date, timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from . import constants as c
from . import repo, tenancy
from .models import Item, User
from .repo import ItemData

USERNAME = "demo-guest"
SOURCE = "demo"

# name, type, days until expiry, owner, tag
SAMPLES = (
    ("shop.example.com certificate", "certificate", -3, "Platform team", "production"),
    ("example.com domain", "domain", 5, "Priya", "production"),
    ("Payments API key", "api_key", 12, "Backend team", "payments"),
    ("Design tool subscription", "subscription", 25, "Sam", "design"),
    ("CI runner client secret", "client_secret", 60, "Platform team", "ci"),
    ("Database support contract", "contract", 180, "Priya", "production"),
    ("IDE licences", "license", 320, "Sam", "tools"),
)


def is_guest(user: User) -> bool:
    return user.username == USERNAME and not user.password_hash


def only_sample_data(db: Session) -> bool:
    """No organisation holds anything real."""
    with tenancy.system(db):
        return db.scalar(select(Item.id).where(Item.source != SOURCE).limit(1)) is None


def guest_user(db: Session, today: date) -> User | None:
    """The guest account, creating it and the sample items on first use; None if guest access is not safe."""
    if not only_sample_data(db):
        return None
    tenancy.set_scope(db, repo.default_org_id(db))
    user = repo.get_user_by_username(db, USERNAME)
    if user is None:
        user = repo.create_user(db, USERNAME, "", "", c.ROLE_VIEWER)
    if user.disabled or not is_guest(user) or user.role != c.ROLE_VIEWER:
        return None
    if db.scalar(select(Item.id).limit(1)) is None:
        for i, (name, kind, days, owner, tag) in enumerate(SAMPLES):
            data = ItemData(
                name=name,
                type=kind,
                expiry_date=today + timedelta(days=days),
                owner=owner,
                tags=[tag],
                external_id=f"sample-{i}",
            )
            repo.create_item(db, data, SOURCE)
    return user
