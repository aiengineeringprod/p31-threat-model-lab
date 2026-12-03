"""Shared test helpers. Keys here are the local fixture identities, which are not secrets."""

import json
from pathlib import Path

from app.config import BACKEND_ROOT, Settings
from app.lab.drafter import FixtureDrafter
from app.main import _load_designs
from app.service import LabService
from app.threat_model.loader import load_threat_model

IDENTITIES = json.loads((BACKEND_ROOT / "fixtures" / "identities.json").read_text())


def key_for(identity_id: str) -> str:
    return next(i["key"] for i in IDENTITIES if i["id"] == identity_id)


def make_settings(db_url: str = "postgresql+asyncpg://p31@localhost:5432/p31_test", **overrides) -> Settings:
    base = {"database_url": db_url, "persist_deadline_ms": 2000, "draft_deadline_ms": 2000}
    base.update(overrides)
    return Settings(**base)


def build_service(store, **overrides) -> LabService:
    settings = make_settings(**overrides)
    return LabService(
        settings=settings,
        model=load_threat_model(),
        designs=_load_designs(Path(settings.designs_dir)),
        drafter=FixtureDrafter(),
        store=store,
        backend_root=BACKEND_ROOT,
    )
