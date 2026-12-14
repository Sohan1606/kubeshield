from __future__ import annotations

from collections.abc import Iterator

import pytest
from app.pipeline import Engine

from kscore.settings import Settings
from kscore.store import Store


@pytest.fixture
def cfg() -> Settings:
    return Settings(mode="demo", db_url="sqlite://", learn=10)


@pytest.fixture
def store(cfg: Settings) -> Iterator[Store]:
    s = Store(cfg)
    s.prepare()
    try:
        yield s
    finally:
        s.close()


@pytest.fixture
def engine(store: Store, cfg: Settings) -> Engine:
    return Engine(cfg, store)


@pytest.fixture(autouse=True)
def no_live_services(monkeypatch: pytest.MonkeyPatch) -> None:
    """Never inherit observability destinations or live response credentials in tests."""
    for name in (
        "OTEL_EXPORTER_OTLP_ENDPOINT",
        "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT",
        "INCIDENT_TOKEN",
        "INCIDENT_WEBHOOK",
    ):
        monkeypatch.delenv(name, raising=False)
