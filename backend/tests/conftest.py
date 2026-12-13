import os
from collections.abc import Generator
from pathlib import Path

import pytest

os.environ["LOCAL_BACKGROUND_FALLBACK"] = "false"

from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from app.api.deps import get_db, get_registry_client_dep, get_storage_service
from app.blockchain.registry import MockAuditRegistryClient
from app.core.config import get_settings
from app.db.base import Base
from app.main import app
from app.services.storage_service import StorageService

get_settings.cache_clear()


@pytest.fixture()
def db_session() -> Generator[Session, None, None]:
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    TestingSessionLocal = sessionmaker(
        bind=engine,
        autocommit=False,
        autoflush=False,
        expire_on_commit=False,
    )
    Base.metadata.create_all(bind=engine)
    session = TestingSessionLocal()
    try:
        yield session
    finally:
        session.close()
        Base.metadata.drop_all(bind=engine)


@pytest.fixture()
def storage_service(tmp_path: Path) -> StorageService:
    return StorageService(base_path=tmp_path / "storage")


@pytest.fixture()
def mock_registry() -> MockAuditRegistryClient:
    return MockAuditRegistryClient()


@pytest.fixture()
def client(
    db_session: Session,
    storage_service: StorageService,
    mock_registry: MockAuditRegistryClient,
) -> Generator[TestClient, None, None]:
    def _override_get_db() -> Generator[Session, None, None]:
        yield db_session

    def _override_storage() -> StorageService:
        return storage_service

    def _override_registry() -> MockAuditRegistryClient:
        return mock_registry

    app.dependency_overrides[get_db] = _override_get_db
    app.dependency_overrides[get_storage_service] = _override_storage
    app.dependency_overrides[get_registry_client_dep] = _override_registry
    with TestClient(app) as test_client:
        yield test_client
    app.dependency_overrides.clear()
