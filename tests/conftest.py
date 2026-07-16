from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.config.database import get_db
from app.main import app
from app.models import Base
from app.services.kafka_service import KafkaService
from app.services.storage_service import StorageService

# 1. Database Mock Configuration (using SQLite in-memory)
SQLALCHEMY_DATABASE_URL = "sqlite:///:memory:"

engine = create_engine(
    SQLALCHEMY_DATABASE_URL,
    connect_args={"check_same_thread": False},
    poolclass=StaticPool
)
TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

# 2. Redis Mock Configuration
class MockRedis:
    def __init__(self):
        pass
    def zremrangebyscore(self, *args, **kwargs):
        return 0
    def zcard(self, *args, **kwargs):
        return 0
    def zadd(self, *args, **kwargs):
        return 0
    def expire(self, *args, **kwargs):
        return True
    def ping(self):
        return True
    def pipeline(self):
        return self
    def execute(self):
        # return dummy values matching rate_limit.py's execute() destructured values:
        # _, count, _, _ = pipe.execute()
        return (None, 0, None, None)
    def close(self):
        pass

@pytest.fixture(autouse=True)
def mock_redis():
    """Mock Redis client globally for all tests."""
    with patch("app.config.redis.redis_client", MockRedis()), \
         patch("app.config.redis.get_redis_client", return_value=MockRedis()):
        yield

@pytest.fixture(autouse=True)
def mock_kafka():
    """Mock KafkaService globally to prevent connections to the network."""
    with patch.object(KafkaService, "publish_event", return_value=True) as mock:
        yield mock

@pytest.fixture(autouse=True)
def mock_storage():
    """Mock StorageService globally to avoid hitting MinIO."""
    with patch.object(StorageService, "upload_file", return_value="https://storage.example/avatar.webp") as mock_upload, \
         patch.object(StorageService, "delete_file", return_value=None) as mock_delete:
        yield mock_upload, mock_delete

@pytest.fixture(scope="function")
def db():
    """Create a fresh in-memory database for a test function."""
    Base.metadata.create_all(bind=engine)
    session = TestingSessionLocal()
    try:
        yield session
    finally:
        session.close()
        Base.metadata.drop_all(bind=engine)

@pytest.fixture(scope="function")
def client(db):
    """Create a TestClient with overridden get_db dependency pointing to our test database."""
    def override_get_db():
        try:
            yield db
        finally:
            pass
            
    app.dependency_overrides[get_db] = override_get_db
    with TestClient(app) as test_client:
        yield test_client
    app.dependency_overrides.clear()
