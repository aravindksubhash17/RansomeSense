from datetime import datetime, timezone
from uuid import uuid4
import pytest


@pytest.fixture
def ml_dependencies():
    """Base installations still run collector/evidence tests without ML extras."""
    for module in ('numpy','sklearn','xgboost'):
        pytest.importorskip(module,reason='Install requirements-ml-lock.txt to run model tests')

def event(**overrides):
    value = dict(event_id=str(uuid4()), observed_at=datetime.now(timezone.utc).isoformat(),
                 kind="modified", path="example.txt", source="live")
    value.update(overrides)
    return value

@pytest.fixture
def setup(tmp_path):
    from monitor.server.config import ServerSettings
    from monitor.server.app import create_app
    settings = ServerSettings.initialize(tmp_path, "a-long-test-password")
    app = create_app(settings)
    secret = app.state.store.provision_endpoint("test-one")
    return app, {"Authorization": "Bearer " + secret}, settings
