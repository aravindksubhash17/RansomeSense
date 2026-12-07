from datetime import datetime, timezone
from uuid import uuid4
import pytest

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
