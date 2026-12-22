import can
import pytest

from can_security_platform.capture import observe
from can_security_platform.config import ProfileConfig, SimulationConfig


@pytest.fixture(autouse=True)
def forbid_unmocked_hardware(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("Tests must not open a real CAN adapter")

    monkeypatch.setattr(can, "Bus", forbidden)


@pytest.fixture
def recording(tmp_path):
    return observe(
        ProfileConfig(simulation=SimulationConfig(frames=12)),
        "simulation",
        tmp_path / "captures",
    )
