import json
from pathlib import Path

import can
import pytest

from can_security_platform.analysis import compare_reports
from can_security_platform.capture import observe
from can_security_platform.cli import main
from can_security_platform.config import (
    PcanConfig,
    ProfileConfig,
    SimulationConfig,
    SocketcanConfig,
)
from can_security_platform.models import TrafficProfile
from can_security_platform.transport import PythonCanSource

ROOT = Path(__file__).resolve().parents[1]


class FakeBus:
    def __init__(self):
        self.closed = False

    def recv(self, timeout):
        return can.Message(
            timestamp=1.0,
            arbitration_id=0x123,
            data=[0x12, 0x34],
            is_extended_id=False,
            check=True,
        )

    def shutdown(self):
        self.closed = True

    def send(self, *args, **kwargs):
        pytest.fail("receive-only workflow attempted transmission")


@pytest.mark.parametrize(
    "config",
    [
        PcanConfig(interface="pcan", channel="PCAN_USBBUS1", bitrate=500000),
        SocketcanConfig(interface="socketcan", channel="can0"),
    ],
)
def test_hardware_uses_explicit_backend_without_environment_config(config, monkeypatch):
    bus = FakeBus()
    opened = []

    def factory(**kwargs):
        opened.append(kwargs)
        return bus

    monkeypatch.setattr(can, "Bus", factory)
    source = PythonCanSource(config)
    frame = source.receive(0.01)
    source.close()
    assert frame.data == "1234"
    assert bus.closed
    assert opened[0]["ignore_config"] is True
    assert opened[0]["receive_own_messages"] is False
    assert opened[0]["fd"] is False
    if config.interface == "pcan":
        assert opened[0]["listen_only"] is True
        assert opened[0]["auto_reset"] is False
        assert opened[0]["bitrate"] == 500000
    else:
        assert "bitrate" not in opened[0]
        assert opened[0]["local_loopback"] is False


@pytest.mark.parametrize(
    "config,risk,external",
    [
        (ProfileConfig(), True, False),
        (
            ProfileConfig(
                transport=PcanConfig(
                    interface="pcan",
                    channel="PCAN_USBBUS1",
                    bitrate=500000,
                )
            ),
            False,
            False,
        ),
        (
            ProfileConfig(
                transport=SocketcanConfig(
                    interface="socketcan",
                    channel="can0",
                )
            ),
            True,
            False,
        ),
    ],
)
def test_hardware_safety_gates_run_before_creating_artifacts(tmp_path, config, risk, external):
    def forbidden(*args):
        pytest.fail("unauthorized run opened a source")

    output = tmp_path / "must_not_exist"
    with pytest.raises(ValueError):
        observe(
            config,
            "hardware",
            output,
            acknowledge_hardware_risk=risk,
            confirm_external_listen_only=external,
            source_factory=forbidden,
        )
    assert not output.exists()


def test_unknown_pcan_channel_fails_before_driver_open(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("invalid channel reached driver")

    monkeypatch.setattr(can, "Bus", forbidden)
    with pytest.raises(ValueError, match="unsupported PCAN channel"):
        PythonCanSource(
            PcanConfig(
                interface="pcan",
                channel="PCAN_USBBUS999",
                bitrate=500000,
            )
        )


def test_example_profiles_validate_without_hardware(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("configuration inspection opened hardware")

    monkeypatch.setattr(can, "Bus", forbidden)
    for name in ["simulation.yaml", "pcan.example.yaml", "socketcan.example.yaml"]:
        assert main(["inspect-config", "--config", str(ROOT / "config" / name)]) == 0


def test_cli_simulation_analysis_and_comparison(tmp_path):
    profile = tmp_path / "simulation.yaml"
    profile.write_text("simulation:\n  frames: 6\n", encoding="utf-8")
    root = tmp_path / "runs"
    assert (
        main(
            [
                "observe",
                "--mode",
                "simulation",
                "--config",
                str(profile),
                "--output",
                str(root),
            ]
        )
        == 0
    )
    directory = next(root.iterdir())
    analyses = tmp_path / "analyses"
    assert (
        main(
            [
                "analyze",
                "--input",
                str(directory / "evidence.jsonl"),
                "--output",
                str(analyses),
            ]
        )
        == 0
    )
    comparison = tmp_path / "comparison.json"
    command = [
        "compare",
        "--baseline",
        str(directory / "summary.json"),
        "--candidate",
        str(directory / "summary.json"),
        "--output",
        str(comparison),
    ]
    assert main(command) == 0
    result = json.loads(comparison.read_text())
    assert result["changes"] == []
    assert result["new_streams"] == []
    assert main(command) == 1
    assert json.loads(comparison.read_text()) == result


def test_invalid_yaml_is_an_explicit_cli_failure(tmp_path, capsys):
    path = tmp_path / "bad.yaml"
    path.write_text("capture: [", encoding="utf-8")
    assert main(["inspect-config", "--config", str(path)]) == 1
    assert "Error:" in capsys.readouterr().err


def test_comparison_detects_lengths_timing_and_unobserved_streams(tmp_path):
    _, original = observe(
        ProfileConfig(simulation=SimulationConfig(frames=12)), "simulation", tmp_path
    )
    stream = original.traffic.streams[0]
    changed = stream.model_copy(
        update={
            "lengths": [4],
            "interval_mean_seconds": stream.interval_mean_seconds * 2,
        }
    )
    candidate = original.model_copy(
        update={
            "traffic": TrafficProfile(
                total_frames=stream.count, error_frames=0, tx_echo_frames=0, streams=[changed]
            ),
        }
    )
    result = compare_reports(original, candidate)
    assert {c["kind"] for c in result["changes"]} == {"lengths_changed", "mean_interval_changed"}
    assert len(result["unobserved_streams"]) == 2
    assert len(compare_reports(candidate, original)["new_streams"]) == 2
    for bad in [
        original.model_copy(update={"mode": "hardware"}),
        original.model_copy(update={"status": "failed"}),
    ]:
        with pytest.raises(ValueError):
            compare_reports(original, bad)
    with pytest.raises(ValueError, match="finite"):
        compare_reports(original, original, timing_tolerance=float("nan"))
