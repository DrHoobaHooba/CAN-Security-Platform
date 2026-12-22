import json

import can
import pytest

from can_security_platform.capture import analyze, observe, read_evidence
from can_security_platform.config import CaptureConfig, ProfileConfig, SimulationConfig
from can_security_platform.models import Frame
from can_security_platform.reporting import file_hash
from can_security_platform.transport import SimulationSource


class BenchSource:
    def __init__(self, *, failure=None, close_failure=None):
        self.failure = failure
        self.close_failure = close_failure
        self.closed = False
        self.calls = 0
        self.timeouts = []

    @property
    def exhausted(self):
        return self.calls >= 2

    def receive(self, timeout):
        self.calls += 1
        self.timeouts.append(timeout)
        if self.calls == 2 and self.failure is not None:
            raise self.failure
        return Frame(timestamp=float(self.calls), arbitration_id=self.calls, data="00", dlc=1)

    def describe(self):
        return {"interface": "fake bench (test only)", "hardware_opened": False}

    def close(self):
        self.closed = True
        if self.close_failure:
            raise self.close_failure


def test_simulation_is_deterministic_and_never_opens_hardware(tmp_path, monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("simulation tried opening hardware")

    monkeypatch.setattr(can, "Bus", forbidden)
    config = ProfileConfig(
        capture=CaptureConfig(max_frames=7),
        simulation=SimulationConfig(seed=91, frames=100),
    )
    first, a = observe(config, "simulation", tmp_path)
    second, b = observe(config, "simulation", tmp_path)
    assert a.status == "completed" and a.stop_reason == "max_frames"
    assert a.traffic.total_frames == 7
    assert a.traffic == b.traffic
    assert first != second
    assert a.transport["hardware_opened"] is False
    assert a.evidence_sha256 == file_hash(first / "evidence.jsonl")
    records = list(read_evidence(first / "evidence.jsonl"))
    assert [r.sequence for r in records] == list(range(1, 8))
    assert all(r.mode == "simulation" for r in records)
    assert [r.frame for r in records] == [r.frame for r in read_evidence(second / "evidence.jsonl")]
    assert {p.name for p in first.iterdir()} == {
        "run.json",
        "summary.json",
        "evidence.jsonl",
        "report.html",
    }


def test_simulation_exhaustion_and_offline_roundtrip(tmp_path):
    config = ProfileConfig(simulation=SimulationConfig(frames=4))
    directory, original = observe(config, "simulation", tmp_path)
    _, offline = analyze(directory / "evidence.jsonl", tmp_path)
    assert original.stop_reason == "source_exhausted"
    assert original.traffic.total_frames == 4
    assert offline.mode == "offline"
    assert offline.transport["evidence_mode"] == "simulation"
    assert offline.traffic == original.traffic
    assert offline.evidence_sha256 == original.evidence_sha256


@pytest.mark.parametrize(
    "failure,expected",
    [
        (can.CanOperationError("disconnected"), "failed"),
        (KeyboardInterrupt(), "cancelled"),
    ],
)
def test_partial_capture_survives_receive_failure_or_cancel(tmp_path, failure, expected):
    source = BenchSource(failure=failure)
    directory, report = observe(
        ProfileConfig(), "simulation", tmp_path, source_factory=lambda *_: source
    )
    assert report.status == expected
    assert report.errors
    assert report.traffic.total_frames == 1
    assert len(list(read_evidence(directory / "evidence.jsonl"))) == 1
    assert source.closed


def test_open_failure_produces_failed_report(tmp_path):
    def failed(*_):
        raise can.CanInitializationError("PCAN unavailable")

    directory, report = observe(ProfileConfig(), "simulation", tmp_path, source_factory=failed)
    assert report.status == "failed"
    assert "PCAN unavailable" in report.errors[0]
    assert report.traffic.total_frames == 0
    assert (directory / "evidence.jsonl").read_text() == ""
    assert json.loads((directory / "summary.json").read_text())["status"] == "failed"


def test_shutdown_failure_is_not_reported_as_success(tmp_path):
    source = BenchSource(close_failure=can.CanOperationError("shutdown failed"))
    _, report = observe(
        ProfileConfig(capture=CaptureConfig(max_frames=1)),
        "simulation",
        tmp_path,
        source_factory=lambda *_: source,
    )
    assert report.status == "failed"
    assert report.stop_reason == "shutdown_error"
    assert "shutdown failed" in report.errors[0]


def test_stream_budget_retains_evidence_and_reports_unprofiled_record(tmp_path):
    directory, report = observe(
        ProfileConfig(
            capture=CaptureConfig(max_streams=1),
            simulation=SimulationConfig(frames=2),
        ),
        "simulation",
        tmp_path,
    )
    assert report.status == "failed"
    assert report.traffic.total_frames == 1
    assert len(list(read_evidence(directory / "evidence.jsonl"))) == 2
    assert "stream limit" in report.errors[0]
    assert any("not profiled" in text for text in report.limitations)


def test_duration_stops_scheduling_receives(tmp_path, monkeypatch):
    clock = iter([0.0, 0.0, 0.0, 1.0, 1.0])
    monkeypatch.setattr("can_security_platform.capture.time.monotonic", lambda: next(clock))
    source = BenchSource()
    _, report = observe(
        ProfileConfig(capture=CaptureConfig(duration_seconds=0.05)),
        "simulation",
        tmp_path,
        source_factory=lambda *_: source,
    )
    assert report.stop_reason == "duration"
    assert source.calls == 1
    assert source.timeouts == [0.05]
    assert source.closed


def test_offline_rejects_bad_sequences_origins_and_clock(tmp_path):
    directory, _ = observe(
        ProfileConfig(simulation=SimulationConfig(frames=2)), "simulation", tmp_path
    )
    records = [r.model_dump(mode="json") for r in read_evidence(directory / "evidence.jsonl")]
    for field, value, message in [
        ("sequence", 99, "sequence"),
        ("mode", "hardware", "mixed"),
        ("received_monotonic_ns", 0, "regressed"),
    ]:
        bad = [{**r} for r in records]
        bad[1][field] = value
        path = tmp_path / f"{field}.jsonl"
        path.write_text("".join(json.dumps(r) + "\n" for r in bad), encoding="utf-8")
        with pytest.raises(ValueError, match=message):
            analyze(path, tmp_path / "offline")
        assert not (tmp_path / "offline").exists()


@pytest.mark.parametrize("content", ['{"schema_version":', "x" * 65_537])
def test_invalid_or_oversized_evidence_is_rejected(tmp_path, content):
    path = tmp_path / "bad.jsonl"
    path.write_text(content, encoding="utf-8")
    with pytest.raises(ValueError):
        list(read_evidence(path))


def test_html_escapes_driver_error_text(tmp_path):
    source = BenchSource(failure=can.CanOperationError("<script>alert(1)</script>"))
    directory, _ = observe(
        ProfileConfig(), "simulation", tmp_path, source_factory=lambda *_: source
    )
    html = (directory / "report.html").read_text(encoding="utf-8")
    assert "<script>" not in html
    assert "&lt;script&gt;" in html


def test_seed_changes_generated_payloads():
    a = SimulationSource(seed=1, frames=1)
    b = SimulationSource(seed=2, frames=1)
    assert a.receive(0).data != b.receive(0).data
