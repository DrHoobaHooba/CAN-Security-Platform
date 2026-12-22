import json
from pathlib import Path

import can
import pytest

from can_security_platform.campaign import (
    GuardViolation,
    TransmitGuard,
    execute_campaign,
    preflight,
)
from can_security_platform.campaign_models import Authorization, load_execution_profile
from can_security_platform.campaign_transport import PythonCanActiveTransport
from can_security_platform.config import PcanConfig, SocketcanConfig
from can_security_platform.models import Frame
from can_security_platform.planning import (
    PlanArtifact,
    generate_plan,
    load_planning_profile,
    plan_hash,
)
from can_security_platform.validation import validate_artifacts

ROOT = Path(__file__).resolve().parents[1]


class Clock:
    def __init__(self):
        self.now = 0.0

    def __call__(self):
        return self.now


class BenchTransport:
    def __init__(
        self,
        clock,
        profile,
        *,
        send_error=None,
        delay=0,
        drop_after=None,
        error_after=None,
        close_error=None,
    ):
        self.clock = clock
        self.profile = profile
        self.send_error = send_error
        self.delay = delay
        self.drop_after = drop_after
        self.error_after = error_after
        self.close_error = close_error
        self.sent = []
        self.closed = False

    def receive(self, timeout):
        self.clock.now += min(timeout, 0.01)
        if self.drop_after is not None and len(self.sent) >= self.drop_after:
            return None
        target = self.profile.health.targets[0]
        return Frame(
            timestamp=1_700_000_000.0 + self.clock.now,
            arbitration_id=target.arbitration_id,
            is_extended_id=target.is_extended_id,
            data="00" * 8,
            dlc=8,
            is_error_frame=self.error_after is not None and len(self.sent) >= self.error_after,
        )

    def send(self, frame, timeout):
        assert 0 < timeout <= self.profile.send_timeout_seconds
        self.sent.append((frame, self.clock.now))
        self.clock.now += self.delay
        if self.send_error is not None:
            raise self.send_error

    def describe(self):
        return {"hardware_opened": False, "interface": "fake bench (test only)"}

    def close(self):
        self.closed = True
        if self.close_error:
            raise self.close_error


@pytest.fixture
def setup_campaign(recording):
    directory, _ = recording
    plan = generate_plan(
        directory / "evidence.jsonl",
        load_planning_profile(ROOT / "config" / "planning.example.yaml"),
    )
    profile = load_execution_profile(ROOT / "config" / "execution.simulation.yaml")
    return plan, profile


def run_fake(tmp_path, plan, profile, **behavior):
    clock = Clock()
    transport = BenchTransport(clock, profile, **behavior)
    directory, report = execute_campaign(
        plan,
        profile,
        "simulation",
        tmp_path,
        transport_factory=lambda *_: transport,
        clock=clock,
    )
    return directory, report, transport


def test_campaign_executes_exact_plan_with_real_guarded_spacing(setup_campaign, tmp_path):
    plan, profile = setup_campaign
    directory, report, transport = run_fake(tmp_path, plan, profile)
    assert report.status == "completed"
    assert report.attempted_frames == report.accepted_frames == 23
    assert report.uncertain_cases == []
    assert transport.closed
    assert [frame for frame, _ in transport.sent] == [case.frame for case in plan.plan.cases]
    assert all(
        b[1] - a[1] >= 0.1 - 1e-12
        for a, b in zip(transport.sent[:-1], transport.sent[1:], strict=True)
    )
    events = [
        json.loads(line) for line in (directory / "campaign.events.jsonl").read_text().splitlines()
    ]
    assert [event["sequence"] for event in events] == list(range(1, len(events) + 1))
    assert all(event["mode"] == "simulation" for event in events)
    assert validate_artifacts(directory).valid


@pytest.mark.parametrize(
    "changes,message",
    [
        ({"max_frames": 22}, "max_frames"),
        ({"min_interval_ms": 101}, "min_interval"),
        ({"max_duration_seconds": 1.0}, "budget"),
        (
            {
                "targets": [
                    {
                        "arbitration_id": 0x100,
                        "is_extended_id": False,
                        "allowed_lengths": [8],
                    }
                ]
            },
            "allowlist",
        ),
    ],
)
def test_preflight_refuses_before_creating_output(setup_campaign, tmp_path, changes, message):
    plan, profile = setup_campaign
    profile = type(profile).model_validate({**profile.model_dump(), **changes})
    output = tmp_path / "not_created"
    with pytest.raises(ValueError, match=message):
        execute_campaign(plan, profile, "simulation", output)
    assert not output.exists()


def test_missing_baseline_blocks_all_transmission(setup_campaign, tmp_path):
    plan, profile = setup_campaign
    directory, report, transport = run_fake(tmp_path, plan, profile, drop_after=0)
    assert report.status == "aborted"
    assert report.attempted_frames == 0
    assert transport.sent == [] and transport.closed
    assert "baseline" in report.errors[0]
    assert validate_artifacts(directory).valid


def test_health_silence_stops_before_second_send(setup_campaign, tmp_path):
    plan, profile = setup_campaign
    profile = profile.model_copy(
        update={
            "health": profile.health.model_copy(
                update={
                    "baseline_seconds": 0.05,
                    "silence_timeout_seconds": 0.05,
                    "post_seconds": 0.05,
                }
            ),
        }
    )
    directory, report, transport = run_fake(tmp_path, plan, profile, drop_after=1)
    assert report.status == "aborted"
    assert len(transport.sent) == 1
    assert "not proof of a crash" in report.errors[0]
    assert validate_artifacts(directory).valid


def test_observed_error_frame_stops_transmission(setup_campaign, tmp_path):
    plan, profile = setup_campaign
    directory, report, transport = run_fake(tmp_path, plan, profile, error_after=1)
    assert report.status == "aborted"
    assert len(transport.sent) == 1
    assert "CAN error frame" in report.errors[0]
    assert validate_artifacts(directory).valid


@pytest.mark.parametrize(
    "error,status",
    [
        (can.CanOperationError("disconnected during send"), "failed"),
        (KeyboardInterrupt(), "cancelled"),
    ],
)
def test_send_failure_is_uncertain_and_never_retried(setup_campaign, tmp_path, error, status):
    plan, profile = setup_campaign
    directory, report, transport = run_fake(tmp_path, plan, profile, send_error=error)
    assert report.status == status
    assert report.attempted_frames == 1 and report.accepted_frames == 0
    assert report.uncertain_cases == [1]
    assert len(transport.sent) == 1 and transport.closed
    assert validate_artifacts(directory).valid


def test_blocked_driver_overrun_stops_future_scheduling(setup_campaign, tmp_path):
    plan, profile = setup_campaign
    directory, report, transport = run_fake(tmp_path, plan, profile, delay=20)
    assert report.status == "aborted"
    assert report.accepted_frames == 1
    assert report.elapsed_seconds > profile.max_duration_seconds
    assert len(transport.sent) == 1 and transport.closed
    assert validate_artifacts(directory).valid


def test_shutdown_failure_never_reports_completion(setup_campaign, tmp_path):
    plan, profile = setup_campaign
    directory, report, transport = run_fake(
        tmp_path, plan, profile, close_error=can.CanOperationError("shutdown failed")
    )
    assert report.status == "failed"
    assert transport.closed
    assert "shutdown failed" in report.errors[-1]
    assert validate_artifacts(directory).valid


def test_rx_budget_stops_during_baseline(setup_campaign, tmp_path):
    plan, profile = setup_campaign
    profile = profile.model_copy(update={"max_rx_frames": 1})
    directory, report, transport = run_fake(tmp_path, plan, profile)
    assert report.status == "aborted"
    assert report.rx_frames == 1
    assert not transport.sent and transport.closed
    assert validate_artifacts(directory).valid


def test_evidence_failure_blocks_driver_entry(setup_campaign, tmp_path, monkeypatch):
    from can_security_platform.campaign import EventJournal

    original = EventJournal.emit

    def fail_attempt(self, kind, **kwargs):
        if kind == "tx_attempt":
            raise OSError("storage unavailable")
        return original(self, kind, **kwargs)

    monkeypatch.setattr(EventJournal, "emit", fail_attempt)
    plan, profile = setup_campaign
    directory, report, transport = run_fake(tmp_path, plan, profile)
    assert report.status == "failed"
    assert not transport.sent and transport.closed
    assert report.uncertain_cases == [1]
    assert not validate_artifacts(directory).valid


def test_guard_refuses_early_out_of_order_or_unresolved_sends(setup_campaign):
    plan, profile = setup_campaign
    guard = TransmitGuard(plan, profile, deadline=10.0)
    first, second = plan.plan.cases[:2]
    with pytest.raises(GuardViolation, match="baseline"):
        guard.reserve(first, 0)
    guard.activate()
    with pytest.raises(GuardViolation, match="exact"):
        guard.reserve(second, 0)
    guard.reserve(first, 0)
    with pytest.raises(GuardViolation, match="unresolved"):
        guard.reserve(second, 0)
    guard.confirm(first, 0)
    with pytest.raises(GuardViolation, match="interval"):
        guard.reserve(second, 0.099)
    guard.reserve(second, 0.1)
    with pytest.raises(GuardViolation, match="duration"):
        guard.check_time(10.0)


def hardware_plan_and_profile(plan, profile):
    hardware = plan.plan.model_copy(
        update={"source": plan.plan.source.model_copy(update={"evidence_mode": "hardware"})}
    )
    artifact = PlanArtifact(plan=hardware, plan_sha256=plan_hash(hardware))
    hardware_profile = profile.model_copy(
        update={"transport": PcanConfig(interface="pcan", channel="PCAN_USBBUS1", bitrate=500000)}
    )
    authorization = Authorization(
        authorize_active=True,
        confirm_isolated_bench=True,
        acknowledge_unqualified_hardware=True,
        approved_plan_sha256=artifact.plan_sha256,
    )
    return artifact, hardware_profile, authorization


@pytest.mark.parametrize(
    "missing",
    [
        "authorize_active",
        "confirm_isolated_bench",
        "acknowledge_unqualified_hardware",
        "approved_plan_sha256",
    ],
)
def test_hardware_authorization_is_explicit_and_plan_specific(setup_campaign, tmp_path, missing):
    artifact, profile, auth = hardware_plan_and_profile(*setup_campaign)
    auth = auth.model_copy(update={missing: None if missing == "approved_plan_sha256" else False})
    with pytest.raises(ValueError, match="requires"):
        execute_campaign(
            artifact, profile, "hardware", tmp_path / "not_created", authorization=auth
        )
    assert not (tmp_path / "not_created").exists()


def test_synthetic_source_and_unconfirmed_socketcan_are_refused(setup_campaign):
    plan, profile = setup_campaign
    artifact, hardware_profile, auth = hardware_plan_and_profile(plan, profile)
    with pytest.raises(ValueError, match="synthetic"):
        preflight(
            plan,
            hardware_profile,
            "hardware",
            auth.model_copy(
                update={
                    "approved_plan_sha256": plan.plan_sha256,
                }
            ),
        )
    with pytest.raises(ValueError, match="external-active"):
        preflight(
            artifact,
            hardware_profile.model_copy(
                update={
                    "transport": SocketcanConfig(interface="socketcan", channel="can0"),
                }
            ),
            "hardware",
            auth,
        )


def test_active_pcan_adapter_only_uses_explicit_parameters(setup_campaign, monkeypatch):
    _, profile, _ = hardware_plan_and_profile(*setup_campaign)
    opened, sent = [], []

    class FakeBus:
        def send(self, message, timeout):
            sent.append((message, timeout))

        def shutdown(self):
            return None

    def factory(**kwargs):
        opened.append(kwargs)
        return FakeBus()

    monkeypatch.setattr(can, "Bus", factory)
    source = PythonCanActiveTransport(profile)
    source.send(setup_campaign[0].plan.cases[0].frame, 0.05)
    source.close()
    assert opened[0]["listen_only"] is False
    assert opened[0]["ignore_config"] is True
    assert opened[0]["auto_reset"] is False
    assert opened[0]["fd"] is False
    assert sent[0][0].arbitration_id == 0x100
    assert sent[0][1] == 0.05


def test_campaign_journal_tampering_is_rejected(setup_campaign, tmp_path):
    directory, _, _ = run_fake(tmp_path, *setup_campaign)
    path = directory / "campaign.events.jsonl"
    with path.open("ab") as handle:
        handle.write(b"\n")
    assert not validate_artifacts(directory).valid


def test_post_observation_can_abort_after_all_cases_were_accepted(setup_campaign, tmp_path):
    plan, profile = setup_campaign
    directory, report, transport = run_fake(
        tmp_path, plan, profile, drop_after=len(plan.plan.cases)
    )
    assert report.status == "aborted"
    assert report.accepted_frames == len(plan.plan.cases)
    assert transport.closed
    assert validate_artifacts(directory).valid


def test_connection_delay_consumes_budget_before_any_send(setup_campaign, tmp_path):
    plan, profile = setup_campaign
    clock = Clock()
    transport = BenchTransport(clock, profile)

    def delayed_open(*_):
        clock.now = 20.0
        return transport

    directory, report = execute_campaign(
        plan, profile, "simulation", tmp_path, transport_factory=delayed_open, clock=clock
    )
    assert report.status == "aborted"
    assert not transport.sent and transport.closed
    assert validate_artifacts(directory).valid


def test_driver_open_failure_retains_a_failed_bundle(setup_campaign, tmp_path):
    plan, profile = setup_campaign

    def failed(*_):
        raise can.CanInitializationError("adapter unavailable")

    directory, report = execute_campaign(
        plan, profile, "simulation", tmp_path, transport_factory=failed, clock=Clock()
    )
    assert report.status == "failed"
    assert report.attempted_frames == 0
    assert "adapter unavailable" in report.errors[0]
    assert validate_artifacts(directory).valid


def test_exact_preflight_budget_does_not_fail_from_float_rounding(setup_campaign, tmp_path):
    plan, profile = setup_campaign
    profile = profile.model_copy(update={"max_duration_seconds": 3.9})
    _, report, _ = run_fake(tmp_path, plan, profile)
    assert report.status == "completed"
