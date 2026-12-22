import time
from collections.abc import Callable
from decimal import Decimal
from html import escape
from pathlib import Path
from typing import TextIO

import can

from can_security_platform import __version__
from can_security_platform.campaign_models import (
    Authorization,
    CampaignEvent,
    CampaignManifest,
    CampaignReport,
    CampaignStatus,
    EventKind,
    ExecutionProfile,
    HealthPolicy,
    Mode,
    Phase,
)
from can_security_platform.campaign_transport import CampaignTransport, open_campaign_transport
from can_security_platform.config import SocketcanConfig
from can_security_platform.models import Frame
from can_security_platform.planning import PlanArtifact, PlannedCase, PlannedFrame, validate_plan
from can_security_platform.reporting import file_hash, new_run_directory, utc_now, write_json


class GuardViolation(ValueError):
    """A campaign scheduling, authorization or observation guard stopped execution."""


def preflight(
    artifact: PlanArtifact, profile: ExecutionProfile, mode: Mode, authorization: Authorization
) -> None:
    validate_plan(artifact)
    if mode not in ("simulation", "hardware"):
        raise ValueError("execution mode must be simulation or hardware")
    if (
        authorization.approved_plan_sha256 is not None
        and authorization.approved_plan_sha256 != artifact.plan_sha256
    ):
        raise ValueError("approved plan hash does not match the selected plan")
    if mode == "hardware":
        if not (
            authorization.authorize_active
            and authorization.confirm_isolated_bench
            and authorization.acknowledge_unqualified_hardware
            and authorization.approved_plan_sha256 == artifact.plan_sha256
        ):
            raise ValueError(
                "hardware execution requires active authorization, isolated-bench confirmation, "
                "unqualified-hardware acknowledgement and explicit approval of this plan hash"
            )
        if profile.transport is None:
            raise ValueError("hardware execution requires an explicit transport")
        if artifact.plan.source.evidence_mode != "hardware":
            raise ValueError("hardware execution refuses plans derived from synthetic evidence")
        if (
            isinstance(profile.transport, SocketcanConfig)
            and not authorization.confirm_external_active
        ):
            raise ValueError("SocketCAN execution requires --confirm-external-active")
    if len(artifact.plan.cases) > profile.max_frames:
        raise ValueError("plan exceeds execution max_frames")
    if artifact.plan.profile.interval_ms < profile.min_interval_ms:
        raise ValueError("plan interval is below execution min_interval_ms")
    allowed = {target.key: target.allowed_lengths for target in profile.targets}
    for case in artifact.plan.cases:
        key = case.frame.arbitration_id, case.frame.is_extended_id
        if key not in allowed or case.frame.dlc not in allowed[key]:
            raise ValueError(f"case {case.sequence} violates the independent execution allowlist")
    required = (
        Decimal(str(profile.health.baseline_seconds))
        + Decimal(str(profile.health.post_seconds))
        + Decimal(artifact.plan.planned_duration_ms) / 1000
        + Decimal(len(artifact.plan.cases)) * Decimal(str(profile.send_timeout_seconds))
    )
    if required > Decimal(str(profile.max_duration_seconds)):
        raise ValueError(f"execution needs at least {required} s of budget including send timeouts")


class TransmitGuard:
    def __init__(
        self, artifact: PlanArtifact, profile: ExecutionProfile, *, deadline: float
    ) -> None:
        self.artifact = artifact
        self.profile = profile
        self.deadline = deadline
        self.attempted: list[int] = []
        self.accepted: list[int] = []
        self.next_allowed = 0.0
        self._active = False

    def activate(self) -> None:
        self._active = True

    def check_time(self, now: float) -> None:
        if now >= self.deadline:
            raise GuardViolation("campaign duration budget exhausted")

    def reserve(self, case: PlannedCase, now: float) -> None:
        self.check_time(now)
        if not self._active:
            raise GuardViolation("transmission blocked before baseline approval")
        if len(self.attempted) != len(self.accepted):
            raise GuardViolation("unresolved send attempt; retries and continuation are forbidden")
        if len(self.attempted) >= min(self.profile.max_frames, len(self.artifact.plan.cases)):
            raise GuardViolation("transmission frame budget exhausted")
        if case != self.artifact.plan.cases[len(self.attempted)]:
            raise GuardViolation("transmission must match the next exact planned case")
        frame = PlannedFrame.model_validate(case.frame.model_dump())
        allowed = {target.key: target.allowed_lengths for target in self.profile.targets}
        key = frame.arbitration_id, frame.is_extended_id
        if key not in allowed or frame.dlc not in allowed[key]:
            raise GuardViolation("transmission violates execution allowlist")
        if now < self.next_allowed:
            raise GuardViolation("transmission interval budget violated")
        self.attempted.append(case.sequence)

    def confirm(self, case: PlannedCase, now: float) -> None:
        if not self.attempted or self.attempted[-1] != case.sequence:
            raise GuardViolation("driver acceptance does not match the pending case")
        if len(self.accepted) + 1 != len(self.attempted):
            raise GuardViolation("driver acceptance is duplicated or out of order")
        self.accepted.append(case.sequence)
        self.next_allowed = now + self.artifact.plan.profile.interval_ms / 1000


class HealthWatch:
    def __init__(self, policy: HealthPolicy) -> None:
        self.policy = policy
        self.counts = {target.key: 0 for target in policy.targets}
        self.last_seen: dict[tuple[int, bool], float] = {}

    def observe(self, frame: Frame, now: float) -> None:
        key = frame.arbitration_id, frame.is_extended_id
        if (
            key in self.counts
            and frame.is_rx
            and not (frame.is_fd or frame.is_remote_frame or frame.is_error_frame)
        ):
            self.counts[key] += 1
            self.last_seen[key] = now

    def check(self, now: float, *, baseline: bool = False) -> None:
        for key, count in self.counts.items():
            label = f"{'extended' if key[1] else 'standard'}:0x{key[0]:X}"
            if baseline and count < self.policy.min_baseline_frames:
                raise GuardViolation(f"insufficient baseline observations for {label}")
            if key not in self.last_seen or (
                now - self.last_seen[key] >= self.policy.silence_timeout_seconds
            ):
                raise GuardViolation(f"observed message silence for {label}; not proof of a crash")


class EventJournal:
    def __init__(
        self, handle: TextIO, mode: Mode, started: float, clock: Callable[[], float]
    ) -> None:
        self._handle = handle
        self._mode = mode
        self._started = started
        self._clock = clock
        self.phase: Phase = "opening"
        self.count = 0

    def emit(
        self,
        kind: EventKind,
        *,
        case: PlannedCase | None = None,
        frame: Frame | None = None,
        detail: str = "",
    ) -> None:
        event = CampaignEvent(
            sequence=self.count + 1,
            mode=self._mode,
            elapsed_ns=int((self._clock() - self._started) * 1_000_000_000),
            phase=self.phase,
            kind=kind,
            case_sequence=case.sequence if case is not None else None,
            tx_frame=case.frame if case is not None else None,
            rx_frame=frame,
            detail=detail,
        )
        self._handle.write(event.model_dump_json() + "\n")
        self._handle.flush()
        self.count += 1

    def enter(self, phase: Phase) -> None:
        self.phase = phase
        self.emit("phase")


def render_campaign(report: CampaignReport, artifact: PlanArtifact) -> str:
    rows = "".join(
        f"<tr><td>{case.sequence}</td><td>0x{case.frame.arbitration_id:X}</td>"
        f"<td>{escape(case.frame.data)}</td><td>"
        + (
            "driver_accepted"
            if case.sequence <= report.accepted_frames
            else "uncertain"
            if case.sequence in report.uncertain_cases
            else "not_attempted"
        )
        + "</td></tr>"
        for case in artifact.plan.cases
    )
    return (
        "<!doctype html><html lang='en'><meta charset='utf-8'>"
        "<title>CAN campaign report</title>"
        "<style>body{font-family:system-ui;margin:2rem}table{border-collapse:collapse}"
        "td,th{border:1px solid #aaa;padding:.4rem}pre{white-space:pre-wrap}</style>"
        f"<h1>CAN campaign: {report.mode}</h1><p>Status: {report.status}; "
        f"stop: {escape(report.stop_reason)}</p>"
        "<p>Driver acceptance does NOT prove wire delivery, device processing or security.</p>"
        "<table><tr><th>Case</th><th>ID</th><th>Data</th><th>Outcome</th></tr>"
        f"{rows}</table><h2>Full result and limitations</h2>"
        f"<pre>{escape(report.model_dump_json(indent=2))}</pre></html>"
    )


def execute_campaign(
    artifact: PlanArtifact,
    profile: ExecutionProfile,
    mode: Mode,
    output: Path,
    *,
    authorization: Authorization | None = None,
    transport_factory: Callable[
        [ExecutionProfile, Mode], CampaignTransport
    ] = open_campaign_transport,
    clock: Callable[[], float] = time.monotonic,
) -> tuple[Path, CampaignReport]:
    authorization = authorization or Authorization()
    preflight(artifact, profile, mode, authorization)
    directory = new_run_directory(output)
    manifest = CampaignManifest(
        run_id=directory.name,
        mode=mode,
        software_version=__version__,
        started_utc=utc_now(),
        plan_sha256=artifact.plan_sha256,
        profile=profile,
        authorization=authorization,
    )
    write_json(directory / "run.json", manifest.model_dump(mode="json"))
    write_json(directory / "executed-plan.json", artifact.model_dump(mode="json"))
    started = clock()
    guard = TransmitGuard(artifact, profile, deadline=started + profile.max_duration_seconds)
    health = HealthWatch(profile.health)
    source: CampaignTransport | None = None
    status: CampaignStatus = "failed"
    reason = "unexpected_error"
    errors: list[str] = []
    rx_count = 0
    details: dict[str, object] = {"connection_outcome": "not established"}
    events_path = directory / "campaign.events.jsonl"
    with events_path.open("x", encoding="utf-8", newline="\n") as handle:
        journal = EventJournal(handle, mode, started, clock)

        def control(kind: EventKind, text: str) -> None:
            nonlocal status, reason
            try:
                journal.emit(kind, detail=text)
            except OSError as exc:
                errors.append(f"Evidence logging failed: {type(exc).__name__}: {exc}")
                if status != "cancelled":
                    status, reason = "failed", "evidence_error"

        def poll(timeout: float, *, watch: bool) -> None:
            nonlocal rx_count
            guard.check_time(clock())
            if rx_count >= profile.max_rx_frames:
                raise GuardViolation("RX evidence frame budget exhausted")
            if source is None:
                raise RuntimeError("campaign transport is not open")
            frame = source.receive(timeout)
            if frame is not None:
                rx_count += 1
                health.observe(frame, clock())
                journal.emit("rx", frame=frame)
                if frame.is_error_frame:
                    raise GuardViolation("CAN error frame observed; no further sends permitted")
            if watch:
                health.check(clock())

        def wait_until(end: float, *, watch: bool) -> None:
            while clock() < end:
                guard.check_time(clock())
                timeout = min(0.05, end - clock(), guard.deadline - clock())
                if timeout <= 0:
                    guard.check_time(clock())
                    break
                poll(timeout, watch=watch)

        try:
            journal.enter("opening")
            source = transport_factory(profile, mode)
            details = source.describe()
            journal.enter("baseline")
            wait_until(clock() + profile.health.baseline_seconds, watch=False)
            health.check(clock(), baseline=True)
            guard.activate()
            journal.enter("active")
            for case in artifact.plan.cases:
                wait_until(guard.next_allowed, watch=True)
                poll(0.0, watch=True)
                guard.reserve(case, clock())
                journal.emit("tx_attempt", case=case)
                health.check(clock())
                send_now = clock()
                guard.check_time(send_now)
                source.send(
                    case.frame, timeout=min(profile.send_timeout_seconds, guard.deadline - send_now)
                )
                journal.emit("tx_accepted", case=case)
                guard.confirm(case, clock())
                guard.check_time(clock())
                health.check(clock())
            journal.enter("post")
            wait_until(clock() + profile.health.post_seconds, watch=True)
            health.check(clock())
            status, reason = "completed", "plan_completed"
        except GuardViolation as exc:
            status, reason = "aborted", "guard_stop"
            errors.append(str(exc))
            control("abort", str(exc))
        except KeyboardInterrupt:
            status, reason = "cancelled", "operator_cancelled"
            errors.append(
                "Operator cancelled; sends are not retried and partial evidence is retained."
            )
            control("cancelled", errors[-1])
        except (can.CanError, OSError, ValueError, NotImplementedError) as exc:
            reason = "execution_error"
            errors.append(f"{type(exc).__name__}: {exc}")
            control("error", errors[-1])
        finally:
            try:
                journal.enter("cleanup")
            except OSError as exc:
                errors.append(f"Cleanup evidence failed: {type(exc).__name__}: {exc}")
                if status != "cancelled":
                    status, reason = "failed", "evidence_error"
            if source is not None:
                try:
                    source.close()
                except (can.CanError, OSError, ValueError, NotImplementedError) as exc:
                    errors.append(f"Transport shutdown failed: {type(exc).__name__}: {exc}")
                    if status != "cancelled":
                        status, reason = "failed", "shutdown_error"
                    control("error", errors[-1])
    report = CampaignReport(
        **manifest.model_dump(),
        status=status,
        stop_reason=reason,
        finished_utc=utc_now(),
        elapsed_seconds=clock() - started,
        attempted_frames=len(guard.attempted),
        accepted_frames=len(guard.accepted),
        uncertain_cases=guard.attempted[len(guard.accepted) :],
        rx_frames=rx_count,
        event_count=journal.count,
        events_sha256=file_hash(events_path),
        transport_details=details,
        errors=errors,
        limitations=[
            "Authorized isolated benches only; hardware remains unqualified.",
            "Health checks track message availability, not identity, application state or safety.",
            "Synthetic health frames do not model a real device or the effects of test payloads.",
            "A logged attempt may be uncertain, including interruption before driver entry.",
            "Driver acceptance is not on-wire delivery, acknowledgment or target processing.",
            "One synchronous receive path; no independent continuous hardware watchdog.",
            "Driver loss counts are unavailable; upstream drops and delayed errors may be missed.",
            "Budgets bound scheduling, not blocking drivers, controller retries or queued traffic.",
            "Cancellation cannot recall submitted frames; no automatic recovery or continuation.",
            "Hashes and artifact consistency are not authenticity proofs or security verdicts.",
        ],
    )
    write_json(directory / "campaign.json", report.model_dump(mode="json"))
    with (directory / "report.html").open("x", encoding="utf-8", newline="\n") as html:
        html.write(render_campaign(report, artifact))
    return directory, report
