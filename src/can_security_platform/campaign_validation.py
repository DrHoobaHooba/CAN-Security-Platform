import hashlib
from pathlib import Path

from can_security_platform.campaign import HealthWatch, preflight, render_campaign
from can_security_platform.campaign_models import (
    CampaignEvent,
    CampaignManifest,
    CampaignReport,
    Phase,
)
from can_security_platform.planning import load_plan
from can_security_platform.reporting import local_artifact_file


def validate_campaign_bundle(directory: Path) -> CampaignReport:
    report = CampaignReport.model_validate_json(
        local_artifact_file(directory, "campaign.json").read_bytes()
    )
    manifest = CampaignManifest.model_validate_json(
        local_artifact_file(directory, "run.json").read_bytes()
    )
    expected_manifest = CampaignManifest.model_validate(
        {field: getattr(report, field) for field in CampaignManifest.model_fields}
    )
    if manifest != expected_manifest:
        raise ValueError("campaign manifest disagrees with final report")
    artifact = load_plan(local_artifact_file(directory, "executed-plan.json"))
    if artifact.plan_sha256 != report.plan_sha256:
        raise ValueError("executed plan hash disagrees with campaign")
    preflight(artifact, report.profile, report.mode, report.authorization)
    digest = hashlib.sha256()
    count = rx_count = accepted = attempted = 0
    previous_ns = 0
    pending: CampaignEvent | None = None
    last_accepted_ns: int | None = None
    phase: Phase | None = None
    phases: list[Phase] = []
    phase_started_ns: dict[Phase, int] = {}
    stopped = False
    health = HealthWatch(report.profile.health)
    with local_artifact_file(directory, "campaign.events.jsonl").open("rb") as handle:
        while raw := handle.readline(65_537):
            if len(raw) > 65_536:
                raise ValueError("campaign event exceeds 64 KiB")
            digest.update(raw)
            event = CampaignEvent.model_validate_json(raw)
            count += 1
            if event.sequence != count or event.mode != report.mode:
                raise ValueError("campaign event sequence or mode mismatch")
            if event.elapsed_ns < previous_ns:
                raise ValueError("campaign elapsed clock regressed")
            previous_ns = event.elapsed_ns
            now = event.elapsed_ns / 1_000_000_000
            if event.kind == "phase":
                allowed: dict[Phase | None, tuple[Phase, ...]] = {
                    None: ("opening",),
                    "opening": ("baseline", "cleanup"),
                    "baseline": ("active", "cleanup"),
                    "active": ("post", "cleanup"),
                    "post": ("cleanup",),
                    "cleanup": (),
                }
                if event.phase not in allowed[phase]:
                    raise ValueError("invalid campaign phase transition")
                phase = event.phase
                phases.append(phase)
                phase_started_ns[phase] = event.elapsed_ns
                if phase == "active":
                    if now - phase_started_ns["baseline"] / 1e9 + 1e-9 < (
                        report.profile.health.baseline_seconds
                    ):
                        raise ValueError("baseline observation window was shortened")
                    health.check(now, baseline=True)
            elif event.phase != phase:
                raise ValueError("campaign event has inconsistent phase")
            if event.kind == "rx":
                if phase not in ("baseline", "active", "post") or event.rx_frame is None:
                    raise ValueError("RX event outside observation phases")
                rx_count += 1
                health.observe(event.rx_frame, now)
                if event.rx_frame.is_error_frame:
                    stopped = True
            elif event.kind == "tx_attempt":
                if stopped or pending is not None or attempted >= len(artifact.plan.cases):
                    raise ValueError("send after stop, unresolved attempt or plan end")
                case = artifact.plan.cases[attempted]
                if event.case_sequence != case.sequence or event.tx_frame != case.frame:
                    raise ValueError("attempt does not match the next exact planned case")
                if now > report.profile.max_duration_seconds:
                    raise ValueError("attempt exceeds campaign duration budget")
                if last_accepted_ns is not None and (
                    event.elapsed_ns - last_accepted_ns + 1
                    < artifact.plan.profile.interval_ms * 1_000_000
                ):
                    raise ValueError("attempt violates minimum interval")
                health.check(now, baseline=True)
                pending = event
                attempted += 1
            elif event.kind == "tx_accepted":
                if pending is None or (
                    event.case_sequence != pending.case_sequence
                    or event.tx_frame != pending.tx_frame
                ):
                    raise ValueError("driver acceptance lacks a matching pending attempt")
                accepted += 1
                pending = None
                last_accepted_ns = event.elapsed_ns
            elif event.kind in ("abort", "error", "cancelled"):
                stopped = True
    if digest.hexdigest() != report.events_sha256:
        raise ValueError("campaign events SHA-256 mismatch")
    uncertain = [] if pending is None else [pending.case_sequence]
    if (
        count != report.event_count
        or rx_count != report.rx_frames
        or attempted != report.attempted_frames
        or accepted != report.accepted_frames
        or uncertain != report.uncertain_cases
    ):
        raise ValueError("campaign event counts or uncertain outcomes disagree with report")
    if rx_count > report.profile.max_rx_frames or attempted > report.profile.max_frames:
        raise ValueError("campaign evidence exceeds execution budgets")
    if phase != "cleanup":
        raise ValueError("campaign cleanup phase is missing")
    if report.status == "completed":
        if (
            stopped
            or report.errors
            or accepted != len(artifact.plan.cases)
            or pending is not None
            or phases != ["opening", "baseline", "active", "post", "cleanup"]
            or report.stop_reason != "plan_completed"
        ):
            raise ValueError("completed campaign has incomplete or stopped execution")
        post_elapsed = (phase_started_ns["cleanup"] - phase_started_ns["post"]) / 1e9
        if post_elapsed + 1e-9 < report.profile.health.post_seconds:
            raise ValueError("post-observation window was shortened")
    if local_artifact_file(directory, "report.html").read_text(encoding="utf-8") != render_campaign(
        report, artifact
    ):
        raise ValueError("campaign HTML disagrees with campaign.json")
    return report
