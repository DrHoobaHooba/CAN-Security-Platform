from pathlib import Path
from typing import Literal

from can_security_platform.analysis import Profiler
from can_security_platform.baseline import validate_baseline_bundle
from can_security_platform.campaign_validation import validate_campaign_bundle
from can_security_platform.capture_import import validate_import_bundle
from can_security_platform.config import ProfileConfig, StrictModel
from can_security_platform.evidence import scan_evidence
from can_security_platform.models import EvidenceRecord, Report
from can_security_platform.planning import generate_plan, load_plan, preview_jsonl, render_plan
from can_security_platform.reporting import local_artifact_file as _local_file
from can_security_platform.reporting import render_report


class ValidationCheck(StrictModel):
    name: str
    status: Literal["passed", "failed", "not_checked"]
    detail: str


class ArtifactValidation(StrictModel):
    schema_version: Literal[1] = 1
    valid: bool
    kind: Literal["capture", "analysis", "plan", "campaign", "import", "baseline", "unknown"]
    execution_status: str | None
    checks: list[ValidationCheck]
    limitations: list[str]


class _RunManifest(StrictModel):
    schema_version: Literal[1]
    run_id: str
    mode: Literal["simulation", "hardware"]
    started_utc: str
    configuration: dict[str, object]
    software_version: str
    note: str


def validate_artifacts(
    directory: Path, *, evidence: Path | None = None, source: Path | None = None
) -> ArtifactValidation:
    checks: list[ValidationCheck] = []
    kind: Literal["capture", "analysis", "plan", "campaign", "import", "baseline", "unknown"] = (
        "unknown"
    )
    execution_status: str | None = None
    phase = "artifact_files"
    try:
        has_plan = (directory / "plan.json").exists()
        has_summary = (directory / "summary.json").exists()
        has_campaign = (directory / "campaign.json").exists()
        has_import = (directory / "import.json").exists()
        has_baseline = (directory / "baseline.json").exists()
        if sum((has_plan, has_summary, has_campaign, has_baseline)) != 1:
            raise ValueError(
                "directory must contain exactly one plan.json, summary.json, "
                "campaign.json or baseline.json"
            )
        if has_import and not has_summary:
            raise ValueError("import bundle requires summary.json")
        if source is not None and not has_import:
            raise ValueError("--source is only for capture-import directories")
        if has_baseline:
            kind = "baseline"
            phase = "baseline_consistency"
            if evidence is None:
                raise ValueError(
                    "baseline references external evidence; supply --evidence explicitly"
                )
            baseline = validate_baseline_bundle(directory, evidence)
            execution_status = baseline.status
            checks.append(
                ValidationCheck(
                    name=phase,
                    status="passed",
                    detail="Explicit evidence reproduces policy evaluation, findings and report.",
                )
            )
        elif has_import:
            kind = "import"
            phase = "import_consistency"
            if evidence is not None:
                raise ValueError("import bundles use local evidence; use --source for the original")
            imported = validate_import_bundle(directory, source=source)
            execution_status = imported.status
            checks.append(
                ValidationCheck(
                    name=phase,
                    status="passed",
                    detail="Copied source, normalized prefix, provenance and reports agree.",
                )
            )
            checks.append(
                ValidationCheck(
                    name="original_source",
                    status="passed" if source is not None else "not_checked",
                    detail=(
                        "Explicit original matches complete copied bytes."
                        if source is not None
                        else "Local copy checked; supply --source to check the original."
                    ),
                )
            )
        elif has_campaign:
            kind = "campaign"
            phase = "campaign_consistency"
            if evidence is not None:
                raise ValueError("--evidence is only for analysis or plan directories")
            campaign = validate_campaign_bundle(directory)
            execution_status = campaign.status
            checks.append(
                ValidationCheck(
                    name=phase,
                    status="passed",
                    detail="Plan, policy, journal, outcomes, phases, manifest and HTML agree.",
                )
            )
        elif has_plan:
            kind = "plan"
            phase = "plan_policy_and_hash"
            artifact = load_plan(_local_file(directory, "plan.json"))
            checks.append(
                ValidationCheck(
                    name="plan_policy_and_hash",
                    status="passed",
                    detail="Hash, policy, templates, cases, omissions and budgets match.",
                )
            )
            phase = "plan_previews"
            if _local_file(directory, "preview.jsonl").read_text(encoding="utf-8") != preview_jsonl(
                artifact
            ):
                raise ValueError("preview.jsonl does not match the complete plan")
            if _local_file(directory, "preview.html").read_text(encoding="utf-8") != render_plan(
                artifact
            ):
                raise ValueError("preview.html does not match the complete plan")
            checks.append(
                ValidationCheck(
                    name=phase,
                    status="passed",
                    detail="Both previews contain the expected full plan.",
                )
            )
            phase = "source_evidence"
            if evidence is not None:
                regenerated = generate_plan(
                    evidence,
                    artifact.plan.profile,
                    software_version=artifact.plan.software_version,
                )
                if regenerated != artifact:
                    raise ValueError("source evidence does not reproduce this plan")
                checks.append(
                    ValidationCheck(
                        name=phase,
                        status="passed",
                        detail="Explicit evidence reproduces the complete plan and source hash.",
                    )
                )
            else:
                checks.append(
                    ValidationCheck(
                        name=phase,
                        status="not_checked",
                        detail="Supply --evidence to check templates against source bytes.",
                    )
                )
        else:
            phase = "report_schema"
            report = Report.model_validate_json(_local_file(directory, "summary.json").read_bytes())
            kind = "analysis" if report.mode == "offline" else "capture"
            execution_status = report.status
            checks.append(
                ValidationCheck(
                    name=phase,
                    status="passed",
                    detail="Versioned summary schema is valid.",
                )
            )
            phase = "report_metadata"
            if report.status == "completed" and report.errors:
                raise ValueError("completed report contains execution errors")
            if kind == "capture":
                if evidence is not None:
                    raise ValueError("--evidence is only for analysis or plan directories")
                if report.evidence_file != "evidence.jsonl":
                    raise ValueError("capture must reference its local evidence.jsonl")
                source_path = _local_file(directory, "evidence.jsonl")
                config = ProfileConfig.model_validate(report.configuration)
                manifest = _RunManifest.model_validate_json(
                    _local_file(directory, "run.json").read_bytes()
                )
                for field in ("run_id", "mode", "started_utc", "configuration", "software_version"):
                    if getattr(manifest, field) != getattr(report, field):
                        raise ValueError(f"startup manifest disagrees with summary: {field}")
                max_streams = config.capture.max_streams
            else:
                if evidence is None:
                    raise ValueError(
                        "analysis references external evidence; supply --evidence explicitly; "
                        "stored file paths are not followed"
                    )
                source_path = evidence
                max_streams = 100_000
            checks.append(
                ValidationCheck(
                    name=phase,
                    status="passed",
                    detail="Metadata agrees; external report paths have not been followed.",
                )
            )
            phase = "evidence_consistency"
            profiler = Profiler(max_streams)

            def consume(record: EvidenceRecord) -> None:
                if record.sequence <= report.traffic.total_frames:
                    profiler.add(record.frame)

            scan = scan_evidence(source_path, consume)
            if scan.sha256 != report.evidence_sha256:
                raise ValueError("evidence SHA-256 mismatch")
            expected_origin = (
                report.transport.get("evidence_mode") if kind == "analysis" else report.mode
            )
            if scan.records and scan.mode != expected_origin:
                raise ValueError("evidence simulation/hardware origin disagrees with summary")
            if kind == "analysis" and not scan.records and expected_origin is not None:
                raise ValueError("empty analysis must not claim an observed evidence origin")
            if report.traffic.total_frames > scan.records:
                raise ValueError("summary profiles more frames than the evidence contains")
            if report.status == "completed" and report.traffic.total_frames != scan.records:
                raise ValueError("completed summary must profile every evidence record")
            if profiler.snapshot() != report.traffic:
                raise ValueError("recomputed traffic profile disagrees with summary")
            if kind == "capture":
                if scan.records > config.capture.max_frames:
                    raise ValueError("evidence exceeds configured frame budget")
                if report.status == "completed":
                    if report.stop_reason not in ("max_frames", "duration", "source_exhausted"):
                        raise ValueError("unknown completion stop reason")
                    if (
                        report.stop_reason == "max_frames"
                        and scan.records != config.capture.max_frames
                    ):
                        raise ValueError("max_frames stop reason disagrees with evidence count")
                    if report.stop_reason == "source_exhausted" and (
                        report.mode != "simulation" or scan.records != config.simulation.frames
                    ):
                        raise ValueError("simulation exhaustion disagrees with evidence count")
            unprofiled = scan.records - report.traffic.total_frames
            checks.append(
                ValidationCheck(
                    name=phase,
                    status="passed",
                    detail=f"Hash/profile match; unprofiled trailing records: {unprofiled}.",
                )
            )
            phase = "report_html"
            if _local_file(directory, "report.html").read_text(encoding="utf-8") != render_report(
                report
            ):
                raise ValueError("report.html does not match summary.json")
            checks.append(
                ValidationCheck(
                    name=phase,
                    status="passed",
                    detail="HTML representation matches the summary.",
                )
            )
    except (OSError, ValueError) as exc:
        checks.append(
            ValidationCheck(
                name=phase,
                status="failed",
                detail=f"{type(exc).__name__}: {exc}",
            )
        )
    return ArtifactValidation(
        valid=all(check.status != "failed" for check in checks),
        kind=kind,
        execution_status=execution_status,
        checks=checks,
        limitations=[
            "Internal consistency and hashes do not prove authenticity or capture completeness.",
            "Artifact validity is separate from execution success, device health or security.",
            "No hardware is opened and no planned case is executed by validation.",
        ],
    )
