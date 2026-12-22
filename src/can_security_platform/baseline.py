import time
from dataclasses import dataclass
from decimal import Context, Decimal, localcontext
from html import escape
from pathlib import Path
from typing import Annotated, Literal, Self

import yaml
from pydantic import Field, model_validator

from can_security_platform import __version__
from can_security_platform.analysis import Profiler
from can_security_platform.config import StrictModel
from can_security_platform.evidence import scan_evidence
from can_security_platform.models import (
    FD_LENGTHS,
    EvidenceRecord,
    Frame,
    ImportedFrameSource,
    TrafficProfile,
)
from can_security_platform.planning import Digest
from can_security_platform.reporting import (
    LIMITATIONS,
    local_artifact_file,
    new_run_directory,
    utc_now,
    write_json,
)

FindingKind = Literal[
    "unexpected_stream",
    "length_outside_policy",
    "interval_below_minimum",
    "interval_above_maximum",
    "count_below_minimum",
    "count_above_maximum",
    "timestamp_regression",
    "timing_not_evaluated",
]
Assessment = Literal["policy_deviations", "no_policy_deviations", "inconclusive"]
Length = Annotated[int, Field(ge=0, le=64)]
NOT_EVALUATED = frozenset({"timestamp_regression", "timing_not_evaluated"})


class BaselineRule(StrictModel):
    arbitration_id: int = Field(ge=0, le=0x1FFFFFFF)
    is_extended_id: bool
    is_fd: bool = False
    kind: Literal["data", "remote", "error"] = "data"
    is_rx: bool = True
    allowed_lengths: list[Length] = Field(min_length=1, max_length=16)
    min_count: int = Field(default=1, ge=0, le=1_000_000)
    max_count: int | None = Field(default=None, ge=0, le=1_000_000)
    min_interval_ms: float | None = Field(default=None, ge=0, le=3_600_000)
    max_interval_ms: float | None = Field(default=None, ge=0, le=3_600_000)

    @property
    def stream(self) -> str:
        return Frame(
            timestamp=0.0,
            arbitration_id=self.arbitration_id,
            is_extended_id=self.is_extended_id,
            is_fd=self.is_fd,
            is_remote_frame=self.kind == "remote",
            is_error_frame=self.kind == "error",
            is_rx=self.is_rx,
            dlc=0,
            data="",
        ).stream_key

    @property
    def checks_timing(self) -> bool:
        return self.min_interval_ms is not None or self.max_interval_ms is not None

    @model_validator(mode="after")
    def validate_rule(self) -> Self:
        _ = self.stream
        if len(set(self.allowed_lengths)) != len(self.allowed_lengths):
            raise ValueError("allowed_lengths must be unique")
        if any(
            length not in (FD_LENGTHS if self.is_fd else range(9))
            for length in self.allowed_lengths
        ):
            raise ValueError("allowed length is invalid for the selected CAN format")
        if self.max_count is not None and self.max_count < self.min_count:
            raise ValueError("max_count must not be less than min_count")
        if (
            self.min_interval_ms is not None
            and self.max_interval_ms is not None
            and self.max_interval_ms < self.min_interval_ms
        ):
            raise ValueError("max_interval_ms must not be less than min_interval_ms")
        return self


class BaselineProfile(StrictModel):
    schema_version: Literal[1] = 1
    evidence_mode: Literal["simulation", "hardware"]
    rules: list[BaselineRule] = Field(min_length=1, max_length=64)
    unexpected_streams: Literal["report", "allow"] = "report"
    max_input_frames: int = Field(default=1_000_000, ge=1, le=1_000_000)
    max_streams: int = Field(default=4096, ge=1, le=100_000)

    @model_validator(mode="after")
    def validate_rules(self) -> Self:
        if len({rule.stream for rule in self.rules}) != len(self.rules):
            raise ValueError("baseline stream rules must be unique")
        if sum(rule.min_count for rule in self.rules) > self.max_input_frames:
            raise ValueError("minimum counts cannot fit max_input_frames")
        if sum(rule.min_count > 0 for rule in self.rules) > self.max_streams:
            raise ValueError("required streams cannot fit max_streams")
        return self


class EvidenceReference(StrictModel):
    sequence: int = Field(ge=1)
    imported_from: ImportedFrameSource | None = None


class FindingSample(StrictModel):
    record: EvidenceReference
    previous: EvidenceReference | None = None
    observed: int | str | None = None


class BaselineFinding(StrictModel):
    stream: str
    kind: FindingKind
    category: Literal["deviation", "not_evaluated"]
    occurrences: int = Field(ge=1)
    first: FindingSample | None
    last: FindingSample | None


class RuleResult(StrictModel):
    stream: str
    observed_count: int = Field(ge=0)
    intervals_evaluated: int = Field(ge=0)
    timestamp_regressions: int = Field(ge=0)


class BaselineEvaluation(StrictModel):
    schema_version: Literal[1] = 1
    engine_version: Literal["baseline-policy-v1"] = "baseline-policy-v1"
    assessment: Assessment
    evidence_sha256: Digest
    evidence_mode: Literal["simulation", "hardware"]
    evidence_schema_version: Literal[1, 2]
    source_channel: str | None
    traffic: TrafficProfile
    rules: list[RuleResult]
    findings: list[BaselineFinding]


@dataclass
class _RuleState:
    rule: BaselineRule
    count: int = 0
    intervals: int = 0
    regressions: int = 0
    previous: EvidenceRecord | None = None


def load_baseline_profile(path: Path) -> BaselineProfile:
    with path.open(encoding="utf-8") as handle:
        return BaselineProfile.model_validate(yaml.safe_load(handle))


def _reference(record: EvidenceRecord) -> EvidenceReference:
    return EvidenceReference(sequence=record.sequence, imported_from=record.imported_from)


def _sample(
    record: EvidenceRecord | None,
    observed: int | str | None = None,
    previous: EvidenceRecord | None = None,
) -> FindingSample | None:
    if record is None:
        return None
    return FindingSample(
        record=_reference(record),
        observed=observed,
        previous=_reference(previous) if previous is not None else None,
    )


def evaluate_baseline(path: Path, profile: BaselineProfile) -> BaselineEvaluation:
    profile = BaselineProfile.model_validate(profile.model_dump())
    profiler = Profiler(profile.max_streams)
    states = {rule.stream: _RuleState(rule) for rule in profile.rules}
    findings: dict[tuple[str, FindingKind], BaselineFinding] = {}

    def add(stream: str, kind: FindingKind, sample: FindingSample | None) -> None:
        key = stream, kind
        existing = findings.get(key)
        findings[key] = BaselineFinding(
            stream=stream,
            kind=kind,
            category="not_evaluated" if kind in NOT_EVALUATED else "deviation",
            occurrences=existing.occurrences + 1 if existing else 1,
            first=existing.first if existing else sample,
            last=sample,
        )

    def consume(record: EvidenceRecord) -> None:
        if record.sequence > profile.max_input_frames:
            raise ValueError("baseline input exceeds max_input_frames")
        if record.mode != profile.evidence_mode:
            raise ValueError("evidence origin does not match the baseline profile")
        profiler.add(record.frame)
        stream = record.frame.stream_key
        state = states.get(stream)
        if state is None:
            if profile.unexpected_streams == "report":
                add(stream, "unexpected_stream", _sample(record))
            return
        rule = state.rule
        state.count += 1
        if record.frame.dlc not in rule.allowed_lengths:
            add(stream, "length_outside_policy", _sample(record, record.frame.dlc))
        if state.previous is not None:
            gap = (
                Decimal(str(record.frame.timestamp)) - Decimal(str(state.previous.frame.timestamp))
            ) * 1000
            if gap < 0:
                state.regressions += 1
                if rule.checks_timing:
                    add(
                        stream,
                        "timestamp_regression",
                        _sample(record, format(gap, "f"), state.previous),
                    )
            elif rule.checks_timing:
                state.intervals += 1
                sample = _sample(record, format(gap, "f"), state.previous)
                if rule.min_interval_ms is not None and gap < Decimal(str(rule.min_interval_ms)):
                    add(stream, "interval_below_minimum", sample)
                if rule.max_interval_ms is not None and gap > Decimal(str(rule.max_interval_ms)):
                    add(stream, "interval_above_maximum", sample)
        state.previous = record

    # Enough precision for exact differences across finite binary64 decimal timestamps.
    with localcontext(Context(prec=650)):
        scan = scan_evidence(path, consume)
    if not scan.records or scan.mode is None or scan.schema_version not in (1, 2):
        raise ValueError("baseline checks require non-empty evidence")
    for stream, state in states.items():
        rule = state.rule
        if state.count < rule.min_count:
            add(stream, "count_below_minimum", _sample(state.previous, state.count))
        if rule.max_count is not None and state.count > rule.max_count:
            add(stream, "count_above_maximum", _sample(state.previous, state.count))
        if rule.checks_timing and not state.intervals and not state.regressions:
            add(stream, "timing_not_evaluated", _sample(state.previous))
    ordered = [findings[key] for key in sorted(findings)]
    assessment: Assessment = "no_policy_deviations"
    if any(finding.category == "deviation" for finding in ordered):
        assessment = "policy_deviations"
    elif ordered:
        assessment = "inconclusive"
    return BaselineEvaluation(
        assessment=assessment,
        evidence_sha256=scan.sha256,
        evidence_mode=scan.mode,
        evidence_schema_version=scan.schema_version,
        source_channel=scan.source_channel,
        traffic=profiler.snapshot(),
        rules=[
            RuleResult(
                stream=stream,
                observed_count=state.count,
                intervals_evaluated=state.intervals,
                timestamp_regressions=state.regressions,
            )
            for stream, state in states.items()
        ],
        findings=ordered,
    )


class BaselineManifest(StrictModel):
    schema_version: Literal[1] = 1
    kind: Literal["baseline_check"] = "baseline_check"
    mode: Literal["offline"] = "offline"
    run_id: str
    software_version: str
    started_utc: str
    source_name: str
    profile: BaselineProfile


class BaselineReport(BaselineManifest):
    status: Literal["completed"] = "completed"
    finished_utc: str
    elapsed_seconds: float = Field(ge=0)
    evaluation: BaselineEvaluation
    limitations: list[str]


def render_baseline(report: BaselineReport) -> str:
    rows = "".join(
        "<tr>"
        + "".join(
            f"<td>{escape(str(value))}</td>"
            for value in (
                finding.stream,
                finding.kind,
                finding.category,
                finding.occurrences,
                finding.first.model_dump_json() if finding.first else "No observed record",
                finding.last.model_dump_json() if finding.last else "No observed record",
            )
        )
        + "</tr>"
        for finding in report.evaluation.findings
    )
    notices = "".join(f"<li>{escape(text)}</li>" for text in report.limitations)
    return (
        "<!doctype html><html lang='en'><meta charset='utf-8'>"
        "<title>CAN baseline policy check</title>"
        "<style>body{font-family:system-ui;margin:2rem}table{border-collapse:collapse}"
        "td,th{border:1px solid #aaa;padding:.4rem}pre{white-space:pre-wrap}</style>"
        "<h1>CAN baseline policy check</h1>"
        f"<p>Status: {report.status}; assessment: {report.evaluation.assessment}</p>"
        f"<p>Source SHA-256: {report.evaluation.evidence_sha256}</p>"
        "<h2>Aggregated findings</h2><table><tr><th>Stream</th><th>Kind</th>"
        "<th>Category</th><th>Occurrences</th><th>First evidence sample</th>"
        f"<th>Last evidence sample</th></tr>{rows}</table>"
        f"<h2>Limitations</h2><ul>{notices}</ul>"
        f"<h2>Full result and policy</h2><pre>{escape(report.model_dump_json(indent=2))}</pre>"
        "</html>"
    )


def write_baseline(
    path: Path,
    profile: BaselineProfile,
    output: Path,
) -> tuple[Path, BaselineReport]:
    started_utc, started = utc_now(), time.monotonic()
    evaluation = evaluate_baseline(path, profile)
    directory = new_run_directory(output)
    manifest = BaselineManifest(
        run_id=directory.name,
        software_version=__version__,
        started_utc=started_utc,
        source_name=path.name,
        profile=profile,
    )
    write_json(directory / "run.json", manifest.model_dump(mode="json"))
    report = BaselineReport(
        **manifest.model_dump(),
        finished_utc=utc_now(),
        elapsed_seconds=time.monotonic() - started,
        evaluation=evaluation,
        limitations=[
            *LIMITATIONS,
            "Policy deviations are descriptive, not vulnerabilities or conformance verdicts.",
            "No deviations means only the declared rules found none in these recorded frames.",
            "Policies are operator-supplied expectations, not automatically learned baselines.",
            "Counts apply to supplied frames; equal observation-window duration is not assumed.",
            "Intervals use consecutive matching source timestamps, not host receipt clocks.",
            "Regressing intervals are not evaluated; first/last-window silence is not inferred.",
            "Timing without a valid pair is not evaluated, never a successful timing check.",
            "Findings retain counts and first/last samples, not every violating frame.",
            "Interval samples are decimal millisecond strings; length samples are DLC bytes.",
            "Missing-stream findings have no fabricated evidence reference.",
            "External evidence is referenced by hash; validation requires explicit --evidence.",
        ],
    )
    write_json(directory / "baseline.json", report.model_dump(mode="json"))
    with (directory / "report.html").open("x", encoding="utf-8") as handle:
        handle.write(render_baseline(report))
    return directory, report


def validate_baseline_bundle(directory: Path, evidence: Path) -> BaselineReport:
    report = BaselineReport.model_validate_json(
        local_artifact_file(directory, "baseline.json").read_bytes()
    )
    manifest = BaselineManifest.model_validate_json(
        local_artifact_file(directory, "run.json").read_bytes()
    )
    if manifest != BaselineManifest.model_validate(
        {name: getattr(report, name) for name in BaselineManifest.model_fields}
    ):
        raise ValueError("baseline startup manifest disagrees with report")
    if evaluate_baseline(evidence, manifest.profile) != report.evaluation:
        raise ValueError("explicit evidence does not reproduce the baseline evaluation")
    if local_artifact_file(directory, "report.html").read_text(encoding="utf-8") != render_baseline(
        report
    ):
        raise ValueError("baseline HTML disagrees with report")
    return report
