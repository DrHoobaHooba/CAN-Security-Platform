import hashlib
import json
from html import escape
from pathlib import Path
from typing import Annotated, Literal, Self

import yaml
from pydantic import Field, field_validator, model_validator

from can_security_platform import __version__
from can_security_platform.config import StrictModel
from can_security_platform.evidence import scan_evidence
from can_security_platform.models import EvidenceRecord, Frame
from can_security_platform.reporting import new_run_directory, write_json

Strategy = Literal["replay", "zero", "ones", "bit_flip", "length_boundary"]
ClassicLength = Annotated[int, Field(ge=0, le=8)]
Digest = Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]


class PlanTarget(StrictModel):
    arbitration_id: int = Field(ge=0, le=0x1FFFFFFF)
    is_extended_id: bool
    allowed_lengths: list[ClassicLength] = Field(min_length=1, max_length=9)

    @model_validator(mode="after")
    def validate_target(self) -> Self:
        if not self.is_extended_id and self.arbitration_id > 0x7FF:
            raise ValueError("standard target identifier exceeds 11 bits")
        if len(set(self.allowed_lengths)) != len(self.allowed_lengths):
            raise ValueError("allowed_lengths must be unique")
        return self

    @property
    def key(self) -> tuple[int, bool]:
        return self.arbitration_id, self.is_extended_id


class PlanningProfile(StrictModel):
    schema_version: Literal[1] = 1
    seed: int = Field(default=1, ge=0, le=0xFFFFFFFFFFFFFFFF)
    targets: list[PlanTarget] = Field(min_length=1, max_length=64)
    strategies: list[Strategy] = Field(min_length=1, max_length=5)
    max_cases: int = Field(default=256, gt=0, le=10_000)
    interval_ms: int = Field(default=100, ge=10, le=60_000)
    max_duration_ms: int = Field(default=60_000, gt=0, le=3_600_000)
    max_input_frames: int = Field(default=1_000_000, gt=0, le=1_000_000)

    @model_validator(mode="after")
    def validate_unique_rules(self) -> Self:
        if len({target.key for target in self.targets}) != len(self.targets):
            raise ValueError("target identifier/format pairs must be unique")
        if len(set(self.strategies)) != len(self.strategies):
            raise ValueError("strategies must be unique")
        return self


class PlannedFrame(StrictModel):
    arbitration_id: int
    is_extended_id: bool
    data: str
    dlc: int

    @field_validator("data")
    @classmethod
    def canonical_hex(cls, value: str) -> str:
        return Frame.canonical_hex(value)

    @model_validator(mode="after")
    def validate_classic_data(self) -> Self:
        Frame(timestamp=0.0, **self.model_dump())
        return self


class PlanTemplate(StrictModel):
    source_sequence: int = Field(ge=1)
    frame: Frame


class PlannedCase(StrictModel):
    sequence: int = Field(ge=1)
    source_sequence: int = Field(ge=1)
    strategy: Strategy
    variant: str
    offset_ms: int = Field(ge=0)
    frame: PlannedFrame


class OmittedStrategy(StrictModel):
    target_index: int = Field(ge=0)
    strategy: Strategy
    reason: str


class PlanSource(StrictModel):
    evidence_sha256: Digest
    evidence_mode: Literal["simulation", "hardware"]
    record_count: int = Field(gt=0, le=1_000_000)


class TestPlan(StrictModel):
    schema_version: Literal[1] = 1
    generator_version: Literal["classic-data-v1"] = "classic-data-v1"
    software_version: str = Field(min_length=1)
    mode: Literal["offline_plan"] = "offline_plan"
    source: PlanSource
    profile: PlanningProfile
    templates: list[PlanTemplate] = Field(min_length=1, max_length=64)
    cases: list[PlannedCase] = Field(min_length=1, max_length=10_000)
    planned_duration_ms: int = Field(gt=0)
    omissions: list[OmittedStrategy]


class PlanArtifact(StrictModel):
    plan_sha256: Digest
    plan: TestPlan


def load_planning_profile(path: Path) -> PlanningProfile:
    with path.open(encoding="utf-8") as handle:
        return PlanningProfile.model_validate(yaml.safe_load(handle))


def plan_hash(plan: TestPlan) -> str:
    content = json.dumps(
        plan.model_dump(mode="json"), sort_keys=True, separators=(",", ":"), allow_nan=False
    )
    return hashlib.sha256(content.encode("ascii")).hexdigest()


def _variants(
    template: Frame, target: PlanTarget, strategy: Strategy, seed: int, target_index: int
) -> list[tuple[str, bytes]]:
    data = bytes.fromhex(template.data)
    if strategy == "replay":
        return [("original", data)]
    if strategy == "zero":
        return [("all_zero", bytes(len(data)))]
    if strategy == "ones":
        return [("all_ones", b"\xff" * len(data))]
    if strategy == "length_boundary":
        return [
            (f"length_{length}", data[:length].ljust(length, b"\x00"))
            for length in sorted({min(target.allowed_lengths), max(target.allowed_lengths)})
            if length != len(data)
        ]
    variants = []
    for index in range(len(data)):
        bit = (seed + target_index + index) % 8
        changed = bytearray(data)
        changed[index] ^= 1 << bit
        variants.append((f"byte_{index}_bit_{bit}", bytes(changed)))
    return variants


def _assemble_plan(
    profile: PlanningProfile,
    templates: list[PlanTemplate],
    source: PlanSource,
    software_version: str,
) -> TestPlan:
    if len(templates) != len(profile.targets):
        raise ValueError("each target requires exactly one template")
    if len({template.source_sequence for template in templates}) != len(templates):
        raise ValueError("distinct targets cannot share the same source record")
    if source.record_count > profile.max_input_frames:
        raise ValueError("evidence exceeds max_input_frames")
    cases: list[PlannedCase] = []
    omissions: list[OmittedStrategy] = []
    for target_index, (target, template) in enumerate(zip(profile.targets, templates, strict=True)):
        frame = template.frame
        if (
            (frame.arbitration_id, frame.is_extended_id) != target.key
            or frame.is_fd
            or frame.is_remote_frame
            or frame.is_error_frame
            or not frame.is_rx
            or frame.dlc not in target.allowed_lengths
            or template.source_sequence > source.record_count
        ):
            raise ValueError(f"invalid Classic data RX template for target {target_index}")
        for strategy in profile.strategies:
            variants = _variants(frame, target, strategy, profile.seed, target_index)
            if not variants:
                omissions.append(
                    OmittedStrategy(
                        target_index=target_index,
                        strategy=strategy,
                        reason="No applicable variation for this template and permitted lengths.",
                    )
                )
            for variant, data in variants:
                cases.append(
                    PlannedCase(
                        sequence=len(cases) + 1,
                        source_sequence=template.source_sequence,
                        strategy=strategy,
                        variant=variant,
                        offset_ms=len(cases) * profile.interval_ms,
                        frame=PlannedFrame(
                            arbitration_id=frame.arbitration_id,
                            is_extended_id=frame.is_extended_id,
                            data=data.hex(),
                            dlc=len(data),
                        ),
                    )
                )
    if not cases:
        raise ValueError("no applicable cases; select another strategy or template")
    if len(cases) > profile.max_cases:
        raise ValueError(f"plan needs {len(cases)} cases, exceeding max_cases={profile.max_cases}")
    duration = len(cases) * profile.interval_ms
    if duration > profile.max_duration_ms:
        raise ValueError(
            f"plan needs {duration} ms, exceeding max_duration_ms={profile.max_duration_ms}"
        )
    return TestPlan(
        software_version=software_version,
        source=source,
        profile=profile,
        templates=templates,
        cases=cases,
        planned_duration_ms=duration,
        omissions=omissions,
    )


def generate_plan(
    evidence: Path, profile: PlanningProfile, *, software_version: str = __version__
) -> PlanArtifact:
    targets = {target.key: target for target in profile.targets}
    selected: dict[tuple[int, bool], PlanTemplate] = {}

    def consume(record: EvidenceRecord) -> None:
        if record.sequence > profile.max_input_frames:
            raise ValueError(f"evidence exceeds max_input_frames={profile.max_input_frames}")
        frame = record.frame
        key = frame.arbitration_id, frame.is_extended_id
        target = targets.get(key)
        if (
            target is not None
            and key not in selected
            and frame.is_rx
            and not (frame.is_fd or frame.is_remote_frame or frame.is_error_frame)
            and frame.dlc in target.allowed_lengths
        ):
            selected[key] = PlanTemplate(source_sequence=record.sequence, frame=frame)

    scan = scan_evidence(evidence, consume)
    missing = [target for target in profile.targets if target.key not in selected]
    if missing:
        identifiers = ", ".join(
            f"{'extended' if target.is_extended_id else 'standard'}:0x{target.arbitration_id:X}"
            for target in missing
        )
        raise ValueError(f"no permitted Classic data RX template for: {identifiers}")
    if scan.mode is None:
        raise ValueError("cannot plan from empty evidence")
    plan = _assemble_plan(
        profile,
        [selected[target.key] for target in profile.targets],
        PlanSource(evidence_sha256=scan.sha256, evidence_mode=scan.mode, record_count=scan.records),
        software_version,
    )
    return PlanArtifact(plan_sha256=plan_hash(plan), plan=plan)


def validate_plan(artifact: PlanArtifact) -> None:
    if artifact.plan_sha256 != plan_hash(artifact.plan):
        raise ValueError("plan content hash mismatch")
    expected = _assemble_plan(
        artifact.plan.profile,
        artifact.plan.templates,
        artifact.plan.source,
        artifact.plan.software_version,
    )
    if expected != artifact.plan:
        raise ValueError("plan does not match deterministic generation and policy")


def load_plan(path: Path) -> PlanArtifact:
    artifact = PlanArtifact.model_validate_json(path.read_bytes())
    validate_plan(artifact)
    return artifact


def preview_jsonl(artifact: PlanArtifact) -> str:
    return "".join(
        json.dumps(
            {
                "mode": "offline_plan",
                "plan_sha256": artifact.plan_sha256,
                "source_mode": artifact.plan.source.evidence_mode,
                "case": case.model_dump(mode="json"),
            },
            separators=(",", ":"),
            allow_nan=False,
        )
        + "\n"
        for case in artifact.plan.cases
    )


def render_plan(artifact: PlanArtifact) -> str:
    rows = "".join(
        f"<tr><td>{case.sequence}</td><td>{case.offset_ms}</td>"
        f"<td>{'extended' if case.frame.is_extended_id else 'standard'}</td>"
        f"<td>0x{case.frame.arbitration_id:X}</td><td>{case.frame.dlc}</td>"
        f"<td>{escape(case.frame.data)}</td><td>{case.strategy}</td>"
        f"<td>{escape(case.variant)}</td><td>{case.source_sequence}</td></tr>"
        for case in artifact.plan.cases
    )
    return (
        "<!doctype html><html lang='en'><meta charset='utf-8'><title>Offline CAN plan</title>"
        "<style>body{font-family:system-ui;margin:2rem}table{border-collapse:collapse}"
        "td,th{border:1px solid #aaa;padding:.4rem}pre{white-space:pre-wrap}</style>"
        "<h1>Offline CAN test plan - NOT executed</h1>"
        "<p>No hardware opened. A plan is not authorization or evidence of safe execution. "
        "Hashes and internal consistency are not authenticity proofs.</p>"
        f"<p>Source: {artifact.plan.source.evidence_mode}; cases: {len(artifact.plan.cases)}; "
        f"slot budget: {artifact.plan.planned_duration_ms} ms</p>"
        f"<p>Content ID: {artifact.plan_sha256}</p>"
        "<table><tr><th>Case</th><th>Offset (ms)</th><th>Format</th><th>ID</th>"
        "<th>Length</th><th>Data</th><th>Strategy</th><th>Variant</th><th>Source record</th></tr>"
        f"{rows}</table><h2>Full policy, templates, cases and omissions</h2>"
        f"<pre>{escape(artifact.model_dump_json(indent=2))}</pre></html>"
    )


def write_plan(evidence: Path, profile: PlanningProfile, output: Path) -> tuple[Path, PlanArtifact]:
    artifact = generate_plan(evidence, profile)
    directory = new_run_directory(output)
    write_json(directory / "plan.json", artifact.model_dump(mode="json"))
    with (directory / "preview.jsonl").open("x", encoding="utf-8", newline="\n") as handle:
        handle.write(preview_jsonl(artifact))
    with (directory / "preview.html").open("x", encoding="utf-8", newline="\n") as handle:
        handle.write(render_plan(artifact))
    return directory, artifact
