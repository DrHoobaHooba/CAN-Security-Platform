from pathlib import Path
from typing import Literal, Self

import yaml
from pydantic import Field, model_validator

from can_security_platform.config import StrictModel, TransportConfig
from can_security_platform.models import Frame
from can_security_platform.planning import Digest, PlannedFrame, PlanTarget

Mode = Literal["simulation", "hardware"]
Phase = Literal["opening", "baseline", "active", "post", "cleanup"]
EventKind = Literal["phase", "rx", "tx_attempt", "tx_accepted", "abort", "error", "cancelled"]
CampaignStatus = Literal["completed", "aborted", "failed", "cancelled"]


class HealthTarget(StrictModel):
    arbitration_id: int = Field(ge=0, le=0x1FFFFFFF)
    is_extended_id: bool

    @model_validator(mode="after")
    def valid_identifier(self) -> Self:
        Frame(
            timestamp=0.0,
            arbitration_id=self.arbitration_id,
            is_extended_id=self.is_extended_id,
            data="",
            dlc=0,
        )
        return self

    @property
    def key(self) -> tuple[int, bool]:
        return self.arbitration_id, self.is_extended_id


class HealthPolicy(StrictModel):
    targets: list[HealthTarget] = Field(min_length=1, max_length=32)
    baseline_seconds: float = Field(default=0.5, ge=0.05, le=30)
    min_baseline_frames: int = Field(default=2, ge=1, le=100)
    silence_timeout_seconds: float = Field(default=0.5, ge=0.05, le=30)
    post_seconds: float = Field(default=0.5, ge=0.05, le=30)

    @model_validator(mode="after")
    def valid_watch_window(self) -> Self:
        if len({target.key for target in self.targets}) != len(self.targets):
            raise ValueError("health target identifier/format pairs must be unique")
        if self.post_seconds < self.silence_timeout_seconds:
            raise ValueError("post_seconds must cover at least one silence timeout")
        return self


class ExecutionProfile(StrictModel):
    schema_version: Literal[1] = 1
    transport: TransportConfig | None = None
    targets: list[PlanTarget] = Field(min_length=1, max_length=64)
    health: HealthPolicy
    max_frames: int = Field(default=64, ge=1, le=10_000)
    max_duration_seconds: float = Field(default=10.0, gt=0, le=3600)
    min_interval_ms: int = Field(default=100, ge=10, le=60_000)
    send_timeout_seconds: float = Field(default=0.05, gt=0, le=0.5)
    max_rx_frames: int = Field(default=100_000, ge=1, le=1_000_000)

    @model_validator(mode="after")
    def unique_targets(self) -> Self:
        if len({target.key for target in self.targets}) != len(self.targets):
            raise ValueError("execution target identifier/format pairs must be unique")
        return self


class Authorization(StrictModel):
    authorize_active: bool = False
    confirm_isolated_bench: bool = False
    acknowledge_unqualified_hardware: bool = False
    confirm_external_active: bool = False
    approved_plan_sha256: Digest | None = None


class CampaignEvent(StrictModel):
    schema_version: Literal[1] = 1
    sequence: int = Field(ge=1)
    mode: Mode
    elapsed_ns: int = Field(ge=0)
    phase: Phase
    kind: EventKind
    case_sequence: int | None = Field(default=None, ge=1)
    rx_frame: Frame | None = None
    tx_frame: PlannedFrame | None = None
    detail: str = ""

    @model_validator(mode="after")
    def consistent_payload(self) -> Self:
        if self.kind == "rx":
            if self.rx_frame is None or self.tx_frame is not None or self.case_sequence is not None:
                raise ValueError("RX event requires only rx_frame")
        elif self.kind in ("tx_attempt", "tx_accepted"):
            if (
                self.case_sequence is None
                or self.tx_frame is None
                or self.rx_frame is not None
                or self.phase != "active"
            ):
                raise ValueError("TX event requires an active-phase case and planned frame")
        elif any(
            value is not None
            for value in (
                self.case_sequence,
                self.rx_frame,
                self.tx_frame,
            )
        ):
            raise ValueError("control event must not contain a frame or case")
        return self


class CampaignManifest(StrictModel):
    schema_version: Literal[1] = 1
    kind: Literal["campaign"] = "campaign"
    run_id: str
    mode: Mode
    software_version: str
    started_utc: str
    plan_sha256: Digest
    profile: ExecutionProfile
    authorization: Authorization


class CampaignReport(CampaignManifest):
    status: CampaignStatus
    assessment: Literal["observations_only"] = "observations_only"
    stop_reason: str
    finished_utc: str
    elapsed_seconds: float = Field(ge=0)
    attempted_frames: int = Field(ge=0)
    accepted_frames: int = Field(ge=0)
    uncertain_cases: list[int]
    rx_frames: int = Field(ge=0)
    event_count: int = Field(ge=0)
    events_file: Literal["campaign.events.jsonl"] = "campaign.events.jsonl"
    events_sha256: Digest
    transport_details: dict[str, object]
    errors: list[str]
    limitations: list[str]


def load_execution_profile(path: Path) -> ExecutionProfile:
    with path.open(encoding="utf-8") as handle:
        return ExecutionProfile.model_validate(yaml.safe_load(handle))
