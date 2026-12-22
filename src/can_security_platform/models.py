from typing import Literal, Self

from pydantic import Field, field_validator, model_validator

from can_security_platform.config import StrictModel

FD_DLC_LENGTHS = (*range(9), 12, 16, 20, 24, 32, 48, 64)
FD_LENGTHS = frozenset(FD_DLC_LENGTHS)


class Frame(StrictModel):
    timestamp: float = Field(ge=0)
    arbitration_id: int = Field(ge=0, le=0x1FFFFFFF)
    data: str
    dlc: int = Field(ge=0, le=64)
    is_extended_id: bool = False
    is_remote_frame: bool = False
    is_error_frame: bool = False
    is_fd: bool = False
    bitrate_switch: bool = False
    error_state_indicator: bool = False
    is_rx: bool = True

    @field_validator("data")
    @classmethod
    def canonical_hex(cls, value: str) -> str:
        if len(value) % 2 or any(c not in "0123456789abcdefABCDEF" for c in value):
            raise ValueError("data must be an even-length hexadecimal string without separators")
        return value.lower()

    @model_validator(mode="after")
    def validate_frame(self) -> Self:
        if not self.is_extended_id and not self.is_error_frame and self.arbitration_id > 0x7FF:
            raise ValueError("standard CAN identifier exceeds 11 bits")
        if self.is_remote_frame and (self.is_fd or self.is_error_frame or self.data):
            raise ValueError("remote frames cannot contain data or use FD/error flags")
        if not self.is_fd and (self.bitrate_switch or self.error_state_indicator):
            raise ValueError("BRS and ESI require CAN FD")
        if self.dlc not in (FD_LENGTHS if self.is_fd else range(9)):
            raise ValueError("unsupported payload length for frame format")
        if not self.is_remote_frame and len(self.data) // 2 != self.dlc:
            raise ValueError(
                "payload length does not match dlc (decoded byte length, not wire code)"
            )
        return self

    @property
    def stream_key(self) -> str:
        kind = "error" if self.is_error_frame else "remote" if self.is_remote_frame else "data"
        fmt = "extended" if self.is_extended_id else "standard"
        protocol = "fd" if self.is_fd else "classic"
        direction = "rx" if self.is_rx else "tx_echo"
        return f"{fmt}:{self.arbitration_id:08x}:{protocol}:{kind}:{direction}"


class ImportedFrameSource(StrictModel):
    channel: str = Field(min_length=1, max_length=128)
    line: int = Field(ge=1)
    raw_dlc: int | None = Field(default=None, ge=0, le=15)


class EvidenceRecord(StrictModel):
    schema_version: Literal[1, 2] = 1
    mode: Literal["simulation", "hardware"]
    sequence: int = Field(ge=1)
    received_monotonic_ns: int | None = Field(default=None, ge=0)
    imported_from: ImportedFrameSource | None = None
    frame: Frame

    @model_validator(mode="after")
    def validate_provenance(self) -> Self:
        if self.schema_version == 1:
            if self.received_monotonic_ns is None or self.imported_from is not None:
                raise ValueError("schema 1 requires a host receipt clock and no import metadata")
        elif self.received_monotonic_ns is not None or self.imported_from is None:
            raise ValueError(
                "schema 2 requires import metadata, not a fabricated host receipt clock"
            )
        if self.imported_from is not None and self.imported_from.raw_dlc is not None:
            raw = self.imported_from.raw_dlc
            expected = FD_DLC_LENGTHS[raw] if self.frame.is_fd else min(raw, 8)
            if expected != self.frame.dlc:
                raise ValueError("import raw DLC disagrees with normalized payload length")
        return self


class StreamProfile(StrictModel):
    key: str
    count: int = Field(ge=1)
    first_timestamp: float = Field(ge=0)
    last_timestamp: float = Field(ge=0)
    lengths: list[int]
    payload_changes: int = Field(ge=0)
    timestamp_regressions: int = Field(ge=0)
    interval_count: int = Field(ge=0)
    interval_min_seconds: float | None
    interval_max_seconds: float | None
    interval_mean_seconds: float | None


class TrafficProfile(StrictModel):
    total_frames: int = Field(ge=0)
    error_frames: int = Field(ge=0)
    tx_echo_frames: int = Field(ge=0)
    streams: list[StreamProfile]


class Report(StrictModel):
    schema_version: Literal[1] = 1
    run_id: str
    mode: Literal["simulation", "hardware", "offline"]
    status: Literal["completed", "failed", "cancelled"]
    assessment: Literal["observations_only"] = "observations_only"
    stop_reason: str
    started_utc: str
    finished_utc: str
    elapsed_seconds: float = Field(ge=0)
    software_version: str
    configuration: dict[str, object]
    transport: dict[str, object]
    errors: list[str]
    limitations: list[str]
    evidence_file: str
    evidence_sha256: str
    traffic: TrafficProfile
