from pathlib import Path
from typing import Annotated, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True, allow_inf_nan=False)


class PcanConfig(StrictModel):
    interface: Literal["pcan"]
    channel: str = Field(min_length=1)
    # The backend silently substitutes 500 kbit/s for unsupported integer bitrates.
    bitrate: Literal[
        1_000_000,
        800_000,
        500_000,
        250_000,
        125_000,
        100_000,
        95_000,
        83_000,
        50_000,
        47_000,
        33_000,
        20_000,
        10_000,
        5_000,
    ]


class SocketcanConfig(StrictModel):
    interface: Literal["socketcan"]
    channel: str = Field(min_length=1)


TransportConfig = Annotated[PcanConfig | SocketcanConfig, Field(discriminator="interface")]


class CaptureConfig(StrictModel):
    duration_seconds: float = Field(default=10.0, gt=0, le=3600)
    max_frames: int = Field(default=10_000, gt=0, le=1_000_000)
    max_streams: int = Field(default=4096, gt=0, le=100_000)


class SimulationConfig(StrictModel):
    seed: int = Field(default=1, ge=0)
    frames: int = Field(default=1000, gt=0, le=1_000_000)


class ProfileConfig(StrictModel):
    schema_version: Literal[1] = 1
    transport: TransportConfig | None = None
    capture: CaptureConfig = Field(default_factory=CaptureConfig)
    simulation: SimulationConfig = Field(default_factory=SimulationConfig)


def load_config(path: Path) -> ProfileConfig:
    with path.open(encoding="utf-8") as handle:
        return ProfileConfig.model_validate(yaml.safe_load(handle))
