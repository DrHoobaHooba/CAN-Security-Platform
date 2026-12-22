import random
from importlib.metadata import version
from typing import Protocol

import can

from can_security_platform.config import PcanConfig, ProfileConfig, SocketcanConfig
from can_security_platform.models import Frame


def validate_pcan_channel(channel: str) -> None:
    from can.interfaces.pcan.basic import PCAN_CHANNEL_NAMES

    if channel not in PCAN_CHANNEL_NAMES or channel == "PCAN_NONEBUS":
        raise ValueError(f"unsupported PCAN channel: {channel}")


def frame_from_message(message: can.Message) -> Frame:
    return Frame(
        timestamp=message.timestamp,
        arbitration_id=message.arbitration_id,
        data=bytes(message.data).hex(),
        dlc=message.dlc,
        is_extended_id=message.is_extended_id,
        is_remote_frame=message.is_remote_frame,
        is_error_frame=message.is_error_frame,
        is_fd=message.is_fd,
        bitrate_switch=message.bitrate_switch,
        error_state_indicator=message.error_state_indicator,
        is_rx=message.is_rx,
    )


class ReceiveSource(Protocol):
    @property
    def exhausted(self) -> bool: ...

    def receive(self, timeout: float) -> Frame | None: ...

    def describe(self) -> dict[str, object]: ...

    def close(self) -> None: ...


class SimulationSource:
    def __init__(self, *, seed: int, frames: int) -> None:
        self._random = random.Random(seed)
        self._seed = seed
        self._limit = frames
        self._index = 0

    @property
    def exhausted(self) -> bool:
        return self._index >= self._limit

    def receive(self, timeout: float) -> Frame | None:
        if self.exhausted:
            return None
        index = self._index
        self._index += 1
        return Frame(
            timestamp=1_700_000_000.0 + index * 0.01,
            arbitration_id=(0x100, 0x200, 0x18FF0001)[index % 3],
            is_extended_id=index % 3 == 2,
            data=self._random.randbytes(8).hex(),
            dlc=8,
        )

    def describe(self) -> dict[str, object]:
        return {
            "interface": "simulation",
            "seed": self._seed,
            "planned_frames": self._limit,
            "timestamp_source": "synthetic; not wall-clock paced",
            "hardware_opened": False,
        }

    def close(self) -> None:
        return None


class PythonCanSource:
    def __init__(self, config: PcanConfig | SocketcanConfig) -> None:
        self._config = config
        if isinstance(config, PcanConfig):
            validate_pcan_channel(config.channel)
            self._bus = can.Bus(
                interface="pcan",
                channel=config.channel,
                bitrate=config.bitrate,
                listen_only=True,
                auto_reset=False,
                receive_own_messages=False,
                ignore_config=True,
                fd=False,
            )
        else:
            self._bus = can.Bus(
                interface="socketcan",
                channel=config.channel,
                receive_own_messages=False,
                local_loopback=False,
                ignore_config=True,
                fd=False,
            )

    @property
    def exhausted(self) -> bool:
        return False

    def receive(self, timeout: float) -> Frame | None:
        message = self._bus.recv(timeout=timeout)
        if message is None:
            return None
        return frame_from_message(message)

    def describe(self) -> dict[str, object]:
        return {
            **self._config.model_dump(),
            "python_can_version": version("python-can"),
            "listen_only": (
                "driver passive mode requested; not independently verified"
                if isinstance(self._config, PcanConfig)
                else "external listen-only configuration attested by operator; not verified"
            ),
            "timestamp_source": "python-can backend; precision and clock depend on driver",
            "hardware_opened": True,
            "driver_drop_count": None,
            "driver_drop_count_available": False,
        }

    def close(self) -> None:
        self._bus.shutdown()


def validate_mode(
    config: ProfileConfig,
    mode: str,
    *,
    acknowledge_hardware_risk: bool,
    confirm_external_listen_only: bool,
) -> None:
    if mode not in ("simulation", "hardware"):
        raise ValueError("observe mode must be simulation or hardware")
    if mode == "hardware":
        if config.transport is None:
            raise ValueError("hardware mode requires an explicit transport configuration")
        if not acknowledge_hardware_risk:
            raise ValueError("hardware mode requires --acknowledge-hardware-risk")
        if isinstance(config.transport, SocketcanConfig) and not confirm_external_listen_only:
            raise ValueError("SocketCAN requires --confirm-external-listen-only")


def open_source(config: ProfileConfig, mode: str) -> ReceiveSource:
    if mode == "simulation":
        return SimulationSource(seed=config.simulation.seed, frames=config.simulation.frames)
    if mode != "hardware" or config.transport is None:
        raise ValueError("hardware mode requires a transport")
    return PythonCanSource(config.transport)
