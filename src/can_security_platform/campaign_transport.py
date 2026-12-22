import time
from importlib.metadata import version
from typing import Protocol

import can

from can_security_platform.campaign_models import ExecutionProfile, Mode
from can_security_platform.config import PcanConfig
from can_security_platform.models import Frame
from can_security_platform.planning import PlannedFrame
from can_security_platform.transport import frame_from_message, validate_pcan_channel


class CampaignTransport(Protocol):
    def receive(self, timeout: float) -> Frame | None: ...

    def send(self, frame: PlannedFrame, timeout: float) -> None: ...

    def describe(self) -> dict[str, object]: ...

    def close(self) -> None: ...


class SimulatedCampaignTransport:
    def __init__(self, profile: ExecutionProfile) -> None:
        self._targets = profile.health.targets
        self._period = min(0.01, profile.health.silence_timeout_seconds / len(self._targets) / 4)
        self._next_rx = time.monotonic()
        self._index = 0

    def receive(self, timeout: float) -> Frame | None:
        remaining = self._next_rx - time.monotonic()
        if remaining > timeout:
            time.sleep(timeout)
            return None
        if remaining > 0:
            time.sleep(remaining)
        target = self._targets[self._index % len(self._targets)]
        self._index += 1
        self._next_rx = time.monotonic() + self._period
        return Frame(
            timestamp=1_700_000_000.0 + self._index * self._period,
            arbitration_id=target.arbitration_id,
            is_extended_id=target.is_extended_id,
            data="00" * 8,
            dlc=8,
        )

    def send(self, frame: PlannedFrame, timeout: float) -> None:
        return None

    def describe(self) -> dict[str, object]:
        return {
            "interface": "simulation",
            "hardware_opened": False,
            "health_source": "unconditional synthetic periodic frames, not a device emulator",
        }

    def close(self) -> None:
        return None


class PythonCanActiveTransport:
    def __init__(self, profile: ExecutionProfile) -> None:
        config = profile.transport
        if config is None:
            raise ValueError("active hardware requires an explicit transport")
        self._config = config
        if isinstance(config, PcanConfig):
            validate_pcan_channel(config.channel)
            self._bus = can.Bus(
                interface="pcan",
                channel=config.channel,
                bitrate=config.bitrate,
                listen_only=False,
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

    def receive(self, timeout: float) -> Frame | None:
        message = self._bus.recv(timeout=timeout)
        return None if message is None else frame_from_message(message)

    def send(self, frame: PlannedFrame, timeout: float) -> None:
        self._bus.send(
            can.Message(
                arbitration_id=frame.arbitration_id,
                is_extended_id=frame.is_extended_id,
                data=bytes.fromhex(frame.data),
                dlc=frame.dlc,
                check=True,
            ),
            timeout=timeout,
        )

    def describe(self) -> dict[str, object]:
        return {
            **self._config.model_dump(),
            "hardware_opened": True,
            "python_can_version": version("python-can"),
            "qualification": "unqualified; operator acknowledged",
            "driver_drop_count": None,
            "send_result": "driver return only; not proof of wire delivery or device processing",
        }

    def close(self) -> None:
        self._bus.shutdown()


def open_campaign_transport(profile: ExecutionProfile, mode: Mode) -> CampaignTransport:
    if mode == "simulation":
        return SimulatedCampaignTransport(profile)
    if mode == "hardware":
        return PythonCanActiveTransport(profile)
    raise ValueError("execution mode must be simulation or hardware")
