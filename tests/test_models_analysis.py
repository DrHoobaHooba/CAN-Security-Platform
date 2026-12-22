import pytest
from pydantic import ValidationError

from can_security_platform.analysis import Profiler
from can_security_platform.config import ProfileConfig
from can_security_platform.models import Frame


@pytest.mark.parametrize(
    "changes",
    [
        {"arbitration_id": 0x800},
        {"data": "xyz"},
        {"data": "a"},
        {"data": "00 11"},
        {"dlc": 2},
        {"timestamp": float("nan")},
        {"bitrate_switch": True},
        {"is_remote_frame": True},
        {"is_fd": True, "dlc": 9, "data": "00" * 9},
        {"is_remote_frame": True, "is_fd": True, "data": "", "dlc": 0},
    ],
)
def test_invalid_frames_are_rejected(changes):
    with pytest.raises(ValidationError):
        Frame.model_validate(
            {
                "timestamp": 1.0,
                "arbitration_id": 0x123,
                "data": "00",
                "dlc": 1,
                **changes,
            }
        )


def test_remote_and_fd_frame_lengths():
    remote = Frame(timestamp=1.0, arbitration_id=0x100, data="", dlc=8, is_remote_frame=True)
    fd = Frame(
        timestamp=1.0,
        arbitration_id=0x100,
        data="AB" * 12,
        dlc=12,
        is_fd=True,
        bitrate_switch=True,
    )
    assert remote.dlc == 8
    assert fd.data == "ab" * 12


@pytest.mark.parametrize(
    "value",
    [
        {"transport": {"interface": "unknown", "channel": "x"}},
        {"transport": {"interface": "pcan", "channel": "PCAN_USBBUS1", "bitrate": 333333}},
        {"transport": {"interface": "pcan", "channel": "PCAN_USBBUS1"}},
        {"transport": {"interface": "socketcan", "channel": "can0", "bitrate": 500000}},
        {"capture": {"max_frames": 0}},
        {"capture": {"duration_seconds": float("inf")}},
        {"capture": {"duration_seconds": "10"}},
        {"capture": {"unexpected": True}},
    ],
)
def test_unsafe_or_unknown_configuration_is_rejected(value):
    with pytest.raises(ValidationError):
        ProfileConfig.model_validate(value)


def test_profile_preserves_stream_format_and_counts_negative_timestamps():
    profiler = Profiler()
    for timestamp, data in [(2.0, "00"), (3.0, "01"), (2.5, "01"), (4.5, "02")]:
        profiler.add(Frame(timestamp=timestamp, arbitration_id=1, data=data, dlc=1))
    profiler.add(Frame(timestamp=2.0, arbitration_id=1, data="00", dlc=1, is_extended_id=True))
    profiler.add(Frame(timestamp=2.0, arbitration_id=1, data="00", dlc=1, is_rx=False))
    result = profiler.snapshot()
    stream = next(s for s in result.streams if s.key == "standard:00000001:classic:data:rx")
    assert result.total_frames == 6
    assert len(result.streams) == 3
    assert result.tx_echo_frames == 1
    assert stream.timestamp_regressions == 1
    assert stream.payload_changes == 2
    assert stream.interval_count == 2
    assert stream.interval_min_seconds == 1.0
    assert stream.interval_max_seconds == 2.0
    assert stream.interval_mean_seconds == 1.5
