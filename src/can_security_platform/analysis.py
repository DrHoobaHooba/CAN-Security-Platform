import math
from dataclasses import dataclass, field

from can_security_platform.models import Frame, Report, StreamProfile, TrafficProfile


@dataclass
class _Stream:
    first: float
    last: float
    previous_data: str
    count: int = 0
    lengths: set[int] = field(default_factory=set)
    changes: int = 0
    regressions: int = 0
    interval_count: int = 0
    interval_sum: float = 0.0
    interval_min: float | None = None
    interval_max: float | None = None

    def update(self, frame: Frame) -> None:
        if self.count:
            gap = frame.timestamp - self.last
            if gap < 0:
                self.regressions += 1
            else:
                self.interval_count += 1
                self.interval_sum += gap
                self.interval_min = (
                    gap if self.interval_min is None else min(self.interval_min, gap)
                )
                self.interval_max = (
                    gap if self.interval_max is None else max(self.interval_max, gap)
                )
            self.changes += int(frame.data != self.previous_data)
        self.count += 1
        self.lengths.add(frame.dlc)
        self.last = frame.timestamp
        self.previous_data = frame.data

    def profile(self, key: str) -> StreamProfile:
        return StreamProfile(
            key=key,
            count=self.count,
            first_timestamp=self.first,
            last_timestamp=self.last,
            lengths=sorted(self.lengths),
            payload_changes=self.changes,
            timestamp_regressions=self.regressions,
            interval_count=self.interval_count,
            interval_min_seconds=self.interval_min,
            interval_max_seconds=self.interval_max,
            interval_mean_seconds=(
                self.interval_sum / self.interval_count if self.interval_count else None
            ),
        )


class Profiler:
    def __init__(self, max_streams: int = 4096) -> None:
        self._max_streams = max_streams
        self._streams: dict[str, _Stream] = {}
        self._total = 0
        self._errors = 0
        self._tx_echoes = 0

    def add(self, frame: Frame) -> None:
        key = frame.stream_key
        if key not in self._streams:
            if len(self._streams) >= self._max_streams:
                raise ValueError(f"stream limit ({self._max_streams}) exceeded; capture incomplete")
            self._streams[key] = _Stream(frame.timestamp, frame.timestamp, frame.data)
        self._streams[key].update(frame)
        self._total += 1
        self._errors += int(frame.is_error_frame)
        self._tx_echoes += int(not frame.is_rx)

    def snapshot(self) -> TrafficProfile:
        return TrafficProfile(
            total_frames=self._total,
            error_frames=self._errors,
            tx_echo_frames=self._tx_echoes,
            streams=[self._streams[key].profile(key) for key in sorted(self._streams)],
        )


def _origin(report: Report) -> object:
    return report.transport.get("evidence_mode") if report.mode == "offline" else report.mode


def compare_reports(
    baseline: Report, candidate: Report, *, timing_tolerance: float = 0.25
) -> dict[str, object]:
    if not math.isfinite(timing_tolerance) or timing_tolerance < 0:
        raise ValueError("timing tolerance must be finite and non-negative")
    if baseline.status != "completed" or candidate.status != "completed":
        raise ValueError("comparison requires two completed captures/analyses")
    if _origin(baseline) is None or _origin(baseline) != _origin(candidate):
        raise ValueError("comparison requires matching, known simulation/hardware origins")
    if baseline.traffic.total_frames == 0 or candidate.traffic.total_frames == 0:
        raise ValueError("comparison requires non-empty traffic profiles")
    before = {item.key: item for item in baseline.traffic.streams}
    after = {item.key: item for item in candidate.traffic.streams}
    changes: list[dict[str, object]] = []
    for key in sorted(before.keys() & after.keys()):
        left, right = before[key], after[key]
        if left.lengths != right.lengths:
            changes.append(
                {
                    "stream": key,
                    "kind": "lengths_changed",
                    "baseline": left.lengths,
                    "candidate": right.lengths,
                }
            )
        a, b = left.interval_mean_seconds, right.interval_mean_seconds
        if (
            a is not None
            and b is not None
            and not (left.timestamp_regressions or right.timestamp_regressions)
        ):
            if abs(b - a) > abs(a) * timing_tolerance:
                changes.append(
                    {"stream": key, "kind": "mean_interval_changed", "baseline": a, "candidate": b}
                )
    return {
        "schema_version": 1,
        "baseline_run": baseline.run_id,
        "candidate_run": candidate.run_id,
        "evidence_mode": _origin(baseline),
        "assessment": "observations_only",
        "timing_tolerance": timing_tolerance,
        "new_streams": sorted(after.keys() - before.keys()),
        "unobserved_streams": sorted(before.keys() - after.keys()),
        "changes": changes,
        "limitations": [
            "Differences are not vulnerabilities or proof of target failure.",
            "Unobserved streams do not establish device absence.",
            "Window length, traffic conditions and timestamp precision affect comparison.",
            "Report hashes and source evidence are not authenticated or verified by comparison.",
        ],
    }
