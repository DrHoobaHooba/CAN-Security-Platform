import hashlib
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from can_security_platform.models import EvidenceRecord


@dataclass(frozen=True)
class EvidenceScan:
    sha256: str
    records: int
    mode: Literal["simulation", "hardware"] | None
    schema_version: Literal[1, 2] | None
    source_channel: str | None


def _read_records(
    path: Path, update_hash: Callable[[bytes], None] | None = None
) -> Iterator[EvidenceRecord]:
    previous_monotonic = 0
    origin: str | None = None
    schema_version: Literal[1, 2] | None = None
    source_channel: str | None = None
    previous_source_line = 0
    with path.open("rb") as handle:
        sequence = 1
        while line := handle.readline(65_537):
            if len(line) > 65_536:
                raise ValueError(f"evidence line {sequence} exceeds 64 KiB")
            if update_hash is not None:
                update_hash(line)
            try:
                record = EvidenceRecord.model_validate_json(line)
            except ValueError as exc:
                raise ValueError(f"invalid evidence line {sequence}: {exc}") from exc
            if record.sequence != sequence:
                raise ValueError(f"non-contiguous evidence sequence at line {sequence}")
            if record.received_monotonic_ns is not None:
                if record.received_monotonic_ns < previous_monotonic:
                    raise ValueError(f"receipt monotonic clock regressed at line {sequence}")
                previous_monotonic = record.received_monotonic_ns
            if schema_version is not None and record.schema_version != schema_version:
                raise ValueError(f"mixed evidence schema versions at line {sequence}")
            if record.imported_from is not None:
                if record.imported_from.line <= previous_source_line:
                    raise ValueError(f"source line order regressed at line {sequence}")
                if source_channel is not None and record.imported_from.channel != source_channel:
                    raise ValueError(f"mixed source channels at line {sequence}")
                previous_source_line = record.imported_from.line
                source_channel = record.imported_from.channel
            if origin is not None and record.mode != origin:
                raise ValueError(f"mixed simulation/hardware evidence at line {sequence}")
            origin = record.mode
            schema_version = record.schema_version
            yield record
            sequence += 1


def read_evidence(path: Path) -> Iterator[EvidenceRecord]:
    yield from _read_records(path)


def scan_evidence(
    path: Path, consume: Callable[[EvidenceRecord], None] | None = None
) -> EvidenceScan:
    digest = hashlib.sha256()
    count = 0
    mode: Literal["simulation", "hardware"] | None = None
    schema_version: Literal[1, 2] | None = None
    source_channel: str | None = None
    for record in _read_records(path, digest.update):
        if consume is not None:
            consume(record)
        count += 1
        mode = record.mode
        schema_version = record.schema_version
        if record.imported_from is not None:
            source_channel = record.imported_from.channel
    return EvidenceScan(
        sha256=digest.hexdigest(),
        records=count,
        mode=mode,
        schema_version=schema_version,
        source_channel=source_channel,
    )
