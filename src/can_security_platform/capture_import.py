import time
from collections.abc import Generator
from contextlib import closing
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Literal

from pydantic import Field

from can_security_platform import __version__
from can_security_platform.analysis import Profiler
from can_security_platform.capture_formats import CaptureFormat, TextCaptureDecoder
from can_security_platform.config import StrictModel
from can_security_platform.evidence import scan_evidence
from can_security_platform.models import EvidenceRecord, ImportedFrameSource, Report
from can_security_platform.planning import Digest
from can_security_platform.reporting import (
    LIMITATIONS,
    file_hash,
    local_artifact_file,
    new_run_directory,
    render_report,
    utc_now,
    write_json,
    write_report,
)


class ImportOptions(StrictModel):
    format: CaptureFormat
    source_mode: Literal["simulation", "hardware"]
    channel: str | None = Field(default=None, min_length=1, max_length=128, pattern=r"^\S+$")
    encoding: Literal["utf-8-sig", "cp1252"] = "utf-8-sig"
    max_source_bytes: int = Field(default=64 * 1024 * 1024, ge=1, le=256 * 1024 * 1024)
    max_lines: int = Field(default=1_000_000, ge=1, le=2_000_000)
    max_line_bytes: int = Field(default=4096, ge=64, le=65_536)
    max_frames: int = Field(default=1_000_000, ge=1, le=1_000_000)
    max_streams: int = Field(default=4096, ge=1, le=100_000)
    max_channels: int = Field(default=64, ge=1, le=256)


class ImportStatistics(StrictModel):
    lines_read: int = Field(ge=0)
    frames_seen: int = Field(ge=0)
    selected_frames: int = Field(ge=0)
    excluded_frames: int = Field(ge=0)
    ignored_lines: int = Field(ge=0)
    channel_counts: dict[str, int]
    selected_channel: str | None


@dataclass
class _Statistics:
    lines_read: int = 0
    frames_seen: int = 0
    selected_frames: int = 0
    excluded_frames: int = 0
    ignored_lines: int = 0
    channel_counts: dict[str, int] = field(default_factory=dict)
    selected_channel: str | None = None

    def snapshot(self) -> ImportStatistics:
        return ImportStatistics.model_validate(asdict(self))


class ImportManifest(StrictModel):
    schema_version: Literal[1] = 1
    kind: Literal["capture_import"] = "capture_import"
    parser_version: Literal["strict-text-v1"] = "strict-text-v1"
    mode: Literal["offline"] = "offline"
    run_id: str
    software_version: str
    started_utc: str
    source_name: str
    options: ImportOptions


class ImportMetadata(ImportManifest):
    status: Literal["completed", "failed", "cancelled"]
    source_file: Literal["source.capture"] = "source.capture"
    source_bytes: int = Field(ge=0)
    source_sha256: Digest
    source_complete: bool
    decoder_complete: bool
    normalized_records: int = Field(ge=0)
    timestamp_basis: str
    statistics: ImportStatistics


class CaptureConversion:
    def __init__(self, path: Path, options: ImportOptions) -> None:
        self.path = path
        self.options = options
        self.decoder = TextCaptureDecoder(options.format)
        self.stats = _Statistics(selected_channel=options.channel)

    def records(self) -> Generator[EvidenceRecord, None, None]:
        with self.path.open("rb") as handle:
            while raw := handle.readline(self.options.max_line_bytes + 1):
                self.stats.lines_read += 1
                line_number = self.stats.lines_read
                if line_number > self.options.max_lines:
                    raise ValueError(f"source exceeds max_lines={self.options.max_lines}")
                if len(raw) > self.options.max_line_bytes:
                    raise ValueError(f"source line {line_number} exceeds max_line_bytes")
                try:
                    encoding: str = self.options.encoding
                    if encoding == "utf-8-sig" and line_number != 1:
                        encoding = "utf-8"
                    decoded = self.decoder.parse(raw.decode(encoding))
                except ValueError as exc:
                    raise ValueError(f"source line {line_number}: {exc}") from exc
                if decoded is None:
                    self.stats.ignored_lines += 1
                    continue
                self.stats.frames_seen += 1
                if self.stats.frames_seen > self.options.max_frames:
                    raise ValueError(f"source exceeds max_frames={self.options.max_frames}")
                channel = decoded.channel
                channels = self.stats.channel_counts
                if channel not in channels and len(channels) >= self.options.max_channels:
                    raise ValueError("source exceeds max_channels")
                channels[channel] = channels.get(channel, 0) + 1
                if self.stats.selected_channel is None:
                    self.stats.selected_channel = channel
                if channel != self.stats.selected_channel:
                    if self.options.channel is None:
                        raise ValueError(
                            "multiple source channels; select one explicitly with --channel"
                        )
                    self.stats.excluded_frames += 1
                    continue
                self.stats.selected_frames += 1
                yield EvidenceRecord(
                    schema_version=2,
                    mode=self.options.source_mode,
                    sequence=self.stats.selected_frames,
                    imported_from=ImportedFrameSource(
                        channel=channel,
                        line=line_number,
                        raw_dlc=decoded.raw_dlc,
                    ),
                    frame=decoded.frame,
                )
        self.decoder.finish()


def _copy_source(source: Path, destination: Path, limit: int) -> None:
    copied = 0
    with destination.open("xb") as outgoing, source.open("rb") as incoming:
        while chunk := incoming.read(min(64 * 1024, limit - copied + 1)):
            if copied + len(chunk) > limit:
                raise ValueError("source grew beyond max_source_bytes while being copied")
            outgoing.write(chunk)
            copied += len(chunk)


def import_capture(source: Path, options: ImportOptions, output: Path) -> tuple[Path, Report]:
    options = ImportOptions.model_validate(options.model_dump())
    if not source.is_file():
        raise ValueError("source must be an existing regular file")
    if source.stat().st_size > options.max_source_bytes:
        raise ValueError("source exceeds max_source_bytes")
    directory = new_run_directory(output)
    manifest = ImportManifest(
        run_id=directory.name,
        software_version=__version__,
        started_utc=utc_now(),
        source_name=source.name,
        options=options,
    )
    write_json(directory / "run.json", manifest.model_dump(mode="json"))
    snapshot = directory / "source.capture"
    evidence_path = directory / "evidence.jsonl"
    conversion = CaptureConversion(snapshot, options)
    profiler = Profiler(options.max_streams)
    source_complete = decoder_complete = False
    status: Literal["completed", "failed", "cancelled"] = "failed"
    reason = "import_error"
    errors: list[str] = []
    written = 0
    started = time.monotonic()
    with evidence_path.open("x", encoding="utf-8", newline="\n") as evidence:
        try:
            _copy_source(source, snapshot, options.max_source_bytes)
            source_complete = True
            with closing(conversion.records()) as records:
                for record in records:
                    evidence.write(record.model_dump_json() + "\n")
                    evidence.flush()
                    written += 1
                    profiler.add(record.frame)
            decoder_complete = True
            if not written:
                raise ValueError("source contains no eligible CAN frames for the selected channel")
            status, reason = "completed", "end_of_source"
        except KeyboardInterrupt:
            status, reason = "cancelled", "operator_cancelled"
            errors.append("Import cancelled; copied source and partial evidence retained.")
        except (OSError, ValueError) as exc:
            errors.append(f"{type(exc).__name__}: {exc}")
    metadata = ImportMetadata(
        **manifest.model_dump(),
        status=status,
        source_bytes=snapshot.stat().st_size,
        source_sha256=file_hash(snapshot),
        source_complete=source_complete,
        decoder_complete=decoder_complete,
        normalized_records=written,
        timestamp_basis=conversion.decoder.timestamp_basis,
        statistics=conversion.stats.snapshot(),
    )
    report = Report(
        run_id=manifest.run_id,
        mode="offline",
        status=status,
        stop_reason=reason,
        started_utc=manifest.started_utc,
        finished_utc=utc_now(),
        elapsed_seconds=time.monotonic() - started,
        software_version=__version__,
        configuration=options.model_dump(mode="json"),
        transport={
            "workflow": "capture_import",
            "hardware_opened": False,
            "evidence_mode": options.source_mode if written else None,
            "source_channel": conversion.stats.selected_channel,
            "receipt_time_source": "not_recorded_import",
            "timestamp_basis": metadata.timestamp_basis,
        },
        errors=errors,
        limitations=[
            *LIMITATIONS,
            "Source origin is an operator assertion, not verified hardware provenance.",
            "No fabricated receipt clock; schema 2 preserves order and source lines.",
            "Known metadata is counted; unknown events and malformed frames fail.",
            "Only one channel is normalized; explicit selection exclusions are counted.",
            "Date/timezone headers are copied, not added to numeric frame timestamps.",
            "Source SHA-256 covers copied bytes; source_complete=False means a partial copy.",
            "A failed/cancelled import may contain an incomplete or unprofiled evidence suffix.",
        ],
        evidence_file="evidence.jsonl",
        evidence_sha256=file_hash(evidence_path),
        traffic=profiler.snapshot(),
    )
    write_json(directory / "import.json", metadata.model_dump(mode="json"))
    write_report(directory, report)
    return directory, report


def validate_import_bundle(directory: Path, *, source: Path | None = None) -> Report:
    metadata = ImportMetadata.model_validate_json(
        local_artifact_file(directory, "import.json").read_bytes()
    )
    manifest = ImportManifest.model_validate_json(
        local_artifact_file(directory, "run.json").read_bytes()
    )
    if manifest != ImportManifest.model_validate(
        {field: getattr(metadata, field) for field in ImportManifest.model_fields}
    ):
        raise ValueError("import metadata disagrees with startup manifest")
    report = Report.model_validate_json(local_artifact_file(directory, "summary.json").read_bytes())
    if (
        report.mode != "offline"
        or report.status != metadata.status
        or report.run_id != manifest.run_id
        or report.started_utc != manifest.started_utc
        or report.software_version != manifest.software_version
        or report.configuration != manifest.options.model_dump(mode="json")
        or report.transport.get("workflow") != "capture_import"
        or report.transport.get("hardware_opened") is not False
        or report.transport.get("receipt_time_source") != "not_recorded_import"
        or report.transport.get("timestamp_basis") != metadata.timestamp_basis
        or report.evidence_file != "evidence.jsonl"
    ):
        raise ValueError("import summary disagrees with metadata")
    snapshot = local_artifact_file(directory, "source.capture")
    if (
        snapshot.stat().st_size != metadata.source_bytes
        or metadata.source_bytes > manifest.options.max_source_bytes
        or file_hash(snapshot) != metadata.source_sha256
    ):
        raise ValueError("copied source size or SHA-256 mismatch")
    if source is not None:
        if not metadata.source_complete or file_hash(source) != metadata.source_sha256:
            raise ValueError("explicit original source does not match the complete copied source")
    conversion = CaptureConversion(snapshot, manifest.options)
    profiler = Profiler(manifest.options.max_streams)
    with closing(conversion.records()) as expected:

        def consume(record: EvidenceRecord) -> None:
            if record != next(expected, None):
                raise ValueError("normalized evidence does not reproduce from the copied source")
            if record.sequence <= report.traffic.total_frames:
                profiler.add(record.frame)

        scan = scan_evidence(local_artifact_file(directory, "evidence.jsonl"), consume)
        if report.status == "completed":
            if (
                next(expected, None) is not None
                or not metadata.source_complete
                or not metadata.decoder_complete
                or report.errors
                or not scan.records
                or report.stop_reason != "end_of_source"
                or conversion.stats.snapshot() != metadata.statistics
                or scan.records != report.traffic.total_frames
                or metadata.timestamp_basis != conversion.decoder.timestamp_basis
            ):
                raise ValueError("completed import is incomplete or has inconsistent statistics")
        elif not report.errors:
            raise ValueError("failed/cancelled import must retain an explicit error")
    if (
        scan.sha256 != report.evidence_sha256
        or scan.records != metadata.normalized_records
        or report.traffic.total_frames > scan.records
        or profiler.snapshot() != report.traffic
        or (scan.records and scan.mode != manifest.options.source_mode)
        or (scan.records and scan.source_channel != metadata.statistics.selected_channel)
        or report.transport.get("source_channel") != metadata.statistics.selected_channel
        or report.transport.get("evidence_mode") != (scan.mode if scan.records else None)
    ):
        raise ValueError("import evidence hash, profile, origin or channel mismatch")
    if local_artifact_file(directory, "report.html").read_text(encoding="utf-8") != render_report(
        report
    ):
        raise ValueError("import HTML disagrees with summary")
    return report
