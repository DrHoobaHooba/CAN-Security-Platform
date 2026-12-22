import time
from collections.abc import Callable
from pathlib import Path
from typing import Literal

import can

from can_security_platform import __version__
from can_security_platform.analysis import Profiler
from can_security_platform.config import ProfileConfig
from can_security_platform.evidence import read_evidence as read_evidence
from can_security_platform.evidence import scan_evidence
from can_security_platform.models import EvidenceRecord, Report
from can_security_platform.reporting import (
    LIMITATIONS,
    file_hash,
    new_run_directory,
    utc_now,
    write_json,
    write_report,
)
from can_security_platform.transport import ReceiveSource, open_source, validate_mode

EXPECTED_ERRORS = (can.CanError, OSError, ValueError, NotImplementedError)


def observe(
    config: ProfileConfig,
    mode: Literal["simulation", "hardware"],
    output: Path,
    *,
    acknowledge_hardware_risk: bool = False,
    confirm_external_listen_only: bool = False,
    source_factory: Callable[[ProfileConfig, str], ReceiveSource] = open_source,
) -> tuple[Path, Report]:
    validate_mode(
        config,
        mode,
        acknowledge_hardware_risk=acknowledge_hardware_risk,
        confirm_external_listen_only=confirm_external_listen_only,
    )
    directory = new_run_directory(output)
    started_utc = utc_now()
    write_json(
        directory / "run.json",
        {
            "schema_version": 1,
            "run_id": directory.name,
            "mode": mode,
            "started_utc": started_utc,
            "configuration": config.model_dump(mode="json"),
            "software_version": __version__,
            "note": "Startup manifest only; summary.json records status after finalization.",
        },
    )
    profiler = Profiler(config.capture.max_streams)
    evidence_path = directory / "evidence.jsonl"
    source: ReceiveSource | None = None
    status: Literal["completed", "failed", "cancelled"] = "failed"
    reason = "unexpected_error"
    errors: list[str] = []
    transport: dict[str, object] = {"connection_outcome": "not established"}
    written = 0
    started = time.monotonic()
    try:
        with evidence_path.open("x", encoding="utf-8", newline="\n") as evidence:
            source = source_factory(config, mode)
            transport = source.describe()
            deadline = time.monotonic() + config.capture.duration_seconds
            while True:
                if written >= config.capture.max_frames:
                    reason = "max_frames"
                    break
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    reason = "duration"
                    break
                frame = source.receive(min(remaining, 0.1))
                if frame is None:
                    if source.exhausted:
                        reason = "source_exhausted"
                        break
                    continue
                record = EvidenceRecord(
                    mode=mode,
                    sequence=written + 1,
                    received_monotonic_ns=time.monotonic_ns(),
                    frame=frame,
                )
                evidence.write(record.model_dump_json(exclude_none=True) + "\n")
                evidence.flush()
                written += 1
                profiler.add(frame)
            status = "completed"
    except KeyboardInterrupt:
        status, reason = "cancelled", "operator_cancelled"
        errors.append("Operator cancelled capture; partial observations retained.")
    except EXPECTED_ERRORS as exc:
        reason = "execution_error"
        errors.append(f"{type(exc).__name__}: {exc}")
    finally:
        if source is not None:
            try:
                source.close()
            except EXPECTED_ERRORS as exc:
                errors.append(f"Transport shutdown failed: {type(exc).__name__}: {exc}")
                if status != "cancelled":
                    status, reason = "failed", "shutdown_error"
        limitations = [*LIMITATIONS]
        if mode == "hardware":
            limitations.append(
                "Hardware listen-only enforcement is not independently verified by this tool."
            )
        else:
            limitations.append("Synthetic traffic does not model a physical bus or target health.")
        if written != profiler.snapshot().total_frames:
            limitations.append(
                "Evidence includes records not profiled because processing stopped on an error."
            )
        report = Report(
            run_id=directory.name,
            mode=mode,
            status=status,
            stop_reason=reason,
            started_utc=started_utc,
            finished_utc=utc_now(),
            elapsed_seconds=time.monotonic() - started,
            software_version=__version__,
            configuration=config.model_dump(mode="json"),
            transport=transport,
            errors=errors,
            limitations=limitations,
            evidence_file=evidence_path.name,
            evidence_sha256=file_hash(evidence_path),
            traffic=profiler.snapshot(),
        )
        write_report(directory, report)
    return directory, report


def analyze(path: Path, output: Path) -> tuple[Path, Report]:
    started_utc, started = utc_now(), time.monotonic()
    profiler = Profiler()
    scan = scan_evidence(path, lambda record: profiler.add(record.frame))
    receipt_source = "not_observed"
    if scan.schema_version == 1:
        receipt_source = "host_clock"
    elif scan.schema_version == 2:
        receipt_source = "not_recorded_import"
    directory = new_run_directory(output)
    report = Report(
        run_id=directory.name,
        mode="offline",
        status="completed",
        stop_reason="end_of_file",
        started_utc=started_utc,
        finished_utc=utc_now(),
        elapsed_seconds=time.monotonic() - started,
        software_version=__version__,
        configuration={},
        transport={
            "hardware_opened": False,
            "evidence_mode": scan.mode,
            "evidence_schema_version": scan.schema_version,
            "source_channel": scan.source_channel,
            "receipt_time_source": receipt_source,
        },
        errors=[],
        limitations=[
            *LIMITATIONS,
            "Validates record structure and sequence, not completeness or capture authenticity.",
            "The original evidence file is referenced, not copied into this analysis directory.",
        ],
        evidence_file=str(path.resolve()),
        evidence_sha256=scan.sha256,
        traffic=profiler.snapshot(),
    )
    write_report(directory, report)
    return directory, report
