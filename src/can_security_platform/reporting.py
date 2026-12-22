import hashlib
import json
from datetime import UTC, datetime
from html import escape
from pathlib import Path
from uuid import uuid4

from can_security_platform.models import Report

LIMITATIONS = [
    "Observation only: completion is not a security pass or conformance certification.",
    "CAN identifiers describe messages, not authenticated physical node identities.",
    "Missing traffic does not establish a crash or target health.",
    "No bus-load percentage is estimated; framing, stuffing and arbitration are not measured.",
    "Driver drops and adapter error counters may be unavailable; losslessness is not established.",
    "Backend timestamps may regress; negative intervals are excluded and counted.",
    "Hashes describe file contents, not authenticity or resistance to deliberate modification.",
]


def utc_now() -> str:
    return datetime.now(UTC).isoformat()


def new_run_directory(root: Path) -> Path:
    path = root / (datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ_") + uuid4().hex)
    path.mkdir(parents=True, exist_ok=False)
    return path


def write_json(path: Path, value: object) -> None:
    with path.open("x", encoding="utf-8", newline="\n") as handle:
        json.dump(value, handle, indent=2, allow_nan=False)
        handle.write("\n")


def file_hash(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(64 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def local_artifact_file(directory: Path, name: str) -> Path:
    path = directory / name
    if path.resolve().parent != directory.resolve():
        raise ValueError(f"artifact escapes its directory: {name}")
    if not path.is_file():
        raise ValueError(f"missing required artifact: {name}")
    return path


def render_report(report: Report) -> str:
    rows = "".join(
        f"<tr><td>{escape(stream.key)}</td><td>{stream.count}</td>"
        f"<td>{escape(str(stream.lengths))}</td><td>{stream.payload_changes}</td>"
        f"<td>{escape(str(stream.interval_mean_seconds))}</td></tr>"
        for stream in report.traffic.streams
    )
    notices = "".join(f"<li>{escape(text)}</li>" for text in report.limitations)
    errors = "".join(f"<li>{escape(text)}</li>" for text in report.errors)
    return (
        "<!doctype html><html lang='en'><meta charset='utf-8'>"
        "<title>CAN observation report</title>"
        "<style>body{font-family:system-ui;margin:2rem}table{border-collapse:collapse}"
        "td,th{border:1px solid #aaa;padding:.4rem}pre{white-space:pre-wrap}</style>"
        "<h1>CAN observation report</h1>"
        f"<p>Mode: <b>{report.mode}</b> | Status: <b>{report.status}</b> | "
        f"Frames profiled: {report.traffic.total_frames}</p>"
        f"<p>Stop reason: {escape(report.stop_reason)}</p>"
        f"<h2>Errors</h2><ul>{errors}</ul>"
        "<h2>Observed message streams (not devices)</h2>"
        "<table><tr><th>Stream</th><th>Count</th><th>Lengths (bytes)</th>"
        "<th>Payload changes</th><th>Mean interval (s)</th></tr>"
        f"{rows}</table><h2>Limitations</h2><ul>{notices}</ul>"
        f"<h2>Full result</h2><pre>{escape(report.model_dump_json(indent=2))}</pre></html>"
    )


def write_report(directory: Path, report: Report) -> None:
    write_json(directory / "summary.json", report.model_dump(mode="json"))
    with (directory / "report.html").open("x", encoding="utf-8") as handle:
        handle.write(render_report(report))
