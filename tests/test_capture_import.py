import json
from pathlib import Path

import can
import pytest
from pydantic import ValidationError

from can_security_platform.analysis import compare_reports
from can_security_platform.capture import analyze
from can_security_platform.capture_formats import TextCaptureDecoder
from can_security_platform.capture_import import ImportMetadata, ImportOptions, import_capture
from can_security_platform.cli import main
from can_security_platform.evidence import read_evidence
from can_security_platform.models import EvidenceRecord, Frame, ImportedFrameSource
from can_security_platform.planning import generate_plan, load_planning_profile
from can_security_platform.validation import validate_artifacts

ROOT = Path(__file__).resolve().parents[1]
WRITERS = {"asc": can.ASCWriter, "trc": can.TRCWriter, "candump": can.CanutilsLogWriter}


def write_messages(path, format, messages, **kwargs):
    with WRITERS[format](path, **kwargs) as writer:
        for message in messages:
            writer.on_message_received(message)


def classic_messages():
    return [
        can.Message(
            timestamp=1_700_000_000.0,
            arbitration_id=0x100,
            is_extended_id=False,
            data=range(8),
            channel=0,
            check=True,
        ),
        can.Message(
            timestamp=1_700_000_000.01,
            arbitration_id=0x200,
            is_extended_id=False,
            data=range(8),
            channel=0,
            check=True,
        ),
    ]


def metadata(directory):
    return ImportMetadata.model_validate_json((directory / "import.json").read_bytes())


@pytest.mark.parametrize("format", ["asc", "trc", "candump"])
def test_real_python_can_writer_interoperability_and_downstream_workflows(tmp_path, format):
    source = tmp_path / f"capture.{format}"
    messages = [
        *classic_messages(),
        can.Message(
            timestamp=1_700_000_000.02,
            arbitration_id=0x123,
            is_extended_id=True,
            data=[1, 2],
            channel=0,
            check=True,
        ),
        can.Message(
            timestamp=1_700_000_000.03,
            arbitration_id=0x200,
            is_extended_id=False,
            is_remote_frame=True,
            dlc=8,
            channel=0,
            check=True,
        ),
        can.Message(
            timestamp=1_700_000_000.04,
            arbitration_id=0x300,
            is_extended_id=False,
            is_fd=True,
            bitrate_switch=True,
            error_state_indicator=True,
            data=range(12),
            is_rx=False,
            channel=0,
            check=True,
        ),
    ]
    write_messages(source, format, messages)
    original = source.read_bytes()
    options = ImportOptions(format=format, source_mode="simulation")
    directory, report = import_capture(source, options, tmp_path / "imports")
    assert report.status == "completed", report.errors
    records = list(read_evidence(directory / "evidence.jsonl"))
    assert len(records) == 5
    for record, message in zip(records, messages, strict=True):
        assert record.schema_version == 2
        assert record.received_monotonic_ns is None
        assert record.imported_from is not None
        assert record.frame.arbitration_id == message.arbitration_id
        assert record.frame.data == bytes(message.data).hex()
        assert record.frame.dlc == message.dlc
        assert record.frame.is_extended_id == message.is_extended_id
        assert record.frame.is_remote_frame == message.is_remote_frame
        assert record.frame.is_fd == message.is_fd
        assert record.frame.bitrate_switch == message.bitrate_switch
        assert record.frame.error_state_indicator == message.error_state_indicator
        assert record.frame.is_rx == message.is_rx
    assert source.read_bytes() == (directory / "source.capture").read_bytes() == original
    assert validate_artifacts(directory, source=source).valid
    _, offline = analyze(directory / "evidence.jsonl", tmp_path / "analyses")
    assert offline.traffic == report.traffic
    assert offline.transport["evidence_schema_version"] == 2
    assert compare_reports(report, offline)["changes"] == []
    plan = generate_plan(
        directory / "evidence.jsonl",
        load_planning_profile(ROOT / "config" / "planning.example.yaml"),
    )
    assert len(plan.plan.cases) == 23
    _, repeated = import_capture(source, options, tmp_path / "imports")
    assert repeated.evidence_sha256 == report.evidence_sha256


@pytest.mark.parametrize("format", ["asc", "trc", "candump"])
def test_multi_channel_requires_selection_and_exclusions_are_counted(tmp_path, format):
    source = tmp_path / "multi.txt"
    messages = classic_messages()
    messages[1].channel = 1
    write_messages(source, format, messages)
    directory, refused = import_capture(
        source, ImportOptions(format=format, source_mode="simulation"), tmp_path / "imports"
    )
    assert refused.status == "failed"
    assert "multiple source channels" in refused.errors[0]
    assert validate_artifacts(directory).valid
    channel = "can0" if format == "candump" else "1"
    selected, report = import_capture(
        source,
        ImportOptions(format=format, source_mode="simulation", channel=channel),
        tmp_path / "imports",
    )
    assert report.status == "completed"
    assert report.traffic.total_frames == 1
    info = metadata(selected)
    assert info.statistics.frames_seen == 2
    assert info.statistics.excluded_frames == 1
    assert info.statistics.selected_channel == channel
    assert validate_artifacts(selected, source=source).valid


@pytest.mark.parametrize(
    "format,content",
    [
        ("candump", "(1.0) can0 100#0\n"),
        ("candump", "(1.0) can0 100##400\n"),
        ("candump", "(1.0) can0 100##0" + "00" * 9 + "\n"),
        ("candump", "(1.0) can0 100#00 extra\n"),
        ("candump", "(1.0) can0 100#00_F\n"),
        ("trc", ";$FILEVERSION=9.0\n"),
        ("trc", "1) 0.0 Rx 0100 1 AB\n"),
        ("trc", ";$FILEVERSION=1.1\n;$STARTTIME=45000\n1) 0 Rx 0100 2 AB\n"),
        ("asc", "base hex timestamps absolute\n0.0 1 100 Rx d 2 00\n"),
        ("asc", "base hex timestamps absolute\n0.0 1 100 Rx d 1 00 trailing\n"),
        ("asc", "base hex timestamps absolute\n0.0 statistic unsupported\n"),
        ("asc", "base hex timestamps absolute\nBegin Triggerblock date\n0.0 1 100 Rx d 0\n"),
    ],
)
def test_malformed_unknown_and_truncated_records_fail_explicitly(tmp_path, format, content):
    source = tmp_path / "invalid.txt"
    source.write_text(content, encoding="utf-8")
    directory, report = import_capture(
        source, ImportOptions(format=format, source_mode="simulation"), tmp_path / "imports"
    )
    assert report.status == "failed"
    assert report.errors
    assert metadata(directory).source_complete
    assert validate_artifacts(directory).valid


def test_relative_asc_accumulates_all_channels_without_inventing_receipt_clock(tmp_path):
    source = tmp_path / "relative.asc"
    source.write_text(
        "base hex timestamps relative\n"
        "0.010 1 100 Rx d 1 01\n"
        "0.020 2 200 Rx d 1 02\n"
        "0.030 1 100 Rx d 1 03\n",
        encoding="utf-8",
    )
    directory, report = import_capture(
        source,
        ImportOptions(format="asc", source_mode="hardware", channel="1"),
        tmp_path / "imports",
    )
    assert report.status == "completed"
    records = list(read_evidence(directory / "evidence.jsonl"))
    assert [r.frame.timestamp for r in records] == [0.01, 0.06]
    assert [r.imported_from.line for r in records] == [2, 4]
    assert all(r.received_monotonic_ns is None for r in records)
    assert report.traffic.streams[0].interval_mean_seconds == pytest.approx(0.05)


@pytest.mark.parametrize(
    "format,content",
    [
        ("candump", "(1.0) can0 100#0001020304050607_F\n"),
        ("asc", "base hex timestamps absolute\n0.0 1 100 Rx d f 00 01 02 03 04 05 06 07\n"),
        (
            "trc",
            ";$FILEVERSION=1.1\n;$STARTTIME=45000\n1) 0.0 Rx 0100 15 00 01 02 03 04 05 06 07\n",
        ),
    ],
)
def test_raw_classic_dlc_is_preserved_separately_from_byte_length(tmp_path, format, content):
    source = tmp_path / "raw.txt"
    source.write_text(content, encoding="utf-8")
    directory, report = import_capture(
        source, ImportOptions(format=format, source_mode="simulation"), tmp_path / "imports"
    )
    assert report.status == "completed", report.errors
    record = next(read_evidence(directory / "evidence.jsonl"))
    assert record.frame.dlc == 8
    assert record.imported_from.raw_dlc == 15


@pytest.mark.parametrize(
    "changes,message",
    [
        ({"max_frames": 1}, "max_frames"),
        ({"max_lines": 1}, "max_lines"),
        ({"max_streams": 1}, "stream limit"),
    ],
)
def test_import_limits_retain_failed_prefix_without_silent_success(tmp_path, changes, message):
    source = tmp_path / "two.log"
    write_messages(source, "candump", classic_messages())
    directory, report = import_capture(
        source,
        ImportOptions(format="candump", source_mode="simulation", **changes),
        tmp_path / "imports",
    )
    assert report.status == "failed"
    assert message in report.errors[0]
    assert validate_artifacts(directory).valid


def test_source_size_limit_checked_before_creating_output_and_exact_limit_accepted(tmp_path):
    source = tmp_path / "one.log"
    source.write_bytes(b"(1.0) can0 100#00\n")
    size = source.stat().st_size
    with pytest.raises(ValueError, match="max_source_bytes"):
        import_capture(
            source,
            ImportOptions(
                format="candump",
                source_mode="simulation",
                max_source_bytes=size - 1,
            ),
            tmp_path / "not_created",
        )
    assert not (tmp_path / "not_created").exists()
    _, report = import_capture(
        source,
        ImportOptions(
            format="candump",
            source_mode="simulation",
            max_source_bytes=size,
        ),
        tmp_path / "imports",
    )
    assert report.status == "completed"


def test_malformed_record_on_an_excluded_channel_is_not_silently_discarded(tmp_path):
    source = tmp_path / "bad-channel.log"
    source.write_text("(1.0) can0 100#00\n(1.1) can1 200#f\n", encoding="utf-8")
    _, report = import_capture(
        source,
        ImportOptions(
            format="candump",
            source_mode="simulation",
            channel="can0",
        ),
        tmp_path / "imports",
    )
    assert report.status == "failed"
    assert "source line 2" in report.errors[0]


def test_cancel_retains_a_consistent_partial_import(tmp_path, monkeypatch):
    original = TextCaptureDecoder.parse
    calls = 0

    def cancelled(self, line):
        nonlocal calls
        calls += 1
        if calls == 2:
            raise KeyboardInterrupt
        return original(self, line)

    monkeypatch.setattr(TextCaptureDecoder, "parse", cancelled)
    source = tmp_path / "cancel.log"
    write_messages(source, "candump", classic_messages())
    directory, report = import_capture(
        source, ImportOptions(format="candump", source_mode="simulation"), tmp_path / "imports"
    )
    assert report.status == "cancelled"
    assert report.traffic.total_frames == 1
    assert validate_artifacts(directory).valid


def test_explicit_cp1252_trc_and_offset_time_not_fabricated_wall_clock(tmp_path):
    source = tmp_path / "legacy.trc"
    source.write_bytes(
        ";$FILEVERSION=1.1\n;$STARTTIME=45000\n; N\xe4me\n1) 10.000 Rx 0100 1 AB\n".encode("cp1252")
    )
    directory, report = import_capture(
        source,
        ImportOptions(
            format="trc",
            source_mode="simulation",
            encoding="cp1252",
        ),
        tmp_path / "imports",
    )
    assert report.status == "completed"
    assert next(read_evidence(directory / "evidence.jsonl")).frame.timestamp == 0.01


def test_schema_two_cannot_claim_a_host_receipt_clock_or_inconsistent_raw_dlc():
    with pytest.raises(ValidationError, match="receipt clock"):
        EvidenceRecord(
            schema_version=2,
            mode="simulation",
            sequence=1,
            received_monotonic_ns=1,
            imported_from=ImportedFrameSource(channel="can0", line=1),
            frame=Frame(timestamp=0.0, arbitration_id=1, data="", dlc=0),
        )
    with pytest.raises(ValidationError, match="raw DLC"):
        EvidenceRecord(
            schema_version=2,
            mode="simulation",
            sequence=1,
            imported_from=ImportedFrameSource(channel="can0", line=1, raw_dlc=8),
            frame=Frame(timestamp=0.0, arbitration_id=1, data="", dlc=0),
        )


def test_source_and_normalized_provenance_tampering_are_detected(tmp_path):
    source = tmp_path / "one.log"
    source.write_text("(1.0) can0 100#00\n", encoding="utf-8")
    directory, _ = import_capture(
        source, ImportOptions(format="candump", source_mode="simulation"), tmp_path / "imports"
    )
    internal = validate_artifacts(directory)
    assert internal.valid and internal.kind == "import"
    assert internal.checks[-1].status == "not_checked"
    assert validate_artifacts(directory, source=source).valid
    source.write_text("(1.0) can0 100#01\n", encoding="utf-8")
    assert not validate_artifacts(directory, source=source).valid
    path = directory / "evidence.jsonl"
    record = json.loads(path.read_text())
    record["imported_from"]["line"] = 2
    path.write_text(json.dumps(record) + "\n", encoding="utf-8")
    assert not validate_artifacts(directory).valid


@pytest.mark.parametrize("format", ["asc", "trc", "candump"])
@pytest.mark.parametrize("length", [0, 64])
def test_fd_zero_and_maximum_payloads_from_public_writers(tmp_path, format, length):
    source = tmp_path / "fd.txt"
    message = can.Message(
        timestamp=1.0,
        arbitration_id=0x100,
        is_extended_id=False,
        is_fd=True,
        bitrate_switch=length > 0,
        error_state_indicator=True,
        data=range(length),
        channel=0,
        check=True,
    )
    write_messages(source, format, [message])
    directory, report = import_capture(
        source, ImportOptions(format=format, source_mode="simulation"), tmp_path / "imports"
    )
    assert report.status == "completed", report.errors
    record = next(read_evidence(directory / "evidence.jsonl"))
    assert record.frame.data == bytes(message.data).hex()
    assert record.frame.dlc == length and record.frame.is_fd
    assert record.frame.bitrate_switch == message.bitrate_switch
    assert record.frame.error_state_indicator
    assert validate_artifacts(directory).valid


@pytest.mark.parametrize("format", ["asc", "candump"])
def test_error_frame_observations_are_not_discarded(tmp_path, format):
    source = tmp_path / "error.txt"
    write_messages(
        source,
        format,
        [
            can.Message(
                timestamp=1.0,
                arbitration_id=0x80,
                is_extended_id=False,
                is_error_frame=True,
                data=range(8),
                channel=0,
                check=True,
            )
        ],
    )
    directory, report = import_capture(
        source, ImportOptions(format=format, source_mode="simulation"), tmp_path / "imports"
    )
    assert report.status == "completed", report.errors
    assert report.traffic.error_frames == 1
    record = next(read_evidence(directory / "evidence.jsonl"))
    assert record.frame.is_error_frame and not record.frame.is_extended_id
    assert record.frame.arbitration_id == (0 if format == "asc" else 0x80)


@pytest.mark.parametrize(
    "format,content,expected",
    [
        (
            "trc",
            ";$FILEVERSION=1.3\n;$STARTTIME=45000\n1) 1.0 2 Rx 0100 - 8 RTR\n",
            {"dlc": 8, "is_remote_frame": True},
        ),
        (
            "trc",
            ";$FILEVERSION=2.0\n;$STARTTIME=45000\n;$COLUMNS=N,O,T,I,d,l,D\n"
            "1 1.0 BI 0100 Rx 12 00 01 02 03 04 05 06 07 08 09 0A 0B\n",
            {"dlc": 12, "is_fd": True, "bitrate_switch": True, "error_state_indicator": True},
        ),
        (
            "asc",
            "base dec timestamps absolute\n0.1 1 256 Rx d 2 170 187\n",
            {"arbitration_id": 0x100, "data": "aabb", "dlc": 2},
        ),
        ("asc", "base hex timestamps absolute\n0.0 1 100 Rx d 0\n", {"data": "", "dlc": 0}),
    ],
)
def test_explicit_legacy_and_alternate_text_layouts(tmp_path, format, content, expected):
    source = tmp_path / "layout.txt"
    source.write_text(content, encoding="utf-8")
    directory, report = import_capture(
        source, ImportOptions(format=format, source_mode="simulation"), tmp_path / "imports"
    )
    assert report.status == "completed", report.errors
    frame = next(read_evidence(directory / "evidence.jsonl")).frame.model_dump()
    assert {key: frame[key] for key in expected} == expected


def test_unmatched_asc_end_marker_fails_instead_of_claiming_complete_capture(tmp_path):
    source = tmp_path / "unmatched.asc"
    source.write_text(
        "base hex timestamps absolute\n0.0 1 100 Rx d 0\nEnd TriggerBlock\n",
        encoding="utf-8",
    )
    _, report = import_capture(
        source, ImportOptions(format="asc", source_mode="simulation"), tmp_path / "imports"
    )
    assert report.status == "failed"
    assert "unexpected" in report.errors[0]


def test_native_capture_retains_schema_one_wire_shape(recording):
    directory, _ = recording
    record = json.loads((directory / "evidence.jsonl").read_text().splitlines()[0])
    assert set(record) == {
        "schema_version",
        "mode",
        "sequence",
        "received_monotonic_ns",
        "frame",
    }


def test_line_byte_budget_exact_threshold_and_overflow(tmp_path):
    source = tmp_path / "line-limit.log"
    source.write_bytes(b"#" + b"a" * 62 + b"\n(1.0) can0 100#00\n")
    options = ImportOptions(
        format="candump",
        source_mode="simulation",
        max_line_bytes=64,
        max_lines=2,
        max_frames=1,
        max_streams=1,
        max_channels=1,
    )
    _, accepted = import_capture(source, options, tmp_path / "imports")
    assert accepted.status == "completed"
    source.write_bytes(b"#" + b"a" * 63 + b"\n(1.0) can0 100#00\n")
    _, refused = import_capture(source, options, tmp_path / "imports")
    assert refused.status == "failed"
    assert "max_line_bytes" in refused.errors[0]


def test_timestamp_regressions_remain_visible_not_sorted_or_repaired(tmp_path):
    source = tmp_path / "regression.log"
    source.write_text("(2.0) can0 100#00\n(1.0) can0 100#01\n", encoding="utf-8")
    directory, report = import_capture(
        source, ImportOptions(format="candump", source_mode="simulation"), tmp_path / "imports"
    )
    assert report.status == "completed"
    assert report.traffic.streams[0].timestamp_regressions == 1
    assert [r.frame.timestamp for r in read_evidence(directory / "evidence.jsonl")] == [2.0, 1.0]


@pytest.mark.parametrize(
    "channels,lines,message",
    [
        (["can0", "can1"], [1, 2], "mixed source channels"),
        (["can0", "can0"], [1, 1], "source line order regressed"),
    ],
)
def test_schema_two_cannot_merge_source_channels_or_source_line_order(
    tmp_path, channels, lines, message
):
    path = tmp_path / "invalid.jsonl"
    frame = Frame(timestamp=0.0, arbitration_id=1, data="", dlc=0)
    records = [
        EvidenceRecord(
            schema_version=2,
            mode="simulation",
            sequence=i,
            imported_from=ImportedFrameSource(channel=channel, line=line),
            frame=frame,
        )
        for i, (channel, line) in enumerate(zip(channels, lines, strict=True), 1)
    ]
    path.write_text("".join(r.model_dump_json() + "\n" for r in records), encoding="utf-8")
    with pytest.raises(ValueError, match=message):
        list(read_evidence(path))


def test_installed_cli_surface_imports_and_validates_without_hardware(tmp_path):
    source = tmp_path / "sample.log"
    write_messages(source, "candump", classic_messages())
    output = tmp_path / "imports"
    assert (
        main(
            [
                "import-capture",
                "--input",
                str(source),
                "--format",
                "candump",
                "--source-mode",
                "simulation",
                "--output",
                str(output),
            ]
        )
        == 0
    )
    directory = next(output.iterdir())
    assert (
        main(
            [
                "validate-artifacts",
                "--artifact-dir",
                str(directory),
                "--source",
                str(source),
            ]
        )
        == 0
    )
