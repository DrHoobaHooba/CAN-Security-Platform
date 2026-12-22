import json
from pathlib import Path

import pytest

from can_security_platform.capture import analyze, observe
from can_security_platform.cli import main
from can_security_platform.config import CaptureConfig, ProfileConfig, SimulationConfig
from can_security_platform.planning import load_planning_profile, write_plan
from can_security_platform.transport import SimulationSource
from can_security_platform.validation import validate_artifacts

ROOT = Path(__file__).resolve().parents[1]


def change_json(path, change):
    document = json.loads(path.read_text(encoding="utf-8"))
    change(document)
    path.write_text(json.dumps(document), encoding="utf-8")


def test_capture_artifacts_validate_without_hardware(recording):
    directory, _ = recording
    result = validate_artifacts(directory)
    assert result.valid
    assert result.kind == "capture"
    assert result.execution_status == "completed"
    assert all(check.status == "passed" for check in result.checks)


def test_analysis_requires_explicit_external_evidence(recording, tmp_path):
    directory, _ = recording
    evidence = directory / "evidence.jsonl"
    output, _ = analyze(evidence, tmp_path / "analyses")
    refused = validate_artifacts(output)
    assert not refused.valid
    assert "--evidence explicitly" in refused.checks[-1].detail
    valid = validate_artifacts(output, evidence=evidence)
    assert valid.valid
    assert valid.kind == "analysis"


@pytest.mark.parametrize(
    "filename,change,message",
    [
        (
            "summary.json",
            lambda d: d["traffic"]["streams"][0].update(payload_changes=99),
            "profile",
        ),
        ("run.json", lambda d: d.update(mode="hardware"), "manifest disagrees"),
        ("summary.json", lambda d: d.update(evidence_file="..\\outside.jsonl"), "local evidence"),
        ("summary.json", lambda d: d.update(evidence_sha256="0" * 64), "SHA-256"),
        (
            "summary.json",
            lambda d: d.update(errors=["not actually successful"]),
            "execution errors",
        ),
    ],
)
def test_inconsistent_capture_artifacts_are_rejected(recording, filename, change, message):
    directory, _ = recording
    change_json(directory / filename, change)
    result = validate_artifacts(directory)
    assert not result.valid
    assert message in result.checks[-1].detail


def test_modified_valid_evidence_is_rejected_by_hash(recording):
    directory, _ = recording
    path = directory / "evidence.jsonl"
    records = [json.loads(line) for line in path.read_text().splitlines()]
    records[0]["frame"]["data"] = "ff" * 8
    path.write_text("".join(json.dumps(r) + "\n" for r in records), encoding="utf-8")
    result = validate_artifacts(directory)
    assert not result.valid
    assert "SHA-256 mismatch" in result.checks[-1].detail


@pytest.mark.parametrize("filename", ["run.json", "report.html", "evidence.jsonl"])
def test_missing_required_artifacts_fail(recording, filename):
    directory, _ = recording
    (directory / filename).unlink()
    assert not validate_artifacts(directory).valid


def test_html_must_represent_the_same_summary(recording):
    directory, _ = recording
    (directory / "report.html").write_text("<p>different result</p>", encoding="utf-8")
    result = validate_artifacts(directory)
    assert not result.valid
    assert result.checks[-1].name == "report_html"


def test_consistent_failed_capture_is_not_a_successful_execution(tmp_path):
    directory, _ = observe(
        ProfileConfig(
            capture=CaptureConfig(max_streams=1),
            simulation=SimulationConfig(frames=2),
        ),
        "simulation",
        tmp_path,
    )
    result = validate_artifacts(directory)
    assert result.valid
    assert result.execution_status == "failed"
    assert any("unprofiled trailing records: 1" in check.detail for check in result.checks)


def test_consistent_cancelled_capture_can_be_validated(tmp_path):
    class CancelledSource(SimulationSource):
        def receive(self, timeout):
            if self.exhausted:
                raise KeyboardInterrupt
            return super().receive(timeout)

    source = CancelledSource(seed=1, frames=1)
    directory, report = observe(
        ProfileConfig(), "simulation", tmp_path, source_factory=lambda *_: source
    )
    assert report.status == "cancelled"
    result = validate_artifacts(directory)
    assert result.valid
    assert result.execution_status == "cancelled"


def test_plan_validation_distinguishes_internal_checks_from_source_verification(
    recording, tmp_path
):
    capture, _ = recording
    evidence = capture / "evidence.jsonl"
    directory, _ = write_plan(
        evidence,
        load_planning_profile(ROOT / "config" / "planning.example.yaml"),
        tmp_path / "plans",
    )
    internal = validate_artifacts(directory)
    assert internal.valid and internal.kind == "plan"
    assert internal.checks[-1].status == "not_checked"
    complete = validate_artifacts(directory, evidence=evidence)
    assert complete.valid
    assert all(check.status == "passed" for check in complete.checks)
    copied = tmp_path / "changed.jsonl"
    copied.write_bytes(evidence.read_bytes().replace(b"\n", b"\r\n"))
    changed = validate_artifacts(directory, evidence=copied)
    assert not changed.valid
    assert "does not reproduce" in changed.checks[-1].detail
    (directory / "preview.jsonl").write_text("", encoding="utf-8")
    assert not validate_artifacts(directory).valid


def test_new_cli_workflow_and_no_overwrite_validation_output(recording, tmp_path, capsys):
    capture, _ = recording
    plans = tmp_path / "plans"
    assert (
        main(
            [
                "plan",
                "--input",
                str(capture / "evidence.jsonl"),
                "--profile",
                str(ROOT / "config" / "planning.example.yaml"),
                "--output",
                str(plans),
            ]
        )
        == 0
    )
    directory = next(plans.iterdir())
    capsys.readouterr()
    assert main(["preview-plan", "--plan", str(directory / "plan.json")]) == 0
    preview = json.loads(capsys.readouterr().out)
    assert len(preview["plan"]["cases"]) == 23
    output = tmp_path / "validation.json"
    command = [
        "validate-artifacts",
        "--artifact-dir",
        str(directory),
        "--evidence",
        str(capture / "evidence.jsonl"),
        "--output",
        str(output),
    ]
    assert main(command) == 0
    assert json.loads(output.read_text())["valid"] is True
    assert main(command) == 1


def test_incomplete_artifact_directory_fails_explicitly(tmp_path):
    result = validate_artifacts(tmp_path)
    assert not result.valid
    assert result.kind == "unknown"
