import json
from decimal import Decimal, localcontext
from pathlib import Path

import pytest
from pydantic import ValidationError

from can_security_platform.baseline import (
    BaselineProfile,
    evaluate_baseline,
    load_baseline_profile,
    write_baseline,
)
from can_security_platform.cli import main
from can_security_platform.models import EvidenceRecord, Frame, ImportedFrameSource
from can_security_platform.validation import validate_artifacts

ROOT = Path(__file__).resolve().parents[1]


def rule(**changes):
    return {
        "arbitration_id": 0x100,
        "is_extended_id": False,
        "allowed_lengths": [8],
        **changes,
    }


def policy(**changes):
    return BaselineProfile.model_validate(
        {
            "evidence_mode": "simulation",
            "rules": [rule()],
            **changes,
        }
    )


def frame(timestamp, **changes):
    return Frame.model_validate(
        {
            "timestamp": timestamp,
            "arbitration_id": 0x100,
            "data": "00" * 8,
            "dlc": 8,
            **changes,
        }
    )


def evidence(tmp_path, frames, imported=False):
    path = tmp_path / "source.jsonl"
    records = [
        EvidenceRecord(
            schema_version=2 if imported else 1,
            mode="simulation",
            sequence=i,
            received_monotonic_ns=None if imported else i,
            imported_from=ImportedFrameSource(channel="can0", line=i * 3) if imported else None,
            frame=item,
        )
        for i, item in enumerate(frames, 1)
    ]
    path.write_text("".join(item.model_dump_json() + "\n" for item in records), encoding="utf-8")
    return path


@pytest.mark.parametrize(
    "changes",
    [
        {"arbitration_id": 0x800},
        {"is_fd": True, "allowed_lengths": [9]},
        {"is_fd": True, "kind": "remote"},
        {"allowed_lengths": [8, 8]},
        {"allowed_lengths": []},
        {"allowed_lengths": [12]},
        {"min_count": 3, "max_count": 2},
        {"min_count": "2"},
        {"min_interval_ms": 20.0, "max_interval_ms": 10.0},
        {"min_interval_ms": -1.0},
        {"max_interval_ms": float("inf")},
        {"min_interval_ms": float("nan")},
        {"unexpected_option": True},
    ],
)
def test_invalid_policy_rules_are_rejected(changes):
    with pytest.raises(ValidationError):
        policy(rules=[rule(**changes)])


@pytest.mark.parametrize(
    "changes",
    [
        {"evidence_mode": "offline"},
        {"rules": [rule(), rule(allowed_lengths=[7])]},
        {"max_input_frames": 1, "rules": [rule(min_count=2)]},
        {"max_streams": 1, "rules": [rule(), rule(arbitration_id=0x200)]},
    ],
)
def test_ambiguous_origins_duplicates_and_impossible_budgets_are_rejected(changes):
    with pytest.raises(ValidationError):
        policy(**changes)


def test_exact_interval_and_count_boundaries_are_inclusive(tmp_path):
    path = evidence(tmp_path, [frame(0.0), frame(0.01), frame(0.03)])
    result = evaluate_baseline(
        path,
        policy(
            rules=[
                rule(
                    min_count=3,
                    max_count=3,
                    min_interval_ms=10.0,
                    max_interval_ms=20.0,
                )
            ]
        ),
    )
    assert result.assessment == "no_policy_deviations"
    assert not result.findings
    assert result.rules[0].intervals_evaluated == 2


def test_fractional_millisecond_thresholds_are_not_rounded_away(tmp_path):
    path = evidence(tmp_path, [frame(0.0), frame(0.0001), frame(0.000201)])
    result = evaluate_baseline(
        path,
        policy(
            rules=[
                rule(
                    min_interval_ms=0.1,
                    max_interval_ms=0.1,
                )
            ]
        ),
    )
    assert [finding.kind for finding in result.findings] == ["interval_above_maximum"]
    sample = result.findings[0].first
    assert sample.record.sequence == 3 and sample.previous.sequence == 2
    assert sample.observed == "0.101000"


def test_timing_decisions_do_not_depend_on_callers_decimal_context(tmp_path):
    path = evidence(tmp_path, [frame(0.0), frame(0.000101)])
    with localcontext() as context:
        context.prec = 1
        result = evaluate_baseline(path, policy(rules=[rule(max_interval_ms=0.1)]))
    assert result.assessment == "policy_deviations"
    assert Decimal(result.findings[0].first.observed) == Decimal("0.101")


def test_extreme_finite_timestamp_gap_is_exact_without_infinite_millisecond_samples(tmp_path):
    path = evidence(tmp_path, [frame(1e-300), frame(1e300)])
    result = evaluate_baseline(path, policy(rules=[rule(max_interval_ms=1000.0)]))
    assert result.assessment == "policy_deviations"
    assert Decimal(result.findings[0].first.observed) == Decimal("9" * 303 + "." + "9" * 297)


def test_timing_uses_consecutive_matching_streams_not_adjacent_file_records(tmp_path):
    path = evidence(tmp_path, [frame(0.0), frame(0.007, arbitration_id=0x200), frame(0.01)])
    result = evaluate_baseline(
        path,
        policy(
            unexpected_streams="allow",
            rules=[rule(min_interval_ms=10.0, max_interval_ms=10.0)],
        ),
    )
    assert result.assessment == "no_policy_deviations"
    assert result.traffic.total_frames == 3
    assert result.rules[0].observed_count == 2


def test_stream_identity_keeps_format_protocol_kind_and_direction_separate(tmp_path):
    path = evidence(
        tmp_path,
        [
            frame(0.0),
            frame(0.01, is_extended_id=True),
            frame(0.02, is_fd=True, dlc=12, data="00" * 12),
            frame(0.03, is_remote_frame=True, data=""),
            frame(0.04, is_rx=False),
        ],
    )
    result = evaluate_baseline(path, policy())
    assert result.rules[0].observed_count == 1
    assert len(result.findings) == 4
    assert all(finding.kind == "unexpected_stream" for finding in result.findings)
    assert {finding.first.record.sequence for finding in result.findings} == {2, 3, 4, 5}


def test_fd_lengths_and_remote_requested_dlc_can_have_explicit_rules(tmp_path):
    path = evidence(
        tmp_path,
        [
            frame(0.0, is_fd=True, dlc=64, data="00" * 64),
            frame(0.01, is_remote_frame=True, data=""),
        ],
    )
    result = evaluate_baseline(
        path,
        policy(
            rules=[
                rule(is_fd=True, allowed_lengths=[64]),
                rule(kind="remote"),
            ]
        ),
    )
    assert result.assessment == "no_policy_deviations"
    assert [item.observed_count for item in result.rules] == [1, 1]


def test_repeated_findings_are_counted_without_an_unbounded_sample_list(tmp_path):
    path = evidence(tmp_path, [frame(i / 1000, data="", dlc=0) for i in range(100)])
    result = evaluate_baseline(path, policy())
    assert len(result.findings) == 1
    finding = result.findings[0]
    assert finding.occurrences == 100
    assert finding.first.record.sequence == 1
    assert finding.last.record.sequence == 100
    assert finding.first.observed == finding.last.observed == 0


def test_missing_stream_has_no_fabricated_evidence_reference(tmp_path):
    path = evidence(tmp_path, [frame(0.0, arbitration_id=0x200)])
    result = evaluate_baseline(path, policy(unexpected_streams="allow"))
    assert result.assessment == "policy_deviations"
    finding = result.findings[0]
    assert finding.kind == "count_below_minimum"
    assert finding.first is None and finding.last is None
    assert result.rules[0].observed_count == 0


def test_maximum_count_is_a_single_window_level_finding(tmp_path):
    path = evidence(tmp_path, [frame(0.0), frame(0.01), frame(0.02)])
    result = evaluate_baseline(path, policy(rules=[rule(max_count=2)]))
    finding = result.findings[0]
    assert finding.kind == "count_above_maximum" and finding.occurrences == 1
    assert finding.first.observed == 3
    assert finding.first.record.sequence == 3


@pytest.mark.parametrize("timestamps", [[1.0], [1.0, 0.5]])
def test_missing_valid_timing_is_inconclusive_not_a_success_or_device_failure(tmp_path, timestamps):
    path = evidence(tmp_path, [frame(stamp) for stamp in timestamps])
    result = evaluate_baseline(path, policy(rules=[rule(max_interval_ms=10.0)]))
    assert result.assessment == "inconclusive"
    assert result.rules[0].intervals_evaluated == 0
    assert all(finding.category == "not_evaluated" for finding in result.findings)


def test_regression_does_not_hide_other_observable_policy_deviations(tmp_path):
    path = evidence(tmp_path, [frame(2.0), frame(1.0), frame(1.02)])
    result = evaluate_baseline(path, policy(rules=[rule(min_interval_ms=25.0)]))
    assert result.assessment == "policy_deviations"
    assert {finding.kind for finding in result.findings} == {
        "timestamp_regression",
        "interval_below_minimum",
    }
    assert result.rules[0].timestamp_regressions == 1
    assert result.rules[0].intervals_evaluated == 1


def test_count_deviation_takes_precedence_over_insufficient_timing(tmp_path):
    path = evidence(tmp_path, [frame(0.0)])
    result = evaluate_baseline(path, policy(rules=[rule(min_count=2, max_interval_ms=20.0)]))
    assert result.assessment == "policy_deviations"
    assert {finding.category for finding in result.findings} == {"deviation", "not_evaluated"}


def test_regressions_remain_visible_without_inventing_an_undeclared_timing_policy(tmp_path):
    path = evidence(tmp_path, [frame(2.0), frame(1.0)])
    result = evaluate_baseline(path, policy())
    assert result.assessment == "no_policy_deviations"
    assert not result.findings
    assert result.rules[0].timestamp_regressions == 1
    assert result.rules[0].intervals_evaluated == 0
    assert result.traffic.streams[0].timestamp_regressions == 1


def test_imported_evidence_references_preserve_both_ends_of_a_bad_interval(tmp_path):
    path = evidence(tmp_path, [frame(1.0), frame(1.1)], imported=True)
    result = evaluate_baseline(path, policy(rules=[rule(max_interval_ms=20.0)]))
    assert result.evidence_schema_version == 2 and result.source_channel == "can0"
    sample = result.findings[0].first
    assert sample.record.imported_from.line == 6
    assert sample.previous.imported_from.line == 3
    assert sample.record.imported_from.channel == "can0"
    assert sample.previous.sequence == 1 and sample.record.sequence == 2


@pytest.mark.parametrize(
    "changes,frames,message",
    [
        ({"max_input_frames": 1}, [frame(0.0), frame(0.01)], "max_input_frames"),
        ({"max_streams": 1}, [frame(0.0), frame(0.01, arbitration_id=0x200)], "stream limit"),
        ({"evidence_mode": "hardware"}, [frame(0.0)], "origin"),
    ],
)
def test_invalid_origin_or_exceeded_budgets_produce_no_success_bundle(
    tmp_path, changes, frames, message
):
    path = evidence(tmp_path, frames)
    with pytest.raises(ValueError, match=message):
        write_baseline(path, policy(**changes), tmp_path / "reports")
    assert not (tmp_path / "reports").exists()


def test_empty_or_malformed_evidence_is_not_a_passing_baseline(tmp_path):
    path = evidence(tmp_path, [])
    with pytest.raises(ValueError, match="non-empty"):
        evaluate_baseline(path, policy())
    path.write_text("{}\n", encoding="utf-8")
    with pytest.raises(ValueError, match="invalid evidence"):
        evaluate_baseline(path, policy())


def test_late_invalid_record_never_turns_partial_findings_into_a_completed_bundle(tmp_path):
    path = evidence(tmp_path, [frame(0.0, data="", dlc=0)])
    with path.open("a", encoding="utf-8") as handle:
        handle.write("{}\n")
    with pytest.raises(ValueError, match="invalid evidence line 2"):
        write_baseline(path, policy(), tmp_path / "checks")
    assert not (tmp_path / "checks").exists()


def test_cli_cancellation_during_evaluation_leaves_no_success_bundle(tmp_path, monkeypatch):
    def cancelled(*args, **kwargs):
        raise KeyboardInterrupt

    monkeypatch.setattr("can_security_platform.baseline.scan_evidence", cancelled)
    path = evidence(tmp_path, [frame(0.0)])
    config = tmp_path / "policy.json"
    config.write_text(json.dumps(policy().model_dump()), encoding="utf-8")
    output = tmp_path / "checks"
    assert (
        main(
            [
                "check-baseline",
                "--input",
                str(path),
                "--profile",
                str(config),
                "--output",
                str(output),
            ]
        )
        == 130
    )
    assert not output.exists()


def test_example_policy_matches_native_simulation_and_is_reproducible(recording, tmp_path):
    directory, _ = recording
    path = directory / "evidence.jsonl"
    profile = load_baseline_profile(ROOT / "config" / "baseline.example.yaml")
    output, report = write_baseline(path, profile, tmp_path / "checks")
    assert report.evaluation.assessment == "no_policy_deviations"
    assert evaluate_baseline(path, profile) == report.evaluation
    assert not validate_artifacts(output).valid
    validation = validate_artifacts(output, evidence=path)
    assert validation.valid and validation.kind == "baseline"
    assert validation.execution_status == "completed"
    assert "<table>" in (output / "report.html").read_text(encoding="utf-8")


@pytest.mark.parametrize("target", ["manifest", "evaluation", "html", "source"])
def test_artifact_validation_recomputes_policy_findings_references_and_source_hash(
    tmp_path, target
):
    path = evidence(tmp_path, [frame(1.0), frame(1.1)])
    directory, _ = write_baseline(
        path,
        policy(rules=[rule(max_interval_ms=20.0)]),
        tmp_path / "checks",
    )
    if target == "html":
        (directory / "report.html").write_text("<p>different</p>", encoding="utf-8")
    elif target == "source":
        rows = [json.loads(line) for line in path.read_text().splitlines()]
        rows[0]["frame"]["data"] = "ff" * 8
        path.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
    else:
        filename = "run.json" if target == "manifest" else "baseline.json"
        document = json.loads((directory / filename).read_text())
        if target == "manifest":
            document["profile"]["rules"][0]["allowed_lengths"] = [7]
        else:
            document["evaluation"]["findings"][0]["first"]["record"]["sequence"] = 9999
        (directory / filename).write_text(json.dumps(document), encoding="utf-8")
    assert not validate_artifacts(directory, evidence=path).valid


@pytest.mark.parametrize(
    "changes,expected_exit,assessment",
    [
        ({}, 0, "no_policy_deviations"),
        ({"min_count": 2}, 4, "policy_deviations"),
        ({"max_interval_ms": 20.0}, 5, "inconclusive"),
    ],
)
def test_cli_outcomes_are_separate_from_completed_execution_and_artifact_validity(
    tmp_path,
    changes,
    expected_exit,
    assessment,
):
    path = evidence(tmp_path, [frame(0.0)])
    config = tmp_path / "baseline.yaml"
    config.write_text(json.dumps(policy(rules=[rule(**changes)]).model_dump()), encoding="utf-8")
    output = tmp_path / "checks"
    assert (
        main(
            [
                "check-baseline",
                "--input",
                str(path),
                "--profile",
                str(config),
                "--output",
                str(output),
            ]
        )
        == expected_exit
    )
    directory = next(output.iterdir())
    report = json.loads((directory / "baseline.json").read_text())
    assert report["status"] == "completed"
    assert report["evaluation"]["assessment"] == assessment
    assert (
        main(
            [
                "validate-artifacts",
                "--artifact-dir",
                str(directory),
                "--evidence",
                str(path),
            ]
        )
        == 0
    )
