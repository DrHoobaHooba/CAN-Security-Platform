import json
from collections import Counter
from pathlib import Path

import pytest
from pydantic import ValidationError

from can_security_platform.evidence import scan_evidence
from can_security_platform.models import EvidenceRecord, Frame
from can_security_platform.planning import (
    PlanArtifact,
    PlanningProfile,
    generate_plan,
    load_plan,
    load_planning_profile,
    plan_hash,
    write_plan,
)

ROOT = Path(__file__).resolve().parents[1]


def example_profile(**changes):
    profile = load_planning_profile(ROOT / "config" / "planning.example.yaml")
    return PlanningProfile.model_validate({**profile.model_dump(), **changes})


def save_frames(path, frames):
    path.write_text(
        "".join(
            EvidenceRecord(
                sequence=index, mode="simulation", received_monotonic_ns=index, frame=frame
            ).model_dump_json()
            + "\n"
            for index, frame in enumerate(frames, 1)
        ),
        encoding="utf-8",
    )


def test_plan_has_exact_allowlisted_cases_and_reproducible_artifacts(recording, tmp_path):
    directory, _ = recording
    evidence = directory / "evidence.jsonl"
    first, artifact = write_plan(evidence, example_profile(), tmp_path / "plans")
    copied = tmp_path / "copied.jsonl"
    copied.write_bytes(evidence.read_bytes())
    second, same = write_plan(copied, example_profile(), tmp_path / "plans")
    assert artifact == same
    assert first != second
    for name in ("plan.json", "preview.jsonl", "preview.html"):
        assert (first / name).read_bytes() == (second / name).read_bytes()
    assert load_plan(first / "plan.json") == artifact
    plan = artifact.plan
    assert len(plan.cases) == 23
    assert plan.planned_duration_ms == 2300
    assert [case.offset_ms for case in plan.cases] == list(range(0, 2300, 100))
    assert Counter(case.strategy for case in plan.cases) == {
        "replay": 2,
        "zero": 2,
        "ones": 2,
        "bit_flip": 16,
        "length_boundary": 1,
    }
    assert len(plan.omissions) == 1
    assert plan.omissions[0].target_index == 1
    templates = {t.source_sequence: t.frame for t in plan.templates}
    allowed = {target.key: target.allowed_lengths for target in plan.profile.targets}
    for case in plan.cases:
        assert case.frame.dlc in allowed[(case.frame.arbitration_id, case.frame.is_extended_id)]
        if case.strategy == "bit_flip":
            before = bytes.fromhex(templates[case.source_sequence].data)
            after = bytes.fromhex(case.frame.data)
            assert sum((a ^ b).bit_count() for a, b in zip(before, after, strict=True)) == 1
    preview = [json.loads(line) for line in (first / "preview.jsonl").read_text().splitlines()]
    assert [record["case"] for record in preview] == [
        case.model_dump(mode="json") for case in plan.cases
    ]
    assert all(record["mode"] == "offline_plan" for record in preview)


def test_seed_changes_only_seeded_cases_and_content_id(recording):
    directory, _ = recording
    a = generate_plan(directory / "evidence.jsonl", example_profile(seed=1))
    b = generate_plan(directory / "evidence.jsonl", example_profile(seed=2))
    assert a.plan.source == b.plan.source
    assert a.plan.templates == b.plan.templates
    assert a.plan_sha256 != b.plan_sha256
    for before, after in zip(a.plan.cases, b.plan.cases, strict=True):
        assert (before == after) == (before.strategy != "bit_flip")


@pytest.mark.parametrize(
    "changes,message",
    [
        ({"max_cases": 22}, "max_cases"),
        ({"max_duration_ms": 2299}, "max_duration_ms"),
        ({"max_input_frames": 11}, "max_input_frames"),
    ],
)
def test_budgets_fail_without_partial_plan_outputs(recording, tmp_path, changes, message):
    directory, _ = recording
    output = tmp_path / "not_created"
    with pytest.raises(ValueError, match=message):
        write_plan(directory / "evidence.jsonl", example_profile(**changes), output)
    assert not output.exists()


def test_exact_case_duration_and_input_thresholds_are_accepted(recording):
    directory, _ = recording
    artifact = generate_plan(
        directory / "evidence.jsonl",
        example_profile(
            max_cases=23,
            max_duration_ms=2300,
            max_input_frames=12,
        ),
    )
    assert len(artifact.plan.cases) == 23


@pytest.mark.parametrize(
    "changes",
    [
        {"targets": []},
        {"strategies": []},
        {"strategies": ["replay", "replay"]},
        {"strategies": ["unknown"]},
        {"interval_ms": 9},
        {"max_cases": 0},
        {"seed": -1},
        {"targets": [{"arbitration_id": 0x100, "allowed_lengths": [8]}]},
        {"targets": [{"arbitration_id": 0x800, "is_extended_id": False, "allowed_lengths": [8]}]},
        {"targets": [{"arbitration_id": 0x100, "is_extended_id": False, "allowed_lengths": [9]}]},
        {
            "targets": [
                {"arbitration_id": 0x100, "is_extended_id": False, "allowed_lengths": [8, 8]}
            ]
        },
        {
            "targets": [
                {"arbitration_id": 0x100, "is_extended_id": False, "allowed_lengths": [8]},
                {"arbitration_id": 0x100, "is_extended_id": False, "allowed_lengths": [8]},
            ]
        },
    ],
)
def test_invalid_planning_policies_are_rejected(changes):
    with pytest.raises(ValidationError):
        example_profile(**changes)


def test_template_selection_ignores_fd_remote_errors_echoes_and_unapproved_lengths(tmp_path):
    evidence = tmp_path / "mixed.jsonl"
    frames = [
        Frame(timestamp=1.0, arbitration_id=0x100, data="", dlc=8, is_remote_frame=True),
        Frame(timestamp=1.0, arbitration_id=0x100, data="00" * 8, dlc=8, is_fd=True),
        Frame(timestamp=1.0, arbitration_id=0x100, data="00" * 8, dlc=8, is_error_frame=True),
        Frame(timestamp=1.0, arbitration_id=0x100, data="00" * 8, dlc=8, is_rx=False),
        Frame(timestamp=1.0, arbitration_id=0x100, data="00" * 4, dlc=4),
        Frame(timestamp=1.0, arbitration_id=0x100, data="ab" * 8, dlc=8),
        Frame(timestamp=1.0, arbitration_id=0x100, data="cd" * 8, dlc=8),
    ]
    save_frames(evidence, frames)
    artifact = generate_plan(
        evidence,
        example_profile(
            targets=[{"arbitration_id": 0x100, "is_extended_id": False, "allowed_lengths": [8]}],
            strategies=["replay"],
        ),
    )
    assert artifact.plan.templates[0].source_sequence == 6
    assert artifact.plan.cases[0].frame.data == "ab" * 8
    assert artifact.plan.source.record_count == 7


def test_target_identifier_format_is_not_inferred(recording):
    directory, _ = recording
    with pytest.raises(ValueError, match="extended:0x100"):
        generate_plan(
            directory / "evidence.jsonl",
            example_profile(
                targets=[
                    {
                        "arbitration_id": 0x100,
                        "is_extended_id": True,
                        "allowed_lengths": [8],
                    }
                ],
            ),
        )


def test_no_applicable_cases_fails_instead_of_empty_success(tmp_path):
    evidence = tmp_path / "empty_payload.jsonl"
    save_frames(evidence, [Frame(timestamp=1.0, arbitration_id=0x100, data="", dlc=0)])
    with pytest.raises(ValueError, match="no applicable cases"):
        generate_plan(
            evidence,
            example_profile(
                targets=[
                    {
                        "arbitration_id": 0x100,
                        "is_extended_id": False,
                        "allowed_lengths": [0],
                    }
                ],
                strategies=["bit_flip", "length_boundary"],
            ),
        )


def test_planner_validates_the_entire_input_after_templates_are_found(recording):
    directory, _ = recording
    path = directory / "evidence.jsonl"
    with path.open("ab") as handle:
        handle.write(b'{"truncated":')
    with pytest.raises(ValueError, match="line 13"):
        generate_plan(path, example_profile())


def test_rehashed_case_tampering_still_fails_policy_regeneration(recording, tmp_path):
    directory, _ = recording
    artifact = generate_plan(directory / "evidence.jsonl", example_profile())
    document = artifact.model_dump(mode="json")
    document["plan"]["cases"][0]["frame"]["arbitration_id"] = 0x321
    changed = PlanArtifact.model_validate(document)
    document["plan_sha256"] = plan_hash(changed.plan)
    path = tmp_path / "changed.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    with pytest.raises(ValueError, match="deterministic"):
        load_plan(path)


def test_evidence_hash_is_computed_from_the_same_bytes_as_records(recording):
    directory, _ = recording
    path = directory / "evidence.jsonl"
    original = scan_evidence(path)
    path.write_bytes(path.read_bytes().replace(b"\n", b"\r\n"))
    crlf = scan_evidence(path)
    assert original.records == crlf.records == 12
    assert original.mode == crlf.mode == "simulation"
    assert original.sha256 != crlf.sha256
