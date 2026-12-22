import argparse
import sys
from pathlib import Path

import can
import yaml

from can_security_platform import __version__
from can_security_platform.analysis import compare_reports
from can_security_platform.baseline import load_baseline_profile, write_baseline
from can_security_platform.campaign import execute_campaign
from can_security_platform.campaign_models import Authorization, load_execution_profile
from can_security_platform.capture import analyze, observe
from can_security_platform.capture_import import ImportOptions, import_capture
from can_security_platform.config import load_config
from can_security_platform.models import Report
from can_security_platform.planning import load_plan, load_planning_profile, write_plan
from can_security_platform.reporting import write_json
from can_security_platform.validation import validate_artifacts


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Raw CAN observation, offline planning and authorized isolated-bench campaigns."
    )
    parser.add_argument("--version", action="version", version=__version__)
    commands = parser.add_subparsers(dest="command", required=True)
    inspect = commands.add_parser(
        "inspect-config", help="Validate profile without opening hardware"
    )
    inspect.add_argument("--config", type=Path, required=True)
    capture = commands.add_parser("observe", help="Bounded simulation or passive hardware capture")
    capture.add_argument("--config", type=Path, required=True)
    capture.add_argument("--mode", choices=["simulation", "hardware"], required=True)
    capture.add_argument("--output", type=Path, default=Path("reports"))
    capture.add_argument(
        "--acknowledge-hardware-risk",
        action="store_true",
        help="Attest authorized isolated bench use and independent listen-only verification",
    )
    capture.add_argument(
        "--confirm-external-listen-only",
        action="store_true",
        help="Attest SocketCAN controller was externally configured in listen-only mode",
    )
    offline = commands.add_parser("analyze", help="Analyze this tool's JSONL evidence offline")
    offline.add_argument("--input", type=Path, required=True)
    offline.add_argument("--output", type=Path, default=Path("reports"))
    imported = commands.add_parser(
        "import-capture", help="Normalize a strict ASC/TRC/candump text subset offline"
    )
    imported.add_argument("--input", type=Path, required=True)
    imported.add_argument("--format", choices=["asc", "trc", "candump"], required=True)
    imported.add_argument("--source-mode", choices=["simulation", "hardware"], required=True)
    imported.add_argument("--channel", help="One source channel; required for multi-channel files")
    imported.add_argument("--encoding", choices=["utf-8-sig", "cp1252"], default="utf-8-sig")
    imported.add_argument("--output", type=Path, default=Path("reports"))
    imported.add_argument("--max-source-bytes", type=int, default=64 * 1024 * 1024)
    imported.add_argument("--max-lines", type=int, default=1_000_000)
    imported.add_argument("--max-line-bytes", type=int, default=4096)
    imported.add_argument("--max-frames", type=int, default=1_000_000)
    imported.add_argument("--max-streams", type=int, default=4096)
    imported.add_argument("--max-channels", type=int, default=64)
    baseline = commands.add_parser(
        "check-baseline", help="Check JSONL evidence against an explicit offline baseline policy"
    )
    baseline.add_argument("--input", type=Path, required=True, help="Source JSONL evidence")
    baseline.add_argument("--profile", type=Path, required=True, help="Baseline policy YAML")
    baseline.add_argument("--output", type=Path, default=Path("reports"))
    compare = commands.add_parser("compare", help="Compare completed summaries offline")
    compare.add_argument("--baseline", type=Path, required=True)
    compare.add_argument("--candidate", type=Path, required=True)
    compare.add_argument("--output", type=Path, required=True, help="New comparison JSON file")
    compare.add_argument("--timing-tolerance", type=float, default=0.25)
    plan = commands.add_parser("plan", help="Generate a bounded offline plan; never transmit")
    plan.add_argument("--input", type=Path, required=True, help="Source JSONL evidence")
    plan.add_argument("--profile", type=Path, required=True, help="Explicit planning policy YAML")
    plan.add_argument("--output", type=Path, default=Path("reports"))
    preview = commands.add_parser(
        "preview-plan", help="Validate and print every planned case offline"
    )
    preview.add_argument("--plan", type=Path, required=True, help="plan.json file")
    validate = commands.add_parser(
        "validate-artifacts", help="Verify saved artifacts offline; not an authenticity check"
    )
    validate.add_argument("--artifact-dir", type=Path, required=True)
    validate.add_argument(
        "--evidence",
        type=Path,
        help="Explicit evidence: required for analysis/baseline, optional for plan provenance",
    )
    validate.add_argument("--output", type=Path, help="New validation result JSON file")
    validate.add_argument("--source", type=Path, help="Explicit original file for a capture import")
    execute = commands.add_parser(
        "execute", help="Execute a bounded plan; hardware requires explicit risk authorization"
    )
    execute.add_argument("--plan", type=Path, required=True)
    execute.add_argument("--profile", type=Path, required=True)
    execute.add_argument("--mode", choices=["simulation", "hardware"], required=True)
    execute.add_argument("--output", type=Path, default=Path("reports"))
    execute.add_argument("--authorize-active", action="store_true")
    execute.add_argument("--confirm-isolated-bench", action="store_true")
    execute.add_argument("--acknowledge-unqualified-hardware", action="store_true")
    execute.add_argument("--confirm-external-active", action="store_true")
    execute.add_argument("--approve-plan", help="Exact reviewed plan content SHA-256")
    return parser


def _read_report(path: Path) -> Report:
    return Report.model_validate_json(path.read_text(encoding="utf-8"))


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.command == "inspect-config":
            print(load_config(args.config).model_dump_json(indent=2))
            return 0
        if args.command == "check-baseline":
            directory, baseline_report = write_baseline(
                args.input, load_baseline_profile(args.profile), args.output
            )
            evaluation = baseline_report.evaluation
            print(f"Baseline report: {directory.resolve()}")
            print(
                f"Status: {baseline_report.status}; assessment: {evaluation.assessment}; "
                f"finding groups: {len(evaluation.findings)}; observations only"
            )
            return {"no_policy_deviations": 0, "policy_deviations": 4, "inconclusive": 5}[
                evaluation.assessment
            ]
        if args.command == "execute":
            directory, campaign = execute_campaign(
                load_plan(args.plan),
                load_execution_profile(args.profile),
                args.mode,
                args.output,
                authorization=Authorization(
                    authorize_active=args.authorize_active,
                    confirm_isolated_bench=args.confirm_isolated_bench,
                    acknowledge_unqualified_hardware=args.acknowledge_unqualified_hardware,
                    confirm_external_active=args.confirm_external_active,
                    approved_plan_sha256=args.approve_plan,
                ),
            )
            print(f"Campaign: {directory.resolve()}")
            print(
                f"Mode: {campaign.mode}; status: {campaign.status}; "
                f"driver-accepted: {campaign.accepted_frames}/{campaign.attempted_frames}; "
                f"uncertain: {campaign.uncertain_cases}; observations only"
            )
            for error in campaign.errors:
                print(error, file=sys.stderr)
            return {"completed": 0, "failed": 1, "aborted": 3, "cancelled": 130}[campaign.status]
        if args.command == "plan":
            directory, artifact = write_plan(
                args.input, load_planning_profile(args.profile), args.output
            )
            print(f"Plan: {directory.resolve()}")
            print(
                f"Offline only; cases: {len(artifact.plan.cases)}; "
                f"slot budget: {artifact.plan.planned_duration_ms} ms; "
                f"omitted strategies: {len(artifact.plan.omissions)}"
            )
            print(f"Content ID: {artifact.plan_sha256}")
            return 0
        if args.command == "preview-plan":
            print(load_plan(args.plan).model_dump_json(indent=2))
            return 0
        if args.command == "validate-artifacts":
            validation = validate_artifacts(
                args.artifact_dir, evidence=args.evidence, source=args.source
            )
            if args.output is not None:
                write_json(args.output, validation.model_dump(mode="json"))
            print(
                f"Artifacts: {'valid' if validation.valid else 'INVALID'}; "
                f"kind: {validation.kind}; execution status: {validation.execution_status}"
            )
            for check in validation.checks:
                print(f"{check.status}: {check.name}: {check.detail}")
            for limitation in validation.limitations:
                print(f"Limit: {limitation}")
            return 0 if validation.valid else 1
        if args.command == "compare":
            comparison = compare_reports(
                _read_report(args.baseline),
                _read_report(args.candidate),
                timing_tolerance=args.timing_tolerance,
            )
            write_json(args.output, comparison)
            print(f"Comparison: {args.output.resolve()}")
            return 0
        if args.command == "import-capture":
            directory, report = import_capture(
                args.input,
                ImportOptions(
                    format=args.format,
                    source_mode=args.source_mode,
                    channel=args.channel,
                    encoding=args.encoding,
                    max_source_bytes=args.max_source_bytes,
                    max_lines=args.max_lines,
                    max_line_bytes=args.max_line_bytes,
                    max_frames=args.max_frames,
                    max_streams=args.max_streams,
                    max_channels=args.max_channels,
                ),
                args.output,
            )
        elif args.command == "analyze":
            directory, report = analyze(args.input, args.output)
        else:
            directory, report = observe(
                load_config(args.config),
                args.mode,
                args.output,
                acknowledge_hardware_risk=args.acknowledge_hardware_risk,
                confirm_external_listen_only=args.confirm_external_listen_only,
            )
        print(f"Report: {directory.resolve()}")
        print(f"Status: {report.status}; frames: {report.traffic.total_frames}; observations only")
        for error in report.errors:
            print(error, file=sys.stderr)
        return {"completed": 0, "failed": 1, "cancelled": 130}[report.status]
    except (OSError, ValueError, yaml.YAMLError, can.CanError, NotImplementedError) as exc:
        print(f"Error: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("Cancelled.", file=sys.stderr)
        return 130
