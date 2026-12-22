import argparse
import json
import os
import subprocess
import tempfile
import textwrap
import tomllib
import venv
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def run(arguments: list[str], cwd: Path, environment: dict[str, str]) -> None:
    print(f"Running: {subprocess.list2cmdline(arguments)}", flush=True)
    subprocess.run(arguments, cwd=cwd, env=environment, check=True, timeout=180)


def only_result(root: Path, filename: str) -> Path:
    results = list(root.glob(f"*/{filename}"))
    if len(results) != 1:
        raise RuntimeError(f"expected exactly one {filename} under {root}, found {len(results)}")
    return results[0]


def verify(wheel_directory: Path) -> None:
    with (ROOT / "pyproject.toml").open("rb") as handle:
        version = tomllib.load(handle)["project"]["version"]
    wheels = list(wheel_directory.glob(f"can_security_platform-{version}-*.whl"))
    if len(wheels) != 1:
        raise RuntimeError(f"expected one wheel for version {version}, found {len(wheels)}")
    wheel = wheels[0].resolve()
    environment = dict(os.environ)
    for key in ("PYTHONPATH", "PYTHONHOME"):
        environment.pop(key, None)
    environment["PYTHONNOUSERSITE"] = "1"
    environment["PIP_DISABLE_PIP_VERSION_CHECK"] = "1"
    with tempfile.TemporaryDirectory(prefix="can-security-wheel-") as temporary:
        working = Path(temporary)
        prefix = working / "venv"
        venv.EnvBuilder(with_pip=True).create(prefix)
        binaries = prefix / ("Scripts" if os.name == "nt" else "bin")
        python = str(binaries / ("python.exe" if os.name == "nt" else "python"))
        cli = str(binaries / ("can-base-sec.exe" if os.name == "nt" else "can-base-sec"))
        run([python, "-m", "pip", "install", str(wheel)], working, environment)
        run([python, "-m", "pip", "check"], working, environment)
        run(
            [
                python,
                "-I",
                "-c",
                textwrap.dedent("""\
                    import importlib.metadata
                    import sys
                    from pathlib import Path
                    import can_security_platform

                    module = Path(can_security_platform.__file__).resolve()
                    if Path(sys.prefix).resolve() not in module.parents:
                        raise SystemExit(f"import outside the clean environment: {module}")
                    if importlib.metadata.version("can-security-platform") != sys.argv[1]:
                        raise SystemExit("installed wheel version differs from pyproject.toml")
                    if can_security_platform.__version__ != sys.argv[1]:
                        raise SystemExit("module version differs from package metadata")
                    print(f"Verified installed wheel: {module}")
                """),
                version,
            ],
            working,
            environment,
        )
        run([cli, "--version"], working, environment)
        run([python, "-I", "-m", "can_security_platform", "--version"], working, environment)
        captures = working / "captures"
        run(
            [
                cli,
                "observe",
                "--mode",
                "simulation",
                "--config",
                str(ROOT / "config" / "simulation.yaml"),
                "--output",
                str(captures),
            ],
            working,
            environment,
        )
        summary = only_result(captures, "summary.json")
        document: object = json.loads(summary.read_text(encoding="utf-8"))
        if not isinstance(document, dict) or document.get("status") != "completed":
            raise RuntimeError("installed wheel did not complete its simulated capture")
        traffic = document.get("traffic")
        if not isinstance(traffic, dict) or traffic.get("total_frames") != 1000:
            raise RuntimeError(
                "installed wheel did not capture the expected 1,000 simulated frames"
            )
        evidence = summary.parent / "evidence.jsonl"
        run(
            [cli, "validate-artifacts", "--artifact-dir", str(summary.parent)],
            working,
            environment,
        )
        checks = working / "baseline-checks"
        run(
            [
                cli,
                "check-baseline",
                "--input",
                str(evidence),
                "--profile",
                str(ROOT / "config" / "baseline.example.yaml"),
                "--output",
                str(checks),
            ],
            working,
            environment,
        )
        checked = only_result(checks, "baseline.json")
        run(
            [
                cli,
                "validate-artifacts",
                "--artifact-dir",
                str(checked.parent),
                "--evidence",
                str(evidence),
            ],
            working,
            environment,
        )
        plans = working / "plans"
        run(
            [
                cli,
                "plan",
                "--input",
                str(evidence),
                "--profile",
                str(ROOT / "config" / "planning.example.yaml"),
                "--output",
                str(plans),
            ],
            working,
            environment,
        )
        plan = only_result(plans, "plan.json")
        run(
            [
                cli,
                "validate-artifacts",
                "--artifact-dir",
                str(plan.parent),
                "--evidence",
                str(evidence),
            ],
            working,
            environment,
        )
    print("Wheel verified: isolated import, CLI, simulation, baseline checks and planning.")


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Verify the built wheel without source-tree imports."
    )
    parser.add_argument("--wheel-dir", type=Path, default=ROOT / "dist")
    verify(parser.parse_args().wheel_dir)


if __name__ == "__main__":
    main()
