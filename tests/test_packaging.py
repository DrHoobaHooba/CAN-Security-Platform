import runpy
import tomllib
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


@pytest.mark.parametrize(
    "names,expected_count",
    [
        ([], 0),
        (["can_security_platform-999.0.0-py3-none-any.whl"], 0),
        (
            [
                "can_security_platform-{version}-py3-none-any.whl",
                "can_security_platform-{version}-1-py3-none-any.whl",
            ],
            2,
        ),
    ],
)
def test_wheel_verifier_rejects_missing_stale_or_ambiguous_builds_before_installation(
    tmp_path, names, expected_count
):
    with (ROOT / "pyproject.toml").open("rb") as handle:
        version = tomllib.load(handle)["project"]["version"]
    for name in names:
        (tmp_path / name.format(version=version)).write_bytes(b"not an installable wheel")
    verifier = runpy.run_path(str(ROOT / ".github" / "scripts" / "verify_wheel.py"))
    with pytest.raises(RuntimeError, match=f"found {expected_count}"):
        verifier["verify"](tmp_path)
