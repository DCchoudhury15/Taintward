"""Looks for known security problems in the pinned Python packages.

    python -m pip install pip-audit
    python scripts/audit_pins.py

Reads the exact versions from constraints.txt, constraints-adapters.txt and
the lock files of the Docker images. Fails when a newer release fixes a
problem. A problem that no release fixes yet is only printed, because there is
nothing to update to.
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FILES = [
    "constraints.txt",
    "constraints-adapters.txt",
    "deploy/requirements/runtime.txt",
    "deploy/requirements/gateway.txt",
]
_PIN = re.compile(r"^([A-Za-z0-9][\w.-]*)==([^\s;\\]+)")


def pins(path: Path) -> list[str]:
    """The "name==version" lines, without hashes and markers."""
    found = (_PIN.match(line) for line in path.read_text().splitlines())
    return [m.group(0) for m in found if m]


def problems(lines: list[str]) -> list[dict]:
    """What pip-audit knows about these packages."""
    with tempfile.TemporaryDirectory() as tmp:
        req = Path(tmp) / "requirements.txt"
        req.write_text("\n".join(lines) + "\n")
        run = subprocess.run(
            [sys.executable, "-m", "pip_audit", "-r", str(req), "--no-deps", "--disable-pip",
             "--progress-spinner", "off", "-f", "json"],
            capture_output=True, text=True)
    # 0: nothing found, 1: something found. Anything else has no JSON.
    if run.returncode not in (0, 1) or not run.stdout.strip():
        sys.exit(f"pip-audit failed:\n{run.stderr}")
    return [p for p in json.loads(run.stdout)["dependencies"] if p.get("vulns")]


def main() -> int:
    to_update = False
    for name in FILES:
        lines = pins(ROOT / name)
        found = problems(lines)
        print(f"{name}: {len(lines)} packages, {len(found)} with known problems")
        for p in found:
            fixed = sorted({v for x in p["vulns"] for v in x["fix_versions"]})
            ids = sorted({x["id"] for x in p["vulns"]})
            print(f"  {p['name']} {p['version']}: {', '.join(ids[:4])}"
                  + (f" and {len(ids) - 4} more" if len(ids) > 4 else ""))
            print(f"    fixed in {', '.join(fixed)}" if fixed else "    no fixed release yet")
            to_update = to_update or bool(fixed)
    return 1 if to_update else 0


if __name__ == "__main__":
    sys.exit(main())
