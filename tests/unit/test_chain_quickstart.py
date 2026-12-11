"""The chain Quickstart runs in a clean copy (Phase 2 M2 WP3: TC-07-07).

Source: docs/v2/phase2/m2/wp3/chain-quickstart.md. The copy holds only the files git would commit (tracked,
plus untracked files that are not ignored), so ``.agents/``, ``.kiro/`` and every ignored file are absent.
The four ``<!-- quickstart:run -->`` blocks of the Quickstart run in order in one POSIX shell, with
``python3`` resolving to the interpreter of this test run.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Dict, List

from iacreview.chain import status as st

ROOT = Path(__file__).resolve().parents[2]
QUICKSTART = ROOT / "docs" / "v2" / "phase2" / "m2" / "wp3" / "chain-quickstart.md"
#: Chains whose status does not depend on the profile tools (see test_chain_cli.TOOL_INDEPENDENT).
TOOL_INDEPENDENT = {"gate-not-proven": 31, "sc01": 32, "gate-broken": 33}
#: Prefixes of the variables that make a child process measure coverage (pytest-cov's ``COV_CORE_*`` and
#: coverage.py's ``COVERAGE_*``, see tests/conftest.py). The Quickstart runs a *second copy* of the plugin; a
#: child that measured it would add that copy's files to the parent's report as unexecuted code (WP3: the
#: coverage gate fell to 64% where child-process measurement is active).
COVERAGE_PREFIXES = ("COV_CORE_", "COVERAGE_")


def quickstart_env(base: Dict[str, str], bindir: Path, tmp: Path) -> Dict[str, str]:
    """The environment of the Quickstart shell: ``python3`` first on PATH, no PYTHONPATH, no coverage variables."""
    env = {k: v for k, v in base.items() if not k.startswith(COVERAGE_PREFIXES) and k != "PYTHONPATH"}
    env.update(PATH=str(bindir) + os.pathsep + base.get("PATH", ""), PYTHONDONTWRITEBYTECODE="1", TMPDIR=str(tmp))
    return env


def test_tc_07_07_the_quickstart_copy_is_never_measured_as_plugin_code(tmp_path: Path) -> None:
    import importlib.util

    spec = importlib.util.spec_from_file_location("chain_quickstart_conftest", ROOT / "tests" / "conftest.py")
    assert spec is not None and spec.loader is not None
    conftest = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(conftest)
    base = {name: "x" for name in conftest.COVERAGE_ENVIRONMENT_VARIABLES}
    base.update(COVERAGE_PROCESS_CONFIG="x", COV_CORE_ANYTHING="x", PYTHONPATH="x", PATH="/usr/bin", HOME="/h")
    env = quickstart_env(base, tmp_path / "bin", tmp_path)
    assert not [k for k in env if k.startswith(COVERAGE_PREFIXES)] and "PYTHONPATH" not in env
    assert env["HOME"] == "/h" and env["PATH"].startswith(str(tmp_path / "bin") + os.pathsep)
    assert set(conftest.COVERAGE_ENVIRONMENT_VARIABLES) and all(n.startswith(COVERAGE_PREFIXES) for n in conftest.COVERAGE_ENVIRONMENT_VARIABLES)


def run_blocks(text: str) -> List[str]:
    blocks = re.findall(r"<!-- quickstart:run -->\n```sh\n(.*?)```", text, flags=re.DOTALL)
    return blocks


def _public_files() -> List[str]:
    out = subprocess.run(["git", "-C", str(ROOT), "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True, timeout=120).stdout
    return [p for p in out.decode("utf-8").split("\0") if p]


def _clean_copy(dest: Path) -> None:
    for rel in _public_files():
        src = ROOT / rel
        if src.is_symlink() or not src.is_file():
            continue
        target = dest / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(str(src), str(target))


def test_tc_07_07_the_quickstart_runs_in_a_clean_copy(tmp_path: Path) -> None:
    text = QUICKSTART.read_text(encoding="utf-8")
    blocks = run_blocks(text)
    assert len(blocks) == 4
    copy = tmp_path / "plugin"
    _clean_copy(copy)
    assert not (copy / ".agents").exists() and not (copy / ".kiro").exists()
    assert (copy / "iacreview" / "chain" / "cli.py").is_file()
    bindir = tmp_path / "bin"
    bindir.mkdir()
    wrapper = bindir / "python3"  # a wrapper, not a symlink: a virtual environment is found from the invoked path
    wrapper.write_text("#!/bin/sh\nexec \"{0}\" \"$@\"\n".format(sys.executable), encoding="utf-8")
    wrapper.chmod(0o755)
    env = quickstart_env(dict(os.environ), bindir, tmp_path)
    script = "set -u\n" + "".join(blocks) + 'echo "DEMO=$DEMO"\n'
    proc = subprocess.run(["/bin/sh", "-c", script], cwd=str(copy), env=env, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, timeout=1200, check=False)
    out = proc.stdout.decode("utf-8", "replace")
    assert proc.returncode == 0, out + proc.stderr.decode("utf-8", "replace")[-2000:]
    exits: Dict[str, int] = {m.group(1): int(m.group(2)) for m in re.finditer(r"^(\S+) exit (\d+)$", out, flags=re.MULTILINE)}
    assert set(exits) == {"gate-complete", "gate-not-proven", "sc01", "gate-broken"}
    for name, code in TOOL_INDEPENDENT.items():
        assert exits[name] == code, (name, exits)
    demo = Path(re.search(r"^DEMO=(.+)$", out, flags=re.MULTILINE).group(1))  # type: ignore[union-attr]
    for name, code in exits.items():
        result = json.loads((demo / (name + ".result.json")).read_text(encoding="utf-8"))
        assert code == st.exit_code_for(result["payload"]["chain_status"]), name
        summary_text = (demo / (name + ".summary.txt")).read_text(encoding="utf-8")
        assert summary_text.startswith("Remediation evidence chain: " + result["payload"]["chain_status"] + "\n"), name
        assert re.search(r"^{0} {1} [0-9a-f]{{64}} (matches|differs from) the reviewed anchor$".format(
            re.escape(name), result["payload"]["chain_status"]), out, flags=re.MULTILINE), name
    assert re.search(r"^Python 3\.\d+", out, flags=re.MULTILINE) and "git version" in out
