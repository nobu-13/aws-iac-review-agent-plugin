"""``python3 -m iacreview.chain validate`` (Phase 2 M2 WP3: TC-06-08..TC-06-11, TC-07-05).

Source: docs/v2/phase2/m2/wp0/m2-schemas.md §3-1, m2-acceptance-test-matrix.md (rev3), wp0-revision-3.md.
The CLI is a thin wrapper: the library decides, the CLI writes. Most tests call ``cli.main`` in-process
with a replaced ``validator.validate`` (hand-made results); the separate-process tests use the replay
chains. ``test_tc_07_05_cli_runs_give_the_anchor_digests`` compares with the reviewed anchors and so
needs the pinned profile tools, as TC-07-01 does.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List, Tuple

import pytest

import chain_results as cr
import chain_synth as cs
from iacreview import exitcodes
from iacreview.chain import cli, summary, validator
from iacreview.chain import status as st
from iacreview.chain import manifest as mf
from iacreview.remediation import rschema

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / "tests" / "fixtures" / "chain_replay"
SCENARIOS = ("sc01", "sc02") + cs.GATE_SCENARIOS
#: Scenario statuses that do not depend on the profile tools (BROKEN and INCOMPLETE rank above the
#: NOT_PROVEN a missing tool gives; gate-not-proven is NOT_PROVEN either way).
TOOL_INDEPENDENT = {"sc01": st.INCOMPLETE, "sc02": st.INCOMPLETE, "gate-not-proven": st.NOT_PROVEN, "gate-broken": st.BROKEN}
INTERNAL = "error: internal error ({0}) in python3 -m iacreview.chain validate; no result was written\n"
CANARY = "CANARY-wp3-cli-71d2"


def _main(argv: List[str], capsys: pytest.CaptureFixture) -> Tuple[int, str, str]:
    code = cli.main(argv)
    out = capsys.readouterr()
    return code, out.out, out.err


def _serve(monkeypatch: pytest.MonkeyPatch, result: Dict[str, Any]) -> None:
    monkeypatch.setattr(validator, "validate", lambda manifest, repo: result)


@pytest.fixture(scope="module")
def chains(tmp_path_factory: pytest.TempPathFactory) -> Dict[str, Tuple[Path, Path]]:
    out = {}
    for name in SCENARIOS:
        tmp = tmp_path_factory.mktemp("cli-" + name)
        c = cs.fixture_chain(tmp, name) if name.startswith("sc") else cs.fixture_gate_chain(tmp, name)
        out[name] = (c.path, c.setup.repo)
    return out


def _run_module(args: List[str], env_extra: Dict[str, str] = {}) -> subprocess.CompletedProcess:  # noqa: B006
    env = dict(os.environ, PYTHONPATH=str(ROOT), PYTHONDONTWRITEBYTECODE="1", **env_extra)
    return subprocess.run([sys.executable, "-m", "iacreview.chain", *args], cwd=str(ROOT), env=env,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=600, check=False)


# ============================================================================== TC-06-08 exit codes


@pytest.mark.parametrize("status,code", [(st.COMPLETE, 0), (st.NOT_PROVEN, 31), (st.INCOMPLETE, 32), (st.BROKEN, 33)])
def test_tc_06_08_each_chain_status_has_its_exit_code(status: str, code: int, monkeypatch: pytest.MonkeyPatch,
                                                      capsys: pytest.CaptureFixture) -> None:
    result = cr.for_status(status)
    _serve(monkeypatch, result)
    got, out, err = _main(["validate", "chain-manifest.json"], capsys)
    assert got == code == validator.exit_code(result) == st.exit_code_for(status)
    assert json.loads(out) == result and err == ""


def test_tc_06_08_real_chains_exit_as_the_library_decides(chains: Dict[str, Tuple[Path, Path]]) -> None:
    for name, (manifest, repo) in sorted(chains.items()):
        proc = _run_module(["validate", str(manifest), "--repo", str(repo)])
        library = validator.validate(manifest, repo)
        assert proc.returncode == validator.exit_code(library), name
        printed = json.loads(proc.stdout.decode("ascii"))
        assert printed["payload"] == library["payload"] and proc.stderr == b"", name
        if name in TOOL_INDEPENDENT:
            assert printed["payload"]["chain_status"] == TOOL_INDEPENDENT[name], name


# ============================================================================== TC-06-09 input errors


@pytest.mark.parametrize("argv", [[], ["bogus"], ["validate"], ["validate", "a", "b"], ["validate", "--unknown", "m"],
                                  ["validate", "m", "--repo"], ["--summary"]])
def test_tc_06_09_an_argument_error_exits_34_with_no_output(argv: List[str], capsys: pytest.CaptureFixture) -> None:
    code, out, err = _main(argv, capsys)
    assert code == st.EXIT_INPUT_INVALID == 34
    assert out == "" and "Traceback" not in err and err.startswith("usage: python3 -m iacreview.chain")


@pytest.mark.parametrize("argv", [["validate", "--token=" + CANARY], ["validate", "m", "--" + CANARY], [CANARY],
                                  ["validate", "m", "extra-" + CANARY]])
def test_tc_06_09_an_argument_error_never_echoes_the_arguments(argv: List[str], capsys: pytest.CaptureFixture) -> None:
    code, out, err = _main(argv, capsys)
    assert code == 34 and out == "" and CANARY not in err


def test_tc_06_09_the_module_entry_point_exits_34_without_a_command() -> None:
    proc = _run_module([])
    assert proc.returncode == 34 and proc.stdout == b"" and b"Traceback" not in proc.stderr


def test_tc_06_09_an_unusable_manifest_exits_34_with_its_result(tmp_path: Path, capsys: pytest.CaptureFixture) -> None:
    oversize = tmp_path / "big.json"
    oversize.write_bytes(b" " * (mf.MAX_MANIFEST_BYTES + 1))
    invalid = tmp_path / "invalid.json"
    invalid.write_text("{not json", encoding="utf-8")
    schema = tmp_path / "schema.json"
    schema.write_text("{}", encoding="utf-8")
    cases = {str(tmp_path / "absent.json"): "manifest_unreadable", str(oversize): "manifest_unreadable",
             str(invalid): "manifest_invalid", str(schema): "manifest_invalid"}
    for path, reason in cases.items():
        code, out, err = _main(["validate", path, "--repo", str(tmp_path)], capsys)
        result = json.loads(out)
        assert code == 34 and result["payload"]["manifest_codes"] == [reason], path
        assert result["payload"]["chain_status"] == st.BROKEN and result["payload"]["links"] == []
        assert err == "" and str(tmp_path) not in out


# ============================================================================== TC-06-10 internal errors


class _Odd(Exception):
    pass


_Odd.__name__ = "\x1b[31m" + CANARY  # a class name that is not an identifier is never printed


@pytest.mark.parametrize("where", ["validate", "exit_code", "render"])
def test_tc_06_10_an_internal_error_exits_32_with_no_result(where: str, monkeypatch: pytest.MonkeyPatch,
                                                            capsys: pytest.CaptureFixture) -> None:
    def boom(*_: Any, **__: Any) -> Any:
        raise RuntimeError("{0} /Users/{0}/secret token={0}".format(CANARY))

    _serve(monkeypatch, cr.for_status(st.COMPLETE))
    target = summary if where == "render" else validator
    monkeypatch.setattr(target, where, boom)
    code, out, err = _main(["validate", "/Users/" + CANARY + "/m.json", "--summary"], capsys)
    assert code == 32 == st.EXIT_CODES[st.INCOMPLETE]
    assert out == ""  # all or nothing: the result is not written when the Summary fails either
    assert err == INTERNAL.format("RuntimeError") and CANARY not in err and "Traceback" not in err


def test_tc_06_10_a_class_name_that_is_not_an_identifier_is_not_printed(monkeypatch: pytest.MonkeyPatch,
                                                                       capsys: pytest.CaptureFixture) -> None:
    def boom(*_: Any) -> Any:
        raise _Odd(CANARY)

    monkeypatch.setattr(validator, "validate", boom)
    code, out, err = _main(["validate", "m.json"], capsys)
    assert code == 32 and out == "" and err == INTERNAL.format("Exception") and CANARY not in err and "\x1b" not in err


def test_tc_06_10_an_internal_error_is_told_apart_from_missing_evidence(monkeypatch: pytest.MonkeyPatch,
                                                                        capsys: pytest.CaptureFixture) -> None:
    incomplete = cr.for_status(st.INCOMPLETE)
    _serve(monkeypatch, incomplete)
    code, out, _ = _main(["validate", "m.json"], capsys)
    assert code == 32 and json.loads(out) == incomplete  # missing evidence: exit 32 with a result
    monkeypatch.setattr(validator, "validate", lambda *_: (_ for _ in ()).throw(OSError("x")))
    code, out, err = _main(["validate", "m.json"], capsys)
    assert code == 32 and out == "" and err == INTERNAL.format("OSError")  # internal error: exit 32, no result


# ============================================================================== TC-06-11 streams


def test_tc_06_11_stdout_is_the_result_and_stderr_the_summary(monkeypatch: pytest.MonkeyPatch,
                                                               capsys: pytest.CaptureFixture) -> None:
    result = cr.for_status(st.NOT_PROVEN)
    _serve(monkeypatch, result)
    code, out, err = _main(["validate", "m.json"], capsys)
    assert code == 31 and json.loads(out) == result and err == ""
    assert out == json.dumps(result, sort_keys=True, ensure_ascii=True, indent=2) + "\n"
    code, out_s, err_s = _main(["validate", "m.json", "--summary"], capsys)
    assert code == 31 and out_s == out and err_s == summary.render(result)


def test_tc_06_11_the_cli_exit_codes_are_the_reserved_set() -> None:
    mine = set(st.EXIT_CODES.values()) | {st.EXIT_INPUT_INVALID, cli.EXIT_INTERNAL_ERROR}
    assert mine == {0, 31, 32, 33, 34} and cli.EXIT_INPUT_INVALID == 34 and cli.EXIT_INTERNAL_ERROR == 32
    others = set(exitcodes.EXIT_CODES.values()) | set(rschema.DECISION_EXIT_CODES.values())
    assert mine & others == {0}


# ============================================================================== TC-07-05 CLI replay


def _payload_digest(proc: subprocess.CompletedProcess) -> str:
    return str(json.loads(proc.stdout.decode("ascii"))["metadata"]["payload_sha256"])


def test_tc_07_05_separate_cli_runs_reproduce_the_library_payload(chains: Dict[str, Tuple[Path, Path]]) -> None:
    for name, (manifest, repo) in sorted(chains.items()):
        want = validator.validate(manifest, repo)["metadata"]["payload_sha256"]
        runs = [_payload_digest(_run_module(["validate", str(manifest), "--repo", str(repo)], {"PYTHONHASHSEED": "random"}))
                for _ in range(2)]
        assert set(runs) == {want}, name


def _anchors() -> Dict[str, Dict[str, str]]:
    doc = json.loads((FIXTURES / "expected.json").read_text(encoding="utf-8"))
    gate = json.loads((FIXTURES / "expected-gate.json").read_text(encoding="utf-8"))
    assert doc["validator_source_sha256"] == gate["validator_source_sha256"] == validator.validator_source_sha256(), (
        "iacreview/chain changed: the expected digests need a Human-reviewed update")
    return {**doc["scenarios"], **gate["scenarios"]}


def test_tc_07_05_cli_runs_give_the_anchor_digests(chains: Dict[str, Tuple[Path, Path]]) -> None:
    anchors = _anchors()
    for name, (manifest, repo) in sorted(chains.items()):
        proc = _run_module(["validate", str(manifest), "--repo", str(repo)], {"PYTHONHASHSEED": "random"})
        result = json.loads(proc.stdout.decode("ascii"))
        assert result["payload"]["chain_status"] == anchors[name]["chain_status"], name
        assert result["payload"]["manifest_sha256"] == anchors[name]["manifest_sha256"], name
        assert result["metadata"]["payload_sha256"] == anchors[name]["payload_sha256"], name
        assert proc.returncode == st.exit_code_for(anchors[name]["chain_status"]), name
