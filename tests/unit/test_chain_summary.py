"""The human Summary of a chain result (Phase 2 M2 WP3: TC-10-10, TC-10-12..TC-10-15, TC-07-06).

Source: docs/v2/phase2/m2/wp0/m2-schemas.md §2-6, m2-acceptance-test-matrix.md (rev3), wp0-revision-3.md.
Most inputs are hand-made results (``chain_results``), so these tests run without git or the profile tools.
Only ``test_tc_10_10_the_complete_anchor_chain_restates_the_fixed_text`` builds a real chain.
"""

from __future__ import annotations

import copy
import inspect
import os
import re
from pathlib import Path
from typing import Any, Callable, Dict, List, Tuple

import pytest

import chain_results as cr
import chain_synth as cs
from iacreview.chain import cli, summary, validator
from iacreview.chain import status as st

ROOT = Path(__file__).resolve().parents[2]
COMPLETE_TEXT = """\
Remediation evidence chain: COMPLETE
Evidence chain verified (references agree). Approval authority, rule enforcement and merge readiness are not shown.
Links:
  subject      LINKED
  contract     LINKED
  review       LINKED
  verification LINKED
  gate         LINKED
    account_separation  LINKED
    integrity           LINKED
    revision_binding    LINKED
    staleness           LINKED
  github       LINKED
Gate observation: approval_authority NOT_PROVEN (constant; never decided by the chain)
Never claimed, whatever the status: approval_counted_by_rules, approver_permission, capture_authenticity, \
human_identity, issuer_pinning, merge_enforcement, runtime_behavior
Digests: manifest 111111111111, payload {payload}, validator source {source}
This Summary restates one validation run's result. It does not re-read the artifacts and does not show that they are authentic.
"""
#: Words that must not appear as a claim (TC-10-10). The fixed limit sentence and the not-claimed list name
#: them only to deny them, so both are removed before the search.
CLAIM_WORDS = re.compile(r"approved|ready|safe|enforced|merge", re.IGNORECASE)


def _without_denials(text: str) -> str:
    return text.replace(summary.LIMIT, "").replace(summary.NOT_CLAIMED_LINE, "")


def _complete_text(result: Dict[str, Any]) -> str:
    return COMPLETE_TEXT.format(payload=result["metadata"]["payload_sha256"][:12],
                                source=result["payload"]["validator"]["source_sha256"][:12])


# ============================================================================== TC-10-10 COMPLETE


def test_tc_10_10_the_complete_summary_is_the_fixed_text() -> None:
    result = cr.for_status(st.COMPLETE)
    before = copy.deepcopy(result)
    text = summary.render(result)
    assert text == _complete_text(result)
    assert text.splitlines()[1] == summary.HEADLINES[st.COMPLETE]
    assert summary.HEADLINES[st.COMPLETE] == ("Evidence chain verified (references agree). Approval authority, rule "
                                              "enforcement and merge readiness are not shown.")  # m2-schemas.md §2-6
    assert CLAIM_WORDS.search(_without_denials(text)) is None
    assert result == before  # the Summary changes nothing, Phase 1's enforcement_status included
    assert "enforcement_status" not in Path(summary.__file__).read_text(encoding="utf-8")


def test_tc_10_10_the_complete_anchor_chain_restates_the_fixed_text(tmp_path: Path) -> None:
    """End to end on the gate-complete anchor chain (needs git and the pinned profile tools, as TC-10-07)."""
    g = cs.fixture_gate_chain(tmp_path, "gate-complete")
    result = validator.validate(g.path, g.setup.repo)
    assert result["payload"]["chain_status"] == st.COMPLETE
    text = summary.render(result)
    assert text.splitlines()[:2] == ["Remediation evidence chain: COMPLETE", summary.HEADLINES[st.COMPLETE]]
    assert CLAIM_WORDS.search(_without_denials(text)) is None
    assert summary.NOT_CLAIMED_LINE in text.splitlines() and text.endswith(summary.SCOPE_NOTE + "\n")


# ============================================================================== TC-10-12 other statuses

#: Every line a Summary may contain (the closed grammar).
_LINE_FORMS = (
    re.compile(r"^Remediation evidence chain: (COMPLETE|NOT_PROVEN|INCOMPLETE|BROKEN)$"),
    re.compile(r"^Links:$|^Reasons:$"),
    re.compile(r"^  (subject|contract|review|verification|gate|github) +(LINKED|BROKEN|INCOMPLETE|NOT_PROVEN|NOT_PRESENT)$"),
    re.compile(r"^    (account_separation|integrity|revision_binding|staleness) +(LINKED|BROKEN|INCOMPLETE|NOT_PROVEN)$"),
    re.compile(r"^Digests: manifest ([0-9a-f]{12}|-), payload [0-9a-f]{12}, validator source [0-9a-f]{12}$"),
)
_FIXED_LINES = set(summary.HEADLINES.values()) | {summary.MANIFEST_HEADLINE, summary.NOT_CLAIMED_LINE, summary.SCOPE_NOTE,
                                                  summary.OTHER_SOURCE_NOTE,
                                                  "Gate observation: approval_authority NOT_PROVEN (constant; never decided by the chain)"}
_REASON_LINES = {summary._reason_line(where, code) for code, entry in st.REASONS.items() for where in entry.links}


def _grammar_problems(text: str) -> List[str]:
    return [line for line in text.splitlines()
            if line not in _FIXED_LINES and line not in _REASON_LINES and not any(f.match(line) for f in _LINE_FORMS)]


@pytest.mark.parametrize("status", [st.NOT_PROVEN, st.INCOMPLETE, st.BROKEN])
def test_tc_10_12_each_status_has_its_fixed_headline(status: str) -> None:
    result = cr.for_status(status)
    text = summary.render(result)
    lines = text.splitlines()
    assert lines[:2] == ["Remediation evidence chain: " + status, summary.HEADLINES[status]]
    assert summary.HEADLINES[status].endswith(summary.LIMIT)
    assert re.search(r"verified|safe|ready|approved", summary.HEADLINES[status], re.IGNORECASE) is None
    assert "Reasons:" in lines and summary.NOT_CLAIMED_LINE in lines and lines[-1] == summary.SCOPE_NOTE
    assert _grammar_problems(text) == []
    assert CLAIM_WORDS.search(_without_denials(text)) is None


def test_tc_10_12_an_unusable_manifest_has_its_own_headline() -> None:
    for code in ("manifest_invalid", "locator_outside_root", "manifest_unreadable"):
        text = summary.render(cr.manifest_failure(code))
        lines = text.splitlines()
        assert lines[:2] == ["Remediation evidence chain: BROKEN", summary.MANIFEST_HEADLINE]
        assert summary._reason_line("manifest", code) in lines and "Links:" not in lines
        assert summary.NOT_CLAIMED_LINE in lines and _grammar_problems(text) == []


def _result_with(code: str) -> Dict[str, Any]:
    entry = st.REASONS[code]
    if entry.links == ("manifest",):
        return cr.manifest_failure(code)
    return cr.make({entry.links[0]: [code]})


def test_tc_10_12_every_reason_code_is_restated_from_the_catalog() -> None:
    assert len(st.REASONS) == 54
    for code, entry in sorted(st.REASONS.items()):
        result = _result_with(code)
        assert summary.check_result(result).ok, code
        text = summary.render(result)
        where = "manifest" if entry.links == ("manifest",) else entry.links[0]
        line = "  - {0}: {1} [{2}] {3}. Not shown: {4}".format(where, code, entry.status, summary.REASON_PHRASES[entry.status],
                                                                entry.unproven)
        assert line in text.splitlines(), code
        assert entry.cause not in text, code  # the cause text (some carry development labels) is never shown
        assert _grammar_problems(text) == [], code


def test_tc_10_12_a_non_complete_summary_never_reads_as_a_pass() -> None:
    for status in (st.NOT_PROVEN, st.INCOMPLETE, st.BROKEN):
        text = summary.render(cr.for_status(status))
        assert summary.HEADLINES[st.COMPLETE] not in text
        assert re.search(r"\bCOMPLETE\b", text) is None
        # "verified" may appear only inside a catalog "Not shown" text, never in a line of the Summary itself
        assert not any("verified" in line for line in text.splitlines() if line not in _REASON_LINES)


# ============================================================================== TC-10-13 the trust boundary

_SCHEMA_EDITS: Tuple[Tuple[str, Callable[[Dict[str, Any]], None]], ...] = (
    ("not a mapping", lambda r: r.clear()),
    ("extra result key", lambda r: r.__setitem__("extra", 1)),
    ("result format", lambda r: r.__setitem__("result_format", "iacreview.chain.result/2")),
    ("payload key missing", lambda r: r["payload"].pop("not_claimed")),
    ("chain status vocabulary", lambda r: r["payload"].__setitem__("chain_status", "PASS")),
    ("manifest digest", lambda r: r["payload"].__setitem__("manifest_sha256", "abc")),
    ("validator version", lambda r: r["payload"]["validator"].__setitem__("version", "x")),
    ("validator digest", lambda r: r["payload"]["validator"].__setitem__("source_sha256", "A" * 64)),
    ("unknown link", lambda r: r["payload"]["links"][0].__setitem__("link", "approval")),
    ("link status vocabulary", lambda r: r["payload"]["links"][0].__setitem__("status", "OK")),
    ("unknown code", lambda r: r["payload"]["links"][0].__setitem__("codes", ["approved_by_human"])),
    ("unsorted codes", lambda r: r["payload"]["links"][0].__setitem__("codes", ["subject_mismatch", "base_not_ancestor_of_head"])),
    ("duplicate code", lambda r: r["payload"]["links"][0].__setitem__("codes", ["subject_mismatch", "subject_mismatch"])),
    ("extra link key", lambda r: r["payload"]["links"][0].__setitem__("summary", "approved")),
    ("non-scalar observation", lambda r: cr.link(r, "github")["observed"].__setitem__("capture_authenticity", ["x"])),
    ("aspects outside the gate", lambda r: r["payload"]["links"][0].__setitem__("gate_aspects", {})),
    ("aspect keys", lambda r: cr.link(r, "gate")["gate_aspects"].pop("staleness")),
    ("metadata digest", lambda r: r["metadata"].__setitem__("payload_sha256", "0")),
    ("metadata key missing", lambda r: r["metadata"].pop("diagnostics")),
    ("extra metadata key", lambda r: r["metadata"].__setitem__("approved_by", "someone")),
    ("manifest code of a link", lambda r: r["payload"].__setitem__("manifest_codes", ["subject_mismatch"])),
)


@pytest.mark.parametrize("name,edit", _SCHEMA_EDITS, ids=[n for n, _ in _SCHEMA_EDITS])
def test_tc_10_13_a_schema_violation_is_refused(name: str, edit: Callable[[Dict[str, Any]], None]) -> None:
    result = cr.for_status(st.COMPLETE)
    edit(result)
    check = summary.check_result(result)  # the schema is checked before the digest, so no reseal is needed
    assert check.schema and not check.consistency and not check.ok, name
    text = summary.render(result)
    assert text.splitlines()[0] == summary.REFUSAL and "schema integrity" in text
    assert summary.HEADLINES[st.COMPLETE] not in text and text.endswith(summary.SCOPE_NOTE + "\n")


_CONSISTENCY_EDITS: Tuple[Tuple[str, Callable[[Dict[str, Any]], None]], ...] = (
    ("a link status that its codes do not give", lambda r: cr.link(r, "gate").__setitem__("status", "LINKED")),
    ("a chain status that the links do not give", lambda r: r["payload"].__setitem__("chain_status", "COMPLETE")),
    ("merge_enforcement left out of not_claimed", lambda r: r["payload"]["not_claimed"].remove("merge_enforcement")),
    ("an extra not_claimed item", lambda r: r["payload"]["not_claimed"].append("nothing")),
    ("an authenticated approval authority", lambda r: cr.link(r, "gate")["observed"].__setitem__("approval_authority", "PROVEN")),
    ("an authenticated capture", lambda r: cr.link(r, "github")["observed"].__setitem__("capture_authenticity", "PROVEN")),
    ("an authenticated validator identity", lambda r: cr.link(r, "verification")["observed"].__setitem__("validator_identity", "OK")),
    ("gate codes that are not the aspect codes", lambda r: cr.link(r, "gate")["gate_aspects"]["account_separation"].update(status="LINKED", codes=[])),
    ("an aspect status its codes do not give", lambda r: cr.link(r, "gate")["gate_aspects"]["integrity"].__setitem__("status", "BROKEN")),
    ("links out of order", lambda r: r["payload"]["links"].reverse()),
    ("a link left out", lambda r: r["payload"]["links"].pop()),
    ("a required link not present", lambda r: cr.link(r, "subject").__setitem__("status", "NOT_PRESENT")),
    ("manifest codes next to links", lambda r: r["payload"].__setitem__("manifest_codes", ["manifest_invalid"])),
)


@pytest.mark.parametrize("name,edit", _CONSISTENCY_EDITS, ids=[n for n, _ in _CONSISTENCY_EDITS])
def test_tc_10_13_an_inconsistent_result_is_refused(name: str, edit: Callable[[Dict[str, Any]], None]) -> None:
    result = cr.for_status(st.NOT_PROVEN)
    edit(result)
    resealed = cr.reseal(result)  # the digest agrees, so only the edit is inconsistent
    check = summary.check_result(resealed)
    assert not check.schema and check.consistency, name
    text = summary.render(resealed)
    assert text.splitlines()[0] == summary.REFUSAL and "internal consistency" in text
    assert not any(h in text for h in summary.HEADLINES.values())


def test_tc_10_13_a_payload_that_does_not_match_its_digest_is_refused() -> None:
    result = cr.for_status(st.NOT_PROVEN)
    result["payload"]["chain_status"] = st.COMPLETE
    for e in result["payload"]["links"]:
        e["status"], e["codes"] = st.LINKED, []
        for v in e.get("gate_aspects", {}).values():
            v["status"], v["codes"] = st.LINKED, []
    check = summary.check_result(result)  # not resealed
    assert check.consistency == ("the payload digest does not match the payload",)


def test_tc_10_13_a_self_consistent_forgery_is_restated_not_detected() -> None:
    """The limit of the Summary, pinned: a COMPLETE document made by hand passes the check (it was never a
    validator run), and the Summary says that it restates a result without re-reading the evidence."""
    forged = cr.for_status(st.COMPLETE)  # no manifest, repository or artifact exists for it
    assert summary.check_result(forged).ok
    text = summary.render(forged)
    assert summary.HEADLINES[st.COMPLETE] in text and text.endswith(summary.SCOPE_NOTE + "\n")
    assert "does not re-read the artifacts" in summary.SCOPE_NOTE and "authentic" in summary.SCOPE_NOTE


def test_tc_10_13_another_validator_source_is_noted_without_changing_the_status() -> None:
    result = cr.for_status(st.NOT_PROVEN)
    same = summary.render(result)
    assert summary.OTHER_SOURCE_NOTE not in same
    result["payload"]["validator"]["source_sha256"] = "0" * 64
    other = summary.render(cr.reseal(result))
    assert summary.OTHER_SOURCE_NOTE in other.splitlines()
    assert other.splitlines()[:2] == same.splitlines()[:2]
    assert summary.OTHER_SOURCE_NOTE not in summary.render(cr.reseal(result), installed_source_sha256="0" * 64)


# ============================================================================== TC-10-14 nothing from the input

CANARY = "CANARY-wp3-3f9c"
_HOSTILE = (CANARY, "/Users/" + CANARY + "/secret.txt", "\x1b[31m" + CANARY + "\x1b[0m", CANARY + "\r\nCOMPLETE")


def test_tc_10_14_no_text_of_the_input_reaches_the_summary() -> None:
    placements: List[Callable[[Dict[str, Any], str], None]] = [
        lambda r, s: r["payload"]["links"][0].__setitem__("codes", [s]),
        lambda r, s: cr.link(r, "verification")["observed"].__setitem__("decision", s),
        lambda r, s: cr.link(r, "gate")["observed"].__setitem__("merge_decision", s),
        lambda r, s: r["payload"].__setitem__("chain_status", s),
        lambda r, s: r["payload"]["validator"].__setitem__("version", s),
        lambda r, s: r["metadata"].__setitem__("generated_at", s),
        lambda r, s: r["metadata"].__setitem__("diagnostics", [{"link": s, "code": s}]),
        lambda r, s: r.__setitem__(s, s),
    ]
    for place in placements:
        for hostile in _HOSTILE:
            for status in (st.COMPLETE, st.BROKEN):
                result = cr.for_status(status)
                place(result, hostile)
                for candidate in (result, cr.reseal(result)):
                    text = summary.render(candidate)
                    assert CANARY not in text and "\x1b" not in text and "\r" not in text
                    assert all(32 <= ord(ch) < 127 or ch == "\n" for ch in text)


# ============================================================================== TC-10-15 static checks


def test_tc_10_15_the_summary_and_the_cli_have_no_write_network_or_approval_path() -> None:
    for module in (summary, cli):
        source = Path(module.__file__).read_text(encoding="utf-8")
        for forbidden in ("subprocess", "socket", "urllib", "requests", "http.client", "--method", "gh ", "graphql",
                          "git push", "git commit", "git merge", "os.environ", "open(", "write_text", "write_bytes", "approve"):
            assert forbidden not in source, (module.__name__, forbidden)
    assert list(inspect.signature(summary.render).parameters) == ["result", "installed_source_sha256"]
    assert list(inspect.signature(summary.check_result).parameters) == ["result"]
    parser = cli.build_parser()
    commands = next(a for a in parser._actions if a.dest == "command")
    assert set(commands.choices) == {"validate"}
    validate = commands.choices["validate"]
    assert {a.dest for a in validate._actions} == {"help", "manifest", "repo", "summary"}


# ============================================================================== TC-07-06 determinism


def test_tc_07_06_the_summary_is_a_function_of_the_payload() -> None:
    for status in (st.COMPLETE, st.NOT_PROVEN, st.INCOMPLETE, st.BROKEN):
        result = cr.for_status(status)
        first = summary.render(result)
        assert summary.render(copy.deepcopy(result)) == first
        other = copy.deepcopy(result)
        other["metadata"].update(generated_at="2001-01-01T00:00:00Z", duration_ms=987654,
                                 diagnostics=[{"link": "verification", "code": "validator_identity_differs"}])
        assert summary.render(other) == first
        assert re.search(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}", first) is None
        assert re.search(r"\d+\.\d+", first) is None
        for forbidden in (str(Path.home()), str(ROOT), "/tmp", "/var/folders", " {0} ".format(os.getpid())):
            assert forbidden not in first
