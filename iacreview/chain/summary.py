"""Human Summary of one ``iacreview.chain.result/1`` document (Phase 2 M2 WP3).

Source: ``docs/v2/phase2/m2/wp0/m2-schemas.md`` §2-6 (the fixed COMPLETE wording) and §3 (Chain Result),
``docs/v2/phase2/m2/wp0/wp0-revision-3.md`` (the WP3 design). The Summary restates a result; it never
re-decides, never re-reads an artifact and never reads the environment.

What :func:`check_result` checks, and what it cannot:

* Schema integrity: the document has the closed shape of ``iacreview.chain.result/1`` and uses only the
  closed vocabularies (statuses, link names, reason codes, the validator version, 64-hex digests).
* Internal consistency: every status follows from its codes, the chain status follows from the link
  statuses, ``not_claimed`` and the observed constants are the fixed values, and
  ``metadata.payload_sha256`` is the digest of the payload. A validator run produces such a document.
* Evidence integrity: not checked. Only :func:`iacreview.chain.validate` re-reads the artifacts.
* Evidence authenticity: not checked and not shown by M2 (``capture_authenticity`` stays NOT_PROVEN).

A self-consistent forged document passes :func:`check_result`, because whoever forges it can compute every
digest in it. :func:`render` therefore only restates a result that the caller obtained from
:func:`iacreview.chain.validate` within its own trust boundary (the same process, or the stdout of a run it
started). It is not a verifier of result files.

Every line of the Summary is a fixed sentence, a vocabulary value or a hex digest prefix. No text of the
input document is copied, so no path, secret or terminal escape sequence can reach the output.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

from iacreview.chain import gate
from iacreview.chain import status as st
from iacreview.chain import validator
from iacreview.remediation import report as remediation_report

_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_RESULT_KEYS = frozenset(("result_format", "payload", "metadata"))
_PAYLOAD_KEYS = frozenset(("chain_status", "manifest_sha256", "manifest_codes", "validator", "links", "not_claimed"))
_LINK_KEYS = frozenset(("link", "status", "codes", "observed", "gate_aspects"))
_METADATA_KEYS = frozenset(("generated_at", "duration_ms", "payload_sha256", "diagnostics"))
_MANIFEST_CODES = frozenset(c for c, r in st.REASONS.items() if r.links == ("manifest",))
#: Observations whose value is a constant of the validator (never authenticated): link -> key -> value.
_OBSERVED_CONSTANTS: Mapping[str, Mapping[str, str]] = {
    "verification": {"validator_identity": st.NOT_PROVEN},
    "gate": {"approval_authority": st.NOT_PROVEN},
    "github": {"capture_authenticity": st.NOT_PROVEN},
}

#: The fixed limit sentence (m2-schemas.md §2-6). It ends every headline.
LIMIT = "Approval authority, rule enforcement and merge readiness are not shown."
#: Fixed headline per chain status (m2-schemas.md §2-6 for COMPLETE; wp0-revision-3.md for the others).
HEADLINES: Mapping[str, str] = {
    st.COMPLETE: "Evidence chain verified (references agree). " + LIMIT,
    st.NOT_PROVEN: "Evidence chain not proven: no contradiction was found, but a fact the chain needs is not shown. " + LIMIT,
    st.INCOMPLETE: "Evidence chain incomplete: required evidence is missing, unreadable or partial. "
                   "The chain was not fully checked. " + LIMIT,
    st.BROKEN: "Evidence chain broken: a check found a contradiction between referenced artifacts. " + LIMIT,
}
MANIFEST_HEADLINE = "Chain manifest unusable: no link was checked. " + LIMIT
#: Fixed phrase per reason status; the "Not shown" part is the catalog's ``unproven`` text.
REASON_PHRASES: Mapping[str, str] = {
    st.BROKEN: "contradiction found",
    st.INCOMPLETE: "evidence missing or partial",
    st.NOT_PROVEN: "fact not shown",
}
NOT_CLAIMED_LINE = "Never claimed, whatever the status: " + ", ".join(st.NOT_CLAIMED)
SCOPE_NOTE = ("This Summary restates one validation run's result. It does not re-read the artifacts "
              "and does not show that they are authentic.")
OTHER_SOURCE_NOTE = ("NOTE: this result names another chain validator source than the one installed here. "
                     "The status is restated as recorded; re-run the validation to compare.")
REFUSAL = "Remediation evidence chain: no statement about the chain is made."
_LAYER_TEXT = {"schema": "schema integrity", "consistency": "internal consistency"}


@dataclass(frozen=True)
class ResultCheck:
    """Problems found by :func:`check_result`, as fixed labels (never text from the document)."""

    schema: Tuple[str, ...] = ()
    consistency: Tuple[str, ...] = ()

    @property
    def ok(self) -> bool:
        return not self.schema and not self.consistency


def _is_sha(value: Any) -> bool:
    return isinstance(value, str) and _SHA256.match(value) is not None


def _codes_ok(codes: Any, allowed: Optional[frozenset] = None) -> bool:
    if not isinstance(codes, list) or not all(isinstance(c, str) and c in st.REASONS for c in codes):
        return False
    return codes == sorted(set(codes)) and (allowed is None or set(codes) <= allowed)


def _link_schema(entry: Any) -> List[str]:
    if not isinstance(entry, dict) or not {"link", "status", "codes"} <= set(entry) or not set(entry) <= _LINK_KEYS:
        return ["link entry keys"]
    problems = []
    if entry["link"] not in st.LINKS:
        problems.append("link name")
    if entry["status"] not in st.LINK_STATUSES:
        problems.append("link status vocabulary")
    if not _codes_ok(entry["codes"]):
        problems.append("reason code vocabulary or order")
    observed = entry.get("observed", {})
    if not isinstance(observed, dict) or not all(isinstance(k, str) and isinstance(v, (str, bool)) for k, v in observed.items()):
        problems.append("observed values")
    if "gate_aspects" in entry:
        aspects = entry["gate_aspects"]
        if entry["link"] != "gate" or not isinstance(aspects, dict) or set(aspects) != set(gate.ASPECTS):
            problems.append("gate aspects keys")
        else:
            for value in aspects.values():
                if (not isinstance(value, dict) or set(value) != {"status", "codes"} or value["status"] not in st.LINK_STATUSES
                        or not _codes_ok(value["codes"])):
                    problems.append("gate aspect entry")
                    break
    return problems


def _schema(result: Any) -> List[str]:
    if not isinstance(result, dict) or set(result) != _RESULT_KEYS:
        return ["result keys"]
    problems = []
    if result["result_format"] != validator.RESULT_FORMAT:
        problems.append("result format")
    metadata = result["metadata"]
    if not isinstance(metadata, dict) or set(metadata) != _METADATA_KEYS:
        problems.append("metadata keys")
    elif not _is_sha(metadata["payload_sha256"]):
        problems.append("metadata payload digest")
    payload = result["payload"]
    if not isinstance(payload, dict) or set(payload) != _PAYLOAD_KEYS:
        return problems + ["payload keys"]
    if payload["chain_status"] not in st.CHAIN_STATUSES:
        problems.append("chain status vocabulary")
    if payload["manifest_sha256"] is not None and not _is_sha(payload["manifest_sha256"]):
        problems.append("manifest digest")
    if not _codes_ok(payload["manifest_codes"], _MANIFEST_CODES):
        problems.append("manifest code vocabulary or order")
    ident = payload["validator"]
    if (not isinstance(ident, dict) or set(ident) != {"version", "source_sha256"} or ident["version"] != validator.VALIDATOR_VERSION
            or not _is_sha(ident["source_sha256"])):
        problems.append("validator identity")
    if not isinstance(payload["not_claimed"], list) or not all(isinstance(x, str) for x in payload["not_claimed"]):
        problems.append("not_claimed shape")
    if not isinstance(payload["links"], list):
        problems.append("links shape")
    else:
        for entry in payload["links"]:
            for problem in _link_schema(entry):
                if problem not in problems:
                    problems.append(problem)
    return problems


def _link_consistency(entry: Dict[str, Any]) -> List[str]:
    problems = []
    if entry["status"] == st.NOT_PRESENT:
        if entry["link"] not in st.OPTIONAL_LINKS or entry["codes"] or "observed" in entry or "gate_aspects" in entry:
            problems.append("a link that is not present carries content")
    elif entry["status"] != st.link_status(entry["codes"]):
        problems.append("a link status does not follow from its codes")
    aspects = entry.get("gate_aspects")
    if aspects is not None:
        if any(v["status"] != st.link_status(v["codes"]) for v in aspects.values()):
            problems.append("a gate aspect status does not follow from its codes")
        if {c for v in aspects.values() for c in v["codes"]} != set(entry["codes"]):
            problems.append("the gate codes are not the union of its aspect codes")
    for key, value in _OBSERVED_CONSTANTS.get(entry["link"], {}).items():
        if key in entry.get("observed", {}) and entry["observed"][key] != value:
            problems.append("an observed constant is not NOT_PROVEN")
    if entry["link"] == "gate" and aspects is not None and entry.get("observed", {}).get("approval_authority") != st.NOT_PROVEN:
        problems.append("an observed constant is not NOT_PROVEN")
    return problems


def _consistency(result: Dict[str, Any]) -> List[str]:
    payload = result["payload"]
    problems = []
    links = payload["links"]
    if payload["manifest_codes"]:
        if links or payload["chain_status"] != st.BROKEN or payload["manifest_sha256"] is not None:
            problems.append("an unusable manifest must give BROKEN, no digest and no links")
    else:
        if [e["link"] for e in links] != list(st.LINKS) or payload["manifest_sha256"] is None:
            problems.append("the links are not the six links in order")
        elif payload["chain_status"] != st.compose({e["link"]: e["status"] for e in links}):
            problems.append("the chain status does not follow from the link statuses")
        for entry in links:
            for problem in _link_consistency(entry):
                if problem not in problems:
                    problems.append(problem)
    if payload["not_claimed"] != list(st.NOT_CLAIMED):
        problems.append("not_claimed is not the fixed list")
    if hashlib.sha256(remediation_report.canonical(payload)).hexdigest() != result["metadata"]["payload_sha256"]:
        problems.append("the payload digest does not match the payload")
    return problems


def check_result(result: Any) -> ResultCheck:
    """Schema integrity, then internal consistency. Never evidence integrity or authenticity (module doc)."""
    schema = _schema(result)
    if schema:
        return ResultCheck(schema=tuple(schema))
    return ResultCheck(consistency=tuple(_consistency(result)))


def _refusal(check: ResultCheck) -> str:
    layer = "schema" if check.schema else "consistency"
    lines = [REFUSAL, "The result document failed the {0} check and was not restated:".format(_LAYER_TEXT[layer])]
    lines += ["  - " + p for p in (check.schema or check.consistency)]
    lines.append(SCOPE_NOTE)
    return "\n".join(lines) + "\n"


def _reason_line(where: str, code: str) -> str:
    entry = st.REASONS[code]
    return "  - {0}: {1} [{2}] {3}. Not shown: {4}".format(where, code, entry.status, REASON_PHRASES[entry.status], entry.unproven)


def _link_lines(links: Sequence[Dict[str, Any]]) -> List[str]:
    lines = ["Links:"]
    for entry in links:
        lines.append("  {0:<13}{1}".format(entry["link"], entry["status"]))
        for aspect, value in sorted(entry.get("gate_aspects", {}).items()):
            lines.append("    {0:<20}{1}".format(aspect, value["status"]))
    return lines


def render(result: Any, installed_source_sha256: Optional[str] = None) -> str:
    """The Summary of ``result``, or a refusal when :func:`check_result` finds a problem.

    ``installed_source_sha256`` defaults to the installed validator's source digest (the only file read).
    A different digest in the result adds :data:`OTHER_SOURCE_NOTE`; the status is restated unchanged.
    """
    check = check_result(result)
    if not check.ok:
        return _refusal(check)
    payload = result["payload"]
    status = payload["chain_status"]
    lines = ["Remediation evidence chain: {0}".format(status)]
    if payload["manifest_codes"]:
        lines.append(MANIFEST_HEADLINE)
        lines.append("Reasons:")
        lines += [_reason_line("manifest", code) for code in payload["manifest_codes"]]
    else:
        lines.append(HEADLINES[status])
        lines += _link_lines(payload["links"])
        reasons = [_reason_line(e["link"], code) for e in payload["links"] for code in e["codes"]]
        if reasons:
            lines.append("Reasons:")
            lines += reasons
        if any(e["link"] == "gate" and "observed" in e for e in payload["links"]):
            lines.append("Gate observation: approval_authority NOT_PROVEN (constant; never decided by the chain)")
    lines.append(NOT_CLAIMED_LINE)
    manifest = payload["manifest_sha256"]
    lines.append("Digests: manifest {0}, payload {1}, validator source {2}".format(
        manifest[:12] if manifest else "-", result["metadata"]["payload_sha256"][:12], payload["validator"]["source_sha256"][:12]))
    installed = installed_source_sha256 if installed_source_sha256 is not None else validator.validator_source_sha256()
    if payload["validator"]["source_sha256"] != installed:
        lines.append(OTHER_SOURCE_NOTE)
    lines.append(SCOPE_NOTE)
    return "\n".join(lines) + "\n"
