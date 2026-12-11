"""Hand-made chain result documents for the Phase 2 M2 WP3 Summary and CLI tests (not a test module).

The documents are assembled with the validator's own payload and result builders from link results, so
they have the exact shape of a validator run without running one (no git, no cfn-lint, no cfn-guard).
They are *not* evidence: a document made here passes ``summary.check_result`` exactly as a forgery would.
"""

from __future__ import annotations

import copy
import hashlib
import time
from typing import Any, Dict, Iterable, List, Mapping, Optional

from iacreview.chain import gate
from iacreview.chain import links as lk
from iacreview.chain import status as st
from iacreview.chain import validator
from iacreview.remediation import report as remediation_report

MANIFEST_SHA256 = "1" * 64

#: A minimal code set per chain status (link -> codes).
STATUS_CODES: Mapping[str, Mapping[str, List[str]]] = {
    st.COMPLETE: {},
    st.NOT_PROVEN: {"gate": ["approval_not_shown"]},
    st.INCOMPLETE: {"gate": ["gate_record_missing"]},
    st.BROKEN: {"gate": ["pr_head_mismatch"]},
}
_ASPECT_OF = {"approval_not_shown": "account_separation", "pr_head_mismatch": "staleness",
              "gate_record_missing": "revision_binding"}


def make(codes: Optional[Mapping[str, Iterable[str]]] = None, absent: Iterable[str] = (), gate_aspects: bool = True) -> Dict[str, Any]:
    """A result whose links carry ``codes``. The gate gets aspects and its observation when ``gate_aspects``."""
    codes = codes or {}
    results: List[lk.LinkResult] = []
    for name in st.LINKS:
        res = lk.LinkResult(name, present=name not in absent)
        for code in codes.get(name, ()):
            res.add(code)
        if res.present:
            if name == "verification":
                res.observed.update(decision="VERIFIED", execution_mode="local_preview", validator_identity=st.NOT_PROVEN)
            elif name == "github":
                res.observed["capture_authenticity"] = st.NOT_PROVEN
            elif name == "gate" and gate_aspects:
                aspects: Dict[str, List[str]] = {a: [] for a in gate.ASPECTS}
                for code in res.codes:
                    aspects[_ASPECT_OF.get(code, "integrity")].append(code)
                res.aspects = aspects
                res.observed["approval_authority"] = st.NOT_PROVEN
        results.append(res)
    return validator._result(validator._payload(MANIFEST_SHA256, [], results), time.monotonic())


def for_status(status: str) -> Dict[str, Any]:
    return make(STATUS_CODES[status])


def manifest_failure(code: str = "manifest_invalid") -> Dict[str, Any]:
    return validator._result(validator._payload(None, [code], []), time.monotonic())


def reseal(result: Dict[str, Any]) -> Dict[str, Any]:
    """Recompute ``metadata.payload_sha256`` after an edit, so that only the edit is inconsistent."""
    out = copy.deepcopy(result)
    out["metadata"]["payload_sha256"] = hashlib.sha256(remediation_report.canonical(out["payload"])).hexdigest()
    return out


def link(result: Dict[str, Any], name: str) -> Dict[str, Any]:
    return next(e for e in result["payload"]["links"] if e["link"] == name)
