"""The chain anchor lineage (Phase 2 M2 WP3: TC-07-08, TC-07-09).

Source: docs/v2/phase2/m2/wp0/wp0-revision-3.md §4, m2-acceptance-test-matrix.md (rev3). The past revisions
are pinned here as constants, copied by hand from the git objects of their source commits (re-derive with
``tests/unit/chain_lineage.py --verify-history`` in a Full Clone). The lineage file, these constants and the
validator can be changed together; only Human review catches that (residual risk, m2-threat-model.md T-13).
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any, Dict

import pytest

import chain_lineage as cl
import chain_synth as cs
from iacreview.chain import validator

FIXTURES = Path(__file__).resolve().parents[2] / "tests" / "fixtures" / "chain_replay"

#: revision -> (validator source digest, source commits, anchor file digests, scenario -> (status, manifest, payload))
PINNED: Dict[str, Any] = {
    "R1": ("0790a1ca4265105a2fe34c434465ede979614cedc7b1c0e5bf8b42d4677b23ee",
           ["9f63bfe81df3b85f4228de0dce0deae09ebe4dcc", "76e1b518224dc0024b1e20c5c8ba2757b57c0e87",
            "336620859a5496b253bb347c40cbd462f45fb3ef"],
           {"expected.json": "f077e03f0ade7961a9b6ff4f38815e385985181ee7e9f769a90ea217e23bf42c"},
           {"sc01": ("INCOMPLETE", "136994dd65ab2115949f8c957f9a7d063e38b80825924938d7da90d6328dec35",
                     "7c5c30cf9c07f330d58f27c42b52cc5e14b4652bde0ad8703178ce85eccc7940"),
            "sc02": ("INCOMPLETE", "e94da38f22e81abac04c82931b31cf5e1cefdfea64a99a0adb0da1a26d36a8c6",
                     "f24c000188bca6349fcb75c3f130115d12225d7e52047ca22c4f20ed925b6736")}),
    "R2": ("09891f40edb248c412ed9307808293d80f8f57bbe3bd7983b5aa42fe0035b60a",
           ["ce9bac35460a914e93cc575ed26e1422df218fe1", "f82fc5181fbb4379304fcd31e7ff59220642d1c1",
            "13ffd2adddb5625cb6a7ba5969a5c1dd26275406"],
           {"expected.json": "cb5c28fb2d33abce1a167696025d164b35f938b47dbb36ce6136c28e2177ed0e",
            "expected-gate.json": "7bfcc33981a7a4fd0ff3244d61cf63039c7bd92aea589da52aee10c09327f2b9"},
           {"sc01": ("INCOMPLETE", "136994dd65ab2115949f8c957f9a7d063e38b80825924938d7da90d6328dec35",
                     "2bd6b538035ae42f106bbf9dcea8f2f6b2c78d99ba29a6c7543849682e9b3586"),
            "sc02": ("INCOMPLETE", "e94da38f22e81abac04c82931b31cf5e1cefdfea64a99a0adb0da1a26d36a8c6",
                     "6913a37dcfd743af06b91c3322212a1ba8a5608f932219d072cbbb694c625b93"),
            "gate-complete": ("COMPLETE", "154a3c1391727d0ab9ea4f3085617dcc4728777c2519496d5e80be1b22913b31",
                              "00e09c732187e48f95366f9c5885617f0b08b30da13de57d4f9efd5dc3c6f1e3"),
            "gate-not-proven": ("NOT_PROVEN", "8a5f07618101f181a072530d7513a7c34871b9d968b65d800674f6e586bb9df0",
                                "7013dc11b228e2fee4bac3630fd2f792f2fb1ee818910dd6674d3151b8df8e6c"),
            "gate-broken": ("BROKEN", "5501f8c241a51a40c1f38e7a9139097cb5a18093b6d86a86a2ad2115400efe72",
                            "688c8fff73e9309d2004d21945b1a94454cea60ff29c2b5b5362f4d86ab4c969")}),
}


def test_tc_07_08_the_past_revisions_are_kept_unchanged() -> None:
    doc = cl.load()
    assert set(doc) == {"lineage_format", "note", "revisions"} and doc["lineage_format"] == cl.LINEAGE_FORMAT
    revisions = doc["revisions"]
    assert [r["revision"] for r in revisions][:len(PINNED)] == list(PINNED)  # append-only: the pinned ones come first
    for i, rev in enumerate(revisions):
        assert set(rev) == {"revision", "anchor", "validator_source_sha256", "source_commits", "anchor_files", "scenarios"}
        assert rev["revision"] == "R{0}".format(i + 1)
        # Only the last revision may name no source commit: it is in the commit that adds it.
        assert rev["source_commits"] or i == len(revisions) - 1, rev["revision"]
    for rev, (digest, commits, files, scenarios) in zip(revisions, PINNED.values()):
        assert rev["validator_source_sha256"] == digest and rev["source_commits"] == commits and rev["anchor_files"] == files
        assert {n: (s["chain_status"], s["manifest_sha256"], s["payload_sha256"]) for n, s in rev["scenarios"].items()} == scenarios
    digests = [r["validator_source_sha256"] for r in revisions]
    assert len(set(digests)) == len(digests)  # one revision per validator source


def test_tc_07_08_the_last_revision_is_the_current_anchor() -> None:
    last = cl.load()["revisions"][-1]
    wp1 = json.loads((FIXTURES / "expected.json").read_text(encoding="utf-8"))
    gate = json.loads((FIXTURES / "expected-gate.json").read_text(encoding="utf-8"))
    assert last["validator_source_sha256"] == wp1["validator_source_sha256"] == gate["validator_source_sha256"]
    assert last["scenarios"] == {**wp1["scenarios"], **gate["scenarios"]}
    for name, path in (("expected.json", FIXTURES / "expected.json"), ("expected-gate.json", FIXTURES / "expected-gate.json")):
        assert last["anchor_files"][name] == hashlib.sha256(path.read_bytes()).hexdigest()


def test_tc_07_08_substitution_does_not_change_the_payload_it_is_given() -> None:
    payload = {"validator": {"source_sha256": "a" * 64}, "chain_status": "INCOMPLETE"}
    first = cl.substituted_digest(payload, "b" * 64)
    assert payload["validator"]["source_sha256"] == "a" * 64 and cl.substituted_digest(payload, "b" * 64) == first
    assert first != cl.substituted_digest(payload, "c" * 64)


@pytest.fixture(scope="module")
def payloads(tmp_path_factory: pytest.TempPathFactory) -> Dict[str, Dict[str, Any]]:
    out = {}
    for name in ("sc01", "sc02") + cs.GATE_SCENARIOS:
        tmp = tmp_path_factory.mktemp("lineage-" + name)
        chain = cs.fixture_chain(tmp, name) if name.startswith("sc") else cs.fixture_gate_chain(tmp, name)
        out[name] = validator.validate(chain.path, chain.setup.repo)["payload"]
    return out


@pytest.mark.parametrize("revision", list(PINNED))
def test_tc_07_09_todays_payload_agrees_with_each_revision_outside_the_digest(revision: str,
                                                                              payloads: Dict[str, Dict[str, Any]]) -> None:
    """Substitution only: today's payload with the revision's validator digest gives the revision's payload
    digest. This says the payloads agree outside that field for these scenarios (needs the pinned profile
    tools, as when the anchors were recorded); it is not a re-run of the past validator."""
    rev = next(r for r in cl.load()["revisions"] if r["revision"] == revision)
    for name, want in sorted(rev["scenarios"].items()):
        payload = payloads[name]
        assert payload["chain_status"] == want["chain_status"] and payload["manifest_sha256"] == want["manifest_sha256"], name
        assert cl.substituted_digest(payload, rev["validator_source_sha256"]) == want["payload_sha256"], name
