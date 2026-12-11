# Remediation Evidence Chain — Quickstart (synthetic chains only)

* Scope: `iacreview/chain/` (Phase 2 M2, WP1–WP3). Status: committed on the branch `feature/phase2-m2-wp3` (Draft PR #11),
  **not merged**, not released
* What this shows: build four synthetic evidence chains from the committed fixtures, validate each with the
  CLI `python3 -m iacreview.chain validate`, read the exit code and the human Summary, and compare the result
  digest with the reviewed Regression Anchor
* What this does not provide: a way to build a chain for your own repository (see Known Limitations), or any
  statement about approval authority, rule enforcement or merge readiness

Every command runs from the repository root of a clean checkout: no `.agents/`, no `.kiro/`, only the files
git tracks. The test `tests/unit/test_chain_quickstart.py` (TC-07-07) runs the four command blocks below, in
order, in such a copy.

## 1. Requirements

| Item | Needed for | Note |
| --- | --- | --- |
| Python ≥ 3.9 | everything | the standard library and PyYAML only |
| PyYAML ≥ 6.0 | the plugin (`pyproject.toml` runtime dependency) | |
| pytest ≥ 7 | only the tests | the chain helpers do not import pytest |
| git | the synthetic case repositories | read-only for the validator |
| cfn-lint, cfn-guard (the versions pinned by the profiles) | recomputing the remediation verification | without them the `verification` link is NOT_PROVEN (`recompute_unavailable`), so no chain is COMPLETE |

No network access, GitHub token, AWS credential or GitHub App key is needed or read. The GitHub answers in the
chains are synthetic and already sit in a local evidence store.

## 2. Record the tools

<!-- quickstart:run -->
```sh
python3 --version
git --version
cfn-lint --version || echo "cfn-lint: not available"
cfn-guard --version || echo "cfn-guard: not available"
```

Keep this output next to the results: the payload digests in step 5 match the reviewed anchor only with the
pinned profile tools.

## 3. Build four synthetic chains

The chains come from the test helper `tests/unit/chain_synth.py` (frozen Phase 1 cases, invented ids and
synthetic GitHub answers). `chains.tsv` lists each chain's manifest and case repository.

<!-- quickstart:run -->
```sh
DEMO="$(mktemp -d)"
PYTHONPATH=.:tests/unit python3 -c '
import sys
from pathlib import Path
import chain_synth as cs
work = Path(sys.argv[1])
with open(str(work / "chains.tsv"), "w", encoding="utf-8") as out:
    for name in ("gate-complete", "gate-not-proven", "sc01", "gate-broken"):
        tmp = work / name
        chain = cs.fixture_chain(tmp, name) if name.startswith("sc") else cs.fixture_gate_chain(tmp, name)
        out.write("{0}\t{1}\t{2}\n".format(name, chain.path, chain.setup.repo))
' "$DEMO"
```

## 4. Validate each chain with the CLI

stdout is the result document (JSON) and nothing else; `--summary` writes the human Summary to stderr.

<!-- quickstart:run -->
```sh
tab="$(printf '\t')"
while IFS="$tab" read -r name manifest repo; do
  PYTHONPATH=. python3 -m iacreview.chain validate "$manifest" --repo "$repo" --summary \
    > "$DEMO/$name.result.json" 2> "$DEMO/$name.summary.txt"
  echo "$name exit $?"
done < "$DEMO/chains.tsv"
```

Expected exit codes:

| Chain | What it is | Exit | Status |
| --- | --- | --- | --- |
| `gate-complete` | another account approved the head; every link agrees | 0 | COMPLETE (31 NOT_PROVEN without the pinned tools) |
| `gate-not-proven` | only the PR author commented; no approval | 31 | NOT_PROVEN (`approval_not_shown`) |
| `sc01` | no Human Gate record at all | 32 | INCOMPLETE (`gate_record_missing`) |
| `gate-broken` | the PR's head moved after the approval | 33 | BROKEN (`pr_head_mismatch`) |

Read a Summary with `cat "$DEMO/gate-not-proven.summary.txt"`. The COMPLETE Summary starts with the fixed
sentence "Evidence chain verified (references agree). Approval authority, rule enforcement and merge readiness
are not shown." Every Summary ends with the list of what the chain never claims and the note that it restates
one run without re-reading or authenticating the artifacts.

## 5. Compare the payload digests with the reviewed anchor

<!-- quickstart:run -->
```sh
PYTHONPATH=. python3 -c '
import json, sys
from pathlib import Path
from iacreview.chain import validator
work = Path(sys.argv[1])
anchors = {}
for name in ("expected.json", "expected-gate.json"):
    doc = json.loads(Path("tests/fixtures/chain_replay", name).read_text(encoding="utf-8"))
    anchors.update(doc["scenarios"])
    anchored_source = doc["validator_source_sha256"]
print("validator source", validator.validator_source_sha256(), "anchored", anchored_source)
for line in (work / "chains.tsv").read_text(encoding="utf-8").splitlines():
    name = line.split("\t")[0]
    result = json.loads((work / (name + ".result.json")).read_text(encoding="utf-8"))
    digest = result["metadata"]["payload_sha256"]
    verdict = "matches" if digest == anchors[name]["payload_sha256"] else "differs from"
    print(name, result["payload"]["chain_status"], digest, verdict, "the reviewed anchor")
' "$DEMO"
```

A digest matches the anchor only when the installed `iacreview/chain/` source is the reviewed one and the pinned
profile tools ran. A difference is a reason to look, not a verdict: the anchor detects change, it does not prove
correctness.

## 6. When the CLI exits 32 with an empty stdout

That is an internal error, not missing evidence (missing evidence also exits 32, but with a result on stdout).
stderr has one fixed line naming the exception class only, for example
`error: internal error (OSError) in python3 -m iacreview.chain validate; no result was written`. No message, path
or input value is printed. To see the traceback, run the same validation through the library:

```sh
PYTHONPATH=. python3 -c 'import sys; from pathlib import Path; from iacreview.chain import validate; validate(Path(sys.argv[1]), Path(sys.argv[2]))' MANIFEST REPO
```

## 7. Exit codes

| Exit | Meaning | stdout |
| --- | --- | --- |
| 0 | COMPLETE | the result |
| 31 | NOT_PROVEN | the result |
| 32 | INCOMPLETE, or an internal error | the result, or nothing |
| 33 | BROKEN | the result |
| 34 | the manifest is unusable, or the arguments are wrong | the result (`manifest_codes`), or nothing |

## 8. Known Limitations

* **No procedure or tool yet builds a manifest and evidence for a real repository.** The manifest format is
  specified only in `docs/v2/phase2/m2/wp0/m2-schemas.md` §1. The GitHub evidence must already sit in an M1
  evidence store; capturing it from GitHub is WP4 (read-only transport) and WP5 (one real end-to-end run). A
  manifest builder is a roadmap candidate, not part of WP3.
* **This Quickstart is synthetic.** The chains come from a test helper (`tests/unit/chain_synth.py`), which is
  not a product API, and the GitHub answers in them are invented. Passing it, and every WP3 test, shows how the
  validator treats these synthetic inputs. It is not evidence that a chain built from a real GitHub repository
  validates the same way: that is the single real end-to-end run planned for WP5 (M2-12), not done yet.
* **Evidence authenticity is not shown.** A chain that agrees with itself can still be built from rewritten
  captures together with a rewritten git history (`m2-threat-model.md` §5). `capture_authenticity` stays
  NOT_PROVEN.
* **Approval authority is not shown.** `approval_authority` is the constant NOT_PROVEN; the chain observes account
  separation, not permission.
* **GitHub Ruleset or Branch Protection enforcement is not shown.** `merge_enforcement` is always in
  `not_claimed`.
* **Merge readiness is not shown.** COMPLETE means only that the referenced artifacts agree with one another.
* **The Summary does not verify a result file.** `iacreview.chain.render` checks the schema and the internal
  consistency of a result; a self-consistent forged result passes that check. Only `validate` re-reads the
  artifacts, so restate only results you produced yourself.
* Without the pinned cfn-lint and cfn-guard, no chain is COMPLETE and no payload digest matches the anchor.
