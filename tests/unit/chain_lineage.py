"""The chain anchor lineage (Phase 2 M2 WP3; not a test module).

``tests/fixtures/chain_replay/anchor-lineage.json`` lists every committed revision of the chain Regression
Anchor. This module reads it and, for a Human or a Full Clone, re-derives it from git::

    PYTHONPATH=.:tests/unit python3 tests/unit/chain_lineage.py --verify-history

Three kinds of evidence are kept apart in the output, because they show different things:

* ``git_objects``: the revision's commits are *derived* from the trees: every commit reachable from HEAD whose
  ``iacreview/chain/*.py`` hash to the revision's validator digest and whose anchor files have the recorded
  SHA-256. A listed ``source_commits`` must equal the derived list. The last revision lists none, because the
  commit that adds it cannot name itself; its oldest derived commit is the introducing commit, and the lineage
  entry must be added by exactly that commit (``git log -S``). Needs the history; a shallow clone cannot answer.
* ``past_execution``: the validator of the revision's first source commit, exported from its git tree and
  run in a separate process on today's fixture chains, compared with today's validator in the same
  environment (``agrees_outside_digest``) and with the recorded payload digest (``anchored_digest``;
  equal only where the pinned profile tools run, as when the anchor was recorded).
* ``substitution``: today's payload with ``validator.source_sha256`` set to the revision's digest, compared
  with the recorded payload digest. It shows that the payloads agree outside that one field for these
  scenarios; it does not show that past behaviour as a whole is reproduced.

Nothing here writes into the repository: the exported trees go to a temporary directory.
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from iacreview.remediation import report as remediation_report  # noqa: E402

LINEAGE = ROOT / "tests" / "fixtures" / "chain_replay" / "anchor-lineage.json"
LINEAGE_FORMAT = "iacreview.chain.anchor-lineage/1"
ANCHOR_DIR = "tests/fixtures/chain_replay/"


def load(path: Path = LINEAGE) -> Dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def substituted_digest(payload: Dict[str, Any], source_sha256: str) -> str:
    """SHA-256 of ``payload`` with ``validator.source_sha256`` replaced (the input is not changed)."""
    edited = copy.deepcopy(payload)
    edited["validator"]["source_sha256"] = source_sha256
    return hashlib.sha256(remediation_report.canonical(edited)).hexdigest()


def _git(*args: str) -> bytes:
    return subprocess.run(["git", "-C", str(ROOT), *args], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          check=True, timeout=120).stdout


def export_package(commit: str, dest: Path) -> Path:
    """Write ``iacreview/`` of ``commit`` below ``dest`` (regular files only, no path outside ``dest``)."""
    listing = _git("ls-tree", "-r", "-z", commit, "iacreview/", "plugin.json").split(b"\0")
    for entry in filter(None, listing):
        meta, _, name = entry.partition(b"\t")
        mode = meta.split(b" ")[0]
        rel = name.decode("utf-8")
        if mode not in (b"100644", b"100755") or rel.startswith("/") or ".." in rel.split("/"):
            continue
        target = dest / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(_git("show", commit + ":" + rel))
    return dest


_RUN = ("import json, sys; from pathlib import Path; from iacreview.chain import validator; "
        "print(json.dumps(validator.validate(Path(sys.argv[1]), Path(sys.argv[2]))['payload'], sort_keys=True))")


def run_exported(tree: Path, manifest: Path, repo: Path) -> Dict[str, Any]:
    env = dict(os.environ, PYTHONPATH=str(tree), PYTHONDONTWRITEBYTECODE="1")
    out = subprocess.run([sys.executable, "-c", _RUN, str(manifest), str(repo)], cwd=str(tree), env=env,
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True, timeout=600)
    return json.loads(out.stdout.decode("ascii"))


def _without_digest(payload: Dict[str, Any]) -> Dict[str, Any]:
    edited = copy.deepcopy(payload)
    edited["validator"]["source_sha256"] = "-"
    return edited


_StateCache = Dict[Tuple[Any, ...], Tuple[Optional[str], Dict[str, str]]]


def tree_state(commit: str, cache: _StateCache) -> Tuple[Optional[str], Dict[str, str]]:
    """(validator source digest, anchor file SHA-256 by name) of ``commit``, from git objects only."""
    listing = _git("ls-tree", "-r", commit, "--", "iacreview/chain", ANCHOR_DIR + "expected.json",
                   ANCHOR_DIR + "expected-gate.json").decode("utf-8").splitlines()
    sources, files = [], {}
    for line in listing:
        meta, path = line.split("\t", 1)
        oid = meta.split()[2]
        if path.startswith("iacreview/chain/") and path.count("/") == 2 and path.endswith(".py"):
            sources.append((path.rsplit("/", 1)[1], oid))
        elif path.startswith(ANCHOR_DIR):
            files[path.rsplit("/", 1)[1]] = oid
    key = (tuple(sorted(sources)), tuple(sorted(files.items())))
    if key not in cache:
        h = hashlib.sha256()
        for name, oid in sorted(sources):
            h.update(name.encode("ascii") + b"\0" + _git("cat-file", "blob", oid) + b"\0")
        cache[key] = (h.hexdigest() if sources else None,
                      {name: hashlib.sha256(_git("cat-file", "blob", oid)).hexdigest() for name, oid in files.items()})
    return cache[key]


def derived_source_commits(rev: Dict[str, Any], cache: _StateCache) -> List[str]:
    """Every commit reachable from HEAD whose ``iacreview/chain/*.py`` hash to the revision's validator digest and
    whose anchor files hash to its ``anchor_files``, oldest first (``git rev-list --topo-order --reverse HEAD``).

    This is the authority for a revision's commits. A listed ``source_commits`` must equal it. The last revision
    lists none (no commit can name itself); its oldest derived commit is the one that introduced it. Editing the
    lineage file later cannot move these commits: they are found from the trees, not read from the file.
    """
    commits = _git("rev-list", "--topo-order", "--reverse", "HEAD").decode("ascii").split()
    return [c for c in commits if tree_state(c, cache) == (rev["validator_source_sha256"], rev["anchor_files"])]


def anchored_scenarios(commit: str, names: Sequence[str]) -> Dict[str, Any]:
    """The scenarios written in the anchor files ``names`` of ``commit`` (git objects), merged."""
    out: Dict[str, Any] = {}
    for name in names:
        out.update(json.loads(_git("show", commit + ":" + ANCHOR_DIR + name).decode("utf-8"))["scenarios"])
    return out


def worktree_state() -> Tuple[str, Dict[str, str]]:
    """The same pair for the work tree (before the revision is committed)."""
    from iacreview.chain import validator  # noqa: E402

    files = {name: hashlib.sha256((ROOT / ANCHOR_DIR / name).read_bytes()).hexdigest()
             for name in ("expected.json", "expected-gate.json") if (ROOT / ANCHOR_DIR / name).is_file()}
    return validator.validator_source_sha256(), files


def pickaxe_commits(revision: str) -> List[str]:
    """Commits that change how often ``"revision": "<revision>"`` occurs in the lineage file, oldest first.

    A cross-check only: the entry should be added once, by the introducing commit, and never removed.
    """
    needle = '"revision": "{0}"'.format(revision)
    return _git("log", "--reverse", "--format=%H", "-S", needle, "--", ANCHOR_DIR + "anchor-lineage.json").decode("ascii").split()


def verify_history(work: Path) -> Dict[str, Any]:
    sys.path.insert(0, str(ROOT / "tests" / "unit"))
    import chain_synth as cs  # noqa: E402 - the fixture chains, built with today's helpers
    from iacreview.chain import validator  # noqa: E402

    lineage = load()
    cache: _StateCache = {}
    worktree = worktree_state()
    report: Dict[str, Any] = {"lineage_format": lineage["lineage_format"], "revisions": []}
    revisions = lineage["revisions"]
    for index, rev in enumerate(revisions):
        derived = derived_source_commits(rev, cache)
        entry: Dict[str, Any] = {"revision": rev["revision"], "listed_source_commits": rev["source_commits"],
                                 "derived_source_commits": derived, "git_objects": [], "past_execution": {}, "substitution": {}}
        if rev["source_commits"]:
            entry["listed_equals_derived"] = rev["source_commits"] == derived
        else:
            entry["listed_equals_derived"] = index == len(revisions) - 1  # only the last revision may list none
            entry["introducing_commit"] = derived[0] if derived else None
            entry["lineage_entry_changed_by"] = pickaxe_commits(rev["revision"])
            entry["worktree_matches"] = worktree == (rev["validator_source_sha256"], rev["anchor_files"])
        for commit in derived:
            digest, files = tree_state(commit, cache)
            entry["git_objects"].append({"commit": commit, "validator_digest_matches": digest == rev["validator_source_sha256"],
                                         "anchor_files_match": files == rev["anchor_files"],
                                         "scenarios_match": anchored_scenarios(commit, sorted(rev["anchor_files"])) == rev["scenarios"]})
        if not derived:  # not committed yet: the work tree is today's validator, so there is no past run to compare
            report["revisions"].append(entry)
            continue
        tree = export_package(derived[0], work / ("tree-" + rev["revision"]))
        for name, want in sorted(rev["scenarios"].items()):
            tmp = work / rev["revision"] / name
            chain = cs.fixture_chain(tmp, name) if name.startswith("sc") else cs.fixture_gate_chain(tmp, name)
            today = validator.validate(chain.path, chain.setup.repo)["payload"]
            past = run_exported(tree, chain.path, chain.setup.repo)
            entry["past_execution"][name] = {
                "agrees_outside_digest": _without_digest(past) == _without_digest(today),
                "past_validator_digest_is_the_revisions": past["validator"]["source_sha256"] == rev["validator_source_sha256"],
                "anchored_digest": hashlib.sha256(remediation_report.canonical(past)).hexdigest() == want["payload_sha256"],
                "chain_status": past["chain_status"], "anchored_chain_status": want["chain_status"]}
            entry["substitution"][name] = substituted_digest(today, rev["validator_source_sha256"]) == want["payload_sha256"]
        report["revisions"].append(entry)
    return report


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Re-derive the chain anchor lineage from git (Full Clone).")
    parser.add_argument("--verify-history", action="store_true")
    args = parser.parse_args(argv)
    if not args.verify_history:
        parser.print_usage(sys.stderr)
        return 2
    with tempfile.TemporaryDirectory(prefix="chain-lineage-") as tmp:
        report = verify_history(Path(tmp))
    print(json.dumps(report, indent=2, sort_keys=True))
    checks: List[bool] = []
    for rev in report["revisions"]:
        checks.append(rev["listed_equals_derived"])
        if not rev["listed_source_commits"]:  # the last revision: committed (derived) or still in the work tree
            checks.append(bool(rev["derived_source_commits"]) or rev["worktree_matches"])
            if rev["derived_source_commits"]:  # its entry is added once, by the introducing commit
                checks.append(rev["lineage_entry_changed_by"] == [rev["introducing_commit"]])
        checks += [g["validator_digest_matches"] and g["anchor_files_match"] and g["scenarios_match"] for g in rev["git_objects"]]
        checks += [p["agrees_outside_digest"] and p["past_validator_digest_is_the_revisions"] for p in rev["past_execution"].values()]
    return 0 if all(checks) else 1


if __name__ == "__main__":
    sys.exit(main())
