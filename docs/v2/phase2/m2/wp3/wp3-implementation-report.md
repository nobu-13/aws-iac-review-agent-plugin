# Phase 2 / M2 / WP3 — Implementation Report（Chain Result、Summary、利用手順）

* 状態（現在）: **Draft PR #11、未 Merge。** Branch `feature/phase2-m2-wp3` の HEAD `01862e3a` で CI Run 48784409652 の Required Check 10件が PASS（§11）。Merge は Human の最終承認待ち
* 状態（§1〜§10 の記録時点、履歴として保持）: ローカル実装・検証、Anchor 適用まで。当時は Commit、Push、PR、Merge をしておらず、GitHub Actions の結果は NOT_VERIFIED だった。Anchor（`expected.json`、`expected-gate.json`、Lineage R3）は Human の条件付き承認により §9 のとおり適用した
* 範囲の注意: 本書の検証はすべて**合成 Chain**（`tests/unit/chain_synth.py`、合成の GitHub 応答）に対するもの。実 GitHub の E2E（WP5）の保証ではない。Approval Authority、Ruleset Enforcement、Merge Readiness、Raw の真正性は NOT_PROVEN のまま
* 設計基準: `docs/v2/phase2/m2/wp0/wp0-revision-3.md`（Final Design Review 92/100、Human 承認）
* Branch / Baseline: `feature/phase2-m2-wp3`、`13ffd2adddb5625cb6a7ba5969a5c1dd26275406`（upstream は Human 承認のうえ解除）

## 1. 変更ファイル

| 区分 | Path | 内容 |
| --- | --- | --- |
| 新規 | `iacreview/chain/summary.py` | `check_result`（Schema integrity と Internal consistency を区別）、`render`（固定文、語彙、Hex、`REASONS.unproven` だけ） |
| 新規 | `iacreview/chain/cli.py`、`__main__.py` | `python3 -m iacreview.chain validate MANIFEST [--repo DIR] [--summary]` |
| 変更 | `iacreview/chain/__init__.py` | Docstring（WP2・WP3 の状態）、`check_result`・`render` の再公開 |
| 新規 | `tests/unit/test_chain_summary.py`、`test_chain_cli.py`、`test_chain_quickstart.py`、`test_chain_lineage.py` | TC-06-08〜11、TC-07-05〜09、TC-10-10、TC-10-12〜15 |
| 新規 | `tests/unit/chain_results.py`、`chain_lineage.py` | 手製 Result の Helper、Lineage の読み込みと `--verify-history` |
| 新規 | `tests/fixtures/chain_replay/anchor-lineage.json` | R1・R2（過去の Git Object から写した値） |
| 変更 | `tests/mutation/chain_mutants.py`、`tests/unit/test_chain_mutations.py` | MU2-63〜73、期待件数 59 → 70 |
| 変更 | `.github/scripts/chain_ci_check.py`、`tests/unit/test_chain_ci.py` | 必須 Test 79 → 112、WP3 の Test がすべて必須であることの Test |
| 新規 / 変更 | `docs/v2/phase2/m2/wp0/wp0-revision-3.md`、`m2-acceptance-test-matrix.md`、`m2-schemas.md`、`m2-work-plan.md`、`docs/v2/phase2/m2/wp3/chain-quickstart.md` | 設計の確定、TC と Mutant の追加、TC-10-10 への参照訂正、状態行、Quickstart |

変更していないもの: `validator.py`、`status.py`、`links.py`、`gate.py`、`manifest.py`、F-1〜F-7、`ci.yml`、`pyproject.toml`、`plugin.json`、`.gitignore`、`expected.json`、`expected-gate.json`。

## 2. 検証環境の制約

Agent の Sandbox では `~/Library/Python/3.9`（cfn-lint を含む）が読めず、cfn-lint が実行できない。そのため Remediation Verification の再計算は `recompute_unavailable`（NOT_PROVEN）になり、Baseline の時点で既存 Chain Test の一部が失敗する（WP3 の変更前に計測: Chain Test 29 FAIL、3 ERROR）。検証は Repository の `.venv`（Python 3.13.15、PyYAML 6.0.3、pytest 9.2.0）で行い、Baseline（`13ffd2ad` の Tree を `git archive` で取り出した Copy）と同じ環境で比べた。

## 3. 検証結果（Sandbox、Python 3.13.15）

| 項目 | Exit | 結果 |
| --- | --- | --- |
| 全体 pytest + coverage | 1 | WP3: PASS 7,874 / FAIL 44 / SKIP 288、Coverage 94%。Baseline: PASS 7,790 / FAIL 38 / SKIP 301。Baseline で PASS し WP3 で FAIL した既存 Test は `test_tc_07_03`（Anchor 未更新）の1件だけ（作業用 symlink による1件は削除して PASS を確認） |
| WP3 の新規 Test 77件 | — | PASS 73、FAIL 4（Anchor 未更新または Tool 不在が原因。§4） |
| 新規 Mutant MU2-63〜73 | 0 | 11 / 11 Kill、Baseline exit 0 |
| 既存 Mutant（Tool に依存しない Kill Test の52件） | 0 | 52 / 52 Kill。残る7件（MU2-07〜09、12、18、29、45）は Kill Test が cfn-lint を要するため NOT_VERIFIED |
| M1 Evidence Test + `evidence_ci_check.py` | 0 / 0 | 519 PASS。native `24f091d1…`、final report `4b1f2c54…`、legacy `731a1846…`、`verified_commits` 5 |
| Secret scan | 0 | 0 finding（768 tracked files）。新規ファイルを含む Clean Copy でも 0 finding（780 files） |
| Public Preflight | 0 | PASS（780 files、新規ファイルを含む） |
| Determinism（`PYTHONHASHSEED=random`） | 0 | PASS |
| Benchmark / Ground_Truth | 0 / 0 | PASS / 17/17 |
| ruff | 1 | 40件（Baseline と同じ）。新規・変更ファイルは0件 |
| mypy | — | NOT_VERIFIED（Sandbox に mypy なし） |
| Python 3.9.6 | 0 | 新規・変更ファイルの構文解析、Summary と CLI の4 Status の実行（pure Python の PyYAML を一時的に使用）。pytest は実行できず |
| Python 3.11 | — | NOT_VERIFIED（Interpreter なし） |
| F-1〜F-7、Anchor の差分 | 0 | 0件 |

## 4. Anchor 未更新・Tool 不在が原因の失敗

| Test | 原因 |
| --- | --- |
| `test_chain_replay::test_tc_07_03`（既存） | Anchor 未更新。新しい Validator Digest が `expected.json` の値と違う |
| `test_chain_cli::test_tc_07_05_cli_runs_give_the_anchor_digests` | Anchor 未更新（と Sandbox の Tool 不在） |
| `test_chain_lineage::test_tc_07_09[R1]`、`[R2]` | Sandbox の Tool 不在（verification が NOT_PROVEN）。Anchor の更新は不要 |
| `test_chain_summary::test_tc_10_10_the_complete_anchor_chain_restates_the_fixed_text` | Sandbox の Tool 不在（gate-complete が COMPLETE にならない） |
| 既存の `test_tc_07_01`、Gate Anchor の Replay、`chain_ci_check.py` の SOURCE_MISMATCH | Baseline から Tool 不在で失敗。WP3 後は Anchor 未更新も原因に加わる |

提案した Anchor を一時 Copy に置いた検査: `test_tc_07_03`、TC-07-08 の2件、`test_chain_ci.py` 全件が PASS し、Validator Source が提案 Anchor と一致した。

## 5. Anchor Lineage の Evidence（3種類を区別）

| 種類 | 方法 | 結果 |
| --- | --- | --- |
| Git Object | 6 Source Commit の `iacreview/chain/*.py` から Digest を再計算、Anchor ファイルの SHA-256 を照合 | 6 / 6 一致（R1: `9f63bfe`、`76e1b51`、`3366208`。R2: `ce9bac3`、`f82fc51`、`13ffd2a`） |
| 過去の実行 | R1・R2 の最初の Source Commit の `iacreview/` を Git から取り出し、別 Process で今日の fixture Chain を検証 | 7 / 7 Scenario で、同じ Sandbox の今日の Validator と Digest の欄の外まで一致。過去の Validator が自分の Digest を名乗ることも一致。記録済み Payload Digest との一致は Tool 不在のため不成立（NOT_VERIFIED） |
| 置換照合 | 今日の Payload の `validator.source_sha256` を R2 の値に置換 | Sandbox の Payload の verification Link から `recompute_unavailable` を除いて再構成し、R2 の値に置換すると5 Scenario すべてで R2 の Payload Digest に SHA-256 で一致した。再構成は R2 と完全一致したので、§6 の新しい値はこの再構成に新しい Digest を入れて求めた。Pin された Tool の環境での TC-07-09 は NOT_VERIFIED |

## 6. 既存 Anchor の更新案（未適用、Human 承認待ち）

Validator Source: `09891f40edb248c412ed9307808293d80f8f57bbe3bd7983b5aa42fe0035b60a` → `20f703dc1e6d6044a3f97f2b73a90d4519846869cc34cd7d56ebca0bbf7cfbe7`

| Scenario | Status | Manifest（不変） | Payload 旧 | Payload 新 |
| --- | --- | --- | --- | --- |
| sc01 | INCOMPLETE | `136994dd…` | `2bd6b538…` | `d5af5311dd3d0adb0813830108bd38b52ddf3d52d09f7f1127efde8816cb6006` |
| sc02 | INCOMPLETE | `e94da38f…` | `6913a37d…` | `b973f341aa5a26a1258cf957073a959e9cd02e663af0a4efe0c30437d9f27d05` |
| gate-complete | COMPLETE | `154a3c13…` | `00e09c73…` | `f73279d0cea66d0e979ee3ebc5abea1613ac07b2abc9ffd2191d62db41601d91` |
| gate-not-proven | NOT_PROVEN | `8a5f0761…` | `7013dc11…` | `57f73f8b77a68f505334a44f8d69e4ac6e1b179e1d413599168fc94f035958b1` |
| gate-broken | BROKEN | `5501f8c2…` | `688c8fff…` | `1019315f7c43e1b5b12cc125ca9fcc516082d53773cac1714458f7748a94c08f` |

原因は `iacreview/chain/` への `summary.py`、`cli.py`、`__main__.py` の追加と `__init__.py` の変更による Validator Source の変化だけ。予定の差分は、`expected.json`（Revision 6）と `expected-gate.json`（Revision 4）の `validator_source_sha256`、5つの `payload_sha256`、`note` への追記、`anchor-lineage.json` への R3 の追記（`source_commits` は空。追加する Commit 自身のため。導入 Commit は Git の Tree から導出する規則に従う。`wp0-revision-3.md` §4）。案のファイルは非公開の作業記録（`.agents/`）にある。

## 7. Coverage Gate の失敗（Human Verification、64%）と修正

* 原因: TC-07-07（`test_chain_quickstart.py`）が、Coverage の変数（`COV_CORE_*`、`COVERAGE_*`）を残したまま、Plugin の別 Copy で Quickstart を実行していた。子 Process が Coverage を測る環境（pytest-cov 6 以前の `.pth` Hook）では、その Copy の78ファイル（13,483文）が親の Report に加わり、ほとんど実行されない Code として数えられた。Clone の94%と Copy の約34%の平均が64%になる
* Agent の Sandbox で再現しなかった理由: pytest-cov 7.1.0 は `COV_CORE_*` を出さず、`tests/conftest.py` の `COVERAGE_PROCESS_START` も設定されないため、子 Process は測られない。coverage.py の Hook で子 Process の計測を有効にすると、修正前は Clone の外の78行が Report に加わり、修正後は0行になった
* 修正: Quickstart の子 Process の環境から Coverage の変数を除く（`quickstart_env`）。回帰 Test `test_tc_07_07_the_quickstart_copy_is_never_measured_as_plugin_code` を追加し、CI の必須 Test に加えた（111 → 112）。Production Code、閾値、計測対象、既存 Test は変更していない。Validator Source Digest は不変
* Verifier: Coverage の Report に Clone の外のファイルがあれば FAIL にし、Module ごとの Report を保存し、子 Process の Coverage Hook の有無を記録する

## 9. Anchor の適用と Final Local Acceptance

### 9-1. Human Verification（通常の macOS Terminal、Pin された Tool、§7 の修正後）

Human 提供の結果（Agent は `summary.json` を直接読んでいない）: Full pytest 8,165 PASS / 0 FAIL / 48 SKIP、Coverage 95%、Chain Test 432 PASS（提案 Anchor の Clone B）、Mutation 70 / 70 Kill、Lineage R1 / R2 / R3 PASS、M1・Phase 1 Regression、Security、Determinism、Repository Untouched PASS。Python 3.11 は NOT_VERIFIED。

### 9-2. 適用した Anchor

| ファイル | 適用前 SHA-256 | 適用後 SHA-256 | 変更した Field |
| --- | --- | --- | --- |
| `expected.json` | `cb5c28fb2d33abce1a167696025d164b35f938b47dbb36ce6136c28e2177ed0e` | `99e17c77cfed6bd7d0f09c8eebe9e89e00b3f8c5d7f71995b0d345d0f4e74eba` | `validator_source_sha256`、sc01・sc02 の `payload_sha256`、`note`（Revision 6 の追記のみ） |
| `expected-gate.json` | `7bfcc33981a7a4fd0ff3244d61cf63039c7bd92aea589da52aee10c09327f2b9` | `c932c10e94376ff0bb91b2f72456291877eeede80c2db4f3e17e941aa1e81002` | `validator_source_sha256`、3 Scenario の `payload_sha256`、`note`（Revision 4 の追記のみ） |
| `anchor-lineage.json` | `1598f140e6ecd2ef26e8ca4bc338a6a9b32ea2cd3ec59124e16d0bfe94c3cdf6` | `8880bd5e240830197f9ead206cbead3aba3de84417b97250fb0849c360d1de95` | R3 の追記のみ（R1・R2 の Text は不変） |

3ファイルとも Human Verification で使った提案と byte 単位で一致する。Validator Source は `20f703dc1e6d6044a3f97f2b73a90d4519846869cc34cd7d56ebca0bbf7cfbe7`（導入済みの Source と一致）。構造差分の検査: Key 集合、`expected_format`、Scenario 集合、5 Scenario の `chain_status`・`manifest_sha256` は不変、`note` は旧文の後ろへの追記だけ。Payload の Field 単位の比較で、差は5 Scenario すべて `/validator/source_sha256` だけ（Link Status、Gate の理由コード、`gate_aspects` は不変）。

### 9-3. Lineage

| Revision | Commit（Tree から導出） | 結果 |
| --- | --- | --- |
| R1 | `9f63bfe`、`76e1b51`、`3366208` | 記載と導出が一致、Git Object の Digest・Anchor・Scenario 一致、過去 Validator の実行が今日の Validator と Digest の欄の外で一致 |
| R2 | `ce9bac3`、`f82fc51`、`13ffd2a` | 同上 |
| R3 | 未 Commit（`source_commits: []`） | 作業ツリーと一致。導入 Commit は Commit 後に Tree から導出し、`git log -S '"revision": "R3"'` がその1件だけであることを確認する（未実施） |

### 9-4. Agent Sandbox での再検証（Anchor 適用後、`.venv` Python 3.13.15、cfn-lint なし）

| 項目 | 結果 |
| --- | --- |
| Chain Test | 431件中 FAIL 36、すべて cfn-lint 不在が原因の既知の集合（Human の Clone B と同じ）。Anchor 未更新による失敗は0件 |
| Chain CI Check | exit 42（Tool 不在の Test 失敗）。適用前の exit 44（SOURCE_MISMATCH）は解消 |
| Full pytest + Coverage | PASS 7,883 / FAIL 42 / SKIP 288、Coverage 93.73%（`--cov-fail-under=80` 到達）、Repository 外のファイル0。FAIL は cfn-lint 不在（36）と Socket 拒否（6）。Baseline で PASS し今 PASS しない Test は0件 |
| Mutation | 実行可能な63 / 63 Kill（残り7件は cfn-lint が要る。Human の実行で 70 / 70） |
| RG-1（M1 `evidence_ci_check.py`） | exit 0。native `24f091d1…`、final report `4b1f2c54…`、legacy `731a1846…`、`verified_commits` 5 |
| RG-2・RG-8（変更禁止 Path、`pyproject.toml`） | 差分0件 |
| RG-3（M1 Evidence Test） | 519 PASS |
| RG-5（Phase 1） | PASS |
| RG-6（Determinism、Benchmark、Ground_Truth、Secret scan） | PASS、PASS、17/17、0 finding（768 files） |
| RG-7（ruff / mypy） | Human の実行で基準内。Sandbox では未実行 |
| RG-9（Public Preflight） | PASS（781 files） |
| Python 3.9 | 新規・変更ファイルの構文解析と Summary・CLI の実行（§3）。pytest 全体は Human の `/usr/bin/python3`（3.9.6）で実行 |
| Python 3.11 | NOT_VERIFIED（Interpreter なし） |

## 10. CI への影響（見積もり、NOT_VERIFIED）

* 新規 Test の所要時間は Sandbox で約13秒（Tool の再計算なし）。Tool がある環境では Validator の実行が約40回増える。1回1〜3秒とすると Apple M5 で約1〜2分、macOS Intel（約3.3倍）で約3〜7分の増加。Intel / Python 3.9 の上限90分（見積もり約54分）に収まる見込み
* Chain Job（ubuntu、Python 3.11、上限30分）は、Chain Test（WP2 で約4.5分）に新規 Test と Mutant 11件（各数秒）が加わる
* Required Check の名前、Workflow、Timeout、Branch Protection は変えていない

## 11. Post-PR CI Acceptance

§1〜§10 は PR 作成前の記録で、書き換えていない。本節は PR 作成後の CI の結果を記録する。

### 11-1. 対象

| 項目 | 値 |
| --- | --- |
| PR | #11（Draft、Open、未 Merge）。Base `main` `13ffd2ad`、Head `feature/phase2-m2-wp3` |
| Commit | `dc978062`（WP3 本体、`feat(chain): add WP3 summary CLI and anchor lineage`）、`01862e3a`（`fix(ci): use Ubuntu 24.04 runner for Python 3.9`） |
| CI Run | 48784409652（`pull_request`、Head `01862e3a719ef1005b52193eac11eb854ebd10c7`、run attempt 1、conclusion success） |
| 確認方法 | GitHub REST API（Run と Job の Status・Conclusion・時刻・Runner Label）。Job Log は認証が要るため Agent は読んでいない。Log の内容（Python の Patch Version、Lint の件数）は Human 提供 |

### 11-2. Required Check（main の Branch Protection が要求する10件）

| Check | Conclusion | 所要時間 | Runner Label |
| --- | --- | --- | --- |
| tests (ubuntu-latest, Python 3.9) | success | 24分 | `ubuntu-24.04` |
| tests (ubuntu-latest, Python 3.11) | success | 36分 | `ubuntu-latest` |
| tests (ubuntu-latest, Python 3.13) | success | 28分 | `ubuntu-latest` |
| tests (macos-15-intel, Python 3.9) | success | 85分（上限90分） | `macos-15-intel` |
| tests (macos-latest, Python 3.11) | success | 20分 | `macos-latest` |
| tests (macos-latest, Python 3.13) | success | 24分 | `macos-latest` |
| remediation evidence chain (M2) | success | 11分 | `ubuntu-latest` |
| evidence integrity (M1) | success | 1分 | `ubuntu-latest` |
| determinism (PYTHONHASHSEED=random) | success | 1分 | `ubuntu-latest` |
| repository hygiene | success | 1分未満 | `ubuntu-latest` |

10件すべて success。各 Test Job の「Run the test suite with the coverage floor」（`--cov-fail-under=80`）と「Run the benchmark」の Step も success。

Python 3.11 は CI の2つの Job（Ubuntu、macOS）と Chain Job で PASS した（§9 までの NOT_VERIFIED を解消）。

### 11-3. Ubuntu / Python 3.9

* 経緯: Run 48733419155（Head `dc978062`）で `tests (ubuntu-latest, Python 3.9)` が失敗した。`ubuntu-latest` が Ubuntu 26.04 になり、`actions/setup-python` が CPython 3.9 を取得できず、Test は実行されなかった
* 修正（`01862e3a`）: `runs-on: ${{ matrix.runner || matrix.os }}` とし、この組み合わせだけ `runner: ubuntu-24.04`。Check 名は `matrix.os` から作るので `tests (ubuntu-latest, Python 3.9)` のまま。Branch Protection、Required Check、他の組み合わせ、Timeout、Coverage Floor は不変。`tests/unit/test_ci.py` に4件の Test を追加した
* 結果: Job の Runner Label は `ubuntu-24.04`（API で確認）、Job は success。Python のバージョンは 3.9.25（Human 提供、Job Log の値）

### 11-4. Advisory lint

`lint (advisory)` は failure（Required Check ではない、`continue-on-error` の Advisory Job）。Ruff 40件、mypy 12件で、main の Baseline と同じ件数（Human 提供、Job Log の値）。main の `13ffd2ad`（Run 41385720200）でも同じ Job は failure だった。WP3 による増加はない。

### 11-5. 残る確認事項と制約

* 実 GitHub の E2E（WP5、M2-12）、Approval Authority、Ruleset Enforcement、Merge Readiness、Evidence（Raw）の真正性: NOT_PROVEN のまま。CI の PASS は合成 Chain に対する検証の PASS であり、これらを示さない
* macOS Intel / Python 3.9 の所要時間は85分で、上限90分に近い。今後 Test が増えると Timeout の可能性がある（今回は Timeout を変更していない）
* `dc978062` の Author / Committer の noreply アドレスは `97753529+nobu-13@…`（GitHub の User id 297753529 と一致しない）。履歴は書き換えていない。`01862e3a` 以降は `297753529+nobu-13@users.noreply.github.com`
* PR #11 は Draft のまま。Merge は Human の最終承認による
