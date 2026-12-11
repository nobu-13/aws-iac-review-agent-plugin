# Phase 2 / M2 — WP0 rev3: WP3（Chain Result、Summary、利用手順）の設計の確定

* 状態: **WP0 rev3。WP3 Design Readiness Review と Final Design Review（92/100、Human 承認）の決定を記録する。** 既存 AC の意味は変えず、追加と参照の訂正だけを行う
* 入力: WP3 Design Readiness Review、Final Design Clarification、Human の承認（C1 + C2、Summary、CLI、Test、Mutation、Quickstart、Anchor Lineage）
* 基準: Branch `feature/phase2-m2-wp3`、Baseline `13ffd2adddb5625cb6a7ba5969a5c1dd26275406`（WP2 の Merge Commit）
* 未承認のまま残すもの: 既存 Anchor（`tests/fixtures/chain_replay/expected.json`、`expected-gate.json`）の値の更新。WP3 実装報告で新旧の値を示し、別途 Human が判断する

## 1. 決定事項

| ID | 決定 | 理由 |
| --- | --- | --- |
| W3-1 | C1（既存の Library API `iacreview.chain.validate`）を維持し、C2 として薄い CLI `python3 -m iacreview.chain validate MANIFEST [--repo DIR] [--summary]` を追加する | `m2-work-plan.md` §5 の比較。判定は Library だけが行い、CLI は独自の Security 判断を持たない |
| W3-2 | `explain` と `--output` は作らない | 保存済み Result の再表示は、偽造 Result を COMPLETE と表示させる経路になる。出力先はシェルのリダイレクトで足り、書き込み面を増やさない |
| W3-3 | Summary（`iacreview/chain/summary.py`）は固定文、語彙、Hex の先頭12桁、`status.REASONS` の `unproven` 欄だけで作る。`cause` 欄は出さない | 入力の文字列を出力に写さない。既存の理由文言（`status.py`）は変更しない |
| W3-4 | 見出しは Status ごとに固定する。COMPLETE は `m2-schemas.md` §2-6 の固定文。全 Status の見出しは「Approval authority, rule enforcement and merge readiness are not shown.」で終わる | 非 COMPLETE で安全性を過大に主張しない |
| W3-5 | 内部障害は exit 32、stdout 空、stderr は固定1行と例外の Class 名だけ | 32 は §3-1 の INCOMPLETE。Library の `link_check_error`（INCOMPLETE）、未知の Status を INCOMPLETE とする規則、TC-06-04 と整合する。新しい exit code は作らない |
| W3-6 | Validator Source Digest の方式（`iacreview/chain/*.py` 全件）は変えない | 範囲を変えると既存仕様の変更になる。表示の文言も T-15 の安全性の主張なので、Digest の対象に含めるのが WP0 の意図と一致する |
| W3-7 | 過去の Anchor は新規の `tests/fixtures/chain_replay/anchor-lineage.json` に追記専用で残す | 既存 Anchor を上書きしても過去の値を失わない |

## 2. 参照の訂正（意味は不変）

| 文書 | 旧 | 新 | 根拠 |
| --- | --- | --- | --- |
| `m2-schemas.md` §2-6 | Summary の文言の Test を TC-10-09 | TC-10-10 | Matrix の TC-10-09 は Gate Record Builder の静的検査、TC-10-10 が Summary の文言。実装済みの `test_tc_10_09_the_builder_reads_only_store_evidence_and_git_facts` も同じ |
| `m2-work-plan.md` WP3 の対象 AC | M2-10（TC-10-09、Summary） | M2-10（TC-10-10、Summary） | 同上 |

状態行の更新: `m2-work-plan.md` と `m2-acceptance-test-matrix.md` の冒頭に WP2 の完了（PR #10、Merge Commit `13ffd2ad`、main の CI Run 41385720200 success。GitHub API で確認）を反映した。`m2-work-plan.md` §6 の D-1（新 CLI）と D-8（WP1 の実装開始）の状況を更新し、D-9（WP3 の設計承認）を追加した。

## 3. 追加した Test Case と Mutant

正本は `m2-acceptance-test-matrix.md`（rev3）。既存の TC と Mutant の条件は変えていない。TC-10-10 は既存の行をそのまま正本とする。

| AC | 追加 TC | 追加 Mutant |
| --- | --- | --- |
| M2-06 | TC-06-08〜11（CLI の exit code、入力の誤り、内部障害、stdout / stderr） | MU2-69〜73 |
| M2-07 | TC-07-05〜09（CLI Replay、Summary の決定論、Clean Copy の Quickstart、Anchor Lineage、置換照合） | MU2-68 |
| M2-10 | TC-10-12〜15（非 COMPLETE の見出しと54の理由コード、信頼境界、漏洩、静的検査） | MU2-63〜67（MU2-63 は MU2-29 の Summary 側） |

Mutant の実装済み件数は 59 → 70。既存の59件は変更しない。

## 4. Anchor と Validator Digest

`iacreview/chain/` に `summary.py`、`cli.py`、`__main__.py` を加えると Validator Source Digest は必ず変わり、5 Scenario の Payload Digest も変わる（Payload が Digest を含むため）。

扱い:

1. 過去の Anchor（R1 = WP1 の Revision 2、R2 = WP1 の Revision 5 と WP2 の Gate Anchor）を、Source Commit、Validator Digest、Anchor ファイルの SHA-256、Scenario ごとの Status・Manifest・Payload Digest と共に `anchor-lineage.json` に記録する。値は過去の Git Object から写し、`tests/unit/chain_lineage.py --verify-history`（Full Clone）で再計算できる
2. Lineage は追記専用。Anchor を更新するときは新しい Revision を追記し、その値が新しい Anchor ファイルと一致する（TC-07-08）
   * Revision の Commit は Lineage ファイルから読まず、Git の Tree から導出する: HEAD から到達できる Commit のうち、`iacreview/chain/*.py` の Digest が `validator_source_sha256` に、Anchor ファイルの SHA-256 が `anchor_files` に一致するものすべて（`git rev-list --topo-order --reverse HEAD` の順）。記載された `source_commits` はこの導出結果と一致しなければならない（R1・R2 は一致を確認済み）
   * 最後の Revision は `source_commits: []` とする（Commit は自分自身の id を書けない）。導出結果の最古の Commit が導入 Commit で、`git log -S '"revision": "R3"'` が示す追加 Commit もその1件だけでなければならない。Merge Commit は導出結果に含まれるが、導入 Commit にはならない
   * Lineage が後から編集されても誤った Commit を返さない: 値（Digest、Anchor ファイル、Scenario）を書き換えると、どの Commit の Tree とも一致しなくなるか、導出された各 Commit の Anchor ファイルの Scenario と食い違い、`chain_lineage.py --verify-history` が exit 1 になる。上書きされた Revision の `source_commits` を後から埋めることはしない（導出が正本）
3. 3種類の Evidence を区別する
   * Git Object: 各 Source Commit の `iacreview/chain/*.py` から Digest を再計算し、Anchor ファイルの SHA-256 を照合する
   * 過去の実行: Source Commit の `iacreview/` を Git から一時 Directory に取り出し、別 Process で今日の fixture Chain を検証し、今日の Validator と同じ環境で比べる
   * 置換照合（TC-07-09）: 今日の Payload の `validator.source_sha256` を各 Revision の値に置き換えて、その Revision の Payload Digest と比べる。示すのは「これらの Scenario で Digest の欄の外が一致する」ことだけで、過去の挙動全体の再現は主張しない
4. 既存 Anchor（`expected.json`、`expected-gate.json`）の値の更新は別途 Human 承認を得る。それまで、Anchor の値と現在の Validator Digest を比べる Test（TC-07-01、Gate Anchor の Replay、TC-07-05 (b)、`chain_ci_check.py` の SOURCE_MISMATCH）は失敗する。これは Anchor 未更新が原因の失敗として、他の Regression と区別して報告する

残余リスク: Lineage ファイル、`test_chain_lineage.py` の定数、Validator を同時に書き換える改変は Test では検出できない。Human Review と CODEOWNERS / Required Check（Repository 設定、M2 の対象外）に依存する（`m2-threat-model.md` T-13 と同じ）。

## 5. Summary の信頼境界

| 層 | `check_result` / `render` | 保証しないこと |
| --- | --- | --- |
| Schema integrity | 閉じた形と語彙（Status、Link 名、理由コード、Validator Version、64桁 Hex） | 内容が真実であること |
| Internal consistency | Link Status と理由コード、Chain Status と Link Status、Gate の観点とコード、`not_claimed` の定数、`observed` の定数（NOT_PROVEN）、`metadata.payload_sha256` | その Validator がその Manifest に対して出したこと |
| Evidence integrity | 検査しない（`validate` の再実行だけが Artifact を読み直す） | — |
| Evidence authenticity | 検査しない（M2 では `capture_authenticity` などが NOT_PROVEN） | — |

自己整合した偽造 Result は `check_result` を通る（Test で固定、TC-10-13）。`render` を単独で使えるのは、同じ信頼範囲で `validate` が出した Result（同じ Process、または自分で起動した実行の stdout）に限る。全 Summary の末尾に「This Summary restates one validation run's result. It does not re-read the artifacts and does not show that they are authentic.」を付け、Result の Validator Source が導入済みのものと違う場合は注記を加える（Status は変えない）。

## 6. 内部障害

| 場合 | exit | stdout | stderr |
| --- | --- | --- | --- |
| Evidence の欠落（INCOMPLETE） | 32 | Result | （`--summary` のとき Summary） |
| 内部障害（`validate`、`exit_code`、Summary の例外） | 32 | 空 | `error: internal error (<Class 名>) in python3 -m iacreview.chain validate; no result was written` |
| 引数の誤り | 34 | 空 | usage と固定1行 |
| Manifest が使えない | 34 | Result（`manifest_codes`） | （`--summary` のとき Summary） |

Result は JSON と Summary を組み立て終えてから書く。例外の文言、traceback、Path、入力値は出さない。Class 名が識別子の形でなければ `Exception` と出す。原因の調査は、同じ入力を Library の `validate` で実行して traceback を得る（Quickstart §6）。

## 7. Known Limitations

`docs/v2/phase2/m2/wp3/chain-quickstart.md` §8 に記載した。要点: 実利用向けの Manifest / Evidence の作成手順と Tool は未整備（WP4・WP5 と Roadmap 候補）。Quickstart は合成 Chain。Evidence Authenticity、Approval Authority、Ruleset Enforcement、Merge Readiness は示さない。
