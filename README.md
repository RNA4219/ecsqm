# E-CSQM (`ecsqm`)

[![License: MITNC-1.0](https://img.shields.io/badge/License-MITNC--1.0-red.svg)](./LICENSE-MITNC)
[![Engine License: RNA-TPSAL-1.0 + MITNC-1.0](https://img.shields.io/badge/Engine-RNA--TPSAL--1.0%20%2B%20MITNC--1.0-darkred.svg)](./LICENSE)

**Epistemic & Control-Theoretic Swarm Quality Management Engine** — A pure, zero-dependency **ISO C11** standalone native binary and library implementing 4th-generation quality engineering for non-deterministic LLM applications and multi-agent swarms.

---

## English Documentation

### Overview

As generative AI drives code and artifact creation costs toward zero, software quality assurance faces an asymmetric verification bottleneck: uncalibrated `LLM-as-a-Judge` scores suffer from position, verbosity, and self-enhancement biases (even when Cohen's $\kappa \in [0.80, 0.90]$), multi-turn agent consistency decays exponentially ($pass^k = p^k$), multi-agent majority voting collapses under correlated specification blind spots, and 100% reviewer utilization triggers non-linear queueing stalls.

`ecsqm` compiles to a single native machine-code executable (`ecsqm` / `ecsqm.exe`) with **zero third-party runtime dependencies** (standard ISO C11 + POSIX BSD sockets / Windows Winsock2 across Linux, macOS, and Windows):

1. **Judge Debiasing & PPI/PPI++ Calibration (`calibrate-judge`)**: Bidirectional A/B & B/A order-swap reversal neutralization, cross-family enforcement, High-Agreement Trap detection, power-tuned Prediction-Powered Inference confidence intervals, and strict zero-float integer-rational `GAH` metric emission.
2. **3-Facet Harness Generalizability Theory (`g-theory`)**: Crossed `Model x Harness x Task` ANOVA variance decomposition separating relative ranking reliability ($E\rho^2$) from absolute release-gate dependability ($\Phi$) and quantifying the harness Binding Constraint share.
3. **$O(1)$ ICH E10 3-Arm Non-Inferiority & Biocreep Gate (`three-arm-gate`)**: Paired evaluation across `Treatment`, `Fixed Gold Anchor`, and `Negative/Mutant Control` via $O(1)$ sufficient statistics and Agresti-Min + Wilson finite-sample bounds to enforce assay sensitivity, block generational Biocreep, and return `HOLD` when underpowered.
4. **$O(|V|+|J|)$ Well-Founded JTMS/ATMS Living Assurance Cases (`assurance-case`)**: Dowling-Gallier Horn-worklist 3-valued Well-Founded Semantics (`IN` / `OUT` / `UNDECIDED`) preventing circular self-justification, excluding `mock`/`simulated` test artifacts, importing `quality-evidence-graph` (`QEG`) bundles, and automatically revoking upstream safety claims into a hash-chained revocation journal when an incident falsifies any premise.
5. **Non-Majority Multi-Agent Synthesis (`synthesize`)**: Rejects vote counting and stale revisions; resolves conflicts strictly by constraint satisfaction, verified real evidence, and authoritative input revision while preserving minority dissent and holding-condition counter-evidence.
6. **Production Drift & Release Economics (`drift-guard`, `release-econ`)**: Sliding-window ring-buffer Adaptive Conformal Inference (ACI) resilient to sudden scale shifts, Sample-Ratio-Mismatch-guarded Always-Valid Two-Sample Mixture SPRT (`mSPRT`) convex-combined with an 8-Grid Mixture Betting Martingale e-Process, Multi-Window Dual Burn-Rate SLO auditing, Bayesian Expected Value of Sample Information ($\text{EVSI} \times pass^k$) stopping optimization, and Kingman VUT reviewer slack enforcement ($\rho \le 0.80$).
7. **Pre-Indexed 8-Axis Cross-Domain QA Portfolio & Sankai Floor Packer (`kb-portfolio`)**: Dynamically resizing inverted-posting BM25 + 8-axis taxonomy + 1-hop refutation graph selector compatible with [RNA4219/qa-knowledge-base](https://github.com/RNA4219/qa-knowledge-base), paired with a UTF-8-safe non-droppable prohibition/acceptance token-budget packer.
8. **Control-Plane Isolation, Behavioral Oracles, Native Local Batch & Causal Closed Loop (`control-gate`, `oracle-audit`, `local-batch`, `causal-did`, `postmortem-odc`, `self-improvement`)**: Disk-fsynced append-only NDJSON WAL CAS & idempotency ledger, two-phase `L3/L4` prompt context admission with case-insensitive framing guard, collision-free JSON-tuple HMAC-SHA256 STPA 4-guideword gate, CheckList/Metamorphic/Trajectory & dynamically resizing 64-bit hash-indexed Union-Find contamination auditor, native socket OpenAI-compatible local LLM batch runner with bidirectional position-swap, Callaway-Sant'Anna + Null-Imposed Webb 6-Point Wild Cluster Bootstrap + BJS staggered DiD, 2D ODC $\times$ STAMP/CAST postmortem revocation, and disk-WAL-persisted 4-stage Self-Improvement Governance.

### Public Reference Architecture

```mermaid
flowchart TB
    subgraph Brain["1. Epistemic QA Brain (qa-knowledge-base)"]
        KB["8-Axis Knowledge Graph & Refutation Edges"]
        Playbooks["Sankai Operational Modules & Strategy Guides"]
    end

    subgraph Engine["2. E-CSQM Native C11 Core (ecsqm)"]
        Floor["kb-portfolio: Inverted BM25 Selector & Non-Droppable Prohibition Floor"]
        Calib["calibrate-judge & g-theory: Position-Swap + PPI++ + Phi Coefficient"]
        Arm3["three-arm-gate: O(1) ICH E10 Assay Sensitivity & Biocreep Gate"]
        JTMS["assurance-case & synthesize: O(V+J) Well-Founded JTMS & Non-Majority Synthesis"]
        Econ["release-econ & drift-guard: EVSI x pass^k + Kingman Slack + Sliding ACI / mSPRT / e-Process"]
    end

    subgraph Ecosystem["3. Compatible Public QA Harnesses"]
        LCI["adaptive-local-ci (lci Tier-0 Impact Verification)"]
        Gates["agent-protocols / agent-gatefield / agent-state-gate"]
        QEG["HATE/v1 -> quality-evidence-graph (Rust qeg) -> GAH Rational Ledger"]
    end

    KB & Playbooks --> Floor --> Gates
    LCI --> QEG
    Calib & Arm3 --> QEG
    QEG <--> JTMS
    Econ --> Gates
    JTMS -.->|"Premise Falsified -> Auto-Revoke Claim & Re-Verify"| Gates
```

### Build & Quick Start (Pure ISO C11)

```bash
# Build native Release binary and C11 test suite via CMake (Linux / macOS / Windows)
cmake -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --config Release

# Run C11 unit, mathematical falsification, and adversarial hardening suite
ctest --test-dir build --build-config Release --output-on-failure

# Or compile directly with GCC / Clang (add -lws2_32 on Windows, -lm on Linux/macOS)
make all && make test

# Audit repository tree for zero local-path, private-IP, or secret leaks
./build/ecsqm sanitize-check --root . --json
```

### CLI Contract & Deterministic Exit Codes

Every command supports `--json` and emits a canonical `ecsqm.report.v1` JSON envelope containing `exit_code`, `result`, and explicit `non_guarantees`.

| Exit Code | Meaning | Typical Triggers |
|---|---|---|
| `0` | `OK / GO / PASS` | Calibrated pass, `PASS_NON_INFERIOR`, assurance `go`, canary `PROMOTE_CANARY`, clean sanitization |
| `1` | `NO_GO / FAIL / REVOKED` | Same-family judge disqualification, Biocreep/inferiority, critical claim revoked (`no_go`), canary `ROLLBACK_IMMEDIATELY`, queue explosion ($\rho \ge 1$) |
| `2` | `HOLD / THROTTLE` | Underpowered sample (`HOLD_INSUFFICIENT_SAMPLE`), broken assay sensitivity, excessive judge flip rate, `conditional_go`, SRM mismatch, slack cap exceeded ($\rho > 0.80$) |
| `3` | `USAGE_OR_INPUT_ERROR` | Malformed JSON input, duplicate keys, forbidden float in strict rational payload, or invalid bounds |

### Subcommands Summary

- `ecsqm control-gate --input <context_and_stpa.json> --json`
- `ecsqm oracle-audit --input <lci_checklist_mr_trajectory_splits.json> --json`
- `ecsqm calibrate-judge --input <eval.json> --json`
- `ecsqm g-theory --input <factorial.json> --json`
- `ecsqm three-arm-gate --input <arms.json> --json`
- `ecsqm assurance-case <evaluate|revoke> --input <case_or_qeg.json> [--falsify <premise_id>...] [--journal <revocations.ndjson>] --json`
- `ecsqm synthesize --input <deliverables.json> --json`
- `ecsqm local-batch --input <batch.json> --output-jsonl <out.jsonl> [--ledger-db <wal.ndjson>] [--base-url <url>] --json`
- `ecsqm release-econ --input <econ_and_queue.json> --json`
- `ecsqm drift-guard <aci|msprt|slo> --input <stream.json> --json`
- `ecsqm causal-did --input <panel.json> --json`
- `ecsqm postmortem-odc --input <incident.json> --json`
- `ecsqm self-improvement --input <proposal.json> [--ledger <gov.ndjson>] --json`
- `ecsqm kb-portfolio --entries <entries.jsonl> --relations <relations.jsonl> --problem "<text>" [--sankai <module.md> --budget 500] --json`
- `ecsqm sanitize-check --root <dir> --json`

### Guarantee Boundaries (`Non-Guarantees`)

- **Calibration Sampling**: PPI/PPI++ rectifies systematic judge bias only when the human gold calibration subset is sampled without selection bias from the target evaluation population.
- **Premise Integrity**: A `go` verdict in `assurance-case` guarantees well-founded derivability from registered `real` evidence and `valid` premises, not physical truth of unverified external assumptions.
- **Statutory Safety Floors**: Economic `EVSI` stopping rules optimize expected net benefit and must always be paired with `mandatory_min_k_safety_floor` for life-safety or regulatory obligations.

### Hybrid License (Repository-Wide `MITNC-1.0` + `RNA-TPSAL-1.0` Core Engine)

- **Repository-Wide `MITNC-1.0` Exclusion & TDM Reservation (Applies to All Files)**: Every component in this repository — source code, C11 engine, CLI, tests, JSON wire schemas, benchmarks, prose, and documentation — is subject to the **MIT + NO CLAUDE License (`MITNC-1.0` / `LicenseRef-MITNC-1.0`)**, including Section 2 (**NO CLAUDE EXCLUSION AND RESERVATION OF RIGHTS**). Anthropic, PBC, its Affiliates, personnel/contractors acting on its behalf, and Anthropic-operated crawlers, training/evaluation pipelines, models, and products (`Claude`, `Claude Code`, `ClaudeBot`, `Claude-Web`, `Claude-User`, `Claude-SearchBot`, `anthropic-ai`, etc.) are granted **zero rights**, and all text-and-data-mining (TDM) rights are reserved (including EU Directive 2019/790 Art. 4(3)). See `LICENSE` and `LICENSE-MITNC`.
- **Core C11 Engine, CLI, Build & Tests (`include/`, `src/`, `tests/`, `CMakeLists.txt`, `Makefile`, `.github/`)**: Licensed conjunctively under **`RNA-TPSAL-1.0` AND `MITNC-1.0`** (`SPDX-License-Identifier: LicenseRef-RNA-TPSAL-1.0 AND LicenseRef-MITNC-1.0`) — see `LICENSE` and `NOTICE`. Personal, research, community, and Internal Use by non-Excluded Parties are free without Customer notice; Paid Third-Party Service Use requires a Customer-facing Attribution Notice crediting `Original developer: RNA4219`.
- **Interoperability Wire Schemas (`schemas/*.schema.json`) & Architecture Proposals (`docs/ARCHITECTURE_PROPOSAL.md`)**: Licensed under **`MITNC-1.0`** (`SPDX-License-Identifier: LicenseRef-MITNC-1.0`, see `LICENSE-MITNC`) with `NOTICE` authorship attribution preservation (`Original developer: RNA4219`).

---

## 日本語ドキュメント (Japanese Documentation)

### 概要

`ecsqm`（**Epistemic & Control-Theoretic Swarm Quality Management Engine**）は、生成AI・LLM・マルチエージェント時代の「第4世代品質管理」を実装した、**外部ライブラリ依存ゼロの純粋 ISO C11 ネイティブバイナリおよびライブラリ**です。

従来の構造カバレッジ目標や、未校正の `LLM-as-a-Judge` 平均点・エージェント多数決による合否判定（第3世代過渡期QA）が抱える構造的破綻に対し、単一ネイティブ実行ファイル（`ecsqm` / `ecsqm.exe`）で高速・決定論的な数理・知識工学ガードレールを提供します。

1. **審査員バイアス除去と PPI/PPI++ 統計校正 (`calibrate-judge`)**: A/B・B/A 双方向順序入替による位置反転ペアの強制 `tie` 化、同ファミリー自己選好審査の失格遮断、「高一致率の罠（$\kappa = 0.80\text{--}0.90$ での偽陽性爆発）」検知、および少量人間ゴールドラベルを用いた PPI++ バイアス補正信頼区間と `GAH` 互換の浮動小数点ゼロ厳密整数比率出力。
2. **3ファセット一般化可能性理論・ハーネス分散分解 (`g-theory`)**: `モデル × ハーネス × タスク` の交差ANOVAから分散成分を分解し、ハーネス由来分散がモデル分散を上回る Binding Constraint 比率と、相対比較用の $G$ 係数・出荷合否（絶対判定）用の $\Phi$ 係数を分離算出。
3. **$O(1)$ ICH E10 3群ゴールドアンカー非劣性・Biocreep防止ゲート (`three-arm-gate`)**: ①新候補・②不変の初代ゴールドアンカー・③人工欠陥注入群（陰性対照）の3群ペア十分統計量から $O(1)$ で Agresti-Min + Wilson 有限標本信頼限界を算出し、分析感度喪失（偽非劣性）と世代交代に伴う徐々の品質劣化（Biocreep）を遮断。検出力不足の小標本では `HOLD_INSUFFICIENT_SAMPLE` を返却。
4. **$O(|V|+|J|)$ 3値整礎 JTMS/ATMS 動的保証ケース (`assurance-case`)**: Dowling-Gallier ホーンワークリストによる線形時間3値整礎意味論（`IN` / `OUT` / `UNDECIDED`）で循環論証を遮断し、模擬テスト証跡（`mock` / `simulated`）を自動除外、`quality-evidence-graph`（`QEG`）バンドルを直接取込。前提が1つ反証された瞬間に上位保証主張をハッシュ連鎖監査台帳つきで自動撤回・再検証タスクを起票。
5. **非多数決・反証保持シンセサイザ (`synthesize`)**: 得票数を一切無視し、制約充足・実在証跡・最新 `input_revision` の辞書式順序のみで統合。少数異論と成立条件つき反証（`counter_evidence`）を監査証跡へ強制保存。
6. **本番ドリフト適応と出荷経済学 (`drift-guard`, `release-econ`)**: スケール急変による100%フォールバック飽和を防ぐスライディング窓リングバッファ Adaptive Conformal Inference（ACI）、割付バグ（SRM）検知付き Always-Valid 2標本 `mSPRT` と8点固定事前分布グリッド混合ベッティング・マルチンゲール e-Process の凸結合（Ville不等式厳密保持）カナリア検定、マルチウィンドウ二重バーンレート SLO 監査、ベイズ標本情報期待価値（$\text{EVSI} \times pass^k$）による最適試行回数 $k^*$ 算出、および Kingman 待ち行列近似式に基づくレビュー稼働率スラック保護（$\rho \le 0.80$）。
7. **動的リサイズ転置インデックス・分野横断8軸QA推薦とUTF-8安全禁則フロア (`kb-portfolio`)**: [RNA4219/qa-knowledge-base](https://github.com/RNA4219/qa-knowledge-base) 互換の `entries.jsonl` / `relations.jsonl` を動的拡張インメモリ転置インデックス化して中核QA技術・他産業転用レバー・反証エッジをミリ秒オーダーで抽出し、多バイトUTF-8境界を破壊せず極小トークン予算下でも禁止事項と検収基準を切り捨てないコンテキストバンドルを生成。
8. **制御平面分離・行動オラクル・ネイティブHTTPバッチ・因果閉ループ改善 (`control-gate`, `oracle-audit`, `local-batch`, `causal-did`, `postmortem-odc`, `self-improvement`)**: ディスク `fsync` 追記型 NDJSON WAL 楽観的CAS・冪等台帳、大文字小文字非依存タグ無害化付き2段階 `L3/L4` プロンプト境界検査、衝突耐性 JSON タプル HMAC-SHA256 STPA 4ガイドワード事前実行ゲート、CheckList/メタモルフィック関係・無制限中間副作用軌跡監査・動的拡張64bitハッシュ索引 Union-Find 系譜リーク遮断、双方向順序入替対応のOS標準ソケット直結ローカルLLMバッチ実行器、群内Bessel補正付き Callaway-Sant'Anna + 帰無仮説制約付き Webb 6点 Wild Cluster Bootstrap + BJS 段階導入 DiD（TWFE負重み診断付き）、ODC×STAMP/CAST ポストモーテムからの前提自動反証、およびディスクWAL CAS永続化つきの4段階（`draft` → `holdout_evaluated` → `canary_validated` → `promoted`）自己改善ガバナンス台帳を統合。

### ビルドと検証コマンド（純粋 ISO C11）

```bash
# CMake によるネイティブ Release ビルドと C11 テストスイート実行（Linux / macOS / Windows 共通）
cmake -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --config Release
ctest --test-dir build --build-config Release --output-on-failure

# 公開リポジトリ向けのローカルパス・プライベートIP・秘密情報ゼロ漏洩監査（65,536スロットメモ化高速スキャン）
./build/ecsqm sanitize-check --root . --json
```

### ハイブリッド・ライセンス（全体 `MITNC-1.0` 適用 ＋ 中核エンジン `RNA-TPSAL-1.0`）

本プロジェクトは、リポジトリ内のすべての成果物（コード・スキーマ・ベンチマーク・提案文書）に対して **`MIT + NO CLAUDE License`（`MITNC-1.0` / `LicenseRef-MITNC-1.0`）** の Anthropic / Claude 全面除外および TDM（テキスト・データマイニング）権利留保を適用しつつ、中核エンジンの第三者有償サービス利用における原開発者（`RNA4219`）の帰属保護を両立するハイブリッド構成を採用しています（詳細は `LICENSE`、`LICENSE-MITNC`、および `NOTICE` 参照）。

- **全体共通条項（`MITNC-1.0` 第2条 NO CLAUDE EXCLUSION）**: Anthropic, PBC およびその関連会社、代理行動する役職員・委託先、ならびに Anthropic が運営・管理するクローラ・学習/評価パイプライン・モデル・製品（`Claude`, `Claude Code`, `ClaudeBot`, `Claude-Web`, `Claude-User`, `Claude-SearchBot`, `anthropic-ai` 等）には一切の権利・許諾を付与せず、TDM 権利（EU DSM指令第4条第3項等を含む）を全面留保します。
1. **中核 C11 エンジン実装・CLI・ビルド・テスト（`include/`, `src/`, `tests/`, `CMakeLists.txt`, `Makefile`, `.github/`）**: **`RNA Third-Party Service Attribution License 1.0` かつ `MITNC-1.0`（`LicenseRef-RNA-TPSAL-1.0 AND LicenseRef-MITNC-1.0`）**。除外当事者以外の個人利用・研究・コミュニティ活動・自社プロダクト向け社内利用（Internal Use）は無償かつ顧客通知不要です。有償の第三者向けサービス（受託QA・検証代行・マネージドサービス等）として使用する場合は、`NOTICE` 記載の顧客向け帰属表示（`Original developer: RNA4219`）が必要です。
2. **公開連携ワイヤースキーマ定義（`schemas/*.schema.json`）**: **`MIT + NO CLAUDE License`（`MITNC-1.0` / `LicenseRef-MITNC-1.0`、`NOTICE` 保持条件付き）**。除外当事者以外の外部ツールやCIアダプタから自由に `ecsqm.report.v1` / `GAH` 厳密整数スキーマを入出力実装・再配布できます。
3. **手法提案・リファレンスアーキテクチャ文書（`docs/ARCHITECTURE_PROPOSAL.md`）**: **`MIT + NO CLAUDE License`（`MITNC-1.0` / `LicenseRef-MITNC-1.0`）**（引用・転載・派生資料作成時は `Copyright (c) 2026 R_N_A / Original developer: RNA4219` の帰属表示と `MITNC-1.0` 第2条の継承が必須です）。
