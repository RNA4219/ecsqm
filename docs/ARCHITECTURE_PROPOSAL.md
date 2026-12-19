# LLM時代の世代を変える品質管理：認識論的・制御理論的スウォーム品質管理（E-CSQM）の提案

> **License (`SPDX-License-Identifier: LicenseRef-MITNC-1.0`)**: This methodology and reference architecture specification document is licensed under the **MIT + NO CLAUDE License (`MITNC-1.0`)** (see `LICENSE-MITNC` and `NOTICE`). Citations, adaptations, and redistributions by non-Excluded Parties must preserve `Copyright (c) 2026 R_N_A (Original developer: RNA4219)` and `MITNC-1.0` Section 2 (`NO CLAUDE EXCLUSION AND RESERVATION OF RIGHTS`; zero rights granted to Anthropic, PBC / Claude / ClaudeBot and full TDM opt-out).

本提案書は、品質管理（QC）・品質保証（QA）・品質マネジメント（QM）の14主要領域と10周辺学問領域（556知識エントリ・778関係エッジ・書誌754件・Sankai手順45編）を体系化した公開知識基盤 [RNA4219/qa-knowledge-base](https://github.com/RNA4219/qa-knowledge-base) と、契約・状態排他・コンテキスト送達証明・独立検収・証跡グラフを担う公開マルチエージェントOSS群を統合し、**LLM・自律エージェント時代の品質管理を第3世代（過渡期）から第4世代へ進化させる手法と組織方針**を定義するものである。

> [!IMPORTANT]
> **設計の基本立場（Epistemic Brain × Deterministic Control Spine）**
> LLMや自律エージェントの非決定性を「より賢いプロンプト」や「LLM同士の多数決」だけで抑え込むことは原理的にできない。**「どの前提条件の下でどの検証技法と測定尺度が成立し、どこで破綻するか」を推論する認識頭脳（`qa-knowledge-base`）**と、**「契約・CAS排他・送達証明・3段ゲート・独立検収・実実行証跡グラフ」を強制する決定論的制御骨格（純粋 ISO C11 ネイティブエンジン `ecsqm` および公開Swarm品質ハーネス群）**を直結することが第4世代品質管理の核心である。

---

## 1. なぜ今「品質管理の世代交代」が必要なのか

LLMと自律コーディングエージェントの普及により、**「コード・設計・テストケースを生成する限界費用」はほぼゼロへ低下した一方、「非決定的な出力・長期状態遷移・外部ツール副作用の正当性を検証する費用」は指数関数的に増大**している（検証の非対称崩壊）。

`qa-knowledge-base` に収録された35件の一次文献反証エッジ（`refutes`）および実証研究は、従来のソフトウェアQAだけでなく、現在広まっている「素朴なAI活用QA（第3世代）」が構造的に破綻していることを示している。

### 品質管理の4世代進化マトリクス

| 世代 | 主軸パラダイム | 合否判定の根拠 | 構造的な破綻理由（一次文献・反証根拠） |
|---|---|---|---|
| **第1世代** 定型検査・文書主義 | 手動スクリプト網羅・旧CSV・紙証跡承認 | 定型テスト手順書の消化率100%・監査書類の有無 | 外発的同型化による**儀礼的適合**（`Boiral 2007`）。高リスク変化点への思考集中を阻害（`FDA CSA` が旧CSVを否定）。 |
| **第2世代** CI自動化・構造カバレッジ主義 | 単体/E2E自動テスト量産・行/MC/DCカバレッジ目標 | カバレッジ80〜100%達成・E2E全件Green | スイート規模統制下でカバレッジと欠陥検出力の相関は弱い（`Inozemtseva 2014`）。弱いオラクル下のMC/DC自動生成はランダム入力に劣る（`Gay 2015`）。部品十分性は結合体へ合成されない（`Weyuker 1986`）。FlakyテストがSafe RTS前提を破壊（`Parry 2022`）。 |
| **第3世代（現行過渡期）** 素朴なLLM審査員・多数決QA | 未校正LLM-as-a-Judge・エージェント多数決・単発 `pass@1` | Judge平均スコア・3エージェント投票一致・リーダーボード精度 | 位置/冗長/自己選好バイアスと **$\kappa=0.85$ 高一致率の罠**（未校正信頼区間の偽陽性爆発）。**ハーネス分散＞モデル分散**（`Zhang et al. 2026`）。$pass^k$ の指数減衰（`Yao 2024`）。共通バイアスによる多数決同時崩壊（`Knight & Leveson 1986`）。生成速度急増による**人間レビュー待ち行列の無限大爆発**（`Kingman VUT`）。 |
| **第4世代（本提案）** **認識論的・制御理論的スウォーム品質管理 (E-CSQM)** | **認識頭脳 (`qa-knowledge-base`) × 純粋C11決定論的制御・証跡骨格 (`ecsqm` + 公開Swarm OSS群)** | **Tier 0 決定論優先 + PPI++校正区間 + $\Phi$係数 + 3段State-Gate + 非多数決反証保持 + QEG/GAH + JTMS動的保証ケース** | 単一手法の盲点を「成立条件つきの反証グラフ」で相互補完し、AIの非決定性を決定論的CAS・送達証明・権限隔離・統計的被覆保証の制御ループ内に封じ込める。 |

---

## 2. 公開統合アーキテクチャ（Public OSS Reference Architecture）

以下の統合アーキテクチャは、すべて公開仕様・公開OSSコンポーネントのみで構成されている。

```mermaid
flowchart TB
    subgraph Brain["1. Epistemic QA Brain (qa-knowledge-base)"]
        KB["556 Knowledge Entries & 778 Edges (SQLite FTS5 + 8-Axis Taxonomy)"]
        Refute["35 Refutation & 60 Competition Edges (Explicit Holding Conditions)"]
        Playbooks["45 Sankai Operational Modules & 5 Tsuzuri Strategy Guides"]
        MetaQA["Meta-QA Quality-Density Auditor (Volume-Bias Dilution Penalty)"]
    end

    subgraph BuildPlane["2. Build-Plane Skill & Portfolio Compilation"]
        Recommend["ecsqm kb-portfolio: Cross-Domain QA Portfolio Selector"]
        SankaiComp["sankai + workflow-cookbook Compiler (Non-Droppable Prohibition & Acceptance Floor)"]
        Contracts["agent-protocols v2 Schema Registry (IntentContract / TaskSeed / Acceptance / Evidence)"]
    end

    subgraph ContextState["3. Verified Context, KV-Cache & Authoritative State Plane"]
        TaskState[("agent-taskstate / ecsqm WAL (Workspace Lease + Revision CAS)")]
        Memx["memx-resolver + Babelea-Genius (Scoped Memory / <1ms Pack / MUC TrustLedger)"]
        Uketori["uketori + sakiyomi + ecsqm control-gate (Bi-Temporal Factlog / L3-L4 Delivery Proof)"]
    end

    subgraph ControlExec["4. Multi-Agent Swarm Execution & 3-Stage Gate Plane"]
        PreGate["In-Process 3-Stage Gate: agent-gatefield -> agent-state-gate (ApprovalBinding)"]
        Tier0["Tier 0 Deterministic Verification: adaptive-local-ci (lci) + ecsqm oracle-audit"]
        TierLLM["Tier 1..N Escalation: Calibrated Multi-Family Judge (ecsqm calibrate-judge / g-theory)"]
    end

    subgraph Assurance["5. Independent Acceptance & Living Assurance Plane"]
        BlindQA["Read-Only Blind Inspector + manual-bb-test-harness (Adversarial Falsification)"]
        Synth["ecsqm synthesize: Non-Majority Evidence Synthesizer (Dissent Kept)"]
        QEG["HATE/v1 -> quality-evidence-graph (Rust qeg: 21 DQ Rules & Mock Exclusion) -> GAH Ledger"]
        LivingAC["ecsqm assurance-case: O(V+J) Well-Founded JTMS Automatic Claim Revocation"]
        GovLoop["ecsqm self-improvement + three-arm-gate + drift-guard (ACI / mSPRT / e-Process / DiD)"]
    end

    KB & Refute --> Recommend
    Playbooks --> SankaiComp
    MetaQA -.->|"Audit & Evidence Ceiling"| KB
    Recommend & SankaiComp & Contracts --> Uketori
    TaskState <--> PreGate
    Memx --> Uketori
    Uketori --> PreGate
    PreGate --> Tier0
    Tier0 -->|"Escalate Only If Non-Deterministic"| TierLLM
    Tier0 & TierLLM --> BlindQA --> Synth --> QEG --> LivingAC --> GovLoop
    LivingAC -.->|"Premise Falsified -> Auto-Revoke Claim & Re-Verify"| TaskState
    GovLoop -.->|"Human-Approved Calibration & Postmortem Findings"| KB
```

### 公開OSSコンポーネント対応マップ

| アーキテクチャ層 | 公開リポジトリ | 役割と単一正本（Source of Truth） |
|---|---|---|
| **認識・反証・戦略層** | [RNA4219/qa-knowledge-base](https://github.com/RNA4219/qa-knowledge-base) | 8軸分類知識・成立条件つき反証エッジ・手法推薦CLI（`qa_kb.py`）・質的密度メタ監査（`meta_qa.py`）の正本 |
| **中核数理・統計・保証エンジン層** | [RNA4219/ecsqm](https://github.com/RNA4219/ecsqm) | 外部依存ゼロ純粋 ISO C11 単一バイナリ（PPI++校正・G理論 $\Phi$・$O(1)$ 3群非劣性・$O(\|V\|+\|J\|)$ JTMS撤回・スライディング窓ACI・mSPRT/e-Process・Wild Bootstrap DiD・STPA制御ゲート） |
| **手順溶解・運用統治層** | [RNA4219/sankai](https://github.com/RNA4219/sankai), [RNA4219/workflow-cookbook](https://github.com/RNA4219/workflow-cookbook) | 手順の分解・理解・溶解（禁則と検収基準の分離）、Birdseye段階読込、Review-Only自己改善スキーマ（`self-improvement/v1`） |
| **状態・記憶・送達証明層** | [RNA4219/agent-taskstate](https://github.com/RNA4219/agent-taskstate), [RNA4219/memx-resolver](https://github.com/RNA4219/memx-resolver), [RNA4219/uketori](https://github.com/RNA4219/uketori), [RNA4219/sakiyomi](https://github.com/RNA4219/sakiyomi), [Babelea/Babelea-Genius](https://github.com/Babelea/Babelea-Genius) | タスク状態・revision CAS（`agent-taskstate`）、文書鮮度・読了連鎖（`memx-resolver`）、双時間事実台帳と `L3/L4` 送達生存証明（`uketori`）、3層KV先読み（`sakiyomi`）、形式矛盾抽出・`TrustLedger`（`Babelea-Genius`） |
| **契約・3段ゲート・ローカルCI層** | [RNA4219/agent-protocols](https://github.com/RNA4219/agent-protocols), [RNA4219/agent-gatefield](https://github.com/RNA4219/agent-gatefield), [RNA4219/agent-state-gate](https://github.com/RNA4219/agent-state-gate), [RNA4219/adaptive-local-ci](https://github.com/RNA4219/adaptive-local-ci) | v2契約JSON Schema（`agent-protocols`）、状態空間・禁忌判定（`agent-gatefield`）、差分・文脈束縛 `ApprovalBinding`（`agent-state-gate`）、変更影響テスト選択と9状態Evidence Gate（`lci`） |
| **独立検収・証跡グラフ・劣化監視層** | [RNA4219/manual-bb-test-harness](https://github.com/RNA4219/manual-bb-test-harness), [RNA4219/harness-auto-test-evidence](https://github.com/RNA4219/harness-auto-test-evidence), [RNA4219/quality-evidence-graph](https://github.com/RNA4219/quality-evidence-graph), [RNA4219/guardrail-assurance-harness](https://github.com/RNA4219/guardrail-assurance-harness) | ブラックボックス観点Gate（`manual-bb-test-harness`）、証跡正規化（`HATE/v1`）、21失格規則と模擬テスト自動除外（Rust `qeg`）、整数有理数比率による検査系劣化監視台帳（`GAH`） |

---

## 3. 世代を変える6大品質管理手法（6 Core Methodologies）

### 手法1：【仕様・オラクル層】多層変容オラクルと「削除不可禁則フロア」送達証明
正解が一意に定まらない生成AI出力や並行分散仕様に対し、「期待文字列との一致」や「構造カバレッジ数値」に頼るテスト設計を廃止する。

1. **4層オラクル・ポートフォリオの編成**:
   - **行動摂動行列（CheckList: MFT / INV / DIR）**: 最小機能（MFT）、意味保存置換での出力不変性（INV）、否定・条件強化に対する単調変化（DIR）を行列化する。
   - **メタモルフィック関係（MR）と差分オラクル**: 個別正解ラベルが不在の領域では、入力変換 $T(x)$ に対する出力関係 $R(f(x), f(T(x)))$ および異実装間の差分テストをオラクルに据える。
   - **終端環境状態オラクル（Stateful DB Oracle）と完全トレース監査**: エージェント評価では自然言語応答だけでなくバックエンドDB終端状態を決定論的に検査し、同時に途中ターンでの不正副作用（ロールバック不能な外部送信等）をトレースで遮断する。
   - **汚染耐性動的ホールドアウト**: 事前学習コーパス混入を防ぐため、モデル公開日以降の動的生成課題とカナリア文字列を併用し、Union-Find 系譜管理で派生課題リークを遮断する。
2. **Build-Plane Sankai 禁則予約と `L3/L4` 送達生存証明**:
   - `sankai` 規律に基づき手順をビルド時に構造化断片へ分解し、低トークン予算（500 tok 等）に圧縮した状況でも**禁止事項（`prohibition`）と受入基準（`acceptance`）を削除不可フロアとして100%予約注入**する。
   - さらに二段階送達保証（`L3_ADMITTED` 保守的BPE上限検査・`L4_CONTEXT_PRESENT` 権威 `[system]` プレフィックス内の禁則生存証明）を通し、「プロンプトに入れたつもりの安全制約が切り詰めで消滅していた」幻影送達を `0件` に防ぐ。

---

### 手法2：【測定・評価器層】Tier 0 決定論優先・PPI++ 人間監査校正・ハーネス分散の $\Phi$ 係数分解
LLM-as-a-Judge の生スコアや順序尺度の平均値で品質を語る運用を全面的に禁止する。

1. **Tier 0 決定論ゲート最優先原則**:
   スキーマ整合、型・AST、権限境界、DB状態一致、変更影響テスト（`adaptive-local-ci`: `lci run --adaptive --sub-package --trace-deps`）など決定論的に判定可能な領域（Tier 0）へ確率的LLM審査員を使うことを禁じる。
2. **双方向入替・異ファミリー審査・PPI/PPI++（予測駆動推論）統計校正**:
   自由記述や意味的忠実性でLLM審査員を使う場合は、(a) 評価対象と**異なるモデルファミリー**を審査員に選び、(b) A/B提示順を入れ替えた2回実行で判定が反転したペアを `Tie` として位置バイアスを除去し、(c) 無作為抽出した少量の人間ゴールドラベル集合 $\{(X_i, Y_i)\}_{i=1}^n$ と大量の未ラベル評価集合 $\{\tilde{X}_j\}_{j=1}^N$ を組み合わせた **Prediction-Powered Inference（PPI / PPI++）** でバイアス補正済み推定量 $\hat{\theta}_{\text{PPI}}$ と信頼区間を算出する：

$$\hat{\theta}_{\text{PPI}} = \frac{1}{N}\sum_{j=1}^{N} f(\tilde{X}_j) - \frac{1}{n}\sum_{i=1}^{n}\bigl(f(X_i) - Y_i\bigr)$$

> [!WARNING]
> **高一致率の罠（High-Agreement Trap）への警戒**
> 人間とLLM審査員の一致率が Cohen's $\kappa = 0.80\text{--}0.90$ に達していても、残存する約 $10\%$ の系統的バイアス（冗長回答選好や厳格偏りなど）は大標本 $N$ で標準誤差のみが縮むため、未校正のまま検定すると**偽陽性率がかえって最大化する**。Judgeモデルのマイナー更新のたびに人間校正部分集合での再校正を必須とする。

3. **Binding Constraint Thesis と多変量一般化可能性理論（G理論・$\Phi$ 係数）**:
   長期エージェントタスクではモデル差よりも実行ハーネス差が性能分散を支配する（`Zhang et al. 2026`）。モデル $m$ × ハーネス $h$ × 課題 $t$ の交差要因実験を組み、G理論で分散成分を分解する。**相対順位比較には一般化可能性係数 $E\rho^2$（G係数）を、出荷合否ゲート（絶対基準判定）には評価環境全体の甘辛主効果も誤差項に含める依存度指数 $\Phi$（Phi係数）**を使い分ける：

$$\Phi = \frac{\sigma_p^2}{\sigma_p^2 + \frac{\sigma_t^2}{n_t} + \frac{\sigma_h^2}{n_h} + \frac{\sigma_{ph}^2}{n_h} + \frac{\sigma_{pt,e}^2}{n_t n_h}}$$

---

### 手法3：【実行・エージェント統制層】STAMP/STPA 制御ループと制御・データ平面分離
単発成功率 $p = 0.85$ のエージェントであっても、$k = 8$ 回連続で業務不整合を起こさない確率 $pass^k = p^k$ は $0.85^8 \approx 0.272$ まで急落する（`Yao et al. 2024`）。また長期タスクでは、エージェント自身が誤って書き込んだ要約や中間スクリプトを「確定事実」として再読込し誤差を自己増幅させる **Self-Authored Poisoning** が発生する。

1. **制御平面とデータ平面のアーキテクチャ分離（間接プロンプトインジェクション封じ込め）**:
   外部Web・文書・ログを読むデータ処理Workerには書き込み・外部送信権限を与えず、状態変更・高リスク操作はすべてインプロセス3段ゲートおよび衝突耐性 JSON タプル HMAC `ApprovalBinding` を通過させる。
2. **自己生成要約の正本化禁止と Revision CAS**:
   要約メモリを真値として扱うことを禁じ、ワークスペースリースと `revision` CAS、および双時間事実台帳で常に権威正本の最新版と照合する。旧 `revision` に基づく出力はコミット前に機械的に棄却する。
3. **STAMP/STPA による非安全制御アクション（UCA）事前抽出**:
   部品故障ではなく「正常動作する複数エージェント間の相互作用事故」を防ぐため、STPA の4ガイドワード（不提供・誤提供・早すぎ/遅すぎ・継続長すぎ/短すぎ）で制御制約を定義する。

---

### 手法4：【検収・証跡統合層】独立 Blind 検収・非多数決反証統合・JTMS/ATMS 動的保証ケース
同一仕様・同一基盤知識から生成された複数エージェントの多数決は、仕様の曖昧点や認知盲点で同時に同じ誤答へ収束する（`Knight & Leveson 1986` の Nバージョン独立故障仮説反証）。

1. **実装・検収の完全プロファイル分離と模擬証跡の自動失格**:
   実装Workerとは異なるシステムプロンプト・**読取専用権限（書き込み厳禁）**・反証探索観点を持つ独立検収ステップ（および `manual-bb-test-harness`）を必須通過させる。さらに `testExecutionMode != "real"` の模擬・モック証跡は出荷合否根拠から自動除外する。
2. **投票数を無視する非多数決統合**:
   エージェント間の主張が衝突した際は**得票数を一切数えず**、`制約充足 ∧ 実在証跡数 > 0 ∧ 最新 input_revision` の順序のみで判定する。根拠強度が同点の場合は多数決で丸めず未解決保留として追加検証へエスカレーションし、少数異論・成立条件つき反証エッジも監査証跡へ強制保存する。
3. **GSN × JTMS/ATMS × AGM 信念改訂による「生きた動的保証ケース（Living Assurance Case）」**:
   出荷時の安全・品質保証ケースの各主張ノードに対し、依存する環境前提・モデル版・校正集合・テスト証跡を真理維持システム（3値整礎意味論 JTMS）の Justification として記録する。本番障害・モデル更新によって**1つでも前提が反証された瞬間、依存する上位の出荷保証主張をハッシュ連鎖監査台帳つきで自動的に連鎖撤回し、再検証タスクを起票**する。

---

### 手法5：【本番運用・出荷経済学層】ドリフト適応（スライディング窓 ACI × mSPRT / e-Process）と EVSI・Kingman スラック制御
AIコーディング支援がPR生成量を数倍に押し上げた結果、レビュー・QA工程の稼働率 $\rho$ が $100\%$ に近づき、滞留崩壊と形骸承認（ゴム印化）が起きている。

1. **Kingman 待ち行列近似式に基づく「意図的QAスラック義務化」と `lci` 極小バッチ化**:
   検査・レビュー待ち時間 $W_q$ は、到着・処理時間の変動係数と稼働率 $\rho$ に対して非線形に爆発する：

$$W_q \approx \left(\frac{c_a^2 + c_s^2}{2}\right)\left(\frac{\rho}{1 - \rho}\right)\tau$$

   `adaptive-local-ci`（`lci --sub-package --trace-deps`）で変更影響範囲のみに検証バッチを極小化するとともに、**独立検収・人間レビューラインの定常稼働率上限を $\rho \le 0.75\text{--}0.80$ に制度的にキャップ**する。
2. **EVSI（標本情報期待価値）事前コミット型テスト停止判定**:
   高コストな $pass^k$ 反復試行や探索テストを「いつ打ち切るか」は、追加検証が出荷判断を覆して外部失敗損失を回避する期待価値 $\text{EVSI}$ からテスト実行費 $C_{\text{test}}$ と出荷遅延機会損失 $C_{\text{delay}}$ を引いた期待純便益 $\text{ENBS}$ で決定する：

$$\text{ENBS}(k) = \text{EVSI}(k) - \bigl(C_{\text{test}}(k) + C_{\text{delay}}(k)\bigr)$$

3. **本番分布シフト下のスライディング窓 ACI と mSPRT / e-Process カナリア制御**:
   本番での概念ドリフトおよびスコアのスケール急変に対しては、スライディング窓リングバッファ校正と **Adaptive Conformal Inference**（$\alpha_{t+1} = \alpha_t + \gamma(\alpha - \text{err}_t)$）を組み合わせて長期被覆率 $1 - \alpha$ を維持しつつ100%フォールバック飽和を防止する。段階的ロールアウトでは **mSPRT** とノンパラメトリック有界ベッティング・マルチンゲール **e-Process**、およびマルチウィンドウ二重バーンレート SLO で自動ロールバックを駆動する。

---

### 手法6：【自己改善・組織ガバナンス層】Review-Only 改善契約・ICH E10 Biocreep 防止・段階的 DiD・三線モデル
AIシステムやエージェントハーネスを継続改善する際、最も危険なのは「AIがスコアを上げるために受入基準を緩める（Outer-Loop Specification Gaming）」ことと、「世代交代ごとの微小劣化が累積する **Biocreep**」である。

1. **基準自己改変の禁止と Review-Only 4段階分離**:
   受入基準、Gate閾値、権限境界、`ApprovalBinding`、`GAH` 許容限界への自律変更（Unicode エスケープ難読化を含む）はハードコードで遮断する。改善サイクルは `①候補提案 (draft) → ②未見ホールドアウト独立評価 (holdout_evaluated) → ③人間承認 (approved) → ④適用` の4段階に厳格分離する。
2. **95%CI 非劣性ゲート ＋ ICH E10「3群ゴールドスタンダード」による Biocreep 阻止**:
   軽量モデル化やハーネス変更の非劣性検証では、**①新候補（Treatment）・②不変の初代認定ゴールドアンカー（Fixed Gold Anchor）・③既知の人工欠陥注入群（Negative/Mutant Control：検出力確認用）の3群同時評価**を義務づけ、標本不足時は捏造合格を禁じて判定保留（`HOLD_INSUFFICIENT_SAMPLE`）とする。
3. **段階的 DiD（Wild Cluster Bootstrap 併用）による施策因果識別と ODC×STAMP ポストモーテム**:
   - QA施策を複数チームへ段階導入する効果測定では、負の重みバイアスが生じる従来TWFE回帰を禁じ、**Callaway-Sant'Anna (2021) ＋ Rademacher Wild Cluster Bootstrap および Borusyak Imputation DiD** で真の欠陥削減効果を識別する。
   - 障害分析では浅い個人帰責（「ヒューマンエラー」等）を機械的に拒否し、**STAMP/CAST 制御ループ欠陥分析 ＋ 直交欠陥分類（ODC）** から保証ケース前提の自動撤回へ直結させる。

---

## 4. 組織に課す「第4世代品質管理 7大基本方針（QA憲章）」と直交KPI

> [!CAUTION]
> **Goodhart の法則と尺度水準違反の防止**
> いかなる品質指標も単独でノルマ化すれば必ずハッキングされる。すべての管理指標は **表現的測定理論（Fenton 1994）の尺度水準が許容する演算のみ** を用い、必ず**逆方向の歪みを牽制する直交ガードレール指標**と対（ペア）で運用しなければならない。

### 7大基本方針（Must / Must Not）
1. **【Tier 0 優先方針】** 決定論的オラクル（スキーマ、AST、CAS revision、`lci`、終端DB状態）で検証可能な事項に、確率的 LLM-as-a-Judge を使ってはならない。
2. **【未校正スコア・順序平均の禁止方針】** 人間ゴールドラベル（PPI++）で未校正のLLM審査スコア、および順序尺度（S/O/D等）の乗算（RPN）・算術平均を出荷判定根拠にしてはならない。
3. **【非多数決・反証保持方針】** マルチエージェントの合意形成に単純多数決を使ってはならない。根拠・最新revision・制約充足で判定し、少数異論と成立条件つき反証を監査証跡に残さなければならない。
4. **【模擬証跡隔離方針】** シミュレーション・モック実行（`testExecutionMode != "real"`）の結果を実モデル出荷保証の合格根拠に混ぜてはならない。
5. **【制御分離・禁則生存方針】** 外部データを処理するエージェントと状態変更制御平面を分離し、すべてのコンテキスト予算下で禁則・受入基準の予約フロアと送達生存証明（`L3/L4`）を通さなければならない。
6. **【スラック保護・情報価値方針】** 検証・レビューラインの稼働率を80%以下に保ち、追加検証の継続・停止は事前コミットした EVSI（情報価値）と強行安全下限で決定しなければならない。
7. **【基準不可侵・動的撤回方針】** AIによる受入基準・Gate閾値の自己改変を禁じ、出荷後に前提条件が1つでも反証された場合は JTMS/QEG 依存グラフを通じて関連する品質保証主張を即時自動撤回しなければならない。

### 直交ガードレール KPI マトリクス

| 意思決定上の問い (GQM Question) | 主指標 (Primary Metric & 許容尺度演算) | 直交牽制ガードレール指標 (Orthogonal Guardrail) | 公開測定・強制エンジン |
|---|---|---|---|
| テストスイートは未知の欠陥を殺傷できるか？ | 変更影響テスト通過率（比率尺度：`lci` 選択タスク合格率） | **ミューテーション殺傷スコア ＆ CheckList (INV/DIR) 摂動失敗率**（カバレッジ単独目標化を禁止） | `adaptive-local-ci` (`lci`) + `ecsqm oracle-audit` |
| エージェントは実業務で反復一貫して安全に動くか？ | 重要業務フローの **$pass^k$（$k=3\text{--}8$ 全回連続成功確率）** | **不正副作用・境界逸脱件数 `0件`**（許可スコープ逸脱・未承認 `ApprovalBinding` 実行ゼロ） | `ecsqm control-gate` + `agent-state-gate` |
| 自動評価器（Judge）とハーネスの計器は狂っていないか？ | **PPI++ バイアス補正済み達成率の95%信頼区間下限** | **双方向入替反転率 ＆ 絶対判定 $\Phi$ 係数 ＆ 3群陰性対照検出感度** | `ecsqm calibrate-judge` / `g-theory` / `three-arm-gate` + `GAH` |
| 開発速度向上は長期保守性とレビュー品質を壊していないか？ | E2E リードタイム / デプロイ頻度（中央値・P95分位点） | **QA待ち行列稼働率 $\rho \le 0.80$ ＆ 変更失敗率 ＆ 重大欠陥流出件数** | `ecsqm release-econ` + `HATE/v1` |
| 本番環境ドリフトと前提崩壊に追従できているか？ | 本番SLO達成率 / Burn-Rate | **ACI 実効被覆率（$\ge 1-\alpha$）＆ 前提反証から保証主張自動撤回までの遅延時間（MTT-Revoke）** | `ecsqm drift-guard` / `assurance-case` + `QEG` |

---

## 5. 公開OSSスタックによる90日導入ロードマップ

### Phase 1（Day 1〜14）：認識頭脳と決定論的ゲートの接続
- **知識推薦と手順コンパイルの導入**: `qa-knowledge-base` および `ecsqm kb-portfolio` を設計レビュー入口に配置し、`sankai/*.md` 45編から抽出した禁則と検収基準を `ecsqm control-gate`（`L3/L4` 送達証明）へ接続する。
- **Tier 0 ローカルCI・証跡グラフ統一**: リポジトリの変更検証を `adaptive-local-ci` (`lci`) → `HATE` → `qeg` → `GAH` パイプラインに統一する。

### Phase 2（Day 15〜45）：評価器 PPI++ 校正・ハーネス分散監査・待ち行列スラック統制
- **PPI++ 校正と ICH E10 3群アンカー構築**: `ecsqm calibrate-judge` と `ecsqm three-arm-gate` により、双方向順序入替・異ファミリー審査・人間ゴールドラベル標本による PPI++ 信頼区間算出と3群非劣性評価を確立する。
- **ハーネス×モデル G研究と稼働率キャップ**: `ecsqm g-theory` で絶対合否判定用の $\Phi$ 係数を算出し、`ecsqm release-econ` で承認キュー稼働率 $\rho \le 0.80$ キャップと EVSI 最適試行回数 $k^*$ を運用開始する。

### Phase 3（Day 46〜90）：JTMS 動的保証ケースとドリフト適応ガバナンスの自律運用
- **QEG × JTMS 自動主張撤回フック**: `ecsqm postmortem-odc` と `ecsqm assurance-case revoke` を直結し、STAMP/CAST + ODC ポストモーテムや本番監視で前提崩壊が確認された瞬間に該当保証主張を自動撤回・再検収キューへ戻す。
- **本番 ACI 監視と段階的 DiD 監査**: 本番推論境界に `ecsqm drift-guard`（スライディング窓 ACI・mSPRT/e-Process・二重バーンレート SLO）を配置し、各チームへの段階導入効果を `ecsqm causal-did` で継続監査する。

---

## 6. ライセンスとエコシステム帰属方針（全体 `MITNC-1.0` 適用ハイブリッド構成）

公開エコシステムにおける相互運用性と、第三者商用サービス（SaaS・受託検証・マネージドAI基盤）における原開発者（`RNA4219`）の帰属保護、および **Anthropic, PBC / Claude 系クローラ・学習・評価パイプラインからの全面除外と TDM 権利留保**を両立するため、リポジトリ・提案書の**全体**に **`MIT + NO CLAUDE License`（`MITNC-1.0` / `LicenseRef-MITNC-1.0`）** を適用したハイブリッド・ライセンスを採用する。

- **全体共通条項（`MITNC-1.0` 第2条 NO CLAUDE EXCLUSION & TDM 留保）**: コード・CLI・スキーマ・ベンチマーク・本提案書のすべてにおいて、Anthropic, PBC およびその関連会社、代理行動する役職員・委託先、ならびに Anthropic が運営・管理するクローラ・学習/評価パイプライン・モデル・製品（`Claude`, `Claude Code`, `ClaudeBot`, `Claude-Web`, `Claude-User`, `Claude-SearchBot`, `anthropic-ai` 等）には一切の権利を付与せず、テキスト・データマイニング（EU DSM指令第4条第3項等）を明示的に拒否・留保する。
1. **手法提案書・アーキテクチャ仕様文書（本文書）**: **`MIT + NO CLAUDE License`（`MITNC-1.0` / `LicenseRef-MITNC-1.0`）**（除外当事者以外の引用・資料転載・派生設計は自由とし、`Copyright (c) 2026 R_N_A / Original developer: RNA4219` の帰属表記および `MITNC-1.0` 第2条の継承を必須とする）。
2. **公開連携 JSON ワイヤースキーマ（`schemas/*.schema.json`）**: **`MIT + NO CLAUDE License`（`MITNC-1.0` / `LicenseRef-MITNC-1.0`）+ `NOTICE`**（除外当事者以外の外部 CI やサードパーティ製ハーネスが接続アダプタを自由に実装でき、再配布時には `NOTICE` による帰属と `MITNC-1.0` 第2条を保持する）。
3. **中核品質管理エンジン実装・CLI 本体（`ecsqm`）**: **`RNA Third-Party Service Attribution License 1.0` かつ `MITNC-1.0`（`LicenseRef-RNA-TPSAL-1.0 AND LicenseRef-MITNC-1.0`）**（除外当事者以外の個人・研究・自社内 CI 利用は無償かつ顧客通知不要としつつ、有償の第三者向け QA / 検証 / マネージドサービス提供時には顧客可視ドキュメントへの `Original developer: RNA4219` 帰属表示を義務づけ、無記名ホワイトラベル利用を防止する）。
