# ADR-0008：没有准入表 = 拒绝（gate=none 不得 pass）

- **状态**: Active（2026-12-19；owner 批准）
- **日期**: 2026-12-19 (Asia/Shanghai)
- **决策范围**: Tuck `/v1/security/gate` 的缺表行为（代码 + 测试 + README）
- **关联**: Tuck I7（没有装门不得看起来像门通过）；Anaphase `GateVerdict::Observed/Reject`

## 背景

2026-12-19 的 MCP A/B 测量同批实证：Tuck `POST /v1/security/gate` 在没有 admission table
（`gate=none`）时，返回 `decision="pass"`（且 `observe_only=true`）；原测试
`security_gate_test.rs` 还把这个 pass 钉成了正例。按 fail-closed 判据，这是当前最直接的
安全缺口：「缺席的门」被当成门通过了。

在此之前，Tuck 的本意（I7）就是 absent door 不得看起来像通过；但 M1a 的阶段性观察语义
（一律 pass）留成了默认。Anaphase `GateVerdict::Observed` 也会放行 `observe_only=true` 的 verdict，
所以只改 reason 不够——缺表的响应必须是不可放行的判定。

## 决策

1. **没有准入表（`adm == None`，含未编 access feature）⇒ `decision="reject"` 且
   `observe_only=false`**；`reason` 仍具名 `gate=none`，并写 `fail-closed 拒绝`。
   不新增 decision 字符串（Anaphase 已认 `reject`，不新造 vocabulary）。
2. **已装准入表且显式 `observe_only=true` 的路径保持原样**：那是显式选择的观察态，
   `decision` 照实报 effect，`observe_only=true` 让消费方决定不拦。未装表不属于观察态。
3. response / audit 继续用同一套 verdict 词（一物一名）；审计的行为随本改动一起变。
4. 本决策不新增 endpoint、不新增配置字段、不新增 gate 层；只修现有 gate 的缺省行为。

## 证据/验证

- 修改的测试（同批反样本）：
  - `crates/tuck-gateway/tests/security_gate_test.rs`：`gate_endpoint_exists_and_answers_the_agreed_shape`
    改为断言 `decision=="reject"` 且 `observe_only==false`；
  - `gate_reason_names_whether_a_gate_is_installed` 追加同样两个断言；
  - 安装表的观察态用例仍保留（`decision=reject, observe_only=true` 可照实报）。
- `cargo test -p tuck-gateway --all-features` 通过；`cargo test --workspace --all-features` 通过。
- Anaphase 侧：`src/adapters/security_gate_tests.rs::empty_gate_rejection_is_not_observed`
  断言新的 `reject + observe_only:false` 响应在消费端成为 `GateVerdict::Reject`、`permits()==false`。
  `security_gate.rs::reject_gate_blocks_and_records_blocked`（既有）证明 reject 后不调用
  Tentacle / MockTentacle，并留下一条 blocked ledger。`cargo test --test security_gate` 13 passed。

## 授权留痕

owner 在 2026-12-19 批准并说「接受! 开始! 自行推进!」；批准的是上一轮提出的修复顺序：
先修补 Tuck `gate=none→pass` 的 fail-closed 缺失，再验证 Anaphase 消费拒绝结果。没有
改动其他 VISION 副本、CI-144/MCP-Learner 叙事或新增协议层。
