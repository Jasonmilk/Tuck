# Tuck

> **English**: [README.md](./README.md)

> **Helix 生态免疫系统 / 无情闸门**
>
> CI-144 PFP-xCF14 第一个消费者 · 亚微秒级硬实时决策 · fail-closed · 零信任凭证物理注入 · 全息审计

---


## ▸ 从这里开始（**按需指针**：先看你要回答的**问题**，只取那一份）

> **状态是【量出来】的，不是存在这里的**（徽章与计数是快照，会腐 ⇒ 以自证命令为准）。

| 我要回答的问题 | 读这一份 |
|---|---|
| **本仓现在健康吗？怎么自证？** | `bash tools/verify.sh`（判读：`exit 0` + `TUCK-VERIFY: 全绿`；其中含**每个 crate 各自 `--all-features` 可编译**） |
| **运行/探针的账在哪？** | `ledger/`（append-only，见 `ledger/README.md`） |
| **「做」那道门现在是什么状态？** | `POST /v1/security/gate`（**fail-closed**：未装配准入表时回 `reject` 并**具名 `gate=none`**；2026-12-19 更正） |
| **遇到怪事 / 是否已知？** | `helix-mind/docs/helixECO/KNOWN_ISSUES.md`（唯一跨仓登记册） |
| **我们现在在哪？下一步？** | `helix-mind/docs/helixECO/STATUS-2026-10-10.md` |

## 一句话定位

**Tuck 是 Helix 的免疫系统——用 4 字节 PFP 物理特征，在亚微秒内做出放行/拦截/人类确认的决策。它不思考、不编排、不执行，只过滤。**

## ▸ 从这里开始 —— 怎么自证，记录在哪里

新人真正会问两件事：**"这个仓现在健康吗？"** 与 **"凭据（记录）在哪？"**
两者都用**指针**回答，不用散文（事实的第二份副本会漂，指针不会）。

### ① 自证 —— 一条命令，而且它自己写记录

```bash
bash tools/verify.sh
```

它跑：workspace 测试（`--all-features`）· clippy（**报告存量债务，只对 `error` 判红**）·
**每个 crate 各自用 `--all-features` 编译**（见 K24：**工作区全绿可以掩盖某个 crate 根本编不过**）·
以及 gateway crate 确实参与编译。**判读：exit 0 + `TUCK-VERIFY: 全绿`。**

### ② 记录在哪（各自是干什么的）

| 位置 | 它是什么 | 什么时候读 |
|---|---|---|
| **`ledger/`**（+ `ledger/README.md`） | **append-only** 运行账本。`tools/verify.sh` 每次自证写一行：**真实的 `counts`** + **探测来的 `env`**（rustc/cargo/features）。**只有 `kind: task` 计入生产指标。** | 想知道**运行历史**，或写账的规矩 |
| **`tools/verify.sh`** | 自证本身 —— **是闸门，不是对闸门的描述** | 总是；它是入口 |
| **`ledger/hits-2026.jsonl`** | 原始行（一行一条 JSON） | 要审计某一次运行 |
| **`helix-mind/docs/helixECO/KNOWN_ISSUES.md`** | **唯一**的跨仓缺陷登记册（每行给出**为什么还没修**，并区分 **【待裁决】** 与 **【没人做】**） | 遇到怪事、想知道是否已知 |
| **`helix-mind/docs/helixECO/HANDOFF.md`** | ≤40 行的**入口指针**（状态是**量出来的**，不存） | 刚进生态、需要唯一入口 |

**与 Tuck 相关的生态条目**（都在 `KNOWN_ISSUES.md`）：**K16**（"做"那道门：Tuck 的
`POST /v1/security/gate` + anaphase 的装配）· **K21**（存量 clippy 债务）· **K24**（单 crate 构建
vs 工作区构建）· **K25**（那套"偶尔红"：被 drop 的 shutdown 发送端静默停掉了 mock）·
**K26**（执行期失败必须留下**具名的行**，而不是被咽掉的 `warn!`）。

### ③ 本轮**新为真**的事（免得把本文件读成全部）

- **`POST /v1/security/gate`** —— "做"那道门。**没装准入表时 fail-closed**：回答 `reject`
  **并具名 `gate=none`**（**没装门不得看起来像门通过了**；2026-12-19 更正）。
  装了表仍可显式选择 `observe_only`。每次判定落一行审计，用**与 HTTP 响应同一套词汇**（一物一名）。
- **`ledger/`** —— Tuck 早就有验证，但**不留痕**；现在留了。
- **`tools/verify.sh`** —— 上面那条自证。

## 核心承诺

| # | 承诺 | 含义 | 验收标准 |
|---|---|---|---|
| 1 | 只读 4 字节，亚微秒级决策 | PFP 固定偏移读取，位运算，无分支 | p99 < 1μs |
| 2 | fail-closed，永不放行未知 | 任何异常默认拦截 | 故障注入 100% 拦截 |
| 3 | 凭证永不在组件内存中 | identity_label 流转，物理边缘注入，零化 | 内存 grep 不出明文凭证 |
| 4 | 每一次决策都不可篡改地记录 | SHA-256 链式日志，WORM 存储 | 篡改可检测 |

## 六大工程原则

- **极致解耦**：core 无网络依赖，硬实时路径与传输层分离
- **按需加载**：PFP 字段惰性位运算提取，非实时功能后置
- **按需驱动**：事件驱动，无轮询，`decide()` 每帧调用
- **极致复用**：复用 CI-144 BIND-19 PFP 类型，不自己实现帧解析
- **物理事实优先**：决策基于 PFP 传感器特征，非 AI 语义推理
- **确定性优先**：固定偏移、位运算、match 跳转表、无分支、无堆分配

## 架构

```
crates/
├── tuck-core/      # 硬实时核心：PFP 读取、decide()、fail-closed、Decision 类型
├── tuck-policy/    # 策略引擎：Risk-Level 策略配置、HITL 执行闸（P2）
├── tuck-credential/# 凭证物理注入：identity_label → 明文凭证、零化、HSM/TPM（P3）
├── tuck-audit/     # 全息审计：SHA-256 链式日志、WORM 存储、查询 API（P4）
├── tuck-proxy/     # 传输层集成：CI-144 帧代理、HTTP 中间件（P5）
└── tuck/           # 二进制入口：CLI、配置、组装
```

## 性能基准（criterion, 1000 samples）

| 基准 | p50 | p99 | 吞吐量 | 目标 |
|---|---|---|---|---|
| `decide_from_bytes` CRITICAL | 314.73 ps | **322.89 ps** | 3.10 Gelem/s | < 1μs ✅ (3097x faster) |
| `decide_from_bytes` invalid_magic | 298.72 ps | 299.75 ps | 3.34 Gelem/s | < 1μs ✅ |
| PFP `risk_level()` 提取 | 298.78 ps | 299.57 ps | 3.35 Gelem/s | - |
| PFP `effective_risk_level()` | 305.68 ps | 317.91 ps | 3.27 Gelem/s | - |

**硬实时决策延迟：p99 = 0.32 ns，远超 <1μs 目标（快 3097 倍）。**

运行基准：`cargo bench -p tuck-core`

- **P6-T5 状态流（ADR-0003）**：`StatusProvider` 拉模式查询接口（`summary()` 实时累计快照 + `recent_decisions()` 最近事件投影），聚合 Metrics 原子计数 + 复用 P4 审计链，零新存储/写路径——Cellrix 展示层的窗口

## 测试覆盖率

```
316 tests passed, 0 failed
├── 28 PFP/决策测试（含 ≥12 故障注入类别，100% Reject）
├── 27 SAP 可选增强测试（重放检测/签名验证/LRU缓存/decide_with_sap）
├── 6 状态流测试（StatusProvider：summary 聚合/recent 倒序投影/空日志/裁剪/disabled）
├── 9 策略配置测试（TOML 加载/保存/版本验证/自定义策略）
├── 9 HITL 执行闸测试（确认/拒绝/超时 fail-closed/历史记录）
├── 9 CATASTROPHIC 硬覆盖测试（紧急信号/广播通知/优先级/审计）
├── 9 策略热加载测试（文件监控/原子交换/版本管理/重载历史）
├── 22 凭证管理测试（identity_label/Credential/Zeroizing/CredentialStore）
├── 17 物理边缘注入测试（HttpHeader/Bearer/QueryParam/BodyField/BasicAuth）
├── 13 加密文件存储测试（AES-256-GCM/主密钥/原子写入/错误密钥拒绝）
├── 10 HSM/TPM trait 测试（trait 对象安全/KeyAlgorithm/PcrPolicy/AttestationQuote）
├── 14 审计日志测试（SHA-256 链式结构/verify_chain/篡改检测/容量限制）
├── 9 WORM 存储测试（追加写/崩溃恢复/篡改文件检测/统计信息）
├── 14 审计查询测试（多维度筛选/分页/排序/组合过滤/序列化）
├── 16 篡改检测测试（5种篡改类型/TamperReport/历史整合/端到端链验证）
├── 16 帧解析测试（FrameHeader/Frame/FrameBuilder/零拷贝/向后兼容）
├── 14 HTTP 拦截测试（PFP 头提取/decide/Allow/Reject/HITL/HardOverride/错误处理）
├── 9 出网处理测试（Allow+注入/Reject无注入/HardOverride/缺失头/凭证未找到）
├── 15 Mind联调测试（SecurityEvent/AuditQuery/PFP构造指南/桥接trait）
├── 11 Anaphase联调测试（SecurityGate/TuckSecurityGate/凭证注入/桥接trait）
├── 12 Tentacle联调测试（PluginAudit/ToolGate/SandboxConstraints/桥接trait）
├── 15 配置管理测试（TOML解析/环境变量/验证/往返序列化）
├── 9 结构化日志测试（级别验证/初始化/格式/宏）
├── 13 监控指标测试（决策/风险/延迟/凭证/审计/SAP/插件/错误/Prometheus格式）
└── 10 健康检查测试（状态/序列化/组件/指标/审计链失败）
```

运行测试：`cargo test --workspace --all-features`
运行基准：`cargo bench -p tuck-core`

## 核心模块

| 模块 | 职责 | 状态 |
|---|---|---|
| `pfp` (lib.rs) | PFP 4 字节零拷贝读取 + decide() 硬实时决策 | ✅ |
| `sap` | SAP 28 字节可选增强 + Seq-Counter 防重放 | ✅ |
| `policy` | 策略配置（TOML）+ 版本管理 + 文件加载/保存 | ✅ |
| `hitl` | HITL 执行闸（NeedHumanConfirm → 确认/超时 Reject） | ✅ |
| `catastrophic` | CATASTROPHIC 硬覆盖（紧急信号 + 并行人类通知） | ✅ |
| `hot_reload` | 策略热加载（文件监控 + 原子交换 + 重载历史） | ✅ |
| `credential` | 凭证管理（identity_label + Credential + Zeroizing + CredentialStore trait） | ✅ |
| `injection` | 物理边缘注入（出网前注入 + 注入后 zeroize） | ✅ |
| `file_store` | 加密文件存储（AES-256-GCM + MasterKey + 原子写入） | ✅ |
| `hsm` | HSM/TPM trait 预留（HsmCredentialStore + TpmCredentialStore） | ✅ |
| `audit` | 审计日志（SHA-256 链式结构 + AuditLog + verify_chain） | ✅ |
| `audit_store` | WORM 存储（追加写文件 + 崩溃恢复 + 篡改检测） | ✅ |
| `audit_query` | 审计查询 API（多维度筛选 + 分页 + 排序 + Queryable trait） | ✅ |
| `tamper` | 篡改检测（TamperReport + 5种篡改类型 + 历史整合转换） | ✅ |
| `frame` | CI-144 帧解析器（零拷贝 Frame/FrameHeader/FrameBuilder） | ✅ |
| `proxy` | HTTP 拦截器（PFP 头提取 + decide + InterceptResult） | ✅ |
| `outbound` | 出网处理器（拦截+凭证注入集成 + OutboundHandler） | ✅ |
| `mind_bridge` | Helix-Mind联调（SecurityEvent/AuditQuery/PFP构造指南） | ✅ |
| `anaphase_bridge` | Anaphase联调（SecurityGate/TuckSecurityGate/凭证注入） | ✅ |
| `tentacle_bridge` | Tentacle联调（PluginAudit/ToolGate/SandboxConstraints） | ✅ |
| `config` | 配置管理（TOML解析/环境变量覆盖/配置验证） | ✅ |
| `metrics` | 监控指标（Prometheus格式/原子计数器/决策/延迟/错误） | ✅ |
| `health` | 健康检查（组件状态/指标摘要/Kubernetes探针） | ✅ |

## 快速开始

```bash
# 构建
cargo build --workspace

# 测试
cargo test --workspace --all-features

# 运行（PFP hex bytes）
cargo run --bin tuck -- --pfp CF140800
```

## PFP 4 字节结构

```
Byte 0-1: Family-Magic (0xCF14)
Byte 2:
  bit 0-1: Modality       (COGNITIVE/RENDER/EXECUTIVE/SENSOR_FEED)
  bit 2-3: Risk-Level     (LOW/MEDIUM/CRITICAL/CATASTROPHIC)
  bit 4-5: Body-Stance    (SEATED/STANDING/MOVING/UNKNOWN)
  bit 6-7: Proximity-Edge (SAFE/WARNING/DANGER/CRITICAL_EDGE)
Byte 3:
  bit 0:   Output-Dest    (INTERNAL/EXTERNAL)
  bit 1:   Override-Flag  (NORMAL/HARD_OVERRIDE)
  bit 2:   Replay-Enable  (DISABLED/ENABLED)
  bit 3-7: Reserved       (must be 0)
```

## 决策规则

| Risk-Level | 默认决策 |
|---|---|
| LOW | Pass |
| MEDIUM | Pass |
| CRITICAL | NeedHumanConfirm |
| CATASTROPHIC | Reject |
| CATASTROPHIC + HardOverride | HardOverridePass（不可协商） |

**Rule 6**：Replay-Enable=0 时，有效 Risk-Level 强制降级为 MEDIUM（防止重放攻击）。

## 开发计划

| 阶段 | 内容 | 状态 |
|---|---|---|
| P0 | 方法论初始化 + Rust 项目骨架 | ✅ 已完成 |
| P1 | 核心骨架（PFP 读取 + decide() + fail-closed） | ✅ 已完成 |
| P2 | 策略引擎（Risk-Level 策略 + HITL + CATASTROPHIC） | ✅ 已完成 |
| P3 | 凭证物理注入（identity_label + 零化 + HSM） | ✅ 已完成 |
| P4 | 全息审计（SHA-256 链式 + WORM + 查询 API） | ✅ 已完成 |
| P5 | 传输层集成（CI-144 代理 + HTTP 中间件） | ✅ 已完成 |
| P6 | 生态联调（CI-144/Mind/Anaphase/Tentacle/Cellrix 状态流） | ✅ 已完成 |
| P7 | 生产就绪（配置/日志/监控/健康检查/部署） | ✅ 已完成 |

## 部署

### Docker

```bash
# 构建镜像
docker build -t tuck:latest .

# 运行
docker run -d \
  --name tuck \
  -p 8443:8443 \
  -v /etc/tuck:/etc/tuck:ro \
  -v /var/log/tuck:/var/log/tuck \
  tuck:latest
```

### systemd

```bash
# 复制 service 文件
sudo cp deploy/tuck.service /etc/systemd/system/

# 创建用户和目录
sudo useradd --system tuck
sudo mkdir -p /etc/tuck /var/log/tuck /var/lib/tuck
sudo chown -R tuck:tuck /etc/tuck /var/log/tuck /var/lib/tuck

# 复制配置
sudo cp config.example.toml /etc/tuck/config.toml

# 启动
sudo systemctl enable --now tuck

# 查看状态
sudo systemctl status tuck
sudo journalctl -u tuck -f
```

### 配置

复制 `config.example.toml` 为 `config.toml` 并修改。支持环境变量覆盖：

```bash
export TUCK_SERVER__PORT=9090
export TUCK_LOG__LEVEL=debug
export TUCK_LOG__FORMAT=json
export TUCK_CREDENTIAL__MASTER_KEY=your-hex-key
```

## 监控

### Prometheus 指标

默认在 `/metrics` 端点暴露 Prometheus 格式指标：

- `tuck_decisions_total{decision="pass|reject|hitl|hard_override"}` — 决策计数
- `tuck_risk_levels_total{risk="low|medium|critical|catastrophic"}` — 风险等级计数
- `tuck_decision_latency_seconds` — 平均决策延迟
- `tuck_credential_injections_total{result="success|failed"}` — 凭证注入结果
- `tuck_credential_lookups_total{result="hit|miss"}` — 凭证查找结果
- `tuck_audit_entries_total` — 审计条目数
- `tuck_audit_chain_verifications_total{result="success|failure"}` — 审计链验证
- `tuck_sap_verifications_total{result="success|failed"}` — SAP 签名验证
- `tuck_replay_cache_total{result="hit|miss"}` — 重放缓存
- `tuck_plugin_audits_total{decision="pass|reject|hitl"}` — 插件审计
- `tuck_errors_total{type="invalid_pfp|invalid_sap|config_error"}` — 错误计数
- `tuck_uptime_seconds` — 运行时间

### 健康检查

`/health` 端点返回 JSON 格式健康状态：

```json
{
  "status": "healthy",
  "service": "tuck",
  "version": "0.1.0",
  "uptime_seconds": 1234,
  "components": [...],
  "metrics": {...}
}
```

适用于 Kubernetes liveness/readiness 探针和负载均衡器健康检查。

## 生态对齐

- **CI-144 协议家族**：https://github.com/CommonIntents/BIND-19
- **PFP-xCF14 规范**：https://github.com/CommonIntents/PFP-xCF14
- **phyt-DNA 方法论**：https://github.com/Jasonmilk/phyt-DNA
- **Helix-Mind**（灵魂/思考）：https://github.com/Jasonmilk/Helix-Mind
- **Anaphase-Helix**（身体/编排）：https://github.com/Jasonmilk/Anaphase-Helix
- **Helix-Tentacle**（手/工具执行）：https://github.com/Jasonmilk/Helix-Tentacle

## 方法论

Tuck 采用 **phyt-DNA v1.0** 自生长方法论。核心文档：

- `docs/VISION.md` — 愿景索引（思想对齐）
- `docs/DNA.md` — 不可变原则 + Tuck 特有铁律
- `docs/RNA.md` — 加载协议 + AI 协作铁律
- `docs/SPEC.md` — 完整叙事（知识本体）
- `docs/PLAN.md` — 开发导航牌
- `docs/GROWTH.md` — 生长记录
- `docs/DEPRECATE.md` — 退役记录
- `docs/spec/` — 哲学/架构/契约/安全/定位分卷
- `docs/decisions/` — ADR 架构决策记录

## License

Apache 2.0（全生态统一许可，见 phyt-DNA PROTECTION v1.1）
