//! Content-governance gateway — the host for Tuck's core differentiation.
//!
//! Stage T-B1: OpenAI-compatible proxy skeleton. Every LLM call in the
//! ecosystem flows through this gateway; later stages attach detection,
//! policy, redaction and audit to this single door.
//!
//! # Route
//!
//! `POST /v1/chat/completions` — accepts an OpenAI-style JSON body, forwards
//! to the configured upstream, and streams back either JSON (non-stream) or
//! SSE chunks (stream) untouched. Headers are forwarded (authorization
//! transparency: Tuck is the exit, not the credential holder yet).
//!
//! # Design rules honored
//!
//! - **极致解耦**: pure proxy now; policy/redaction/audit attach later as
//!   composable stages, none of them compiled in unless enabled.
//! - **按需加载**: features `policy` / `redact` gate the content-governance
//!   stages; the skeleton itself is feature-free.
//! - **物理事实优先**: forwarding is byte-transparent — no buffering, no
//!   re-encoding, streaming passes chunks through as they arrive.

use std::sync::Arc;

use axum::body::Body;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use serde_json::Value;

/// Capability vocabulary (feature `access`): CI-144 `domain:action[:qualifier]`.
#[cfg(feature = "access")]
pub mod capability;

/// Notification sinks for admission denials (feature `access`). No
/// implementation is built in — the deployment injects its own.
#[cfg(feature = "access")]
pub mod notify;
#[cfg(feature = "access")]
pub use notify::{Denial, Notify};

/// Access admission (feature `access`): scope → capability allow/deny gate.
/// Runs before detection — a destination that is not allowed is never read.
#[cfg(feature = "access")]
pub mod access;
#[cfg(feature = "access")]
pub use access::{AccessConfig, AccessRule, AccessTable, Admission, Effect};

/// Gateway state and injected configuration (features `policy` + `redact`).
#[cfg(all(feature = "policy", feature = "redact"))]
pub mod state;
#[cfg(all(feature = "policy", feature = "redact"))]
pub use state::{AuthConfig, Caller, GatewayState, Pipeline, UpstreamEntry};

/// Caller identity gate (features `policy` + `redact`).
#[cfg(all(feature = "policy", feature = "redact"))]
pub mod identity;

/// Audit ledger writes (features `policy` + `redact`).
#[cfg(all(feature = "policy", feature = "redact"))]
pub mod ledger;

/// Read-only audit endpoints (features `policy` + `redact` + `audit`).
#[cfg(all(feature = "policy", feature = "redact", feature = "audit"))]
pub mod audit_api;

/// Router assembly (features `policy` + `redact`).
#[cfg(all(feature = "policy", feature = "redact"))]
pub mod router;
#[cfg(all(feature = "policy", feature = "redact"))]
pub use router::governance_router;

/// Corpus hot reload (feature `policy`): swap detection rules without a restart.
#[cfg(feature = "policy")]
pub mod reload;

/// Detection engine (feature `policy`): objective predicates over payloads.
#[cfg(feature = "policy")]
pub mod policy;
#[cfg(feature = "policy")]
pub use policy::{Category, Hit, Kind, Rule, RuleSet};

/// Policy matrix (feature `policy`): detection hits → actions, by destination.
#[cfg(feature = "policy")]
pub mod matrix;
#[cfg(feature = "policy")]
pub use matrix::{Action, Destination, PolicyMatrix, Transform, Verdict, decide};

/// Semantic redaction (feature `redact`): entity → placeholder mapping.
#[cfg(feature = "redact")]
pub mod redact;
#[cfg(feature = "redact")]
pub use redact::{MappingTable, Replacement};

/// Full governance pipeline wiring (features `policy` + `redact`).
#[cfg(all(feature = "policy", feature = "redact"))]
pub mod gov;

/// Session tokens (JWT HS256) — CAPABILITY-13 mode-scope carrier.
#[cfg(all(feature = "policy", feature = "redact"))]
pub mod token;
#[cfg(all(feature = "policy", feature = "redact"))]
pub use token::{Claims, TokenError, issue, verify};

/// Gateway configuration — no magic constants, everything injected.
///
/// **`Default` 是**刻意的**（2026-10-09, K16 M1b-1）**：本结构体将来要加可选字段
/// （`access` / `chain`，都是 `Option`），而调用方此前用**裸结构体字面量**构造它 ⇒
/// **加任何字段都会打破所有既有字面量**（与 proto 加 `system=5` 同形，第 27 条）。
/// ⇒ 先让 `Default` 存在，构造点一律写 `..Default::default()`，此后的字段扩张就不再是破坏性改动。
#[derive(Clone, Default)]
pub struct GatewayConfig {
    /// Upstream OpenAI-compatible base URL (e.g. `http://127.0.0.1:8000/v1`).
    pub upstream: String,
    /// 准入表（feature `access`，ADR-0005）。**`None` = 没装门**——
    /// 而"没装门"**不是**"空表"（空表拒绝一切，没表只是弃权）。见本仓 I7。
    #[cfg(feature = "access")]
    pub access: Option<AccessTable>,
    /// 防篡改账本（feature `audit`）。**`None` = 没记账** —— 同 `access`：没装不等于装了个空的。
    #[cfg(feature = "audit")]
    pub chain: Option<std::sync::Arc<std::sync::Mutex<tuck_audit::AuditChain>>>,
}

/* 手写 `Debug`（而非 derive）：`AuditChain` 不实现 `Debug`，而**它本来也不该被打印**——
 * 账本内部（链头/序号/锚定签名）不是配置的可读面。这里只暴露"**装没装**"：
 * 与 `access` 同一个口径（`None` = 没装）。 */
impl std::fmt::Debug for GatewayConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut d = f.debug_struct("GatewayConfig");
        d.field("upstream", &self.upstream);
        #[cfg(feature = "access")]
        d.field("access", &self.access.as_ref().map(|_| "<installed>"));
        #[cfg(feature = "audit")]
        d.field("chain", &self.chain.as_ref().map(|_| "<installed>"));
        d.finish()
    }
}

#[derive(Clone)]
pub struct Gateway {
    client: reqwest::Client,
    config: GatewayConfig,
}

impl Gateway {
    pub fn new(config: GatewayConfig) -> Self {
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .expect("http client build");
        Self { client, config }
    }

    /// Build the axum router. Callers mount it at any port (0 硬编码).
    pub fn router(self) -> Router {
        let state = Arc::new(self);
        Router::new()
            .route("/v1/chat/completions", post(chat_completions))
            /* M1a（2026-10-09）：把 anaphase 的「做」那道门接上。**先只给端点，不装配**。
             * 形状逐字对齐 anaphase 的既有契约（`src/security.rs:46` GateCheck /
             * `adapters/security_gate.rs:57` GateResponse）——**不新造接口**。
             * M1a 只回答一件事：**这个门在不在**（I7：没有装门不得看起来像门通过了）。 */
            .route("/v1/security/gate", post(security_gate))
            .with_state(state)
    }
}

/// anaphase 送来的门检请求（逐字对齐 `anaphase-helix/src/security.rs:46`）。
#[derive(serde::Deserialize)]
struct GateCheckIn {
    /// 调用方 scope（准入表的匹配维度）。缺省空 ⇒ 不匹配任何规则 ⇒ 落到 default_action。
    #[serde(default)] scope: String,
    #[serde(default)] job_id: String,
    #[serde(default)] index: u32,
    #[serde(default)] tool: String,
    #[serde(default)] args_json: String,
    #[serde(default)] identity_labels: std::collections::BTreeMap<String, String>,
}

/// 回给 anaphase 的判定（逐字对齐 `anaphase-helix/src/adapters/security_gate.rs:57`）。
#[derive(serde::Serialize)]
struct GateResponseOut {
    /// 消费方词汇（`anaphase` 的映射表）：`pass` / `reject`。**由 `effect` 派生**，不再写死。
    decision: String,
    /// 准入表的原始判定（`Allow` / `Deny`），可归因。
    effect: String,
    /// `true` = 只记录不拦（ADR-0005 H-6 观察态）。消费方按此字段决定是否真拦。
    observe_only: bool,
    reason: String,
}

/* M1a：**只提供端点，不装配门**。
 *
 * 为什么先这样：M1（接门）与 M2（anaphase 装配）必须**分开** —— 一次只让一处变，
 * 坏了才知道是谁坏的（D8-PLAN §四）。而 M1a 本身要能回答一件事：**门在不在**。
 *
 * ★ 它遵守本仓自己的 I7（`pipeline/mod.rs:171`）：**"没有装门"必须明说，不得看起来像门通过了。**
 *   ⇒ 所以 `reason` 里写清 `gate=none`，而不是返回一个空的 reason 冒充"检查过了"。
 * ★ 判定**照实报**（2026-12-03）：`decision` 由准入表的 `effect` 派生（`Allow→pass` / `Deny→reject`），
 *   与审计行同一套词。**是否拦由 `observe_only` 决定**并随响应下发 —— 观察态记录不拦、收紧态拦。
 *   （原句「本阶段一律 pass」写于 M1a 只装端点的时候，按覆盖链留 git 历史。） */
async fn security_gate(State(gw): State<Arc<Gateway>>, Json(check): Json<GateCheckIn>) -> Response {
    /* ★ M1b-2a：接【准入表】（access）。判定用既有的 `AccessTable::admit(scope, capability)`
     * （`access.rs:133`），它返回的 `Admission` **自带 `rule_id` 与 `observe_only`** ——
     * 该结构体的注释写着 "Carried so the caller can log without enforcing (H-6)"，
     * ⇒ **它就是为"观察态 + 可归因"设计的**，此处直接复用，不新造。 */
    #[cfg(feature = "access")]
    let adm = gw.config.access.as_ref().map(|t| t.admit(&check.scope, &check.tool));

    let why = {
        #[cfg(feature = "access")]
        {
            match &adm {
                Some(a) => format!(
                    "observe_mode; gate=installed; effect={:?} rule={} observe_only={}",
                    a.effect,
                    a.rule_id.as_deref().unwrap_or("(default_action)"),
                    a.observe_only
                ),
                None => "gate=none — 未装配任何准入表；fail-closed 拒绝（I7：没有装门不得看起来像门通过了）".to_string(),
            }
        }
        #[cfg(not(feature = "access"))]
        {
            "gate=none — 本构建未启用 access feature；fail-closed 拒绝（I7：没有装门不得看起来像门通过了）".to_string()
        }
    };
    /* ★ 三个字段 M1a 就用了（而不是等到 M1b）——两个理由：
     * ① 它们是**审计行将来要写的东西**（`args_json` 的脱敏版 + `identity_labels`），
     *    现在先出现在 reason 里，M1b 接审计时就不会"忘了带上谁在调用"；
     * ② 不读它们会被 clippy 报 `never read` —— 而那条警告是**真信号**（M1a 还没判），
     *    **具名比静默强**：让它在输出里显形，而不是 `#[allow]` 掉。
     * ⚠️ `args_json` 只报**长度**，不报内容（脱敏的最小形态；真正的 redact 在 M1b 借 Tuck 的 redact 模块）。 */
    let labels = check.identity_labels.len();

    /* 2026-12-03 授权：把 `decision` 接到**已算出**的准入判定上（`adm.effect`），不再写死 `pass`。
     * 观察态（`observe_only=true`）时**判定照实报、拦截交给消费方按字段决定** ⇒ 在线行为不变；
     * 收紧（`observe_only=false`）时消费方会真拦 —— 这一步改变放行行为，需显式配置。 */
    #[cfg(feature = "access")]
    let (observing, effect_label) = match &adm {
        Some(a) => (a.observe_only, format!("{:?}", a.effect)),
        None => (false, "None".to_string()),
    };
    #[cfg(not(feature = "access"))]
    let (observing, effect_label) = (false, "None".to_string());

    #[cfg(feature = "access")]
    let verdict = match adm.as_ref().map(|a| a.effect) {
        Some(crate::access::Effect::Allow) => "pass",
        Some(crate::access::Effect::Deny) => "reject",
        None => "reject",
    };
    #[cfg(not(feature = "access"))]
    let verdict = "reject";

    /* ★ M1b-2b：落审计行（M1 验收②："每次判定在审计里留下一行 ⇒ 诱骗有迹可循"）。
     *
     * 口径与 HTTP 响应**逐字同一套**（decision/reason/tool/rule/observe_only）——
     * **一物一名**：账本里叫什么、回给 anaphase 的就叫什么，将来对账不必再写映射表。
     * ⚠️ 锁**不跨 await**（K17 的字段样本正是 MutexGuard 跨 await ⇒ 此处 scope 显式收在块内）。
     * ⚠️ **写不进去必须显形**：失败不是"没这回事"，而是 `audit=failed: …` 出现在 reason 里。 */
    #[cfg(feature = "audit")]
    let audit_note = {
        match &gw.config.chain {
            Some(chain) => {
                let payload = serde_json::json!({
                    "source": "security_gate",
                    "job_id": check.job_id,
                    "index": check.index,
                    "tool": check.tool,
                    "args_len": check.args_json.len(),
                    "labels": labels,
                    /* 2026-12-03：账本与响应**同一套词**（一物一名）——都由 `verdict` 派生，
                     * 不再各自写死 `pass`。observing 时 `observe_only=true` 自己会说明。 */
                    "decision": verdict,
                    "effect": effect_label,
                    "observe_only": observing,
                    "reason": why,
                });
                let rec = { let mut c = chain.lock().unwrap(); append_record(&mut c, payload) };
                match rec {
                    Ok(r) => format!("audit=ok seq={}", r.seq),
                    Err(e) => format!("audit=failed: {e}"),
                }
            }
            None => "audit=none".to_string(),
        }
    };
    #[cfg(not(feature = "audit"))]
    let audit_note = "audit=none(no-feature)".to_string();

    let body = GateResponseOut {
        decision: verdict.to_string(),
        effect: effect_label.clone(),
        observe_only: observing,
        reason: format!(
            "{why}; tool={} job={} index={} args_len={} labels={}; {audit_note}",
            check.tool, check.job_id, check.index, check.args_json.len(), labels
        ),
    };
    (StatusCode::OK, Json(body)).into_response()
}

async fn chat_completions(
    State(gw): State<Arc<Gateway>>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    let upstream_url = format!("{}/chat/completions", gw.config.upstream.trim_end_matches('/'));

    // Forward with the caller's headers (authorization transparency).
    let mut req = gw.client.post(&upstream_url);
    if let Some(auth) = headers.get("authorization") {
        if let Ok(v) = auth.to_str() {
            req = req.header("authorization", v);
        }
    }
    req = req.header("content-type", "application/json");

    let is_stream = body.get("stream").and_then(Value::as_bool).unwrap_or(false);

    match req.json(&body).send().await {
        Ok(upstream) => {
            let status = upstream.status();
            let mut out_headers = HeaderMap::new();
            if let Some(ct) = upstream.headers().get("content-type") {
                out_headers.insert("content-type", ct.clone());
            }

            if is_stream {
                // SSE pass-through: stream chunks as they arrive (no buffer).
                let stream = upstream.bytes_stream();
                let body = Body::from_stream(stream);
                (status, out_headers, body).into_response()
            } else {
                match upstream.bytes().await {
                    Ok(bytes) => (status, out_headers, bytes).into_response(),
                    Err(e) => (
                        StatusCode::BAD_GATEWAY,
                        Json(Value::String(format!("upstream read error: {e}"))),
                    )
                        .into_response(),
                }
            }
        }
        Err(e) => (
            StatusCode::BAD_GATEWAY,
            Json(Value::String(format!("upstream unreachable: {e}"))),
        )
            .into_response(),
    }
}

/// Mount **only** the security-gate endpoint on a caller-supplied router.
///
/// Why this exists: the gate handler always lived on `Gateway` state, while the served
/// pipeline is built from `GatewayState` — so the gate was routable in one builder and
/// 404 in the other. Mounting the single route keeps the handler unchanged and avoids
/// merging two routers that would collide on `/v1/chat/completions`.
///
/// The caller passes only the upstream URL here: the static access table and the audit
/// chain are configured elsewhere today. With no table this now answers `reject` and
/// names `gate=none` (fail-closed, 2026-12-19) instead of pretending a missing table passed.
pub fn mount_security_gate(router: axum::Router, upstream: impl Into<String>) -> axum::Router {
    mount_security_gate_with(router, upstream, None, None)
}

/// 装配型挂载：把**准入表**与**审计链**接到既有 `/v1/security/gate`（2026-12-03 授权）。
///
/// 口径（I7，沿用 `state.rs` 的既有注释）：`None` = **没装**，不是"装了个空的"。
/// 未装配时与 `mount_security_gate` 完全同形（同一路由、同一 `GatewayConfig::default()`），
/// ⇒ 既有调用点行为逐字不变。
pub fn mount_security_gate_with(
    router: axum::Router,
    upstream: impl Into<String>,
    #[cfg(feature = "access")] access: Option<crate::access::AccessTable>,
    #[cfg(feature = "audit")] chain: Option<std::sync::Arc<std::sync::Mutex<tuck_audit::AuditChain>>>,
    #[cfg(not(feature = "access"))] _access: Option<()>,
    #[cfg(not(feature = "audit"))] _chain: Option<()>,
) -> axum::Router {
    #[allow(unused_mut)]
    let mut config = GatewayConfig { upstream: upstream.into(), ..Default::default() };
    #[cfg(feature = "access")]
    {
        config.access = access;
    }
    #[cfg(feature = "audit")]
    {
        config.chain = chain;
    }
    let gate: axum::Router = axum::Router::new()
        .route("/v1/security/gate", axum::routing::post(security_gate))
        .with_state(std::sync::Arc::new(Gateway::new(config)));
    router.merge(gate)
}

/// 追加一条审计记录：**开了 anchor 就走签名版**（链头签名进锚点记录），否则普通追加。
/// 为什么要统一入口：gateway 有两处写账（转发/安全门），两处各写一遍必然漂。
pub fn append_record(
    chain: &mut tuck_audit::AuditChain,
    payload: serde_json::Value,
) -> Result<tuck_audit::AuditRecord, tuck_audit::AuditError> {
    #[cfg(feature = "anchor")]
    {
        chain.append_anchored(&tuck_audit::SystemClock, payload)
    }
    #[cfg(not(feature = "anchor"))]
    {
        chain.append(&tuck_audit::SystemClock, payload)
    }
}
