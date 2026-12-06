//! Tuck — Helix ecosystem immune system.
//!
//! Binary entry point. Thin assembly layer only — all business logic lives in `tuck-core`.
//!
//! # Principles
//! - **极致解耦**: Binary only assembles crates, no business logic here.
//! - **按需加载**: Components loaded only when needed (proxy/audit/credential are optional features).
//! - **按需驱动**: Event-driven, no polling. `decide()` is called per-frame, not in a loop.
//! - **极致复用**: Reuses `tuck-core` decision engine, BIND-19 PFP types, CI-144 protocol family.
//! - **物理事实优先**: Decisions based on PFP physical features (sensor-driven), not AI semantics.
//! - **确定性优先**: Fixed offset, bit operations, match jump table, no branch, no heap allocation in hot path.

mod logging;

use clap::Parser;
use tuck_core::{config::TuckConfig, decide_from_bytes, SecurityPolicy};

/// Tuck — Helix ecosystem immune system (CI-144 PFP consumer, hard real-time security gate).
#[derive(Parser, Debug)]
#[command(
    name = "tuck",
    version,
    about,
    after_help = "FIRST RUN (development):\n  \
  tuck --init                        # keys + config + lines for the neighbours\n  \
  tuck -c ~/.helix/tuck/config.toml  # serve\n\
\nCHECKS (any time, service not required):\n  \
  tuck --verify-chain <chain>\n  \
  tuck --verify-anchors <chain> --anchor-pubkey <pubkey.hex>"
)]
struct Cli {
    /// PFP header bytes as hex (e.g. "CF140000"). If omitted, runs in library mode.
    #[arg(short, long)]
    pfp: Option<String>,

    /// Configuration file path (TOML).
    #[arg(short, long)]
    config: Option<String>,

    /// 离线验锚点：`--verify-anchors <chain> --anchor-pubkey <hexfile>`（不启动服务）
    #[arg(long, value_name = "CHAIN")]
    verify_anchors: Option<String>,
    /// 公钥（32 字节 hex 文件）
    #[arg(long, value_name = "FILE")]
    anchor_pubkey: Option<String>,
    /// 至少要多少个锚点才算通过（默认 1）
    #[arg(long, default_value_t = 1)]
    min_anchors: u64,
    /// 只验哈希链完整性：`--verify-chain <chain>`（改一条就得红）
    #[arg(long, value_name = "CHAIN")]
    verify_chain: Option<String>,
    /// 生成/刷新本机钥匙与配置骨架：`--init [--force]`（开发期一把过）
    #[arg(long)]
    init: bool,
    /// `--init` 时覆盖已有钥匙（会打印新公钥；旧公钥验不了旧锚点）
    #[arg(long)]
    force: bool,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();

    #[cfg(feature = "anchor")]
    if cli.init {
        let report = init_local(&cli)?;
        println!("{report}");
        std::process::exit(0);
    }

    if let Some(chain) = cli.verify_chain.as_deref() {
        let report = tuck_audit::verify_chain(std::path::Path::new(chain)).map_err(|e| e.to_string())?;
        println!("{}", serde_json::to_string_pretty(&serde_json::json!({
            "records": report.entries, "ok": report.ok, "first_break": report.first_break, "reason": report.reason,
        })).unwrap_or_default());
        std::process::exit(if report.ok { 0 } else { 1 });
    }

    #[cfg(feature = "anchor")]
    if let (Some(chain), Some(pk)) = (cli.verify_anchors.as_deref(), cli.anchor_pubkey.as_deref()) {
        let hex = std::fs::read_to_string(pk).map_err(|e| format!("pubkey {pk}: {e}"))?;
        let key = tuck_core::config::parse_anchor_seed(&hex)?;
        let report = tuck_audit::verify_anchors(std::path::Path::new(chain), &key, cli.min_anchors)
            .map_err(|e| e.to_string())?;
        println!("{}", serde_json::to_string_pretty(&serde_json::json!({
            "anchors": report.anchors, "min_anchors": report.min_anchors, "ok": report.ok,
        })).unwrap_or_default());
        std::process::exit(if report.ok { 0 } else { 1 });
    }

    /* 没给 `--config` 也没 `--init`：**先引导**，别让人去猜（"记不住命令"是可避免的成本）。 */
    if cli.config.is_none() && !cli.init {
        if let Some(home) = tuck_core::config::helix_home() {
            let cfg = format!("{home}/config.toml");
            if !std::path::Path::new(&cfg).exists() {
                eprintln!(
                    "no config at {cfg}\n\
                     next step: `tuck --init`  (creates keys + config and prints the lines for anaphase / Cellrix)\n\
                     then:      `tuck -c {cfg}`"
                );
                std::process::exit(2);
            }
        }
    }

    // Load configuration (TOML file + environment variable overrides)
    let config = TuckConfig::load(cli.config.as_deref())?;

    // Initialize structured logging (按需加载: only when binary runs)
    let _logging_guard = logging::init_logging(&config.log)?;

    tracing::info!(
        target: "tuck::startup",
        version = env!("CARGO_PKG_VERSION"),
        host = %config.server.host,
        port = config.server.port,
        fail_closed = config.security.fail_closed,
        "Tuck starting up"
    );

    // Content-governance gateway service (feature `gateway`, 按需加载).
    // Tuck becomes the only LLM-traffic door: assembled here, no business
    // logic in the binary (极致解耦).
    #[cfg(feature = "gateway")]
    if config.gateway.enabled {
        return serve_gateway(config).await;
    }

    // Default policy (按需驱动: policy loaded once, decide() called per-frame)
    let policy = SecurityPolicy::default();

    if let Some(hex) = cli.pfp {
        // Decode hex PFP bytes
        let bytes = hex::decode(&hex)?;
        let decision = decide_from_bytes(&bytes, &policy);

        // Structured logging
        tracing::info!(
            target: "tuck::decision",
            pfp = %hex.to_uppercase(),
            decision = ?decision,
            "PFP decision"
        );

        println!("PFP: 0x{}", hex.to_uppercase());
        println!("Decision: {:?}", decision);
    } else {
        // Library mode — print info
        println!("Tuck v{} — Helix ecosystem immune system", env!("CARGO_PKG_VERSION"));
        println!();
        println!("Usage: tuck --pfp <hex-bytes>");
        println!("Example: tuck --pfp CF140800  (CRITICAL risk, normal override)");
        println!();
        println!("Configuration:");
        println!("  --config <path>  TOML configuration file");
        println!("  Environment: TUCK_SERVER__PORT, TUCK_LOG__LEVEL, etc.");
        println!();
        println!("Principles: 极致解耦 / 按需加载 / 按需驱动 / 极致复用 / 物理事实优先 / 确定性优先");
    }

    tracing::info!(target: "tuck::shutdown", "Tuck shutting down");
    Ok(())
}

/// Serve the content-governance gateway (feature `gateway`).
///
/// Assembled from tuck-gateway parts only: identity gate (static key +
/// JWT), upstream credential injection (L2), detection rules from file,
/// tamper-evident audit chain. Everything injected from config — zero
/// hardcoded values.
/// 开审计链：配了锚点（`audit_anchor_every>0` + seed 文件）就**签名链头**，否则普通链。
/// 为什么要有这一层：哈希链只能证明"没被改"，签名把"谁写的、什么时候"钉到私钥上，
/// 公钥侧可离线验（`verify_anchors`），这才叫安全保证。
fn open_chain(gw: &tuck_core::config::GatewayConfig) -> Result<tuck_audit::AuditChain, String> {
    let path = std::path::Path::new(&gw.audit_path);
    #[cfg(feature = "anchor")]
    if gw.audit_anchor_every > 0 && !gw.audit_anchor_key.is_empty() {
        let hex = std::fs::read_to_string(&gw.audit_anchor_key)
            .map_err(|e| format!("anchor key {}: {e}", gw.audit_anchor_key))?;
        let seed = tuck_core::config::parse_anchor_seed(&hex)?;
        return tuck_audit::AuditChain::open_with_anchor(path, gw.audit_anchor_every, move |msg: &[u8]| {
            tuck_audit::ed25519::sign(&seed, msg)
        })
        .map_err(|e| e.to_string());
    }
    tuck_audit::AuditChain::open(path).map_err(|e| e.to_string())
}

#[cfg(feature = "gateway")]
async fn serve_gateway(config: tuck_core::config::TuckConfig) -> Result<(), Box<dyn std::error::Error>> {
    use tuck_gateway::{AuthConfig, GatewayState, governance_router};

    let gw = config.gateway;
    if gw.upstream.is_empty() {
        tracing::error!(target: "tuck::gateway", "gateway enabled but upstream is empty");
        return Err("gateway enabled but upstream is empty".into());
    }

    // Identity gate: static key + optional JWT secret (fail-closed).
    let auth = AuthConfig {
        api_key: if gw.api_key.is_empty() { None } else { Some(gw.api_key.clone()) },
        jwt_secret: if gw.jwt_secret.is_empty() { None } else { Some(gw.jwt_secret.clone()) },
    };

    let mut state = GatewayState::new(gw.upstream.clone());
    if !gw.upstream_key.is_empty() {
        state = state.with_upstream_key(gw.upstream_key.clone());
    }
    // Multi-upstream routing table (X-Route-Tier → endpoint + L2 key).
    if !gw.upstreams.is_empty() {
        let entries = gw
            .upstreams
            .iter()
            .filter(|e| !e.tier.is_empty() && !e.base_url.is_empty())
            .map(|e| tuck_gateway::UpstreamEntry {
                tier: e.tier.clone(),
                base_url: e.base_url.clone(),
                upstream_key: if e.upstream_key.is_empty() {
                    None
                } else {
                    Some(e.upstream_key.clone())
                },
            })
            .collect::<Vec<_>>();
        if !entries.is_empty() {
            state = state.with_upstreams(entries);
        }
    }
    #[cfg(feature = "anchor")]
    if gw.enabled && gw.audit_anchor_every > 0 && gw.audit_anchor_key.is_empty() {
        tracing::warn!(
            target: "tuck::gateway",
            "audit_anchor_every is set but audit_anchor_key is empty ⇒ the chain is NOT signed; \n             run `tuck --init` (or point audit_anchor_key at ~/.helix/tuck/keys/private_key.hex)"
        );
    }
    // Audit chain (feature `audit`): tamper-evident ledger for every call.
    if !gw.audit_path.is_empty() {
        if let Some(dir) = std::path::Path::new(&gw.audit_path).parent() {
            std::fs::create_dir_all(dir).map_err(|e| format!("audit dir {}: {e}", dir.display()))?;
        }
        let chain = open_chain(&gw)?;
        state = state.with_chain(chain);
    }

    // Detection rules from file (empty = no rules).
    let rules = if gw.rules_path.is_empty() {
        tuck_gateway::policy::RuleSet::compile(&[])?
    } else {
        let raw = std::fs::read_to_string(&gw.rules_path)?;
        let list: Vec<tuck_gateway::policy::Rule> = serde_json::from_str(&raw)?;
        tuck_gateway::policy::RuleSet::compile(&list)?
    };

    let router = governance_router(std::sync::Arc::new(state), rules, tuck_gateway::matrix::PolicyMatrix::default(), auth);
    // ① 安全门挂到 served router：同一端口、只多这一条路由（不 merge 两个完整 router，避免 path 冲突）。
    /* 2026-12-03 授权：把准入表 + 审计链接到既有 `/v1/security/gate`。
     * 口径：`access_rules_path` 为空 ⇒ **没装门**（`gate=none` 逐字保留），不是"装了空表"。
     * `access_observe_only` 默认 true ⇒ 装表不改变放行行为（ADR-0005 H-6 的观察态）。 */
    #[cfg(feature = "access")]
    let access_table = if gw.access_rules_path.is_empty() {
        None
    } else {
        let raw = std::fs::read_to_string(&gw.access_rules_path)?;
        let rules: Vec<tuck_gateway::access::AccessRule> = serde_json::from_str(&raw)?;
        let cfg = tuck_gateway::access::AccessConfig {
            observe_only: gw.access_observe_only,
            ..Default::default()
        };
        Some(tuck_gateway::access::AccessTable::compile(rules, cfg).map_err(|e| format!("access table: {e}"))?)
    };
    #[cfg(feature = "audit_chain")]
    let gate_chain = if gw.audit_path.is_empty() {
        None
    } else {
        /* 默认路径可能还不存在（`$HOME/.helix/tuck/`）：**先建父目录**，否则 Tuck 起不来
         * 而且报的是一句没有上下文的 `No such file or directory`（2026-12-06 实测）。 */
        if let Some(dir) = std::path::Path::new(&gw.audit_path).parent() {
            std::fs::create_dir_all(dir).map_err(|e| format!("audit dir {}: {e}", dir.display()))?;
        }
        Some(std::sync::Arc::new(std::sync::Mutex::new(
            tuck_audit::AuditChain::open(std::path::Path::new(&gw.audit_path))?,
        )))
    };
    #[cfg(feature = "access")]
    let router = tuck_gateway::mount_security_gate_with(router, gw.upstream.clone(), access_table, gate_chain);
    #[cfg(not(feature = "access"))]
    let router = tuck_gateway::mount_security_gate(router, gw.upstream.clone());
    let addr = format!("{}:{}", config.server.host, config.server.port);
    let listener = tokio::net::TcpListener::bind(&addr).await?;

    // ADR-0006: an unconfigured audit chain is not an error — an ungoverned
    // deployment is a legitimate choice — but it must not be a *surprise*. The
    // gateway serves either way, so say out loud that the "only door" keeps no
    // ledger. Without this line the absence is discoverable only by asking
    // `/v1/audit` and reading a 404, which is how a whole audit leg stayed
    // invisible while every launcher reported Tuck healthy.
    if gw.audit_path.is_empty() {
        tracing::warn!(
            target: "tuck::gateway",
            "audit chain NOT configured (gateway.audit_path is empty): \
             GET /v1/audit will answer 404 no_audit_chain — this gateway keeps no ledger"
        );
    }

    tracing::info!(
        target: "tuck::gateway",
        addr = %addr,
        upstream = %gw.upstream,
        audit = %gw.audit_path,
        "content-governance gateway serving"
    );

    axum::serve(listener, router).await?;
    Ok(())
}

/// 开发期引导：**本机自动配对** —— 生成钥匙（hex + PEM）、必要时写配置骨架、给出路径。
///
/// 覆盖链：已有文件默认保留（`--force` 覆盖）；`TUCK_HOME` 可换根目录（默认 `~/.helix/tuck`）。
/// 打印的路径就是"让它一直能用"所需要保存的东西。
#[cfg(feature = "anchor")]
fn init_local(cli: &Cli) -> Result<String, Box<dyn std::error::Error>> {
    use base64::Engine as _;
    use ed25519_dalek::SigningKey;
    use rand::RngCore as _;

    let home = tuck_core::config::helix_home().ok_or("no HOME/TUCK_HOME")?;
    let keys = std::path::Path::new(&home).join("keys");
    std::fs::create_dir_all(&keys)?;
    let seed_path = keys.join("private_key.hex");
    let exists = seed_path.exists();

    let seed: [u8; 32] = if exists && !cli.force {
        let hex = std::fs::read_to_string(&seed_path)?;
        tuck_core::config::parse_anchor_seed(&hex)?
    } else {
        let mut s = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut s);
        std::fs::write(&seed_path, format!("{}\n", hex_of(&s)))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&seed_path, std::fs::Permissions::from_mode(0o600))?;
        }
        s
    };
    let vk = SigningKey::from_bytes(&seed).verifying_key().to_bytes();
    std::fs::write(keys.join("public_key.hex"), format!("{}\n", hex_of(&vk)))?;
    std::fs::write(keys.join("private_key.pem"), pem("PRIVATE KEY", &pkcs8(&seed)))?;
    std::fs::write(keys.join("public_key.pem"), pem("PUBLIC KEY", &spki(&vk)))?;

    let cfg = std::path::Path::new(&home).join("config.toml");
    let mut created_cfg = false;
    let mut api_key = String::new();
    if !cfg.exists() || cli.force {
        let mut r = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut r);
        api_key = hex_of(&r);
        std::fs::write(&cfg, format!(
            "# 由 `tuck --init` 生成（开发期）。上游与 key 属于 FlowModus/供应商，请自行填写。\n\
[server]\nhost = \"127.0.0.1\"\nport = 60052\n\n\
[gateway]\nenabled = true\napi_key = \"{api_key}\"\n\
audit_anchor_every = 2\naudit_anchor_key = \"{}\"\n\
upstream = \"http://127.0.0.1:8080/v1\"\n", seed_path.display()))?;
        created_cfg = true;
    }
    Ok(format!(
        "{{init: true, regenerated: {}, home: \"{home}\", config_written: {created_cfg}, api_key: \"{}\"}}\n\
keys: {}/private_key.pem · {}/public_key.pem (hex beside them)\n\
anaphase/config.toml:\n  reasoning_endpoint = \"http://127.0.0.1:60052/v1\"\n  \
reasoning_api_key = \"{}\"\n  tuck_endpoint = \"http://127.0.0.1:60052\"\n\
cellrix: --tuck-key {}",
        cli.force, if api_key.is_empty() { "(unchanged)" } else { &api_key }, keys.display(), keys.display(),
        if api_key.is_empty() { "(existing)" } else { &api_key }, if api_key.is_empty() { "(existing)" } else { &api_key }
    ))
}

#[cfg(feature = "anchor")]
fn hex_of(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// PKCS#8（Ed25519 私钥）DER：`302e020100300506032b657004220420 || seed`
#[cfg(feature = "anchor")]
fn pkcs8(seed: &[u8; 32]) -> Vec<u8> {
    let mut v = vec![0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20];
    v.extend_from_slice(seed);
    v
}

/// SPKI（Ed25519 公钥）DER：`302a300506032b6570032100 || pub`
#[cfg(feature = "anchor")]
fn spki(pk: &[u8; 32]) -> Vec<u8> {
    let mut v = vec![0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00];
    v.extend_from_slice(pk);
    v
}

#[cfg(feature = "anchor")]
fn pem(label: &str, der: &[u8]) -> String {
    use base64::Engine as _;
    let b64 = base64::engine::general_purpose::STANDARD.encode(der);
    let body: Vec<String> = b64.as_bytes().chunks(64).map(|c| String::from_utf8_lossy(c).to_string()).collect();
    format!("-----BEGIN {label}-----\n{}\n-----END {label}-----\n", body.join("\n"))
}

#[cfg(all(test, feature = "anchor"))]
mod init_tests {
    use super::{pem, pkcs8, spki};

    /// 生成的 PEM 必须是**标准 PKCS#8 / SPKI**（openssl 能读），长度与头部固定。
    /// 反样本：少一个字节的 DER 长度 ⇒ openssl 打不开（这里先钉住长度与头）。
    #[test]
    fn generated_pem_is_standard_pkcs8_and_spki() {
        let seed = [7u8; 32];
        let d = pkcs8(&seed);
        assert_eq!(d.len(), 48);
        assert_eq!(&d[..2], &[0x30, 0x2e]);
        let p = spki(&[9u8; 32]);
        assert_eq!(p.len(), 44);
        assert_eq!(&p[..2], &[0x30, 0x2a]);
        let text = pem("PRIVATE KEY", &d);
        assert!(text.starts_with("-----BEGIN PRIVATE KEY-----"));
        assert!(text.trim_end().ends_with("-----END PRIVATE KEY-----"));
        assert!(text.lines().nth(1).map(|l| l.len() <= 64).unwrap_or(false), "base64 行宽须 <=64");
    }
}
