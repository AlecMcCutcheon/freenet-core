//! Local contract protect — node-local retention that is **not** on the wire.
//!
//! Apps discover support via `GET /v1/features`. Mutating ops require either
//! the operator admin token (CLI) or a prior app grant (website after grant).
//! Granted apps must use scoped grants (`create-scope` / `sync-scope`); bare
//! Protect is admin-only.
//!
//! See `Freenet/docs/proposals/local-contract-protect.md`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use serde::{Deserialize, Serialize};
use tracing::{info, warn};

pub const CAPABILITY_ID: &str = "local_contract_protect";
pub const HTTP_PREFIX: &str = "/v1/local-protect";
pub const FEATURES_PATH: &str = "/v1/features";
pub const ADMIN_TOKEN_HEADER: &str = "x-freenet-admin-token";
pub const APP_CONTRACT_HEADER: &str = "x-freenet-app-contract";

/// Default fraction of effective hosting budget allowed for Protect pins.
pub const DEFAULT_PROTECT_PCT: f64 = 0.25;

const STATE_FILE: &str = "local_protect_state.json";
const TOKEN_FILE: &str = "local_protect_admin_token";

/// Looks up hosted state size (bytes) for a protect key string (`ContractKey` Display).
pub type ProtectSizeLookup = Arc<dyn Fn(&str) -> u64 + Send + Sync>;

static SIZE_LOOKUP: OnceLock<Mutex<Option<ProtectSizeLookup>>> = OnceLock::new();
/// Live `min(ram_hosting, disk_budget)` from the hosting manager (bytes).
static EFFECTIVE_HOSTING_BUDGET: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct PersistState {
    /// Contract keys (string form) currently protected on this node.
    protected: BTreeMap<String, ProtectedMeta>,
    /// App website contract keys allowed to call Protect APIs (Layer A).
    app_grants: BTreeSet<String>,
    /// Scoped grants (Layer B): anchor + ledger.
    #[serde(default)]
    scopes: BTreeMap<String, ProtectScope>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ProtectedMeta {
    protected_at_ms: u64,
    /// App contract that requested the pin, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    by_app: Option<String>,
    /// Scope grant_id that owns this pin, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    grant_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ScopePolicyKind {
    Single,
    AnchorPlusMembers,
}

impl Default for ScopePolicyKind {
    fn default() -> Self {
        Self::Single
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ScopePolicy {
    #[serde(default)]
    pub kind: ScopePolicyKind,
    /// Opaque membership recipe for apps (field paths, retention, etc.).
    /// freenet-core does not interpret this; see proposal MembershipSpec.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub member_hint: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProtectScope {
    pub grant_id: String,
    pub app_contract: String,
    pub anchor_key: String,
    #[serde(default)]
    pub policy: ScopePolicy,
    /// Keys currently protected under this grant (includes anchor when synced).
    #[serde(default)]
    pub ledger: BTreeSet<String>,
}

#[derive(Debug)]
struct Registry {
    data_dir: PathBuf,
    admin_token: String,
    state: PersistState,
    protect_pct: f64,
    /// Optional absolute byte cap (`protect-budget` / `PROTECT_BUDGET`).
    protect_budget_absolute: Option<u64>,
    /// Count of Protect/sync refusals due to protect-budget overflow.
    budget_refusals: u64,
}

static REGISTRY: OnceLock<Mutex<Option<Registry>>> = OnceLock::new();

fn registry_slot() -> &'static Mutex<Option<Registry>> {
    REGISTRY.get_or_init(|| Mutex::new(None))
}

fn size_lookup_slot() -> &'static Mutex<Option<ProtectSizeLookup>> {
    SIZE_LOOKUP.get_or_init(|| Mutex::new(None))
}

/// Install (or replace) the hosting-cache size lookup used for Protect metering.
pub fn install_size_lookup(lookup: ProtectSizeLookup) {
    *size_lookup_slot().lock().expect("size lookup") = Some(lookup);
}

/// Publish the live effective hosting budget (`min(ram, disk)`).
pub fn set_effective_hosting_budget(bytes: u64) {
    EFFECTIVE_HOSTING_BUDGET.store(bytes, Ordering::Relaxed);
}

pub fn effective_hosting_budget() -> u64 {
    EFFECTIVE_HOSTING_BUDGET.load(Ordering::Relaxed)
}

fn lookup_key_size(key: &str) -> u64 {
    let guard = size_lookup_slot().lock().expect("size lookup");
    match guard.as_ref() {
        Some(f) => f(key),
        None => 0,
    }
}

fn protect_budget_bytes(reg: &Registry) -> u64 {
    let effective = effective_hosting_budget();
    let from_pct = ((reg.protect_pct.clamp(0.0, 1.0)) * (effective as f64)).floor() as u64;
    match reg.protect_budget_absolute {
        Some(cap) => from_pct.min(cap),
        None => from_pct,
    }
}

fn protect_used_bytes(reg: &Registry) -> u64 {
    reg.state
        .protected
        .keys()
        .map(|k| lookup_key_size(k))
        .sum()
}

/// Refuse if adding `delta_keys` (not already protected) would exceed budget.
fn check_budget_for_new_keys(
    reg: &mut Registry,
    delta_keys: &[String],
) -> Result<(), ProtectErrorBody> {
    let budget = protect_budget_bytes(reg);
    if budget == 0 && effective_hosting_budget() == 0 {
        // Hosting bridge not ready yet — allow (tests / early CLI); status shows 0.
        return Ok(());
    }
    let used = protect_used_bytes(reg);
    let mut add = 0u64;
    for k in delta_keys {
        if reg.state.protected.contains_key(k) {
            continue;
        }
        add = add.saturating_add(lookup_key_size(k));
    }
    // Conservative: if we would add keys with unknown size (0) while already at
    // or over budget, refuse so we never silently grow past the cap.
    let new_count = delta_keys
        .iter()
        .filter(|k| !reg.state.protected.contains_key(*k))
        .count();
    if used.saturating_add(add) > budget
        || (new_count > 0 && add == 0 && used >= budget && budget > 0)
    {
        reg.budget_refusals = reg.budget_refusals.saturating_add(1);
        return Err(ProtectErrorBody {
            error: format!(
                "pin budget exceeded: used {used} + add {add} > budget {budget} \
                 (protect_pct={}, effective_hosting={})",
                reg.protect_pct,
                effective_hosting_budget()
            ),
            code: "protect_budget_exceeded",
        });
    }
    Ok(())
}

/// Initialize (or re-bind) local-protect storage under `data_dir`.
/// Safe to call once at node startup.
pub fn init(data_dir: PathBuf) {
    init_with_budget(data_dir, DEFAULT_PROTECT_PCT, None, 0);
}

/// Initialize with operator Protect budget knobs and initial effective hosting floor.
pub fn init_with_budget(
    data_dir: PathBuf,
    protect_pct: f64,
    protect_budget_absolute: Option<u64>,
    initial_effective_hosting: u64,
) {
    let admin_token = load_or_create_admin_token(&data_dir);
    let state = load_state(&data_dir);
    let pct = if protect_pct.is_finite() {
        protect_pct.clamp(0.0, 1.0)
    } else {
        DEFAULT_PROTECT_PCT
    };
    if initial_effective_hosting > 0 {
        set_effective_hosting_budget(initial_effective_hosting);
    }
    let mut guard = registry_slot().lock().expect("local_protect registry");
    *guard = Some(Registry {
        data_dir,
        admin_token,
        state,
        protect_pct: pct,
        protect_budget_absolute,
        budget_refusals: 0,
    });
    info!(
        target: "local_protect",
        protect_pct = pct,
        protect_budget_absolute = ?protect_budget_absolute,
        "local contract protect enabled (capability={CAPABILITY_ID})"
    );
}

/// Update budget knobs after init (e.g. when config is applied).
pub fn configure_budget(protect_pct: f64, protect_budget_absolute: Option<u64>) {
    ensure_init_default();
    let mut guard = registry_slot().lock().expect("local_protect registry");
    let reg = guard.as_mut().expect("initialized");
    reg.protect_pct = if protect_pct.is_finite() {
        protect_pct.clamp(0.0, 1.0)
    } else {
        DEFAULT_PROTECT_PCT
    };
    reg.protect_budget_absolute = protect_budget_absolute;
}

fn ensure_init_default() {
    let mut guard = registry_slot().lock().expect("local_protect registry");
    if guard.is_some() {
        return;
    }
    let data_dir = default_data_dir();
    let admin_token = load_or_create_admin_token(&data_dir);
    let state = load_state(&data_dir);
    *guard = Some(Registry {
        data_dir,
        admin_token,
        state,
        protect_pct: DEFAULT_PROTECT_PCT,
        protect_budget_absolute: None,
        budget_refusals: 0,
    });
}

fn default_data_dir() -> PathBuf {
    if let Ok(p) = std::env::var("FREENET_DATA_DIR") {
        return PathBuf::from(p);
    }
    // Match freenet-core ConfigPaths / ProjectDirs layout.
    directories::ProjectDirs::from("", "The Freenet Project Inc", "Freenet")
        .map(|p| p.data_dir().to_path_buf())
        .or_else(|| dirs::data_dir().map(|d| d.join("freenet")))
        .unwrap_or_else(|| PathBuf::from(".").join("freenet"))
}

fn token_path(data_dir: &Path) -> PathBuf {
    data_dir.join(TOKEN_FILE)
}

fn state_path(data_dir: &Path) -> PathBuf {
    data_dir.join(STATE_FILE)
}

fn load_or_create_admin_token(data_dir: &Path) -> String {
    if let Ok(env) = std::env::var("FREENET_LOCAL_PROTECT_TOKEN") {
        let t = env.trim().to_string();
        if !t.is_empty() {
            return t;
        }
    }
    let path = token_path(data_dir);
    if let Ok(existing) = fs::read_to_string(&path) {
        let t = existing.trim().to_string();
        if !t.is_empty() {
            return t;
        }
    }
    let _ = fs::create_dir_all(data_dir);
    let token = generate_token();
    if let Err(e) = write_secret_file(&path, &token) {
        warn!(
            target: "local_protect",
            error = %e,
            "failed to persist admin token; using ephemeral token for this process"
        );
    }
    token
}

fn generate_token() -> String {
    use chacha20poly1305::aead::{OsRng, rand_core::RngCore};
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    hex::encode(bytes)
}

fn write_secret_file(path: &Path, contents: &str) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut f = fs::File::create(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    f.write_all(contents.as_bytes())?;
    f.write_all(b"\n")?;
    Ok(())
}

fn load_state(data_dir: &Path) -> PersistState {
    let path = state_path(data_dir);
    match fs::read_to_string(&path) {
        Ok(s) => serde_json::from_str(&s).unwrap_or_default(),
        Err(_) => PersistState::default(),
    }
}

fn save_state(reg: &Registry) {
    let path = state_path(&reg.data_dir);
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    match serde_json::to_vec_pretty(&reg.state) {
        Ok(bytes) => {
            if let Err(e) = fs::write(&path, bytes) {
                warn!(target: "local_protect", error = %e, "failed to persist protect state");
            }
        }
        Err(e) => {
            warn!(target: "local_protect", error = %e, "failed to serialize protect state");
        }
    }
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// True if this contract key is operator/app-protected on this node.
pub fn is_protected(key: &str) -> bool {
    ensure_init_default();
    let guard = registry_slot().lock().expect("local_protect registry");
    guard
        .as_ref()
        .map(|r| r.state.protected.contains_key(key))
        .unwrap_or(false)
}

pub fn is_protected_key(key: &freenet_stdlib::prelude::ContractKey) -> bool {
    is_protected(&key.to_string())
}

#[derive(Debug, Clone, Serialize)]
pub struct FeaturesResponse {
    pub version: u32,
    pub capabilities: Vec<&'static str>,
    pub local_contract_protect: LocalProtectFeature,
}

#[derive(Debug, Clone, Serialize)]
pub struct LocalProtectFeature {
    pub api_version: u32,
    pub protect_pct: f64,
    pub protect_budget_bytes: u64,
    pub protect_used_bytes: u64,
    pub effective_hosting_budget_bytes: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub protect_budget_absolute: Option<u64>,
    pub http_prefix: &'static str,
    /// Where this node reads the admin token (helps CLI alignment).
    pub admin_token_path: String,
}

pub fn features_json() -> FeaturesResponse {
    ensure_init_default();
    let (pct, absolute, token_path, budget, used) = {
        let guard = registry_slot().lock().expect("local_protect registry");
        let reg = guard.as_ref();
        let pct = reg.map(|r| r.protect_pct).unwrap_or(DEFAULT_PROTECT_PCT);
        let absolute = reg.and_then(|r| r.protect_budget_absolute);
        let token_path = reg
            .map(|r| token_path(&r.data_dir).display().to_string())
            .unwrap_or_else(|| token_path(&default_data_dir()).display().to_string());
        let budget = reg.map(protect_budget_bytes).unwrap_or(0);
        let used = reg.map(protect_used_bytes).unwrap_or(0);
        (pct, absolute, token_path, budget, used)
    };
    FeaturesResponse {
        version: 1,
        capabilities: vec![CAPABILITY_ID],
        local_contract_protect: LocalProtectFeature {
            // v3: OAuth presentation + request-scope overlay
            // v4 fields: budget metering on features/status
            api_version: 4,
            protect_pct: pct,
            protect_budget_bytes: budget,
            protect_used_bytes: used,
            effective_hosting_budget_bytes: effective_hosting_budget(),
            protect_budget_absolute: absolute,
            http_prefix: HTTP_PREFIX,
            admin_token_path: token_path,
        },
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ProtectedEntry {
    pub key: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub by_app: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub grant_id: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct StatusResponse {
    pub protected_count: usize,
    pub protected_keys: Vec<String>,
    /// Same set as `protected_keys`, with app/scope provenance for the dashboard.
    pub protected: Vec<ProtectedEntry>,
    pub app_grants: Vec<String>,
    pub protect_pct: f64,
    pub protect_budget_bytes: u64,
    pub protect_used_bytes: u64,
    pub effective_hosting_budget_bytes: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub protect_budget_absolute: Option<u64>,
    pub budget_refusals: u64,
    pub scopes: Vec<ProtectScope>,
}

pub fn status() -> StatusResponse {
    ensure_init_default();
    let mut guard = registry_slot().lock().expect("local_protect registry");
    let reg = guard.as_mut().expect("local_protect initialized");
    // Defense in depth: drop orphan scopes whose app grant is gone (legacy state).
    let orphan_ids: Vec<String> = reg
        .state
        .scopes
        .iter()
        .filter(|(_, s)| !reg.state.app_grants.contains(&s.app_contract))
        .map(|(id, _)| id.clone())
        .collect();
    let mut dirty = false;
    for gid in &orphan_ids {
        if let Some(scope) = reg.state.scopes.remove(gid) {
            dirty = true;
            for key in &scope.ledger {
                if let Some(meta) = reg.state.protected.get(key) {
                    if meta.grant_id.as_deref() == Some(gid.as_str()) {
                        reg.state.protected.remove(key);
                    }
                }
            }
        }
    }
    if dirty {
        save_state(reg);
    }
    StatusResponse {
        protected_count: reg.state.protected.len(),
        protected_keys: reg.state.protected.keys().cloned().collect(),
        protected: reg
            .state
            .protected
            .iter()
            .map(|(key, meta)| ProtectedEntry {
                key: key.clone(),
                by_app: meta.by_app.clone(),
                grant_id: meta.grant_id.clone(),
            })
            .collect(),
        app_grants: reg.state.app_grants.iter().cloned().collect(),
        protect_pct: reg.protect_pct,
        protect_budget_bytes: protect_budget_bytes(reg),
        protect_used_bytes: protect_used_bytes(reg),
        effective_hosting_budget_bytes: effective_hosting_budget(),
        protect_budget_absolute: reg.protect_budget_absolute,
        budget_refusals: reg.budget_refusals,
        scopes: reg
            .state
            .scopes
            .values()
            .filter(|s| reg.state.app_grants.contains(&s.app_contract))
            .cloned()
            .collect(),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthKind {
    Admin,
    App,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProtectErrorBody {
    pub error: String,
    pub code: &'static str,
}

pub fn verify_admin_token(token: Option<&str>) -> bool {
    ensure_init_default();
    let Some(token) = token.map(str::trim).filter(|t| !t.is_empty()) else {
        return false;
    };
    // Prefer the on-disk token so CLI (`show-token`) and the running node
    // cannot drift if one process regenerated the file after the other started.
    let path = {
        let guard = registry_slot().lock().expect("local_protect registry");
        guard
            .as_ref()
            .map(|r| token_path(&r.data_dir))
            .unwrap_or_else(|| token_path(&default_data_dir()))
    };
    if let Ok(file_tok) = fs::read_to_string(&path) {
        let file_tok = file_tok.trim();
        if !file_tok.is_empty() && constant_time_eq(file_tok.as_bytes(), token.as_bytes()) {
            return true;
        }
    }
    let guard = registry_slot().lock().expect("local_protect registry");
    guard
        .as_ref()
        .map(|r| constant_time_eq(r.admin_token.as_bytes(), token.as_bytes()))
        .unwrap_or(false)
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn read_admin_token_for_cli() -> anyhow::Result<String> {
    ensure_init_default();
    if let Ok(env) = std::env::var("FREENET_LOCAL_PROTECT_TOKEN") {
        let t = env.trim().to_string();
        if !t.is_empty() {
            return Ok(t);
        }
    }
    let guard = registry_slot().lock().expect("local_protect registry");
    let reg = guard
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("local_protect not initialized"))?;
    Ok(reg.admin_token.clone())
}

pub fn admin_token_file_path() -> PathBuf {
    ensure_init_default();
    let guard = registry_slot().lock().expect("local_protect registry");
    token_path(
        &guard
            .as_ref()
            .map(|r| r.data_dir.clone())
            .unwrap_or_else(default_data_dir),
    )
}

/// Authorize a mutating request: admin token OR granted app contract.
pub fn authorize(admin_token: Option<&str>, app_contract: Option<&str>) -> Result<AuthKind, ProtectErrorBody> {
    if verify_admin_token(admin_token) {
        return Ok(AuthKind::Admin);
    }
    let Some(app) = app_contract.map(str::trim).filter(|s| !s.is_empty()) else {
        return Err(ProtectErrorBody {
            error: "missing admin token or app grant".into(),
            code: "unauthorized",
        });
    };
    ensure_init_default();
    let guard = registry_slot().lock().expect("local_protect registry");
    let reg = guard.as_ref().expect("initialized");
    if reg.state.app_grants.contains(app) {
        return Ok(AuthKind::App);
    }
    Err(ProtectErrorBody {
        error: format!(
            "app {app} is not granted local-protect; run: freenet local-protect grant-app {app}"
        ),
        code: "app_not_granted",
    })
}

/// Admin-only bare protect (ops / tests). Apps must use scopes.
pub fn protect_key(key: &str, by_app: Option<String>) -> Result<(), ProtectErrorBody> {
    let key = key.trim();
    if key.is_empty() {
        return Err(ProtectErrorBody {
            error: "empty contract key".into(),
            code: "bad_request",
        });
    }
    ensure_init_default();
    let mut guard = registry_slot().lock().expect("local_protect registry");
    let reg = guard.as_mut().expect("initialized");
    if !reg.state.protected.contains_key(key) {
        check_budget_for_new_keys(reg, &[key.to_string()])?;
    }
    reg.state.protected.insert(
        key.to_string(),
        ProtectedMeta {
            protected_at_ms: now_ms(),
            by_app,
            grant_id: None,
        },
    );
    save_state(reg);
    Ok(())
}

/// Admin-only bare unprotect. Apps must use revoke-scope / sync-scope.
pub fn unprotect_key(key: &str) -> Result<bool, ProtectErrorBody> {
    let key = key.trim();
    if key.is_empty() {
        return Err(ProtectErrorBody {
            error: "empty contract key".into(),
            code: "bad_request",
        });
    }
    ensure_init_default();
    let mut guard = registry_slot().lock().expect("local_protect registry");
    let reg = guard.as_mut().expect("initialized");
    let meta = reg.state.protected.remove(key);
    let removed = meta.is_some();
    if let Some(m) = meta {
        if let Some(gid) = m.grant_id {
            if let Some(scope) = reg.state.scopes.get_mut(&gid) {
                scope.ledger.remove(key);
            }
        }
    }
    if removed {
        save_state(reg);
    }
    Ok(removed)
}

pub fn grant_app(app_contract: &str) -> Result<(), ProtectErrorBody> {
    let app = app_contract.trim();
    if app.is_empty() {
        return Err(ProtectErrorBody {
            error: "empty app contract key".into(),
            code: "bad_request",
        });
    }
    ensure_init_default();
    let mut guard = registry_slot().lock().expect("local_protect registry");
    let reg = guard.as_mut().expect("initialized");
    reg.state.app_grants.insert(app.to_string());
    save_state(reg);
    Ok(())
}

pub fn revoke_app(app_contract: &str) -> Result<bool, ProtectErrorBody> {
    let app = app_contract.trim();
    if app.is_empty() {
        return Err(ProtectErrorBody {
            error: "empty app contract key".into(),
            code: "bad_request",
        });
    }
    ensure_init_default();
    let mut guard = registry_slot().lock().expect("local_protect registry");
    let reg = guard.as_mut().expect("initialized");
    let removed = reg.state.app_grants.remove(app);
    if !removed {
        return Ok(false);
    }
    // Cascade: revoke every scope owned by this app and Unprotect its ledger.
    let cascade_ids: Vec<String> = reg
        .state
        .scopes
        .iter()
        .filter(|(_, s)| s.app_contract == app)
        .map(|(id, _)| id.clone())
        .collect();
    for gid in cascade_ids {
        if let Some(scope) = reg.state.scopes.remove(&gid) {
            for key in &scope.ledger {
                if let Some(meta) = reg.state.protected.get(key) {
                    if meta.grant_id.as_deref() == Some(gid.as_str()) {
                        reg.state.protected.remove(key);
                    }
                }
            }
        }
    }
    save_state(reg);
    Ok(true)
}

/// Operator/dashboard: clear every protected key and every scope (all apps).
/// Does not remove app_grants — call revoke_app for capability revoke + cascade.
pub fn clear_all_protected() -> Result<usize, ProtectErrorBody> {
    ensure_init_default();
    let mut guard = registry_slot().lock().expect("local_protect registry");
    let reg = guard.as_mut().expect("initialized");
    let n = reg.state.protected.len();
    reg.state.protected.clear();
    reg.state.scopes.clear();
    save_state(reg);
    Ok(n)
}

/// Operator/dashboard: revoke every app grant (cascades scopes + pins each).
pub fn revoke_all_apps() -> Result<usize, ProtectErrorBody> {
    ensure_init_default();
    let apps: Vec<String> = {
        let guard = registry_slot().lock().expect("local_protect registry");
        let reg = guard.as_ref().expect("initialized");
        reg.state.app_grants.iter().cloned().collect()
    };
    let n = apps.len();
    for app in apps {
        let _ = revoke_app(&app)?;
    }
    Ok(n)
}

#[derive(Debug, Clone, Deserialize)]
pub struct CreateScopeRequest {
    pub grant_id: String,
    pub anchor_key: String,
    #[serde(default)]
    pub policy: ScopePolicy,
    /// If true (default), immediately protect the anchor and put it on the ledger.
    #[serde(default = "default_true")]
    pub protect_anchor: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize)]
pub struct SyncScopeResult {
    pub grant_id: String,
    pub newly_protected: Vec<String>,
    pub unprotected: Vec<String>,
    pub ledger: Vec<String>,
}

/// Create or update a scoped grant for `app_contract`.
pub fn create_scope(
    app_contract: &str,
    req: CreateScopeRequest,
) -> Result<ProtectScope, ProtectErrorBody> {
    let app = app_contract.trim();
    let grant_id = req.grant_id.trim();
    let anchor = req.anchor_key.trim();
    if app.is_empty() || grant_id.is_empty() || anchor.is_empty() {
        return Err(ProtectErrorBody {
            error: "grant_id, anchor_key, and app contract required".into(),
            code: "bad_request",
        });
    }
    ensure_init_default();
    let mut guard = registry_slot().lock().expect("local_protect registry");
    let reg = guard.as_mut().expect("initialized");
    if !reg.state.app_grants.contains(app) {
        return Err(ProtectErrorBody {
            error: format!("app {app} is not granted local-protect"),
            code: "app_not_granted",
        });
    }
    if let Some(existing) = reg.state.scopes.get(grant_id) {
        if existing.app_contract != app {
            return Err(ProtectErrorBody {
                error: "grant_id owned by another app".into(),
                code: "forbidden",
            });
        }
    }
    let mut scope = reg
        .state
        .scopes
        .get(grant_id)
        .cloned()
        .unwrap_or(ProtectScope {
            grant_id: grant_id.to_string(),
            app_contract: app.to_string(),
            anchor_key: anchor.to_string(),
            policy: req.policy.clone(),
            ledger: BTreeSet::new(),
        });
    // Anchor change: clear old ledger pins that are no longer under this grant.
    if scope.anchor_key != anchor {
        let old_ledger: Vec<String> = scope.ledger.iter().cloned().collect();
        for key in old_ledger {
            if let Some(meta) = reg.state.protected.get(&key) {
                if meta.grant_id.as_deref() == Some(grant_id) {
                    reg.state.protected.remove(&key);
                }
            }
        }
        scope.ledger.clear();
        scope.anchor_key = anchor.to_string();
    }
    scope.policy = req.policy;
    scope.app_contract = app.to_string();
    if req.protect_anchor {
        if !reg.state.protected.contains_key(anchor) {
            check_budget_for_new_keys(reg, &[anchor.to_string()])?;
        }
        scope.ledger.insert(anchor.to_string());
        reg.state.protected.insert(
            anchor.to_string(),
            ProtectedMeta {
                protected_at_ms: now_ms(),
                by_app: Some(app.to_string()),
                grant_id: Some(grant_id.to_string()),
            },
        );
    }
    reg.state.scopes.insert(grant_id.to_string(), scope.clone());
    save_state(reg);
    Ok(scope)
}

/// Revoke a scope and Unprotect its entire ledger.
pub fn revoke_scope(app_contract: &str, grant_id: &str) -> Result<bool, ProtectErrorBody> {
    let app = app_contract.trim();
    let grant_id = grant_id.trim();
    if app.is_empty() || grant_id.is_empty() {
        return Err(ProtectErrorBody {
            error: "grant_id and app contract required".into(),
            code: "bad_request",
        });
    }
    ensure_init_default();
    let mut guard = registry_slot().lock().expect("local_protect registry");
    let reg = guard.as_mut().expect("initialized");
    let Some(scope) = reg.state.scopes.get(grant_id).cloned() else {
        return Ok(false);
    };
    if scope.app_contract != app {
        return Err(ProtectErrorBody {
            error: "grant_id owned by another app".into(),
            code: "forbidden",
        });
    }
    for key in &scope.ledger {
        if let Some(meta) = reg.state.protected.get(key) {
            if meta.grant_id.as_deref() == Some(grant_id) {
                reg.state.protected.remove(key);
            }
        }
    }
    reg.state.scopes.remove(grant_id);
    save_state(reg);
    Ok(true)
}

/// Align protected set for a grant with `desired_keys` (always includes anchor).
pub fn sync_scope(
    app_contract: &str,
    grant_id: &str,
    desired_keys: &[String],
) -> Result<SyncScopeResult, ProtectErrorBody> {
    let app = app_contract.trim();
    let grant_id = grant_id.trim();
    if app.is_empty() || grant_id.is_empty() {
        return Err(ProtectErrorBody {
            error: "grant_id and app contract required".into(),
            code: "bad_request",
        });
    }
    ensure_init_default();
    let mut guard = registry_slot().lock().expect("local_protect registry");
    let reg = guard.as_mut().expect("initialized");
    if !reg.state.app_grants.contains(app) {
        return Err(ProtectErrorBody {
            error: format!("app {app} is not granted local-protect"),
            code: "app_not_granted",
        });
    }
    let Some(mut scope) = reg.state.scopes.get(grant_id).cloned() else {
        return Err(ProtectErrorBody {
            error: format!("unknown grant_id {grant_id}"),
            code: "scope_not_found",
        });
    };
    if scope.app_contract != app {
        return Err(ProtectErrorBody {
            error: "grant_id owned by another app".into(),
            code: "forbidden",
        });
    }

    let previous_ledger = scope.ledger.clone();
    let mut desired: BTreeSet<String> = BTreeSet::new();
    desired.insert(scope.anchor_key.clone());
    for k in desired_keys {
        let k = k.trim();
        if !k.is_empty() {
            desired.insert(k.to_string());
        }
    }

    let mut newly_protected = Vec::new();
    let mut unprotected = Vec::new();
    let now = now_ms();

    // Unprotect ledger keys no longer desired (this grant only).
    for key in previous_ledger.iter().filter(|k| !desired.contains(*k)) {
        if let Some(meta) = reg.state.protected.get(key) {
            if meta.grant_id.as_deref() == Some(grant_id) {
                reg.state.protected.remove(key);
                unprotected.push(key.clone());
            }
        }
        scope.ledger.remove(key);
    }

    let to_add: Vec<String> = desired
        .iter()
        .filter(|k| !(previous_ledger.contains(*k) && reg.state.protected.contains_key(*k)))
        .cloned()
        .collect();
    if !to_add.is_empty() {
        check_budget_for_new_keys(reg, &to_add)?;
    }

    // Protect newly desired keys.
    for key in &desired {
        let already = previous_ledger.contains(key) && reg.state.protected.contains_key(key);
        if let Some(existing) = reg.state.protected.get(key) {
            if let Some(old_gid) = &existing.grant_id {
                if old_gid != grant_id {
                    if let Some(old_scope) = reg.state.scopes.get_mut(old_gid) {
                        old_scope.ledger.remove(key);
                    }
                }
            }
        }
        reg.state.protected.insert(
            key.clone(),
            ProtectedMeta {
                protected_at_ms: now,
                by_app: Some(app.to_string()),
                grant_id: Some(grant_id.to_string()),
            },
        );
        scope.ledger.insert(key.clone());
        if !already {
            newly_protected.push(key.clone());
        }
    }

    reg.state.scopes.insert(grant_id.to_string(), scope.clone());
    save_state(reg);

    Ok(SyncScopeResult {
        grant_id: grant_id.to_string(),
        newly_protected,
        unprotected,
        ledger: scope.ledger.iter().cloned().collect(),
    })
}

pub fn get_scope(grant_id: &str) -> Option<ProtectScope> {
    ensure_init_default();
    let guard = registry_slot().lock().expect("local_protect registry");
    guard
        .as_ref()
        .and_then(|r| r.state.scopes.get(grant_id).cloned())
}

pub fn list_scopes_for_app(app_contract: &str) -> Vec<ProtectScope> {
    ensure_init_default();
    let app = app_contract.trim();
    let guard = registry_slot().lock().expect("local_protect registry");
    guard
        .as_ref()
        .map(|r| {
            if !r.state.app_grants.contains(app) {
                return Vec::new();
            }
            r.state
                .scopes
                .values()
                .filter(|s| s.app_contract == app)
                .cloned()
                .collect()
        })
        .unwrap_or_default()
}

// ── Overlay presentation (Layer A / Layer B shell OAuth chrome) ─────────────

const PRESENTATION_CSS_MAX: usize = 16 * 1024;
const PRESENTATION_IMAGE_MAX: usize = 200 * 1024;
const PRESENTATION_TITLE_MAX: usize = 200;
const PRESENTATION_SCOPES_MAX: usize = 16;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ProtectScopeItem {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access: Option<String>,
}

/// Optional OAuth-style chrome for Freenet shell protect prompts.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ProtectPresentation {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subtitle: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_logo_b64: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_avatar_b64: Option<String>,
    #[serde(default)]
    pub contract_id: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scopes: Vec<ProtectScopeItem>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custom_css: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redirect_hint: Option<String>,
}

fn sanitize_text_field(s: &str, max: usize) -> String {
    s.chars()
        .filter(|c| !c.is_control() || *c == '\n' || *c == '\t')
        .take(max)
        .collect()
}

fn sanitize_image_b64(s: Option<String>) -> Option<String> {
    let raw = s?.trim().to_string();
    if raw.is_empty() || raw.len() > PRESENTATION_IMAGE_MAX {
        return None;
    }
    // Allow data URLs or raw base64; reject obvious script payloads.
    let lower = raw.to_ascii_lowercase();
    if lower.contains("<script") || lower.contains("javascript:") {
        return None;
    }
    if raw.starts_with("data:image/") || raw.chars().all(|c| {
        c.is_ascii_alphanumeric() || c == '+' || c == '/' || c == '=' || c == ',' || c == ':' || c == ';'
    }) {
        Some(raw)
    } else if raw.starts_with("data:") {
        None
    } else {
        Some(raw)
    }
}

/// Strip dangerous constructs from app-supplied overlay CSS.
pub fn sanitize_custom_css(css: &str) -> Option<String> {
    let trimmed = css.trim();
    if trimmed.is_empty() {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.contains("@import")
        || lower.contains("expression(")
        || lower.contains("javascript:")
        || lower.contains("behavior:")
        || lower.contains("-moz-binding")
        || lower.contains("@charset")
        || lower.contains("url(")
    {
        return None;
    }
    let cleaned: String = trimmed
        .chars()
        .filter(|c| *c != '\0' && (*c as u32) < 0x110000)
        .take(PRESENTATION_CSS_MAX)
        .collect();
    if cleaned.is_empty() {
        None
    } else {
        Some(cleaned)
    }
}

/// Cap and sanitize presentation for storage / overlay JSON.
pub fn sanitize_presentation(mut p: ProtectPresentation) -> ProtectPresentation {
    p.title = p
        .title
        .map(|t| sanitize_text_field(&t, PRESENTATION_TITLE_MAX))
        .filter(|t| !t.is_empty());
    p.subtitle = p
        .subtitle
        .map(|t| sanitize_text_field(&t, PRESENTATION_TITLE_MAX))
        .filter(|t| !t.is_empty());
    p.app_name = p
        .app_name
        .map(|t| sanitize_text_field(&t, PRESENTATION_TITLE_MAX))
        .filter(|t| !t.is_empty());
    p.redirect_hint = p
        .redirect_hint
        .map(|t| sanitize_text_field(&t, PRESENTATION_TITLE_MAX))
        .filter(|t| !t.is_empty());
    p.contract_id = sanitize_text_field(&p.contract_id, 256);
    p.app_logo_b64 = sanitize_image_b64(p.app_logo_b64);
    p.user_avatar_b64 = sanitize_image_b64(p.user_avatar_b64);
    p.custom_css = p
        .custom_css
        .as_deref()
        .and_then(sanitize_custom_css);
    p.scopes = p
        .scopes
        .into_iter()
        .take(PRESENTATION_SCOPES_MAX)
        .map(|mut s| {
            s.id = sanitize_text_field(&s.id, 64);
            s.label = sanitize_text_field(&s.label, 120);
            s.detail = s
                .detail
                .map(|d| sanitize_text_field(&d, 400))
                .filter(|d| !d.is_empty());
            s.access = s
                .access
                .map(|a| sanitize_text_field(&a, 64))
                .filter(|a| !a.is_empty());
            s
        })
        .filter(|s| !s.label.is_empty())
        .collect();
    p
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Mutex, OnceLock};
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_NS: AtomicU64 = AtomicU64::new(0);
    /// Global registry is process-wide — serialize tests that re-init it.
    static TEST_LOCK: OnceLock<Mutex<()>> = OnceLock::new();

    fn fresh_dir() -> PathBuf {
        let n = TEST_NS.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!("freenet-local-protect-test-{n}"));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn reset_init(dir: PathBuf) {
        let mut g = registry_slot().lock().unwrap();
        *g = None;
        drop(g);
        *size_lookup_slot().lock().unwrap() = None;
        set_effective_hosting_budget(0);
        init(dir);
    }

    fn with_registry_test(f: impl FnOnce()) {
        let lock = TEST_LOCK.get_or_init(|| Mutex::new(()));
        let _guard = lock.lock().unwrap();
        f();
    }

    #[test]
    fn protect_unprotect_and_auth() {
        with_registry_test(|| {
            let dir = fresh_dir();
            reset_init(dir.clone());
            let token = read_admin_token_for_cli().unwrap();
            assert!(verify_admin_token(Some(&token)));
            assert!(!verify_admin_token(Some("nope")));

            assert!(authorize(Some(&token), None).is_ok());
            assert!(authorize(None, Some("app1")).is_err());
            grant_app("app1").unwrap();
            assert_eq!(authorize(None, Some("app1")).unwrap(), AuthKind::App);

            protect_key("ckey1", Some("app1".into())).unwrap();
            assert!(is_protected("ckey1"));
            assert!(unprotect_key("ckey1").unwrap());
            assert!(!is_protected("ckey1"));

            let _ = fs::remove_dir_all(dir);
        });
    }

    #[test]
    fn scoped_sync_and_revoke() {
        with_registry_test(|| {
            let dir = fresh_dir();
            reset_init(dir.clone());
            grant_app("app1").unwrap();

            let scope = create_scope(
                "app1",
                CreateScopeRequest {
                    grant_id: "repo:abc".into(),
                    anchor_key: "repo-key".into(),
                    policy: ScopePolicy {
                        kind: ScopePolicyKind::AnchorPlusMembers,
                        member_hint: Some(serde_json::json!({"tip_retention": "current"})),
                    },
                    protect_anchor: true,
                },
            )
            .unwrap();
            assert!(is_protected("repo-key"));
            assert!(scope.ledger.contains("repo-key"));

            let _sync = sync_scope(
                "app1",
                "repo:abc",
                &["pack-old".into(), "pack-new".into()],
            )
            .unwrap();
            assert!(is_protected("pack-old"));
            assert!(is_protected("pack-new"));

            let sync2 = sync_scope("app1", "repo:abc", &["pack-new".into()]).unwrap();
            assert!(!is_protected("pack-old"));
            assert!(is_protected("pack-new"));
            assert!(is_protected("repo-key"));
            assert!(sync2.unprotected.contains(&"pack-old".into()));

            assert!(revoke_scope("app1", "repo:abc").unwrap());
            assert!(!is_protected("repo-key"));
            assert!(!is_protected("pack-new"));
            assert!(get_scope("repo:abc").is_none());

            // Bare protect path for apps is enforced at HTTP; sync without scope fails.
            let err = sync_scope("app1", "missing", &["foreign".into()]).unwrap_err();
            assert_eq!(err.code, "scope_not_found");

            let _ = fs::remove_dir_all(dir);
        });
    }

    #[test]
    fn sync_rejects_unknown_scope() {
        with_registry_test(|| {
            let dir = fresh_dir();
            reset_init(dir.clone());
            grant_app("app1").unwrap();
            let err = sync_scope("app1", "missing", &[]).unwrap_err();
            assert_eq!(err.code, "scope_not_found");
            let _ = fs::remove_dir_all(dir);
        });
    }

    #[test]
    fn revoke_app_cascades_scopes_and_pins() {
        with_registry_test(|| {
            let dir = fresh_dir();
            reset_init(dir.clone());
            grant_app("app1").unwrap();
            create_scope(
                "app1",
                CreateScopeRequest {
                    grant_id: "repo:abc".into(),
                    anchor_key: "repo-key".into(),
                    policy: ScopePolicy {
                        kind: ScopePolicyKind::AnchorPlusMembers,
                        member_hint: None,
                    },
                    protect_anchor: true,
                },
            )
            .unwrap();
            sync_scope("app1", "repo:abc", &["pack-a".into()]).unwrap();
            assert!(is_protected("repo-key"));
            assert!(is_protected("pack-a"));
            assert!(get_scope("repo:abc").is_some());

            assert!(revoke_app("app1").unwrap());
            assert!(!is_protected("repo-key"));
            assert!(!is_protected("pack-a"));
            assert!(get_scope("repo:abc").is_none());
            assert!(authorize(None, Some("app1")).is_err());

            let st = status();
            assert!(st.app_grants.is_empty());
            assert!(st.scopes.is_empty());
            assert_eq!(st.protected_count, 0);

            // Re-grant Layer A does not resurrect scopes.
            grant_app("app1").unwrap();
            assert!(get_scope("repo:abc").is_none());
            assert!(!is_protected("repo-key"));

            let _ = fs::remove_dir_all(dir);
        });
    }

    #[test]
    fn protect_budget_refuse_when_exceeded() {
        with_registry_test(|| {
            let dir = fresh_dir();
            reset_init(dir.clone());
            configure_budget(0.25, None);
            set_effective_hosting_budget(1_000);
            // Budget = 0.25 * 1000 = 250. Each key reports 200 bytes.
            install_size_lookup(Arc::new(|_k: &str| 200));

            protect_key("a", None).unwrap();
            let err = protect_key("b", None).unwrap_err();
            assert_eq!(err.code, "protect_budget_exceeded");
            let st = status();
            assert_eq!(st.protect_budget_bytes, 250);
            assert_eq!(st.protect_used_bytes, 200);
            assert_eq!(st.budget_refusals, 1);
            assert!(is_protected("a"));
            assert!(!is_protected("b"));

            let _ = fs::remove_dir_all(dir);
        });
    }
}
