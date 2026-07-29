//! HTTP surface for local contract protect + `/v1/features` advertisement.

use axum::{
    Json, Router,
    extract::{ConnectInfo, Extension},
    http::{HeaderMap, HeaderValue, StatusCode},
    response::IntoResponse,
    routing::{get, post},
};
use serde::Deserialize;
use std::net::SocketAddr;

use crate::client_events::websocket::is_loopback_source;
use crate::local_protect::{
    self, ADMIN_TOKEN_HEADER, APP_CONTRACT_HEADER, CreateScopeRequest, ProtectErrorBody,
    ProtectPresentation, ScopePolicy,
};
use super::permission_prompts::is_origin_trusted;

pub(super) fn routes() -> Router {
    Router::new()
        .route("/v1/features", get(features).options(features_options))
        .route(
            "/v1/local-protect/status",
            get(status).options(features_options),
        )
        .route(
            "/v1/local-protect/protect",
            post(protect).options(features_options),
        )
        .route(
            "/v1/local-protect/unprotect",
            post(unprotect).options(features_options),
        )
        .route(
            "/v1/local-protect/grant-app",
            post(grant_app).options(features_options),
        )
        .route(
            "/v1/local-protect/revoke-app",
            post(revoke_app).options(features_options),
        )
        .route(
            "/v1/local-protect/request-grant",
            post(request_grant).options(features_options),
        )
        .route(
            "/v1/local-protect/request-scope",
            post(request_scope).options(features_options),
        )
        .route(
            "/v1/local-protect/create-scope",
            post(create_scope).options(features_options),
        )
        .route(
            "/v1/local-protect/revoke-scope",
            post(revoke_scope).options(features_options),
        )
        .route(
            "/v1/local-protect/sync-scope",
            post(sync_scope).options(features_options),
        )
        .route(
            "/v1/local-protect/dashboard/unprotect",
            post(dashboard_unprotect).options(features_options),
        )
        .route(
            "/v1/local-protect/dashboard/clear-all",
            post(dashboard_clear_all).options(features_options),
        )
}

fn cors_headers() -> HeaderMap {
    let mut h = HeaderMap::new();
    h.insert(
        axum::http::header::ACCESS_CONTROL_ALLOW_ORIGIN,
        HeaderValue::from_static("*"),
    );
    h.insert(
        axum::http::header::ACCESS_CONTROL_ALLOW_METHODS,
        HeaderValue::from_static("GET, POST, OPTIONS"),
    );
    h.insert(
        axum::http::header::ACCESS_CONTROL_ALLOW_HEADERS,
        HeaderValue::from_static(
            "content-type, x-freenet-admin-token, x-freenet-app-contract",
        ),
    );
    h
}

async fn features_options() -> impl IntoResponse {
    (StatusCode::NO_CONTENT, cors_headers())
}

async fn features() -> impl IntoResponse {
    let mut res = Json(local_protect::features_json()).into_response();
    res.headers_mut().extend(cors_headers());
    res
}

async fn status(headers: HeaderMap) -> impl IntoResponse {
    if let Err(err) = require_auth(&headers, /*admin_only*/ false) {
        return err;
    }
    let mut res = Json(local_protect::status()).into_response();
    res.headers_mut().extend(cors_headers());
    res
}

#[derive(Debug, Deserialize)]
struct KeyBody {
    key: String,
}

#[derive(Debug, Deserialize)]
struct AppBody {
    app_contract: String,
}

#[derive(Debug, Deserialize)]
struct RevokeScopeBody {
    grant_id: String,
}

#[derive(Debug, Deserialize)]
struct SyncScopeBody {
    grant_id: String,
    #[serde(default)]
    desired_keys: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct CreateScopeBody {
    grant_id: String,
    anchor_key: String,
    #[serde(default)]
    policy: ScopePolicy,
    #[serde(default = "default_true")]
    protect_anchor: bool,
}

fn default_true() -> bool {
    true
}

fn header_str<'a>(headers: &'a HeaderMap, name: &'static str) -> Option<&'a str> {
    // Prefer typed HeaderName so custom headers are looked up reliably.
    if let Ok(hn) = axum::http::header::HeaderName::from_bytes(name.as_bytes()) {
        if let Some(v) = headers.get(&hn).and_then(|v| v.to_str().ok()) {
            return Some(v);
        }
    }
    // Also accept Authorization: Bearer <admin-token>
    if name == ADMIN_TOKEN_HEADER {
        if let Some(auth) = headers
            .get(axum::http::header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
        {
            let auth = auth.trim();
            if let Some(rest) = auth
                .strip_prefix("Bearer ")
                .or_else(|| auth.strip_prefix("bearer "))
            {
                return Some(rest.trim());
            }
        }
    }
    None
}

fn auth_error(body: ProtectErrorBody, status: StatusCode) -> axum::response::Response {
    let mut res = (status, Json(body)).into_response();
    res.headers_mut().extend(cors_headers());
    res
}

fn require_auth(
    headers: &HeaderMap,
    admin_only: bool,
) -> Result<local_protect::AuthKind, axum::response::Response> {
    let admin = header_str(headers, ADMIN_TOKEN_HEADER);
    let app = header_str(headers, APP_CONTRACT_HEADER);
    if admin.is_none() && app.is_none() {
        tracing::debug!(
            target: "local_protect",
            header_names = ?headers.keys().map(|k| k.as_str()).collect::<Vec<_>>(),
            "local-protect auth: no admin token or app header present"
        );
    }
    match local_protect::authorize(admin, app) {
        Ok(kind) => {
            if admin_only && kind != local_protect::AuthKind::Admin {
                return Err(auth_error(
                    ProtectErrorBody {
                        error: "admin token required".into(),
                        code: "admin_required",
                    },
                    StatusCode::FORBIDDEN,
                ));
            }
            Ok(kind)
        }
        Err(e) => {
            if admin.is_some() {
                tracing::warn!(
                    target: "local_protect",
                    code = e.code,
                    "local-protect admin token present but rejected"
                );
            }
            Err(auth_error(e, StatusCode::UNAUTHORIZED))
        }
    }
}

fn require_app_contract(headers: &HeaderMap) -> Result<&str, axum::response::Response> {
    header_str(headers, APP_CONTRACT_HEADER)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            auth_error(
                ProtectErrorBody {
                    error: "X-Freenet-App-Contract required".into(),
                    code: "bad_request",
                },
                StatusCode::BAD_REQUEST,
            )
        })
}

async fn protect(headers: HeaderMap, Json(body): Json<KeyBody>) -> impl IntoResponse {
    let kind = match require_auth(&headers, false) {
        Ok(k) => k,
        Err(e) => return e,
    };
    // Apps must use create-scope / sync-scope — bare Protect is admin-only.
    if matches!(kind, local_protect::AuthKind::App) {
        return auth_error(
            ProtectErrorBody {
                error: "apps must use create-scope / sync-scope; bare protect is admin-only"
                    .into(),
                code: "scope_required",
            },
            StatusCode::FORBIDDEN,
        );
    }
    match local_protect::protect_key(&body.key, None) {
        Ok(()) => {
            let mut res = Json(serde_json::json!({
                "ok": true,
                "key": body.key,
                "protected": true,
            }))
            .into_response();
            res.headers_mut().extend(cors_headers());
            res
        }
        Err(e) => auth_error(e, StatusCode::BAD_REQUEST),
    }
}

async fn unprotect(headers: HeaderMap, Json(body): Json<KeyBody>) -> impl IntoResponse {
    let kind = match require_auth(&headers, false) {
        Ok(k) => k,
        Err(e) => return e,
    };
    if matches!(kind, local_protect::AuthKind::App) {
        return auth_error(
            ProtectErrorBody {
                error: "apps must use revoke-scope / sync-scope; bare unprotect is admin-only"
                    .into(),
                code: "scope_required",
            },
            StatusCode::FORBIDDEN,
        );
    }
    match local_protect::unprotect_key(&body.key) {
        Ok(removed) => {
            let mut res = Json(serde_json::json!({
                "ok": true,
                "key": body.key,
                "protected": false,
                "removed": removed,
            }))
            .into_response();
            res.headers_mut().extend(cors_headers());
            res
        }
        Err(e) => auth_error(e, StatusCode::BAD_REQUEST),
    }
}

async fn create_scope(headers: HeaderMap, Json(body): Json<CreateScopeBody>) -> impl IntoResponse {
    if let Err(err) = require_auth(&headers, false) {
        return err;
    }
    // Admin may create scopes on behalf of an app via body — but we require app header
    // for the owning app_contract. Admin uses app header or we use a synthetic path.
    let app = match require_app_contract(&headers) {
        Ok(a) => a,
        Err(e) => {
            // Admin without app header: still need an app_contract — reject for clarity.
            if matches!(
                local_protect::authorize(header_str(&headers, ADMIN_TOKEN_HEADER), None),
                Ok(local_protect::AuthKind::Admin)
            ) {
                return auth_error(
                    ProtectErrorBody {
                        error: "X-Freenet-App-Contract required (scope owner)".into(),
                        code: "bad_request",
                    },
                    StatusCode::BAD_REQUEST,
                );
            }
            return e;
        }
    };
    match local_protect::create_scope(
        app,
        CreateScopeRequest {
            grant_id: body.grant_id,
            anchor_key: body.anchor_key,
            policy: body.policy,
            protect_anchor: body.protect_anchor,
        },
    ) {
        Ok(scope) => {
            let mut res = Json(serde_json::json!({ "ok": true, "scope": scope })).into_response();
            res.headers_mut().extend(cors_headers());
            res
        }
        Err(e) => {
            let status = match e.code {
                "app_not_granted" => StatusCode::UNAUTHORIZED,
                "forbidden" => StatusCode::FORBIDDEN,
                _ => StatusCode::BAD_REQUEST,
            };
            auth_error(e, status)
        }
    }
}

async fn revoke_scope(headers: HeaderMap, Json(body): Json<RevokeScopeBody>) -> impl IntoResponse {
    if let Err(err) = require_auth(&headers, false) {
        return err;
    }
    let app = match require_app_contract(&headers) {
        Ok(a) => a,
        Err(e) => return e,
    };
    match local_protect::revoke_scope(app, &body.grant_id) {
        Ok(removed) => {
            let mut res = Json(serde_json::json!({
                "ok": true,
                "grant_id": body.grant_id,
                "revoked": removed,
            }))
            .into_response();
            res.headers_mut().extend(cors_headers());
            res
        }
        Err(e) => {
            let status = if e.code == "forbidden" {
                StatusCode::FORBIDDEN
            } else {
                StatusCode::BAD_REQUEST
            };
            auth_error(e, status)
        }
    }
}

async fn sync_scope(headers: HeaderMap, Json(body): Json<SyncScopeBody>) -> impl IntoResponse {
    if let Err(err) = require_auth(&headers, false) {
        return err;
    }
    let app = match require_app_contract(&headers) {
        Ok(a) => a,
        Err(e) => return e,
    };
    match local_protect::sync_scope(app, &body.grant_id, &body.desired_keys) {
        Ok(result) => {
            let mut res = Json(serde_json::json!({ "ok": true, "result": result })).into_response();
            res.headers_mut().extend(cors_headers());
            res
        }
        Err(e) => {
            let status = match e.code {
                "app_not_granted" => StatusCode::UNAUTHORIZED,
                "scope_not_found" => StatusCode::NOT_FOUND,
                "forbidden" => StatusCode::FORBIDDEN,
                _ => StatusCode::BAD_REQUEST,
            };
            auth_error(e, status)
        }
    }
}

async fn grant_app(headers: HeaderMap, Json(body): Json<AppBody>) -> impl IntoResponse {
    if let Err(err) = require_auth(&headers, true) {
        return err;
    }
    match local_protect::grant_app(&body.app_contract) {
        Ok(()) => {
            let mut res = Json(serde_json::json!({
                "ok": true,
                "app_contract": body.app_contract,
                "granted": true,
            }))
            .into_response();
            res.headers_mut().extend(cors_headers());
            res
        }
        Err(e) => auth_error(e, StatusCode::BAD_REQUEST),
    }
}

async fn revoke_app(headers: HeaderMap, Json(body): Json<AppBody>) -> impl IntoResponse {
    // Admin may revoke any app; a granted website may revoke only itself (no admin token).
    let auth = match require_auth(&headers, false) {
        Ok(a) => a,
        Err(err) => return err,
    };
    let header_app = header_str(&headers, APP_CONTRACT_HEADER);
    let self_revoke = matches!(auth, local_protect::AuthKind::App)
        && header_app.map(|s| s == body.app_contract.as_str()).unwrap_or(false);
    if !matches!(auth, local_protect::AuthKind::Admin) && !self_revoke {
        return auth_error(
            ProtectErrorBody {
                error: "admin token or matching X-Freenet-App-Contract required to revoke"
                    .into(),
                code: "forbidden",
            },
            StatusCode::FORBIDDEN,
        );
    }
    match local_protect::revoke_app(&body.app_contract) {
        Ok(removed) => {
            let mut res = Json(serde_json::json!({
                "ok": true,
                "app_contract": body.app_contract,
                "revoked": removed,
            }))
            .into_response();
            res.headers_mut().extend(cors_headers());
            res
        }
        Err(e) => auth_error(e, StatusCode::BAD_REQUEST),
    }
}

/// SPA asks the Freenet shell overlay to Allow this website to use Protect.
/// No admin token — the human Allow click is the operator consent.
async fn request_grant(
    headers: HeaderMap,
    body: Option<Json<RequestGrantBody>>,
) -> impl IntoResponse {
    let Some(app) = header_str(&headers, APP_CONTRACT_HEADER)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return auth_error(
            ProtectErrorBody {
                error: "X-Freenet-App-Contract required".into(),
                code: "bad_request",
            },
            StatusCode::BAD_REQUEST,
        );
    };

    // Already granted — no overlay.
    if local_protect::authorize(None, Some(app)).is_ok() {
        let mut res = Json(serde_json::json!({
            "ok": true,
            "granted": true,
            "already": true,
            "app_contract": app,
        }))
        .into_response();
        res.headers_mut().extend(cors_headers());
        return res;
    }

    let presentation = body.and_then(|Json(b)| b.presentation);
    let allowed =
        crate::contract::user_input::prompt_local_protect_app_grant(app, presentation).await;
    if allowed {
        if let Err(e) = local_protect::grant_app(app) {
            return auth_error(e, StatusCode::BAD_REQUEST);
        }
        let mut res = Json(serde_json::json!({
            "ok": true,
            "granted": true,
            "already": false,
            "app_contract": app,
        }))
        .into_response();
        res.headers_mut().extend(cors_headers());
        res
    } else {
        let mut res = (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "ok": false,
                "granted": false,
                "code": "denied_or_timeout",
                "error": "Permission denied or timed out",
                "app_contract": app,
            })),
        )
            .into_response();
        res.headers_mut().extend(cors_headers());
        res
    }
}

#[derive(Debug, Deserialize)]
struct RequestGrantBody {
    #[serde(default)]
    presentation: Option<ProtectPresentation>,
}

#[derive(Debug, Deserialize)]
struct RequestScopeBody {
    grant_id: String,
    anchor_key: String,
    #[serde(default)]
    policy: ScopePolicy,
    #[serde(default = "default_true")]
    protect_anchor: bool,
    #[serde(default)]
    desired_keys: Vec<String>,
    #[serde(default)]
    presentation: Option<ProtectPresentation>,
}

/// Layer B: shell overlay to approve a scoped grant, then create-scope (+ optional sync).
async fn request_scope(
    headers: HeaderMap,
    Json(body): Json<RequestScopeBody>,
) -> impl IntoResponse {
    let Some(app) = header_str(&headers, APP_CONTRACT_HEADER)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return auth_error(
            ProtectErrorBody {
                error: "X-Freenet-App-Contract required".into(),
                code: "bad_request",
            },
            StatusCode::BAD_REQUEST,
        );
    };

    if local_protect::authorize(None, Some(app)).is_err() {
        return auth_error(
            ProtectErrorBody {
                error: "app is not granted local-protect; request Layer A first".into(),
                code: "app_not_granted",
            },
            StatusCode::UNAUTHORIZED,
        );
    }

    // Already have this scope — treat as approved without overlay.
    if let Some(existing) = local_protect::get_scope(&body.grant_id) {
        if existing.app_contract == app {
            let mut res = Json(serde_json::json!({
                "ok": true,
                "granted": true,
                "already": true,
                "scope": existing,
            }))
            .into_response();
            res.headers_mut().extend(cors_headers());
            return res;
        }
    }

    let allowed = crate::contract::user_input::prompt_local_protect_scope_grant(
        app,
        &body.grant_id,
        body.presentation,
    )
    .await;
    if !allowed {
        let mut res = (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "ok": false,
                "granted": false,
                "code": "denied_or_timeout",
                "error": "Permission denied or timed out",
                "grant_id": body.grant_id,
            })),
        )
            .into_response();
        res.headers_mut().extend(cors_headers());
        return res;
    }

    match local_protect::create_scope(
        app,
        CreateScopeRequest {
            grant_id: body.grant_id.clone(),
            anchor_key: body.anchor_key,
            policy: body.policy,
            protect_anchor: body.protect_anchor,
        },
    ) {
        Ok(scope) => {
            if !body.desired_keys.is_empty() {
                let _ = local_protect::sync_scope(app, &body.grant_id, &body.desired_keys);
            }
            let scope = local_protect::get_scope(&body.grant_id).unwrap_or(scope);
            let mut res = Json(serde_json::json!({
                "ok": true,
                "granted": true,
                "already": false,
                "scope": scope,
            }))
            .into_response();
            res.headers_mut().extend(cors_headers());
            res
        }
        Err(e) => {
            let status = match e.code {
                "app_not_granted" => StatusCode::UNAUTHORIZED,
                "forbidden" => StatusCode::FORBIDDEN,
                _ => StatusCode::BAD_REQUEST,
            };
            auth_error(e, status)
        }
    }
}

/// Homepage dashboard mutations: loopback + trusted origin only (no admin token in JS).
fn dashboard_gate(
    connect_info: Option<&ConnectInfo<SocketAddr>>,
    headers: &HeaderMap,
) -> Result<(), axum::response::Response> {
    let Some(ConnectInfo(addr)) = connect_info else {
        return Err(auth_error(
            ProtectErrorBody {
                error: "dashboard protect requires a loopback connection".into(),
                code: "forbidden",
            },
            StatusCode::FORBIDDEN,
        ));
    };
    if !is_loopback_source(addr.ip()) {
        return Err(auth_error(
            ProtectErrorBody {
                error: "dashboard protect requires a loopback connection".into(),
                code: "forbidden",
            },
            StatusCode::FORBIDDEN,
        ));
    }
    let Some(origin) = headers.get("origin").and_then(|v| v.to_str().ok()) else {
        return Err(auth_error(
            ProtectErrorBody {
                error: "dashboard protect requires Origin header".into(),
                code: "forbidden",
            },
            StatusCode::FORBIDDEN,
        ));
    };
    if !is_origin_trusted(headers, origin, None, None) {
        return Err(auth_error(
            ProtectErrorBody {
                error: "dashboard protect requires a trusted local origin".into(),
                code: "forbidden",
            },
            StatusCode::FORBIDDEN,
        ));
    }
    Ok(())
}

async fn dashboard_unprotect(
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Json(body): Json<KeyBody>,
) -> impl IntoResponse {
    if let Err(err) = dashboard_gate(connect_info.as_ref().map(|Extension(c)| c), &headers) {
        return err;
    }
    match local_protect::unprotect_key(&body.key) {
        Ok(removed) => {
            let mut res = Json(serde_json::json!({
                "ok": true,
                "key": body.key,
                "removed": removed,
            }))
            .into_response();
            res.headers_mut().extend(cors_headers());
            res
        }
        Err(e) => auth_error(e, StatusCode::BAD_REQUEST),
    }
}

async fn dashboard_clear_all(
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
) -> impl IntoResponse {
    if let Err(err) = dashboard_gate(connect_info.as_ref().map(|Extension(c)| c), &headers) {
        return err;
    }
    match local_protect::revoke_all_apps() {
        Ok(apps) => match local_protect::clear_all_protected() {
            Ok(keys) => {
                let mut res = Json(serde_json::json!({
                    "ok": true,
                    "revoked_apps": apps,
                    "cleared_keys": keys,
                }))
                .into_response();
                res.headers_mut().extend(cors_headers());
                res
            }
            Err(e) => auth_error(e, StatusCode::BAD_REQUEST),
        },
        Err(e) => auth_error(e, StatusCode::BAD_REQUEST),
    }
}
