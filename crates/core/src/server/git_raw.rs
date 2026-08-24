//! HTTP tip-pack raw file serve: `GET /v{1,2}/git/r/{prefix}/{label}/raw`.
//!
//! Returns tip-pack blob bytes with a real Content-Type (no website shell /
//! iframe). Tip selection + git materialization live in `freenet-git-tip`.

use std::path::PathBuf;
use std::time::Duration;

use axum::Extension;
use axum::body::Body;
use axum::extract::{Path, Query};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use freenet_git_tip::{
    ensure_tip_in_cache, raw_filename, read_blob_bytes, sniff_media_type, validate_raw_path,
};
use freenet_git_types::chunked::ChunkedPackManifestV1;
use freenet_git_types::{ObjectBundle, RepoParams, RepoState};
use freenet_stdlib::client_api::{
    ClientRequest, ContractRequest, ContractResponse, HostResponse,
};
use freenet_stdlib::prelude::{ContractCode, ContractInstanceId, Parameters};
use serde::Deserialize;
use tokio::sync::mpsc;

use super::client_api::HttpClientApiRequest;
use super::errors::WebSocketApiError;
use super::{ClientConnection, HostCallbackResult};

/// Baked freenet-git repo-contract WASM (same bytes freenet-git CLI embeds).
const REPO_CONTRACT_WASM: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../../freenet-git/crates/freenet-git/contracts/repo-contract.wasm"
));
/// Baked freenet-git pack-contract WASM.
const PACK_CONTRACT_WASM: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../../freenet-git/crates/freenet-git/contracts/pack-contract.wasm"
));

const GET_TIMEOUT: Duration = Duration::from_secs(90);
const MAX_BLOB_BYTES: usize = 32 * 1024 * 1024;

#[derive(Debug, Deserialize)]
pub(super) struct RawQueryParams {
    #[serde(default = "default_ref")]
    r#ref: String,
    path: String,
}

fn default_ref() -> String {
    "HEAD".to_string()
}

fn tip_cache_root() -> PathBuf {
    dirs::home_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join(".local")
        .join("share")
        .join("freenet-hub")
        .join("tips")
}

fn repo_instance_id(prefix: &str) -> ContractInstanceId {
    let params = RepoParams {
        prefix: prefix.to_string(),
    };
    let parameters = Parameters::from(params.to_bytes());
    let code = ContractCode::from(REPO_CONTRACT_WASM.to_vec());
    ContractInstanceId::from_params_and_code(parameters, code)
}

fn pack_instance_id(pack_hash: [u8; 32]) -> ContractInstanceId {
    let parameters = Parameters::from(pack_hash.to_vec());
    let code = ContractCode::from(PACK_CONTRACT_WASM.to_vec());
    ContractInstanceId::from_params_and_code(parameters, code)
}

/// GET contract state bytes via the node's internal client channel.
async fn get_contract_state_bytes(
    request_sender: &HttpClientApiRequest,
    instance_id: ContractInstanceId,
) -> Result<Vec<u8>, WebSocketApiError> {
    let (response_sender, mut response_recv) = mpsc::unbounded_channel();
    request_sender
        .send(ClientConnection::NewConnection {
            callbacks: response_sender,
            assigned_token: None,
        })
        .await
        .map_err(|err| WebSocketApiError::NodeError {
            error_cause: format!("{err}"),
        })?;
    let client_id = if let Some(HostCallbackResult::NewId { id }) = response_recv.recv().await {
        id
    } else {
        return Err(WebSocketApiError::NodeError {
            error_cause: "Couldn't register new client in the node".into(),
        });
    };
    request_sender
        .send(ClientConnection::Request {
            client_id,
            req: Box::new(
                ContractRequest::Get {
                    key: instance_id,
                    return_contract_code: false,
                    subscribe: false,
                    blocking_subscribe: false,
                }
                .into(),
            ),
            auth_token: None,
            origin_contract: None,
            // OLD CODE - KEEP UNTIL CONFIRMED WORKING
            // (connection_scope added upstream after our pin branch)
            // NEW CODE - TESTING: tip-pack raw GET is local HTTP
            connection_scope: crate::client_events::ConnectionScope::Local,
            user_context: None,
            api_version: Default::default(),
        })
        .await
        .map_err(|err| WebSocketApiError::NodeError {
            error_cause: format!("{err}"),
        })?;

    let recv_result = tokio::time::timeout(GET_TIMEOUT, response_recv.recv()).await;

    if let Err(err) = request_sender
        .send(ClientConnection::Request {
            client_id,
            req: Box::new(ClientRequest::Disconnect { cause: None }),
            auth_token: None,
            origin_contract: None,
            connection_scope: crate::client_events::ConnectionScope::Local,
            user_context: None,
            api_version: Default::default(),
        })
        .await
    {
        tracing::warn!("git_raw: disconnect send failed: {err}");
    }

    match recv_result {
        Err(_) => Err(WebSocketApiError::NodeError {
            error_cause: format!("contract GET timed out after {GET_TIMEOUT:?}"),
        }),
        Ok(None) => Err(WebSocketApiError::NodeError {
            error_cause: "contract GET channel closed".into(),
        }),
        Ok(Some(HostCallbackResult::Result {
            result:
                Ok(HostResponse::ContractResponse(ContractResponse::GetResponse {
                    state,
                    ..
                })),
            ..
        })) => {
            let bytes: &[u8] = state.as_ref();
            Ok(bytes.to_vec())
        }
        Ok(Some(HostCallbackResult::Result {
            result: Err(err), ..
        })) => Err(WebSocketApiError::NodeError {
            error_cause: format!("contract GET error: {err}"),
        }),
        Ok(Some(other)) => Err(WebSocketApiError::NodeError {
            error_cause: format!("unexpected node response: {other:?}"),
        }),
    }
}

async fn get_pack_bytes(
    request_sender: &HttpClientApiRequest,
    pack_hash: [u8; 32],
) -> Result<Vec<u8>, WebSocketApiError> {
    let id = pack_instance_id(pack_hash);
    let bytes = get_contract_state_bytes(request_sender, id).await?;
    let actual = *blake3::hash(&bytes).as_bytes();
    if actual != pack_hash {
        return Err(WebSocketApiError::NodeError {
            error_cause: format!(
                "pack content hash mismatch: got {} expected {}",
                hex::encode(actual),
                hex::encode(pack_hash)
            ),
        });
    }
    Ok(bytes)
}

async fn fetch_bundle_bytes(
    request_sender: &HttpClientApiRequest,
    bundle: &ObjectBundle,
) -> Result<Vec<u8>, WebSocketApiError> {
    match bundle {
        ObjectBundle::SinglePack { pack_hash, .. } => {
            get_pack_bytes(request_sender, *pack_hash).await
        }
        ObjectBundle::ChunkedPack {
            manifest_hash,
            total_size,
            chunk_count,
        } => {
            let manifest_bytes = get_pack_bytes(request_sender, *manifest_hash).await?;
            let manifest = ChunkedPackManifestV1::from_bytes(&manifest_bytes).map_err(|e| {
                WebSocketApiError::NodeError {
                    error_cause: format!("chunked manifest decode: {e}"),
                }
            })?;
            if manifest.chunk_count != *chunk_count || manifest.total_size != *total_size {
                return Err(WebSocketApiError::NodeError {
                    error_cause: "chunked pack manifest does not match bundle entry".into(),
                });
            }
            let mut out = Vec::with_capacity(*total_size as usize);
            for (i, hash) in manifest.chunk_hashes.iter().enumerate() {
                let chunk = get_pack_bytes(request_sender, *hash).await.map_err(|e| {
                    WebSocketApiError::NodeError {
                        error_cause: format!("chunk {i}: {e}"),
                    }
                })?;
                out.extend_from_slice(&chunk);
            }
            if out.len() as u64 != *total_size {
                return Err(WebSocketApiError::NodeError {
                    error_cause: format!(
                        "chunked pack size mismatch: got {} expected {total_size}",
                        out.len()
                    ),
                });
            }
            Ok(out)
        }
    }
}

fn raw_error(status: StatusCode, msg: impl Into<String>) -> Response {
    let body = msg.into();
    (status, body).into_response()
}

/// `GET /v{1,2}/git/r/{prefix}/{label}/raw?ref=&path=`
pub(super) async fn git_raw_handler(
    Path((prefix, _label)): Path<(String, String)>,
    Query(q): Query<RawQueryParams>,
    Extension(rs): Extension<HttpClientApiRequest>,
) -> Response {
    let file_path = match validate_raw_path(&q.path) {
        Ok(p) => p.to_string(),
        Err(e) => return raw_error(StatusCode::BAD_REQUEST, e.to_string()),
    };

    let repo_id = repo_instance_id(&prefix);
    let state_bytes = match get_contract_state_bytes(&rs, repo_id).await {
        Ok(b) => b,
        Err(e) => {
            tracing::warn!("git_raw: RepoState GET failed for {prefix}: {e}");
            return raw_error(StatusCode::BAD_GATEWAY, format!("RepoState GET failed: {e}"));
        }
    };
    let state = match RepoState::from_bytes(&state_bytes) {
        Ok(s) => s,
        Err(e) => {
            return raw_error(
                StatusCode::BAD_GATEWAY,
                format!("decode RepoState: {e}"),
            );
        }
    };

    let cache_root = tip_cache_root();
    let tip = match ensure_tip_in_cache(&prefix, &state, &q.r#ref, &cache_root, |bundle| {
        let rs = rs.clone();
        async move { fetch_bundle_bytes(&rs, &bundle).await.map_err(|e| anyhow::anyhow!("{e}")) }
    })
    .await
    {
        Ok(t) => t,
        Err(e) => {
            tracing::warn!("git_raw: tip ensure failed for {prefix}: {e:#}");
            return raw_error(StatusCode::NOT_FOUND, format!("tip ensure failed: {e:#}"));
        }
    };

    let buf = match read_blob_bytes(&tip.git_dir, &tip.commit, &file_path) {
        Ok(b) => b,
        Err(e) => return raw_error(StatusCode::NOT_FOUND, e.to_string()),
    };
    if buf.len() > MAX_BLOB_BYTES {
        return raw_error(
            StatusCode::PAYLOAD_TOO_LARGE,
            format!("blob exceeds {MAX_BLOB_BYTES} byte limit"),
        );
    }

    let media_type = sniff_media_type(&file_path, &buf);
    let filename = raw_filename(&file_path);
    let mut headers = HeaderMap::new();
    if let Ok(v) = HeaderValue::from_str(&media_type) {
        headers.insert(header::CONTENT_TYPE, v);
    }
    let disp = format!("inline; filename=\"{filename}\"");
    if let Ok(v) = HeaderValue::from_str(&disp) {
        headers.insert(header::CONTENT_DISPOSITION, v);
    }
    (StatusCode::OK, headers, Body::from(buf)).into_response()
}
