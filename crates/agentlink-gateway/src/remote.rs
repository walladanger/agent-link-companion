//! Authenticated remote v1 API for the Agent Portal.
//!
//! Design rules enforced here:
//! - `401` for a missing, unknown or revoked bearer token; `403` for a live
//!   token without the route's scope.
//! - Writes require an `Idempotency-Key`; a replay returns the stored response,
//!   a different payload for the same key is `409`.
//! - Per-device rate limiting, upstream timeouts, bounded output and redacted
//!   audit lines.
//! - All upstream traffic stays on loopback (`127.0.0.1`); there is no shell or
//!   unconfined filesystem endpoint.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use axum::body::Bytes;
use axum::extract::{Path, Request, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::{json, Value};
use tokio::net::TcpListener;

use crate::agents::{OpenBotApi, OpenBotTaskRequest, OpenCodeApi, OpenCodeTaskRequest};
use crate::audit::AuditLog;
use crate::error::GatewayError;
use crate::mcp::{self, McpBackend, McpOutcome};
use crate::providers::{ProviderAdapter, ProviderRegistry};
use crate::redact::redact;
use crate::scope::{Scope, ScopedAuthenticator, ScopedPrincipal};
use crate::telemetry::TelemetrySource;

#[derive(Debug, Clone)]
pub struct Limits {
    pub max_body_bytes: usize,
    pub max_models: usize,
    pub max_text_bytes: usize,
    pub upstream_timeout: Duration,
    pub read_per_minute: u32,
    pub write_per_minute: u32,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_body_bytes: 256 * 1024,
            max_models: 200,
            max_text_bytes: 1024 * 1024,
            upstream_timeout: Duration::from_secs(20),
            read_per_minute: 600,
            write_per_minute: 120,
        }
    }
}

#[derive(Clone)]
pub struct RemoteState {
    auth: Arc<dyn ScopedAuthenticator>,
    providers: Arc<ProviderRegistry>,
    telemetry: Arc<dyn TelemetrySource>,
    opencode: Arc<dyn OpenCodeApi>,
    openbot: Arc<dyn OpenBotApi>,
    audit: AuditLog,
    idempotency: Arc<IdempotencyStore>,
    read_limiter: Arc<RateLimiter>,
    write_limiter: Arc<RateLimiter>,
    limits: Limits,
}

impl RemoteState {
    pub fn new(
        auth: Arc<dyn ScopedAuthenticator>,
        providers: Arc<ProviderRegistry>,
        telemetry: Arc<dyn TelemetrySource>,
        opencode: Arc<dyn OpenCodeApi>,
        openbot: Arc<dyn OpenBotApi>,
        audit: AuditLog,
        limits: Limits,
    ) -> Self {
        let read_limiter = Arc::new(RateLimiter::new(
            limits.read_per_minute,
            Duration::from_secs(60),
        ));
        let write_limiter = Arc::new(RateLimiter::new(
            limits.write_per_minute,
            Duration::from_secs(60),
        ));
        Self {
            auth,
            providers,
            telemetry,
            opencode,
            openbot,
            audit,
            idempotency: Arc::new(IdempotencyStore::new(Duration::from_secs(3600))),
            read_limiter,
            write_limiter,
            limits,
        }
    }

    pub fn with_limiters(
        mut self,
        read_limiter: Arc<RateLimiter>,
        write_limiter: Arc<RateLimiter>,
    ) -> Self {
        self.read_limiter = read_limiter;
        self.write_limiter = write_limiter;
        self
    }

    fn provider(&self, id: &str) -> Result<Arc<dyn ProviderAdapter>, ApiError> {
        self.providers
            .get(id)
            .ok_or_else(|| ApiError::not_found(format!("unknown provider {id}")))
    }

    async fn bounded<T>(
        &self,
        future: impl std::future::Future<Output = Result<T, GatewayError>>,
    ) -> Result<T, ApiError> {
        match tokio::time::timeout(self.limits.upstream_timeout, future).await {
            Ok(result) => result.map_err(ApiError::from),
            Err(_) => Err(ApiError::new(
                StatusCode::GATEWAY_TIMEOUT,
                "upstream_timeout",
                "the local service did not answer in time",
            )),
        }
    }

    fn providers_payload(&self, snapshots: Vec<crate::providers::ProviderSnapshot>) -> Value {
        let total = snapshots.len();
        let capped: Vec<_> = snapshots.into_iter().take(self.limits.max_models).collect();
        json!({
            "providers": capped,
            "count": total,
            "truncated": total > self.limits.max_models,
        })
    }
}

// --- Errors -----------------------------------------------------------------

#[derive(Debug)]
pub struct ApiError {
    status: StatusCode,
    code: &'static str,
    message: String,
    extra: Option<Value>,
}

impl ApiError {
    fn new(status: StatusCode, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: redact(&message.into()),
            extra: None,
        }
    }

    fn not_found(message: impl Into<String>) -> Self {
        Self::new(StatusCode::NOT_FOUND, "not_found", message)
    }

    fn with_extra(mut self, extra: Value) -> Self {
        self.extra = Some(extra);
        self
    }
}

impl From<GatewayError> for ApiError {
    fn from(error: GatewayError) -> Self {
        let (status, code) = match &error {
            GatewayError::Unauthorized => (StatusCode::UNAUTHORIZED, "unauthorized"),
            GatewayError::Forbidden(_) => (StatusCode::FORBIDDEN, "forbidden"),
            GatewayError::NotFound | GatewayError::UnknownAgent => {
                (StatusCode::NOT_FOUND, "not_found")
            }
            GatewayError::BadRequest(_) => (StatusCode::BAD_REQUEST, "bad_request"),
            GatewayError::Conflict(_) => (StatusCode::CONFLICT, "conflict"),
            GatewayError::Unsupported(_) => (StatusCode::NOT_IMPLEMENTED, "unsupported"),
            GatewayError::Timeout(_) => (StatusCode::GATEWAY_TIMEOUT, "timeout"),
            GatewayError::TooLarge(_) => (StatusCode::PAYLOAD_TOO_LARGE, "too_large"),
            GatewayError::Unavailable(_) => (StatusCode::SERVICE_UNAVAILABLE, "unavailable"),
            GatewayError::Paused => (StatusCode::SERVICE_UNAVAILABLE, "paused"),
            _ => (StatusCode::INTERNAL_SERVER_ERROR, "internal"),
        };
        let message = match &error {
            GatewayError::Forbidden(detail)
            | GatewayError::BadRequest(detail)
            | GatewayError::Conflict(detail)
            | GatewayError::Unsupported(detail)
            | GatewayError::Timeout(detail)
            | GatewayError::TooLarge(detail)
            | GatewayError::Unavailable(detail) => detail.clone(),
            other => other.to_string(),
        };
        Self::new(status, code, message)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let mut body = json!({ "error": self.code, "message": self.message });
        if let (Some(extra), Some(object)) = (self.extra, body.as_object_mut()) {
            object.insert("detail".into(), extra);
        }
        (self.status, Json(body)).into_response()
    }
}

// --- Authentication, rate limiting, audit -----------------------------------

fn bearer_token(headers: &HeaderMap) -> Option<String> {
    let value = headers.get(header::AUTHORIZATION)?.to_str().ok()?.trim();
    let (scheme, token) = value.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return None;
    }
    let token = token.trim();
    if token.is_empty() || token.len() > 512 {
        return None;
    }
    Some(token.to_string())
}

async fn authorize(State(state): State<RemoteState>, mut request: Request, next: Next) -> Response {
    let Some(token) = bearer_token(request.headers()) else {
        return ApiError::new(
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            "a bearer token is required",
        )
        .into_response();
    };
    let principal = match state.auth.authenticate_scoped(&token).await {
        Ok(principal) => principal,
        Err(_) => {
            return ApiError::new(
                StatusCode::UNAUTHORIZED,
                "unauthorized",
                "the bearer token is unknown or revoked",
            )
            .into_response()
        }
    };
    let is_read = matches!(
        request.method(),
        &axum::http::Method::GET | &axum::http::Method::HEAD
    );
    let limiter = if is_read {
        &state.read_limiter
    } else {
        &state.write_limiter
    };
    if !limiter.check(&principal.device_id) {
        state.audit.record(json!({
            "event": "rate_limited",
            "deviceId": principal.device_id,
            "path": request.uri().path(),
        }));
        let mut response = ApiError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            "too many requests for this device",
        )
        .into_response();
        response
            .headers_mut()
            .insert(header::RETRY_AFTER, HeaderValue::from_static("60"));
        return response;
    }

    let method = request.method().to_string();
    let path = request.uri().path().to_string();
    let idempotency_key = request
        .headers()
        .get("idempotency-key")
        .and_then(|value| value.to_str().ok())
        .map(|value| value.to_string());
    request.extensions_mut().insert(principal.clone());
    let started = Instant::now();
    let response = next.run(request).await;
    let status = response.status().as_u16();
    state.audit.record(json!({
        "event": "remote_api",
        "deviceId": principal.device_id,
        "tokenId": principal.token_id,
        "method": method,
        "path": path,
        "status": status,
        "durationMs": started.elapsed().as_millis() as u64,
        "idempotencyKey": idempotency_key,
    }));
    response
}

fn principal_of(request: &Request) -> Result<ScopedPrincipal, ApiError> {
    request
        .extensions()
        .get::<ScopedPrincipal>()
        .cloned()
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::UNAUTHORIZED,
                "unauthorized",
                "authentication context is missing",
            )
        })
}

fn require(principal: &ScopedPrincipal, scope: Scope) -> Result<(), ApiError> {
    principal.require(scope).map_err(|_| {
        ApiError::new(
            StatusCode::FORBIDDEN,
            "forbidden_scope",
            format!("missing required scope {}", scope.as_str()),
        )
        .with_extra(json!({ "requiredScope": scope.as_str() }))
    })
}

#[derive(Debug)]
pub struct RateLimiter {
    inner: Mutex<HashMap<String, (Instant, u32)>>,
    limit: u32,
    window: Duration,
}

impl RateLimiter {
    pub fn new(limit: u32, window: Duration) -> Self {
        Self {
            inner: Mutex::new(HashMap::new()),
            limit,
            window,
        }
    }

    pub fn check(&self, key: &str) -> bool {
        let now = Instant::now();
        let mut guard = self.inner.lock().unwrap_or_else(|error| error.into_inner());
        let entry = guard.entry(key.to_string()).or_insert((now, 0));
        if now.duration_since(entry.0) >= self.window {
            *entry = (now, 0);
        }
        entry.1 = entry.1.saturating_add(1);
        entry.1 <= self.limit
    }
}

// --- Idempotency ------------------------------------------------------------

#[derive(Debug, Clone, PartialEq)]
pub enum Reservation {
    Reserved,
    Replay { status: u16, body: Value },
    Conflict(String),
}

#[derive(Debug, Clone)]
struct IdempotentEntry {
    fingerprint: u64,
    status: u16,
    body: Value,
    created: Instant,
    pending: bool,
}

#[derive(Debug)]
pub struct IdempotencyStore {
    inner: Mutex<HashMap<String, IdempotentEntry>>,
    ttl: Duration,
}

impl IdempotencyStore {
    pub fn new(ttl: Duration) -> Self {
        Self {
            inner: Mutex::new(HashMap::new()),
            ttl,
        }
    }

    pub fn reserve(&self, key: &str, fingerprint: u64) -> Reservation {
        let now = Instant::now();
        let mut guard = self.inner.lock().unwrap_or_else(|error| error.into_inner());
        guard.retain(|_, entry| now.duration_since(entry.created) < self.ttl);
        match guard.get(key) {
            Some(entry) if entry.fingerprint != fingerprint => Reservation::Conflict(
                "Idempotency-Key already belongs to a different request".into(),
            ),
            Some(entry) if entry.pending => Reservation::Conflict(
                "an identical request with this Idempotency-Key is still running".into(),
            ),
            Some(entry) => Reservation::Replay {
                status: entry.status,
                body: entry.body.clone(),
            },
            None => {
                guard.insert(
                    key.to_string(),
                    IdempotentEntry {
                        fingerprint,
                        status: 0,
                        body: Value::Null,
                        created: now,
                        pending: true,
                    },
                );
                Reservation::Reserved
            }
        }
    }

    pub fn complete(&self, key: &str, fingerprint: u64, status: u16, body: Value) {
        let mut guard = self.inner.lock().unwrap_or_else(|error| error.into_inner());
        guard.insert(
            key.to_string(),
            IdempotentEntry {
                fingerprint,
                status,
                body,
                created: Instant::now(),
                pending: false,
            },
        );
    }

    pub fn release(&self, key: &str) {
        let mut guard = self.inner.lock().unwrap_or_else(|error| error.into_inner());
        if guard.get(key).map(|entry| entry.pending).unwrap_or(false) {
            guard.remove(key);
        }
    }
}

/// FNV-1a over the route and raw body. This only needs to distinguish request
/// payloads for one client key, not to be a cryptographic digest.
pub fn fingerprint(route: &str, body: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in route.as_bytes().iter().chain(body.iter()) {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x1000_0000_01b3);
    }
    hash
}

fn idempotency_key(headers: &HeaderMap) -> Result<String, ApiError> {
    match headers
        .get("idempotency-key")
        .and_then(|value| value.to_str().ok())
    {
        Some(key) if !key.trim().is_empty() && key.len() <= 200 => Ok(key.trim().to_string()),
        Some(_) => Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_idempotency_key",
            "Idempotency-Key must be 1-200 characters",
        )),
        None => Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "idempotency_key_required",
            "this operation requires an Idempotency-Key header",
        )),
    }
}

// --- Request helpers --------------------------------------------------------

fn parse_body(body: &Bytes, limits: &Limits) -> Result<Value, ApiError> {
    if body.len() > limits.max_body_bytes {
        return Err(ApiError::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "body_too_large",
            "request body exceeds the configured limit",
        ));
    }
    if body.is_empty() {
        return Ok(json!({}));
    }
    serde_json::from_slice(body).map_err(|_| {
        ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_body",
            "request body must be a JSON object",
        )
    })
}

fn text_field<'a>(body: &'a Value, key: &str) -> Result<&'a str, ApiError> {
    body.get(key)
        .and_then(|value| value.as_str())
        .filter(|value| !value.trim().is_empty())
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::BAD_REQUEST,
                "invalid_body",
                format!("{key} is required"),
            )
        })
}

fn bool_field(body: &Value, key: &str) -> bool {
    body.get(key)
        .and_then(|value| value.as_bool())
        .unwrap_or(false)
}

// --- Handlers ---------------------------------------------------------------

async fn local_ai_status(
    State(state): State<RemoteState>,
    request: Request,
) -> Result<Json<Value>, ApiError> {
    let principal = principal_of(&request)?;
    require(&principal, Scope::LocalAiRead)?;
    let snapshots = state
        .bounded(async { Ok::<_, GatewayError>(state.providers.snapshots().await) })
        .await?;
    let available: Vec<&str> = snapshots
        .iter()
        .filter(|snapshot| snapshot.available)
        .map(|snapshot| snapshot.id)
        .collect();
    let models: usize = snapshots.iter().map(|snapshot| snapshot.models.len()).sum();
    let telemetry = state
        .bounded(async { Ok::<_, GatewayError>(state.telemetry.snapshot().await) })
        .await?;
    Ok(Json(json!({
        "ok": true,
        "providers": { "available": available, "count": snapshots.len() },
        "models": models,
        "telemetryAvailable": telemetry.available,
        "gpus": telemetry.gpus.len(),
        "hostMemoryFreeMib": telemetry.host.as_ref().map(|host| host.available_mib),
    })))
}

async fn local_ai_providers(
    State(state): State<RemoteState>,
    request: Request,
) -> Result<Json<Value>, ApiError> {
    let principal = principal_of(&request)?;
    require(&principal, Scope::LocalAiRead)?;
    let snapshots = state
        .bounded(async { Ok::<_, GatewayError>(state.providers.snapshots().await) })
        .await?;
    Ok(Json(state.providers_payload(snapshots)))
}

async fn local_ai_telemetry(
    State(state): State<RemoteState>,
    request: Request,
) -> Result<Json<Value>, ApiError> {
    let principal = principal_of(&request)?;
    require(&principal, Scope::LocalAiRead)?;
    let snapshot = state
        .bounded(async { Ok::<_, GatewayError>(state.telemetry.snapshot().await) })
        .await?;
    Ok(Json(json!({ "telemetry": snapshot })))
}

async fn unsloth_models(
    State(state): State<RemoteState>,
    request: Request,
) -> Result<Json<Value>, ApiError> {
    let principal = principal_of(&request)?;
    require(&principal, Scope::LocalAiRead)?;
    let adapter = state.provider("unsloth")?;
    let snapshot = state
        .bounded(async { Ok::<_, GatewayError>(adapter.snapshot().await) })
        .await?;
    let truncated = snapshot.models.len() > state.limits.max_models;
    let models: Vec<_> = snapshot
        .models
        .iter()
        .take(state.limits.max_models)
        .cloned()
        .collect();
    Ok(Json(json!({
        "provider": "unsloth",
        "available": snapshot.available,
        "detail": snapshot.detail,
        "capabilities": snapshot.capabilities,
        "models": models,
        "truncated": truncated,
        "notes": snapshot.notes,
    })))
}

async fn provider_model_operation(
    State(state): State<RemoteState>,
    request: Request,
    provider_id: String,
    operation: String,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let principal = principal_of(&request)?;
    require(&principal, Scope::LocalAiManage)?;
    let adapter = state.provider(&provider_id)?;
    let key = idempotency_key(request.headers())?;
    let (method, body) = (
        request.method().to_string(),
        axum::body::to_bytes(request.into_body(), state.limits.max_body_bytes)
            .await
            .map_err(|_| {
                ApiError::new(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "body_too_large",
                    "request body exceeds the configured limit",
                )
            })?,
    );
    let route = format!("{method} {}:{operation}", "/v1/local-ai/providers");
    let print = fingerprint(&route, &body);
    let parsed = parse_body(&body, &state.limits)?;
    let model = text_field(&parsed, "model")?.to_string();
    let confirmed = bool_field(&parsed, "confirm");

    match state.idempotency.reserve(&key, print) {
        Reservation::Replay { status, body } => return Ok((status_code(status), Json(body))),
        Reservation::Conflict(message) => {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "idempotency_conflict",
                message,
            ))
        }
        Reservation::Reserved => {}
    }

    if adapter.kind().id() == "lmstudio" || adapter.kind().id() == "llamacpp" {
        state.idempotency.release(&key);
        return Err(ApiError::new(
            StatusCode::NOT_IMPLEMENTED,
            "unsupported_operation",
            format!(
                "{} does not expose {operation} over HTTP; use its own app or CLI",
                adapter.kind().id()
            ),
        ));
    }
    if !confirmed {
        state.idempotency.release(&key);
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "confirmation_required",
            "set confirm:true to acknowledge a disruptive or large operation",
        ));
    }

    if operation == "load" {
        let required_mib = match parsed.get("requiredMib").and_then(|value| value.as_u64()) {
            Some(value) => value,
            None => {
                let snapshot = state
                    .bounded(async { Ok::<_, GatewayError>(adapter.snapshot().await) })
                    .await?;
                snapshot
                    .models
                    .iter()
                    .find(|record| record.id == model)
                    .and_then(|record| record.size_bytes)
                    .map(|bytes| bytes / (1024 * 1024))
                    .unwrap_or(0)
            }
        };
        let target = parsed
            .get("gpu")
            .and_then(|value| value.as_u64())
            .map(|value| value as u32);
        let plan = state
            .bounded(async { Ok(state.telemetry.plan_vram(required_mib, target).await) })
            .await?;
        if !plan.fits {
            state.idempotency.release(&key);
            state.audit.record(json!({
                "event": "vram_oversubscription",
                "deviceId": principal.device_id,
                "provider": provider_id,
                "model": model,
                "requiredMib": required_mib,
            }));
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "vram_oversubscription",
                plan.reason.clone(),
            )
            .with_extra(json!(plan)));
        }
        let result = state
            .bounded(async { adapter.load(&model, target).await })
            .await?;
        let body = json!({
            "provider": adapter.kind().id(),
            "operation": "load",
            "model": model,
            "vram": plan,
            "result": result,
        });
        state.idempotency.complete(&key, print, 202, body.clone());
        return Ok((StatusCode::ACCEPTED, Json(body)));
    }

    let result = match operation.as_str() {
        "unload" => {
            state
                .bounded(async { adapter.unload(&model).await })
                .await?
        }
        "pull" => state.bounded(async { adapter.pull(&model).await }).await?,
        other => {
            state.idempotency.release(&key);
            return Err(ApiError::not_found(format!("unknown operation {other}")));
        }
    };
    let body = json!({
        "provider": adapter.kind().id(),
        "operation": operation,
        "model": model,
        "result": result,
    });
    state.idempotency.complete(&key, print, 202, body.clone());
    Ok((StatusCode::ACCEPTED, Json(body)))
}

async fn provider_load(
    State(state): State<RemoteState>,
    Path(provider): Path<String>,
    request: Request,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    provider_model_operation(State(state), request, provider, "load".into()).await
}

async fn provider_unload(
    State(state): State<RemoteState>,
    Path(provider): Path<String>,
    request: Request,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    provider_model_operation(State(state), request, provider, "unload".into()).await
}

async fn provider_pull(
    State(state): State<RemoteState>,
    Path(provider): Path<String>,
    request: Request,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    provider_model_operation(State(state), request, provider, "pull".into()).await
}

async fn cancel_operation(
    State(state): State<RemoteState>,
    Path(operation_id): Path<String>,
    request: Request,
) -> Result<Json<Value>, ApiError> {
    let principal = principal_of(&request)?;
    require(&principal, Scope::LocalAiManage)?;
    let key = idempotency_key(request.headers())?;
    let body = axum::body::to_bytes(request.into_body(), state.limits.max_body_bytes)
        .await
        .map_err(|_| {
            ApiError::new(
                StatusCode::PAYLOAD_TOO_LARGE,
                "body_too_large",
                "request body exceeds the configured limit",
            )
        })?;
    let parsed = parse_body(&body, &state.limits)?;
    let provider_id = text_field(&parsed, "provider")?.to_string();
    let adapter = state.provider(&provider_id)?;
    let print = fingerprint("/v1/local-ai/operations/:id/cancel", &body);
    match state.idempotency.reserve(&key, print) {
        Reservation::Replay { status: _, body } => return Ok(Json(body)),
        Reservation::Conflict(message) => {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "idempotency_conflict",
                message,
            ))
        }
        Reservation::Reserved => {}
    }
    match state
        .bounded(async { adapter.cancel(&operation_id).await })
        .await
    {
        Ok(result) => {
            let value =
                json!({ "operationId": operation_id, "provider": provider_id, "result": result });
            state.idempotency.complete(&key, print, 200, value.clone());
            Ok(Json(value))
        }
        Err(error) => {
            state.idempotency.release(&key);
            Err(error)
        }
    }
}

async fn assign_agent_model(
    State(state): State<RemoteState>,
    Path(agent_id): Path<String>,
    request: Request,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let principal = principal_of(&request)?;
    require(&principal, Scope::LocalAiManage)?;
    let key = idempotency_key(request.headers())?;
    let body = axum::body::to_bytes(request.into_body(), state.limits.max_body_bytes)
        .await
        .map_err(|_| {
            ApiError::new(
                StatusCode::PAYLOAD_TOO_LARGE,
                "body_too_large",
                "request body exceeds the configured limit",
            )
        })?;
    let parsed = parse_body(&body, &state.limits)?;
    let provider_id = text_field(&parsed, "provider")?.to_string();
    let model = text_field(&parsed, "model")?.to_string();
    let adapter = state.provider(&provider_id)?;
    let print = fingerprint(&format!("/v1/local-ai/agents/{agent_id}/model"), &body);
    match state.idempotency.reserve(&key, print) {
        Reservation::Replay { status: _, body } => return Ok((StatusCode::OK, Json(body))),
        Reservation::Conflict(message) => {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "idempotency_conflict",
                message,
            ))
        }
        Reservation::Reserved => {}
    }

    let gpu = parsed
        .get("gpu")
        .and_then(|value| value.as_u64())
        .map(|value| value as u32);
    let snapshot = state
        .bounded(async { Ok::<_, GatewayError>(adapter.snapshot().await) })
        .await?;
    let record = snapshot.models.iter().find(|record| record.id == model);
    if record.is_none() {
        state.idempotency.release(&key);
        return Err(ApiError::not_found(format!(
            "model {model} is not advertised by {provider_id}"
        )));
    }
    let required_mib = record
        .and_then(|record| record.size_bytes)
        .map(|bytes| bytes / (1024 * 1024))
        .unwrap_or(0);
    let plan = state
        .bounded(async { Ok(state.telemetry.plan_vram(required_mib, gpu).await) })
        .await?;
    if !plan.fits {
        state.idempotency.release(&key);
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "vram_oversubscription",
            plan.reason.clone(),
        )
        .with_extra(json!(plan)));
    }
    if !snapshot.capabilities.load {
        state.idempotency.release(&key);
        return Err(ApiError::new(
            StatusCode::NOT_IMPLEMENTED,
            "unsupported_operation",
            format!("{provider_id} does not expose model load over HTTP"),
        ));
    }
    let result = state
        .bounded(async { adapter.load(&model, gpu).await })
        .await?;
    let value = json!({
        "agentId": agent_id,
        "provider": provider_id,
        "model": model,
        "gpu": plan.target_gpu,
        "vram": plan,
        "result": result,
    });
    state.idempotency.complete(&key, print, 200, value.clone());
    Ok((StatusCode::OK, Json(value)))
}

async fn opencode_sessions(
    State(state): State<RemoteState>,
    request: Request,
) -> Result<Json<Value>, ApiError> {
    let principal = principal_of(&request)?;
    require(&principal, Scope::AgentsRead)?;
    let sessions = state.bounded(state.opencode.sessions()).await?;
    Ok(Json(json!({ "opencode": sessions })))
}

async fn opencode_task(
    State(state): State<RemoteState>,
    request: Request,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let principal = principal_of(&request)?;
    require(&principal, Scope::AgentsRun)?;
    let key = idempotency_key(request.headers())?;
    let body = axum::body::to_bytes(request.into_body(), state.limits.max_body_bytes)
        .await
        .map_err(|_| {
            ApiError::new(
                StatusCode::PAYLOAD_TOO_LARGE,
                "body_too_large",
                "request body exceeds the configured limit",
            )
        })?;
    let print = fingerprint("/v1/agents/opencode/tasks", &body);
    match state.idempotency.reserve(&key, print) {
        Reservation::Replay { status, body } => return Ok((status_code(status), Json(body))),
        Reservation::Conflict(message) => {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "idempotency_conflict",
                message,
            ))
        }
        Reservation::Reserved => {}
    }
    let parsed: OpenCodeTaskRequest = serde_json::from_slice(&body).map_err(|_| {
        ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_body",
            "workspace and prompt are required",
        )
    })?;
    let result = match state
        .bounded(async {
            let prepared = state.opencode.prepare_for_request(parsed)?;
            state.opencode.submit(prepared).await
        })
        .await
    {
        Ok(result) => result,
        Err(error) => {
            state.idempotency.release(&key);
            return Err(error);
        }
    };
    state.idempotency.complete(&key, print, 202, result.clone());
    Ok((StatusCode::ACCEPTED, Json(result)))
}

async fn opencode_cancel(
    State(state): State<RemoteState>,
    Path(task_id): Path<String>,
    request: Request,
) -> Result<Json<Value>, ApiError> {
    let principal = principal_of(&request)?;
    require(&principal, Scope::AgentsRun)?;
    let key = idempotency_key(request.headers())?;
    let print = fingerprint(&format!("/v1/agents/opencode/tasks/{task_id}/cancel"), b"");
    match state.idempotency.reserve(&key, print) {
        Reservation::Replay { status: _, body } => return Ok(Json(body)),
        Reservation::Conflict(message) => {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "idempotency_conflict",
                message,
            ))
        }
        Reservation::Reserved => {}
    }
    match state.bounded(state.opencode.cancel(&task_id)).await {
        Ok(result) => {
            state.idempotency.complete(&key, print, 200, result.clone());
            Ok(Json(result))
        }
        Err(error) => {
            state.idempotency.release(&key);
            Err(error)
        }
    }
}

async fn openbot_status(
    State(state): State<RemoteState>,
    request: Request,
) -> Result<Json<Value>, ApiError> {
    let principal = principal_of(&request)?;
    require(&principal, Scope::AgentsRead)?;
    let status = state.bounded(state.openbot.status()).await?;
    Ok(Json(json!({ "openbot": status })))
}

async fn openbot_task(
    State(state): State<RemoteState>,
    request: Request,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let principal = principal_of(&request)?;
    require(&principal, Scope::AgentsRun)?;
    let key = idempotency_key(request.headers())?;
    let body = axum::body::to_bytes(request.into_body(), state.limits.max_body_bytes)
        .await
        .map_err(|_| {
            ApiError::new(
                StatusCode::PAYLOAD_TOO_LARGE,
                "body_too_large",
                "request body exceeds the configured limit",
            )
        })?;
    let print = fingerprint("/v1/agents/openbot/tasks", &body);
    match state.idempotency.reserve(&key, print) {
        Reservation::Replay { status, body } => return Ok((status_code(status), Json(body))),
        Reservation::Conflict(message) => {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "idempotency_conflict",
                message,
            ))
        }
        Reservation::Reserved => {}
    }
    let parsed: OpenBotTaskRequest = serde_json::from_slice(&body).map_err(|_| {
        ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_body",
            "agent_id, text and request_id are required",
        )
    })?;
    let prepared = match state.openbot.prepare_for_request(parsed) {
        Ok(task) => task,
        Err(error) => {
            state.idempotency.release(&key);
            return Err(ApiError::from(error));
        }
    };
    let result = match state.bounded(state.openbot.submit(prepared)).await {
        Ok(result) => result,
        Err(error) => {
            state.idempotency.release(&key);
            return Err(error);
        }
    };
    state.idempotency.complete(&key, print, 202, result.clone());
    Ok((StatusCode::ACCEPTED, Json(result)))
}

async fn openbot_task_status(
    State(state): State<RemoteState>,
    Path(task_id): Path<String>,
    request: Request,
) -> Result<Json<Value>, ApiError> {
    let principal = principal_of(&request)?;
    require(&principal, Scope::AgentsRead)?;
    let task = state.bounded(state.openbot.task(&task_id)).await?;
    Ok(Json(task))
}

fn status_code(status: u16) -> StatusCode {
    StatusCode::from_u16(status).unwrap_or(StatusCode::OK)
}

// --- MCP --------------------------------------------------------------------

fn mcp_response(outcome: McpOutcome, accept_sse: bool, session_id: &str) -> Response {
    match outcome {
        McpOutcome::NoContent => {
            let mut response = StatusCode::ACCEPTED.into_response();
            if let Ok(value) = HeaderValue::from_str(session_id) {
                response.headers_mut().insert("mcp-session-id", value);
            }
            response
        }
        McpOutcome::Json(value) => {
            if accept_sse {
                let payload = serde_json::to_string(&value).unwrap_or_else(|_| "{}".into());
                let body = format!("event: message\ndata: {payload}\n\n");
                let mut response = (
                    StatusCode::OK,
                    [(header::CONTENT_TYPE, "text/event-stream")],
                    body,
                )
                    .into_response();
                if let Ok(value) = HeaderValue::from_str(session_id) {
                    response.headers_mut().insert("mcp-session-id", value);
                }
                response
            } else {
                let mut response = Json(value).into_response();
                if let Ok(value) = HeaderValue::from_str(session_id) {
                    response.headers_mut().insert("mcp-session-id", value);
                }
                response
            }
        }
    }
}

async fn mcp_endpoint(State(state): State<RemoteState>, request: Request) -> Response {
    let principal = match principal_of(&request) {
        Ok(principal) => principal,
        Err(error) => return error.into_response(),
    };
    if let Err(error) = require(&principal, Scope::McpInvoke) {
        return error.into_response();
    }
    let accept = request
        .headers()
        .get(header::ACCEPT)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("")
        .to_string();
    let accept_sse = accept.contains("text/event-stream");
    let is_json = request
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .map(|value| value.starts_with("application/json"))
        .unwrap_or(false);
    if !is_json {
        return ApiError::new(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "unsupported_media_type",
            "MCP requests must be application/json",
        )
        .into_response();
    }
    let session_id = request
        .headers()
        .get("mcp-session-id")
        .and_then(|value| value.to_str().ok())
        .map(|value| value.to_string())
        .unwrap_or_else(|| uuid::Uuid::new_v4().to_string());

    let body = match axum::body::to_bytes(request.into_body(), state.limits.max_body_bytes).await {
        Ok(body) => body,
        Err(_) => {
            return ApiError::new(
                StatusCode::PAYLOAD_TOO_LARGE,
                "body_too_large",
                "request body exceeds the configured limit",
            )
            .into_response()
        }
    };
    let payload: Value = match serde_json::from_slice(&body) {
        Ok(value) => value,
        Err(_) => {
            let body = json!({
                "jsonrpc": "2.0",
                "id": Value::Null,
                "error": { "code": -32700, "message": "parse error" }
            });
            return (StatusCode::BAD_REQUEST, Json(body)).into_response();
        }
    };

    match mcp::handle_message(&state, &principal, &payload).await {
        Ok(outcome) => mcp_response(outcome, accept_sse, &session_id),
        Err((status, body)) => (status_code(status), Json(body)).into_response(),
    }
}

#[async_trait]
impl McpBackend for RemoteState {
    async fn local_ai_status(&self) -> Result<Value, GatewayError> {
        let snapshots = self.providers.snapshots().await;
        Ok(crate::providers::ProviderRegistry::summarize(&snapshots))
    }

    async fn providers(&self) -> Result<Value, GatewayError> {
        Ok(json!({ "providers": self.providers.snapshots().await }))
    }

    async fn telemetry(&self) -> Result<Value, GatewayError> {
        Ok(json!({ "telemetry": self.telemetry.snapshot().await }))
    }

    async fn unsloth_models(&self) -> Result<Value, GatewayError> {
        let adapter = self
            .providers
            .get("unsloth")
            .ok_or_else(|| GatewayError::NotFound)?;
        let snapshot = adapter.snapshot().await;
        Ok(json!({ "provider": "unsloth", "models": snapshot.models }))
    }

    async fn provider_operation(
        &self,
        provider: &str,
        operation: &str,
        model: &str,
    ) -> Result<Value, GatewayError> {
        let adapter = self
            .providers
            .get(provider)
            .ok_or_else(|| GatewayError::NotFound)?;
        match operation {
            "load" => adapter.load(model, None).await,
            "unload" => adapter.unload(model).await,
            "pull" => adapter.pull(model).await,
            other => Err(GatewayError::Unsupported(format!(
                "unknown operation {other}"
            ))),
        }
    }

    async fn opencode_sessions(&self) -> Result<Value, GatewayError> {
        self.opencode.sessions().await
    }

    async fn opencode_task(&self, workspace: &str, prompt: &str) -> Result<Value, GatewayError> {
        let request = OpenCodeTaskRequest {
            workspace: workspace.to_string(),
            prompt: prompt.to_string(),
            title: None,
            model: None,
        };
        let prepared = self.opencode.prepare_for_request(request)?;
        self.opencode.submit(prepared).await
    }

    async fn openbot_status(&self) -> Result<Value, GatewayError> {
        self.openbot.status().await
    }

    async fn openbot_task(
        &self,
        agent_id: &str,
        text: &str,
        request_id: &str,
    ) -> Result<Value, GatewayError> {
        let request = OpenBotTaskRequest {
            agent_id: agent_id.to_string(),
            text: text.to_string(),
            request_id: request_id.to_string(),
            requires_approval: false,
            approval_confirmed: false,
        };
        let prepared = self.openbot.prepare_for_request(request)?;
        self.openbot.submit(prepared).await
    }
}

// --- Router -----------------------------------------------------------------

pub fn router(state: RemoteState) -> Router {
    let api = Router::new()
        .route("/v1/local-ai/status", get(local_ai_status))
        .route("/v1/local-ai/providers", get(local_ai_providers))
        .route("/v1/local-ai/telemetry", get(local_ai_telemetry))
        .route("/v1/local-ai/models/unsloth", get(unsloth_models))
        .route(
            "/v1/local-ai/providers/:provider/models/load",
            post(provider_load),
        )
        .route(
            "/v1/local-ai/providers/:provider/models/unload",
            post(provider_unload),
        )
        .route(
            "/v1/local-ai/providers/:provider/models/pull",
            post(provider_pull),
        )
        .route(
            "/v1/local-ai/operations/:op_id/cancel",
            post(cancel_operation),
        )
        .route(
            "/v1/local-ai/agents/:agent_id/model",
            post(assign_agent_model),
        )
        .route("/v1/agents/opencode/sessions", get(opencode_sessions))
        .route("/v1/agents/opencode/tasks", post(opencode_task))
        .route(
            "/v1/agents/opencode/tasks/:task_id/cancel",
            post(opencode_cancel),
        )
        .route("/v1/agents/openbot/status", get(openbot_status))
        .route("/v1/agents/openbot/tasks", post(openbot_task))
        .route(
            "/v1/agents/openbot/tasks/:task_id",
            get(openbot_task_status),
        )
        .route("/v1/mcp", post(mcp_endpoint))
        .with_state(state.clone());
    api.layer(middleware::from_fn_with_state(state, authorize))
}

pub async fn serve_loopback(
    addr: std::net::SocketAddr,
    state: RemoteState,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) -> Result<(), GatewayError> {
    if !addr.ip().is_loopback() {
        return Err(GatewayError::Forbidden(
            "the v1 API must bind to a loopback address".into(),
        ));
    }
    let app = router(state);
    let listener = TcpListener::bind(addr)
        .await
        .map_err(|error| GatewayError::Internal(format!("failed to bind {addr}: {error}")))?;
    axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            let _ = shutdown.wait_for(|stop| *stop).await;
        })
        .await
        .map_err(|error| GatewayError::Internal(format!("http server: {error}")))?;
    Ok(())
}
