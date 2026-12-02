use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use axum::extract::connect_info::ConnectInfo;
use axum::extract::{FromRequestParts, Path, State};
use axum::http::request::Parts;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};

use crate::error::{ApiErrorBody, AuthError};
use crate::protocol_shim::{self, RedeemRequest};
use crate::protocol_shim::{DeviceListResponse, DeviceRecord};
use crate::service::{DevicePairing, PairingService};
use crate::ws;

/// Routes owned by pairing:
/// `POST /v1/pair/redeem`, `GET /v1/devices`, `DELETE /v1/devices/{id}`, `WS /v1/events`.
///
/// The hub merges this router. `DELETE` revokes only the calling device.
/// Tray IPC uses [`PairingService::revoke`] for any device.
///
/// Client address comes from the socket (`ConnectInfo`). Loopback tunnel traffic
/// therefore shares one rate-limit bucket until the remote-ingress owner passes
/// a trusted address into [`PairingService::redeem`] itself. This router does
/// not trust `X-Forwarded-For`.
pub fn router(service: PairingService) -> Router {
    Router::new()
        .route(protocol_shim::routes::REDEEM, post(redeem))
        .route(protocol_shim::routes::DEVICES, get(list_devices))
        .route("/v1/devices/{id}", delete(revoke_self))
        .route(protocol_shim::routes::EVENTS, get(events))
        .with_state(service)
}

async fn redeem(
    State(service): State<PairingService>,
    ClientAddr(ip): ClientAddr,
    Json(body): Json<RedeemRequest>,
) -> Response {
    match service.redeem(ip, body) {
        Ok(response) => Json(response).into_response(),
        Err(err) => err.into_response(),
    }
}

async fn list_devices(State(service): State<PairingService>, headers: HeaderMap) -> Response {
    let caller = match authenticate_headers(&service, &headers) {
        Ok(caller) => caller,
        Err(err) => return err.into_response(),
    };
    match service.list_devices(false) {
        Ok(devices) => Json(DeviceListResponse {
            hub_id: service.hub_id(),
            devices: devices
                .into_iter()
                .map(|device| DeviceRecord {
                    is_self: device.id == caller.device_id,
                    id: device.id,
                    name: device.name,
                    platform: device.platform,
                    created_at: device.created_at,
                    expires_at: device.expires_at,
                    last_seen_at: device.last_seen_at,
                    revoked: device.revoked,
                })
                .collect(),
        })
        .into_response(),
        Err(err) => err.into_response(),
    }
}

async fn revoke_self(
    State(service): State<PairingService>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let caller = match authenticate_headers(&service, &headers) {
        Ok(caller) => caller,
        Err(err) => return err.into_response(),
    };
    if caller.device_id != id {
        return (
            StatusCode::FORBIDDEN,
            Json(ApiErrorBody {
                error: "forbidden".into(),
            }),
        )
            .into_response();
    }
    match service.revoke(&id, &caller.device_id) {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(err) => err.into_response(),
    }
}

async fn events(
    State(service): State<PairingService>,
    headers: HeaderMap,
    upgrade: axum::extract::ws::WebSocketUpgrade,
) -> Response {
    let header_token = bearer_token(&headers).ok().map(|token| token.to_owned());
    upgrade.on_upgrade(move |socket| ws::handle_events(service, header_token, socket))
}

pub fn authenticate_headers(
    service: &PairingService,
    headers: &HeaderMap,
) -> Result<crate::service::AuthenticatedDevice, AuthError> {
    let token = bearer_token(headers)?;
    service.authenticate(token)
}

pub fn bearer_token(headers: &HeaderMap) -> Result<&str, AuthError> {
    let value = headers
        .get(axum::http::header::AUTHORIZATION)
        .ok_or(AuthError::Missing)?;
    let text = value.to_str().map_err(|_| AuthError::Invalid)?;
    let mut parts = text.split_whitespace();
    let scheme = parts.next().ok_or(AuthError::Missing)?;
    let token = parts.next().ok_or(AuthError::Missing)?;
    if parts.next().is_some() || !scheme.eq_ignore_ascii_case("bearer") || token.is_empty() {
        return Err(AuthError::Invalid);
    }
    Ok(token)
}

/// Peer address, or `127.0.0.1` when the service is called without `ConnectInfo`.
pub struct ClientAddr(pub IpAddr);

impl<S> FromRequestParts<S> for ClientAddr
where
    S: Send + Sync,
{
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        let ip = parts
            .extensions
            .get::<ConnectInfo<SocketAddr>>()
            .map(|info| info.0.ip())
            .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));
        Ok(ClientAddr(ip))
    }
}
