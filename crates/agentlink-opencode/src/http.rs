use agentlink_pairing::{authenticate_headers, PairingService};
use axum::extract::State;
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};

use crate::detect::OpenCodeService;
use crate::error::OpenCodeError;
use crate::protocol_shim::{self, OpenCodeRepairResponse};

#[derive(Clone)]
struct RepairState {
    pairing: PairingService,
    opencode: OpenCodeService,
}

/// Pairing routes plus `POST /v1/opencode/repair`.
///
/// Repair refuses a client-supplied URL. The code is minted for the external
/// OpenCode URL stored on this PC, and it is returned only to an authenticated device.
pub fn router(pairing: PairingService, opencode: OpenCodeService) -> Router {
    let repair = Router::new()
        .route(protocol_shim::routes::REPAIR, post(repair))
        .with_state(RepairState {
            pairing: pairing.clone(),
            opencode,
        });
    agentlink_pairing::router(pairing).merge(repair)
}

async fn repair(State(state): State<RepairState>, headers: HeaderMap) -> Response {
    let device = match authenticate_headers(&state.pairing, &headers) {
        Ok(device) => device,
        Err(err) => return err.into_response(),
    };
    let Some(url) = state.opencode.external_url() else {
        return OpenCodeError::MissingExternalUrl.into_response();
    };
    match state.opencode.pair(&url).await {
        Ok(code) => {
            state.opencode.log(&format!(
                "opencode repair for device {} code=[redacted]",
                device.device_id
            ));
            Json(OpenCodeRepairResponse {
                connect_path: format!("/auth/connect/{code}"),
                url,
                code,
                expires_in: 300,
            })
            .into_response()
        }
        Err(err) => err.into_response(),
    }
}
