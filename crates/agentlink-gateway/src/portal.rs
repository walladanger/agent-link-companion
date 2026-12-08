//! Wire shaping for the Agent Portal v1 client.
//!
//! The Portal parser (`lib/local-ai/parsers.ts`) is the consumer of this
//! contract. Shapes here are additive: the gateway's own fields stay, and the
//! Portal-required names (`availability`, `modelId`, `vramUsedMb`, `receiptId`,
//! …) are added beside them so older clients keep working.

use serde_json::{json, Value};
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

use crate::providers::{Capabilities, ProviderSnapshot};
use crate::scope::Scope;
use crate::telemetry::TelemetrySnapshot;

pub fn provider_label(kind: &str) -> &'static str {
    match kind {
        "ollama" => "Ollama",
        "lmstudio" | "lm_studio" => "LM Studio",
        "unsloth" => "Unsloth Studio & Native",
        "llamacpp" | "llama_cpp" => "llama.cpp",
        _ => "Provider",
    }
}

/// Accept both the gateway's ids and the Portal's `lm_studio` / `llama_cpp`.
pub fn canonical_provider_id(raw: &str) -> Option<&'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "ollama" => Some("ollama"),
        "lmstudio" | "lm_studio" | "lm-studio" => Some("lmstudio"),
        "unsloth" | "unsloth_studio" => Some("unsloth"),
        "llamacpp" | "llama_cpp" | "llama-server" | "llama_server" => Some("llamacpp"),
        _ => None,
    }
}

fn portal_capabilities(capabilities: &Capabilities) -> Value {
    json!({
        "load": capabilities.load,
        "unload": capabilities.unload,
        "pull": capabilities.pull,
        "pauseDownload": false,
        "cancelOperation": capabilities.cancel,
        "streaming": capabilities.native_inference,
        "toolCalling": capabilities.tool_calling,
        "contextConfig": capabilities.context_config,
        "multiGpuSplit": capabilities.multi_gpu_split,
        "nativePythonInference": capabilities.native_inference,
        "ggufSource": capabilities.gguf_source,
    })
}

fn model_row(snapshot: &ProviderSnapshot, model: &crate::providers::ModelRecord) -> Value {
    json!({
        "id": model.id,
        "name": model.id,
        "provider": snapshot.id,
        "source": provider_label(snapshot.id),
        "runtime": provider_label(snapshot.id),
        "quantization": model.quantization,
        "contextLength": model.context_length,
        "maxContextLength": model.context_length,
        "sizeBytes": model.size_bytes,
        "estimatedVramMb": model.size_bytes.map(|bytes| bytes / (1024 * 1024)),
        "status": if model.loaded { "running" } else { "installed" },
        "loaded": model.loaded,
        "size_bytes": model.size_bytes,
        "context_length": model.context_length,
        "gpu": model.gpu,
    })
}

#[cfg(test)]
pub fn provider_row(snapshot: &ProviderSnapshot) -> Value {
    provider_row_bounded(snapshot, usize::MAX)
}

/// One provider row with its model list capped at `max_models`.
pub fn provider_row_bounded(snapshot: &ProviderSnapshot, max_models: usize) -> Value {
    let availability = if snapshot.available {
        "online"
    } else {
        "offline"
    };
    json!({
        "id": snapshot.id,
        "label": provider_label(snapshot.id),
        "availability": availability,
        "available": snapshot.available,
        "version": Value::Null,
        "endpoint": snapshot.endpoint,
        "detail": snapshot.detail,
        "capabilities": portal_capabilities(&snapshot.capabilities),
        "capabilitiesRaw": snapshot.capabilities,
        "models": snapshot
            .models
            .iter()
            .take(max_models)
            .map(|model| model_row(snapshot, model))
            .collect::<Vec<_>>(),
        "downloads": Vec::<Value>::new(),
        "notes": snapshot.notes,
        "truncated": snapshot.truncated || snapshot.models.len() > max_models,
    })
}

pub fn providers(rows: &[Value], total: usize) -> Value {
    let truncated = total > rows.len()
        || rows
            .iter()
            .any(|row| row.get("truncated").and_then(|value| value.as_bool()) == Some(true));
    json!({ "providers": rows, "count": total, "truncated": truncated })
}

/// Root-level telemetry shape the Portal parses, with the gateway's own names kept.
pub fn telemetry(snapshot: &TelemetrySnapshot) -> Value {
    let gpus: Vec<Value> = snapshot
        .gpus
        .iter()
        .map(|gpu| {
            json!({
                "index": gpu.index,
                "name": gpu.name,
                "uuid": gpu.uuid,
                "temperatureC": gpu.temperature_c,
                "utilizationPercent": gpu.utilization_pct,
                "powerWatts": gpu.power_w,
                "vramUsedMb": gpu.memory_used_mib,
                "vramTotalMb": gpu.memory_total_mib,
                "activeModels": Vec::<String>::new(),
                "memory_used_mib": gpu.memory_used_mib,
                "memory_total_mib": gpu.memory_total_mib,
            })
        })
        .collect();
    json!({
        "collectedAt": now_rfc3339(),
        "hostname": Value::Null,
        "health": if snapshot.available { "healthy" } else { "offline" },
        "available": snapshot.available,
        "detail": snapshot.detail,
        "cpuUtilizationPercent": snapshot.host.as_ref().and_then(|host| host.cpu_load_pct),
        "ramUsedMb": snapshot.host.as_ref().map(|host| host.total_mib.saturating_sub(host.available_mib)),
        "ramTotalMb": snapshot.host.as_ref().map(|host| host.total_mib),
        "gpus": gpus,
        "aggregateVramUsedMb": snapshot.aggregate_used_mib,
        "aggregateVramTotalMb": snapshot.aggregate_total_mib,
        "aggregate_free_mib": snapshot.aggregate_free_mib,
        "host": snapshot.host,
    })
}

pub fn status(
    snapshots: &[ProviderSnapshot],
    telemetry: &TelemetrySnapshot,
    scopes: &[Scope],
    opencode_sessions: usize,
    assignments: &[crate::assignments::AgentAssignment],
) -> Value {
    let model_count: usize = snapshots.iter().map(|row| row.models.len()).sum();
    let loaded_count: usize = snapshots
        .iter()
        .flat_map(|row| row.models.iter())
        .filter(|model| model.loaded)
        .count();
    let available: Vec<&str> = snapshots
        .iter()
        .filter(|row| row.available)
        .map(|row| row.id)
        .collect();
    json!({
        "protocolVersion": "1",
        "gatewayVersion": env!("CARGO_PKG_VERSION"),
        "remoteState": "on",
        "scopes": scopes.iter().map(|scope| scope.as_str()).collect::<Vec<_>>(),
        "keepInferenceAliveOnDisconnect": true,
        "activeModelCount": loaded_count,
        "activeAgentSessionCount": opencode_sessions,
        "assignments": assignments,
        "checkedAt": now_rfc3339(),
        "ok": true,
        "providers": { "available": available, "count": snapshots.len() },
        "models": model_count,
        "telemetryAvailable": telemetry.available,
        "gpus": telemetry.gpus.len(),
        "hostMemoryFreeMib": telemetry.host.as_ref().map(|host| host.available_mib),
    })
}

/// Normalize an OpenCode session list (`/api/session` returns `{"data":[…]}`)
/// into the Portal's `{sessions: […]}` shape.
pub fn opencode_sessions(upstream: &Value) -> Value {
    let items = if let Some(array) = upstream.get("data").and_then(|value| value.as_array()) {
        array.clone()
    } else if let Some(array) = upstream.get("sessions").and_then(|value| value.as_array()) {
        array.clone()
    } else if let Some(array) = upstream.as_array() {
        array.clone()
    } else {
        Vec::new()
    };

    let sessions: Vec<Value> = items
        .iter()
        .filter_map(|item| {
            let id = item
                .get("id")
                .or_else(|| item.get("sessionId"))
                .and_then(|value| value.as_str())?
                .to_string();
            let time = item.get("time").cloned().unwrap_or(Value::Null);
            let updated = time
                .get("updated")
                .or_else(|| time.get("created"))
                .and_then(|value| value.as_f64())
                .and_then(millis_to_rfc3339);
            let status = if time.get("completed").and_then(|value| value.as_f64()).is_some() {
                "completed"
            } else {
                "running"
            };
            let model_provider = item
                .get("model")
                .and_then(|model| model.get("providerID"))
                .and_then(|value| value.as_str())
                .map(str::to_string);
            let model_id = item
                .get("model")
                .and_then(|model| model.get("id"))
                .and_then(|value| value.as_str())
                .map(str::to_string);
            Some(json!({
                "id": id,
                "agent": "opencode",
                "title": item.get("title").and_then(|value| value.as_str()).unwrap_or("OpenCode session"),
                "status": status,
                "modelId": model_id,
                "provider": model_provider,
                "updatedAt": updated,
                "summary": Value::Null,
                "workspace": item.get("directory").and_then(|value| value.as_str()),
            }))
        })
        .collect();

    json!({ "sessions": sessions, "count": sessions.len() })
}

fn millis_to_rfc3339(millis: f64) -> Option<String> {
    let seconds = (millis / 1000.0) as i64;
    OffsetDateTime::from_unix_timestamp(seconds)
        .ok()
        .and_then(|time| time.format(&Rfc3339).ok())
}

/// Flatten the OpenBot bridge status into the Portal shape.
pub fn openbot_status(raw: &Value, opt_in: bool) -> Value {
    let connected = raw
        .get("ok")
        .and_then(|value| value.as_bool())
        .or_else(|| raw.get("connected").and_then(|value| value.as_bool()))
        .unwrap_or(false);
    let tasks: Vec<Value> = raw
        .get("activeTasks")
        .or_else(|| raw.get("tasks"))
        .and_then(|value| value.as_array())
        .cloned()
        .unwrap_or_default();
    json!({
        "connected": connected,
        "pluginVersion": raw.get("version").and_then(|value| value.as_str()),
        "mode": if connected { "loopback_adapter" } else { "offline" },
        "activeTasks": tasks,
        "detail": raw.get("detail").or_else(|| raw.get("message")),
        "optIn": opt_in,
        "approvalBypassAllowed": false,
        "raw": raw,
    })
}

/// Unsloth artifacts: only metadata the provider actually advertises.
///
/// A model id of the form `owner/repo/artifact.gguf` is reported as its Hugging
/// Face repo plus filename. Anything else is skipped rather than invented.
pub fn unsloth_artifacts(snapshot: &ProviderSnapshot, python_native: bool) -> Value {
    let artifacts: Vec<Value> = snapshot
        .models
        .iter()
        .filter_map(|model| {
            let parts: Vec<&str> = model.id.split('/').collect();
            if parts.len() < 2 || parts[0].is_empty() || parts[1].is_empty() {
                return None;
            }
            let repo_id = format!("{}/{}", parts[0], parts[1]);
            let filename = if parts.len() > 2 {
                parts[2..].join("/")
            } else {
                model.id.clone()
            };
            Some(json!({
                "repoId": repo_id,
                "filename": filename,
                "quantization": model.quantization.clone().unwrap_or_else(|| "Q4_K_M".into()),
                "sizeBytes": model.size_bytes.unwrap_or(0),
                "recommendedVramMb": model.size_bytes.map(|bytes| bytes / (1024 * 1024)).unwrap_or(0),
                "maxContextLength": model.context_length,
                "compatibleRuntimes": ["ollama", "llama_cpp"],
                "nativePythonSupported": python_native,
            }))
        })
        .collect();
    json!({
        "provider": "unsloth",
        "available": snapshot.available,
        "detail": snapshot.detail,
        "artifacts": artifacts,
        "models": snapshot.models,
        "capabilities": snapshot.capabilities,
        "notes": snapshot.notes,
    })
}

pub fn receipt(action: &str, status: &str, operation_id: Option<String>, message: String) -> Value {
    json!({
        "receiptId": uuid::Uuid::new_v4().to_string(),
        "operationId": operation_id,
        "action": action,
        "status": status,
        "timestamp": now_rfc3339(),
        "message": crate::redact::redact(&message),
    })
}

pub fn now_rfc3339() -> String {
    OffsetDateTime::now_utc()
        .format(&Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::providers::{Capabilities, ModelRecord};
    use crate::telemetry::{GpuSample, HostMetrics};

    fn snapshot() -> ProviderSnapshot {
        ProviderSnapshot {
            id: "ollama",
            endpoint: "http://127.0.0.1:11434".into(),
            available: true,
            detail: "ok".into(),
            capabilities: Capabilities {
                list_models: true,
                load: true,
                unload: true,
                pull: true,
                cancel: false,
                native_inference: true,
                gpu_telemetry: false,
                tool_calling: false,
                context_config: false,
                multi_gpu_split: false,
                gguf_source: true,
            },
            models: vec![ModelRecord {
                id: "llama3.1:8b".into(),
                provider: "ollama",
                size_bytes: Some(4 * 1024 * 1024 * 1024),
                quantization: Some("Q4_K_M".into()),
                context_length: Some(8192),
                loaded: true,
                gpu: None,
            }],
            notes: vec![],
            truncated: false,
        }
    }

    #[test]
    fn provider_rows_satisfy_the_portal_parser() {
        let row = provider_row(&snapshot());
        assert_eq!(row["id"], "ollama");
        assert_eq!(row["availability"], "online");
        assert_eq!(row["capabilities"]["load"], true);
        assert_eq!(row["capabilities"]["cancelOperation"], false);
        // Only capabilities the adapters actually evidence are claimed.
        assert_eq!(row["capabilities"]["toolCalling"], false);
        assert_eq!(row["capabilities"]["multiGpuSplit"], false);
        assert_eq!(row["capabilities"]["contextConfig"], false);
        assert_eq!(row["capabilities"]["ggufSource"], true);
        assert_eq!(row["models"][0]["status"], "running");
        assert_eq!(row["models"][0]["sizeBytes"], 4_294_967_296u64);
        assert_eq!(row["models"][0]["contextLength"], 8192);
        assert!(row["downloads"].is_array());
    }

    #[test]
    fn only_real_provider_ids_are_accepted_in_paths() {
        assert_eq!(canonical_provider_id("lm_studio"), Some("lmstudio"));
        assert_eq!(canonical_provider_id("llama_cpp"), Some("llamacpp"));
        assert_eq!(canonical_provider_id("LMStudio"), Some("lmstudio"));
        assert_eq!(canonical_provider_id("vllm"), None);
    }

    #[test]
    fn telemetry_is_root_level_with_portal_names() {
        let snapshot = TelemetrySnapshot {
            available: true,
            detail: "fixture".into(),
            gpus: vec![GpuSample {
                index: 0,
                name: "RTX 3090".into(),
                uuid: None,
                memory_total_mib: 24_576,
                memory_used_mib: 1_024,
                utilization_pct: Some(5),
                temperature_c: Some(40),
                power_w: Some(90.5),
            }],
            host: Some(HostMetrics {
                total_mib: 65_536,
                available_mib: 32_768,
                cpu_load_pct: Some(12),
            }),
            aggregate_total_mib: 24_576,
            aggregate_used_mib: 1_024,
            aggregate_free_mib: 23_552,
        };
        let value = telemetry(&snapshot);
        assert_eq!(value["gpus"][0]["vramTotalMb"], 24_576);
        assert_eq!(value["gpus"][0]["temperatureC"], 40);
        assert_eq!(value["aggregateVramUsedMb"], 1_024);
        assert_eq!(value["ramTotalMb"], 65_536);
        assert_eq!(value["health"], "healthy");
    }

    #[test]
    fn opencode_sessions_are_normalized() {
        let upstream = json!({"data": [{
            "id": "ses_1",
            "title": "Fix tests",
            "model": {"id": "qwen", "providerID": "lmstudio"},
            "time": {"created": 1_700_000_000_000u64, "updated": 1_700_000_100_000u64}
        }]});
        let value = opencode_sessions(&upstream);
        assert_eq!(value["sessions"][0]["id"], "ses_1");
        assert_eq!(value["sessions"][0]["status"], "running");
        assert_eq!(value["sessions"][0]["modelId"], "qwen");
        assert_eq!(value["sessions"][0]["provider"], "lmstudio");
        assert!(value["sessions"][0]["updatedAt"]
            .as_str()
            .unwrap()
            .starts_with("2023-"));
    }

    #[test]
    fn openbot_status_is_flattened_and_never_bypasses_approval() {
        let value = openbot_status(&json!({"ok": true, "local": "connected"}), true);
        assert_eq!(value["connected"], true);
        assert_eq!(value["mode"], "loopback_adapter");
        assert_eq!(value["approvalBypassAllowed"], false);
        assert_eq!(value["optIn"], true);
    }

    #[test]
    fn receipts_always_carry_an_id_and_action() {
        let value = receipt("load:ollama:m", "accepted", None, "loading".into());
        assert!(value["receiptId"].as_str().unwrap().len() >= 32);
        assert_eq!(value["action"], "load:ollama:m");
        assert_eq!(value["status"], "accepted");
        assert!(value["timestamp"].as_str().unwrap().contains('T'));
    }

    #[test]
    fn unsloth_artifacts_are_derived_only_from_hf_style_ids() {
        let mut snapshot = snapshot();
        snapshot.id = "unsloth";
        snapshot.models = vec![ModelRecord {
            id: "unsloth/Llama-3.2-3B-Instruct-GGUF/Llama-3.2-3B-Instruct-Q4_K_M.gguf".into(),
            provider: "unsloth",
            size_bytes: Some(2_000_000_000),
            quantization: Some("Q4_K_M".into()),
            context_length: Some(131_072),
            loaded: false,
            gpu: None,
        }];
        let value = unsloth_artifacts(&snapshot, true);
        assert_eq!(
            value["artifacts"][0]["repoId"],
            "unsloth/Llama-3.2-3B-Instruct-GGUF"
        );
        assert_eq!(
            value["artifacts"][0]["filename"],
            "Llama-3.2-3B-Instruct-Q4_K_M.gguf"
        );
        assert_eq!(value["artifacts"][0]["nativePythonSupported"], true);

        let mut plain = snapshot.clone();
        plain.models[0].id = "qwen3.8:27b".into();
        assert_eq!(unsloth_artifacts(&plain, false)["artifacts"], json!([]));
    }

    #[test]
    fn status_matches_portal_field_names() {
        let snapshot = snapshot();
        let telemetry = TelemetrySnapshot {
            available: false,
            detail: "offline".into(),
            gpus: vec![],
            host: None,
            aggregate_total_mib: 0,
            aggregate_used_mib: 0,
            aggregate_free_mib: 0,
        };
        let value = status(&[snapshot], &telemetry, &[Scope::AgentsRead], 3, &[]);
        assert_eq!(value["protocolVersion"], "1");
        assert_eq!(value["remoteState"], "on");
        assert_eq!(value["scopes"][0], "agents:read");
        assert_eq!(value["activeModelCount"], 1);
        assert_eq!(value["activeAgentSessionCount"], 3);
        assert_eq!(value["keepInferenceAliveOnDisconnect"], true);
    }
}
