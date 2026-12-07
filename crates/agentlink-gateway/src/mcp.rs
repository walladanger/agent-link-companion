//! MCP Streamable HTTP endpoint (`POST /v1/mcp`).
//!
//! JSON-RPC 2.0 `initialize`, `tools/list` and `tools/call` only. The tool set
//! is a fixed, scoped allowlist over OpenCode, OpenBot and the local AI
//! providers. There is no shell tool and no unconfined filesystem tool.
//! `tools/list` is filtered per token scope so a read-only device never learns
//! about write tools it cannot call.

use async_trait::async_trait;
use serde_json::{json, Value};

use crate::error::GatewayError;
use crate::scope::{Scope, ScopedPrincipal};

pub const PROTOCOL_VERSION: &str = "2025-06-18";
pub const SERVER_NAME: &str = "agent-link-gateway";

/// Backend operations the MCP surface exposes. Implemented by the v1 router
/// state so MCP and REST share one authorization and one code path.
#[async_trait]
pub trait McpBackend: Send + Sync {
    async fn local_ai_status(&self) -> Result<Value, GatewayError>;
    async fn providers(&self) -> Result<Value, GatewayError>;
    async fn telemetry(&self) -> Result<Value, GatewayError>;
    async fn unsloth_models(&self) -> Result<Value, GatewayError>;
    async fn provider_operation(
        &self,
        provider: &str,
        operation: &str,
        model: &str,
    ) -> Result<Value, GatewayError>;
    async fn opencode_sessions(&self) -> Result<Value, GatewayError>;
    async fn opencode_task(&self, workspace: &str, prompt: &str) -> Result<Value, GatewayError>;
    async fn openbot_status(&self) -> Result<Value, GatewayError>;
    async fn openbot_task(
        &self,
        agent_id: &str,
        text: &str,
        request_id: &str,
    ) -> Result<Value, GatewayError>;
}

#[derive(Debug, Clone, Copy)]
pub struct ToolSpec {
    pub name: &'static str,
    pub description: &'static str,
    pub scope: Scope,
}

pub const TOOLS: [ToolSpec; 11] = [
    ToolSpec {
        name: "local_ai_status",
        description: "Aggregated local AI and host availability.",
        scope: Scope::LocalAiRead,
    },
    ToolSpec {
        name: "local_ai_list_providers",
        description: "Ollama, LM Studio, Unsloth and llama.cpp capabilities and models.",
        scope: Scope::LocalAiRead,
    },
    ToolSpec {
        name: "local_ai_telemetry",
        description: "GPU and host telemetry reported by nvidia-smi and the host probe.",
        scope: Scope::LocalAiRead,
    },
    ToolSpec {
        name: "local_ai_unsloth_models",
        description: "Models advertised by the Unsloth provider.",
        scope: Scope::LocalAiRead,
    },
    ToolSpec {
        name: "local_ai_load_model",
        description: "Load a model into a provider runtime after a VRAM fit check.",
        scope: Scope::LocalAiManage,
    },
    ToolSpec {
        name: "local_ai_unload_model",
        description: "Unload a model from a provider runtime.",
        scope: Scope::LocalAiManage,
    },
    ToolSpec {
        name: "local_ai_pull_model",
        description: "Ask a provider to pull a model; bounded and may take minutes.",
        scope: Scope::LocalAiManage,
    },
    ToolSpec {
        name: "opencode_list_sessions",
        description: "List loopback OpenCode sessions.",
        scope: Scope::AgentsRead,
    },
    ToolSpec {
        name: "opencode_run_task",
        description: "Submit a workspace-confined OpenCode task.",
        scope: Scope::AgentsRun,
    },
    ToolSpec {
        name: "openbot_status",
        description: "OpenBot bridge status; approvals stay local.",
        scope: Scope::AgentsRead,
    },
    ToolSpec {
        name: "openbot_submit_task",
        description: "Submit an opted-in OpenBot task; never answers approvals.",
        scope: Scope::AgentsRun,
    },
];

pub fn tool_spec(name: &str) -> Option<ToolSpec> {
    TOOLS.into_iter().find(|tool| tool.name == name)
}

fn input_schema(spec: &ToolSpec) -> Value {
    match spec.name {
        "local_ai_load_model" | "local_ai_unload_model" => json!({
            "type": "object",
            "properties": {
                "provider": { "type": "string", "enum": ["ollama", "lmstudio", "unsloth", "llamacpp"] },
                "model": { "type": "string" },
                "confirm": { "type": "boolean", "description": "Explicit confirmation for a disruptive operation." }
            },
            "required": ["provider", "model"],
            "additionalProperties": false
        }),
        "local_ai_pull_model" => json!({
            "type": "object",
            "properties": {
                "provider": { "type": "string", "enum": ["ollama", "lmstudio", "unsloth", "llamacpp"] },
                "model": { "type": "string" },
                "confirm": { "type": "boolean" }
            },
            "required": ["provider", "model", "confirm"],
            "additionalProperties": false
        }),
        "opencode_run_task" => json!({
            "type": "object",
            "properties": {
                "workspace": { "type": "string" },
                "prompt": { "type": "string" }
            },
            "required": ["workspace", "prompt"],
            "additionalProperties": false
        }),
        "openbot_submit_task" => json!({
            "type": "object",
            "properties": {
                "agentId": { "type": "string" },
                "text": { "type": "string" },
                "requestId": { "type": "string" }
            },
            "required": ["agentId", "text", "requestId"],
            "additionalProperties": false
        }),
        _ => json!({ "type": "object", "properties": {}, "additionalProperties": false }),
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum McpOutcome {
    /// Notifications and client responses get `202 Accepted` with no body.
    NoContent,
    Json(Value),
}

#[derive(Debug, Clone, PartialEq)]
enum RpcError {
    InvalidRequest,
    MethodNotFound,
    InvalidParams(String),
    Forbidden(String),
}

impl RpcError {
    fn code(&self) -> i64 {
        match self {
            RpcError::InvalidRequest => -32600,
            RpcError::MethodNotFound => -32601,
            RpcError::InvalidParams(_) => -32602,
            RpcError::Forbidden(_) => -32003,
        }
    }

    fn message(&self) -> String {
        match self {
            RpcError::InvalidRequest => "invalid request".into(),
            RpcError::MethodNotFound => "method not found".into(),
            RpcError::InvalidParams(detail) => format!("invalid params: {detail}"),
            RpcError::Forbidden(detail) => format!("forbidden: {detail}"),
        }
    }
}

/// Handle one JSON-RPC message. `Err` carries the HTTP status the caller must
/// use; `Ok(McpOutcome)` is always a 200/202.
pub async fn handle_message(
    backend: &dyn McpBackend,
    principal: &ScopedPrincipal,
    payload: &Value,
) -> Result<McpOutcome, (u16, Value)> {
    if !payload.is_object() {
        return Err((400, error_body(Value::Null, RpcError::InvalidRequest)));
    }
    let id = payload.get("id").cloned();
    let is_notification = id.is_none();
    let method = payload
        .get("method")
        .and_then(|value| value.as_str())
        .unwrap_or("");
    let params = payload.get("params").cloned().unwrap_or(Value::Null);

    if method.is_empty() {
        if is_notification {
            return Ok(McpOutcome::NoContent);
        }
        return Err((
            400,
            error_body(id.unwrap_or(Value::Null), RpcError::InvalidRequest),
        ));
    }

    let result = dispatch(backend, principal, method, &params).await;
    match result {
        Ok(Some(value)) => {
            if is_notification {
                Ok(McpOutcome::NoContent)
            } else {
                Ok(McpOutcome::Json(json!({
                    "jsonrpc": "2.0",
                    "id": id.unwrap_or(Value::Null),
                    "result": value,
                })))
            }
        }
        Ok(None) => Ok(McpOutcome::NoContent),
        Err(error) => {
            let status = match error {
                RpcError::Forbidden(_) => 403,
                RpcError::InvalidRequest | RpcError::InvalidParams(_) => 400,
                RpcError::MethodNotFound => 200,
            };
            Err((status, error_body(id.unwrap_or(Value::Null), error)))
        }
    }
}

fn error_body(id: Value, error: RpcError) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": { "code": error.code(), "message": error.message() },
    })
}

async fn dispatch(
    backend: &dyn McpBackend,
    principal: &ScopedPrincipal,
    method: &str,
    params: &Value,
) -> Result<Option<Value>, RpcError> {
    match method {
        "initialize" => Ok(Some(json!({
            "protocolVersion": PROTOCOL_VERSION,
            "capabilities": { "tools": { "listChanged": false } },
            "serverInfo": { "name": SERVER_NAME, "version": env!("CARGO_PKG_VERSION") },
        }))),
        "notifications/initialized" | "notifications/cancelled" => Ok(None),
        "ping" => Ok(Some(json!({}))),
        "tools/list" => {
            require(principal, Scope::McpInvoke)?;
            let tools: Vec<Value> = TOOLS
                .iter()
                .filter(|tool| principal.has(tool.scope))
                .map(|tool| {
                    json!({
                        "name": tool.name,
                        "description": tool.description,
                        "inputSchema": input_schema(tool),
                    })
                })
                .collect();
            Ok(Some(json!({ "tools": tools })))
        }
        "tools/call" => {
            require(principal, Scope::McpInvoke)?;
            let name = params
                .get("name")
                .and_then(|value| value.as_str())
                .ok_or_else(|| RpcError::InvalidParams("tool name is required".into()))?;
            let arguments = params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            let spec = tool_spec(name)
                .ok_or_else(|| RpcError::InvalidParams(format!("unknown tool {name}")))?;
            require(principal, spec.scope)?;
            match call_tool(backend, spec, &arguments).await {
                Ok(value) => Ok(Some(json!({
                    "content": [{ "type": "text", "text": serde_json::to_string(&value).unwrap_or_else(|_| "{}".into()) }],
                    "isError": false,
                }))),
                Err(GatewayError::Forbidden(detail)) => Err(RpcError::Forbidden(detail)),
                Err(GatewayError::Unsupported(detail)) => Ok(Some(tool_error(detail))),
                Err(error) => Ok(Some(tool_error(error.to_string()))),
            }
        }
        _ => Err(RpcError::MethodNotFound),
    }
}

fn require(principal: &ScopedPrincipal, scope: Scope) -> Result<(), RpcError> {
    principal
        .require(scope)
        .map_err(|_| RpcError::Forbidden(format!("missing required scope {}", scope.as_str())))
}

fn tool_error(message: String) -> Value {
    json!({
        "content": [{ "type": "text", "text": message }],
        "isError": true,
    })
}

fn string_arg(arguments: &Value, key: &str) -> Result<String, GatewayError> {
    arguments
        .get(key)
        .and_then(|value| value.as_str())
        .map(|value| value.to_string())
        .ok_or_else(|| GatewayError::BadRequest(format!("{key} is required")))
}

async fn call_tool(
    backend: &dyn McpBackend,
    spec: ToolSpec,
    arguments: &Value,
) -> Result<Value, GatewayError> {
    match spec.name {
        "local_ai_status" => backend.local_ai_status().await,
        "local_ai_list_providers" => backend.providers().await,
        "local_ai_telemetry" => backend.telemetry().await,
        "local_ai_unsloth_models" => backend.unsloth_models().await,
        "local_ai_load_model" | "local_ai_unload_model" | "local_ai_pull_model" => {
            let provider = string_arg(arguments, "provider")?;
            let model = string_arg(arguments, "model")?;
            let operation = spec.name.trim_start_matches("local_ai_");
            let operation = operation.trim_end_matches("_model");
            backend
                .provider_operation(&provider, operation, &model)
                .await
        }
        "opencode_list_sessions" => backend.opencode_sessions().await,
        "opencode_run_task" => {
            let workspace = string_arg(arguments, "workspace")?;
            let prompt = string_arg(arguments, "prompt")?;
            backend.opencode_task(&workspace, &prompt).await
        }
        "openbot_status" => backend.openbot_status().await,
        "openbot_submit_task" => {
            let agent_id = string_arg(arguments, "agentId")?;
            let text = string_arg(arguments, "text")?;
            let request_id = string_arg(arguments, "requestId")?;
            backend.openbot_task(&agent_id, &text, &request_id).await
        }
        _ => Err(GatewayError::Unsupported(format!(
            "tool {} is not implemented",
            spec.name
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    struct Backend {
        calls: Mutex<Vec<String>>,
    }

    #[async_trait]
    impl McpBackend for Backend {
        async fn local_ai_status(&self) -> Result<Value, GatewayError> {
            self.calls.lock().unwrap().push("status".into());
            Ok(json!({"available": true}))
        }
        async fn providers(&self) -> Result<Value, GatewayError> {
            Ok(json!({"providers": []}))
        }
        async fn telemetry(&self) -> Result<Value, GatewayError> {
            Ok(json!({"available": false}))
        }
        async fn unsloth_models(&self) -> Result<Value, GatewayError> {
            Ok(json!({"models": []}))
        }
        async fn provider_operation(
            &self,
            provider: &str,
            operation: &str,
            model: &str,
        ) -> Result<Value, GatewayError> {
            self.calls
                .lock()
                .unwrap()
                .push(format!("{provider}:{operation}:{model}"));
            Ok(json!({"action": operation}))
        }
        async fn opencode_sessions(&self) -> Result<Value, GatewayError> {
            Ok(json!({"sessions": []}))
        }
        async fn opencode_task(
            &self,
            _workspace: &str,
            _prompt: &str,
        ) -> Result<Value, GatewayError> {
            Err(GatewayError::Forbidden("outside roots".into()))
        }
        async fn openbot_status(&self) -> Result<Value, GatewayError> {
            Ok(json!({"ok": true}))
        }
        async fn openbot_task(
            &self,
            _agent_id: &str,
            _text: &str,
            _request_id: &str,
        ) -> Result<Value, GatewayError> {
            Ok(json!({"taskId": "req-1"}))
        }
    }

    fn principal(scopes: &[Scope]) -> ScopedPrincipal {
        ScopedPrincipal::new("phone", "tok", scopes.to_vec())
    }

    #[tokio::test]
    async fn initialize_reports_tools_capability() {
        let backend = Backend {
            calls: Mutex::new(Vec::new()),
        };
        let outcome = handle_message(
            &backend,
            &principal(&[Scope::McpInvoke]),
            &json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}),
        )
        .await
        .unwrap();
        let McpOutcome::Json(value) = outcome else {
            panic!("expected json");
        };
        assert_eq!(value["result"]["protocolVersion"], PROTOCOL_VERSION);
        assert_eq!(
            value["result"]["capabilities"]["tools"]["listChanged"],
            false
        );
    }

    #[tokio::test]
    async fn tools_list_is_filtered_by_scope() {
        let backend = Backend {
            calls: Mutex::new(Vec::new()),
        };
        let read_only = principal(&[Scope::McpInvoke, Scope::LocalAiRead]);
        let outcome = handle_message(
            &backend,
            &read_only,
            &json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}),
        )
        .await
        .unwrap();
        let McpOutcome::Json(value) = outcome else {
            panic!("expected json");
        };
        let names: Vec<&str> = value["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|tool| tool["name"].as_str().unwrap())
            .collect();
        assert!(names.contains(&"local_ai_status"));
        assert!(!names.contains(&"local_ai_load_model"));
        assert!(!names.contains(&"opencode_run_task"));
    }

    #[tokio::test]
    async fn tool_call_without_scope_is_forbidden() {
        let backend = Backend {
            calls: Mutex::new(Vec::new()),
        };
        let read_only = principal(&[Scope::McpInvoke, Scope::LocalAiRead]);
        let (status, body) = handle_message(
            &backend,
            &read_only,
            &json!({"jsonrpc":"2.0","id":3,"method":"tools/call",
                "params": {"name":"local_ai_pull_model",
                    "arguments": {"provider":"ollama","model":"x","confirm":true}}}),
        )
        .await
        .unwrap_err();
        assert_eq!(status, 403);
        assert_eq!(body["error"]["code"], -32003);
        assert!(backend.calls.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn tool_call_dispatches_to_the_backend() {
        let backend = Backend {
            calls: Mutex::new(Vec::new()),
        };
        let manage = principal(&[Scope::McpInvoke, Scope::LocalAiManage]);
        let outcome = handle_message(
            &backend,
            &manage,
            &json!({"jsonrpc":"2.0","id":4,"method":"tools/call",
                "params": {"name":"local_ai_unload_model",
                    "arguments": {"provider":"ollama","model":"llama3.1:8b"}}}),
        )
        .await
        .unwrap();
        let McpOutcome::Json(value) = outcome else {
            panic!("expected json");
        };
        assert_eq!(value["result"]["isError"], false);
        assert_eq!(
            backend.calls.lock().unwrap().as_slice(),
            ["ollama:unload:llama3.1:8b"]
        );
    }

    #[tokio::test]
    async fn notifications_have_no_body_and_unknown_methods_are_rejected() {
        let backend = Backend {
            calls: Mutex::new(Vec::new()),
        };
        let principal = principal(&[Scope::McpInvoke]);
        let outcome = handle_message(
            &backend,
            &principal,
            &json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
        )
        .await
        .unwrap();
        assert_eq!(outcome, McpOutcome::NoContent);

        let (status, body) = handle_message(
            &backend,
            &principal,
            &json!({"jsonrpc":"2.0","id":9,"method":"resources/list"}),
        )
        .await
        .unwrap_err();
        assert_eq!(status, 200);
        assert_eq!(body["error"]["code"], -32601);
    }
}
