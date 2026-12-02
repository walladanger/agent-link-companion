//! Named-pipe (or Unix-socket) JSON-RPC admin API.
//!
//! `settings.get`, `settings.set`, and `ui.subscribe` are built in.
//! Other methods are registered by the hub as each package lands.
//! `register` replaces a handler with the same method name.

use std::collections::HashMap;
use std::sync::{Arc, RwLock};

use agentlink_protocol::ipc::methods;
use agentlink_protocol::{
    error_line, response_line, IpcRequest, JsonRpcError, JsonRpcId, SettingsChanged,
    SettingsGetAll, SettingsGetOne, SettingsSetParams, SubscribeResult, TrayCall, TrayEvent,
};
use serde_json::Value;
use tokio::sync::broadcast;

use crate::config::ConfigStore;
use crate::error::Error;

pub type MethodFn = Arc<dyn Fn(&AdminApi, &TrayCall) -> Result<Value, JsonRpcError> + Send + Sync>;

struct Inner {
    handlers: RwLock<HashMap<String, MethodFn>>,
    events: broadcast::Sender<String>,
    store: Arc<ConfigStore>,
}

#[derive(Clone)]
pub struct AdminApi {
    inner: Arc<Inner>,
}

impl AdminApi {
    pub fn new(store: Arc<ConfigStore>) -> Arc<Self> {
        let (events, _) = broadcast::channel(64);
        let api = Arc::new(Self {
            inner: Arc::new(Inner {
                handlers: RwLock::new(HashMap::new()),
                events,
                store,
            }),
        });
        register_settings(&api);
        api
    }

    pub fn store(&self) -> &ConfigStore {
        &self.inner.store
    }

    /// Insert or replace the handler for `method`.
    pub fn register(&self, method: &str, handler: MethodFn) {
        self.inner
            .handlers
            .write()
            .unwrap_or_else(|err| err.into_inner())
            .insert(method.to_string(), handler);
    }

    /// Insert `handler` only when `method` has no handler yet.
    pub fn register_if_absent(&self, method: &str, handler: MethodFn) {
        let mut handlers = self
            .inner
            .handlers
            .write()
            .unwrap_or_else(|err| err.into_inner());
        handlers.entry(method.to_string()).or_insert(handler);
    }

    pub fn dispatch(&self, call: &TrayCall) -> Result<Value, JsonRpcError> {
        let method = call.method();
        let handler = self
            .inner
            .handlers
            .read()
            .unwrap_or_else(|err| err.into_inner())
            .get(method)
            .cloned();
        match handler {
            Some(handler) => handler(self, call),
            None => Err(JsonRpcError::method_not_found(method)),
        }
    }

    pub fn emit(&self, event: &TrayEvent) {
        let _ = self.inner.events.send(event.to_line());
    }

    pub(crate) fn subscribe_events(&self) -> broadcast::Receiver<String> {
        self.inner.events.subscribe()
    }
}

fn register_settings(api: &Arc<AdminApi>) {
    api.register(
        methods::SETTINGS_GET,
        Arc::new(|api, call| {
            let TrayCall::SettingsGet(params) = call else {
                return Err(JsonRpcError::invalid_params("expected settings.get"));
            };
            match &params.key {
                None => {
                    let settings = api.store().all_settings();
                    serde_json::to_value(SettingsGetAll { settings })
                        .map_err(|err| JsonRpcError::internal(err.to_string()))
                }
                Some(key) => {
                    let value = api.store().get_setting(key).ok_or_else(|| {
                        JsonRpcError::invalid_params(format!("unknown setting {key}"))
                    })?;
                    serde_json::to_value(SettingsGetOne {
                        key: key.clone(),
                        value,
                    })
                    .map_err(|err| JsonRpcError::internal(err.to_string()))
                }
            }
        }),
    );
    api.register(
        methods::SETTINGS_SET,
        Arc::new(|api, call| {
            let TrayCall::SettingsSet(SettingsSetParams { key, value }) = call else {
                return Err(JsonRpcError::invalid_params("expected settings.set"));
            };
            let result = api
                .store()
                .set_setting(key, value)
                .map_err(|err| match err {
                    Error::Setting(message) => JsonRpcError::invalid_params(message),
                    other => JsonRpcError::internal(other.to_string()),
                })?;
            api.emit(&TrayEvent::SettingsChanged(SettingsChanged {
                key: result.key.clone(),
                value: result.value.clone(),
            }));
            serde_json::to_value(&result).map_err(|err| JsonRpcError::internal(err.to_string()))
        }),
    );
}

pub(crate) fn respond(api: &AdminApi, request: &IpcRequest) -> String {
    match request {
        IpcRequest::Call { id, call } => match api.dispatch(call) {
            Ok(value) => response_line(id, &value),
            Err(err) => error_line(Some(id), &err),
        },
        IpcRequest::UnknownMethod { id, method } => {
            error_line(Some(id), &JsonRpcError::method_not_found(method))
        }
        IpcRequest::InvalidParams { id, message } => {
            error_line(Some(id), &JsonRpcError::invalid_params(message.clone()))
        }
    }
}

pub(crate) fn subscribe_result(id: &JsonRpcId) -> String {
    let value = serde_json::to_value(SubscribeResult { subscribed: true })
        .expect("subscribe result serializes");
    response_line(id, &value)
}
