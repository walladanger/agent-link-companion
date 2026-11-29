//! Serde round-trips for every hub and tray message, plus the spec's samples.

use agentlink_protocol::ipc::methods;
use agentlink_protocol::*;
use serde::de::DeserializeOwned;
use serde::Serialize;
use serde_json::json;

fn roundtrip<T>(value: &T)
where
    T: Serialize + DeserializeOwned + PartialEq + std::fmt::Debug,
{
    let as_value = serde_json::to_value(value).unwrap();
    let back: T = serde_json::from_value(as_value.clone()).unwrap();
    assert_eq!(value, &back);
    let again = serde_json::to_value(&back).unwrap();
    assert_eq!(as_value, again);
}

fn call_roundtrip(call: TrayCall) {
    let line = call.to_line(&JsonRpcId::Number(1));
    match decode_request(line.trim_end()).unwrap() {
        DecodedLine::Request(IpcRequest::Call { id, call: back }) => {
            assert_eq!(id, JsonRpcId::Number(1));
            assert_eq!(back, call);
        }
        other => panic!("expected call, got {other:?}"),
    }
}

fn event_roundtrip(event: TrayEvent) {
    let line = event.to_line();
    let back = decode_event(line.trim_end()).unwrap();
    assert_eq!(back, event);
}

#[test]
fn health_and_http_bodies_roundtrip() {
    roundtrip(&HealthResponse {
        ok: true,
        hub_version: "0.1.0".into(),
        protocol: PROTOCOL.into(),
    });
    roundtrip(&ErrorBody::new(ErrorCode::Expired, "pairing code expired"));
    assert_eq!(ErrorCode::Expired.http_status(), Some(401));
    assert_eq!(ErrorCode::Forbidden.http_status(), Some(403));
    assert_eq!(ErrorCode::Paused.http_status(), Some(503));
    assert_eq!(ErrorCode::AlreadyRunning.http_status(), None);
    assert_eq!(EXIT_ALREADY_RUNNING, 3);

    roundtrip(&HubInfo {
        id: "hid".into(),
        pc_name: "DESKTOP-TTH7BLV".into(),
        addresses: vec!["https://agentlink.example.com".into()],
        capabilities: HubCapabilities {
            acp: true,
            pty: true,
            opencode_http: true,
            replay: true,
        },
    });
    roundtrip(&AgentList {
        agents: vec![AgentInfo {
            id: "gemini".into(),
            display_name: "Gemini CLI".into(),
            version: Some("1.2.3".into()),
            protocol: AgentProtocol::Acp,
            status: AgentStatus::Ready,
            maturity: AgentMaturity::Stable,
            auth_hints: vec!["oauth".into()],
            path: Some("C:\\gemini.cmd".into()),
        }],
    });
    roundtrip(&ProjectList {
        roots: vec!["D:\\src".into()],
        recent: vec![RecentProject {
            path: "D:\\src\\app".into(),
            last_used: Some("2026-11-29T19:00:00Z".into()),
        }],
    });
    roundtrip(&CreateRuntimeRequest {
        agent_id: "gemini".into(),
        cwd: "D:\\src\\app".into(),
        mode: RuntimeMode::Acp,
    });
    roundtrip(&RuntimeList {
        runtimes: vec![RuntimeInfo {
            id: "rt_8f2c".into(),
            agent_id: "gemini".into(),
            mode: RuntimeMode::Pty,
            state: RuntimeState::AwaitingPermission,
            owner_device: Some("dev_1".into()),
            last_seq: 1042,
            cwd: Some("D:\\src\\app".into()),
        }],
    });
    roundtrip(&StopRuntimeResult {
        id: "rt_8f2c".into(),
        stopped: true,
    });
    roundtrip(&PairRedeemRequest {
        hcode: "hcode-example".into(),
        device: DeviceInfo {
            name: "Warwick's Pixel".into(),
            platform: Some("android".into()),
            app_version: Some("1.0.0".into()),
        },
    });
    roundtrip(&PairRedeemResponse {
        device_id: "dev_1".into(),
        token: "alk_test_SECRET123".into(),
    });
    roundtrip(&DeviceList {
        devices: vec![PairedDevice {
            id: "dev_1".into(),
            name: "Pixel".into(),
            connected: true,
            added_at: Some("2026-11-29T19:00:00Z".into()),
            last_seen: None,
        }],
    });
    roundtrip(&RevokeResult {
        device_id: "dev_1".into(),
        revoked: true,
    });
    roundtrip(&HubEvent::RuntimeState {
        runtime_id: "rt_8f2c".into(),
        state: RuntimeState::Busy,
        last_seq: 10,
    });
    roundtrip(&HubEvent::PermissionWaiting {
        runtime_id: "rt_8f2c".into(),
        request_id: "req_1".into(),
        summary: "Wants to edit src/app.ts".into(),
        options: vec![ApprovalOption {
            id: "allow_once".into(),
            label: "Allow once".into(),
        }],
    });
    roundtrip(&HubEvent::Revocation {
        device_id: "dev_1".into(),
    });
}

#[test]
fn stream_frames_match_the_spec_samples() {
    let samples = [
        json!({"t":"acp","seq":1042,"msg":{"jsonrpc":"2.0","method":"session/update","params":{}}}),
        json!({"t":"state","seq":1043,"state":"awaiting_permission"}),
        json!({"t":"pty","seq":1044,"data":"aGVsbG8="}),
        json!({"t":"exit","seq":1045,"code":0}),
    ];
    for sample in samples {
        let frame: ServerFrame = serde_json::from_value(sample.clone()).unwrap();
        assert_eq!(serde_json::to_value(&frame).unwrap(), sample);
    }

    let client = [
        json!({"t":"acp","msg":{"jsonrpc":"2.0","id":7,"method":"session/prompt","params":{}}}),
        json!({"t":"ack","seq":1045}),
        json!({"t":"auth","token":"example-token"}),
        json!({"t":"ping"}),
    ];
    for sample in client {
        let frame: ClientFrame = serde_json::from_value(sample.clone()).unwrap();
        assert_eq!(serde_json::to_value(&frame).unwrap(), sample);
    }
}

fn summary() -> UiSummary {
    UiSummary {
        header: SummaryHeader {
            pc: "DESKTOP-TTH7BLV".into(),
            overall: OverallState::Attention,
            line: "1 item needs you".into(),
        },
        sections: SectionSummaries {
            reachability: SectionSummary {
                summary: "Tunnel OK · 84 ms".into(),
                badge: None,
            },
            devices: SectionSummary {
                summary: "1 connected · 1 away".into(),
                badge: None,
            },
            agents: SectionSummary {
                summary: "6 ready".into(),
                badge: Some(Badge {
                    count: 1,
                    tone: Tone::Info,
                }),
            },
            sessions: SectionSummary {
                summary: "2 running".into(),
                badge: Some(Badge {
                    count: 1,
                    tone: Tone::Warn,
                }),
            },
            logs: SectionSummary {
                summary: "14:05 check OK".into(),
                badge: None,
            },
        },
        connection: ConnectionSummary {
            remote: RemoteState::On,
            path: Some(ReachabilityPath::Cloudflare),
            hub: HubRunState::Running,
            tunnel: TunnelState::Up,
        },
    }
}

#[test]
fn summary_matches_the_spec_sample() {
    let sample = json!({
        "header": {"pc":"DESKTOP-TTH7BLV","overall":"attention","line":"1 item needs you"},
        "sections": {
            "reachability": {"summary":"Tunnel OK · 84 ms","badge":null},
            "devices": {"summary":"1 connected · 1 away","badge":null},
            "agents": {"summary":"6 ready","badge":{"count":1,"tone":"info"}},
            "sessions": {"summary":"2 running","badge":{"count":1,"tone":"warn"}},
            "logs": {"summary":"14:05 check OK","badge":null}
        },
        "connection": {"remote":"on","path":"cloudflare","hub":"running","tunnel":"up"}
    });
    let parsed: UiSummary = serde_json::from_value(sample.clone()).unwrap();
    assert_eq!(parsed, summary());
    assert_eq!(serde_json::to_value(&parsed).unwrap(), sample);
}

#[test]
fn spec_request_samples_roundtrip() {
    let summary_get = json!({"jsonrpc":"2.0","id":1,"method":"ui.summary.get"});
    match decode_request(&summary_get.to_string()).unwrap() {
        DecodedLine::Request(IpcRequest::Call { call, .. }) => {
            assert_eq!(call, TrayCall::UiSummaryGet);
            assert_eq!(call.to_value(&JsonRpcId::Number(1)), summary_get);
        }
        other => panic!("{other:?}"),
    }

    let action = json!({
        "jsonrpc":"2.0","id":2,"method":"connection.action",
        "params":{"action":"stop_all_sessions"}
    });
    match decode_request(&action.to_string()).unwrap() {
        DecodedLine::Request(IpcRequest::Call { call, .. }) => {
            assert_eq!(
                call,
                TrayCall::ConnectionAction(ConnectionActionParams {
                    action: ConnectionAction::StopAllSessions,
                    minutes: None,
                    confirm_token: None,
                })
            );
            assert_eq!(call.to_value(&JsonRpcId::Number(2)), action);
        }
        other => panic!("{other:?}"),
    }

    let confirmed = json!({
        "jsonrpc":"2.0","id":3,"method":"connection.action",
        "params":{"action":"stop_all_sessions","confirmToken":"ct_9a1f"}
    });
    match decode_request(&confirmed.to_string()).unwrap() {
        DecodedLine::Request(IpcRequest::Call {
            call: TrayCall::ConnectionAction(params),
            ..
        }) => {
            assert_eq!(params.confirm_token.as_deref(), Some("ct_9a1f"));
        }
        other => panic!("{other:?}"),
    }

    let pair = json!({
        "jsonrpc":"2.0","id":4,"method":"pair.start",
        "params":{"includeOpenCode":true,"linkMode":"combined"}
    });
    match decode_request(&pair.to_string()).unwrap() {
        DecodedLine::Request(IpcRequest::Call { call, .. }) => {
            assert_eq!(
                call,
                TrayCall::PairStart(PairStartParams {
                    include_open_code: true,
                    link_mode: LinkMode::Combined,
                    addresses: vec![],
                })
            );
            assert_eq!(call.to_value(&JsonRpcId::Number(4)), pair);
        }
        other => panic!("{other:?}"),
    }

    let confirm = ConnectionActionResult {
        needs_confirm: true,
        impact: Some(ConnectionImpact {
            sessions: 2,
            pending_approvals: 1,
        }),
        confirm_token: Some("ct_9a1f".into()),
        expires_in: Some(30),
    };
    assert_eq!(
        serde_json::to_value(&confirm).unwrap(),
        json!({
            "needsConfirm": true,
            "impact": {"sessions": 2, "pendingApprovals": 1},
            "confirmToken": "ct_9a1f",
            "expiresIn": 30
        })
    );

    let started = PairStartResult {
        pairing_id: "pr_31".into(),
        qr_svg: "<svg></svg>".into(),
        expires_at: "2026-11-29T19:10:00Z".into(),
    };
    assert_eq!(
        serde_json::to_value(&started).unwrap(),
        json!({
            "pairingId": "pr_31",
            "qrSvg": "<svg></svg>",
            "expiresAt": "2026-11-29T19:10:00Z"
        })
    );
}

#[test]
fn every_request_and_event_roundtrips() {
    let calls = vec![
        TrayCall::UiSummaryGet,
        TrayCall::UiSectionGet(SectionGetParams {
            section: SectionId::Sessions,
        }),
        TrayCall::UiSubscribe,
        TrayCall::PairStart(PairStartParams {
            include_open_code: false,
            link_mode: LinkMode::Hub,
            addresses: vec![PairAddressKind::Tunnel, PairAddressKind::Lan],
        }),
        TrayCall::PairCancel,
        TrayCall::PairUndo(DeviceIdParams {
            device_id: "dev_1".into(),
        }),
        TrayCall::ConnectionGet,
        TrayCall::ConnectionAction(ConnectionActionParams {
            action: ConnectionAction::PauseRemote,
            minutes: Some(60),
            confirm_token: None,
        }),
        TrayCall::DevicesRename(DeviceRenameParams {
            device_id: "dev_1".into(),
            name: "Pixel".into(),
        }),
        TrayCall::DevicesRevoke(DeviceIdParams {
            device_id: "dev_1".into(),
        }),
        TrayCall::AgentsInstall(AgentIdParams {
            agent_id: "gemini".into(),
        }),
        TrayCall::AgentsLogin(AgentIdParams {
            agent_id: "gemini".into(),
        }),
        TrayCall::AgentsRescan,
        TrayCall::SessionsApprove(SessionsApproveParams {
            runtime_id: "rt_1".into(),
            request_id: "req_1".into(),
            option_id: "allow_once".into(),
        }),
        TrayCall::SessionsStop(SessionsStopParams {
            runtime_id: "rt_1".into(),
        }),
        TrayCall::ReachabilityCheckNow,
        TrayCall::ReachabilityRepair,
        TrayCall::LogsTail(LogsTailParams { limit: Some(200) }),
        TrayCall::LogsOpenFolder,
        TrayCall::DiagnosticsExport,
        TrayCall::SettingsGet(SettingsGetParams {
            key: Some(settings::UI_POPUP_LAYOUT.into()),
        }),
        TrayCall::SettingsSet(SettingsSetParams {
            key: settings::UI_POPUP_LAYOUT.into(),
            value: json!("A"),
        }),
    ];
    assert_eq!(calls.len(), methods::REQUESTS.len());
    let mut names: Vec<&str> = calls.iter().map(TrayCall::method).collect();
    names.sort_unstable();
    let mut expected = methods::REQUESTS.to_vec();
    expected.sort_unstable();
    assert_eq!(names, expected);
    for call in calls {
        call_roundtrip(call);
    }

    event_roundtrip(TrayEvent::SummaryChanged(summary()));
    event_roundtrip(TrayEvent::BadgeChanged(BadgeChanged {
        section: SectionId::Sessions,
        count: 1,
        tone: Tone::Warn,
    }));
    event_roundtrip(TrayEvent::Attention(Attention {
        id: "att_1".into(),
        section: SectionId::Sessions,
        severity: Tone::Warn,
        kind: "approval".into(),
        ref_id: Some("rt_1".into()),
        since: Some("2026-11-29T19:00:00Z".into()),
    }));
    event_roundtrip(TrayEvent::PairProgress(PairProgress {
        pairing_id: "pr_31".into(),
        stage: PairStage::HubRedeemed,
        device_name: Some("Pixel".into()),
        reason: None,
    }));
    event_roundtrip(TrayEvent::ConnectionProgress(ConnectionProgress {
        action: ConnectionAction::StopAllSessions,
        stage: ProgressStage::Done,
        reason: None,
    }));
    event_roundtrip(TrayEvent::SettingsChanged(SettingsChanged {
        key: settings::UI_POPUP_LAYOUT.into(),
        value: json!("C"),
    }));
}

#[test]
fn section_details_roundtrip() {
    roundtrip(&SectionDetail::Reachability(Box::new(ReachabilityDetail {
        status_line: "Remote via Cloudflare tunnel".into(),
        checked_at: Some("14:05".into()),
        cloudflare: ServiceLeg {
            state: LegState::Ok,
            summary: "OK · 84 ms".into(),
            address: Some("agentlink.example.com".into()),
            latency_ms: Some(84),
        },
        tailscale: ServiceLeg {
            state: LegState::Off,
            summary: "Off".into(),
            address: None,
            latency_ms: None,
        },
        lan: ServiceLeg {
            state: LegState::Off,
            summary: "Off · loopback only".into(),
            address: None,
            latency_ms: None,
        },
        opencode: ServiceLeg {
            state: LegState::Running,
            summary: "Running · :28894".into(),
            address: None,
            latency_ms: None,
        },
    })));
    roundtrip(&SectionDetail::Sessions(SessionsDetail {
        sessions: vec![SessionDetail {
            runtime_id: "rt_1".into(),
            agent_name: "Gemini".into(),
            title: "agent-link".into(),
            device_name: Some("Pixel".into()),
            state: RuntimeState::AwaitingPermission,
            pending_approval: Some(PendingApproval {
                request_id: "req_1".into(),
                summary: "Wants to edit src/app.ts".into(),
                options: vec![
                    ApprovalOption {
                        id: "allow_once".into(),
                        label: "Allow once".into(),
                    },
                    ApprovalOption {
                        id: "deny".into(),
                        label: "Deny".into(),
                    },
                ],
            }),
        }],
    }));
    roundtrip(&SectionDetail::Logs(LogsDetail {
        lines: vec![LogLine {
            time: "14:05".into(),
            level: "info".into(),
            message: "Tunnel check OK".into(),
        }],
    }));
}

#[test]
fn unknown_method_invalid_params_and_settings_rules() {
    match decode_request(r#"{"jsonrpc":"2.0","id":9,"method":"no.such"}"#).unwrap() {
        DecodedLine::Request(IpcRequest::UnknownMethod { method, .. }) => {
            assert_eq!(method, "no.such");
        }
        other => panic!("{other:?}"),
    }
    match decode_request(r#"{"jsonrpc":"2.0","id":9,"method":"ui.section.get","params":{}}"#)
        .unwrap()
    {
        DecodedLine::Request(IpcRequest::InvalidParams { .. }) => {}
        other => panic!("{other:?}"),
    }
    assert!(decode_request("not json").is_err());
    assert!(matches!(
        decode_request(r#"{"jsonrpc":"2.0","method":"ui.summary.get"}"#).unwrap(),
        DecodedLine::IgnoredNotification
    ));

    assert!(validate_setting(settings::UI_POPUP_LAYOUT, &json!("B")).is_ok());
    assert!(validate_setting(settings::UI_POPUP_LAYOUT, &json!("Q")).is_err());
    assert!(validate_setting(settings::UI_POPUP_LAYOUT, &json!("b")).is_err());
    assert!(!setting_restart_required(settings::UI_POPUP_LAYOUT));
    assert!(setting_restart_required(settings::NETWORK_PORT));
    assert_eq!(PopupLayout::DEFAULT, PopupLayout::B);
    assert_eq!(
        validate_setting(settings::NETWORK_PORT, &json!(18765)).unwrap(),
        json!(18765)
    );
    assert!(validate_setting("not.a.setting", &json!(true)).is_err());
    let err = JsonRpcError::not_wired("agentlink-ui-ipc", methods::UI_SUMMARY_GET);
    assert_eq!(err.code, JsonRpcError::NOT_WIRED);
    roundtrip(&err);
}

#[test]
fn route_table_covers_the_spec() {
    assert!(ROUTES.iter().any(|route| {
        route.method == "GET" && route.path == "/v1/health" && route.auth == AuthRequirement::None
    }));
    assert!(
        ROUTES
            .iter()
            .any(|route| route.path == "/v1/pair/redeem"
                && route.auth == AuthRequirement::PairingCode)
    );
    assert!(ROUTES
        .iter()
        .all(|route| { route.path == "/v1/health" || route.auth != AuthRequirement::None }));
    assert!(ROUTES
        .iter()
        .any(|route| route.method == "WS" && route.path == "/v1/events"));
    assert_eq!(DEFAULT_LOCAL_PORT, 18765);
    assert_eq!(DEFAULT_REMOTE_PORT, 18766);
    assert_eq!(CONFIRM_TOKEN_TTL_SECS, 30);
    assert_eq!(WS_AUTH_TIMEOUT_SECS, 5);
}

#[test]
fn connection_snapshot_and_progress_event() {
    roundtrip(&ConnectionSnapshot {
        remote: RemoteState::Paused,
        paused_until: Some("2026-11-29T20:00:00Z".into()),
        path: Some(ReachabilityPath::TailscaleFunnel),
        hub: HubRunState::Running,
        tunnel: TunnelState::Up,
        session_count: 2,
    });
    let progress = TrayEvent::ConnectionProgress(ConnectionProgress {
        action: ConnectionAction::StopAllSessions,
        stage: ProgressStage::Done,
        reason: None,
    });
    assert_eq!(
        progress.to_value(),
        json!({
            "jsonrpc": "2.0",
            "method": "connection.progress",
            "params": {"action": "stop_all_sessions", "stage": "done"}
        })
    );
    let changed = TrayEvent::SettingsChanged(SettingsChanged {
        key: "ui.popup_layout".into(),
        value: json!("D"),
    });
    assert_eq!(changed.to_value()["method"], json!("settings.changed"));
    assert_eq!(changed.to_value()["params"]["value"], json!("D"));
}
