//! 会话守卫插件端到端测试：覆盖清单校验、协议解析与完整 RPC v7 宿主交互

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};

use cpr_session_guard::{
    AUTHOR_MANIFEST_JSON, build_plugin,
    config::GuardConfig,
    guard::{
        ActiveRequestGuard, CODE_SESSION_ACCOUNT_UNAVAILABLE, CODE_SESSION_IDENTITY_REQUIRED,
        CODE_UNREGISTERED_SESSION_HISTORY, SessionGuardService,
    },
    protocol::{derive_host_compatible_affinity_key, parse_request_facts},
};
use gateway_plugin_sdk::{
    CallContext, ErrorCode, Frame, Handshake, Manifest, Message, PROTOCOL_VERSION, PluginFault,
    SendState, Stage,
    call::{
        data::{AccessFacts, AccountAccessFacts, QuotaDetails, QuotaWindowDetails},
        host::{
            self, AffinityLookupRequest, AffinityLookupResult, AuthGetRequest, AuthRuntimeAccount,
            StateGetRequest, StateGetResult, StatePutRequest, StatePutResult, StateRecord,
        },
        middleware::{
            BODY_READ_METHOD, HANDLE_METHOD, MiddlewareBodyFrame, MiddlewareBodyFraming,
            MiddlewareBodyHandle, MiddlewareBodyReadResult, MiddlewareHeader, MiddlewareMount,
            MiddlewareNextRequest, MiddlewareNextResponse, MiddlewareRequestHead,
            MiddlewareResponseHead, MiddlewareTransport, NEXT_METHOD,
        },
        observation::{Event, RequestCompleted, RequestOutcome, RequestTerminal, RequestUsage},
        policy::{
            AccountScheduleCandidate, AccountScheduleDecision, AccountScheduleRequest,
            AccountScheduleRole, RetryAction, RetryDecision, RetryDecisionRequest,
        },
    },
    client::{PluginSession, SessionConfig, read_frame, write_frame},
};
use semver::Version;
use serde_json::{Value, json};
use tokio::io::{AsyncWrite, DuplexStream};

type StateMap = HashMap<(String, String), (Value, u64)>;

/// 模拟宿主的最小 RPC v7 驱动，用于验证插件全链路真实行为
struct MockHost {
    state: Arc<Mutex<StateMap>>,
    affinity: Arc<Mutex<HashMap<(String, String), String>>>,
    accounts: Arc<Mutex<HashMap<String, AuthRuntimeAccount>>>,
    quotas: Arc<Mutex<HashMap<String, QuotaDetails>>>,
    access: Arc<Mutex<HashMap<String, bool>>>,
    request_stage_affinity_lookups: usize,
    scheduling_affinity_lookups: usize,
    next_call_id: u64,
}

impl MockHost {
    fn new() -> Self {
        Self {
            state: Arc::new(Mutex::new(HashMap::new())),
            affinity: Arc::new(Mutex::new(HashMap::new())),
            accounts: Arc::new(Mutex::new(HashMap::new())),
            quotas: Arc::new(Mutex::new(HashMap::new())),
            access: Arc::new(Mutex::new(HashMap::new())),
            request_stage_affinity_lookups: 0,
            scheduling_affinity_lookups: 0,
            next_call_id: 1,
        }
    }

    fn alloc_id(&mut self) -> u64 {
        let id = self.next_call_id;
        self.next_call_id += 2;
        id
    }

    fn seed_account(&self, account_id: &str, enabled: bool, credential_state: &str) {
        self.accounts.lock().unwrap().insert(
            account_id.to_owned(),
            AuthRuntimeAccount {
                account_id: account_id.to_owned(),
                provider_id: "openai".to_owned(),
                credential_revision: 1,
                name: account_id.to_owned(),
                email: None,
                upstream_user_id: None,
                upstream_account_id: None,
                plan_type: Some("plus".to_owned()),
                authentication_kind: "oauth".to_owned(),
                enabled,
                credential_state: credential_state.to_owned(),
                has_refresh_token: true,
                access_token_expires_at_ms: None,
                next_refresh_at_ms: None,
            },
        );
    }

    fn seed_quota_exhausted(&self, account_id: &str, reset_at_ms: i64) {
        self.quotas.lock().unwrap().insert(
            account_id.to_owned(),
            QuotaDetails {
                schema_version: 1,
                account_id: account_id.to_owned(),
                observed_at_ms: Some(1_000),
                limit_reached: true,
                windows: vec![QuotaWindowDetails {
                    key: "five_hour".to_owned(),
                    group: "codex".to_owned(),
                    label: "5h".to_owned(),
                    limit_id: None,
                    limit_name: None,
                    role: None,
                    window_seconds: Some(18_000),
                    used_percent: Some(100.0),
                    reset_at_ms: Some(reset_at_ms),
                    limit_reached: true,
                }],
                credits: None,
            },
        );
    }

    fn seed_affinity(&self, provider: &str, key: &str, account_id: &str) {
        self.affinity
            .lock()
            .unwrap()
            .insert((provider.to_owned(), key.to_owned()), account_id.to_owned());
    }

    async fn handle_common_callback(
        &mut self,
        stream: &mut DuplexStream,
        stage: Stage,
        id: u64,
        method: &str,
        params: Value,
        payload: Vec<u8>,
    ) -> bool {
        match method {
            host::STATE_GET => {
                let req: StateGetRequest = serde_json::from_value(params).unwrap();
                let record = self
                    .state
                    .lock()
                    .unwrap()
                    .get(&(req.namespace, req.key))
                    .map(|(value, version)| StateRecord {
                        value: value.clone(),
                        version: *version,
                        schema_version: 1,
                    });
                let result = serde_json::to_value(StateGetResult { record }).unwrap();
                send_result(stream, id, result, Vec::new()).await;
                true
            }
            host::STATE_PUT => {
                let req: StatePutRequest = serde_json::from_value(params).unwrap();
                let outcome = {
                    let mut store = self.state.lock().unwrap();
                    let key = (req.namespace, req.key);
                    let current_version = store.get(&key).map(|(_, version)| *version);
                    if current_version != req.expected_version {
                        None
                    } else {
                        let next_version = current_version.unwrap_or(0) + 1;
                        store.insert(key, (req.value, next_version));
                        Some(next_version)
                    }
                };
                match outcome {
                    None => {
                        send_error(
                            stream,
                            id,
                            PluginFault::new(ErrorCode::Conflict, "conflict"),
                        )
                        .await;
                    }
                    Some(version) => {
                        let result = serde_json::to_value(StatePutResult { version }).unwrap();
                        send_result(stream, id, result, Vec::new()).await;
                    }
                }
                true
            }
            host::AFFINITY_LOOKUP => {
                // 严格对齐真实 CPR：Stage::Request 阶段 active_request 尚未注册，必须拒绝亲和查询
                if stage == Stage::Request {
                    self.request_stage_affinity_lookups += 1;
                    send_error(
                        stream,
                        id,
                        PluginFault::new(
                            ErrorCode::PermissionDenied,
                            "active request is not registered during Stage::Request",
                        ),
                    )
                    .await;
                    return true;
                }
                if stage == Stage::Scheduling {
                    self.scheduling_affinity_lookups += 1;
                }
                let req: AffinityLookupRequest = serde_json::from_value(params).unwrap();
                let account_id = self
                    .affinity
                    .lock()
                    .unwrap()
                    .get(&(req.provider, req.key))
                    .cloned();
                let result = serde_json::to_value(AffinityLookupResult { account_id }).unwrap();
                send_result(stream, id, result, Vec::new()).await;
                true
            }
            host::AUTH_GET_RUNTIME => {
                let req: AuthGetRequest = serde_json::from_slice(&payload).unwrap();
                let account = self.accounts.lock().unwrap().get(&req.account_id).cloned();
                match account {
                    Some(account) => {
                        let bytes = serde_json::to_vec(&account).unwrap();
                        send_result(stream, id, json!({}), bytes).await;
                    }
                    None => {
                        send_error(stream, id, PluginFault::new(ErrorCode::Rejected, "missing"))
                            .await;
                    }
                }
                true
            }
            "host.data.quota.details" => {
                let req: gateway_plugin_sdk::call::data::QuotaFactsQuery =
                    serde_json::from_slice(&payload).unwrap();
                let quota = self.quotas.lock().unwrap().get(&req.account_id).cloned();
                match quota {
                    Some(quota) => {
                        send_result(stream, id, json!({}), serde_json::to_vec(&quota).unwrap())
                            .await;
                    }
                    None => {
                        send_error(stream, id, PluginFault::new(ErrorCode::Rejected, "missing"))
                            .await;
                    }
                }
                true
            }
            "host.data.access.check" => {
                let req: gateway_plugin_sdk::call::data::AccessQuery =
                    serde_json::from_slice(&payload).unwrap();
                let accounts = req
                    .account_ids
                    .iter()
                    .map(|account_id| AccountAccessFacts {
                        account_id: account_id.clone(),
                        allowed: *self.access.lock().unwrap().get(account_id).unwrap_or(&true),
                    })
                    .collect();
                let facts = AccessFacts {
                    schema_version: 1,
                    client_key_id: req.client_key_id,
                    accounts,
                };
                send_result(stream, id, json!({}), serde_json::to_vec(&facts).unwrap()).await;
                true
            }
            host::LOG => {
                send_result(stream, id, json!({ "recorded": true }), Vec::new()).await;
                true
            }
            _ => false,
        }
    }
}

async fn send_result(
    stream: &mut (impl AsyncWrite + Unpin),
    id: u64,
    result: Value,
    payload: Vec<u8>,
) {
    write_frame(
        stream,
        &Frame {
            message: Message::Result { id, result },
            payload,
        },
    )
    .await
    .unwrap();
}

async fn send_error(stream: &mut (impl AsyncWrite + Unpin), id: u64, fault: PluginFault) {
    write_frame(stream, &Frame::control(Message::Error { id, error: fault }))
        .await
        .unwrap();
}

async fn spawn_plugin_session(config: GuardConfig) -> (DuplexStream, tokio::task::JoinHandle<()>) {
    let (mut host_stream, plugin_stream) = tokio::io::duplex(256 * 1024);
    let manifest = Manifest::from_author_slice(AUTHOR_MANIFEST_JSON).unwrap();
    let handshake = Handshake {
        protocol_version: PROTOCOL_VERSION,
        artifact_sha256: "a".repeat(64),
        plugin_id: "community.session-guard".to_owned(),
        instance_id: "inst-test".to_owned(),
        generation: 1,
        incarnation: "inc-1".to_owned(),
        configuration: serde_json::to_value(config).unwrap(),
        contributes: manifest.contributes,
    };
    let task = tokio::spawn(async move {
        let (reader, writer) = tokio::io::split(plugin_stream);
        let session = PluginSession::accept(reader, writer, SessionConfig::default())
            .await
            .unwrap();
        let cfg = GuardConfig::from_handshake(&session.handshake().configuration).unwrap();
        let plugin = build_plugin(cfg).unwrap();
        if let Err(err) = session.run(plugin).await
            && !matches!(err, gateway_plugin_sdk::client::SessionError::Closed)
        {
            eprintln!("plugin session ended with error: {err:?}");
        }
    });
    write_frame(
        &mut host_stream,
        &Frame::control(Message::Hello { handshake }),
    )
    .await
    .unwrap();
    let ready = read_frame(&mut host_stream).await.unwrap();
    assert!(matches!(ready.message, Message::Ready { .. }));
    (host_stream, task)
}

fn call_context(
    call_id: u64,
    stage: Stage,
    request_id: &str,
    account_id: Option<&str>,
) -> CallContext {
    let timeout_ms = match stage {
        Stage::Routing | Stage::Scheduling | Stage::Retry | Stage::Observation => 2_000,
        _ => 10_000,
    };
    CallContext {
        request: None,
        call_id,
        instance_id: "inst-test".to_owned(),
        generation: 1,
        incarnation: "inc-1".to_owned(),
        stage,
        timeout_ms,
        resource_stream: matches!(stage, Stage::Request | Stage::Attempt),
        resource_scope_id: format!("scope-{call_id}"),
        request_id: Some(request_id.to_owned()),
        attempt_id: (stage == Stage::Attempt).then(|| format!("{request_id}:1")),
        account_id: account_id.map(str::to_owned),
        credential_revision: None,
    }
}

fn default_runtime_settings() -> Value {
    json!({
        "runtime": {
            "account_affinity": "preferred",
            "migrate_session_on_account_loss": true,
            "switch_account_on_queue_failure": true,
            "max_account_rotations": 3
        },
        "fast_mode": null,
        "client_limits": {},
        "timeout_ms": null
    })
}

fn make_request_head(
    request_id: &str,
    operation: &str,
    protocol: &str,
    transport: MiddlewareTransport,
    mount: MiddlewareMount,
    headers: Vec<MiddlewareHeader>,
    account_id: Option<&str>,
) -> MiddlewareRequestHead {
    MiddlewareRequestHead {
        body_omitted: mount == MiddlewareMount::Attempt,
        settings_sources: Value::Null,
        settings: if mount == MiddlewareMount::Request {
            default_runtime_settings()
        } else {
            Value::Null
        },
        request_id: request_id.to_owned(),
        client_key_id: "key-1".to_owned(),
        account_group_ids: vec![],
        mount,
        attempt_index: (mount == MiddlewareMount::Attempt).then_some(1),
        operation: operation.to_owned(),
        protocol: protocol.to_owned(),
        endpoint: match protocol {
            "anthropic" => "/v1/messages".to_owned(),
            "chat_completions" => "/v1/chat/completions".to_owned(),
            _ => "/v1/responses".to_owned(),
        },
        transport,
        provider: Some("openai".to_owned()),
        model: Some("gpt-5.4".to_owned()),
        account_id: account_id.map(str::to_owned),
        headers,
    }
}

fn make_candidate(account_id: &str, available: bool) -> AccountScheduleCandidate {
    AccountScheduleCandidate {
        account_id: account_id.to_owned(),
        session_bound: false,
        role: AccountScheduleRole::Ordinary,
        available,
        weight: 100,
        in_flight: 0,
        maximum_concurrency: 3,
        last_started_at_ms: None,
        quota_reset_at_ms: None,
        quota_remaining_rank: None,
        failure_rate_basis_points: None,
        first_output_latency_ms: None,
    }
}

fn make_bound_candidate(account_id: &str, available: bool) -> AccountScheduleCandidate {
    let mut candidate = make_candidate(account_id, available);
    candidate.session_bound = true;
    candidate.role = AccountScheduleRole::Preferred;
    candidate
}

struct RequestExecutionResult {
    status: u16,
    next_called: bool,
    attempt_called: bool,
    updated_settings: Option<Value>,
    schedule_decision: Option<AccountScheduleDecision>,
    body_frames: Vec<Vec<u8>>,
}

/// 驱动一次完整的 `request -> (scheduler -> attempt) -> response` 宿主往返
#[allow(clippy::too_many_arguments)]
async fn run_request_roundtrip(
    host: &mut MockHost,
    stream: &mut DuplexStream,
    request_id: &str,
    protocol: &str,
    transport: MiddlewareTransport,
    headers: Vec<MiddlewareHeader>,
    body: Value,
    candidates: Vec<AccountScheduleCandidate>,
    pick_if_delegated: &str,
) -> RequestExecutionResult {
    run_operation_roundtrip(
        host,
        stream,
        request_id,
        "generate",
        protocol,
        transport,
        headers,
        body,
        candidates,
        pick_if_delegated,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn run_operation_roundtrip(
    host: &mut MockHost,
    stream: &mut DuplexStream,
    request_id: &str,
    operation: &str,
    protocol: &str,
    transport: MiddlewareTransport,
    headers: Vec<MiddlewareHeader>,
    body: Value,
    candidates: Vec<AccountScheduleCandidate>,
    pick_if_delegated: &str,
) -> RequestExecutionResult {
    let req_call_id = host.alloc_id();
    let head = make_request_head(
        request_id,
        operation,
        protocol,
        transport,
        MiddlewareMount::Request,
        headers.clone(),
        None,
    );
    write_frame(
        stream,
        &Frame {
            message: Message::Call {
                id: req_call_id,
                method: HANDLE_METHOD.to_owned(),
                context: call_context(req_call_id, Stage::Request, request_id, None),
                params: serde_json::to_value(&head).unwrap(),
            },
            payload: serde_json::to_vec(&body).unwrap(),
        },
    )
    .await
    .unwrap();
    write_frame(
        stream,
        &Frame::control(Message::Credit {
            id: req_call_id,
            bytes: 1024 * 1024,
            frames: 16,
        }),
    )
    .await
    .unwrap();

    let mut next_called = false;
    let mut attempt_called = false;
    let mut updated_settings = None;
    let mut schedule_decision = None;
    let mut response_head: Option<MiddlewareResponseHead> = None;
    let mut body_frames = Vec::new();
    let mut downstream_error_sent = false;
    let mut pending_next_callback: Option<u64> = None;
    let mut pending_attempt_call: Option<u64> = None;
    let mut pending_schedule_call: Option<u64> = None;

    loop {
        let frame = read_frame(stream).await.unwrap();
        match frame.message {
            Message::Callback {
                id,
                parent_id,
                method,
                params,
            } => {
                let stage = if parent_id == req_call_id {
                    Stage::Request
                } else if Some(parent_id) == pending_schedule_call {
                    Stage::Scheduling
                } else if Some(parent_id) == pending_attempt_call {
                    Stage::Attempt
                } else {
                    Stage::Observation
                };
                if host
                    .handle_common_callback(
                        stream,
                        stage,
                        id,
                        &method,
                        params.clone(),
                        frame.payload,
                    )
                    .await
                {
                    continue;
                }
                if method == NEXT_METHOD && parent_id == req_call_id {
                    next_called = true;
                    let next_req: MiddlewareNextRequest = serde_json::from_value(params).unwrap();
                    updated_settings = next_req.settings;
                    pending_next_callback = Some(id);
                    if operation != "generate" {
                        // count_tokens 等辅助操作直接返回 200
                        let resp = MiddlewareNextResponse {
                            response: "req-aux-1".to_owned(),
                            metadata: None,
                            protocol: protocol.to_owned(),
                            status: 200,
                            headers: vec![],
                            body: Some(MiddlewareBodyHandle {
                                handle: "req-aux-body-1".to_owned(),
                                framing: MiddlewareBodyFraming::JsonDocument,
                            }),
                        };
                        send_result(stream, id, serde_json::to_value(resp).unwrap(), Vec::new())
                            .await;
                        continue;
                    }
                    if candidates.is_empty() {
                        // 模拟真实宿主候选池为空：跳过 scheduler 与 attempt，直接返回 503 给 request 中间件
                        let framing = if transport == MiddlewareTransport::WebSocket {
                            MiddlewareBodyFraming::JsonDocument
                        } else {
                            MiddlewareBodyFraming::RawBytes
                        };
                        let resp = MiddlewareNextResponse {
                            response: "req-empty-pool".to_owned(),
                            metadata: None,
                            protocol: protocol.to_owned(),
                            status: 503,
                            headers: vec![],
                            body: Some(MiddlewareBodyHandle {
                                handle: "req-empty-pool-body".to_owned(),
                                framing,
                            }),
                        };
                        send_result(stream, id, serde_json::to_value(resp).unwrap(), Vec::new())
                            .await;
                        continue;
                    }
                    // 触发宿主 scheduler 回调
                    let sched_id = host.alloc_id();
                    pending_schedule_call = Some(sched_id);
                    let sched_req = AccountScheduleRequest {
                        request_id: request_id.to_owned(),
                        attempt_index: 1,
                        provider: "openai".to_owned(),
                        model: Some("gpt-5.4".to_owned()),
                        candidates: candidates.clone(),
                    };
                    write_frame(
                        stream,
                        &Frame {
                            message: Message::Call {
                                id: sched_id,
                                method: "policy.schedule_account".to_owned(),
                                context: call_context(
                                    sched_id,
                                    Stage::Scheduling,
                                    request_id,
                                    None,
                                ),
                                params: serde_json::to_value(sched_req).unwrap(),
                            },
                            payload: Vec::new(),
                        },
                    )
                    .await
                    .unwrap();
                } else if method == NEXT_METHOD && Some(parent_id) == pending_attempt_call {
                    // 模拟上游返回 200 成功
                    let resp = MiddlewareNextResponse {
                        response: "att-resp-1".to_owned(),
                        metadata: None,
                        protocol: protocol.to_owned(),
                        status: 200,
                        headers: vec![],
                        body: Some(MiddlewareBodyHandle {
                            handle: "att-body-1".to_owned(),
                            framing: MiddlewareBodyFraming::JsonDocument,
                        }),
                    };
                    send_result(stream, id, serde_json::to_value(resp).unwrap(), Vec::new()).await;
                } else if method == BODY_READ_METHOD {
                    let framing = if transport == MiddlewareTransport::WebSocket {
                        MiddlewareBodyFraming::JsonDocument
                    } else {
                        MiddlewareBodyFraming::RawBytes
                    };
                    if !downstream_error_sent {
                        downstream_error_sent = true;
                        let read_res = MiddlewareBodyReadResult {
                            framing,
                            source_id: 1,
                            eof: false,
                            terminal: true,
                        };
                        send_result(
                            stream,
                            id,
                            serde_json::to_value(read_res).unwrap(),
                            b"{\"error\":{\"code\":\"request_policy_denied\",\"message\":\"denied\"}}"
                                .to_vec(),
                        )
                        .await;
                    } else {
                        let read_res = MiddlewareBodyReadResult {
                            framing,
                            source_id: 0,
                            eof: true,
                            terminal: false,
                        };
                        send_result(
                            stream,
                            id,
                            serde_json::to_value(read_res).unwrap(),
                            Vec::new(),
                        )
                        .await;
                    }
                } else {
                    panic!("unexpected callback: {method}");
                }
            }
            Message::Result { id, result } => {
                if Some(id) == pending_schedule_call {
                    let decision: AccountScheduleDecision = serde_json::from_value(result).unwrap();
                    schedule_decision = Some(decision.clone());
                    let chosen = match &decision {
                        AccountScheduleDecision::Reject => None,
                        AccountScheduleDecision::Pick { account_id } => Some(account_id.clone()),
                        AccountScheduleDecision::Delegate => Some(pick_if_delegated.to_owned()),
                        AccountScheduleDecision::DelegateFiltered {
                            exclude_account_ids,
                        } => candidates
                            .iter()
                            .find(|c| !exclude_account_ids.contains(&c.account_id))
                            .map(|c| c.account_id.clone()),
                    };
                    if let Some(selected_account) = chosen {
                        attempt_called = true;
                        // 触发 attempt 中间件
                        let att_id = host.alloc_id();
                        pending_attempt_call = Some(att_id);
                        let att_head = make_request_head(
                            request_id,
                            operation,
                            protocol,
                            transport,
                            MiddlewareMount::Attempt,
                            headers.clone(),
                            Some(&selected_account),
                        );
                        write_frame(
                            stream,
                            &Frame {
                                message: Message::Call {
                                    id: att_id,
                                    method: HANDLE_METHOD.to_owned(),
                                    context: call_context(
                                        att_id,
                                        Stage::Attempt,
                                        request_id,
                                        Some(&selected_account),
                                    ),
                                    params: serde_json::to_value(&att_head).unwrap(),
                                },
                                payload: Vec::new(),
                            },
                        )
                        .await
                        .unwrap();
                        write_frame(
                            stream,
                            &Frame::control(Message::Credit {
                                id: att_id,
                                bytes: 1024 * 1024,
                                frames: 16,
                            }),
                        )
                        .await
                        .unwrap();
                    } else {
                        // 模拟宿主将 scheduler Reject 包装为 403 MiddlewareResponse 返回给 request 中间件
                        let framing = if transport == MiddlewareTransport::WebSocket {
                            MiddlewareBodyFraming::JsonDocument
                        } else {
                            MiddlewareBodyFraming::RawBytes
                        };
                        let resp = MiddlewareNextResponse {
                            response: "req-err-1".to_owned(),
                            metadata: None,
                            protocol: protocol.to_owned(),
                            status: 403,
                            headers: vec![],
                            body: Some(MiddlewareBodyHandle {
                                handle: "req-err-body-1".to_owned(),
                                framing,
                            }),
                        };
                        send_result(
                            stream,
                            pending_next_callback.unwrap(),
                            serde_json::to_value(resp).unwrap(),
                            Vec::new(),
                        )
                        .await;
                    }
                } else if Some(id) == pending_attempt_call {
                    // attempt 完成后等它的空 End 帧，再给 request 中间件返回 200
                    let end = read_frame(stream).await.unwrap();
                    assert!(matches!(
                        end.message,
                        Message::End { id: end_id, error: None } if end_id == id
                    ));
                    let resp = MiddlewareNextResponse {
                        response: "req-ok-1".to_owned(),
                        metadata: None,
                        protocol: protocol.to_owned(),
                        status: 200,
                        headers: vec![],
                        body: Some(MiddlewareBodyHandle {
                            handle: "req-ok-body-1".to_owned(),
                            framing: MiddlewareBodyFraming::JsonDocument,
                        }),
                    };
                    send_result(
                        stream,
                        pending_next_callback.unwrap(),
                        serde_json::to_value(resp).unwrap(),
                        Vec::new(),
                    )
                    .await;
                } else if id == req_call_id {
                    let head: MiddlewareResponseHead = serde_json::from_value(result).unwrap();
                    response_head = Some(head);
                }
            }
            Message::Stream { id, .. } if id == req_call_id => {
                let decoded = MiddlewareBodyFrame::decode(&frame.payload).unwrap();
                if !decoded.payload.is_empty() {
                    body_frames.push(decoded.payload);
                }
            }
            Message::End { id, error } if id == req_call_id => {
                assert!(error.is_none(), "unexpected stream error: {error:?}");
                break;
            }
            Message::Suspend { .. } => {
                // Suspend 仅表示插件让出执行权，无需回复；待插件发送 Resume 时再回复 Resumed
            }
            Message::Resume { id, epoch } => {
                write_frame(stream, &Frame::control(Message::Resumed { id, epoch }))
                    .await
                    .unwrap();
            }
            Message::CallbackConsumed { .. } => {}
            other => panic!("unexpected message from plugin: {other:?}"),
        }
    }

    let head = response_head.unwrap();
    let status = head.status.unwrap_or(200);
    RequestExecutionResult {
        status,
        next_called,
        attempt_called,
        updated_settings,
        schedule_decision,
        body_frames,
    }
}

#[test]
fn manifest_and_semver_range_are_valid() {
    let manifest = Manifest::from_author_slice(AUTHOR_MANIFEST_JSON).expect("manifest valid");
    manifest.validate().expect("normalized manifest valid");
    assert_eq!(manifest.plugin_id().unwrap(), "community.session-guard");
    assert!(
        manifest
            .engines
            .codex_proxy_rs
            .matches(&Version::parse("3.65.0").unwrap())
    );
    assert!(
        manifest
            .engines
            .codex_proxy_rs
            .matches(&Version::parse("3.68.0").unwrap())
    );
    assert!(
        manifest
            .engines
            .codex_proxy_rs
            .matches(&Version::parse("3.69.0").unwrap())
    );
    assert!(
        manifest
            .engines
            .codex_proxy_rs
            .matches(&Version::parse("3.70.1").unwrap())
    );
    assert!(
        !manifest
            .engines
            .codex_proxy_rs
            .matches(&Version::parse("4.0.0").unwrap())
    );
    build_plugin(GuardConfig::default()).expect("plugin builder succeeds");

    // 校验 3.65.0 宿主（无 migrate_session_on_account_loss / overload_wait_action）不会注入未知字段
    let mut v365 = json!({
        "runtime": {
            "account_affinity": "preferred",
            "switch_account_on_queue_failure": true,
            "max_account_rotations": 3
        }
    });
    cpr_session_guard::guard::tighten_request_settings(&mut v365);
    assert_eq!(v365["runtime"]["account_affinity"], "strict");
    assert_eq!(v365["runtime"]["switch_account_on_queue_failure"], false);
    assert_eq!(v365["runtime"]["max_account_rotations"], 0);
    assert!(
        v365["runtime"]
            .get("migrate_session_on_account_loss")
            .is_none()
    );
    assert!(v365["runtime"].get("overload_wait_action").is_none());

    // 校验 3.68.0+ 宿主同步收紧新增字段
    let mut v368 = json!({
        "runtime": {
            "account_affinity": "preferred",
            "migrate_session_on_account_loss": true,
            "switch_account_on_queue_failure": true,
            "overload_wait_action": "switch_account",
            "max_account_rotations": 3
        }
    });
    cpr_session_guard::guard::tighten_request_settings(&mut v368);
    assert_eq!(v368["runtime"]["migrate_session_on_account_loss"], false);
    assert_eq!(v368["runtime"]["overload_wait_action"], "return_error");
}

#[test]
fn codex_turn_one_with_environment_context_is_not_misclassified_as_history() {
    let body = json!({
        "model": "gpt-5.4",
        "client_metadata": {
            "session_id": "sess-001",
            "thread_id": "sess-001",
            "turn_id": "turn-001"
        },
        "input": [
            { "type": "message", "role": "developer", "content": [{ "type": "input_text", "text": "rules" }] },
            { "type": "message", "role": "user", "content": [{ "type": "input_text", "text": "<environment_context><cwd>/repo</cwd></environment_context>" }] },
            { "type": "message", "role": "user", "content": [{ "type": "input_text", "text": "hello" }] }
        ]
    });
    let facts = parse_request_facts("openai", &[], &serde_json::to_vec(&body).unwrap(), "key-1");
    assert!(facts.identity.is_some());
    assert!(!facts.has_prior_history);
    assert!(facts.prefix_anchors.is_empty());

    // 校验下划线 session_id 与 conversation_id 头在 OpenAI Responses 下均可正确提取身份
    let minimal = json!({
        "model": "gpt-5.4",
        "input": [{ "type": "message", "role": "user", "content": [{ "type": "input_text", "text": "hello" }] }]
    });
    let minimal_bytes = serde_json::to_vec(&minimal).unwrap();
    let underscore_session = parse_request_facts(
        "openai",
        &[MiddlewareHeader {
            name: "session_id".to_owned(),
            value: b"sess-underscore-1".to_vec(),
        }],
        &minimal_bytes,
        "key-1",
    );
    assert_eq!(
        underscore_session.identity.as_ref().map(|i| i.source),
        Some("root-session")
    );
    let conv_header = parse_request_facts(
        "openai",
        &[MiddlewareHeader {
            name: "conversation_id".to_owned(),
            value: b"conv-1".to_vec(),
        }],
        &minimal_bytes,
        "key-1",
    );
    assert_eq!(
        conv_header.identity.as_ref().map(|i| i.source),
        Some("conversation-id")
    );
}

#[tokio::test]
async fn rejects_unidentified_and_unregistered_history_and_allows_first_turn() {
    let (mut stream, task) = spawn_plugin_session(GuardConfig::default()).await;
    let mut host = MockHost::new();

    // 1. 身份不明的请求 -> 拒绝 (400 session_identity_required)
    let anon = run_request_roundtrip(
        &mut host,
        &mut stream,
        "req-anon",
        "openai",
        MiddlewareTransport::HttpSse,
        vec![],
        json!({
            "model": "gpt-5.4",
            "input": [{ "type": "message", "role": "user", "content": [{ "type": "input_text", "text": "hi" }] }]
        }),
        vec![make_candidate("acct-a", true)],
        "acct-a",
    )
    .await;
    assert_eq!(anon.status, 400);
    assert!(!anon.next_called);
    let anon_json: Value = serde_json::from_slice(&anon.body_frames[0]).unwrap();
    assert_eq!(anon_json["error"]["code"], CODE_SESSION_IDENTITY_REQUIRED);

    // 2. 带历史但未登记的会话（WebSocket 传输）-> 经 Scheduling 核查宿主 Redis 未命中后 Reject（零上游调用），改写为 400 WS JSON 帧
    let unreg_ws = run_request_roundtrip(
        &mut host,
        &mut stream,
        "req-unreg-ws",
        "openai",
        MiddlewareTransport::WebSocket,
        vec![],
        json!({
            "model": "gpt-5.4",
            "client_metadata": { "session_id": "sess-unreg" },
            "input": [
                { "type": "message", "role": "user", "content": [{ "type": "input_text", "text": "step 1" }] },
                { "type": "message", "role": "assistant", "content": [{ "type": "output_text", "text": "done 1" }] },
                { "type": "message", "role": "user", "content": [{ "type": "input_text", "text": "step 2" }] }
            ]
        }),
        vec![make_candidate("acct-a", true)],
        "acct-a",
    )
    .await;
    assert_eq!(unreg_ws.status, 400);
    assert!(!unreg_ws.attempt_called);
    assert_eq!(
        unreg_ws.schedule_decision,
        Some(AccountScheduleDecision::Reject)
    );
    let ws_json: Value = serde_json::from_slice(&unreg_ws.body_frames[0]).unwrap();
    assert_eq!(ws_json["type"], "error");
    assert_eq!(ws_json["error"]["code"], CODE_UNREGISTERED_SESSION_HISTORY);

    // 同一未登记会话再次重试仍必须被拦截，绝不能因为首次拦截而误登记放行
    let unreg_ws_retry = run_request_roundtrip(
        &mut host,
        &mut stream,
        "req-unreg-ws-retry",
        "openai",
        MiddlewareTransport::WebSocket,
        vec![],
        json!({
            "model": "gpt-5.4",
            "client_metadata": { "session_id": "sess-unreg" },
            "input": [
                { "type": "message", "role": "user", "content": [{ "type": "input_text", "text": "step 1" }] },
                { "type": "message", "role": "assistant", "content": [{ "type": "output_text", "text": "done 1" }] },
                { "type": "message", "role": "user", "content": [{ "type": "input_text", "text": "step 2" }] }
            ]
        }),
        vec![make_candidate("acct-a", true)],
        "acct-a",
    )
    .await;
    assert_eq!(unreg_ws_retry.status, 400);
    assert!(!unreg_ws_retry.attempt_called);
    assert_eq!(host.request_stage_affinity_lookups, 0);

    // 3. 新会话首轮 -> 放行并自动登记到 acct-a
    let turn1 = run_request_roundtrip(
        &mut host,
        &mut stream,
        "req-turn-1",
        "openai",
        MiddlewareTransport::HttpSse,
        vec![],
        json!({
            "model": "gpt-5.4",
            "client_metadata": {
                "session_id": "sess-root",
                "thread_id": "thread-root",
                "turn_id": "turn-1"
            },
            "input": [
                { "type": "message", "role": "user", "content": [{ "type": "input_text", "text": "start" }] }
            ]
        }),
        vec![make_candidate("acct-a", true), make_candidate("acct-b", true)],
        "acct-a",
    )
    .await;
    assert_eq!(turn1.status, 200);
    assert!(turn1.next_called);
    assert!(turn1.updated_settings.is_none());
    assert_eq!(
        turn1.schedule_decision,
        Some(AccountScheduleDecision::Delegate)
    );

    // 4. 第二轮带历史 -> 命中已登记账号，scheduler 强制过滤掉 acct-b 并收紧单轮宿主设置
    let turn2 = run_request_roundtrip(
        &mut host,
        &mut stream,
        "req-turn-2",
        "openai",
        MiddlewareTransport::HttpSse,
        vec![],
        json!({
            "model": "gpt-5.4",
            "instructions": "system-rules",
            "client_metadata": {
                "session_id": "sess-root",
                "thread_id": "thread-root",
                "turn_id": "turn-2"
            },
            "input": [
                { "type": "message", "role": "user", "content": [{ "type": "input_text", "text": "start" }] },
                { "type": "message", "role": "assistant", "content": [{ "type": "output_text", "text": "reply-unique-1" }] },
                { "type": "message", "role": "user", "content": [{ "type": "input_text", "text": "next" }] }
            ]
        }),
        vec![make_candidate("acct-a", true), make_candidate("acct-b", true)],
        "acct-b",
    )
    .await;
    assert_eq!(turn2.status, 200);
    assert_eq!(
        turn2.schedule_decision,
        Some(AccountScheduleDecision::DelegateFiltered {
            exclude_account_ids: vec!["acct-b".to_owned()],
        })
    );
    let tightened = turn2.updated_settings.expect("runtime settings tightened");
    assert_eq!(tightened["runtime"]["account_affinity"], "strict");
    assert_eq!(
        tightened["runtime"]["migrate_session_on_account_loss"],
        false
    );
    assert_eq!(
        tightened["runtime"]["switch_account_on_queue_failure"],
        false
    );
    assert_eq!(tightened["runtime"]["max_account_rotations"], 0);

    // 5. Codex 分支 Fork（新 session_id + forked_from_thread_id）-> 自动继承 acct-a
    let fork = run_request_roundtrip(
        &mut host,
        &mut stream,
        "req-fork",
        "openai",
        MiddlewareTransport::HttpSse,
        vec![],
        json!({
            "model": "gpt-5.4",
            "client_metadata": {
                "session_id": "sess-fork",
                "thread_id": "thread-fork",
                "forked_from_thread_id": "thread-root"
            },
            "input": [
                { "type": "message", "role": "user", "content": [{ "type": "input_text", "text": "start" }] },
                { "type": "message", "role": "assistant", "content": [{ "type": "output_text", "text": "reply-unique-1" }] },
                { "type": "message", "role": "user", "content": [{ "type": "input_text", "text": "branch question" }] }
            ]
        }),
        vec![make_candidate("acct-a", true), make_candidate("acct-b", true)],
        "acct-b",
    )
    .await;
    assert_eq!(fork.status, 200);
    assert_eq!(
        fork.schedule_decision,
        Some(AccountScheduleDecision::DelegateFiltered {
            exclude_account_ids: vec!["acct-b".to_owned()],
        })
    );

    // 6. 无显式父 ID、甚至无 session_id 的侧边聊天 -> 通过历史前缀指纹继承 acct-a
    let side_chat = run_request_roundtrip(
        &mut host,
        &mut stream,
        "req-side-chat",
        "openai",
        MiddlewareTransport::HttpSse,
        vec![],
        json!({
            "model": "gpt-5.4",
            "instructions": "system-rules",
            "input": [
                { "type": "message", "role": "user", "content": [{ "type": "input_text", "text": "start" }] },
                { "type": "message", "role": "assistant", "content": [{ "type": "output_text", "text": "reply-unique-1" }] },
                { "type": "message", "role": "user", "content": [{ "type": "input_text", "text": "btw quick side question" }] }
            ]
        }),
        vec![make_candidate("acct-a", true), make_candidate("acct-b", true)],
        "acct-b",
    )
    .await;
    assert_eq!(side_chat.status, 200);
    assert_eq!(
        side_chat.schedule_decision,
        Some(AccountScheduleDecision::DelegateFiltered {
            exclude_account_ids: vec!["acct-b".to_owned()],
        })
    );

    // 7. 原账号额度耗尽（已从候选列表移除）-> scheduler Reject，且向客户端展示明确不可用提示
    host.seed_account("acct-a", true, "active");
    host.seed_quota_exhausted(
        "acct-a",
        (cpr_session_guard::state::now_unix_ms() as i64) + 180_000,
    );
    let unavailable = run_request_roundtrip(
        &mut host,
        &mut stream,
        "req-quota-out",
        "openai",
        MiddlewareTransport::HttpSse,
        vec![],
        json!({
            "model": "gpt-5.4",
            "client_metadata": { "session_id": "sess-root" },
            "input": [
                { "type": "message", "role": "user", "content": [{ "type": "input_text", "text": "start" }] },
                { "type": "message", "role": "assistant", "content": [{ "type": "output_text", "text": "reply-unique-1" }] },
                { "type": "message", "role": "user", "content": [{ "type": "input_text", "text": "continue" }] }
            ]
        }),
        vec![make_candidate("acct-b", true)],
        "acct-b",
    )
    .await;
    assert_eq!(unavailable.status, 400);
    assert_eq!(
        unavailable.schedule_decision,
        Some(AccountScheduleDecision::Reject)
    );
    let err_json: Value = serde_json::from_slice(&unavailable.body_frames[0]).unwrap();
    assert_eq!(err_json["error"]["code"], CODE_SESSION_ACCOUNT_UNAVAILABLE);
    assert!(
        err_json["error"]["message"]
            .as_str()
            .unwrap()
            .contains("quota limit")
    );

    drop(stream);
    let _ = task.await;
}

#[tokio::test]
async fn adopts_existing_host_redis_affinity_seamlessly() {
    let (mut stream, task) = spawn_plugin_session(GuardConfig::default()).await;
    let mut host = MockHost::new();

    // 1. 零 RPC 快速路径：宿主在 Stage::Scheduling 直接给出 candidate.session_bound = true
    let fast_adopt = run_request_roundtrip(
        &mut host,
        &mut stream,
        "req-legacy-fast",
        "openai",
        MiddlewareTransport::HttpSse,
        vec![],
        json!({
            "model": "gpt-5.4",
            "client_metadata": { "session_id": "sess-legacy-bound" },
            "input": [
                { "type": "message", "role": "user", "content": [{ "type": "input_text", "text": "old q" }] },
                { "type": "message", "role": "assistant", "content": [{ "type": "output_text", "text": "old a" }] },
                { "type": "message", "role": "user", "content": [{ "type": "input_text", "text": "new q" }] }
            ]
        }),
        vec![
            make_bound_candidate("acct-legacy", true),
            make_candidate("acct-other", true),
        ],
        "acct-other",
    )
    .await;
    assert_eq!(fast_adopt.status, 200);
    assert!(fast_adopt.attempt_called);
    assert_eq!(
        fast_adopt.schedule_decision,
        Some(AccountScheduleDecision::DelegateFiltered {
            exclude_account_ids: vec!["acct-other".to_owned()],
        })
    );
    assert_eq!(host.request_stage_affinity_lookups, 0);
    assert_eq!(host.scheduling_affinity_lookups, 0);

    // 2. 兜底路径：candidate.session_bound 未置位时（如 prompt_cache_key 或跨场景），在 Stage::Scheduling 调用 host.affinity.lookup 收编
    let host_key = derive_host_compatible_affinity_key("root-session", "sess-legacy", "key-1");
    host.seed_affinity("openai", &host_key, "acct-legacy");

    let res = run_request_roundtrip(
        &mut host,
        &mut stream,
        "req-legacy",
        "openai",
        MiddlewareTransport::HttpSse,
        vec![],
        json!({
            "model": "gpt-5.4",
            "client_metadata": { "session_id": "sess-legacy" },
            "input": [
                { "type": "message", "role": "user", "content": [{ "type": "input_text", "text": "distinct legacy q" }] },
                { "type": "message", "role": "assistant", "content": [{ "type": "output_text", "text": "distinct legacy a" }] },
                { "type": "message", "role": "user", "content": [{ "type": "input_text", "text": "distinct follow up" }] }
            ]
        }),
        vec![
            make_candidate("acct-legacy", true),
            make_candidate("acct-other", true),
        ],
        "acct-other",
    )
    .await;

    assert_eq!(res.status, 200);
    assert!(res.attempt_called);
    assert_eq!(
        res.schedule_decision,
        Some(AccountScheduleDecision::DelegateFiltered {
            exclude_account_ids: vec!["acct-other".to_owned()],
        })
    );
    assert_eq!(host.request_stage_affinity_lookups, 0);
    assert_eq!(host.scheduling_affinity_lookups, 1);

    // 3. 分支 Fork 的父线程只存在于宿主 Redis（不在插件状态中）-> 在 Stage::Scheduling 继承父线程原号
    let parent_key = derive_host_compatible_affinity_key("root-session", "redis-parent", "key-1");
    host.seed_affinity("openai", &parent_key, "acct-legacy");
    let redis_fork = run_request_roundtrip(
        &mut host,
        &mut stream,
        "req-redis-fork",
        "openai",
        MiddlewareTransport::HttpSse,
        vec![],
        json!({
            "model": "gpt-5.4",
            "client_metadata": {
                "session_id": "sess-child-of-redis",
                "forked_from_thread_id": "redis-parent"
            },
            "input": [
                { "type": "message", "role": "user", "content": [{ "type": "input_text", "text": "redis parent q" }] },
                { "type": "message", "role": "assistant", "content": [{ "type": "output_text", "text": "redis parent a" }] },
                { "type": "message", "role": "user", "content": [{ "type": "input_text", "text": "fork q" }] }
            ]
        }),
        vec![
            make_candidate("acct-legacy", true),
            make_candidate("acct-other", true),
        ],
        "acct-other",
    )
    .await;
    assert_eq!(redis_fork.status, 200);
    assert!(redis_fork.attempt_called);
    assert_eq!(
        redis_fork.schedule_decision,
        Some(AccountScheduleDecision::DelegateFiltered {
            exclude_account_ids: vec!["acct-other".to_owned()],
        })
    );
    assert_eq!(host.request_stage_affinity_lookups, 0);
    // sess-child-of-redis 自身 miss (1次) + redis-parent 命中 (1次) => 总计 1 + 2 = 3 次
    assert_eq!(host.scheduling_affinity_lookups, 3);

    drop(stream);
    let _ = task.await;
}

#[tokio::test]
async fn anthropic_messages_unregistered_history_and_claude_session_work() {
    let (mut stream, task) = spawn_plugin_session(GuardConfig::default()).await;
    let mut host = MockHost::new();

    // 未登记的 Claude 历史对话 -> 在 Stage::Scheduling 确认无宿主亲和后 Reject（零上游调用），按 Anthropic 错误格式返回 400
    let rejected = run_request_roundtrip(
        &mut host,
        &mut stream,
        "req-claude-unreg",
        "anthropic",
        MiddlewareTransport::HttpSse,
        vec![MiddlewareHeader {
            name: "x-claude-code-session-id".to_owned(),
            value: b"claude-sess-99".to_vec(),
        }],
        json!({
            "model": "claude-sonnet-4-6",
            "messages": [
                { "role": "user", "content": "hi" },
                { "role": "assistant", "content": "hello" },
                { "role": "user", "content": "more" }
            ]
        }),
        vec![make_candidate("acct-a", true)],
        "acct-a",
    )
    .await;
    assert_eq!(rejected.status, 400);
    assert!(!rejected.attempt_called);
    assert_eq!(
        rejected.schedule_decision,
        Some(AccountScheduleDecision::Reject)
    );
    let body: Value = serde_json::from_slice(&rejected.body_frames[0]).unwrap();
    assert_eq!(body["type"], "error");
    assert_eq!(body["error"]["type"], "invalid_request_error");
    assert_eq!(host.request_stage_affinity_lookups, 0);

    drop(stream);
    let _ = task.await;
}

#[test]
fn retry_policy_and_observer_update_warm_state() {
    let service = SessionGuardService::new(GuardConfig::default());
    let key = derive_host_compatible_affinity_key("root-session", "sess-warm", "key-1");
    service.store().seed_session_in_memory(
        &key,
        cpr_session_guard::state::SessionRecord {
            account_id: "acct-a".to_owned(),
            provider: "openai".to_owned(),
            created_at_ms: 100,
            updated_at_ms: 100,
            last_warm_at_ms: None,
            last_cached_ratio_bp: None,
        },
    );
    service.store().remember_request_session("req-obs", &key);
    service.insert_active_for_test(
        "req-obs",
        ActiveRequestGuard {
            client_key_id: "key-1".to_owned(),
            model: Some("gpt-5.4".to_owned()),
            session_key: Some(key.clone()),
            self_thread_id: None,
            self_turn_id: None,
            prefix_anchors: vec![],
            has_prior_history: true,
            pinned_account_id: Some("acct-a".to_owned()),
            pinned_provider: Some("openai".to_owned()),
            inherited_from: None,
            pending_host_affinity_check: false,
            reject_if_unregistered: false,
            pending_parent_root_keys: vec![],
            attempt_dispatched: true,
            rejected_bound_account: None,
            rejected_unregistered_history: false,
        },
    );

    // 锁号会话遇到额度耗尽直接终止重试，瞬态错误委托宿主做同号退避
    let stop = service.decide_retry(&RetryDecisionRequest {
        request_id: "req-obs".to_owned(),
        attempt_index: 1,
        provider: "openai".to_owned(),
        model: Some("gpt-5.4".to_owned()),
        error_kind: "quota_exhausted".to_owned(),
        upstream_status: Some(429),
        send_state: SendState::Sent,
        remaining_routing_attempts: 3,
        remaining_deadline_ms: 10_000,
        allowed_actions: vec![RetryAction::Stop, RetryAction::Retry],
    });
    assert_eq!(stop, RetryDecision::Stop);

    let delegate = service.decide_retry(&RetryDecisionRequest {
        request_id: "req-obs".to_owned(),
        attempt_index: 1,
        provider: "openai".to_owned(),
        model: Some("gpt-5.4".to_owned()),
        error_kind: "upstream_unavailable".to_owned(),
        upstream_status: Some(502),
        send_state: SendState::NotSent,
        remaining_routing_attempts: 3,
        remaining_deadline_ms: 10_000,
        allowed_actions: vec![RetryAction::Stop, RetryAction::Retry],
    });
    assert_eq!(delegate, RetryDecision::Delegate);

    // observer 收到完成事件后刷新热态与缓存命中率
    service.observe_event(&Event::RequestCompleted(Box::new(RequestCompleted {
        event_id: "evt-1".to_owned(),
        request_id: "req-obs".to_owned(),
        config_revision: 1,
        operation: "generate".to_owned(),
        client_key_id: Some("key-1".to_owned()),
        account_id: Some("acct-a".to_owned()),
        upstream_model: Some("gpt-5.4".to_owned()),
        service_tier: None,
        requested_model: Some("gpt-5.4".to_owned()),
        provider: Some("openai".to_owned()),
        completed_at_ms: 99_999,
        terminal: RequestTerminal {
            outcome: RequestOutcome::Succeeded,
            send_state: SendState::Sent,
            attempt_count: 1,
            client_status_code: Some(200),
            error_code: None,
        },
        usage: RequestUsage {
            input_tokens: Some(10_000),
            cached_tokens: Some(9_200),
            ..RequestUsage::default()
        },
    })));

    let updated = service.store().get_session_in_memory(&key).unwrap();
    assert_eq!(updated.last_warm_at_ms, Some(99_999));
    assert_eq!(updated.last_cached_ratio_bp, Some(9_200));
}

#[tokio::test]
async fn toggle_combinations_behave_as_configured() {
    // 1. 禁用分支继承时，Fork 携带历史直接按未登记历史拦截
    let (mut stream, task) = spawn_plugin_session(GuardConfig {
        inherit_branch_and_side_chat: false,
        ..GuardConfig::default()
    })
    .await;
    let mut host = MockHost::new();
    let t1 = run_request_roundtrip(
        &mut host,
        &mut stream,
        "req-t1",
        "openai",
        MiddlewareTransport::HttpSse,
        vec![],
        json!({
            "model": "gpt-5.4",
            "client_metadata": { "session_id": "sess-parent", "thread_id": "thread-parent" },
            "input": [{ "type": "message", "role": "user", "content": [{ "type": "input_text", "text": "hello" }] }]
        }),
        vec![make_candidate("acct-a", true)],
        "acct-a",
    )
    .await;
    assert_eq!(t1.status, 200);

    let fork_blocked = run_request_roundtrip(
        &mut host,
        &mut stream,
        "req-fork-blocked",
        "openai",
        MiddlewareTransport::HttpSse,
        vec![],
        json!({
            "model": "gpt-5.4",
            "client_metadata": {
                "session_id": "sess-child",
                "thread_id": "thread-child",
                "forked_from_thread_id": "thread-parent"
            },
            "input": [
                { "type": "message", "role": "user", "content": [{ "type": "input_text", "text": "hello" }] },
                { "type": "message", "role": "assistant", "content": [{ "type": "output_text", "text": "hi" }] },
                { "type": "message", "role": "user", "content": [{ "type": "input_text", "text": "fork" }] }
            ]
        }),
        vec![make_candidate("acct-a", true)],
        "acct-a",
    )
    .await;
    assert_eq!(fork_blocked.status, 400);
    assert!(!fork_blocked.attempt_called);
    assert_eq!(
        fork_blocked.schedule_decision,
        Some(AccountScheduleDecision::Reject)
    );
    let err: Value = serde_json::from_slice(&fork_blocked.body_frames[0]).unwrap();
    assert_eq!(err["error"]["code"], CODE_UNREGISTERED_SESSION_HISTORY);
    assert_eq!(host.request_stage_affinity_lookups, 0);
    drop(stream);
    let _ = task.await;

    // 2. 关闭 showAccountUnavailableHint 时不暴露账号具体停用/额度细节
    let (mut stream, task) = spawn_plugin_session(GuardConfig {
        show_account_unavailable_hint: false,
        ..GuardConfig::default()
    })
    .await;
    let mut host = MockHost::new();
    let host_key = derive_host_compatible_affinity_key("root-session", "sess-quiet", "key-1");
    host.seed_affinity("openai", &host_key, "acct-disabled");
    host.seed_account("acct-disabled", false, "active");

    let quiet = run_request_roundtrip(
        &mut host,
        &mut stream,
        "req-quiet",
        "openai",
        MiddlewareTransport::HttpSse,
        vec![],
        json!({
            "model": "gpt-5.4",
            "client_metadata": { "session_id": "sess-quiet" },
            "input": [
                { "type": "message", "role": "user", "content": [{ "type": "input_text", "text": "hi" }] },
                { "type": "message", "role": "assistant", "content": [{ "type": "output_text", "text": "ok" }] }
            ]
        }),
        vec![make_candidate("acct-b", true)],
        "acct-b",
    )
    .await;
    assert_eq!(quiet.status, 400);
    let quiet_err: Value = serde_json::from_slice(&quiet.body_frames[0]).unwrap();
    assert_eq!(quiet_err["error"]["code"], CODE_SESSION_ACCOUNT_UNAVAILABLE);
    assert_eq!(
        quiet_err["error"]["message"],
        "The account bound to this session is unavailable."
    );
    drop(stream);
    let _ = task.await;

    // 3. 总开关关闭时完全放行匿名历史请求
    let (mut stream, task) = spawn_plugin_session(GuardConfig {
        enabled: false,
        ..GuardConfig::default()
    })
    .await;
    let mut host = MockHost::new();
    let bypass = run_request_roundtrip(
        &mut host,
        &mut stream,
        "req-bypass",
        "openai",
        MiddlewareTransport::HttpSse,
        vec![],
        json!({
            "model": "gpt-5.4",
            "input": [
                { "type": "message", "role": "user", "content": [{ "type": "input_text", "text": "a" }] },
                { "type": "message", "role": "assistant", "content": [{ "type": "output_text", "text": "b" }] }
            ]
        }),
        vec![make_candidate("acct-a", true)],
        "acct-a",
    )
    .await;
    assert_eq!(bypass.status, 200);
    assert!(bypass.next_called);
    drop(stream);
    let _ = task.await;
}

#[tokio::test]
async fn count_tokens_empty_pool_chat_completions_and_prefix_collision_work() {
    let (mut stream, task) = spawn_plugin_session(GuardConfig::default()).await;
    let mut host = MockHost::new();

    // 1. count_tokens 无会话 ID 也原样放行
    let count = run_operation_roundtrip(
        &mut host,
        &mut stream,
        "req-count",
        "count_tokens",
        "anthropic",
        MiddlewareTransport::HttpSse,
        vec![],
        json!({ "model": "claude-sonnet-4-6", "messages": [{ "role": "user", "content": "hi" }] }),
        vec![],
        "acct-a",
    )
    .await;
    assert_eq!(count.status, 200);
    assert!(count.next_called);

    // 2. Chat Completions 通过 x-session-id 完成首轮登记与次轮锁号
    let cc_headers = vec![MiddlewareHeader {
        name: "x-session-id".to_owned(),
        value: b"chat-sess-1".to_vec(),
    }];
    let cc1 = run_request_roundtrip(
        &mut host,
        &mut stream,
        "req-cc-1",
        "chat_completions",
        MiddlewareTransport::HttpSse,
        cc_headers.clone(),
        json!({
            "model": "gpt-5.4",
            "messages": [{ "role": "user", "content": "hello chat" }]
        }),
        vec![
            make_candidate("acct-a", true),
            make_candidate("acct-b", true),
        ],
        "acct-a",
    )
    .await;
    assert_eq!(cc1.status, 200);

    // 3. 全部候选池为空（宿主跳过 scheduler 且未进 attempt）-> 仍对已锁号会话返回明确 400 不可用提示
    host.seed_account("acct-a", false, "active");
    let cc_empty_pool = run_request_roundtrip(
        &mut host,
        &mut stream,
        "req-cc-empty",
        "chat_completions",
        MiddlewareTransport::HttpSse,
        cc_headers,
        json!({
            "model": "gpt-5.4",
            "messages": [
                { "role": "user", "content": "hello chat" },
                { "role": "assistant", "content": "shared-reply-text" },
                { "role": "user", "content": "follow up" }
            ]
        }),
        vec![],
        "",
    )
    .await;
    assert_eq!(cc_empty_pool.status, 400);
    assert_eq!(cc_empty_pool.schedule_decision, None);
    let empty_err: Value = serde_json::from_slice(&cc_empty_pool.body_frames[0]).unwrap();
    assert_eq!(empty_err["error"]["code"], CODE_SESSION_ACCOUNT_UNAVAILABLE);
    assert!(
        empty_err["error"]["message"]
            .as_str()
            .unwrap()
            .contains("disabled")
    );

    // 4. 两个不同账号写出完全相同的历史前缀指纹 -> 标记 ambiguous，匿名侧边聊天拒绝误继承
    host.seed_account("acct-a", true, "active");
    let shared_history = json!([
        { "type": "message", "role": "user", "content": [{ "type": "input_text", "text": "common-q" }] },
        { "type": "message", "role": "assistant", "content": [{ "type": "output_text", "text": "common-a" }] },
        { "type": "message", "role": "user", "content": [{ "type": "input_text", "text": "next" }] }
    ]);
    let s1_t1 = run_request_roundtrip(
        &mut host,
        &mut stream,
        "req-s1-t1",
        "openai",
        MiddlewareTransport::HttpSse,
        vec![],
        json!({
            "model": "gpt-5.4",
            "client_metadata": { "session_id": "sess-col-a" },
            "input": [{ "type": "message", "role": "user", "content": [{ "type": "input_text", "text": "common-q" }] }]
        }),
        vec![make_candidate("acct-a", true), make_candidate("acct-b", true)],
        "acct-a",
    )
    .await;
    assert_eq!(s1_t1.status, 200);
    let s1_t2 = run_request_roundtrip(
        &mut host,
        &mut stream,
        "req-s1-t2",
        "openai",
        MiddlewareTransport::HttpSse,
        vec![],
        json!({
            "model": "gpt-5.4",
            "client_metadata": { "session_id": "sess-col-a" },
            "input": shared_history.clone()
        }),
        vec![
            make_candidate("acct-a", true),
            make_candidate("acct-b", true),
        ],
        "acct-a",
    )
    .await;
    assert_eq!(s1_t2.status, 200);

    let s2_t1 = run_request_roundtrip(
        &mut host,
        &mut stream,
        "req-s2-t1",
        "openai",
        MiddlewareTransport::HttpSse,
        vec![],
        json!({
            "model": "gpt-5.4",
            "client_metadata": { "session_id": "sess-col-b" },
            "input": [{ "type": "message", "role": "user", "content": [{ "type": "input_text", "text": "common-q" }] }]
        }),
        vec![make_candidate("acct-a", true), make_candidate("acct-b", true)],
        "acct-b",
    )
    .await;
    assert_eq!(s2_t1.status, 200);
    let s2_t2 = run_request_roundtrip(
        &mut host,
        &mut stream,
        "req-s2-t2",
        "openai",
        MiddlewareTransport::HttpSse,
        vec![],
        json!({
            "model": "gpt-5.4",
            "client_metadata": { "session_id": "sess-col-b" },
            "input": shared_history.clone()
        }),
        vec![
            make_candidate("acct-a", true),
            make_candidate("acct-b", true),
        ],
        "acct-b",
    )
    .await;
    assert_eq!(s2_t2.status, 200);

    // 匿名侧边聊天携带冲突前缀 -> 不再盲目继承任意账号，直接拒绝
    let ambiguous_side = run_request_roundtrip(
        &mut host,
        &mut stream,
        "req-ambiguous-side",
        "openai",
        MiddlewareTransport::HttpSse,
        vec![],
        json!({
            "model": "gpt-5.4",
            "input": shared_history
        }),
        vec![
            make_candidate("acct-a", true),
            make_candidate("acct-b", true),
        ],
        "acct-a",
    )
    .await;
    assert_eq!(ambiguous_side.status, 400);
    assert!(!ambiguous_side.next_called);
    let amb_err: Value = serde_json::from_slice(&ambiguous_side.body_frames[0]).unwrap();
    assert_eq!(amb_err["error"]["code"], CODE_SESSION_IDENTITY_REQUIRED);

    drop(stream);
    let _ = task.await;
}
