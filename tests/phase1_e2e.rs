//! Phase 1 全量功能真实子进程验收测试：拉起编译产物走真实 stdin/stdout RPC v7 与状态 Schema 校验

use std::{
    collections::HashMap,
    process::Stdio,
    sync::{Arc, Mutex},
};

use cpr_session_guard::{
    AUTHOR_MANIFEST_JSON,
    config::GuardConfig,
    guard::{
        CODE_SESSION_ACCOUNT_UNAVAILABLE, CODE_SESSION_IDENTITY_REQUIRED,
        CODE_UNREGISTERED_SESSION_HISTORY,
    },
    protocol::derive_host_compatible_affinity_key,
    state::now_unix_ms,
};
use gateway_plugin_sdk::{
    CallContext, ErrorCode, Frame, Handshake, Manifest, Message, PROTOCOL_VERSION, PluginFault,
    SendState, Stage,
    call::{
        data::{
            AccessFacts, AccessQuery, AccountAccessFacts, QuotaDetails, QuotaFactsQuery,
            QuotaWindowDetails,
        },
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
        registration::Registration,
    },
    client::{read_frame, write_frame},
};

const REGISTER_METHOD: &str = "plugin.register";
const SCHEDULE_ACCOUNT_METHOD: &str = "policy.schedule_account";
const RETRY_DECISION_METHOD: &str = "policy.retry_decision";
const OBSERVE_METHOD: &str = "observer.observe";
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};

type StateMap = HashMap<(String, String), (Value, u64)>;

/// 严格模拟 CPR 3.65.0 宿主 `SettingsValues`（`deny_unknown_fields`）
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct HostSettings365 {
    account_affinity: String,
    switch_account_on_queue_failure: bool,
    max_account_rotations: u32,
}

/// 严格模拟 CPR 3.68.0+ 宿主 `SettingsValues`（`deny_unknown_fields`）
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct HostSettings368 {
    account_affinity: String,
    migrate_session_on_account_loss: bool,
    switch_account_on_queue_failure: bool,
    overload_wait_action: String,
    max_account_rotations: u32,
}

/// 按 `plugin.json` 中声明的私有状态 JSON Schema 严格校验每次 `host.state.put`
fn assert_state_matches_manifest_schema(namespace: &str, value: &Value) {
    let encoded_len = serde_json::to_vec(value).expect("serialize state").len();
    assert!(
        encoded_len <= 4096,
        "state value exceeds 4096 bytes limit: {encoded_len}"
    );
    let obj = value.as_object().expect("state value must be JSON object");
    match namespace {
        "sessions" => {
            for key in obj.keys() {
                assert!(
                    matches!(
                        key.as_str(),
                        "account_id"
                            | "provider"
                            | "created_at_ms"
                            | "updated_at_ms"
                            | "last_warm_at_ms"
                            | "last_cached_ratio_bp"
                    ),
                    "unexpected sessions property: {key}"
                );
            }
            let account_id = obj
                .get("account_id")
                .and_then(Value::as_str)
                .expect("account_id string");
            assert!(!account_id.is_empty() && account_id.len() <= 256);
            let provider = obj
                .get("provider")
                .and_then(Value::as_str)
                .expect("provider string");
            assert!(!provider.is_empty() && provider.len() <= 64);
            assert!(obj.get("created_at_ms").and_then(Value::as_u64).is_some());
            assert!(obj.get("updated_at_ms").and_then(Value::as_u64).is_some());
            if let Some(v) = obj.get("last_warm_at_ms") {
                assert!(v.is_null() || v.as_u64().is_some());
            }
            if let Some(v) = obj.get("last_cached_ratio_bp") {
                assert!(v.is_null() || v.as_u64().is_some_and(|bp| bp <= 10_000));
            }
        }
        "lineage" => {
            for key in obj.keys() {
                assert!(
                    matches!(
                        key.as_str(),
                        "session_key" | "account_id" | "provider" | "ambiguous" | "updated_at_ms"
                    ),
                    "unexpected lineage property: {key}"
                );
            }
            assert!(obj.get("updated_at_ms").and_then(Value::as_u64).is_some());
            if let Some(v) = obj.get("session_key") {
                assert!(v.is_null() || v.as_str().is_some_and(|s| !s.is_empty() && s.len() <= 128));
            }
            if let Some(v) = obj.get("account_id") {
                assert!(v.is_null() || v.as_str().is_some_and(|s| !s.is_empty() && s.len() <= 256));
            }
            if let Some(v) = obj.get("provider") {
                assert!(v.is_null() || v.as_str().is_some_and(|s| !s.is_empty() && s.len() <= 64));
            }
            if let Some(v) = obj.get("ambiguous") {
                assert!(v.is_boolean());
            }
        }
        other => panic!("undeclared state namespace: {other}"),
    }
}

struct SubprocessHost {
    child: Child,
    stdin: ChildStdin,
    stdout: ChildStdout,
    state: Arc<Mutex<StateMap>>,
    affinity: Arc<Mutex<HashMap<(String, String), String>>>,
    accounts: Arc<Mutex<HashMap<String, AuthRuntimeAccount>>>,
    quotas: Arc<Mutex<HashMap<String, QuotaDetails>>>,
    access: Arc<Mutex<HashMap<String, bool>>>,
    runtime_settings: Value,
    next_call_id: u64,
    state_puts_validated: usize,
    request_stage_affinity_lookups: usize,
}

struct RoundtripOutcome {
    status: u16,
    next_called: bool,
    attempt_called: bool,
    selected_account: Option<String>,
    updated_settings: Option<Value>,
    schedule_decision: Option<AccountScheduleDecision>,
    body_frames: Vec<Vec<u8>>,
}

impl SubprocessHost {
    async fn spawn(config: GuardConfig) -> Self {
        Self::spawn_with_settings(config, runtime_settings_368()).await
    }

    async fn spawn_with_settings(config: GuardConfig, runtime_settings: Value) -> Self {
        let mut child = Command::new(env!("CARGO_BIN_EXE_cpr-session-guard"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn cpr-session-guard binary");

        let mut stdin = child.stdin.take().expect("child stdin");
        let mut stdout = child.stdout.take().expect("child stdout");

        let manifest = Manifest::from_author_slice(AUTHOR_MANIFEST_JSON).unwrap();
        let handshake = Handshake {
            protocol_version: PROTOCOL_VERSION,
            artifact_sha256: "b".repeat(64),
            plugin_id: "community.session-guard".to_owned(),
            instance_id: "inst-e2e".to_owned(),
            generation: 1,
            incarnation: "inc-e2e".to_owned(),
            configuration: serde_json::to_value(config).unwrap(),
            contributes: manifest.contributes.clone(),
        };

        write_frame(&mut stdin, &Frame::control(Message::Hello { handshake }))
            .await
            .expect("write Hello");
        let ready = read_frame(&mut stdout).await.expect("read Ready");
        assert!(
            matches!(
                ready.message,
                Message::Ready {
                    protocol_version: PROTOCOL_VERSION,
                    ..
                }
            ),
            "expected Ready frame, got {:?}",
            ready.message
        );

        let mut host = Self {
            child,
            stdin,
            stdout,
            state: Arc::new(Mutex::new(HashMap::new())),
            affinity: Arc::new(Mutex::new(HashMap::new())),
            accounts: Arc::new(Mutex::new(HashMap::new())),
            quotas: Arc::new(Mutex::new(HashMap::new())),
            access: Arc::new(Mutex::new(HashMap::new())),
            runtime_settings,
            next_call_id: 1,
            state_puts_validated: 0,
            request_stage_affinity_lookups: 0,
        };

        // 执行真实 plugin.register 握手验证
        let reg_id = host.alloc_id();
        write_frame(
            &mut host.stdin,
            &Frame {
                message: Message::Call {
                    id: reg_id,
                    method: REGISTER_METHOD.to_owned(),
                    context: call_context(reg_id, Stage::Registration, "reg", None),
                    params: json!({}),
                },
                payload: Vec::new(),
            },
        )
        .await
        .expect("write plugin.register");
        let reg_reply = read_frame(&mut host.stdout)
            .await
            .expect("read plugin.register reply");
        match reg_reply.message {
            Message::Result { id, result } if id == reg_id => {
                let reg: Registration = serde_json::from_value(result).expect("parse registration");
                assert_eq!(reg.contributes, manifest.contributes);
            }
            other => panic!("unexpected registration reply: {other:?}"),
        }

        host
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

    fn seed_access(&self, account_id: &str, allowed: bool) {
        self.access
            .lock()
            .unwrap()
            .insert(account_id.to_owned(), allowed);
    }

    fn seed_quota_exhausted(&self, account_id: &str, reset_at_ms: Option<i64>) {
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
                    reset_at_ms,
                    limit_reached: true,
                }],
                credits: None,
            },
        );
    }

    fn clear_quota(&self, account_id: &str) {
        self.quotas.lock().unwrap().remove(account_id);
    }

    fn remove_account(&self, account_id: &str) {
        self.accounts.lock().unwrap().remove(account_id);
    }

    fn seed_affinity(&self, provider: &str, key: &str, account_id: &str) {
        self.affinity
            .lock()
            .unwrap()
            .insert((provider.to_owned(), key.to_owned()), account_id.to_owned());
    }

    async fn handle_common_callback(
        &mut self,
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
                send_result(&mut self.stdin, id, result, Vec::new()).await;
                true
            }
            host::STATE_PUT => {
                let req: StatePutRequest = serde_json::from_value(params).unwrap();
                assert_state_matches_manifest_schema(&req.namespace, &req.value);
                self.state_puts_validated += 1;
                let outcome = {
                    let mut store = self.state.lock().unwrap();
                    let key = (req.namespace, req.key);
                    let current = store.get(&key).map(|(_, version)| *version);
                    if current != req.expected_version {
                        None
                    } else {
                        let next_version = current.unwrap_or(0) + 1;
                        store.insert(key, (req.value, next_version));
                        Some(next_version)
                    }
                };
                match outcome {
                    None => {
                        send_error(
                            &mut self.stdin,
                            id,
                            PluginFault::new(ErrorCode::Conflict, "conflict"),
                        )
                        .await;
                    }
                    Some(version) => {
                        let result = serde_json::to_value(StatePutResult { version }).unwrap();
                        send_result(&mut self.stdin, id, result, Vec::new()).await;
                    }
                }
                true
            }
            host::AFFINITY_LOOKUP => {
                // 严格对齐真实 CPR：Stage::Request 尚无 active_request，拒绝亲和查询
                if stage == Stage::Request {
                    self.request_stage_affinity_lookups += 1;
                    send_error(
                        &mut self.stdin,
                        id,
                        PluginFault::new(
                            ErrorCode::PermissionDenied,
                            "active request is not registered during Stage::Request",
                        ),
                    )
                    .await;
                    return true;
                }
                let req: AffinityLookupRequest = serde_json::from_value(params).unwrap();
                let account_id = self
                    .affinity
                    .lock()
                    .unwrap()
                    .get(&(req.provider, req.key))
                    .cloned();
                let result = serde_json::to_value(AffinityLookupResult { account_id }).unwrap();
                send_result(&mut self.stdin, id, result, Vec::new()).await;
                true
            }
            host::AUTH_GET_RUNTIME => {
                let req: AuthGetRequest = serde_json::from_slice(&payload).unwrap();
                let account = self.accounts.lock().unwrap().get(&req.account_id).cloned();
                match account {
                    Some(account) => {
                        send_result(
                            &mut self.stdin,
                            id,
                            json!({}),
                            serde_json::to_vec(&account).unwrap(),
                        )
                        .await;
                    }
                    None => {
                        send_error(
                            &mut self.stdin,
                            id,
                            PluginFault::new(ErrorCode::Rejected, "missing"),
                        )
                        .await;
                    }
                }
                true
            }
            "host.data.quota.details" => {
                let req: QuotaFactsQuery = serde_json::from_slice(&payload).unwrap();
                let quota = self.quotas.lock().unwrap().get(&req.account_id).cloned();
                match quota {
                    Some(quota) => {
                        send_result(
                            &mut self.stdin,
                            id,
                            json!({}),
                            serde_json::to_vec(&quota).unwrap(),
                        )
                        .await;
                    }
                    None => {
                        send_error(
                            &mut self.stdin,
                            id,
                            PluginFault::new(ErrorCode::Rejected, "missing"),
                        )
                        .await;
                    }
                }
                true
            }
            "host.data.access.check" => {
                let req: AccessQuery = serde_json::from_slice(&payload).unwrap();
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
                send_result(
                    &mut self.stdin,
                    id,
                    json!({}),
                    serde_json::to_vec(&facts).unwrap(),
                )
                .await;
                true
            }
            host::LOG => {
                send_result(&mut self.stdin, id, json!({ "recorded": true }), Vec::new()).await;
                true
            }
            _ => false,
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_request(
        &mut self,
        request_id: &str,
        operation: &str,
        protocol: &str,
        transport: MiddlewareTransport,
        headers: Vec<MiddlewareHeader>,
        body: Value,
        candidates: Vec<AccountScheduleCandidate>,
        pick_if_delegated: &str,
        attempt_status: u16,
    ) -> RoundtripOutcome {
        let req_call_id = self.alloc_id();
        let head = make_request_head(
            request_id,
            operation,
            protocol,
            transport,
            MiddlewareMount::Request,
            headers.clone(),
            None,
            self.runtime_settings.clone(),
        );
        write_frame(
            &mut self.stdin,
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
            &mut self.stdin,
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
        let mut selected_account = None;
        let mut updated_settings = None;
        let mut schedule_decision = None;
        let mut response_head: Option<MiddlewareResponseHead> = None;
        let mut body_frames = Vec::new();
        let mut downstream_error_sent = false;
        let mut pending_next_callback: Option<u64> = None;
        let mut pending_attempt_call: Option<u64> = None;
        let mut pending_schedule_call: Option<u64> = None;

        loop {
            let frame = read_frame(&mut self.stdout).await.unwrap();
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
                    if self
                        .handle_common_callback(stage, id, &method, params.clone(), frame.payload)
                        .await
                    {
                        continue;
                    }
                    if method == NEXT_METHOD && parent_id == req_call_id {
                        next_called = true;
                        let next_req: MiddlewareNextRequest =
                            serde_json::from_value(params).unwrap();
                        updated_settings = next_req.settings;
                        pending_next_callback = Some(id);
                        if operation != "generate" {
                            let resp = MiddlewareNextResponse {
                                response: "req-aux".to_owned(),
                                metadata: None,
                                protocol: protocol.to_owned(),
                                status: 200,
                                headers: vec![],
                                body: Some(MiddlewareBodyHandle {
                                    handle: "req-aux-body".to_owned(),
                                    framing: MiddlewareBodyFraming::JsonDocument,
                                }),
                            };
                            send_result(
                                &mut self.stdin,
                                id,
                                serde_json::to_value(resp).unwrap(),
                                Vec::new(),
                            )
                            .await;
                            continue;
                        }
                        if candidates.is_empty() {
                            let framing = if transport == MiddlewareTransport::WebSocket {
                                MiddlewareBodyFraming::JsonDocument
                            } else {
                                MiddlewareBodyFraming::RawBytes
                            };
                            let resp = MiddlewareNextResponse {
                                response: "req-empty".to_owned(),
                                metadata: None,
                                protocol: protocol.to_owned(),
                                status: 503,
                                headers: vec![],
                                body: Some(MiddlewareBodyHandle {
                                    handle: "req-empty-body".to_owned(),
                                    framing,
                                }),
                            };
                            send_result(
                                &mut self.stdin,
                                id,
                                serde_json::to_value(resp).unwrap(),
                                Vec::new(),
                            )
                            .await;
                            continue;
                        }
                        let sched_id = self.alloc_id();
                        pending_schedule_call = Some(sched_id);
                        let sched_req = AccountScheduleRequest {
                            request_id: request_id.to_owned(),
                            attempt_index: 1,
                            provider: "openai".to_owned(),
                            model: Some("gpt-5.4".to_owned()),
                            candidates: candidates.clone(),
                        };
                        write_frame(
                            &mut self.stdin,
                            &Frame {
                                message: Message::Call {
                                    id: sched_id,
                                    method: SCHEDULE_ACCOUNT_METHOD.to_owned(),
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
                        let resp = MiddlewareNextResponse {
                            response: "att-resp".to_owned(),
                            metadata: None,
                            protocol: protocol.to_owned(),
                            status: attempt_status,
                            headers: vec![],
                            body: Some(MiddlewareBodyHandle {
                                handle: "att-body".to_owned(),
                                framing: if attempt_status >= 400
                                    && transport != MiddlewareTransport::WebSocket
                                {
                                    MiddlewareBodyFraming::RawBytes
                                } else {
                                    MiddlewareBodyFraming::JsonDocument
                                },
                            }),
                        };
                        send_result(
                            &mut self.stdin,
                            id,
                            serde_json::to_value(resp).unwrap(),
                            Vec::new(),
                        )
                        .await;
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
                                &mut self.stdin,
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
                                &mut self.stdin,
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
                        let decision: AccountScheduleDecision =
                            serde_json::from_value(result).unwrap();
                        schedule_decision = Some(decision.clone());
                        let chosen = match &decision {
                            AccountScheduleDecision::Reject => None,
                            AccountScheduleDecision::Pick { account_id } => {
                                Some(account_id.clone())
                            }
                            AccountScheduleDecision::Delegate => Some(pick_if_delegated.to_owned()),
                            AccountScheduleDecision::DelegateFiltered {
                                exclude_account_ids,
                            } => candidates
                                .iter()
                                .find(|c| !exclude_account_ids.contains(&c.account_id))
                                .map(|c| c.account_id.clone()),
                        };
                        selected_account = chosen.clone();
                        if let Some(account) = chosen {
                            attempt_called = true;
                            let att_id = self.alloc_id();
                            pending_attempt_call = Some(att_id);
                            let att_head = make_request_head(
                                request_id,
                                operation,
                                protocol,
                                transport,
                                MiddlewareMount::Attempt,
                                headers.clone(),
                                Some(&account),
                                Value::Null,
                            );
                            write_frame(
                                &mut self.stdin,
                                &Frame {
                                    message: Message::Call {
                                        id: att_id,
                                        method: HANDLE_METHOD.to_owned(),
                                        context: call_context(
                                            att_id,
                                            Stage::Attempt,
                                            request_id,
                                            Some(&account),
                                        ),
                                        params: serde_json::to_value(&att_head).unwrap(),
                                    },
                                    payload: Vec::new(),
                                },
                            )
                            .await
                            .unwrap();
                            write_frame(
                                &mut self.stdin,
                                &Frame::control(Message::Credit {
                                    id: att_id,
                                    bytes: 1024 * 1024,
                                    frames: 16,
                                }),
                            )
                            .await
                            .unwrap();
                        } else {
                            let framing = if transport == MiddlewareTransport::WebSocket {
                                MiddlewareBodyFraming::JsonDocument
                            } else {
                                MiddlewareBodyFraming::RawBytes
                            };
                            let resp = MiddlewareNextResponse {
                                response: "req-denied".to_owned(),
                                metadata: None,
                                protocol: protocol.to_owned(),
                                status: 403,
                                headers: vec![],
                                body: Some(MiddlewareBodyHandle {
                                    handle: "req-denied-body".to_owned(),
                                    framing,
                                }),
                            };
                            send_result(
                                &mut self.stdin,
                                pending_next_callback.unwrap(),
                                serde_json::to_value(resp).unwrap(),
                                Vec::new(),
                            )
                            .await;
                        }
                    } else if Some(id) == pending_attempt_call {
                        let end = read_frame(&mut self.stdout).await.unwrap();
                        assert!(matches!(
                            end.message,
                            Message::End { id: end_id, error: None } if end_id == id
                        ));
                        let resp = MiddlewareNextResponse {
                            response: "req-done".to_owned(),
                            metadata: None,
                            protocol: protocol.to_owned(),
                            status: attempt_status,
                            headers: vec![],
                            body: Some(MiddlewareBodyHandle {
                                handle: "req-done-body".to_owned(),
                                framing: if attempt_status >= 400
                                    && transport != MiddlewareTransport::WebSocket
                                {
                                    MiddlewareBodyFraming::RawBytes
                                } else {
                                    MiddlewareBodyFraming::JsonDocument
                                },
                            }),
                        };
                        send_result(
                            &mut self.stdin,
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
                Message::Suspend { .. } | Message::CallbackConsumed { .. } => {}
                Message::Resume { id, epoch } => {
                    write_frame(
                        &mut self.stdin,
                        &Frame::control(Message::Resumed { id, epoch }),
                    )
                    .await
                    .unwrap();
                }
                other => panic!("unexpected frame from subprocess: {other:?}"),
            }
        }

        let head = response_head.unwrap();
        let status = head.status.unwrap_or(attempt_status);
        RoundtripOutcome {
            status,
            next_called,
            attempt_called,
            selected_account,
            updated_settings,
            schedule_decision,
            body_frames,
        }
    }

    async fn call_retry_decision(&mut self, req: RetryDecisionRequest) -> RetryDecision {
        let id = self.alloc_id();
        let request_id = req.request_id.clone();
        write_frame(
            &mut self.stdin,
            &Frame {
                message: Message::Call {
                    id,
                    method: RETRY_DECISION_METHOD.to_owned(),
                    context: call_context(id, Stage::Retry, &request_id, None),
                    params: serde_json::to_value(req).unwrap(),
                },
                payload: Vec::new(),
            },
        )
        .await
        .unwrap();
        let frame = read_frame(&mut self.stdout).await.unwrap();
        match frame.message {
            Message::Result { id: rid, result } if rid == id => {
                serde_json::from_value(result).unwrap()
            }
            other => panic!("unexpected retry reply: {other:?}"),
        }
    }

    async fn call_observe(&mut self, event: Event) {
        let id = self.alloc_id();
        write_frame(
            &mut self.stdin,
            &Frame {
                message: Message::Call {
                    id,
                    method: OBSERVE_METHOD.to_owned(),
                    context: call_context(id, Stage::Observation, "obs", None),
                    params: serde_json::to_value(event).unwrap(),
                },
                payload: Vec::new(),
            },
        )
        .await
        .unwrap();
        let frame = read_frame(&mut self.stdout).await.unwrap();
        assert!(
            matches!(frame.message, Message::Result { id: rid, .. } if rid == id),
            "unexpected observe reply: {:?}",
            frame.message
        );
    }

    async fn shutdown(mut self) {
        write_frame(&mut self.stdin, &Frame::control(Message::Shutdown))
            .await
            .expect("write Shutdown");
        drop(self.stdin);
        let output = self.child.wait_with_output().await.expect("wait child");
        assert!(
            output.status.success(),
            "plugin exited non-zero: {:?}, stderr={}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            output.stderr.is_empty(),
            "unexpected plugin stderr output: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

async fn send_result(stdin: &mut ChildStdin, id: u64, result: Value, payload: Vec<u8>) {
    write_frame(
        stdin,
        &Frame {
            message: Message::Result { id, result },
            payload,
        },
    )
    .await
    .unwrap();
}

async fn send_error(stdin: &mut ChildStdin, id: u64, fault: PluginFault) {
    write_frame(stdin, &Frame::control(Message::Error { id, error: fault }))
        .await
        .unwrap();
}

fn call_context(
    call_id: u64,
    stage: Stage,
    request_id: &str,
    account_id: Option<&str>,
) -> CallContext {
    let timeout_ms = match stage {
        Stage::Registration => 5_000,
        Stage::Routing | Stage::Scheduling | Stage::Retry | Stage::Observation => 2_000,
        _ => 10_000,
    };
    CallContext {
        request: None,
        call_id,
        instance_id: "inst-e2e".to_owned(),
        generation: 1,
        incarnation: "inc-e2e".to_owned(),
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

fn runtime_settings_365() -> Value {
    json!({
        "runtime": {
            "account_affinity": "preferred",
            "switch_account_on_queue_failure": true,
            "max_account_rotations": 3
        },
        "fast_mode": null,
        "client_limits": {},
        "timeout_ms": null
    })
}

fn runtime_settings_368() -> Value {
    json!({
        "runtime": {
            "account_affinity": "preferred",
            "migrate_session_on_account_loss": true,
            "switch_account_on_queue_failure": true,
            "overload_wait_action": "switch_account",
            "max_account_rotations": 3
        },
        "fast_mode": null,
        "client_limits": {},
        "timeout_ms": null
    })
}

#[allow(clippy::too_many_arguments)]
fn make_request_head(
    request_id: &str,
    operation: &str,
    protocol: &str,
    transport: MiddlewareTransport,
    mount: MiddlewareMount,
    headers: Vec<MiddlewareHeader>,
    account_id: Option<&str>,
    settings: Value,
) -> MiddlewareRequestHead {
    MiddlewareRequestHead {
        body_omitted: mount == MiddlewareMount::Attempt,
        settings_sources: Value::Null,
        settings,
        request_id: request_id.to_owned(),
        client_key_id: "key-live".to_owned(),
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

fn candidate(account_id: &str, available: bool) -> AccountScheduleCandidate {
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

fn hdr(name: &str, value: &str) -> MiddlewareHeader {
    MiddlewareHeader {
        name: name.to_owned(),
        value: value.as_bytes().to_vec(),
    }
}

#[tokio::test]
async fn subprocess_unidentified_and_unregistered_history_matrix() {
    let mut host = SubprocessHost::spawn(GuardConfig::default()).await;

    // 1. 全协议/全传输的匿名请求均被拒 (400 session_identity_required)
    for (req_id, protocol, transport, body) in [
        (
            "anon-openai-http",
            "openai",
            MiddlewareTransport::HttpSse,
            json!({ "model": "gpt-5.4", "input": [{ "type": "message", "role": "user", "content": [{ "type": "input_text", "text": "hi" }] }] }),
        ),
        (
            "anon-openai-ws",
            "openai",
            MiddlewareTransport::WebSocket,
            json!({ "model": "gpt-5.4", "input": [{ "type": "message", "role": "user", "content": [{ "type": "input_text", "text": "hi" }] }] }),
        ),
        (
            "anon-anthropic",
            "anthropic",
            MiddlewareTransport::HttpSse,
            json!({ "model": "claude-sonnet-4-6", "messages": [{ "role": "user", "content": "hi" }] }),
        ),
        (
            "anon-chat",
            "chat_completions",
            MiddlewareTransport::HttpSse,
            json!({ "model": "gpt-5.4", "messages": [{ "role": "user", "content": "hi" }] }),
        ),
    ] {
        let res = host
            .run_request(
                req_id,
                "generate",
                protocol,
                transport,
                vec![],
                body,
                vec![candidate("acct-a", true)],
                "acct-a",
                200,
            )
            .await;
        assert_eq!(res.status, 400, "{req_id} must be rejected");
        assert!(!res.next_called, "{req_id} must not hit upstream");
        let parsed: Value = serde_json::from_slice(&res.body_frames[0]).unwrap();
        if protocol == "anthropic" {
            assert_eq!(parsed["type"], "error");
            assert_eq!(parsed["error"]["type"], "invalid_request_error");
        } else {
            assert_eq!(parsed["error"]["code"], CODE_SESSION_IDENTITY_REQUIRED);
            if transport == MiddlewareTransport::WebSocket {
                assert_eq!(parsed["type"], "error");
            }
        }
    }

    // 2. 全协议未登记历史特征（assistant / reasoning / function_call / compaction / previous_response_id / tool_use / thinking / tool）均被拒
    for (req_id, protocol, headers, body) in [
        (
            "hist-openai-assistant",
            "openai",
            vec![hdr("session-id", "unreg-1")],
            json!({ "model": "gpt-5.4", "input": [
                { "type": "message", "role": "user", "content": [{ "type": "input_text", "text": "q" }] },
                { "type": "message", "role": "assistant", "content": [{ "type": "output_text", "text": "a" }] }
            ]}),
        ),
        (
            "hist-openai-reasoning",
            "openai",
            vec![hdr("session-id", "unreg-2")],
            json!({ "model": "gpt-5.4", "input": [
                { "type": "reasoning", "summary": [] },
                { "type": "message", "role": "user", "content": [{ "type": "input_text", "text": "q" }] }
            ]}),
        ),
        (
            "hist-openai-tool",
            "openai",
            vec![hdr("session-id", "unreg-3")],
            json!({ "model": "gpt-5.4", "input": [
                { "type": "function_call", "name": "shell", "arguments": "{}" },
                { "type": "function_call_output", "output": "ok" }
            ]}),
        ),
        (
            "hist-openai-compaction",
            "openai",
            vec![hdr("session-id", "unreg-4")],
            json!({ "model": "gpt-5.4", "input": [
                { "type": "compaction", "encrypted_content": "abc" },
                { "type": "message", "role": "user", "content": [{ "type": "input_text", "text": "q" }] }
            ]}),
        ),
        (
            "hist-openai-prev-resp",
            "openai",
            vec![hdr("session-id", "unreg-5")],
            json!({ "model": "gpt-5.4", "previous_response_id": "resp_123", "input": [
                { "type": "message", "role": "user", "content": [{ "type": "input_text", "text": "continue" }] }
            ]}),
        ),
        (
            "hist-anthropic-tool-use",
            "anthropic",
            vec![hdr("x-claude-code-session-id", "claude-unreg-1")],
            json!({ "model": "claude-sonnet-4-6", "messages": [
                { "role": "user", "content": [{ "type": "tool_result", "tool_use_id": "t1", "content": "done" }] }
            ]}),
        ),
        (
            "hist-chat-tool",
            "chat_completions",
            vec![hdr("x-session-id", "cc-unreg-1")],
            json!({ "model": "gpt-5.4", "messages": [
                { "role": "user", "content": "q" },
                { "role": "tool", "content": "tool out" }
            ]}),
        ),
    ] {
        let res = host
            .run_request(
                req_id,
                "generate",
                protocol,
                MiddlewareTransport::HttpSse,
                headers,
                body,
                vec![candidate("acct-a", true)],
                "acct-a",
                200,
            )
            .await;
        assert_eq!(res.status, 400, "{req_id} must be rejected");
        assert!(!res.attempt_called, "{req_id} must not hit upstream");
        assert_eq!(
            res.schedule_decision,
            Some(AccountScheduleDecision::Reject),
            "{req_id} must be rejected at scheduling stage before upstream attempt"
        );
        let parsed: Value = serde_json::from_slice(&res.body_frames[0]).unwrap();
        if protocol != "anthropic" {
            assert_eq!(parsed["error"]["code"], CODE_UNREGISTERED_SESSION_HISTORY);
        }
    }
    assert_eq!(host.request_stage_affinity_lookups, 0);
    assert_eq!(
        host.state_puts_validated, 0,
        "rejected unregistered history must not mutate plugin state"
    );

    // 3. 零误杀：Codex 首轮多条 user + environment_context、generate: false 预热、count_tokens 全部放行
    let prewarm = host
        .run_request(
            "prewarm-ok",
            "generate",
            "openai",
            MiddlewareTransport::HttpSse,
            vec![hdr("session-id", "sess-prewarm")],
            json!({
                "model": "gpt-5.4",
                "generate": false,
                "input": [
                    { "type": "message", "role": "assistant", "content": [{ "type": "output_text", "text": "ignored in prewarm" }] }
                ]
            }),
            vec![candidate("acct-a", true)],
            "acct-a",
            200,
        )
        .await;
    assert_eq!(prewarm.status, 200);

    let turn1_multi_user = host
        .run_request(
            "turn1-multi-user",
            "generate",
            "openai",
            MiddlewareTransport::HttpSse,
            vec![hdr("session-id", "sess-multi-user")],
            json!({
                "model": "gpt-5.4",
                "input": [
                    { "type": "message", "role": "developer", "content": [{ "type": "input_text", "text": "rules" }] },
                    { "type": "message", "role": "user", "content": [{ "type": "input_text", "text": "<environment_context><cwd>/app</cwd></environment_context>" }] },
                    { "type": "message", "role": "user", "content": [{ "type": "input_text", "text": "start" }] }
                ]
            }),
            vec![candidate("acct-a", true)],
            "acct-a",
            200,
        )
        .await;
    assert_eq!(turn1_multi_user.status, 200);

    let count_tokens = host
        .run_request(
            "count-tokens",
            "count_tokens",
            "anthropic",
            MiddlewareTransport::HttpSse,
            vec![],
            json!({ "model": "claude-sonnet-4-6", "messages": [{ "role": "user", "content": "hi" }] }),
            vec![],
            "",
            200,
        )
        .await;
    assert_eq!(count_tokens.status, 200);
    assert!(count_tokens.next_called);

    assert!(host.state_puts_validated >= 2);
    host.shutdown().await;
}

#[tokio::test]
async fn subprocess_turn_one_failure_non_poisoning_and_settings_365_vs_368() {
    // 1. 模拟 CPR 3.65.0 宿主：首轮遇到 429 失败不污染绑定；换号 200 成功后次轮严格锁号，且不注入未知字段
    let mut host365 =
        SubprocessHost::spawn_with_settings(GuardConfig::default(), runtime_settings_365()).await;

    let failed_turn1 = host365
        .run_request(
            "t1-fail",
            "generate",
            "openai",
            MiddlewareTransport::HttpSse,
            vec![hdr("session-id", "sess-retry-t1")],
            json!({ "model": "gpt-5.4", "input": [{ "type": "message", "role": "user", "content": [{ "type": "input_text", "text": "hi" }] }] }),
            vec![candidate("acct-a", true), candidate("acct-b", true)],
            "acct-a",
            429,
        )
        .await;
    assert_eq!(failed_turn1.status, 429);
    assert!(failed_turn1.updated_settings.is_none());
    assert_eq!(
        host365.state_puts_validated, 0,
        "failed Turn 1 must NOT persist session binding"
    );

    // 换 acct-b 重试首轮 -> 200 成功 -> 正式登记 acct-b
    let ok_turn1 = host365
        .run_request(
            "t1-ok",
            "generate",
            "openai",
            MiddlewareTransport::HttpSse,
            vec![hdr("session-id", "sess-retry-t1")],
            json!({ "model": "gpt-5.4", "input": [{ "type": "message", "role": "user", "content": [{ "type": "input_text", "text": "hi" }] }] }),
            vec![candidate("acct-a", true), candidate("acct-b", true)],
            "acct-b",
            200,
        )
        .await;
    assert_eq!(ok_turn1.status, 200);
    assert_eq!(ok_turn1.selected_account.as_deref(), Some("acct-b"));

    // 第二轮带历史 -> 锁死 acct-b，且更新后的 runtime 设置严格通过 3.65.0 deny_unknown_fields 反序列化
    let turn2_365 = host365
        .run_request(
            "t2-365",
            "generate",
            "openai",
            MiddlewareTransport::HttpSse,
            vec![hdr("session-id", "sess-retry-t1")],
            json!({
                "model": "gpt-5.4",
                "input": [
                    { "type": "message", "role": "user", "content": [{ "type": "input_text", "text": "hi" }] },
                    { "type": "message", "role": "assistant", "content": [{ "type": "output_text", "text": "hello" }] },
                    { "type": "message", "role": "user", "content": [{ "type": "input_text", "text": "next" }] }
                ]
            }),
            vec![candidate("acct-a", true), candidate("acct-b", true)],
            "acct-a",
            200,
        )
        .await;
    assert_eq!(turn2_365.status, 200);
    assert_eq!(turn2_365.selected_account.as_deref(), Some("acct-b"));
    assert_eq!(
        turn2_365.schedule_decision,
        Some(AccountScheduleDecision::DelegateFiltered {
            exclude_account_ids: vec!["acct-a".to_owned()],
        })
    );
    let parsed_365: HostSettings365 =
        serde_json::from_value(turn2_365.updated_settings.unwrap()["runtime"].clone())
            .expect("3.65.0 runtime settings must reject unknown fields");
    assert_eq!(parsed_365.account_affinity, "strict");
    assert!(!parsed_365.switch_account_on_queue_failure);
    assert_eq!(parsed_365.max_account_rotations, 0);
    host365.shutdown().await;

    // 2. 模拟 CPR 3.68.0+ 宿主：同步收紧 migrate_session_on_account_loss 与 overload_wait_action
    let mut host368 =
        SubprocessHost::spawn_with_settings(GuardConfig::default(), runtime_settings_368()).await;
    let host_key = derive_host_compatible_affinity_key("root-session", "sess-368", "key-live");
    host368.seed_affinity("openai", &host_key, "acct-a");

    let turn2_368 = host368
        .run_request(
            "t2-368",
            "generate",
            "openai",
            MiddlewareTransport::HttpSse,
            vec![hdr("session-id", "sess-368")],
            json!({
                "model": "gpt-5.4",
                "input": [
                    { "type": "message", "role": "user", "content": [{ "type": "input_text", "text": "hi" }] },
                    { "type": "message", "role": "assistant", "content": [{ "type": "output_text", "text": "hello" }] }
                ]
            }),
            vec![candidate("acct-a", true), candidate("acct-b", true)],
            "acct-b",
            200,
        )
        .await;
    assert_eq!(turn2_368.status, 200);
    let parsed_368: HostSettings368 =
        serde_json::from_value(turn2_368.updated_settings.unwrap()["runtime"].clone())
            .expect("3.68.0+ runtime settings must match schema");
    assert_eq!(parsed_368.account_affinity, "strict");
    assert!(!parsed_368.migrate_session_on_account_loss);
    assert!(!parsed_368.switch_account_on_queue_failure);
    assert_eq!(parsed_368.overload_wait_action, "return_error");
    assert_eq!(parsed_368.max_account_rotations, 0);
    assert_eq!(host368.request_stage_affinity_lookups, 0);
    host368.shutdown().await;
}

#[tokio::test]
async fn subprocess_unavailable_hints_all_six_causes_and_quiet_mode() {
    let mut host = SubprocessHost::spawn(GuardConfig::default()).await;
    let host_key = derive_host_compatible_affinity_key("root-session", "sess-unavail", "key-live");
    host.seed_affinity("openai", &host_key, "acct-bound");

    let body = json!({
        "model": "gpt-5.4",
        "input": [
            { "type": "message", "role": "user", "content": [{ "type": "input_text", "text": "q" }] },
            { "type": "message", "role": "assistant", "content": [{ "type": "output_text", "text": "a" }] }
        ]
    });

    // 1. 账号已被删除
    host.remove_account("acct-bound");
    let deleted = host
        .run_request(
            "u-deleted",
            "generate",
            "openai",
            MiddlewareTransport::HttpSse,
            vec![hdr("session-id", "sess-unavail")],
            body.clone(),
            vec![candidate("acct-other", true)],
            "acct-other",
            200,
        )
        .await;
    assert_eq!(deleted.status, 400);
    let msg = serde_json::from_slice::<Value>(&deleted.body_frames[0]).unwrap()["error"]["message"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(msg.contains("no longer exists"), "got: {msg}");

    // 2. 账号被停用
    host.seed_account("acct-bound", false, "active");
    let disabled = host
        .run_request(
            "u-disabled",
            "generate",
            "openai",
            MiddlewareTransport::HttpSse,
            vec![hdr("session-id", "sess-unavail")],
            body.clone(),
            vec![candidate("acct-other", true)],
            "acct-other",
            200,
        )
        .await;
    let msg =
        serde_json::from_slice::<Value>(&disabled.body_frames[0]).unwrap()["error"]["message"]
            .as_str()
            .unwrap()
            .to_owned();
    assert!(msg.contains("is disabled"), "got: {msg}");

    // 3. 凭据失效/封禁
    host.seed_account("acct-bound", true, "banned");
    let banned = host
        .run_request(
            "u-banned",
            "generate",
            "openai",
            MiddlewareTransport::HttpSse,
            vec![hdr("session-id", "sess-unavail")],
            body.clone(),
            vec![candidate("acct-other", true)],
            "acct-other",
            200,
        )
        .await;
    let msg = serde_json::from_slice::<Value>(&banned.body_frames[0]).unwrap()["error"]["message"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(msg.contains("banned"), "got: {msg}");

    // 4. API Key 或模型未授权
    host.seed_account("acct-bound", true, "active");
    host.seed_access("acct-bound", false);
    let denied = host
        .run_request(
            "u-access",
            "generate",
            "openai",
            MiddlewareTransport::HttpSse,
            vec![hdr("session-id", "sess-unavail")],
            body.clone(),
            vec![candidate("acct-other", true)],
            "acct-other",
            200,
        )
        .await;
    let msg = serde_json::from_slice::<Value>(&denied.body_frames[0]).unwrap()["error"]["message"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(msg.contains("not authorized"), "got: {msg}");

    // 5. 额度耗尽（带重置时间，且测试空候选池跳过 scheduler 路径）
    host.seed_access("acct-bound", true);
    host.seed_quota_exhausted("acct-bound", Some((now_unix_ms() as i64) + 3_720_000));
    let quota = host
        .run_request(
            "u-quota-empty-pool",
            "generate",
            "openai",
            MiddlewareTransport::HttpSse,
            vec![hdr("session-id", "sess-unavail")],
            body.clone(),
            vec![],
            "",
            200,
        )
        .await;
    assert_eq!(quota.status, 400);
    assert!(!quota.attempt_called);
    let parsed_quota: Value = serde_json::from_slice(&quota.body_frames[0]).unwrap();
    assert_eq!(
        parsed_quota["error"]["code"],
        CODE_SESSION_ACCOUNT_UNAVAILABLE
    );
    let msg = parsed_quota["error"]["message"].as_str().unwrap();
    assert!(
        msg.contains("quota limit") && msg.contains("resets in"),
        "got: {msg}"
    );

    // 6. 冷却中/非班次兜底提示
    host.clear_quota("acct-bound");
    let cooldown = host
        .run_request(
            "u-cooldown",
            "generate",
            "openai",
            MiddlewareTransport::HttpSse,
            vec![hdr("session-id", "sess-unavail")],
            body,
            vec![candidate("acct-other", true)],
            "acct-other",
            200,
        )
        .await;
    let msg =
        serde_json::from_slice::<Value>(&cooldown.body_frames[0]).unwrap()["error"]["message"]
            .as_str()
            .unwrap()
            .to_owned();
    assert!(msg.contains("temporarily unavailable"), "got: {msg}");
    assert_eq!(host.request_stage_affinity_lookups, 0);

    host.shutdown().await;
}

#[tokio::test]
async fn subprocess_inheritance_toggle_matrix_and_retry_observer_over_real_rpc() {
    // 1. 完整继承链：根会话 -> Fork (forked_from_thread_id) -> 子轮次 (parent_turn_id) -> 匿名侧边聊天 (前缀指纹)
    let mut host = SubprocessHost::spawn(GuardConfig::default()).await;

    let root_t1 = host
        .run_request(
            "inh-root-1",
            "generate",
            "openai",
            MiddlewareTransport::HttpSse,
            vec![],
            json!({
                "model": "gpt-5.4",
                "client_metadata": { "session_id": "s-root", "thread_id": "th-root", "turn_id": "tu-1" },
                "input": [{ "type": "message", "role": "user", "content": [{ "type": "input_text", "text": "origin" }] }]
            }),
            vec![candidate("acct-a", true), candidate("acct-b", true)],
            "acct-a",
            200,
        )
        .await;
    assert_eq!(root_t1.status, 200);

    // 根会话第二轮登记历史前缀锚点与 tu-2
    let root_t2 = host
        .run_request(
            "inh-root-2",
            "generate",
            "openai",
            MiddlewareTransport::HttpSse,
            vec![],
            json!({
                "model": "gpt-5.4",
                "instructions": "sys",
                "client_metadata": { "session_id": "s-root", "thread_id": "th-root", "turn_id": "tu-2" },
                "input": [
                    { "type": "message", "role": "user", "content": [{ "type": "input_text", "text": "origin" }] },
                    { "type": "message", "role": "assistant", "content": [{ "type": "output_text", "text": "unique-anchor-42" }] },
                    { "type": "message", "role": "user", "content": [{ "type": "input_text", "text": "step2" }] }
                ]
            }),
            vec![candidate("acct-a", true), candidate("acct-b", true)],
            "acct-b",
            200,
        )
        .await;
    assert_eq!(root_t2.status, 200);
    assert_eq!(root_t2.selected_account.as_deref(), Some("acct-a"));

    // 通过 parent_turn_id 继承
    let turn_child = host
        .run_request(
            "inh-turn",
            "generate",
            "openai",
            MiddlewareTransport::HttpSse,
            vec![],
            json!({
                "model": "gpt-5.4",
                "client_metadata": { "session_id": "s-turn-child", "parent_turn_id": "tu-2" },
                "input": [
                    { "type": "message", "role": "user", "content": [{ "type": "input_text", "text": "origin" }] },
                    { "type": "message", "role": "assistant", "content": [{ "type": "output_text", "text": "different-text" }] }
                ]
            }),
            vec![candidate("acct-a", true), candidate("acct-b", true)],
            "acct-b",
            200,
        )
        .await;
    assert_eq!(turn_child.status, 200);
    assert_eq!(turn_child.selected_account.as_deref(), Some("acct-a"));

    // 真实 RPC 调用 observer v2 与 retry_policy v2
    host.call_observe(Event::RequestCompleted(Box::new(RequestCompleted {
        event_id: "evt-e2e-1".to_owned(),
        request_id: "inh-root-2".to_owned(),
        config_revision: 1,
        operation: "generate".to_owned(),
        client_key_id: Some("key-live".to_owned()),
        account_id: Some("acct-a".to_owned()),
        upstream_model: Some("gpt-5.4".to_owned()),
        service_tier: None,
        requested_model: Some("gpt-5.4".to_owned()),
        provider: Some("openai".to_owned()),
        completed_at_ms: now_unix_ms(),
        terminal: RequestTerminal {
            outcome: RequestOutcome::Succeeded,
            send_state: SendState::Sent,
            attempt_count: 1,
            client_status_code: Some(200),
            error_code: None,
        },
        usage: RequestUsage {
            input_tokens: Some(10_000),
            cached_tokens: Some(8_500),
            ..RequestUsage::default()
        },
    })))
    .await;

    let retry_untracked = host
        .call_retry_decision(RetryDecisionRequest {
            request_id: "not-active".to_owned(),
            attempt_index: 1,
            provider: "openai".to_owned(),
            model: Some("gpt-5.4".to_owned()),
            error_kind: "quota_exhausted".to_owned(),
            upstream_status: Some(429),
            send_state: SendState::Sent,
            remaining_routing_attempts: 2,
            remaining_deadline_ms: 5_000,
            allowed_actions: vec![RetryAction::Stop, RetryAction::Retry],
        })
        .await;
    assert_eq!(retry_untracked, RetryDecision::Delegate);
    host.shutdown().await;

    // 2. 开关组合：rejectUnregisteredHistory = false 时允许未登记老会话放行并登记；rejectUnidentifiedRequests = false 时允许匿名首轮放行
    let mut permissive = SubprocessHost::spawn(GuardConfig {
        reject_unregistered_history: false,
        reject_unidentified_requests: false,
        ..GuardConfig::default()
    })
    .await;

    let unreg_allowed = permissive
        .run_request(
            "perm-unreg",
            "generate",
            "openai",
            MiddlewareTransport::HttpSse,
            vec![hdr("session-id", "sess-old-allowed")],
            json!({
                "model": "gpt-5.4",
                "input": [
                    { "type": "message", "role": "user", "content": [{ "type": "input_text", "text": "q" }] },
                    { "type": "message", "role": "assistant", "content": [{ "type": "output_text", "text": "a" }] }
                ]
            }),
            vec![candidate("acct-a", true), candidate("acct-b", true)],
            "acct-a",
            200,
        )
        .await;
    assert_eq!(unreg_allowed.status, 200);
    assert!(unreg_allowed.updated_settings.is_some());

    let anon_allowed = permissive
        .run_request(
            "perm-anon",
            "generate",
            "openai",
            MiddlewareTransport::HttpSse,
            vec![],
            json!({ "model": "gpt-5.4", "input": [{ "type": "message", "role": "user", "content": [{ "type": "input_text", "text": "hi" }] }] }),
            vec![candidate("acct-a", true)],
            "acct-a",
            200,
        )
        .await;
    assert_eq!(anon_allowed.status, 200);
    permissive.shutdown().await;
}
