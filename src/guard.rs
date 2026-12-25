//! 会话守卫核心编排：跨 request / scheduler / attempt / retry / observer 协同执行

use std::{
    collections::{BTreeMap, HashMap},
    sync::{Arc, RwLock},
};

use gateway_plugin_sdk::{
    PluginFault,
    call::{
        host::LogLevel,
        middleware::{
            MiddlewareBodyFrame, MiddlewareBodyFraming, MiddlewareMount, MiddlewareTransport,
        },
        observation::{Event, RequestOutcome},
        policy::{
            AccountScheduleDecision, AccountScheduleRequest, RetryDecision, RetryDecisionRequest,
        },
    },
    client::{HostClient, MiddlewareBody, MiddlewareResponse, RequestCall},
};
use serde_json::{Value, json};

use crate::{
    config::GuardConfig,
    host_rpc,
    protocol::{
        ParsedRequestFacts, derive_host_compatible_affinity_key, direct_guard_error_response,
        encode_guard_error_payload, parse_request_facts,
    },
    state::{InheritanceSource, SessionStore, now_unix_ms},
};

/// 记录一次活跃请求在 `request -> scheduler -> attempt -> retry` 间的共享守卫状态
#[derive(Debug, Clone)]
pub struct ActiveRequestGuard {
    pub client_key_id: String,
    pub model: Option<String>,
    pub session_key: Option<String>,
    pub self_thread_id: Option<String>,
    pub self_turn_id: Option<String>,
    pub prefix_anchors: Vec<String>,
    pub has_prior_history: bool,
    pub pinned_account_id: Option<String>,
    pub pinned_provider: Option<String>,
    pub inherited_from: Option<InheritanceSource>,
    pub pending_host_affinity_check: bool,
    pub reject_if_unregistered: bool,
    pub pending_parent_root_keys: Vec<String>,
    pub attempt_dispatched: bool,
    pub rejected_bound_account: Option<String>,
    pub rejected_unregistered_history: bool,
}

/// 守卫拦截错误码常量
pub const CODE_SESSION_IDENTITY_REQUIRED: &str = "session_identity_required";
pub const CODE_UNREGISTERED_SESSION_HISTORY: &str = "unregistered_session_history";
pub const CODE_SESSION_ACCOUNT_UNAVAILABLE: &str = "session_account_unavailable";

/// 会话守卫运行时服务，跨全部能力回调共享
pub struct SessionGuardService {
    config: GuardConfig,
    store: SessionStore,
    active: RwLock<HashMap<String, ActiveRequestGuard>>,
}

impl SessionGuardService {
    #[must_use]
    pub fn new(config: GuardConfig) -> Self {
        Self {
            config,
            store: SessionStore::new(),
            active: RwLock::new(HashMap::new()),
        }
    }

    #[must_use]
    pub const fn config(&self) -> GuardConfig {
        self.config
    }

    #[must_use]
    pub const fn store(&self) -> &SessionStore {
        &self.store
    }

    /// 统一处理 `request` 与 `attempt` 两个模型中间件阶段
    pub async fn handle_middleware(
        self: &Arc<Self>,
        call: RequestCall,
    ) -> Result<MiddlewareResponse, PluginFault> {
        if !self.config.enabled {
            return call.next.run(call.request).await;
        }
        match call.request.head.mount {
            MiddlewareMount::Request => self.handle_request_stage(call).await,
            MiddlewareMount::Attempt => self.handle_attempt_stage(call).await,
        }
    }

    async fn handle_request_stage(
        self: &Arc<Self>,
        mut call: RequestCall,
    ) -> Result<MiddlewareResponse, PluginFault> {
        // 仅拦截模型生成操作；count_tokens 等无状态辅助接口原样透传
        if call.request.head.operation != "generate" {
            return call.next.run(call.request).await;
        }

        let request_id = call.request.head.request_id.clone();
        let client_key_id = call.request.head.client_key_id.clone();
        let protocol = call.request.head.protocol.clone();
        let transport = call.request.head.transport;
        let model = call.request.head.model.clone();

        let facts = parse_request_facts(
            &protocol,
            &call.request.head.headers,
            &call.request.body,
            &client_key_id,
        );

        let decision = self
            .evaluate_request(&call.host, &client_key_id, &facts)
            .await?;

        match decision {
            RequestDecision::Reject { code, message } => {
                log_guard_block(
                    &call.host,
                    &request_id,
                    code,
                    &protocol,
                    facts.has_prior_history,
                )
                .await;
                Ok(direct_guard_error_response(
                    &protocol, transport, code, &message,
                ))
            }
            RequestDecision::Allow(active_entry) => {
                // 仅对已锁号会话或带历史会话收紧本轮宿主设置；新会话首轮保留宿主正常换号容错
                let should_lock_settings =
                    active_entry.pinned_account_id.is_some() || active_entry.has_prior_history;
                if should_lock_settings {
                    tighten_request_settings(&mut call.request.head.settings);
                }

                self.active
                    .write()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .insert(request_id.clone(), *active_entry);
                let cleanup = ActiveRequestCleanup {
                    service: Arc::clone(self),
                    request_id: request_id.clone(),
                };

                let mut response = call.next.run(call.request).await?;
                let post_rejection = self
                    .active
                    .read()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .get(&request_id)
                    .and_then(|entry| {
                        if entry.rejected_unregistered_history {
                            return Some(PostNextRejection::UnregisteredHistory);
                        }
                        // 两种情况说明原绑定账号不可用：
                        // 1. scheduler 回调显式拒绝（目标账号不在候选池）
                        // 2. 候选池为空或原号受限（未进入 attempt），但当前请求已锁定原账号
                        let unavailable_account =
                            entry.rejected_bound_account.clone().or_else(|| {
                                (!entry.attempt_dispatched)
                                    .then(|| entry.pinned_account_id.clone())
                                    .flatten()
                            });
                        unavailable_account.map(|account_id| {
                            PostNextRejection::AccountUnavailable {
                                account_id,
                                inherited_from: entry.inherited_from,
                                requested_model: entry.model.clone(),
                            }
                        })
                    });
                drop(cleanup);

                if response.status >= 400
                    && let Some(rejection) = post_rejection
                {
                    let (code, message) = match rejection {
                        PostNextRejection::UnregisteredHistory => (
                            CODE_UNREGISTERED_SESSION_HISTORY,
                            unregistered_history_message(
                                self.config.show_account_unavailable_hint,
                                true,
                            )
                            .to_owned(),
                        ),
                        PostNextRejection::AccountUnavailable {
                            account_id,
                            inherited_from,
                            requested_model,
                        } => (
                            CODE_SESSION_ACCOUNT_UNAVAILABLE,
                            self.build_unavailable_message(
                                &call.host,
                                &client_key_id,
                                &account_id,
                                requested_model.as_deref().or(model.as_deref()),
                                inherited_from,
                            )
                            .await,
                        ),
                    };
                    log_guard_block(
                        &call.host,
                        &request_id,
                        code,
                        &protocol,
                        facts.has_prior_history,
                    )
                    .await;
                    rewrite_guard_error_response(
                        &mut response,
                        &protocol,
                        transport,
                        code,
                        &message,
                    )?;
                }
                Ok(response)
            }
        }
    }

    async fn handle_attempt_stage(
        &self,
        call: RequestCall,
    ) -> Result<MiddlewareResponse, PluginFault> {
        let request_id = call.request.head.request_id.clone();
        let selected_account = call.request.head.account_id.clone();
        let selected_provider = call.request.head.provider.clone();
        let host = call.host.clone();

        {
            let mut active = self
                .active
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(entry) = active.get_mut(&request_id) {
                entry.attempt_dispatched = true;
            }
        }

        let response = call.next.run(call.request).await?;

        // 仅在选定账号实际成功受理（status < 400）后登记会话归属，避免首轮故障账号污染绑定
        if response.status < 400
            && let (Some(account_id), Some(provider)) = (selected_account, selected_provider)
        {
            let registration = {
                let mut active = self
                    .active
                    .write()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                active.get_mut(&request_id).map(|entry| {
                    if entry.pinned_account_id.is_none() {
                        entry.pinned_account_id = Some(account_id.clone());
                        entry.pinned_provider = Some(provider.clone());
                    }
                    (
                        entry.client_key_id.clone(),
                        entry.session_key.clone(),
                        entry.self_thread_id.clone(),
                        entry.self_turn_id.clone(),
                        entry.prefix_anchors.clone(),
                    )
                })
            };

            if let Some((
                client_key_id,
                session_key,
                self_thread_id,
                self_turn_id,
                prefix_anchors,
            )) = registration
            {
                if let Some(key) = session_key.as_deref() {
                    self.store.remember_request_session(&request_id, key);
                }
                self.store
                    .register_admission(
                        &host,
                        &client_key_id,
                        session_key.as_deref(),
                        &account_id,
                        &provider,
                        self_thread_id.as_deref(),
                        self_turn_id.as_deref(),
                        &prefix_anchors,
                    )
                    .await;
            }
        }

        Ok(response)
    }

    /// 供 `request` 阶段与单元测试共用的入站守卫裁决
    async fn evaluate_request(
        &self,
        host: &HostClient,
        client_key_id: &str,
        facts: &ParsedRequestFacts,
    ) -> Result<RequestDecision, PluginFault> {
        // 1. 有显式会话身份：优先查插件内存与私有状态
        if let Some(identity) = &facts.identity {
            if let Some(binding) = self
                .store
                .lookup_session(host, &identity.session_key)
                .await?
            {
                return Ok(RequestDecision::Allow(Box::new(ActiveRequestGuard {
                    client_key_id: client_key_id.to_owned(),
                    model: None,
                    session_key: Some(identity.session_key.clone()),
                    self_thread_id: facts.self_thread_id.clone(),
                    self_turn_id: facts.self_turn_id.clone(),
                    prefix_anchors: facts.prefix_anchors.clone(),
                    has_prior_history: facts.has_prior_history,
                    pinned_account_id: Some(binding.account_id),
                    pinned_provider: Some(binding.provider),
                    inherited_from: None,
                    pending_host_affinity_check: false,
                    reject_if_unregistered: false,
                    pending_parent_root_keys: Vec::new(),
                    attempt_dispatched: false,
                    rejected_bound_account: None,
                    rejected_unregistered_history: false,
                })));
            }

            // 2. 自身未登记，尝试分支/子线程/侧边聊天继承（插件自有谱系与前缀）
            if self.config.inherit_branch_and_side_chat
                && let Some(inherited) = self
                    .store
                    .resolve_inherited_binding(
                        host,
                        client_key_id,
                        &facts.parent_thread_ids,
                        &facts.parent_turn_ids,
                        &facts.prefix_anchors,
                    )
                    .await?
            {
                return Ok(RequestDecision::Allow(Box::new(ActiveRequestGuard {
                    client_key_id: client_key_id.to_owned(),
                    model: None,
                    session_key: Some(identity.session_key.clone()),
                    self_thread_id: facts.self_thread_id.clone(),
                    self_turn_id: facts.self_turn_id.clone(),
                    prefix_anchors: facts.prefix_anchors.clone(),
                    has_prior_history: facts.has_prior_history,
                    pinned_account_id: Some(inherited.account_id),
                    pinned_provider: Some(inherited.provider),
                    inherited_from: inherited.inherited_from,
                    pending_host_affinity_check: false,
                    reject_if_unregistered: false,
                    pending_parent_root_keys: Vec::new(),
                    attempt_dispatched: false,
                    rejected_bound_account: None,
                    rejected_unregistered_history: false,
                })));
            }

            // 3. 插件自有状态未命中：宿主 Redis 亲和（`candidate.session_bound` 与
            //    `host.affinity.lookup`）仅在 `Stage::Scheduling` 可用，因此延后至调度阶段核查，
            //    避免在 `Stage::Request` 误杀插件启停/升级前已存在的在线热会话；
            //    若确认未登记且携带存量历史，调度阶段在发往上游前直接 Reject 并改写为 400
            let pending_parent_root_keys = if self.config.inherit_branch_and_side_chat {
                facts
                    .parent_thread_ids
                    .iter()
                    .map(|parent_thread| {
                        derive_host_compatible_affinity_key(
                            "root-session",
                            parent_thread,
                            client_key_id,
                        )
                    })
                    .collect()
            } else {
                Vec::new()
            };
            return Ok(RequestDecision::Allow(Box::new(ActiveRequestGuard {
                client_key_id: client_key_id.to_owned(),
                model: None,
                session_key: Some(identity.session_key.clone()),
                self_thread_id: facts.self_thread_id.clone(),
                self_turn_id: facts.self_turn_id.clone(),
                prefix_anchors: facts.prefix_anchors.clone(),
                has_prior_history: facts.has_prior_history,
                pinned_account_id: None,
                pinned_provider: None,
                inherited_from: None,
                pending_host_affinity_check: true,
                reject_if_unregistered: self.config.reject_unregistered_history
                    && facts.has_prior_history,
                pending_parent_root_keys,
                attempt_dispatched: false,
                rejected_bound_account: None,
                rejected_unregistered_history: false,
            })));
        }

        // 无显式会话身份：若开启分支/侧边聊天继承，先尝试通过父线程或历史前缀识别侧边聊天
        if self.config.inherit_branch_and_side_chat
            && (!facts.parent_thread_ids.is_empty()
                || !facts.parent_turn_ids.is_empty()
                || !facts.prefix_anchors.is_empty())
            && let Some(inherited) = self
                .store
                .resolve_inherited_binding(
                    host,
                    client_key_id,
                    &facts.parent_thread_ids,
                    &facts.parent_turn_ids,
                    &facts.prefix_anchors,
                )
                .await?
        {
            return Ok(RequestDecision::Allow(Box::new(ActiveRequestGuard {
                client_key_id: client_key_id.to_owned(),
                model: None,
                session_key: inherited.source_session_key,
                self_thread_id: facts.self_thread_id.clone(),
                self_turn_id: facts.self_turn_id.clone(),
                prefix_anchors: facts.prefix_anchors.clone(),
                has_prior_history: facts.has_prior_history,
                pinned_account_id: Some(inherited.account_id),
                pinned_provider: Some(inherited.provider),
                inherited_from: inherited.inherited_from,
                pending_host_affinity_check: false,
                reject_if_unregistered: false,
                pending_parent_root_keys: Vec::new(),
                attempt_dispatched: false,
                rejected_bound_account: None,
                rejected_unregistered_history: false,
            })));
        }

        if self.config.reject_unidentified_requests {
            let message = if self.config.show_account_unavailable_hint {
                "Session identity is missing. Provide a stable session identifier or start a new session in a supported client."
            } else {
                "Requests without a session identity are not allowed."
            };
            return Ok(RequestDecision::Reject {
                code: CODE_SESSION_IDENTITY_REQUIRED,
                message: message.to_owned(),
            });
        }

        if self.config.reject_unregistered_history && facts.has_prior_history {
            return Ok(RequestDecision::Reject {
                code: CODE_UNREGISTERED_SESSION_HISTORY,
                message: unregistered_history_message(
                    self.config.show_account_unavailable_hint,
                    false,
                )
                .to_owned(),
            });
        }

        Ok(RequestDecision::Allow(Box::new(ActiveRequestGuard {
            client_key_id: client_key_id.to_owned(),
            model: None,
            session_key: None,
            self_thread_id: facts.self_thread_id.clone(),
            self_turn_id: facts.self_turn_id.clone(),
            prefix_anchors: facts.prefix_anchors.clone(),
            has_prior_history: facts.has_prior_history,
            pinned_account_id: None,
            pinned_provider: None,
            inherited_from: None,
            pending_host_affinity_check: false,
            reject_if_unregistered: false,
            pending_parent_root_keys: Vec::new(),
            attempt_dispatched: false,
            rejected_bound_account: None,
            rejected_unregistered_history: false,
        })))
    }

    /// `scheduler v4` 回调：先完成宿主原生 Redis 亲和收编与未登记历史终裁，再严格锁定目标账号
    pub async fn schedule_account(
        &self,
        host: &HostClient,
        request: &AccountScheduleRequest,
    ) -> AccountScheduleDecision {
        if !self.config.enabled {
            return AccountScheduleDecision::Delegate;
        }

        let snapshot = {
            let mut active = self
                .active
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let Some(entry) = active.get_mut(&request.request_id) else {
                return AccountScheduleDecision::Delegate;
            };
            if entry.model.is_none() {
                entry.model = request.model.clone();
            }
            (
                entry.session_key.clone(),
                entry.has_prior_history,
                entry.pinned_account_id.clone(),
                entry.pending_host_affinity_check,
                entry.reject_if_unregistered,
                entry.pending_parent_root_keys.clone(),
            )
        };

        let (
            session_key,
            has_prior_history,
            pinned_account_id,
            pending_host_affinity_check,
            reject_if_unregistered,
            pending_parent_root_keys,
        ) = snapshot;

        if pinned_account_id.is_none() && pending_host_affinity_check {
            // 1. 零 RPC 快速路径：直接采纳宿主在候选中标记的 `session_bound`
            let mut adopted: Option<(String, Option<InheritanceSource>)> = request
                .candidates
                .iter()
                .find(|candidate| candidate.session_bound)
                .map(|candidate| (candidate.account_id.clone(), None));

            if let Some((account_id, _)) = &adopted {
                if let Some(key) = session_key.as_deref() {
                    self.store
                        .adopt_session(host, key, account_id, &request.provider)
                        .await;
                }
            } else if has_prior_history
                || reject_if_unregistered
                || !pending_parent_root_keys.is_empty()
            {
                // 2. 兜底通过 `host.affinity.lookup` 核查原号已缺席、缓存偏好键或父根线程的宿主 Redis 绑定
                if let Some(key) = session_key.as_deref()
                    && let Ok(Some(account_id)) =
                        host_rpc::affinity_lookup(host, &request.provider, key).await
                {
                    self.store
                        .adopt_session(host, key, &account_id, &request.provider)
                        .await;
                    adopted = Some((account_id, None));
                }

                if adopted.is_none() && self.config.inherit_branch_and_side_chat {
                    for parent_root_key in &pending_parent_root_keys {
                        if let Ok(Some(parent_account)) =
                            host_rpc::affinity_lookup(host, &request.provider, parent_root_key)
                                .await
                        {
                            self.store
                                .adopt_session(
                                    host,
                                    parent_root_key,
                                    &parent_account,
                                    &request.provider,
                                )
                                .await;
                            adopted = Some((parent_account, Some(InheritanceSource::ParentThread)));
                            break;
                        }
                    }
                }
            }

            let mut active = self
                .active
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let Some(entry) = active.get_mut(&request.request_id) else {
                return AccountScheduleDecision::Delegate;
            };
            entry.pending_host_affinity_check = false;
            if let Some((account_id, inherited_from)) = adopted {
                entry.pinned_account_id = Some(account_id);
                entry.pinned_provider = Some(request.provider.clone());
                entry.inherited_from = inherited_from;
            } else if reject_if_unregistered {
                entry.rejected_unregistered_history = true;
                return AccountScheduleDecision::Reject;
            } else {
                return AccountScheduleDecision::Delegate;
            }
            return enforce_pinned_account(entry, request);
        }

        let mut active = self
            .active
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(entry) = active.get_mut(&request.request_id) else {
            return AccountScheduleDecision::Delegate;
        };
        enforce_pinned_account(entry, request)
    }

    /// `retry_policy v2` 回调：对锁号会话的账号级终止故障直接停止重试，同账号瞬态重试仍委托宿主
    pub fn decide_retry(&self, request: &RetryDecisionRequest) -> RetryDecision {
        if !self.config.enabled {
            return RetryDecision::Delegate;
        }
        let is_pinned = self
            .active
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&request.request_id)
            .is_some_and(|entry| entry.pinned_account_id.is_some());
        if !is_pinned {
            return RetryDecision::Delegate;
        }
        if matches!(
            request.error_kind.as_str(),
            "quota_exhausted"
                | "account_pool_quota_exhausted"
                | "request_policy_denied"
                | "session_policy_restricted"
        ) {
            return RetryDecision::Stop;
        }
        RetryDecision::Delegate
    }

    /// `observer v2` 回调：记录真实完成时间与缓存命中率，为后续冷热判定与并发闸门提供依据
    pub fn observe_event(&self, event: &Event) {
        if !self.config.enabled {
            return;
        }
        let Event::RequestCompleted(completed) = event else {
            return;
        };
        if completed.terminal.outcome != RequestOutcome::Succeeded {
            return;
        }
        let cached_ratio_bp = match (completed.usage.input_tokens, completed.usage.cached_tokens) {
            (Some(input), Some(cached)) if input > 0 => {
                let bp = (u128::from(cached.min(input)) * 10_000) / u128::from(input);
                u16::try_from(bp).ok()
            }
            _ => None,
        };
        self.store.record_warm_observation(
            &completed.request_id,
            completed.completed_at_ms,
            cached_ratio_bp,
        );
    }

    /// 构造原账号不可用的可读安全提示（仅在拦截路径按需查询账号状态与额度，热路径零开销）
    async fn build_unavailable_message(
        &self,
        host: &HostClient,
        client_key_id: &str,
        account_id: &str,
        model: Option<&str>,
        inherited_from: Option<InheritanceSource>,
    ) -> String {
        if !self.config.show_account_unavailable_hint {
            return "The account bound to this session is unavailable.".to_owned();
        }
        let subject = if inherited_from.is_some() {
            "The parent session's bound account"
        } else {
            "The account bound to this session"
        };

        if let Ok(runtime) = host_rpc::auth_get_runtime(host, account_id).await {
            match runtime {
                None => {
                    return format!(
                        "{subject} no longer exists. Migration was blocked by session guard; start a new session."
                    );
                }
                Some(account) if !account.enabled => {
                    return format!(
                        "{subject} is disabled. Migration was blocked by session guard; re-enable the account or start a new session."
                    );
                }
                Some(account)
                    if matches!(
                        account.credential_state.as_str(),
                        "expired" | "banned" | "invalid"
                    ) =>
                {
                    return format!(
                        "{subject} has an unavailable credential ({}). Migration was blocked by session guard; start a new session.",
                        account.credential_state
                    );
                }
                Some(_) => {}
            }
        }

        if let Ok(Some(false)) =
            host_rpc::check_account_access(host, client_key_id, account_id, model).await
        {
            return format!(
                "{subject} is not authorized for this API key or requested model. Start a new session."
            );
        }

        if let Ok(Some(quota)) = host_rpc::quota_details(host, account_id).await
            && quota.limit_reached
        {
            if let Some(reset_hint) = earliest_reset_hint(&quota) {
                return format!(
                    "{subject} has reached its quota limit (resets in {reset_hint}). Migration was blocked by session guard; wait for reset or start a new session."
                );
            }
            return format!(
                "{subject} has reached its quota limit. Migration was blocked by session guard; wait for reset or start a new session."
            );
        }

        format!(
            "{subject} is temporarily unavailable (cooling down, off-shift, or ineligible for this request). Migration was blocked by session guard; wait briefly or start a new session."
        )
    }

    /// 供测试读取指定 `request_id` 的活跃守卫上下文
    #[cfg(test)]
    pub fn active_guard(&self, request_id: &str) -> Option<ActiveRequestGuard> {
        self.active
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(request_id)
            .cloned()
    }

    /// 供测试注入活跃守卫上下文以直接验证 `scheduler` / `retry_policy` 行为
    pub fn insert_active_for_test(&self, request_id: &str, entry: ActiveRequestGuard) {
        self.active
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(request_id.to_owned(), entry);
    }
}

enum RequestDecision {
    Allow(Box<ActiveRequestGuard>),
    Reject { code: &'static str, message: String },
}

enum PostNextRejection {
    UnregisteredHistory,
    AccountUnavailable {
        account_id: String,
        inherited_from: Option<InheritanceSource>,
        requested_model: Option<String>,
    },
}

fn enforce_pinned_account(
    entry: &mut ActiveRequestGuard,
    request: &AccountScheduleRequest,
) -> AccountScheduleDecision {
    let Some(target_account) = entry.pinned_account_id.as_deref() else {
        return AccountScheduleDecision::Delegate;
    };

    // 若绑定记录所属 Provider 与当前调度候选的 Provider 不一致，禁止跨 Provider 迁移
    if entry
        .pinned_provider
        .as_deref()
        .is_some_and(|provider| provider != request.provider)
    {
        entry.rejected_bound_account = Some(target_account.to_owned());
        return AccountScheduleDecision::Reject;
    }

    let target_present = request
        .candidates
        .iter()
        .any(|candidate| candidate.account_id == target_account);
    if !target_present {
        entry.rejected_bound_account = Some(target_account.to_owned());
        return AccountScheduleDecision::Reject;
    }

    let exclude_account_ids: Vec<String> = request
        .candidates
        .iter()
        .filter(|candidate| candidate.account_id != target_account)
        .map(|candidate| candidate.account_id.clone())
        .collect();
    if exclude_account_ids.is_empty() {
        AccountScheduleDecision::Delegate
    } else {
        AccountScheduleDecision::DelegateFiltered {
            exclude_account_ids,
        }
    }
}

fn unregistered_history_message(show_hint: bool, has_explicit_identity: bool) -> &'static str {
    if !show_hint {
        return "Unregistered conversation history is not allowed.";
    }
    if has_explicit_identity {
        "This conversation contains existing history but is not registered with an account on this gateway. Start a new session to avoid cold prefill migration."
    } else {
        "This conversation contains existing history without a registered session binding. Start a new session."
    }
}

fn rewrite_guard_error_response(
    response: &mut MiddlewareResponse,
    protocol: &str,
    transport: MiddlewareTransport,
    code: &str,
    message: &str,
) -> Result<(), PluginFault> {
    let replacement = encode_guard_error_payload(protocol, transport, code, message);
    response.status = 400;
    if transport != MiddlewareTransport::WebSocket {
        response.remove_header("content-type");
        response.append_header("content-type", b"application/json".to_vec());
    }
    if response.body.framing().is_none() {
        let framing = if transport == MiddlewareTransport::WebSocket {
            MiddlewareBodyFraming::JsonDocument
        } else {
            MiddlewareBodyFraming::RawBytes
        };
        response.body =
            MiddlewareBody::from_frames(framing, vec![MiddlewareBodyFrame::new(replacement, true)]);
        return Ok(());
    }
    let body = std::mem::replace(&mut response.body, MiddlewareBody::empty());
    let mut emitted = false;
    response.body = body.map_frames(move |frame| {
        if emitted {
            return Ok(Vec::new());
        }
        emitted = true;
        Ok(vec![MiddlewareBodyFrame::new(
            replacement.clone(),
            frame.terminal,
        )])
    })?;
    Ok(())
}

struct ActiveRequestCleanup {
    service: Arc<SessionGuardService>,
    request_id: String,
}

impl Drop for ActiveRequestCleanup {
    fn drop(&mut self) {
        self.service
            .active
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&self.request_id);
    }
}

/// 在 `request` 阶段收紧本轮宿主冻结执行设置，防止队列失败、原号失效或上游故障时隐式迁号
/// 仅覆写宿主原始设置中已声明的字段，兼容 3.65.0 与 3.68.0+ 的 `deny_unknown_fields` 约束
pub fn tighten_request_settings(settings: &mut Value) {
    let Some(runtime) = settings
        .as_object_mut()
        .and_then(|root| root.get_mut("runtime"))
        .and_then(Value::as_object_mut)
    else {
        return;
    };
    if runtime.contains_key("account_affinity") {
        runtime.insert("account_affinity".to_owned(), json!("strict"));
    }
    if runtime.contains_key("migrate_session_on_account_loss") {
        runtime.insert("migrate_session_on_account_loss".to_owned(), json!(false));
    }
    if runtime.contains_key("switch_account_on_queue_failure") {
        runtime.insert("switch_account_on_queue_failure".to_owned(), json!(false));
    }
    if runtime.contains_key("overload_wait_action") {
        runtime.insert("overload_wait_action".to_owned(), json!("return_error"));
    }
    if runtime.contains_key("max_account_rotations") {
        runtime.insert("max_account_rotations".to_owned(), json!(0));
    }
}

fn earliest_reset_hint(quota: &gateway_plugin_sdk::call::data::QuotaDetails) -> Option<String> {
    let now = i64::try_from(now_unix_ms()).ok()?;
    let reset_ms = quota
        .windows
        .iter()
        .filter(|window| window.limit_reached)
        .filter_map(|window| window.reset_at_ms)
        .filter(|reset| *reset > now)
        .min()?;
    let remaining_secs = u64::try_from((reset_ms - now) / 1000).ok()?;
    if remaining_secs < 60 {
        Some(format!("{}s", remaining_secs.max(1)))
    } else if remaining_secs < 3600 {
        Some(format!("{}m", remaining_secs.div_ceil(60)))
    } else {
        let hours = remaining_secs / 3600;
        let minutes = (remaining_secs % 3600) / 60;
        if minutes == 0 {
            Some(format!("{hours}h"))
        } else {
            Some(format!("{hours}h {minutes}m"))
        }
    }
}

async fn log_guard_block(
    host: &HostClient,
    request_id: &str,
    code: &str,
    protocol: &str,
    has_prior_history: bool,
) {
    let mut fields = BTreeMap::new();
    fields.insert("request_id".to_owned(), json!(request_id));
    fields.insert("code".to_owned(), json!(code));
    fields.insert("protocol".to_owned(), json!(protocol));
    fields.insert("has_prior_history".to_owned(), json!(has_prior_history));
    host_rpc::log_event(host, LogLevel::Warn, "session_guard.blocked", fields).await;
}
