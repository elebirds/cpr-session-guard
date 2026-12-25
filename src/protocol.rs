//! 多协议（OpenAI Responses / Anthropic Messages / Chat Completions）请求解析与错误报文编码

use std::collections::BTreeSet;

use gateway_plugin_sdk::call::middleware::{
    MiddlewareBodyFrame, MiddlewareBodyFraming, MiddlewareHeader, MiddlewareTransport,
};
use gateway_plugin_sdk::client::{MiddlewareBody, MiddlewareResponse};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

/// 协议解析提取出的会话身份、谱系、历史结构与前缀指纹事实
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedRequestFacts {
    /// 明确的会话身份；缺失表示请求身份不明
    pub identity: Option<SessionIdentity>,
    /// 本请求自身的逻辑线程 ID，用于登记给后续分支/子线程继承
    pub self_thread_id: Option<String>,
    /// 本请求自身的轮次 ID，用于登记给后续轮次关联继承
    pub self_turn_id: Option<String>,
    /// 显式父线程/分支来源 ID（按优先级排序、已去重且不含自身会话/线程）
    pub parent_thread_ids: Vec<String>,
    /// 显式父轮次/根轮次 ID（按优先级排序、已去重且不含自身轮次）
    pub parent_turn_ids: Vec<String>,
    /// 是否为 Codex 预热请求（`generate: false`）
    pub is_prewarm: bool,
    /// 请求正文是否已包含存量多轮对话历史
    pub has_prior_history: bool,
    /// 历史前缀指纹（仅当 `has_prior_history == true` 时生成，按精确度从高到低排列）
    pub prefix_anchors: Vec<String>,
}

/// 与宿主 OpenAI Provider 亲和键派生算法一致的显式会话身份
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionIdentity {
    /// 身份来源名称，与宿主 `affinity.rs` 保持同域以复用 `host.affinity.lookup`
    pub source: &'static str,
    /// 经 Client Key 隔离后的 64 位 SHA-256 十六进制亲和键
    pub session_key: String,
    /// 原始会话标识仅用于和父线程 ID 去重比较，不进入日志或持久化
    pub raw_id: String,
}

impl SessionIdentity {
    /// 与宿主 `providers/openai/src/credential/affinity.rs` 完全一致的单向派生算法
    #[must_use]
    pub fn derive(source: &'static str, raw_id: &str, client_key_id: &str) -> Self {
        let session_key = derive_host_compatible_affinity_key(source, raw_id, client_key_id);
        Self {
            source,
            session_key,
            raw_id: raw_id.to_owned(),
        }
    }
}

/// 派生与宿主 OpenAI Provider Redis 亲和键完全一致的 64 位十六进制键
#[must_use]
pub fn derive_host_compatible_affinity_key(
    anchor_source: &str,
    anchor: &str,
    client_key_id: &str,
) -> String {
    let inner = opaque_affinity_key(anchor_source, anchor);
    opaque_affinity_key("client-session", &format!("{client_key_id}\0{inner}"))
}

/// 派生线程/轮次/前缀等谱系索引的私有状态键（带前缀区分命名空间内不同实体）
#[must_use]
pub fn derive_lineage_key(kind: &str, client_key_id: &str, value: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"cpr-session-guard-lineage-v1\0");
    hasher.update(kind.as_bytes());
    hasher.update(b"\0");
    hasher.update(client_key_id.as_bytes());
    hasher.update(b"\0");
    hasher.update(value.as_bytes());
    format!("{kind}:{}", hex::encode(hasher.finalize()))
}

fn opaque_affinity_key(domain: &str, value: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"codex-session-affinity-v1\0");
    hasher.update(domain.as_bytes());
    hasher.update(b"\0");
    hasher.update(value.as_bytes());
    hex::encode(hasher.finalize())
}

/// 解析入站模型生成请求的身份、谱系、历史结构与前缀锚点
#[must_use]
pub fn parse_request_facts(
    protocol: &str,
    headers: &[MiddlewareHeader],
    body_bytes: &[u8],
    client_key_id: &str,
) -> ParsedRequestFacts {
    let body_value: Option<Value> = serde_json::from_slice(body_bytes).ok();
    let empty_map = Map::new();
    let body = body_value
        .as_ref()
        .and_then(Value::as_object)
        .unwrap_or(&empty_map);

    let turn_metadata = parse_turn_metadata(body, headers);
    let client_metadata = body.get("client_metadata").and_then(Value::as_object);

    let is_prewarm =
        protocol == "openai" && body.get("generate").and_then(Value::as_bool) == Some(false);

    let self_thread_id = extract_thread_id(body, client_metadata, turn_metadata.as_ref(), headers);
    let self_turn_id = extract_turn_id(body, client_metadata, turn_metadata.as_ref(), headers);

    let identity = extract_explicit_identity(
        protocol,
        body,
        client_metadata,
        turn_metadata.as_ref(),
        headers,
        self_thread_id.as_deref(),
        client_key_id,
    );

    let parent_thread_ids = extract_parent_thread_ids(
        body,
        client_metadata,
        turn_metadata.as_ref(),
        headers,
        identity.as_ref().map(|item| item.raw_id.as_str()),
        self_thread_id.as_deref(),
    );
    let parent_turn_ids = extract_parent_turn_ids(
        body,
        client_metadata,
        turn_metadata.as_ref(),
        self_turn_id.as_deref(),
    );

    let has_prior_history = if is_prewarm {
        false
    } else {
        detect_prior_history(protocol, body)
    };

    let prefix_anchors = if has_prior_history {
        compute_prefix_anchors(protocol, body, client_key_id)
    } else {
        Vec::new()
    };

    ParsedRequestFacts {
        identity,
        self_thread_id,
        self_turn_id,
        parent_thread_ids,
        parent_turn_ids,
        is_prewarm,
        has_prior_history,
        prefix_anchors,
    }
}

fn extract_explicit_identity(
    protocol: &str,
    body: &Map<String, Value>,
    client_metadata: Option<&Map<String, Value>>,
    turn_metadata: Option<&Map<String, Value>>,
    headers: &[MiddlewareHeader],
    self_thread_id: Option<&str>,
    client_key_id: &str,
) -> Option<SessionIdentity> {
    match protocol {
        "openai" => {
            if let Some(session_id) =
                extract_codex_session_id(body, client_metadata, turn_metadata, headers)
            {
                return Some(SessionIdentity::derive(
                    "root-session",
                    &session_id,
                    client_key_id,
                ));
            }
            if let Some(thread_id) = self_thread_id {
                return Some(SessionIdentity::derive(
                    "root-session",
                    thread_id,
                    client_key_id,
                ));
            }
            if let Some(id) = header_value(headers, "x-session-id") {
                return Some(SessionIdentity::derive("x-session-id", id, client_key_id));
            }
            if let Some(id) = header_value(headers, "x-conversation-id") {
                return Some(SessionIdentity::derive(
                    "x-conversation-id",
                    id,
                    client_key_id,
                ));
            }
            if let Some(id) = header_value(headers, "conversation-id")
                .or_else(|| header_value(headers, "conversation_id"))
            {
                return Some(SessionIdentity::derive(
                    "conversation-id",
                    id,
                    client_key_id,
                ));
            }
            if let Some(key) = non_empty_string(body.get("prompt_cache_key")) {
                return Some(SessionIdentity::derive(
                    "client-cache-preference",
                    key,
                    client_key_id,
                ));
            }
            None
        }
        "anthropic" => {
            if let Some(session_id) = extract_claude_session_id(body, headers) {
                return Some(SessionIdentity::derive(
                    "claude-session",
                    &session_id,
                    client_key_id,
                ));
            }
            if let Some(id) = header_value(headers, "x-session-id") {
                return Some(SessionIdentity::derive("x-session-id", id, client_key_id));
            }
            if let Some(id) = header_value(headers, "x-conversation-id") {
                return Some(SessionIdentity::derive(
                    "x-conversation-id",
                    id,
                    client_key_id,
                ));
            }
            if let Some(id) = header_value(headers, "conversation-id")
                .or_else(|| header_value(headers, "conversation_id"))
            {
                return Some(SessionIdentity::derive(
                    "conversation-id",
                    id,
                    client_key_id,
                ));
            }
            None
        }
        "chat_completions" => {
            if let Some(session_id) =
                extract_codex_session_id(body, client_metadata, turn_metadata, headers)
            {
                return Some(SessionIdentity::derive(
                    "root-session",
                    &session_id,
                    client_key_id,
                ));
            }
            if let Some(id) = header_value(headers, "x-session-id") {
                return Some(SessionIdentity::derive("x-session-id", id, client_key_id));
            }
            if let Some(id) = header_value(headers, "x-conversation-id") {
                return Some(SessionIdentity::derive(
                    "x-conversation-id",
                    id,
                    client_key_id,
                ));
            }
            if let Some(id) = header_value(headers, "conversation-id")
                .or_else(|| header_value(headers, "conversation_id"))
            {
                return Some(SessionIdentity::derive(
                    "conversation-id",
                    id,
                    client_key_id,
                ));
            }
            if let Some(key) = non_empty_string(body.get("prompt_cache_key")) {
                return Some(SessionIdentity::derive(
                    "client-cache-preference",
                    key,
                    client_key_id,
                ));
            }
            None
        }
        _ => header_value(headers, "x-session-id")
            .map(|id| SessionIdentity::derive("x-session-id", id, client_key_id))
            .or_else(|| {
                header_value(headers, "x-conversation-id")
                    .map(|id| SessionIdentity::derive("x-conversation-id", id, client_key_id))
            }),
    }
}

fn extract_codex_session_id(
    body: &Map<String, Value>,
    client_metadata: Option<&Map<String, Value>>,
    turn_metadata: Option<&Map<String, Value>>,
    headers: &[MiddlewareHeader],
) -> Option<String> {
    map_string(client_metadata, "session_id")
        .or_else(|| map_string(turn_metadata, "session_id"))
        .or_else(|| non_empty_string(body.get("session_id")))
        .or_else(|| header_value(headers, "session-id"))
        .or_else(|| header_value(headers, "session_id"))
        .or_else(|| {
            body.get("context")
                .and_then(Value::as_object)
                .and_then(|ctx| non_empty_string(ctx.get("session_id")))
        })
        .map(str::to_owned)
}

fn extract_thread_id(
    body: &Map<String, Value>,
    client_metadata: Option<&Map<String, Value>>,
    turn_metadata: Option<&Map<String, Value>>,
    headers: &[MiddlewareHeader],
) -> Option<String> {
    map_string(client_metadata, "thread_id")
        .or_else(|| map_string(turn_metadata, "thread_id"))
        .or_else(|| header_value(headers, "thread-id"))
        .or_else(|| non_empty_string(body.get("thread_id")))
        .map(str::to_owned)
}

fn extract_turn_id(
    body: &Map<String, Value>,
    client_metadata: Option<&Map<String, Value>>,
    turn_metadata: Option<&Map<String, Value>>,
    headers: &[MiddlewareHeader],
) -> Option<String> {
    map_string(turn_metadata, "turn_id")
        .or_else(|| map_string(client_metadata, "turn_id"))
        .or_else(|| header_value(headers, "x-client-turn-id"))
        .or_else(|| non_empty_string(body.get("turn_id")))
        .map(str::to_owned)
}

fn extract_parent_thread_ids(
    body: &Map<String, Value>,
    client_metadata: Option<&Map<String, Value>>,
    turn_metadata: Option<&Map<String, Value>>,
    headers: &[MiddlewareHeader],
    self_session_id: Option<&str>,
    self_thread_id: Option<&str>,
) -> Vec<String> {
    let mut results = Vec::new();
    let mut seen = BTreeSet::new();
    let mut push = |candidate: Option<&str>| {
        let Some(value) = candidate.and_then(valid_identifier) else {
            return;
        };
        if self_session_id == Some(value) || self_thread_id == Some(value) {
            return;
        }
        if seen.insert(value.to_owned()) {
            results.push(value.to_owned());
        }
    };

    for field in [
        "forked_from_thread_id",
        "parent_thread_id",
        "prediction_source_thread_id",
        "guardian_classifier_source_thread_id",
    ] {
        push(map_string(turn_metadata, field));
        push(map_string(client_metadata, field));
        push(non_empty_string(body.get(field)));
    }
    push(header_value(headers, "x-codex-parent-thread-id"));
    push(non_empty_string(body.get("parentThreadId")));
    results
}

fn extract_parent_turn_ids(
    body: &Map<String, Value>,
    client_metadata: Option<&Map<String, Value>>,
    turn_metadata: Option<&Map<String, Value>>,
    self_turn_id: Option<&str>,
) -> Vec<String> {
    let mut results = Vec::new();
    let mut seen = BTreeSet::new();
    let mut push = |candidate: Option<&str>| {
        let Some(value) = candidate.and_then(valid_identifier) else {
            return;
        };
        if self_turn_id == Some(value) {
            return;
        }
        if seen.insert(value.to_owned()) {
            results.push(value.to_owned());
        }
    };
    for field in [
        "root_turn_id",
        "parent_turn_id",
        "prediction_source_turn_id",
    ] {
        push(map_string(turn_metadata, field));
        push(map_string(client_metadata, field));
        push(non_empty_string(body.get(field)));
    }
    results
}

/// 对齐宿主 `gateway-protocol/src/anthropic/session.rs` 的 Claude Code 会话提取规则
fn extract_claude_session_id(
    body: &Map<String, Value>,
    headers: &[MiddlewareHeader],
) -> Option<String> {
    if let Some(session) =
        header_value(headers, "x-claude-code-session-id").and_then(valid_identifier)
    {
        return Some(session.to_owned());
    }
    let user_id = body
        .get("metadata")
        .and_then(Value::as_object)
        .and_then(|meta| non_empty_string(meta.get("user_id")))?;
    if user_id.starts_with('{') {
        let parsed: Value = serde_json::from_str(user_id).ok()?;
        return non_empty_string(parsed.get("session_id"))
            .and_then(valid_identifier)
            .map(str::to_owned);
    }
    let (_, session) = user_id.rsplit_once("_session_")?;
    let session = valid_identifier(session)?;
    session
        .bytes()
        .all(|byte| byte.is_ascii_hexdigit() || byte == b'-')
        .then(|| session.to_owned())
}

fn parse_turn_metadata(
    body: &Map<String, Value>,
    headers: &[MiddlewareHeader],
) -> Option<Map<String, Value>> {
    let client_metadata = body.get("client_metadata").and_then(Value::as_object);
    let raw = map_string(client_metadata, "x-codex-turn-metadata")
        .or_else(|| header_value(headers, "x-codex-turn-metadata"))
        .or_else(|| non_empty_string(body.get("turnMetadata")))
        .or_else(|| non_empty_string(body.get("turn_metadata")))
        .or_else(|| non_empty_string(body.get("x-codex-turn-metadata")))
        .or_else(|| map_string(client_metadata, "turnMetadata"))
        .or_else(|| map_string(client_metadata, "turn_metadata"))?;
    serde_json::from_str::<Value>(raw)
        .ok()
        .and_then(|value| value.as_object().cloned())
}

/// 结构化识别请求是否包含已有历史对话（避免把 Codex 首轮多条 user 环境上下文误判为历史）
fn detect_prior_history(protocol: &str, body: &Map<String, Value>) -> bool {
    match protocol {
        "openai" => {
            if non_empty_string(body.get("previous_response_id")).is_some() {
                return true;
            }
            let Some(items) = body.get("input").and_then(Value::as_array) else {
                return false;
            };
            items.iter().any(is_openai_history_artifact)
        }
        "anthropic" => {
            let Some(messages) = body.get("messages").and_then(Value::as_array) else {
                return false;
            };
            messages.iter().any(is_anthropic_history_artifact)
        }
        "chat_completions" => {
            let Some(messages) = body.get("messages").and_then(Value::as_array) else {
                return false;
            };
            messages.iter().any(is_chat_history_artifact)
        }
        _ => false,
    }
}

fn is_openai_history_artifact(item: &Value) -> bool {
    let Some(object) = item.as_object() else {
        return false;
    };
    if matches!(
        object.get("role").and_then(Value::as_str),
        Some("assistant")
    ) {
        return true;
    }
    let Some(kind) = object.get("type").and_then(Value::as_str) else {
        return false;
    };
    matches!(
        kind,
        "reasoning"
            | "compaction"
            | "compaction_summary"
            | "context_compaction"
            | "compaction_trigger"
            | "item_reference"
            | "agent_message"
            | "mcp_approval_request"
            | "mcp_approval_response"
    ) || kind.ends_with("_call")
        || kind.ends_with("_call_output")
        || kind.ends_with("_output")
}

fn is_anthropic_history_artifact(message: &Value) -> bool {
    let Some(object) = message.as_object() else {
        return false;
    };
    if matches!(
        object.get("role").and_then(Value::as_str),
        Some("assistant")
    ) {
        return true;
    }
    object
        .get("content")
        .and_then(Value::as_array)
        .is_some_and(|blocks| {
            blocks.iter().any(|block| {
                matches!(
                    block.get("type").and_then(Value::as_str),
                    Some(
                        "tool_use"
                            | "tool_result"
                            | "thinking"
                            | "redacted_thinking"
                            | "server_tool_use"
                            | "web_search_tool_result"
                    )
                )
            })
        })
}

fn is_chat_history_artifact(message: &Value) -> bool {
    matches!(
        message.get("role").and_then(Value::as_str),
        Some("assistant" | "tool" | "function")
    )
}

/// 提取多轮历史的前缀锚点（最新分叉点优先，其次首轮模型输出锚点），用于无显式父 ID 的分支/侧边聊天继承
fn compute_prefix_anchors(
    protocol: &str,
    body: &Map<String, Value>,
    client_key_id: &str,
) -> Vec<String> {
    match protocol {
        "openai" => {
            let Some(items) = body.get("input").and_then(Value::as_array) else {
                return Vec::new();
            };
            let first_idx = items.iter().position(is_openai_history_artifact);
            let last_idx = items.iter().rposition(is_openai_history_artifact);
            let system = body
                .get("instructions")
                .and_then(Value::as_str)
                .unwrap_or_default();
            build_prefix_hashes(
                protocol,
                client_key_id,
                system,
                items,
                first_idx,
                last_idx,
                hash_openai_item,
            )
        }
        "anthropic" => {
            let Some(messages) = body.get("messages").and_then(Value::as_array) else {
                return Vec::new();
            };
            let first_idx = messages.iter().position(is_anthropic_history_artifact);
            let last_idx = messages.iter().rposition(is_anthropic_history_artifact);
            let system = canonical_system_text(body.get("system"));
            build_prefix_hashes(
                protocol,
                client_key_id,
                &system,
                messages,
                first_idx,
                last_idx,
                hash_message_item,
            )
        }
        "chat_completions" => {
            let Some(messages) = body.get("messages").and_then(Value::as_array) else {
                return Vec::new();
            };
            let first_idx = messages.iter().position(is_chat_history_artifact);
            let last_idx = messages.iter().rposition(is_chat_history_artifact);
            build_prefix_hashes(
                protocol,
                client_key_id,
                "",
                messages,
                first_idx,
                last_idx,
                hash_message_item,
            )
        }
        _ => Vec::new(),
    }
}

fn build_prefix_hashes(
    protocol: &str,
    client_key_id: &str,
    system: &str,
    items: &[Value],
    first_idx: Option<usize>,
    last_idx: Option<usize>,
    hash_item: fn(&mut Sha256, &Value),
) -> Vec<String> {
    let mut anchors = Vec::new();
    let compute = |tag: &str, end_inclusive: usize| -> String {
        let mut hasher = Sha256::new();
        hasher.update(b"cpr-session-guard-prefix-v1\0");
        hasher.update(protocol.as_bytes());
        hasher.update(b"\0");
        hasher.update(tag.as_bytes());
        hasher.update(b"\0");
        hasher.update(client_key_id.as_bytes());
        hasher.update(b"\0");
        hash_len_str(&mut hasher, system);
        for item in &items[..=end_inclusive] {
            hash_item(&mut hasher, item);
        }
        format!("p:{}", hex::encode(hasher.finalize()))
    };
    if let Some(last) = last_idx {
        anchors.push(compute("latest", last));
    }
    if let Some(first) = first_idx {
        let first_hash = compute("first", first);
        if !anchors.contains(&first_hash) {
            anchors.push(first_hash);
        }
    }
    anchors
}

fn canonical_system_text(system: Option<&Value>) -> String {
    match system {
        Some(Value::String(text)) => text.clone(),
        Some(Value::Array(parts)) => parts
            .iter()
            .filter_map(|part| part.get("text").and_then(Value::as_str))
            .collect::<Vec<_>>()
            .join("\n"),
        _ => String::new(),
    }
}

fn hash_openai_item(hasher: &mut Sha256, item: &Value) {
    hasher.update(b"\x1e");
    let kind = item.get("type").and_then(Value::as_str).unwrap_or("");
    let role = item.get("role").and_then(Value::as_str).unwrap_or("");
    hash_len_str(hasher, kind);
    hash_len_str(hasher, role);
    if let Some(call_id) = item.get("call_id").and_then(Value::as_str) {
        hash_len_str(hasher, call_id);
    }
    if let Some(name) = item.get("name").and_then(Value::as_str) {
        hash_len_str(hasher, name);
    }
    if let Some(arguments) = item.get("arguments").and_then(Value::as_str) {
        hash_len_str(hasher, arguments);
    }
    if let Some(output) = item.get("output") {
        hash_text_or_json(hasher, output);
    }
    if let Some(content) = item.get("content") {
        hash_text_or_json(hasher, content);
    }
    if let Some(encrypted) = item.get("encrypted_content").and_then(Value::as_str) {
        hash_len_str(hasher, encrypted);
    }
}

fn hash_message_item(hasher: &mut Sha256, message: &Value) {
    hasher.update(b"\x1e");
    let role = message.get("role").and_then(Value::as_str).unwrap_or("");
    hash_len_str(hasher, role);
    if let Some(tool_call_id) = message.get("tool_call_id").and_then(Value::as_str) {
        hash_len_str(hasher, tool_call_id);
    }
    if let Some(content) = message.get("content") {
        hash_text_or_json(hasher, content);
    }
    if let Some(tool_calls) = message.get("tool_calls") {
        hash_text_or_json(hasher, tool_calls);
    }
}

fn hash_text_or_json(hasher: &mut Sha256, value: &Value) {
    match value {
        Value::String(text) => hash_len_str(hasher, text),
        Value::Array(items) => {
            hasher.update((items.len() as u64).to_be_bytes());
            for entry in items {
                if let Some(text) = entry.get("text").and_then(Value::as_str) {
                    hash_len_str(hasher, text);
                } else if let Some(id) = entry.get("id").and_then(Value::as_str) {
                    hash_len_str(hasher, id);
                    if let Some(name) = entry.get("name").and_then(Value::as_str) {
                        hash_len_str(hasher, name);
                    }
                    if let Some(input) = entry.get("input") {
                        hash_len_str(hasher, &input.to_string());
                    }
                } else if let Some(tool_use_id) = entry.get("tool_use_id").and_then(Value::as_str) {
                    hash_len_str(hasher, tool_use_id);
                    if let Some(content) = entry.get("content") {
                        hash_text_or_json(hasher, content);
                    }
                } else {
                    hash_len_str(hasher, &entry.to_string());
                }
            }
        }
        other => hash_len_str(hasher, &other.to_string()),
    }
}

fn hash_len_str(hasher: &mut Sha256, value: &str) {
    hasher.update((value.len() as u64).to_be_bytes());
    hasher.update(value.as_bytes());
}

/// 按协议与传输形态编码守卫拒绝响应正文
#[must_use]
pub fn encode_guard_error_payload(
    protocol: &str,
    transport: MiddlewareTransport,
    code: &str,
    message: &str,
) -> Vec<u8> {
    let payload = if transport == MiddlewareTransport::WebSocket {
        json!({
            "type": "error",
            "status": 400,
            "error": {
                "type": "invalid_request_error",
                "code": code,
                "message": message,
            }
        })
    } else if protocol == "anthropic" {
        json!({
            "type": "error",
            "error": {
                "type": "invalid_request_error",
                "message": message,
            }
        })
    } else {
        json!({
            "error": {
                "type": "invalid_request_error",
                "code": code,
                "message": message,
            }
        })
    };
    serde_json::to_vec(&payload).unwrap_or_else(|_| {
        b"{\"error\":{\"message\":\"Request rejected by session guard.\"}}".to_vec()
    })
}

/// 构造不调用 `next` 的 400 短路响应，严格匹配宿主 `framing_for_response` 边界
#[must_use]
pub fn direct_guard_error_response(
    protocol: &str,
    transport: MiddlewareTransport,
    code: &str,
    message: &str,
) -> MiddlewareResponse {
    let payload = encode_guard_error_payload(protocol, transport, code, message);
    let (framing, headers) = if transport == MiddlewareTransport::WebSocket {
        (MiddlewareBodyFraming::JsonDocument, Vec::new())
    } else {
        (
            MiddlewareBodyFraming::RawBytes,
            vec![MiddlewareHeader {
                name: "content-type".to_owned(),
                value: b"application/json".to_vec(),
            }],
        )
    };
    MiddlewareResponse::direct(
        protocol,
        400,
        headers,
        MiddlewareBody::from_frames(framing, vec![MiddlewareBodyFrame::new(payload, true)]),
    )
}

fn header_value<'a>(headers: &'a [MiddlewareHeader], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|header| header.name.eq_ignore_ascii_case(name))
        .and_then(|header| std::str::from_utf8(&header.value).ok())
        .map(str::trim)
        .filter(|value| !value.is_empty())
}

fn map_string<'a>(map: Option<&'a Map<String, Value>>, key: &str) -> Option<&'a str> {
    non_empty_string(map?.get(key))
}

fn non_empty_string(value: Option<&Value>) -> Option<&str> {
    value
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
}

fn valid_identifier(value: &str) -> Option<&str> {
    let value = value.trim();
    if value.is_empty() || value.len() > 256 || value.chars().any(char::is_control) {
        return None;
    }
    Some(value)
}
