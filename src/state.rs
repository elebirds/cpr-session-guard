//! 有界内存缓存、插件私有状态持久化与宿主原生亲和回查

use std::{
    collections::{HashMap, VecDeque},
    sync::RwLock,
    time::{SystemTime, UNIX_EPOCH},
};

use gateway_plugin_sdk::{ErrorCode, PluginFault, client::HostClient};
use serde::{Deserialize, Serialize};

use crate::{
    host_rpc::{self, LINEAGE_NAMESPACE, SESSIONS_NAMESPACE},
    protocol::{derive_host_compatible_affinity_key, derive_lineage_key},
};

const MAX_SESSION_CACHE_ENTRIES: usize = 16_384;
const MAX_LINEAGE_CACHE_ENTRIES: usize = 32_768;
const MAX_REQUEST_SESSION_INDEX_ENTRIES: usize = 16_384;

/// 持久化在 `sessions` 命名空间中的会话归属与热态记录
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionRecord {
    pub account_id: String,
    pub provider: String,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
    #[serde(default)]
    pub last_warm_at_ms: Option<u64>,
    #[serde(default)]
    pub last_cached_ratio_bp: Option<u16>,
}

/// 持久化在 `lineage` 命名空间中的线程/轮次/前缀继承记录
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LineageRecord {
    #[serde(default)]
    pub session_key: Option<String>,
    #[serde(default)]
    pub account_id: Option<String>,
    #[serde(default)]
    pub provider: Option<String>,
    #[serde(default)]
    pub ambiguous: bool,
    pub updated_at_ms: u64,
}

#[derive(Debug, Clone)]
struct CachedEntry<T> {
    value: T,
    version: Option<u64>,
}

/// 进程内有界 FIFO/LRU 缓存，防止长时间运行导致内存无界增长
#[derive(Debug)]
pub struct BoundedCache<K, V> {
    capacity: usize,
    entries: HashMap<K, V>,
    order: VecDeque<K>,
}

impl<K, V> BoundedCache<K, V>
where
    K: Clone + Eq + std::hash::Hash,
{
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            entries: HashMap::new(),
            order: VecDeque::new(),
        }
    }

    pub fn get(&self, key: &K) -> Option<&V> {
        self.entries.get(key)
    }

    pub fn get_mut(&mut self, key: &K) -> Option<&mut V> {
        self.entries.get_mut(key)
    }

    pub fn insert(&mut self, key: K, value: V) {
        if let Some(existing) = self.entries.get_mut(&key) {
            *existing = value;
            return;
        }
        while self.entries.len() >= self.capacity {
            if let Some(evicted) = self.order.pop_front() {
                self.entries.remove(&evicted);
            } else {
                break;
            }
        }
        self.order.push_back(key.clone());
        self.entries.insert(key, value);
    }
}

/// 继承命中来源，供结构化日志与提示文案使用
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InheritanceSource {
    ParentThread,
    ParentTurn,
    HistoryPrefix,
}

impl InheritanceSource {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ParentThread => "parent_thread",
            Self::ParentTurn => "parent_turn",
            Self::HistoryPrefix => "history_prefix",
        }
    }
}

/// 解析出的会话或继承归属结果
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedBinding {
    pub account_id: String,
    pub provider: String,
    pub source_session_key: Option<String>,
    pub inherited_from: Option<InheritanceSource>,
}

/// 管理会话绑定缓存、谱系索引及宿主持久化同步
pub struct SessionStore {
    sessions: RwLock<BoundedCache<String, CachedEntry<SessionRecord>>>,
    lineage: RwLock<BoundedCache<String, CachedEntry<LineageRecord>>>,
    request_sessions: RwLock<BoundedCache<String, String>>,
}

impl Default for SessionStore {
    fn default() -> Self {
        Self::new()
    }
}

impl SessionStore {
    #[must_use]
    pub fn new() -> Self {
        Self {
            sessions: RwLock::new(BoundedCache::new(MAX_SESSION_CACHE_ENTRIES)),
            lineage: RwLock::new(BoundedCache::new(MAX_LINEAGE_CACHE_ENTRIES)),
            request_sessions: RwLock::new(BoundedCache::new(MAX_REQUEST_SESSION_INDEX_ENTRIES)),
        }
    }

    /// 供单元测试预置内存会话绑定，无需真实宿主连接
    pub fn seed_session_in_memory(&self, session_key: &str, record: SessionRecord) {
        self.sessions
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(
                session_key.to_owned(),
                CachedEntry {
                    value: record,
                    version: None,
                },
            );
    }

    /// 供单元测试预置谱系/前缀继承记录
    pub fn seed_lineage_in_memory(&self, lineage_key: &str, record: LineageRecord) {
        self.lineage
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(
                lineage_key.to_owned(),
                CachedEntry {
                    value: record,
                    version: None,
                },
            );
    }

    /// 仅从内存缓存读取会话（供测试和热路径查询）
    #[must_use]
    pub fn get_session_in_memory(&self, session_key: &str) -> Option<SessionRecord> {
        self.sessions
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&session_key.to_owned())
            .map(|entry| entry.value.clone())
    }

    /// 记录 `request_id -> session_key` 关联，供异步 `observer` 更新热缓存时间
    pub fn remember_request_session(&self, request_id: &str, session_key: &str) {
        self.request_sessions
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(request_id.to_owned(), session_key.to_owned());
    }

    /// `observer` 收到完成事件后更新内存中的热缓存时间戳与实测缓存命中率
    pub fn record_warm_observation(
        &self,
        request_id: &str,
        completed_at_ms: u64,
        cached_ratio_bp: Option<u16>,
    ) {
        let session_key = self
            .request_sessions
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&request_id.to_owned())
            .cloned();
        let Some(session_key) = session_key else {
            return;
        };
        let mut guard = self
            .sessions
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(entry) = guard.get_mut(&session_key) {
            entry.value.last_warm_at_ms = Some(completed_at_ms);
            if let Some(ratio) = cached_ratio_bp {
                entry.value.last_cached_ratio_bp = Some(ratio);
            }
        }
    }

    /// 两级查找插件自有会话绑定：进程内存 → 插件 `host.state`（宿主 Redis 亲和改在 `Stage::Scheduling` 核查）
    pub async fn lookup_session(
        &self,
        host: &HostClient,
        session_key: &str,
    ) -> Result<Option<ResolvedBinding>, PluginFault> {
        if let Some(record) = self.get_session_in_memory(session_key) {
            return Ok(Some(ResolvedBinding {
                account_id: record.account_id,
                provider: record.provider,
                source_session_key: Some(session_key.to_owned()),
                inherited_from: None,
            }));
        }

        let state_key = session_state_key(session_key);
        if let Some(state_record) =
            host_rpc::state_get(host, SESSIONS_NAMESPACE, &state_key).await?
            && let Ok(parsed) = serde_json::from_value::<SessionRecord>(state_record.value)
        {
            self.sessions
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .insert(
                    session_key.to_owned(),
                    CachedEntry {
                        value: parsed.clone(),
                        version: Some(state_record.version),
                    },
                );
            return Ok(Some(ResolvedBinding {
                account_id: parsed.account_id,
                provider: parsed.provider,
                source_session_key: Some(session_key.to_owned()),
                inherited_from: None,
            }));
        }

        Ok(None)
    }

    /// 在 `Stage::Scheduling` 收编宿主原生 Redis 会话绑定，写入内存并尽力持久化到 `sessions`
    pub async fn adopt_session(
        &self,
        host: &HostClient,
        session_key: &str,
        account_id: &str,
        provider: &str,
    ) {
        let already_persisted = {
            let guard = self
                .sessions
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            matches!(
                guard.get(&session_key.to_owned()),
                Some(existing)
                    if existing.value.account_id == account_id
                        && existing.value.provider == provider
                        && existing.version.is_some()
            )
        };
        if already_persisted {
            return;
        }
        let now = now_unix_ms();
        let adopted = SessionRecord {
            account_id: account_id.to_owned(),
            provider: provider.to_owned(),
            created_at_ms: now,
            updated_at_ms: now,
            last_warm_at_ms: None,
            last_cached_ratio_bp: None,
        };
        self.persist_session_best_effort(host, session_key, adopted)
            .await;
    }

    /// 双层解析分支（Fork）、子线程与侧边聊天的继承归属：显式谱系优先，其次历史前缀指纹
    pub async fn resolve_inherited_binding(
        &self,
        host: &HostClient,
        client_key_id: &str,
        parent_thread_ids: &[String],
        parent_turn_ids: &[String],
        prefix_anchors: &[String],
    ) -> Result<Option<ResolvedBinding>, PluginFault> {
        for parent_thread in parent_thread_ids {
            let lineage_key = derive_lineage_key("t", client_key_id, parent_thread);
            if let Some(binding) = self
                .resolve_lineage_entry(host, &lineage_key, InheritanceSource::ParentThread)
                .await?
            {
                return Ok(Some(binding));
            }
            // Codex 根线程的 thread_id 等于 session_id，同步回查插件自有根会话记录
            let root_key =
                derive_host_compatible_affinity_key("root-session", parent_thread, client_key_id);
            if let Some(mut binding) = self.lookup_session(host, &root_key).await? {
                binding.inherited_from = Some(InheritanceSource::ParentThread);
                return Ok(Some(binding));
            }
        }

        for parent_turn in parent_turn_ids {
            let lineage_key = derive_lineage_key("u", client_key_id, parent_turn);
            if let Some(binding) = self
                .resolve_lineage_entry(host, &lineage_key, InheritanceSource::ParentTurn)
                .await?
            {
                return Ok(Some(binding));
            }
        }

        for anchor in prefix_anchors {
            if let Some(binding) = self
                .resolve_lineage_entry(host, anchor, InheritanceSource::HistoryPrefix)
                .await?
            {
                return Ok(Some(binding));
            }
        }

        Ok(None)
    }

    async fn resolve_lineage_entry(
        &self,
        host: &HostClient,
        lineage_key: &str,
        source: InheritanceSource,
    ) -> Result<Option<ResolvedBinding>, PluginFault> {
        let Some(record) = self.load_lineage(host, lineage_key).await? else {
            return Ok(None);
        };
        if record.ambiguous {
            return Ok(None);
        }
        if let Some(session_key) = record.session_key.as_deref()
            && let Some(mut resolved) = self.lookup_session(host, session_key).await?
        {
            resolved.inherited_from = Some(source);
            return Ok(Some(resolved));
        }
        if let (Some(account_id), Some(provider)) = (record.account_id, record.provider) {
            return Ok(Some(ResolvedBinding {
                account_id,
                provider,
                source_session_key: record.session_key,
                inherited_from: Some(source),
            }));
        }
        Ok(None)
    }

    async fn load_lineage(
        &self,
        host: &HostClient,
        lineage_key: &str,
    ) -> Result<Option<LineageRecord>, PluginFault> {
        if let Some(cached) = self
            .lineage
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&lineage_key.to_owned())
            .cloned()
        {
            return Ok(Some(cached.value));
        }
        let Some(state_record) = host_rpc::state_get(host, LINEAGE_NAMESPACE, lineage_key).await?
        else {
            return Ok(None);
        };
        let Ok(parsed) = serde_json::from_value::<LineageRecord>(state_record.value) else {
            return Ok(None);
        };
        self.lineage
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(
                lineage_key.to_owned(),
                CachedEntry {
                    value: parsed.clone(),
                    version: Some(state_record.version),
                },
            );
        Ok(Some(parsed))
    }

    /// 登记会话绑定及关联的线程、轮次与前缀指纹；已有相同绑定时不重复写库
    #[allow(clippy::too_many_arguments)]
    pub async fn register_admission(
        &self,
        host: &HostClient,
        client_key_id: &str,
        session_key: Option<&str>,
        account_id: &str,
        provider: &str,
        self_thread_id: Option<&str>,
        self_turn_id: Option<&str>,
        prefix_anchors: &[String],
    ) {
        let now = now_unix_ms();
        if let Some(session_key) = session_key {
            let needs_write = {
                let guard = self
                    .sessions
                    .read()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                !matches!(
                    guard.get(&session_key.to_owned()),
                    Some(existing)
                        if existing.value.account_id == account_id
                            && existing.value.provider == provider
                            && existing.version.is_some()
                )
            };
            if needs_write {
                let record = SessionRecord {
                    account_id: account_id.to_owned(),
                    provider: provider.to_owned(),
                    created_at_ms: now,
                    updated_at_ms: now,
                    last_warm_at_ms: None,
                    last_cached_ratio_bp: None,
                };
                self.persist_session_best_effort(host, session_key, record)
                    .await;
            }
        }

        if let Some(thread_id) = self_thread_id {
            let key = derive_lineage_key("t", client_key_id, thread_id);
            self.persist_lineage_best_effort(
                host,
                &key,
                session_key,
                account_id,
                provider,
                false,
                now,
            )
            .await;
        }
        if let Some(turn_id) = self_turn_id {
            let key = derive_lineage_key("u", client_key_id, turn_id);
            self.persist_lineage_best_effort(
                host,
                &key,
                session_key,
                account_id,
                provider,
                false,
                now,
            )
            .await;
        }
        for anchor in prefix_anchors {
            self.persist_lineage_best_effort(
                host,
                anchor,
                session_key,
                account_id,
                provider,
                true,
                now,
            )
            .await;
        }
    }

    async fn persist_session_best_effort(
        &self,
        host: &HostClient,
        session_key: &str,
        record: SessionRecord,
    ) {
        let state_key = session_state_key(session_key);
        let current = self
            .sessions
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&session_key.to_owned())
            .cloned();
        let (expected_version, merged) = match current {
            Some(existing) => (
                existing.version,
                SessionRecord {
                    created_at_ms: existing.value.created_at_ms,
                    last_warm_at_ms: existing.value.last_warm_at_ms.or(record.last_warm_at_ms),
                    last_cached_ratio_bp: existing
                        .value
                        .last_cached_ratio_bp
                        .or(record.last_cached_ratio_bp),
                    ..record
                },
            ),
            None => (None, record),
        };
        let Ok(value) = serde_json::to_value(&merged) else {
            return;
        };
        let version = match host_rpc::state_put(
            host,
            SESSIONS_NAMESPACE,
            &state_key,
            value.clone(),
            expected_version,
        )
        .await
        {
            Ok(version) => Some(version),
            Err(fault) if fault.code == ErrorCode::Conflict => {
                // 并发写入冲突时读回最新版本号再按条件提交一次
                if let Ok(Some(latest)) =
                    host_rpc::state_get(host, SESSIONS_NAMESPACE, &state_key).await
                {
                    if let Ok(existing) = serde_json::from_value::<SessionRecord>(latest.value)
                        && existing.account_id == merged.account_id
                        && existing.provider == merged.provider
                    {
                        Some(latest.version)
                    } else {
                        host_rpc::state_put(
                            host,
                            SESSIONS_NAMESPACE,
                            &state_key,
                            value,
                            Some(latest.version),
                        )
                        .await
                        .ok()
                    }
                } else {
                    None
                }
            }
            Err(_) => None,
        };
        self.sessions
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(
                session_key.to_owned(),
                CachedEntry {
                    value: merged,
                    version,
                },
            );
    }

    /// 写入线程/轮次/前缀索引；`detect_collision = true` 时若不同账号撞车同一前缀则标记 `ambiguous`
    #[allow(clippy::too_many_arguments)]
    async fn persist_lineage_best_effort(
        &self,
        host: &HostClient,
        lineage_key: &str,
        session_key: Option<&str>,
        account_id: &str,
        provider: &str,
        detect_collision: bool,
        now: u64,
    ) {
        let existing_cached = self
            .lineage
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&lineage_key.to_owned())
            .cloned();

        let (expected_version, next_record) = match existing_cached {
            Some(existing) => {
                if existing.value.ambiguous {
                    return;
                }
                if existing.value.account_id.as_deref() == Some(account_id)
                    && existing.value.provider.as_deref() == Some(provider)
                    && existing.version.is_some()
                {
                    return;
                }
                if detect_collision
                    && existing
                        .value
                        .account_id
                        .as_deref()
                        .is_some_and(|bound| bound != account_id)
                {
                    (
                        existing.version,
                        LineageRecord {
                            session_key: None,
                            account_id: None,
                            provider: None,
                            ambiguous: true,
                            updated_at_ms: now,
                        },
                    )
                } else {
                    (
                        existing.version,
                        LineageRecord {
                            session_key: session_key.map(str::to_owned),
                            account_id: Some(account_id.to_owned()),
                            provider: Some(provider.to_owned()),
                            ambiguous: false,
                            updated_at_ms: now,
                        },
                    )
                }
            }
            None => (
                None,
                LineageRecord {
                    session_key: session_key.map(str::to_owned),
                    account_id: Some(account_id.to_owned()),
                    provider: Some(provider.to_owned()),
                    ambiguous: false,
                    updated_at_ms: now,
                },
            ),
        };

        let Ok(value) = serde_json::to_value(&next_record) else {
            return;
        };
        let mut final_record = next_record;
        let version = match host_rpc::state_put(
            host,
            LINEAGE_NAMESPACE,
            lineage_key,
            value,
            expected_version,
        )
        .await
        {
            Ok(version) => Some(version),
            Err(fault) if fault.code == ErrorCode::Conflict => {
                if let Ok(Some(latest)) =
                    host_rpc::state_get(host, LINEAGE_NAMESPACE, lineage_key).await
                    && let Ok(remote) = serde_json::from_value::<LineageRecord>(latest.value)
                {
                    if remote.ambiguous
                        || (remote.account_id.as_deref() == Some(account_id)
                            && remote.provider.as_deref() == Some(provider))
                    {
                        final_record = remote;
                        Some(latest.version)
                    } else if detect_collision {
                        let ambiguous = LineageRecord {
                            session_key: None,
                            account_id: None,
                            provider: None,
                            ambiguous: true,
                            updated_at_ms: now,
                        };
                        let encoded = serde_json::to_value(&ambiguous).ok();
                        final_record = ambiguous;
                        match encoded {
                            Some(encoded) => host_rpc::state_put(
                                host,
                                LINEAGE_NAMESPACE,
                                lineage_key,
                                encoded,
                                Some(latest.version),
                            )
                            .await
                            .ok(),
                            None => None,
                        }
                    } else {
                        None
                    }
                } else {
                    None
                }
            }
            Err(_) => None,
        };
        self.lineage
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(
                lineage_key.to_owned(),
                CachedEntry {
                    value: final_record,
                    version,
                },
            );
    }
}

fn session_state_key(session_key: &str) -> String {
    format!("s:{session_key}")
}

#[must_use]
pub fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| {
            u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
        })
}
