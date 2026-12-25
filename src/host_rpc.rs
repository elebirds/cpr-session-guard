//! 宿主回调的类型化封装，统一收敛私有状态、原生亲和、账号运行态与日志调用

use std::collections::BTreeMap;

use gateway_plugin_sdk::{
    ErrorCode, PluginFault,
    call::{
        data::{AccessQuery, QuotaDetails, QuotaFactsQuery},
        host::{
            self, AffinityLookupRequest, AffinityLookupResult, AuthGetRequest, AuthRuntimeAccount,
            LogLevel, LogRequest, StateDeleteRequest, StateDeleteResult, StateGetRequest,
            StateGetResult, StatePutRequest, StatePutResult, StateRecord,
        },
    },
    client::{HostClient, SessionError},
};
use serde_json::{Value, json};

pub const SESSIONS_NAMESPACE: &str = "sessions";
pub const LINEAGE_NAMESPACE: &str = "lineage";

/// 读取插件私有状态记录
pub async fn state_get(
    host: &HostClient,
    namespace: &str,
    key: &str,
) -> Result<Option<StateRecord>, PluginFault> {
    let params = serde_json::to_value(StateGetRequest {
        namespace: namespace.to_owned(),
        key: key.to_owned(),
    })
    .map_err(|_| invalid_payload())?;
    let reply = host
        .call(host::STATE_GET, params, Vec::new())
        .await
        .map_err(SessionError::into_plugin_fault)?;
    let parsed: StateGetResult =
        serde_json::from_value(reply.result).map_err(|_| invalid_payload())?;
    Ok(parsed.record)
}

/// 以精确版本条件写入插件私有状态记录
pub async fn state_put(
    host: &HostClient,
    namespace: &str,
    key: &str,
    value: Value,
    expected_version: Option<u64>,
) -> Result<u64, PluginFault> {
    let params = serde_json::to_value(StatePutRequest {
        namespace: namespace.to_owned(),
        key: key.to_owned(),
        value,
        expected_version,
    })
    .map_err(|_| invalid_payload())?;
    let reply = host
        .call(host::STATE_PUT, params, Vec::new())
        .await
        .map_err(SessionError::into_plugin_fault)?;
    let parsed: StatePutResult =
        serde_json::from_value(reply.result).map_err(|_| invalid_payload())?;
    Ok(parsed.version)
}

/// 删除指定版本的私有状态记录
#[allow(dead_code)]
pub async fn state_delete(
    host: &HostClient,
    namespace: &str,
    key: &str,
    expected_version: u64,
) -> Result<bool, PluginFault> {
    let params = serde_json::to_value(StateDeleteRequest {
        namespace: namespace.to_owned(),
        key: key.to_owned(),
        expected_version,
    })
    .map_err(|_| invalid_payload())?;
    let reply = host
        .call(host::STATE_DELETE, params, Vec::new())
        .await
        .map_err(SessionError::into_plugin_fault)?;
    let parsed: StateDeleteResult =
        serde_json::from_value(reply.result).map_err(|_| invalid_payload())?;
    Ok(parsed.deleted)
}

/// 查询宿主 Redis 中已持久化的原生会话亲和绑定
pub async fn affinity_lookup(
    host: &HostClient,
    provider: &str,
    key: &str,
) -> Result<Option<String>, PluginFault> {
    let params = serde_json::to_value(AffinityLookupRequest {
        provider: provider.to_owned(),
        key: key.to_owned(),
    })
    .map_err(|_| invalid_payload())?;
    let reply = host
        .call(host::AFFINITY_LOOKUP, params, Vec::new())
        .await
        .map_err(SessionError::into_plugin_fault)?;
    let parsed: AffinityLookupResult =
        serde_json::from_value(reply.result).map_err(|_| invalid_payload())?;
    Ok(parsed.account_id)
}

/// 查询单个账号的运行投影（不含原始凭据），用于解释原账号不可用的具体原因
pub async fn auth_get_runtime(
    host: &HostClient,
    account_id: &str,
) -> Result<Option<AuthRuntimeAccount>, PluginFault> {
    let payload = serde_json::to_vec(&AuthGetRequest {
        account_id: account_id.to_owned(),
    })
    .map_err(|_| invalid_payload())?;
    match host.call(host::AUTH_GET_RUNTIME, json!({}), payload).await {
        Ok(reply) => {
            if reply.result != json!({}) {
                return Err(invalid_payload());
            }
            let account: AuthRuntimeAccount =
                serde_json::from_slice(&reply.payload).map_err(|_| invalid_payload())?;
            Ok(Some(account))
        }
        Err(SessionError::Remote(fault))
            if matches!(fault.code, ErrorCode::Rejected | ErrorCode::InvalidInput) =>
        {
            Ok(None)
        }
        Err(error) => Err(error.into_plugin_fault()),
    }
}

/// 查询单个账号已有额度快照（不触发上游刷新）
pub async fn quota_details(
    host: &HostClient,
    account_id: &str,
) -> Result<Option<QuotaDetails>, PluginFault> {
    match host
        .quota_details(QuotaFactsQuery {
            account_id: account_id.to_owned(),
        })
        .await
    {
        Ok(details) => Ok(Some(details)),
        Err(fault) if matches!(fault.code, ErrorCode::Rejected | ErrorCode::InvalidInput) => {
            Ok(None)
        }
        Err(fault) => Err(fault),
    }
}

/// 查询当前 Client Key 是否仍被授权访问目标账号与上游模型
pub async fn check_account_access(
    host: &HostClient,
    client_key_id: &str,
    account_id: &str,
    upstream_model: Option<&str>,
) -> Result<Option<bool>, PluginFault> {
    match host
        .check_access(AccessQuery {
            client_key_id: client_key_id.to_owned(),
            account_ids: vec![account_id.to_owned()],
            upstream_model: upstream_model.map(str::to_owned),
        })
        .await
    {
        Ok(facts) => Ok(facts.accounts.first().map(|entry| entry.allowed)),
        Err(_) => Ok(None),
    }
}

/// 向宿主写入脱敏结构化日志；忽略预算耗尽或非关键失败
pub async fn log_event(
    host: &HostClient,
    level: LogLevel,
    event: &str,
    fields: BTreeMap<String, Value>,
) {
    let Ok(params) = serde_json::to_value(LogRequest {
        event: event.to_owned(),
        level,
        fields,
    }) else {
        return;
    };
    let _ = host.call(host::LOG, params, Vec::new()).await;
}

fn invalid_payload() -> PluginFault {
    PluginFault::new(ErrorCode::InvalidInput, "invalid host callback payload")
}
