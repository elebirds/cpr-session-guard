//! 会话守卫插件配置解析与默认值定义

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// 对应 `plugin.json` 中 `configurationSchema` 的 5 个会话守卫配置项
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GuardConfig {
    /// 总开关：启用会话守卫
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// 原绑定账号不可用或请求被守卫拦截时，返回具体原因与新建会话提示
    #[serde(default = "default_true")]
    pub show_account_unavailable_hint: bool,
    /// 拒绝携带已有历史对话上下文但未登记归属账号的请求
    #[serde(default = "default_true")]
    pub reject_unregistered_history: bool,
    /// 允许分支（Fork）、子线程和侧边聊天继承来源会话的绑定账号
    #[serde(default = "default_true")]
    pub inherit_branch_and_side_chat: bool,
    /// 拒绝未携带明确会话标识的生成请求
    #[serde(default = "default_true")]
    pub reject_unidentified_requests: bool,
}

impl Default for GuardConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            show_account_unavailable_hint: true,
            reject_unregistered_history: true,
            inherit_branch_and_side_chat: true,
            reject_unidentified_requests: true,
        }
    }
}

impl GuardConfig {
    /// 从宿主握手配置解析守卫参数；空对象按安全默认值生效
    pub fn from_handshake(value: &Value) -> Result<Self, serde_json::Error> {
        if value.is_null() {
            return Ok(Self::default());
        }
        serde_json::from_value(value.clone())
    }
}

const fn default_true() -> bool {
    true
}
