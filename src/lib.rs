//! 会话守卫插件模块门面，统一暴露给二进制入口与集成测试

pub mod config;
pub mod guard;
pub mod host_rpc;
pub mod protocol;
pub mod state;

use std::sync::Arc;

use gateway_plugin_sdk::{
    PluginFault,
    client::{ComposedPlugin, Empty, PluginBuilder, RequestCall, TypedReply, methods},
};

use crate::{config::GuardConfig, guard::SessionGuardService};

/// 内嵌与 `cpr-plugin package --manifest` 一致的作者清单
pub const AUTHOR_MANIFEST_JSON: &[u8] = include_bytes!("../plugin.json");

/// 组合完整的会话守卫插件处理器集合
pub fn build_plugin(
    config: GuardConfig,
) -> Result<ComposedPlugin, gateway_plugin_sdk::client::AuthorError> {
    let service = Arc::new(SessionGuardService::new(config));

    let middleware_service = Arc::clone(&service);
    let scheduler_service = Arc::clone(&service);
    let retry_service = Arc::clone(&service);
    let observer_service = Arc::clone(&service);

    PluginBuilder::from_json(AUTHOR_MANIFEST_JSON)?
        .middleware(move |call: RequestCall| {
            let service = Arc::clone(&middleware_service);
            async move { service.handle_middleware(call).await }
        })?
        .on(methods::SCHEDULE_ACCOUNT, move |call| {
            let service = Arc::clone(&scheduler_service);
            async move {
                let decision = service.schedule_account(&call.host, &call.request).await;
                Ok::<_, PluginFault>(TypedReply::new(decision))
            }
        })?
        .on(methods::RETRY_DECISION, move |call| {
            let service = Arc::clone(&retry_service);
            async move {
                let decision = service.decide_retry(&call.request);
                Ok::<_, PluginFault>(TypedReply::new(decision))
            }
        })?
        .on(methods::OBSERVE, move |call| {
            let service = Arc::clone(&observer_service);
            async move {
                service.observe_event(&call.request);
                Ok::<_, PluginFault>(TypedReply::new(Empty {}))
            }
        })?
        .build()
}
