//! 会话守卫独立插件入口：通过 stdin/stdout 承载宿主 RPC v7 会话

use std::process::ExitCode;

use cpr_session_guard::{build_plugin, config::GuardConfig};
use gateway_plugin_sdk::client::{PluginSession, SessionConfig};

#[tokio::main]
async fn main() -> ExitCode {
    let config = SessionConfig {
        maximum_callbacks: 512,
        ..SessionConfig::default()
    };

    let session = match PluginSession::accept(tokio::io::stdin(), tokio::io::stdout(), config).await
    {
        Ok(session) => session,
        Err(_) => return ExitCode::FAILURE,
    };

    let guard_config = match GuardConfig::from_handshake(&session.handshake().configuration) {
        Ok(config) => config,
        Err(_) => return ExitCode::FAILURE,
    };

    let plugin = match build_plugin(guard_config) {
        Ok(plugin) => plugin,
        Err(_) => return ExitCode::FAILURE,
    };

    if session.run(plugin).await.is_err() {
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}
