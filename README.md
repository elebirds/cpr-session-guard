# CPR 会话守卫插件（`community.session-guard`）

适用于 [codex-proxy-rs](https://github.com/zyycn/codex-proxy-rs) 的独立网关插件，用于保护多账号池下的会话亲和与热缓存，规避「无热缓存的全量历史灌入（Cold Prefill）」及隐式迁号风险。

## 功能特性

- **拒绝未登记历史对话**：对携带多轮历史上下文、但未在插件持久状态或宿主亲和表中登记归属的请求返回明确 `400` 提示（`unregistered_session_history`），避免冷历史直接灌入陌生账号。
- **严格锁定会话归属**：通过 `scheduler v4` 与 `retry_policy v2` 锁定已登记会话的原绑定账号，原号额度耗尽或不可用时阻止跨账号漂移，并可选向客户端返回明确提示。
- **分支与侧边聊天继承**：支持通过显式父线程谱系（`forked_from_thread_id` / `parent_thread_id` 等）及历史前缀指纹，让分支对话和侧边聊天自动继承原会话账号。
- **身份不明请求拦截**：拦截未携带明确会话标识的生成请求（`count_tokens` 等非生成辅助操作不受影响）。
- **多协议与双传输支持**：兼容 OpenAI Responses、Anthropic Messages、Chat Completions，同时覆盖 HTTP/SSE 与 WebSocket 传输。

## 兼容性

- **宿主版本声明**：`engines.codex-proxy-rs: "<4.0.0"`（协议 `RPC v7`、清单 `v2`、`middleware v6`、`scheduler v4`、`retry_policy v2`、`observer v2`，兼容 CPR `v3.65.0` 及以上正式版至 `<4.0.0`）。
  > 注：受 Rust `semver` 规则限制，`<4.0.0` 不会自动匹配带 `-rc.*` 后缀的预发行版；若宿主运行 RC 版本，在 CPR 后台确认一次兼容提醒即可正常启动。
- **支持平台**：Release 预构建提供 `x86_64-unknown-linux-gnu`（Debian 12 / glibc 2.36+，匹配官方 Docker 镜像）。

## 安装方式

### 方式一：在 CPR 后台从 GitHub 安装（推荐）

1. 打开 CPR 管理后台 → **插件** → **安装插件** → **GitHub 仓库**。
2. 仓库填写：`elebirds/cpr-session-guard`，标签留空（自动获取最新正式 Release）。
3. 核对来源与能力清单后安装启用，按需调整默认开启的 5 项开关。

### 方式二：手动上传 Release 安装包

前往本仓库 [Releases](https://github.com/elebirds/cpr-session-guard/releases) 下载对应平台的 `.tar.gz` 与 `.sha256`，在 CPR 后台上传安装。

## 配置项

安装后宿主自动渲染 5 项布尔开关（默认全部开启）：

| 字段 | 界面标题 | 行为 |
| --- | --- | --- |
| `enabled` | 启用会话守卫 | 插件总开关 |
| `showAccountUnavailableHint` | 显示账号不可用提示 | 原绑定账号不可用或守卫拦截时返回明确原因与新建会话提示 |
| `rejectUnregisteredHistory` | 拒绝未登记的历史对话 | 拦截携带存量多轮历史但在网关无归属记录的请求 |
| `inheritBranchAndSideChat` | 分支和侧边聊天继承账号 | 支持父线程谱系与历史前缀指纹继承来源会话的绑定账号 |
| `rejectUnidentifiedRequests` | 拒绝身份不明的请求 | 拦截缺少明确会话标识的生成请求 |

## 从源码构建与打包

插件已固定引用上游 `gateway-plugin-sdk` 精确提交，可独立克隆构建：

```bash
cargo test --ignore-rust-version
cargo build --release --ignore-rust-version
```

使用 `codex-proxy-rs` 仓库中的 `cpr-plugin` CLI 打包（以 `x86_64-unknown-linux-gnu` 为例）：

```bash
cpr-plugin package \
  --manifest plugin.json \
  --binary target/release/cpr-session-guard \
  --target x86_64-unknown-linux-gnu \
  --output-dir dist
```

## 开源协议

[Apache-2.0](LICENSE)
