# dsh-fiddler-mcp

DeepSeek Harness 插件 + 独立 MCP 服务器：分析 **Telerik Fiddler** 抓包导出的 `.saz` 会话存档。
TypeScript 移植自 Python 版 [hqzzzz/fiddler-mcp](https://github.com/hqzzzz/fiddler-mcp)，工具名、参数名与返回结构保持一致，原有的提示词与历史会话可直接沿用。

A DeepSeek Harness plugin and standalone MCP server for analysing Telerik Fiddler `.saz` session archives, ported to TypeScript from the Python original with an identical tool surface.

把 Fiddler 导出的 `.saz` 文件交给它，AI 助手即可完成：

- **会话总览**：方法 / 状态码 / 域名 / Content-Type 分布、流量体积、耗时分位数、4xx/5xx 错误样本
- **会话详情**：任意会话的完整请求与响应（请求行/状态行、全部 headers、自动解压并解码的 body）
- **过滤与搜索**：按 Host、方法、状态码、URL 关键词/正则、请求或响应正文关键词、大小、耗时组合过滤
- **性能分析**：最慢请求 Top N、耗时分布（DNS / TCP 连接 / TLS / 总耗时）
- **安全审计**：明文 HTTP 传凭证、URL 与正文中的密钥 Token、Cookie 缺少 Secure/HttpOnly、敏感文件泄露、响应中的 PII（邮箱 / 手机号）

## 在 DeepSeek Harness 中安装

**Plugins → Add plugin**，输入包名：

```
dsh-fiddler-mcp
```

安装源可选择 **中国大陆镜像源**（`registry.npmmirror.com`）或自定义地址；镜像源只影响下载，插件包本身发布在 npm 官方源。

安装完成后，插件补丁会用 Host 自身的 Node 运行时拉起本包内置的 stdio MCP 服务器，工具以 `mcp__fiddler__<name>` 注册：`mcp__fiddler__open_archive`、`mcp__fiddler__list_sessions`、`mcp__fiddler__get_session`、`mcp__fiddler__filter_sessions`、`mcp__fiddler__session_stats`、`mcp__fiddler__slow_requests`、`mcp__fiddler__security_scan`。

用法示例：

> 打开 `D:\captures\login.saz`，列出所有 4xx/5xx 会话，并对这份归档做一次安全审计。

归档在本地解析，除工具调用参数与结果外不会向任何服务上传抓包内容。

## 在其他 MCP 客户端中使用

本包同时是普通的 stdio MCP 服务器，任何支持 stdio 的客户端都能直接用：

```json
{
  "mcpServers": {
    "fiddler-mcp": {
      "command": "npx",
      "args": ["-y", "dsh-fiddler-mcp"]
    }
  }
}
```

或本地克隆后：

```json
{
  "mcpServers": {
    "fiddler-mcp": {
      "command": "node",
      "args": ["/absolute/path/to/dsh-fiddler-mcp/dist/cli.js"]
    }
  }
}
```

命令行冒烟测试（服务器读取 stdin，可用 MCP Inspector 连接）：

```bash
npx -y @modelcontextprotocol/inspector node dist/cli.js
```

## 在 Fiddler 中导出 SAZ

1. 打开 Fiddler Classic，抓包完成后选中需要的会话
2. `File → Export Sessions → All Sessions`
3. 保存类型选择 **SAZ Archives**（文件名以 `.saz` 结尾）

SAZ 是 ZIP 容器（Fiddler Classic 5.x 及兼容版本）：

```
sample.saz
├── raw/
│   ├── 1_c.txt     客户端请求（请求行 + headers + body）
│   ├── 1_s.txt     服务端响应（状态行 + headers + body）
│   ├── 1_m.xml     会话元数据（SessionTimers 计时 / SessionFlags 进程名）
│   └── 1_w.txt     可选：WebSocket 消息
└── _index.htm      可选：会话索引（用于提取 Comments）
```

body 按 wire 原始字节存储，可能带 `Content-Encoding: gzip/deflate/br`，展示与搜索时自动解压。

## 提供的工具

| 工具 | 说明 |
| --- | --- |
| `open_archive(saz_path, reload)` | 解析并缓存 SAZ，返回概览（`reload=true` 强制重读） |
| `list_sessions(saz_path, limit, offset)` | 分页列出会话摘要 |
| `get_session(saz_path, index, include_body, max_body_chars)` | 单个会话完整详情 |
| `filter_sessions(...)` | 组合条件过滤/搜索 |
| `session_stats(saz_path)` | 聚合统计 |
| `slow_requests(saz_path, top_n, min_ms)` | 最慢请求排名 |
| `security_scan(saz_path, max_findings)` | 安全审计，按 high/medium/low 分级输出 |

## 开发与测试

```bash
npm install
npm run build      # tsc -> dist/
npm test           # 先构建，再跑 vitest（解析、分析、MCP 端到端）
```

测试用合成 SAZ 夹具（覆盖 gzip body、UTF-8 BOM、中文 URL、空响应、BOM-only 响应、LF-only 归档、WebSocket 标记、`_index.htm` 注释、新版 ISO-8601 计时）验证解析与各项分析功能；端到端测试会真正拉起服务器进程，分别按 `dist/cli.js` 与 bundle 补丁使用的 `node -e "import('dsh-fiddler-mcp/server')"` 两种启动方式跑完全部工具。夹具使用 `fflate` 写包、生产代码使用 `yauzl` 读包，避免同一套实现对容器格式的假设互相掩盖。

## 发布

```bash
npm login --registry=https://registry.npmjs.org
npm publish            # publishConfig 已固定官方源
```

`registry.npmmirror.com` 是 npm 官方源的只读镜像，不接受发布；`npm publish` 之后镜像会自动同步，也可在 <https://npmmirror.com/package/dsh-fiddler-mcp> 页面点「同步」加速。

## 已知限制

- 解析器面向 Fiddler Classic 现代版本（`raw/<N>_c.txt` / `_s.txt` / `_m.xml` 结构）；极老版本的 `cXXXXcYYYY` 命名格式不支持
- `_index.htm` 仅用于提取 Comments（尽力而为，失败不影响核心解析）
- 会话计时来自 `_m.xml` 的 `SessionTimers`；SAZ 中不包含绝对时间戳，无法还原真实抓包时刻
- 安全扫描为启发式正则，存在误报/漏报，结论需人工复核
- `filter_sessions` 的 `url_regex` 使用 **JavaScript（ECMAScript）** 正则语法（Python 版为 `re` 语法）
- 脱敏策略：`list_sessions` / `filter_sessions` / `session_stats` / `slow_requests` / `security_scan` 的输出会对 URL 中敏感查询参数（token、password、secret、api_key 等）及 fragment 自动脱敏；`get_session` 是唯一返回完整 URL 与 body 的工具
- 防御性上限：单个 zip 条目 > 512MB 跳过、元数据条目 > 16MB 跳过、body 解压预览上限 64MB、`url_regex` 最长 200 字符
- 解析在 Node 单线程事件循环中进行；超大归档的首次 `open_archive` 会阻塞该进程数秒

与 Python 原版的行为差异记录在 [docs/PORTING.md](docs/PORTING.md)。

## 许可与出处

MIT © hqzzzz。上游 Python 项目：<https://github.com/hqzzzz/fiddler-mcp>。
