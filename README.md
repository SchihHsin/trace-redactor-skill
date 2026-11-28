# Agent 工具调用脱敏提取工具（Trace Redactor）

用于统计 Coding Agent（Claude Code / Codex / OpenCode）在后台访问**昇腾社区官网、GitHub / GitCode、其他知识来源**时的读取成功率、失败原因与重试次数。

## 隐私与安全承诺（纯本地白名单）

- **100% 本地运行**：纯 Python 3 标准库脚本（`scripts/extract_trace.py`），**零第三方依赖、不联网、不调用任何大模型**（零 Token 消耗）。
- **严格白名单字段**：只提取以下元数据：
  - `session_hash`（8 位匿名哈希）
  - `tool_name`（如 `WebFetch`、`WebSearch`、`Bash`）
  - `resource_category`（官网 / GitHub & GitCode / 其他知识来源 / 本地环境）
  - `target_domain` 与去除了查询参数的脱敏路径（加 `--domain-only` 可仅保留域名）
  - `search_query` 与 `result_urls`（`WebSearch` 的技术搜索关键词及返回的公网结果链接/域名，已自动抹除本地路径、IP、邮箱与长密钥）
  - `status` / `error_category` / `response_bytes` / `retry_seq`（并按 `session_hash` 保持会话维度）
- **绝不输出**：你的代码正文、Prompt 原文、AI 回复内容、本地用户名/目录路径、API Key 或 URL 查询参数。

## 两种运行方式（任选其一）

### 方式一：作为 Skill 直接在对话框里调用（Claude Code / Codex / OpenCode）
把本仓库克隆到你的 skills 目录，或直接把本仓库链接发给你的 Agent：
```bash
git clone https://github.com/SchihHsin/trace-redactor-skill.git ~/.claude/skills/trace-redactor
# 如果用 Codex：git clone https://github.com/SchihHsin/trace-redactor-skill.git ~/.codex/skills/trace-redactor
```
然后在对话框里直接对 Agent 说：
> “用 trace-redactor skill，严格只运行里面的本地脚本 `scripts/extract_trace.py`（不要直接读原始日志进上下文），帮我导出本地所有涉及昇腾/CANN 任务的脱敏 tool-call 统计到 `./trace_export`。”

*(注：`SKILL.md` 已强制规定 Agent 不得读取原始日志进上下文，只会调用本地脚本。)*

### 方式二：直接一行命令行裸跑（零 Token、最快）
```bash
git clone https://github.com/SchihHsin/trace-redactor-skill.git && cd trace-redactor-skill
# 扫描本地全部留存日志中涉及昇腾/CANN/NPU 的会话（默认不限天数，最省事推荐）
python3 scripts/extract_trace.py --source auto --ascend-only --out ./trace_export

# 如需更严格脱敏（连 URL 路径都隐藏，只保留域名）
python3 scripts/extract_trace.py --source auto --ascend-only --domain-only --out ./trace_export

# 如只想导出最近 30 天或某一个具体会话文件
python3 scripts/extract_trace.py --source auto --days 30 --ascend-only --out ./trace_export
python3 scripts/extract_trace.py --input ~/.claude/projects/xxx/yyy.jsonl --out ./trace_export
```

## 核验与发送
运行完成后，打开 `./trace_export/trace_summary.md` 肉眼确认完全无敏感信息，把 `trace_summary.md`（和可选的 `trace_events_redacted.json`）发回即可。
