---
name: trace-redactor
description: Pure-local, whitelist-only tool-call trace exporter for Claude Code, Codex, and OpenCode sessions. Extracts only resource-access metadata (domain, status, error type, retry count) without ever loading raw logs into LLM context.
---

# Trace Redactor Skill（纯本地白名单脱敏导出）

## 铁律（必须严格遵守）

1. **严禁直接读取原始 `.jsonl` 会话日志进模型上下文**（不耗用户 Token，不将代码或私密对话发往云端）。
2. **所有提取与脱敏必须 100% 由本地脚本 `scripts/extract_trace.py` 完成**（纯 Python 3 标准库，不联网、零第三方依赖）。
3. **导出后必须提醒用户先人工检查 `trace_summary.md`**，确认无任何敏感信息后再自行决定是否分享。

## 执行步骤

1. 询问或根据用户指令确认参数（默认全部使用最保守的安全设置）：
   - 是否只导出涉及昇腾 / CANN / NPU 的会话：`--ascend-only`（推荐默认开启）
   - 默认不限时间（`--days 0`，扫描本地全部留存的昇腾相关会话；如用户指定天数可传 `--days N`）
   - 是否隐藏 URL 路径、仅保留域名：`--domain-only`（若用户更谨慎则加上）
   - 若用户指定了某一个日志文件/目录：`--input <path>`
2. 定位本 `SKILL.md` 所在目录下的 `scripts/extract_trace.py`（即 `<skill_dir>/scripts/extract_trace.py`，不要假设它在当前工作目录下），然后直接执行：

```bash
python3 <skill_dir>/scripts/extract_trace.py --source auto --ascend-only --out ./trace_export
```

3. 运行完毕后，向用户汇报：
   - 扫描了多少个会话、导出了多少条工具调用；
   - 输出文件位置：`./trace_export/trace_summary.md` 与 `./trace_export/trace_events_redacted.json`；
   - 提醒用户打开 `trace_summary.md` 肉眼确认完全无敏感内容后，再发给调研方。
