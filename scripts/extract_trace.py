#!/usr/bin/env python3
"""
Pure-local, zero-dependency, whitelist-only Agent Trace Redactor & Analyzer.

Supports:
  - Claude Code (~/.claude/projects/**/*.jsonl)
  - OpenAI Codex CLI (~/.codex/sessions/**/*.jsonl)
  - OpenCode (~/.local/share/opencode/**/*.json, *.jsonl)
  - Any custom --input file or directory

Privacy Guarantee:
  - Runs 100% locally using Python 3 standard library (no network, no LLM calls).
  - Strictly WHITELIST extraction: never outputs prompts, assistant text,
    source code, file contents, local user paths, query parameters, or secrets.
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any
from urllib.parse import urlparse


URL_RE = re.compile(r"https?://[^\s\"'<>`)\]]+")
GIT_SSH_RE = re.compile(r"git@([A-Za-z0-9.-]+):([A-Za-z0-9._/-]+)")
HTTP_CODE_RE = re.compile(r"\b(?:http[/\s]*|status[:\s]*|code[:\s]*)?(401|403|404|408|429|500|502|503|504)\b", re.IGNORECASE)

ASCEND_DOMAINS = (
    "hiascend.com",
    "ascend.huawei.com",
    "support.huawei.com",
    "mindspore.cn",
    "cann",
)
ASCEND_PATH_HINTS = (
    "ascend",
    "cann",
    "vllm-ascend",
    "hiascend",
    "npu",
    "msopprof",
    "ascendc",
)
GIT_DOMAINS = (
    "github.com",
    "raw.githubusercontent.com",
    "api.github.com",
    "gitcode.com",
    "gitcode.net",
    "gitee.com",
    "gitlab.com",
)
OTHER_KNOWLEDGE_DOMAINS = (
    "csdn.net",
    "zhihu.com",
    "stackoverflow.com",
    "arxiv.org",
    "huggingface.co",
    "pytorch.org",
    "docs.vllm.ai",
    "docs.python.org",
    "medium.com",
    "juejin.cn",
    "cnblogs.com",
    "wikipedia.org",
    "reddit.com",
)

SAFE_CMD_BINS = {
    "curl", "wget", "http", "git", "gh", "python", "python3", "pytest",
    "pip", "pip3", "uv", "npm", "npx", "node", "cmake", "make", "ninja",
    "gcc", "g++", "clang", "bash", "sh", "zsh", "ls", "find", "rg", "grep",
    "cat", "head", "tail", "sed", "awk", "npu-smi", "msopprof", "msprof",
    "atc", "ascend-dmi", "bisheng", "ccec", "ssh", "scp", "docker",
}

ASCEND_SESSION_KEYWORDS = (
    "hiascend", "ascend", "cann", "npu-smi", "msopprof", "ascendc",
    "910b", "vllm-ascend", "gitcode", "mindspore", "tiling",
)


def short_hash(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", errors="ignore")).hexdigest()[:8]


def sanitize_search_query(raw_query: str) -> str:
    """Keep technical search query while scrubbing local paths, emails, IPs, and secrets."""
    if not raw_query:
        return ""
    q = " ".join(str(raw_query).split())
    q = re.sub(r"(/[A-Za-z0-9._-]+){2,}", "<path>", q)
    q = re.sub(r"[A-Za-z]:\\[^\s]+", "<path>", q)
    q = re.sub(r"\b[\w.+-]+@[\w-]+\.[\w.-]+\b", "<email>", q)
    q = re.sub(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", "<ip>", q)
    q = re.sub(r"\b[A-Za-z0-9_-]{28,}\b", "<token>", q)
    if len(q) > 80:
        q = q[:80] + "..."
    return q


def extract_first_target(raw_text: str, domain_only: bool) -> tuple[str, str]:
    """Extract first sanitized (domain, url_clean) from HTTP URLs or git@host:repo SSH targets."""
    urls = URL_RE.findall(raw_text)
    if urls:
        return sanitize_url(urls[0], domain_only=domain_only)
    m_ssh = GIT_SSH_RE.search(raw_text)
    if m_ssh:
        host = m_ssh.group(1).lower()
        repo = m_ssh.group(2).rstrip(".")
        return (host, host if domain_only else f"{host}/{repo}")
    return ("", "")


def sanitize_url(raw_url: str, domain_only: bool = False) -> tuple[str, str]:
    """Return (domain, sanitized_url_without_query_or_auth)."""
    cleaned = raw_url.rstrip(".,;:!?\"'")
    try:
        parsed = urlparse(cleaned)
    except Exception:
        return ("unknown", "")
    host = (parsed.hostname or "").lower()
    if not host:
        return ("unknown", "")
    if domain_only:
        return (host, host)
    path = parsed.path or ""
    # Scrub obvious long hex/token segments in URL paths
    path = re.sub(r"/[A-Fa-f0-9]{24,}", "/<hash>", path)
    path = re.sub(r"/[A-Za-z0-9_-]{32,}", "/<id>", path)
    if len(path) > 90:
        path = path[:90] + "..."
    return (host, f"{host}{path}")


def classify_resource(tool_name: str, domain: str, url_clean: str) -> str:
    t_low = tool_name.lower()
    d_low = domain.lower()
    u_low = url_clean.lower()

    if d_low and d_low != "unknown":
        if any(k in d_low for k in ASCEND_DOMAINS):
            return "ascend_official"
        if "docs.vllm.ai" in d_low and "ascend" in u_low:
            return "ascend_official"
        if any(k in d_low for k in GIT_DOMAINS):
            return "git_forge"
        if any(k in d_low for k in OTHER_KNOWLEDGE_DOMAINS):
            return "other_knowledge"
        return "other_web"

    if any(k in t_low for k in ("websearch", "web_search", "search_web", "google_search")):
        return "web_search"
    if any(k in t_low for k in ("webfetch", "web_fetch", "fetch", "browser", "playwright", "mcp")):
        return "other_web"
    return "local_env_tool"


def extract_safe_cmd_bin(cmd_str: str) -> str:
    if not cmd_str:
        return "shell"
    # Take first token of the first command segment
    first = re.split(r"[;&|\n]", cmd_str.strip(), maxsplit=1)[0].strip()
    tokens = first.split()
    for tok in tokens:
        if "=" in tok and not tok.startswith("-"):
            continue
        base = os.path.basename(tok).strip("\"'")
        if base in SAFE_CMD_BINS:
            return base
        return "custom_cmd"
    return "shell"


def parse_iso_ms(ts: str) -> int | None:
    if not ts or not isinstance(ts, str):
        return None
    try:
        t = ts.strip()
        if t.endswith("Z"):
            t = t[:-1] + "+00:00"
        return int(dt.datetime.fromisoformat(t).timestamp() * 1000)
    except Exception:
        return None


def extract_http_status(text: str) -> str:
    if not text:
        return ""
    m = HTTP_CODE_RE.search(text[:1200])
    return m.group(1) if m else ""


def classify_interaction_channel(tool_name: str, cmd_bin: str, res_cat: str) -> str:
    """Distinguish 'AI -> Resource' vs 'Env/CLI Tool -> Resource' vs 'AI -> Local Env'."""
    if res_cat == "local_env_tool":
        return "agent_to_local_env"
    if cmd_bin or tool_name.lower() in ("bash", "shell", "exec_command", "shell_command", "run_command", "terminal"):
        return "env_tool_to_resource"
    return "agent_to_resource"


def classify_result_status(is_error: bool, content_text: str, is_web: bool) -> tuple[str, str, int, str]:
    """Return (status, error_category, response_bytes, http_status)."""
    raw = content_text or ""
    n_bytes = len(raw.encode("utf-8", errors="ignore"))
    low = raw.lower()
    http_code = extract_http_status(raw) if is_web else ""

    if is_error:
        if http_code in ("401", "403") or any(k in low for k in ("403", "forbidden", "unauthorized", "401", "login", "sign in")):
            return ("error", "http_403_or_auth", n_bytes, http_code)
        if http_code == "404" or any(k in low for k in ("404", "not found")):
            return ("error", "http_404_not_found", n_bytes, http_code)
        if http_code in ("408", "429") or any(k in low for k in ("429", "rate limit", "too many requests", "timeout", "timed out")):
            return ("error", "rate_limit_or_timeout", n_bytes, http_code)
        if http_code in ("500", "502", "503", "504"):
            return ("error", "http_5xx_server_error", n_bytes, http_code)
        if any(k in low for k in ("captcha", "verify you are human", "access denied", "blocked")):
            return ("blocked", "anti_bot_or_blocked", n_bytes, http_code)
        if any(k in low for k in ("exit code", "command failed", "traceback", "error:")):
            return ("error", "cmd_or_runtime_error", n_bytes, http_code)
        return ("error", "tool_error", n_bytes, http_code)

    # Even when is_error is False, web fetches often return soft failures / empty JS shells
    if is_web:
        if n_bytes < 80:
            return ("empty_or_blocked", "empty_response", n_bytes, http_code)
        if any(k in low for k in ("enable javascript", "javascript is required", "please turn on javascript")):
            return ("empty_or_blocked", "js_render_required", n_bytes, http_code)
        if http_code in ("403", "404") or any(k in low for k in ("404 not found", "page not found", "页面不存在", "403 forbidden")):
            return ("error", "soft_http_403_404", n_bytes, http_code)
        if any(k in low for k in ("captcha", "cloudflare", "verify you are human", "请登录", "扫码登录")):
            return ("empty_or_blocked", "login_or_captcha_wall", n_bytes, http_code)
        if any(k in low for k in ("no results found", "未找到相关", "0 results")):
            return ("empty_or_blocked", "search_no_hit", n_bytes, http_code)

    return ("success", "none", n_bytes, http_code)


def extract_result_urls(content_text: str, domain_only: bool = False, limit: int = 8) -> tuple[list[str], list[str]]:
    """Extract deduplicated public sanitized URLs & domains from a WebSearch result."""
    if not content_text:
        return ([], [])
    urls: list[str] = []
    domains: list[str] = []
    seen_u: set[str] = set()
    seen_d: set[str] = set()
    for raw in URL_RE.findall(content_text):
        dom, clean = sanitize_url(raw, domain_only=domain_only)
        if not dom or dom == "unknown" or dom in ("localhost", "127.0.0.1"):
            continue
        if dom not in seen_d:
            seen_d.add(dom)
            domains.append(dom)
        if clean and clean not in seen_u:
            seen_u.add(clean)
            urls.append(clean)
        if len(urls) >= limit:
            break
    return (domains, urls)


def flatten_content(content: Any) -> str:
    if content is None:
        return ""
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts = []
        for item in content:
            if isinstance(item, str):
                parts.append(item)
            elif isinstance(item, dict):
                if "text" in item and isinstance(item["text"], str):
                    parts.append(item["text"])
                elif "content" in item:
                    parts.append(flatten_content(item["content"]))
        return "\n".join(parts)
    if isinstance(content, dict):
        return json.dumps(content, ensure_ascii=False)
    return str(content)


def parse_claude_jsonl(path: Path, domain_only: bool) -> tuple[bool, list[dict[str, Any]]]:
    """Parse a Claude Code .jsonl session file."""
    pending: dict[str, dict[str, Any]] = {}
    events: list[dict[str, Any]] = []
    session_id = short_hash(str(path))
    is_ascend_session = False

    try:
        lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
    except Exception:
        return (False, [])

    for line in lines:
        if not line.strip():
            continue
        low_line = line.lower()
        if not is_ascend_session and any(k in low_line for k in ASCEND_SESSION_KEYWORDS):
            is_ascend_session = True
        try:
            obj = json.loads(line)
        except Exception:
            continue

        ts = obj.get("timestamp", "")
        msg = obj.get("message")
        if not isinstance(msg, dict):
            continue
        content = msg.get("content")
        if not isinstance(content, list):
            continue

        for block in content:
            if not isinstance(block, dict):
                continue
            btype = block.get("type")
            if btype == "tool_use":
                tid = str(block.get("id", ""))
                tname = str(block.get("name", "unknown"))
                tinput = block.get("input") or {}
                if not isinstance(tinput, dict):
                    tinput = {}

                raw_target_blob = " ".join(
                    str(tinput.get(field, "")) for field in ("url", "uri", "link", "command", "query")
                )
                domain, url_clean = extract_first_target(raw_target_blob, domain_only=domain_only)

                res_cat = classify_resource(tname, domain, url_clean)
                search_query = ""
                if res_cat == "web_search" or any(k in tname.lower() for k in ("search", "query")):
                    raw_q = tinput.get("query") or tinput.get("q") or tinput.get("search_query") or ""
                    if isinstance(raw_q, str):
                        search_query = sanitize_search_query(raw_q)
                cmd_bin = ""
                if tname.lower() in ("bash", "shell", "run_command", "terminal"):
                    cmd_bin = extract_safe_cmd_bin(str(tinput.get("command", "")))

                rec = {
                    "tool_source": "claude_code",
                    "session_hash": session_id,
                    "timestamp": ts,
                    "tool_name": tname,
                    "cmd_bin": cmd_bin,
                    "interaction_channel": classify_interaction_channel(tname, cmd_bin, res_cat),
                    "resource_category": res_cat,
                    "target_domain": domain,
                    "target_url_redacted": url_clean,
                    "search_query": search_query,
                    "result_domains": [],
                    "result_urls": [],
                    "status": "pending",
                    "http_status": "",
                    "error_category": "none",
                    "response_bytes": 0,
                    "duration_ms": None,
                }
                pending[tid] = rec
                events.append(rec)

            elif btype == "tool_result":
                tid = str(block.get("tool_use_id", ""))
                rec = pending.get(tid)
                if rec:
                    is_err = bool(block.get("is_error", False))
                    ctext = flatten_content(block.get("content"))
                    is_web = rec["resource_category"] != "local_env_tool" or rec["cmd_bin"] in ("curl", "wget", "http")
                    status, err_cat, n_bytes, http_code = classify_result_status(is_err, ctext, is_web)
                    rec["status"] = status
                    rec["http_status"] = http_code
                    rec["error_category"] = err_cat
                    rec["response_bytes"] = n_bytes
                    t0, t1 = parse_iso_ms(rec["timestamp"]), parse_iso_ms(ts)
                    if t0 is not None and t1 is not None and t1 >= t0:
                        rec["duration_ms"] = t1 - t0
                    if rec["resource_category"] == "web_search" or rec["search_query"]:
                        rdoms, rurls = extract_result_urls(ctext, domain_only=domain_only)
                        rec["result_domains"] = rdoms
                        rec["result_urls"] = rurls

    for rec in events:
        if rec["status"] == "pending":
            rec["status"] = "no_result_recorded"

    return (is_ascend_session, events)


def parse_codex_jsonl(path: Path, domain_only: bool) -> tuple[bool, list[dict[str, Any]]]:
    """Parse an OpenAI Codex CLI .jsonl session file."""
    pending: dict[str, dict[str, Any]] = {}
    events: list[dict[str, Any]] = []
    session_id = short_hash(str(path))
    is_ascend_session = False

    try:
        lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
    except Exception:
        return (False, [])

    for line in lines:
        if not line.strip():
            continue
        low_line = line.lower()
        if not is_ascend_session and any(k in low_line for k in ASCEND_SESSION_KEYWORDS):
            is_ascend_session = True
        try:
            obj = json.loads(line)
        except Exception:
            continue

        ts = obj.get("timestamp", "")
        payload = obj.get("payload") if isinstance(obj.get("payload"), dict) else obj
        ptype = payload.get("type", "")

        if ptype in ("function_call", "custom_tool_call", "web_search_call"):
            cid = str(payload.get("call_id") or payload.get("id") or len(events))
            tname = str(payload.get("name") or ptype)
            args_raw = payload.get("arguments") or payload.get("input") or ""
            args_str = args_raw if isinstance(args_raw, str) else json.dumps(args_raw, ensure_ascii=False)
            args_dict: dict[str, Any] = {}
            if isinstance(args_raw, dict):
                args_dict = args_raw
            elif isinstance(args_raw, str):
                try:
                    parsed = json.loads(args_raw)
                    if isinstance(parsed, dict):
                        args_dict = parsed
                except Exception:
                    pass

            domain, url_clean = extract_first_target(args_str, domain_only=domain_only)

            res_cat = classify_resource(tname, domain, url_clean)
            search_query = ""
            if res_cat == "web_search" or any(k in tname.lower() for k in ("search", "query")):
                raw_q = (
                    args_dict.get("query")
                    or args_dict.get("q")
                    or (payload.get("action") or {}).get("query")
                    or payload.get("query")
                    or ""
                )
                if isinstance(raw_q, str):
                    search_query = sanitize_search_query(raw_q)
            cmd_bin = ""
            if any(k in tname.lower() for k in ("shell", "bash", "exec", "command")):
                cmd_val = args_dict.get("command") or args_dict.get("cmd") or ""
                if isinstance(cmd_val, list):
                    cmd_val = " ".join(str(x) for x in cmd_val)
                cmd_bin = extract_safe_cmd_bin(str(cmd_val))

            rec = {
                "tool_source": "codex",
                "session_hash": session_id,
                "timestamp": ts,
                "tool_name": tname,
                "cmd_bin": cmd_bin,
                "interaction_channel": classify_interaction_channel(tname, cmd_bin, res_cat),
                "resource_category": res_cat,
                "target_domain": domain,
                "target_url_redacted": url_clean,
                "search_query": search_query,
                "result_domains": [],
                "result_urls": [],
                "status": "pending",
                "http_status": "",
                "error_category": "none",
                "response_bytes": 0,
                "duration_ms": None,
            }
            # Self-contained Codex web_search_call events carry status directly
            if ptype == "web_search_call" and payload.get("status"):
                pstat = str(payload.get("status")).lower()
                rec["status"] = "success" if pstat in ("completed", "done", "ok") else "error"
                if rec["status"] == "error":
                    rec["error_category"] = f"codex_{pstat}"
            pending[cid] = rec
            events.append(rec)

        elif ptype in ("function_call_output", "custom_tool_call_output"):
            cid = str(payload.get("call_id") or payload.get("id") or "")
            rec = pending.get(cid)
            if rec:
                out_text = flatten_content(payload.get("output"))
                is_err = False
                if "exit code:" in out_text.lower() and "exit code: 0" not in out_text.lower():
                    is_err = True
                if '"exit_code":' in out_text.lower() and '"exit_code": 0' not in out_text.lower() and '"exit_code":0' not in out_text.lower():
                    is_err = True
                is_web = rec["resource_category"] != "local_env_tool" or rec["cmd_bin"] in ("curl", "wget", "http")
                status, err_cat, n_bytes, http_code = classify_result_status(is_err, out_text, is_web)
                rec["status"] = status
                rec["http_status"] = http_code
                rec["error_category"] = err_cat
                rec["response_bytes"] = n_bytes
                t0, t1 = parse_iso_ms(rec["timestamp"]), parse_iso_ms(ts)
                if t0 is not None and t1 is not None and t1 >= t0:
                    rec["duration_ms"] = t1 - t0
                if rec["resource_category"] == "web_search" or rec["search_query"]:
                    rdoms, rurls = extract_result_urls(out_text, domain_only=domain_only)
                    rec["result_domains"] = rdoms
                    rec["result_urls"] = rurls

    for rec in events:
        if rec["status"] == "pending":
            rec["status"] = "no_result_recorded"

    return (is_ascend_session, events)


def parse_opencode_json(path: Path, domain_only: bool) -> tuple[bool, list[dict[str, Any]]]:
    """Parse an OpenCode storage/part/*.json tool event file."""
    try:
        raw = path.read_text(encoding="utf-8", errors="ignore")
        obj = json.loads(raw)
    except Exception:
        return (False, [])
    if not isinstance(obj, dict) or obj.get("type") != "tool":
        return (False, [])

    is_ascend = any(k in raw.lower() for k in ASCEND_SESSION_KEYWORDS)
    session_id = short_hash(str(obj.get("sessionID") or path.parent))
    tname = str(obj.get("tool") or "unknown")
    state = obj.get("state") if isinstance(obj.get("state"), dict) else {}
    tinput = state.get("input") if isinstance(state.get("input"), dict) else {}
    args_str = json.dumps(tinput, ensure_ascii=False)
    domain, url_clean = extract_first_target(args_str, domain_only=domain_only)

    res_cat = classify_resource(tname, domain, url_clean)
    search_query = ""
    if res_cat == "web_search" or any(k in tname.lower() for k in ("search", "query")):
        raw_q = tinput.get("query") or tinput.get("q") or ""
        if isinstance(raw_q, str):
            search_query = sanitize_search_query(raw_q)

    cmd_bin = ""
    if tname.lower() in ("bash", "shell", "terminal", "exec"):
        cmd_bin = extract_safe_cmd_bin(str(tinput.get("command", "")))

    out_text = flatten_content(state.get("output") or state.get("error") or "")
    is_err = str(state.get("status", "")).lower() in ("error", "failed")
    is_web = res_cat != "local_env_tool" or cmd_bin in ("curl", "wget", "http")
    status, err_cat, n_bytes, http_code = classify_result_status(is_err, out_text, is_web)

    time_obj = state.get("time") if isinstance(state.get("time"), dict) else {}
    t_start, t_end = time_obj.get("start"), time_obj.get("end")
    dur_ms = int(t_end - t_start) if isinstance(t_start, (int, float)) and isinstance(t_end, (int, float)) and t_end >= t_start else None
    ts_str = ""
    if isinstance(t_start, (int, float)):
        try:
            sec = t_start / 1000.0 if t_start > 1e11 else t_start
            ts_str = dt.datetime.fromtimestamp(sec, tz=dt.timezone.utc).isoformat()
        except Exception:
            pass

    rdoms, rurls = ([], [])
    if res_cat == "web_search" or search_query:
        rdoms, rurls = extract_result_urls(out_text, domain_only=domain_only)

    rec = {
        "tool_source": "opencode",
        "session_hash": session_id,
        "timestamp": ts_str,
        "tool_name": tname,
        "cmd_bin": cmd_bin,
        "interaction_channel": classify_interaction_channel(tname, cmd_bin, res_cat),
        "resource_category": res_cat,
        "target_domain": domain,
        "target_url_redacted": url_clean,
        "search_query": search_query,
        "result_domains": rdoms,
        "result_urls": rurls,
        "status": status,
        "http_status": http_code,
        "error_category": err_cat,
        "response_bytes": n_bytes,
        "duration_ms": dur_ms,
    }
    return (is_ascend, [rec])


def discover_files(source: str, custom_input: str | None, days: int) -> list[tuple[str, Path]]:
    cutoff = (dt.datetime.now().timestamp() - days * 86400) if days > 0 else 0.0
    found: list[tuple[str, Path]] = []

    if custom_input:
        p = Path(custom_input).expanduser()
        if p.is_file():
            if p.suffix == ".json":
                found.append(("opencode_json", p))
            else:
                kind = "codex" if "codex" in str(p).lower() else "claude"
                found.append((kind, p))
        elif p.is_dir():
            for f in p.rglob("*.jsonl"):
                if f.stat().st_mtime >= cutoff:
                    kind = "codex" if "codex" in str(f).lower() else "claude"
                    found.append((kind, f))
            for f in p.rglob("*.json"):
                if f.stat().st_mtime >= cutoff:
                    found.append(("opencode_json", f))
        return found

    home = Path.home()
    if source in ("auto", "claude"):
        cdir = home / ".claude" / "projects"
        if cdir.is_dir():
            for f in cdir.rglob("*.jsonl"):
                if f.stat().st_mtime >= cutoff:
                    found.append(("claude", f))
    if source in ("auto", "codex"):
        xdir = home / ".codex" / "sessions"
        if xdir.is_dir():
            for f in xdir.rglob("*.jsonl"):
                if f.stat().st_mtime >= cutoff:
                    found.append(("codex", f))
    if source in ("auto", "opencode"):
        for odir in (home / ".local" / "share" / "opencode", home / ".opencode"):
            if odir.is_dir():
                for f in odir.rglob("*.jsonl"):
                    if f.stat().st_mtime >= cutoff:
                        found.append(("claude", f))
                for f in odir.rglob("*.json"):
                    if f.stat().st_mtime >= cutoff:
                        found.append(("opencode_json", f))

    return found


def compute_retries(events: list[dict[str, Any]]) -> None:
    """Mark per-session step index and consecutive retries against the same (session, category, target)."""
    last_key: tuple[str, str, str] | None = None
    streak = 0
    sess_step: Counter[str] = Counter()
    for idx, ev in enumerate(events, 1):
        sh = ev["session_hash"]
        sess_step[sh] += 1
        ev["step_index"] = idx
        ev["session_step"] = sess_step[sh]
        key = (sh, ev["resource_category"], ev["target_domain"] or ev["tool_name"])
        if key == last_key:
            streak += 1
        else:
            streak = 0
            last_key = key
        ev["retry_seq"] = streak


def render_markdown(events: list[dict[str, Any]], scanned_files: int, matched_sessions: int) -> str:
    cat_labels = {
        "ascend_official": "昇腾社区官网 / 官方文档",
        "git_forge": "GitHub / GitCode 仓库",
        "other_knowledge": "其他知识来源（CSDN/知乎/论文等）",
        "web_search": "通用 Web 搜索（Search）",
        "other_web": "其他网页抓取（Fetch/MCP）",
        "local_env_tool": "本地环境与工具（Bash/读写等）",
    }

    by_cat: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for ev in events:
        by_cat[ev["resource_category"]].append(ev)

    lines = [
        "# Agent 资源检索与工具调用脱敏统计（Trace Summary）",
        "",
        f"- 扫描日志文件数：`{scanned_files}` · 纳入会话数：`{matched_sessions}` · 工具调用总次数：`{len(events)}`",
        "- 脱敏口径：严格白名单提取（**不含**代码正文、Prompt 内容、本地用户名路径与 URL 查询参数）。",
        "",
        "## 一、按资源载体统计（成功 / 失败 / 空返与拦截 / 耗时 / 重试）",
        "",
        "| 资源载体 | 总调用 | 成功 | 报错失败 | 空返/拦截 | 成功率 | 平均耗时 | 连续重试 |",
        "| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |",
    ]

    for cat in ("ascend_official", "git_forge", "other_knowledge", "web_search", "other_web", "local_env_tool"):
        evs = by_cat.get(cat, [])
        if not evs:
            continue
        tot = len(evs)
        ok = sum(1 for e in evs if e["status"] == "success")
        err = sum(1 for e in evs if e["status"] == "error")
        blk = sum(1 for e in evs if e["status"] in ("empty_or_blocked", "blocked"))
        ret = sum(1 for e in evs if e["retry_seq"] > 0)
        durs = [e["duration_ms"] for e in evs if isinstance(e.get("duration_ms"), (int, float))]
        avg_dur = f"{(sum(durs) / len(durs) / 1000):.1f}s" if durs else "—"
        rate = f"{(ok / tot * 100):.0f}%" if tot else "—"
        lines.append(f"| {cat_labels[cat]} | {tot} | {ok} | {err} | {blk} | {rate} | {avg_dur} | {ret} |")

    # Interaction channel breakdown (AI -> Resource vs Env/CLI -> Resource)
    ch_labels = {
        "agent_to_resource": "AI 助手直连资源载体（WebFetch / WebSearch / MCP）",
        "env_tool_to_resource": "环境与工具访问资源载体（Bash: curl / git / pip 等）",
        "agent_to_local_env": "AI 助手操作本地环境（编译 / 跑测 / 读写）",
    }
    by_ch = Counter(e.get("interaction_channel", "agent_to_local_env") for e in events)
    lines += ["", "### 交互通道分布（谁在自动访问资源）", ""]
    for ck in ("agent_to_resource", "env_tool_to_resource", "agent_to_local_env"):
        if by_ch.get(ck, 0):
            lines.append(f"- **{ch_labels[ck]}**：`{by_ch[ck]}` 次")

    # Failure reasons breakdown (external resources only)
    ext_fails = [e for e in events if e["resource_category"] != "local_env_tool" and e["status"] != "success"]
    lines += ["", "## 二、外部资源回传失败/受阻原因分布", ""]
    if ext_fails:
        err_cnt = Counter((e["resource_category"], e["error_category"]) for e in ext_fails)
        lines += ["| 资源载体 | 失败/受阻类型 | 次数 |", "| :--- | :--- | :---: |"]
        for (cat, ecat), cnt in err_cnt.most_common():
            lines.append(f"| {cat_labels.get(cat, cat)} | `{ecat}` | {cnt} |")
    else:
        lines.append("- 本次导出的外部资源调用中未检测到显式失败或空返记录。")

    # Top external domains
    dom_cnt = Counter(e["target_domain"] for e in events if e["target_domain"] and e["target_domain"] != "unknown")
    lines += ["", "## 三、高频访问域名 Top 10", ""]
    if dom_cnt:
        lines += ["| 域名 | 访问次数 |", "| :--- | :---: |"]
        for dom, cnt in dom_cnt.most_common(10):
            lines.append(f"| `{dom}` | {cnt} |")
    else:
        lines.append("- 未检测到带明确 URL 的外部网页访问记录。")

    # Per-session summary table
    by_sess: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for ev in events:
        by_sess[ev["session_hash"]].append(ev)

    lines += ["", "## 四、按会话维度汇总（同一会话内的检索与成败概览）", ""]
    if by_sess:
        lines += [
            "| 会话 ID | 客户端 | 日期 | 外部调用 | 昇腾官网 | GitHub/GitCode | 搜索 | 失败/空返 | 最大连试 |",
            "| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |",
        ]
        sess_rows = sorted(
            by_sess.items(),
            key=lambda kv: sum(1 for e in kv[1] if e["resource_category"] != "local_env_tool"),
            reverse=True,
        )
        for sh, sevs in sess_rows[:30]:
            ext = [e for e in sevs if e["resource_category"] != "local_env_tool"]
            src = sevs[0]["tool_source"]
            date_str = next((e["timestamp"][:10] for e in sevs if e.get("timestamp")), "—")
            n_asc = sum(1 for e in ext if e["resource_category"] == "ascend_official")
            n_git = sum(1 for e in ext if e["resource_category"] == "git_forge")
            n_ws = sum(1 for e in ext if e["resource_category"] == "web_search")
            n_fail = sum(1 for e in ext if e["status"] != "success")
            max_ret = max((e["retry_seq"] for e in ext), default=0)
            lines.append(
                f"| `{sh}` | `{src}` | {date_str} | {len(ext)} | {n_asc} | {n_git} | {n_ws} | {n_fail} | {max_ret} |"
            )
    else:
        lines.append("- 无匹配会话。")

    # External resource timeline sample (max 60 rows)
    ext_evs = [e for e in events if e["resource_category"] != "local_env_tool"]
    lines += ["", "## 五、外部资源交互脱敏明细（按会话与步序还原，供人工核验）", ""]
    if ext_evs:
        lines += [
            "| 会话 / 步序 | 通道 · 工具 | 载体分类 | 脱敏目标 / 搜索词（含搜索命中域名） | 状态 | 失败 / HTTP | 耗时 | 字节 | 连试 |",
            "| :--- | :--- | :--- | :--- | :---: | :--- | :---: | :---: | :---: |",
        ]
        for e in ext_evs[:60]:
            if e["target_url_redacted"] or e["target_domain"]:
                tgt = e["target_url_redacted"] or e["target_domain"]
            elif e.get("search_query"):
                rdoms = e.get("result_domains") or []
                hit_str = f" → [{', '.join(rdoms[:4])}]" if rdoms else ""
                tgt = f"search: {e['search_query']}{hit_str}"
            else:
                tgt = "—"
            tgt = tgt.replace("|", "\\|")
            ch_short = "ENV" if e.get("interaction_channel") == "env_tool_to_resource" else "AI"
            err_disp = e["error_category"]
            if e.get("http_status"):
                err_disp = f"{err_disp} ({e['http_status']})"
            dur_disp = f"{e['duration_ms'] / 1000:.1f}s" if isinstance(e.get("duration_ms"), (int, float)) else "—"
            lines.append(
                f"| `{e['session_hash']} #{e.get('session_step', e['step_index'])}` | `{ch_short}·{e['tool_name']}` | {e['resource_category']} | `{tgt}` | {e['status']} | `{err_disp}` | {dur_disp} | {e['response_bytes']} | {e['retry_seq']} |"
            )
        if len(ext_evs) > 60:
            lines.append(f"\n> 仅预览前 60 条，完整脱敏明细见同目录 `trace_events_redacted.json`（共 {len(ext_evs)} 条外部交互）。")
    else:
        lines.append("- 本次导出无外部资源交互明细。")

    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description="Pure-local whitelist Agent trace redactor & analyzer.")
    parser.add_argument("--source", choices=("auto", "claude", "codex", "opencode"), default="auto")
    parser.add_argument("--input", default=None, help="Optional specific .jsonl file or directory")
    parser.add_argument("--days", type=int, default=0, help="Look back N days (default: 0 = unlimited)")
    parser.add_argument("--ascend-only", action="store_true", help="Keep only sessions mentioning Ascend/CANN/NPU")
    parser.add_argument("--domain-only", action="store_true", help="Strip URL paths, keep domain names only")
    parser.add_argument("--external-only", action="store_true", help="Export only external resource calls (skip local bash/read)")
    parser.add_argument("--out", default="./trace_export", help="Output directory (default: ./trace_export)")
    args = parser.parse_args()

    files = discover_files(args.source, args.input, args.days)
    sess_events: dict[str, list[dict[str, Any]]] = defaultdict(list)
    sess_is_ascend: dict[str, bool] = defaultdict(bool)

    for kind, fpath in files:
        if kind == "codex":
            is_ascend, evs = parse_codex_jsonl(fpath, domain_only=args.domain_only)
        elif kind == "opencode_json":
            is_ascend, evs = parse_opencode_json(fpath, domain_only=args.domain_only)
        else:
            is_ascend, evs = parse_claude_jsonl(fpath, domain_only=args.domain_only)
        if not evs:
            continue
        sh = evs[0]["session_hash"]
        if is_ascend:
            sess_is_ascend[sh] = True
        sess_events[sh].extend(evs)

    all_events: list[dict[str, Any]] = []
    matched_sessions = 0
    for sh, evs in sess_events.items():
        if args.ascend_only and not sess_is_ascend[sh]:
            continue
        matched_sessions += 1
        evs.sort(key=lambda e: e.get("timestamp") or "")
        if args.external_only:
            evs = [e for e in evs if e["resource_category"] != "local_env_tool"]
        all_events.extend(evs)

    compute_retries(all_events)

    out_dir = Path(args.out).expanduser()
    out_dir.mkdir(parents=True, exist_ok=True)

    md_path = out_dir / "trace_summary.md"
    json_path = out_dir / "trace_events_redacted.json"

    md_path.write_text(render_markdown(all_events, len(files), matched_sessions), encoding="utf-8")
    json_path.write_text(json.dumps(all_events, ensure_ascii=False, indent=2), encoding="utf-8")

    print(f"[OK] Scanned {len(files)} log files, matched {matched_sessions} sessions, exported {len(all_events)} tool calls.")
    if matched_sessions == 0:
        print("     [Hint] 未匹配到会话：如使用 --ascend-only 未命中，可去掉 --ascend-only 或用 --input 指定具体日志路径。")
    print(f"     Markdown preview : {md_path.resolve()}")
    print(f"     Redacted JSON    : {json_path.resolve()}")
    print("     请先肉眼打开 trace_summary.md 确认无任何敏感信息后再发送。")
    return 0


if __name__ == "__main__":
    sys.exit(main())
