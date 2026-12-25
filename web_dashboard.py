"""
InCloudGitHub 本地实时 Web 看板服务（零第三方依赖，基于标准库 ThreadingHTTPServer + SSE）

功能：
- 实时查看扫描进度、当前目标仓库/轮次、进度百分比、剩余 GitHub API 配额与实时日志流；
- 自动聚合解析 scan_reports/scan_*.txt（全仓报告 + Events 推送报告）与实时命中；
- 提供 SSE (/api/stream) 推送与 REST JSON 接口 (/api/status, /api/reports, /api/findings)。

安全默认：
- 默认仅监听 127.0.0.1:8765，不暴露公网；
- HTTP 响应中所有密钥与代码片段默认强制脱敏，防止未认证本地请求泄露明文凭据；
- 响应头附带 X-Content-Type-Options / X-Frame-Options / Cache-Control: no-store。
"""
import hmac
import json
import os
import re
import threading
import time
from collections import Counter, defaultdict, deque
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Dict, List, Optional, Tuple
from urllib.parse import parse_qs, urlparse

from config import (
    DASHBOARD_HOST,
    DASHBOARD_PORT,
    DASHBOARD_TOKEN,
    EVENT_CURSOR_FILE,
    LIVE_STATUS_FILE,
    OUTPUT_DIR,
    format_app_time,
    now_app_time,
)
from live_status import mask_secret_preview, read_live_status
from secret_detector import SecretDetector


_WEB_DIR = Path(__file__).resolve().parent / "web"
_DASHBOARD_HTML_PATH = _WEB_DIR / "dashboard.html"

_BLOCK_INDEX_RE = re.compile(r"^\[(\d+)\]$")
_REPORT_HEADER_HITS_RE = re.compile(r"命中数:\s*(\d+)\s*\|\s*涉及仓库:\s*(\d+)")
_LINE_SUFFIX_RE = re.compile(r"^(.*?):(\d+)$")

_AUTH_FAIL_WINDOW = 60.0
_AUTH_FAIL_LIMIT = 10

# 仅用于提取片段里疑似密钥的复用检测器（不启用 BPE，轻量快速）
_MASK_DETECTOR = SecretDetector(enable_bpe_filter=False)
_FALLBACK_SECRET_TOKEN_RE = re.compile(
    r"\b(?:sk-(?:or-v1-|proj-|svcacct-|ant-)?[A-Za-z0-9_-]{16,}|"
    r"AIza[0-9A-Za-z_-]{20,}|AQ\.[A-Za-z0-9_-]{20,}|"
    r"ABSK[A-Za-z0-9+/=_-]{20,}|(?:AKIA|ASIA)[0-9A-Z]{16}|"
    r"(?:hf_|gsk_|xai-|r8_|pplx-|fw_)[A-Za-z0-9_-]{16,})\b"
)


def classify_vendor(rule_text: str) -> str:
    """将规则说明归纳为简洁厂商标签，供前端筛选与图表聚合。"""
    low = (rule_text or "").lower()
    if "anthropic" in low or "claude" in low or "sk-ant-" in low:
        return "Anthropic"
    if "azure" in low:
        return "Azure AI"
    if "openrouter" in low or "sk-or-v1-" in low:
        return "OpenRouter"
    if "openai" in low or "sk-proj-" in low or "sk-svcacct-" in low or "sk-..." in low:
        return "OpenAI"
    if "bedrock" in low or "aws" in low or "absk" in low or "akia" in low:
        return "AWS Bedrock"
    if "vertex" in low or "gcp" in low or "aq." in low:
        return "Google Vertex"
    if "gemini" in low or "google" in low or "aiza" in low or "genai" in low:
        return "Google Gemini"
    if "deepseek" in low:
        return "DeepSeek"
    if "dashscope" in low or "百炼" in low:
        return "Aliyun DashScope"
    if "moonshot" in low or "kimi" in low:
        return "Moonshot"
    if "zhipu" in low or "glm" in low:
        return "Zhipu"
    if "groq" in low or "gsk_" in low:
        return "Groq"
    if "xai" in low or "xai-" in low:
        return "xAI"
    if "hugging" in low or "hf_" in low:
        return "Hugging Face"
    if "replicate" in low or "r8_" in low:
        return "Replicate"
    if "perplexity" in low or "pplx-" in low:
        return "Perplexity"
    if "fireworks" in low or "fw_" in low:
        return "Fireworks"
    if "cohere" in low:
        return "Cohere"
    return "Other"


def mask_snippet_text(snippet: str) -> str:
    """对代码片段中所有识别到的密钥执行掩码脱敏，确保 Web API 默认不暴露明文凭据。"""
    if not snippet:
        return ""
    masked = snippet
    # 1. 使用 SecretDetector 正则直接脱敏匹配项（含环境变量赋值捕获组）
    for pattern in _MASK_DETECTOR.patterns:
        for match in pattern.finditer(snippet):
            secret = match.group(1) if (match.lastindex and match.group(1)) else match.group(0)
            if secret and secret in masked:
                masked = masked.replace(secret, mask_secret_preview(secret))
    # 2. 兜底拦截未触发完整规则但具有明显密钥前缀的串
    masked = _FALLBACK_SECRET_TOKEN_RE.sub(
        lambda m: mask_secret_preview(m.group(0)),
        masked,
    )
    if len(masked) > 360:
        masked = masked[:360] + "..."
    return masked


def _extract_repo_name(repo_url: str) -> str:
    cleaned = (repo_url or "").strip().rstrip("/")
    if "github.com/" in cleaned:
        tail = cleaned.split("github.com/", 1)[1]
        parts = [p for p in tail.split("/") if p]
        if len(parts) >= 2:
            return f"{parts[0]}/{parts[1]}"
    return cleaned


def parse_report_file(report_path: Path, reveal: bool = False) -> Tuple[Dict, List[Dict]]:
    """
    解析统一分块纯文本报告（scan_resp_report_*.txt / scan_event_report_*.txt），
    返回 (report_meta, findings_list)。
    """
    name = report_path.name
    source = "event" if name.startswith("scan_event_report_") else "resp"
    meta: Dict = {
        "name": name,
        "path": str(report_path),
        "source": source,
        "scan_time": "",
        "scan_type": "",
        "hits_count": 0,
        "repos_count": 0,
        "size_bytes": 0,
        "mtime": 0.0,
    }
    try:
        stat = report_path.stat()
        meta["size_bytes"] = stat.st_size
        meta["mtime"] = stat.st_mtime
        raw_text = report_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return meta, []

    lines = raw_text.splitlines()
    findings: List[Dict] = []
    current: Optional[Dict] = None

    def _flush_current():
        nonlocal current
        if not current:
            return
        raw_loc = current.get("raw_location", "")
        line_num: Optional[int] = None
        file_path = raw_loc
        m_loc = _LINE_SUFFIX_RE.match(raw_loc)
        if m_loc:
            file_path = m_loc.group(1)
            try:
                line_num = int(m_loc.group(2))
            except ValueError:
                line_num = None

        raw_snippet = current.get("snippet", "")
        displayed_snippet = raw_snippet if reveal else mask_snippet_text(raw_snippet)
        rule = current.get("rule", "未知规则")
        repo_url = current.get("repo_url", "")
        findings.append(
            {
                "time": current.get("time", ""),
                "source": source,
                "report_name": name,
                "repo_url": repo_url,
                "repo_name": _extract_repo_name(repo_url),
                "file_path": file_path,
                "line_number": line_num,
                "rule": rule,
                "vendor": classify_vendor(rule),
                "snippet": displayed_snippet,
                "base_url": current.get("base_url", ""),
            }
        )
        current = None

    for raw_line in lines:
        line = raw_line.strip()
        if not line:
            continue
        if line.startswith("扫描时间:") and current is None:
            meta["scan_time"] = line.split(":", 1)[1].strip()
            continue
        if line.startswith("扫描类型:") and current is None:
            meta["scan_type"] = line.split(":", 1)[1].strip()
            continue
        if current is None:
            m_hits = _REPORT_HEADER_HITS_RE.search(line)
            if m_hits:
                meta["hits_count"] = int(m_hits.group(1))
                meta["repos_count"] = int(m_hits.group(2))
                continue

        if _BLOCK_INDEX_RE.match(line):
            _flush_current()
            current = {}
            continue

        if current is not None:
            if line.startswith("时间:"):
                current["time"] = line.split(":", 1)[1].strip()
            elif line.startswith("仓库地址:"):
                current["repo_url"] = line.split(":", 1)[1].strip()
            elif line.startswith("文件路径:"):
                current["raw_location"] = line.split(":", 1)[1].strip()
            elif line.startswith("匹配规则:"):
                current["rule"] = line.split(":", 1)[1].strip()
            elif line.startswith("代码片段:"):
                current["snippet"] = line.split(":", 1)[1].strip()
            elif line.startswith("关联地址:"):
                current["base_url"] = line.split(":", 1)[1].strip()

    _flush_current()
    if findings and meta["hits_count"] == 0:
        meta["hits_count"] = len(findings)
        meta["repos_count"] = len({f["repo_url"] for f in findings if f["repo_url"]})

    return meta, findings


class DashboardDataStore:
    """只读聚合 scan_reports/、scan_history/ 与 live_status.json，供看板 API 消费。"""

    def __init__(
        self,
        reports_dir: Optional[str] = None,
        history_dir: Optional[str] = None,
        live_status_file: Optional[str] = None,
    ):
        self.reports_dir = Path(reports_dir or os.getenv("OUTPUT_DIR", OUTPUT_DIR))
        self.history_dir = Path(history_dir or "./scan_history")
        self.live_status_file = Path(
            live_status_file or os.getenv("LIVE_STATUS_FILE", LIVE_STATUS_FILE)
        )

    def _list_report_files(self) -> List[Path]:
        if not self.reports_dir.exists():
            return []
        files = [
            p
            for p in self.reports_dir.iterdir()
            if p.is_file() and p.suffix == ".txt" and p.name.startswith("scan_")
        ]
        files.sort(key=lambda p: (p.name, p.stat().st_mtime), reverse=True)
        return files

    def _read_history_stats(self) -> Dict:
        stats = {
            "total_scanned_repos": 0,
            "repos_with_findings": 0,
            "last_history_updated": "",
            "events_total_push_scanned": 0,
            "events_total_archived": 0,
            "events_last_poll_at": "",
        }
        scanned_file = self.history_dir / "scanned_repos.json"
        if scanned_file.exists():
            try:
                data = json.loads(scanned_file.read_text(encoding="utf-8"))
                repos = data.get("repos") or {}
                stats["total_scanned_repos"] = int(data.get("total_scanned", len(repos)))
                stats["repos_with_findings"] = sum(
                    1
                    for info in repos.values()
                    if isinstance(info, dict) and int(info.get("findings_count", 0)) > 0
                )
                stats["last_history_updated"] = str(data.get("last_updated") or "")
            except (OSError, ValueError):
                pass

        cursor_file = self.history_dir / Path(EVENT_CURSOR_FILE).name
        if cursor_file.exists():
            try:
                data = json.loads(cursor_file.read_text(encoding="utf-8"))
                scopes = data.get("scopes") or {}
                for scope_data in scopes.values():
                    if not isinstance(scope_data, dict):
                        continue
                    stats["events_total_push_scanned"] += int(
                        scope_data.get("total_push_events_scanned", 0)
                    )
                    stats["events_total_archived"] += int(
                        scope_data.get("total_findings_archived", 0)
                    )
                    last_poll = str(scope_data.get("last_poll_at") or "")
                    if last_poll > stats["events_last_poll_at"]:
                        stats["events_last_poll_at"] = last_poll
            except (OSError, ValueError):
                pass
        return stats

    def get_reports(self) -> List[Dict]:
        result = []
        for path in self._list_report_files():
            meta, _ = parse_report_file(path, reveal=False)
            result.append(meta)
        return result

    def get_status(self) -> Dict:
        live = read_live_status(str(self.live_status_file))
        history = self._read_history_stats()
        report_files = self._list_report_files()
        resp_reports = sum(1 for p in report_files if not p.name.startswith("scan_event_report_"))
        event_reports = len(report_files) - resp_reports
        return {
            "live": live,
            "history": history,
            "reports_summary": {
                "total": len(report_files),
                "resp": resp_reports,
                "event": event_reports,
            },
            "server_time": format_app_time(now_app_time()),
        }

    def get_findings(
        self,
        report: str = "",
        source: str = "",
        vendor: str = "",
        query: str = "",
        limit: int = 50,
        offset: int = 0,
        reveal: bool = False,
    ) -> Dict:
        all_items: List[Dict] = []
        seen_keys = set()

        # 1. 若未指定单个历史报告，先合并实时状态里的最新命中（确保扫到即见）
        if not report:
            live = read_live_status(str(self.live_status_file))
            for item in live.get("recent_hits") or []:
                if not isinstance(item, dict):
                    continue
                rule = str(item.get("rule") or "未知规则")
                src = str(item.get("source") or "resp")
                entry = {
                    "time": str(item.get("time") or ""),
                    "source": src,
                    "report_name": "live",
                    "repo_url": str(item.get("repo_url") or ""),
                    "repo_name": str(item.get("repo_name") or _extract_repo_name(item.get("repo_url", ""))),
                    "file_path": str(item.get("file_path") or ""),
                    "line_number": item.get("line_number"),
                    "rule": rule,
                    "vendor": classify_vendor(rule),
                    "snippet": str(item.get("snippet") or item.get("secret_preview") or ""),
                    "base_url": str(item.get("base_url") or ""),
                }
                dedup_key = (
                    entry["repo_url"],
                    entry["file_path"],
                    entry["line_number"],
                    entry["rule"],
                    entry["snippet"],
                )
                if dedup_key not in seen_keys:
                    seen_keys.add(dedup_key)
                    all_items.append(entry)

        # 2. 解析全部（或指定）报告文件
        for path in self._list_report_files():
            if report and path.name != report:
                continue
            _, file_findings = parse_report_file(path, reveal=reveal)
            for entry in file_findings:
                dedup_key = (
                    entry["repo_url"],
                    entry["file_path"],
                    entry["line_number"],
                    entry["rule"],
                    entry["snippet"],
                )
                if dedup_key not in seen_keys:
                    seen_keys.add(dedup_key)
                    all_items.append(entry)

        # 按时间降序
        all_items.sort(key=lambda x: x.get("time") or "", reverse=True)

        # 汇总图表统计（基于当前报告范围过滤前）
        vendor_counts = Counter(item["vendor"] for item in all_items)
        source_counts = Counter(item["source"] for item in all_items)
        distinct_repos = len({item["repo_url"] for item in all_items if item.get("repo_url")})

        # 应用筛选条件
        filtered = all_items
        if source in ("resp", "event"):
            filtered = [item for item in filtered if item["source"] == source]
        if vendor:
            filtered = [item for item in filtered if item["vendor"] == vendor]
        q_clean = (query or "").strip().lower()
        if q_clean:
            filtered = [
                item
                for item in filtered
                if q_clean
                in " ".join(
                    [
                        item.get("repo_name", ""),
                        item.get("repo_url", ""),
                        item.get("file_path", ""),
                        item.get("rule", ""),
                        item.get("vendor", ""),
                        item.get("snippet", ""),
                        item.get("base_url", ""),
                    ]
                ).lower()
            ]

        total = len(filtered)
        safe_limit = max(1, min(int(limit), 500))
        safe_offset = max(0, int(offset))
        page_items = filtered[safe_offset : safe_offset + safe_limit]

        return {
            "items": page_items,
            "total": total,
            "all_total": len(all_items),
            "distinct_repos": distinct_repos,
            "limit": safe_limit,
            "offset": safe_offset,
            "vendor_counts": dict(vendor_counts.most_common(12)),
            "source_counts": {
                "resp": source_counts.get("resp", 0),
                "event": source_counts.get("event", 0),
            },
            "vendors": sorted(vendor_counts.keys()),
        }

    def fingerprint(self) -> str:
        """用于 SSE 增量判断：当 live_status 或报告文件 mtime 变化时返回新指纹。"""
        parts = []
        if self.live_status_file.exists():
            try:
                st = self.live_status_file.stat()
                parts.append(f"live:{st.st_mtime_ns}:{st.st_size}")
            except OSError:
                pass
        for path in self._list_report_files()[:20]:
            try:
                st = path.stat()
                parts.append(f"{path.name}:{st.st_mtime_ns}:{st.st_size}")
            except OSError:
                pass
        return "|".join(parts)


class DashboardHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(
        self,
        server_address: Tuple[str, int],
        store: DashboardDataStore,
        dashboard_token: str = "",
    ):
        self.store = store
        self.dashboard_token = (dashboard_token or "").strip()
        self.stop_event = threading.Event()
        self._auth_failures: Dict[str, deque] = defaultdict(deque)
        self._auth_lock = threading.Lock()
        super().__init__(server_address, DashboardRequestHandler)

    def check_reveal_auth(self, client_ip: str, supplied_token: str) -> Tuple[bool, int, str]:
        if not self.dashboard_token:
            return False, HTTPStatus.FORBIDDEN, "未配置 DASHBOARD_TOKEN，已强制保持脱敏只读模式"
        now = time.time()
        with self._auth_lock:
            win = self._auth_failures[client_ip]
            while win and now - win[0] > _AUTH_FAIL_WINDOW:
                win.popleft()
            if len(win) >= _AUTH_FAIL_LIMIT:
                return False, HTTPStatus.TOO_MANY_REQUESTS, "认证失败次数过多，请稍后再试"
        if not supplied_token:
            return False, HTTPStatus.UNAUTHORIZED, "缺少 X-API-Token 请求头"
        if hmac.compare_digest(self.dashboard_token.encode("utf-8"), supplied_token.encode("utf-8")):
            return True, HTTPStatus.OK, ""
        with self._auth_lock:
            self._auth_failures[client_ip].append(now)
        return False, HTTPStatus.UNAUTHORIZED, "X-API-Token 无效"


class DashboardRequestHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args):  # noqa: A002
        # 静默标准访问日志，避免刷屏污染扫描输出
        return

    def _send_security_headers(self):
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Cache-Control", "no-store")

    def _send_json(self, payload: Dict, status: int = HTTPStatus.OK):
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self._send_security_headers()
        self.end_headers()
        self.wfile.write(body)

    def _send_html(self, html_bytes: bytes, status: int = HTTPStatus.OK):
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(html_bytes)))
        self._send_security_headers()
        self.end_headers()
        self.wfile.write(html_bytes)

    def _handle_sse(self):
        server: DashboardHTTPServer = self.server  # type: ignore[assignment]
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Transfer-Encoding", "chunked")
        self.send_header("Connection", "close")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.close_connection = True
        self.end_headers()

        def _write_chunk(data_bytes: bytes):
            frame = f"{len(data_bytes):x}\r\n".encode("ascii") + data_bytes + b"\r\n"
            self.wfile.write(frame)
            self.wfile.flush()

        last_fp = None
        last_ping = time.monotonic()
        try:
            while not server.stop_event.is_set():
                fp = server.store.fingerprint()
                if fp != last_fp:
                    last_fp = fp
                    payload = json.dumps(server.store.get_status(), ensure_ascii=False)
                    _write_chunk(f"event: status\ndata: {payload}\n\n".encode("utf-8"))
                    last_ping = time.monotonic()
                elif time.monotonic() - last_ping >= 15.0:
                    _write_chunk(b": ping\n\n")
                    last_ping = time.monotonic()
                server.stop_event.wait(1.0)
            self.wfile.write(b"0\r\n\r\n")
            self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, OSError):
            return

    def do_GET(self):  # noqa: N802
        server: DashboardHTTPServer = self.server  # type: ignore[assignment]
        parsed = urlparse(self.path)
        path = parsed.path
        params = parse_qs(parsed.query)

        if path in ("/", "/index.html", "/dashboard"):
            if not _DASHBOARD_HTML_PATH.exists():
                self._send_json({"error": "dashboard.html 未找到"}, HTTPStatus.NOT_FOUND)
                return
            self._send_html(_DASHBOARD_HTML_PATH.read_bytes())
            return

        if path == "/favicon.ico":
            self.send_response(HTTPStatus.NO_CONTENT)
            self._send_security_headers()
            self.end_headers()
            return

        if path == "/api/status":
            data = server.store.get_status()
            data["auth_enabled"] = bool(server.dashboard_token)
            self._send_json(data)
            return

        if path == "/api/reports":
            self._send_json({"reports": server.store.get_reports()})
            return

        if path == "/api/findings":
            reveal_requested = (params.get("reveal", ["0"])[0] or "").lower() in ("1", "true")
            reveal = False
            if reveal_requested:
                ok, code, err_msg = server.check_reveal_auth(
                    self.client_address[0] if self.client_address else "?",
                    (self.headers.get("X-API-Token") or "").strip(),
                )
                if not ok:
                    self._send_json({"error": err_msg}, code)
                    return
                reveal = True

            try:
                limit = int(params.get("limit", ["50"])[0])
                offset = int(params.get("offset", ["0"])[0])
            except ValueError:
                self._send_json({"error": "limit/offset 必须为整数"}, HTTPStatus.BAD_REQUEST)
                return

            data = server.store.get_findings(
                report=params.get("report", [""])[0],
                source=params.get("source", [""])[0],
                vendor=params.get("vendor", [""])[0],
                query=params.get("q", [""])[0],
                limit=limit,
                offset=offset,
                reveal=reveal,
            )
            self._send_json(data)
            return

        if path == "/api/stream":
            self._handle_sse()
            return

        self._send_json({"error": "Not Found"}, HTTPStatus.NOT_FOUND)


def create_dashboard_server(
    host: str = DASHBOARD_HOST,
    port: int = DASHBOARD_PORT,
    reports_dir: Optional[str] = None,
    history_dir: Optional[str] = None,
    live_status_file: Optional[str] = None,
    dashboard_token: Optional[str] = None,
) -> DashboardHTTPServer:
    store = DashboardDataStore(
        reports_dir=reports_dir,
        history_dir=history_dir,
        live_status_file=live_status_file,
    )
    tok = DASHBOARD_TOKEN if dashboard_token is None else dashboard_token
    return DashboardHTTPServer((host, int(port)), store=store, dashboard_token=tok)


def start_dashboard_in_background(
    host: str = DASHBOARD_HOST,
    port: int = DASHBOARD_PORT,
    reports_dir: Optional[str] = None,
    history_dir: Optional[str] = None,
    live_status_file: Optional[str] = None,
    dashboard_token: Optional[str] = None,
) -> Tuple[DashboardHTTPServer, threading.Thread, str]:
    """在后台守护线程中拉起本地实时看板，返回 (server, thread, url)。"""
    server = create_dashboard_server(
        host=host,
        port=port,
        reports_dir=reports_dir,
        history_dir=history_dir,
        live_status_file=live_status_file,
        dashboard_token=dashboard_token,
    )
    actual_port = server.server_address[1]
    display_host = "127.0.0.1" if host in ("0.0.0.0", "") else host
    url = f"http://{display_host}:{actual_port}"
    thread = threading.Thread(
        target=server.serve_forever,
        kwargs={"poll_interval": 0.5},
        name="InCloudGitHub-Dashboard",
        daemon=True,
    )
    thread.start()
    return server, thread, url


def stop_dashboard_server(server: Optional[DashboardHTTPServer]):
    if server is None:
        return
    server.stop_event.set()
    try:
        server.shutdown()
        server.server_close()
    except OSError:
        pass


if __name__ == "__main__":
    srv = create_dashboard_server()
    host_addr, port_num = srv.server_address
    print(f"[INFO] InCloudGitHub 实时看板已启动: http://{host_addr}:{port_num} (按 Ctrl+C 停止)")
    try:
        srv.serve_forever(poll_interval=0.5)
    except KeyboardInterrupt:
        print("\n[INFO] 正在停止本地实时看板...")
    finally:
        stop_dashboard_server(srv)
