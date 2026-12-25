"""
跨进程实时扫描进度与日志状态总线（零第三方依赖）
- 扫描器（CloudScanner / GitHubEventMonitor）运行期间将进度、当前仓库/轮次、
  剩余配额、脱敏命中记录与实时日志原子写入 scan_history/live_status.json；
- 本地 Web 看板（web_dashboard.py）可通过 SSE / JSON API 实时读取（支持同进程或独立进程）。
"""
import json
import os
import threading
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional

from config import LIVE_STATUS_FILE, format_app_time, now_app_time


MAX_RECENT_LOGS = 200
MAX_RECENT_HITS = 200


def mask_secret_preview(secret: str) -> str:
    """统一密钥掩码脱敏，绝不在实时状态文件或未认证 Web 响应中输出明文。"""
    if not secret:
        return ""
    if len(secret) <= 8:
        return "*" * len(secret)
    return f"{secret[:4]}{'*' * (len(secret) - 8)}{secret[-4:]}"


def mask_snippet(snippet: str, secret: str) -> str:
    cleaned = (snippet or "").strip()
    if secret and secret in cleaned:
        cleaned = cleaned.replace(secret, mask_secret_preview(secret))
    if len(cleaned) > 300:
        cleaned = cleaned[:300] + "..."
    return cleaned


def _now_str() -> str:
    return format_app_time(now_app_time())


def default_live_status() -> Dict:
    return {
        "state": "idle",
        "mode": "",
        "stage": "空闲",
        "current_target": "",
        "completed_units": 0,
        "total_units": 0,
        "progress_percent": 0.0,
        "hits_count": 0,
        "high_count": 0,
        "medium_count": 0,
        "rate_limit_remaining": None,
        "report_path": "",
        "stop_reason": "",
        "started_at": "",
        "updated_at": "",
        "finished_at": "",
        "pid": os.getpid(),
        "recent_logs": [],
        "recent_hits": [],
    }


class LiveStatusTracker:
    """线程安全、原子落盘的实时扫描状态追踪器。"""

    def __init__(self, status_file: Optional[str] = None, enabled: bool = True):
        self.status_file = Path(status_file or os.getenv("LIVE_STATUS_FILE", LIVE_STATUS_FILE))
        self.enabled = enabled
        self._lock = threading.Lock()
        self._state: Dict = default_live_status()

    def start(self, mode: str, stage: str = "初始化中", total_units: int = 0):
        with self._lock:
            now = _now_str()
            self._state = default_live_status()
            self._state.update(
                {
                    "state": "running",
                    "mode": mode,
                    "stage": stage,
                    "total_units": max(0, int(total_units)),
                    "started_at": now,
                    "updated_at": now,
                    "pid": os.getpid(),
                }
            )
            self._append_log_locked("INFO", f"开始任务 | mode={mode} | {stage}")
            self._flush_locked()

    def update(
        self,
        *,
        stage: Optional[str] = None,
        current_target: Optional[str] = None,
        completed_units: Optional[int] = None,
        total_units: Optional[int] = None,
        rate_limit_remaining: Optional[int] = None,
        report_path: Optional[str] = None,
        state: Optional[str] = None,
    ):
        with self._lock:
            if stage is not None:
                self._state["stage"] = stage
            if current_target is not None:
                self._state["current_target"] = current_target
            if total_units is not None:
                self._state["total_units"] = max(0, int(total_units))
            if completed_units is not None:
                self._state["completed_units"] = max(0, int(completed_units))
            if rate_limit_remaining is not None:
                self._state["rate_limit_remaining"] = rate_limit_remaining
            if report_path is not None:
                self._state["report_path"] = str(report_path)
            if state is not None:
                self._state["state"] = state

            total = self._state["total_units"]
            done = self._state["completed_units"]
            self._state["progress_percent"] = (
                round(min(100.0, (done / total) * 100.0), 1) if total > 0 else 0.0
            )
            self._state["updated_at"] = _now_str()
            self._flush_locked()

    def add_log(self, level: str, message: str):
        with self._lock:
            self._append_log_locked(level, message)
            self._state["updated_at"] = _now_str()
            self._flush_locked()

    def record_hits(self, hits: List[Dict], source: str = "resp"):
        """记录脱敏后的实时命中（同时累加高/中危统计）。"""
        if not hits:
            return
        with self._lock:
            now = _now_str()
            for item in hits:
                raw_secret = str(item.get("secret") or "")
                masked_secret = mask_secret_preview(raw_secret)
                snippet = mask_snippet(
                    str(item.get("line_content") or raw_secret),
                    raw_secret,
                )
                confidence = str(item.get("confidence") or "medium")
                self._state["hits_count"] += 1
                if confidence == "high":
                    self._state["high_count"] += 1
                elif confidence == "medium":
                    self._state["medium_count"] += 1

                entry = {
                    "time": str(item.get("scan_time") or item.get("archived_at") or now),
                    "source": source,
                    "repo_url": str(item.get("repo_url") or ""),
                    "repo_name": str(item.get("repo_name") or ""),
                    "file_path": str(item.get("file_path") or ""),
                    "line_number": item.get("line_number"),
                    "rule": str(item.get("rule") or item.get("secret_type") or "未知规则"),
                    "confidence": confidence,
                    "secret_preview": masked_secret,
                    "snippet": snippet,
                    "base_url": str(item.get("base_url") or ""),
                }
                self._state["recent_hits"].insert(0, entry)

            if len(self._state["recent_hits"]) > MAX_RECENT_HITS:
                self._state["recent_hits"] = self._state["recent_hits"][:MAX_RECENT_HITS]
            self._state["updated_at"] = now
            self._flush_locked()

    def finish(
        self,
        stop_reason: str = "completed",
        report_path: str = "",
        rate_limit_remaining: Optional[int] = None,
    ):
        with self._lock:
            now = _now_str()
            state_map = {
                "completed": "completed",
                "once_completed": "completed",
                "window_elapsed": "completed",
                "max_events_reached": "completed",
                "timeout": "timeout",
                "rate_limit": "rate_limit",
                "rate_limited_window_exit": "rate_limit",
                "interrupted": "interrupted",
                "auth_error": "error",
                "network_error": "error",
            }
            self._state["state"] = state_map.get(stop_reason, "completed")
            self._state["stop_reason"] = stop_reason
            self._state["stage"] = f"已结束 ({stop_reason})"
            if report_path:
                self._state["report_path"] = str(report_path)
            if rate_limit_remaining is not None:
                self._state["rate_limit_remaining"] = rate_limit_remaining
            self._state["updated_at"] = now
            self._state["finished_at"] = now
            if self._state["total_units"] > 0 and stop_reason == "completed":
                self._state["completed_units"] = self._state["total_units"]
                self._state["progress_percent"] = 100.0
            self._append_log_locked(
                "DONE",
                f"任务结束 ({stop_reason}) | 命中 {self._state['hits_count']} 条",
            )
            self._flush_locked()

    def snapshot(self) -> Dict:
        with self._lock:
            return json.loads(json.dumps(self._state))

    def _append_log_locked(self, level: str, message: str):
        self._state["recent_logs"].append(
            {
                "time": now_app_time().strftime("%H:%M:%S"),
                "level": level.upper(),
                "message": str(message),
            }
        )
        if len(self._state["recent_logs"]) > MAX_RECENT_LOGS:
            self._state["recent_logs"] = self._state["recent_logs"][-MAX_RECENT_LOGS:]

    def _flush_locked(self):
        if not self.enabled:
            return
        try:
            self.status_file.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.status_file.with_name(f".{self.status_file.name}.tmp.{os.getpid()}")
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(self._state, f, indent=2, ensure_ascii=False)
                f.flush()
            os.replace(tmp, self.status_file)
        except OSError:
            pass


def read_live_status(status_file: Optional[str] = None) -> Dict:
    """读取当前磁盘上的实时进度快照；不存在或损坏时返回安全默认空闲状态。"""
    path = Path(status_file or os.getenv("LIVE_STATUS_FILE", LIVE_STATUS_FILE))
    base = default_live_status()
    if not path.exists():
        return base
    try:
        loaded = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(loaded, dict):
            base.update(loaded)
    except (OSError, ValueError):
        pass
    return base
