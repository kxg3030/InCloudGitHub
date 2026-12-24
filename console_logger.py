"""
统一控制台日志模块（方案 1：纯 ASCII 固定宽度工程日志标签）
配色策略：
- 发现问题 / 命中（HIT 及含命中的汇总）：使用 ANSI 绿色高亮；
- 无问题与常规运行日志（INFO / SCAN / OK / SKIP / WAIT / WARN / ERR 等）：保持默认黑白色。
"""
import os
import sys
from datetime import datetime
from typing import Optional


ANSI_GREEN = "\033[1;32m"
ANSI_RESET = "\033[0m"


def should_use_color() -> bool:
    """
    判断是否输出 ANSI 颜色：
    - 尊重标准 NO_COLOR 环境变量；
    - GitHub Actions 环境（即使接了 | tee 管道）与 FORCE_COLOR 默认开启；
    - 本地交互终端（isatty）自动开启。
    """
    if os.getenv("NO_COLOR"):
        return False
    force = os.getenv("FORCE_COLOR", "").strip().lower()
    if force and force not in ("0", "false", "no"):
        return True
    if os.getenv("GITHUB_ACTIONS", "").strip().lower() == "true":
        return True
    return bool(getattr(sys.stdout, "isatty", lambda: False)())


def format_log(
    tag: str,
    message: str,
    highlight_green: bool = False,
    use_color: Optional[bool] = None,
    now: Optional[datetime] = None,
) -> str:
    """格式化单行固定宽度 ASCII 日志，仅在命中高亮时包裹 ANSI 绿色。"""
    ts = (now or datetime.now()).strftime("%H:%M:%S")
    padded_tag = f"{tag.upper():<5}"
    line = f"[{ts}] [{padded_tag}] {message}"
    color_enabled = should_use_color() if use_color is None else use_color
    if highlight_green and color_enabled:
        return f"{ANSI_GREEN}{line}{ANSI_RESET}"
    return line


def emit_log(tag: str, message: str, highlight_green: bool = False):
    print(format_log(tag=tag, message=message, highlight_green=highlight_green))


def log_info(message: str):
    emit_log("INFO", message, highlight_green=False)


def log_scan(message: str):
    emit_log("SCAN", message, highlight_green=False)


def log_hit(message: str):
    emit_log("HIT", message, highlight_green=True)


def log_ok(message: str):
    emit_log("OK", message, highlight_green=False)


def log_skip(message: str):
    emit_log("SKIP", message, highlight_green=False)


def log_wait(message: str):
    emit_log("WAIT", message, highlight_green=False)


def log_warn(message: str):
    emit_log("WARN", message, highlight_green=False)


def log_err(message: str):
    emit_log("ERR", message, highlight_green=False)


def log_poll(message: str, has_hits: bool = False):
    emit_log("POLL", message, highlight_green=has_hits)


def log_idle(message: str):
    emit_log("IDLE", message, highlight_green=False)


def log_done(message: str, has_hits: bool = False):
    emit_log("DONE", message, highlight_green=has_hits)
