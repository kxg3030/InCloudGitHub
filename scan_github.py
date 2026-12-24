#!/usr/bin/env python3
"""
InCloud GitHub 云上扫描器 - 主程序
支持全仓扫描 (--user/--org/--repo/--auto) 与 GitHub Events API 新推送持续采集归档 (--events)
"""
import argparse
import os
import signal
import sys
import threading
from typing import List, Optional

from config import (
    ARCHIVE_DIR,
    AUTO_DISCOVERY_MODE,
    DASHBOARD_HOST,
    DASHBOARD_PORT,
    DEFAULT_SCAN_TIMEOUT_MINUTES,
    EVENT_CURSOR_FILE,
    EVENT_POLL_INTERVAL_SECONDS,
    GITHUB_TOKEN,
    MASK_SECRETS,
    MAX_FILES_PER_REPO,
    MAX_REPO_SCAN_SECONDS,
    RECENT_PUSH_DAYS,
    SHALLOW_CLONE_TIMEOUT_SECONDS,
    parse_github_tokens,
)
from console_logger import log_err, log_info, log_warn
from event_archiver import EventArchiver
from event_monitor import GitHubEventMonitor
from github_events import GitHubAuthError, GitHubEventsClient
from scanner import CloudScanner
from web_dashboard import (
    create_dashboard_server,
    start_dashboard_in_background,
    stop_dashboard_server,
)


def print_banner():
    """打印简洁纯 ASCII 程序头"""
    print("=" * 68)
    print("InCloudGitHub | AI API Key Scanner & Events Monitor (v2.0.0)")
    print("=" * 68)


def validate_github_token(token: str) -> bool:
    """验证 GitHub Token 是否存在"""
    if not token:
        log_err("未找到 GitHub Token，请设置环境变量 GITHUB_TOKEN 或传入 --token")
        return False
    return True


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="扫描 GitHub 仓库或持续监听 GitHub Events API 推送消息中的 AI API 密钥",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
使用示例:
  # 扫描指定用户 / 组织 / 单个仓库 / 自动搜索 AI 项目
  python scan_github.py --user username
  python scan_github.py --org organization_name
  python scan_github.py --repo owner/repo_name
  python scan_github.py --auto --max-repos 50

  # 本地安全浅克隆扫描（只读、禁 hooks/子模块、扫完即删；单仓或 --clone-url 无需 Token）
  python scan_github.py --clone-url https://github.com/owner/repo.git
  python scan_github.py --clone-urls-file repos.txt --clone-timeout 60
  python scan_github.py --repo owner/repo --shallow-clone
  python scan_github.py --auto --max-repos 120 --shallow-clone

  # 对接 GitHub Events API 持续采集新推送消息并归档
  python scan_github.py --events --once
  python scan_github.py --events --continuous
  python scan_github.py --events --duration-minutes 8 --max-events 120
  python scan_github.py --events --event-scope org --event-target openai --continuous
  # 本地实时 Web 看板（可单独启动，也可与任意扫描模式叠加实时查看进度和结果）
  python scan_github.py --dashboard
  python scan_github.py --auto --max-repos 50 --dashboard
  python scan_github.py --events --continuous --dashboard
        """,
    )

    # ===== 全仓扫描模式 =====
    repo_group = parser.add_argument_group("全仓扫描模式")
    repo_group.add_argument("--user", type=str, help="扫描指定 GitHub 用户的所有公开仓库")
    repo_group.add_argument("--org", type=str, help="扫描指定 GitHub 组织的所有公开仓库")
    repo_group.add_argument("--repo", type=str, help="扫描单个仓库 (格式: owner/repo_name)")
    repo_group.add_argument("--auto", action="store_true", help="自动搜索并扫描 AI 相关项目")
    repo_group.add_argument(
        "--max-repos",
        type=int,
        default=50,
        help="自动模式下最大扫描仓库数 (默认: 50)",
    )
    repo_group.add_argument(
        "--discovery-mode",
        choices=("hybrid", "repos", "code"),
        default=AUTO_DISCOVERY_MODE,
        help="自动模式仓库发现策略: hybrid=最新活跃仓库+Code Search互补(默认), repos=仅最新活跃仓库, code=仅Code Search",
    )
    repo_group.add_argument(
        "--recent-days",
        type=int,
        default=RECENT_PUSH_DAYS,
        help=f"/search/repositories 筛选最近 N 天有推送的活跃仓库（默认: {RECENT_PUSH_DAYS}）",
    )
    repo_group.add_argument(
        "--no-skip-scanned",
        action="store_true",
        help="不跳过已扫描的仓库，强制重新扫描",
    )
    repo_group.add_argument(
        "--timeout-minutes",
        type=int,
        default=DEFAULT_SCAN_TIMEOUT_MINUTES,
        help=f"全仓扫描总超时分钟数（0 表示不限，默认: {DEFAULT_SCAN_TIMEOUT_MINUTES}）",
    )
    repo_group.add_argument(
        "--max-files-per-repo",
        type=int,
        default=MAX_FILES_PER_REPO,
        help=f"API 模式下单仓最多扫描文件数（0 表示不限，默认: {MAX_FILES_PER_REPO}）",
    )
    repo_group.add_argument(
        "--max-repo-seconds",
        type=int,
        default=MAX_REPO_SCAN_SECONDS,
        help=f"API 模式下单仓最大耗时秒数（0 表示不限，默认: {MAX_REPO_SCAN_SECONDS}）",
    )
    repo_group.add_argument(
        "--shallow-clone",
        action="store_true",
        help="启用本地安全浅克隆模式读取仓库文件（只读、禁 hooks/子模块、扫完即删）",
    )
    repo_group.add_argument(
        "--clone-url",
        action="append",
        default=[],
        help="直接浅克隆指定公开仓库 URL（可重复多次传参，无需 GitHub Token）",
    )
    repo_group.add_argument(
        "--clone-urls-file",
        type=str,
        default=None,
        help="从文本文件读取待浅克隆仓库 URL 列表（每行一个，支持 # 注释，无需 Token）",
    )
    repo_group.add_argument(
        "--clone-timeout",
        type=int,
        default=SHALLOW_CLONE_TIMEOUT_SECONDS,
        help=f"单仓浅克隆超时秒数（默认: {SHALLOW_CLONE_TIMEOUT_SECONDS}）",
    )
    repo_group.add_argument(
        "--no-api-fallback",
        action="store_true",
        help="浅克隆失败或超时时直接跳过，不自动回退到 GitHub REST API",
    )

    # ===== GitHub Events API 持续采集模式 =====
    events_group = parser.add_argument_group("GitHub Events API 推送采集归档模式")
    events_group.add_argument(
        "--events",
        action="store_true",
        help="启用 GitHub Events API 采集新推送消息，按 Commit Diff 匹配并按日归档汇总",
    )
    events_group.add_argument(
        "--event-scope",
        choices=("public", "org", "user", "repo"),
        default="public",
        help="Events 监听范围 (默认: public 全站公开事件)",
    )
    events_group.add_argument(
        "--event-target",
        type=str,
        default=None,
        help="当 --event-scope 为 org/user/repo 时指定目标名称",
    )
    events_group.add_argument(
        "--continuous",
        action="store_true",
        help="本地常驻持续轮询模式（Ctrl+C 优雅停止并落盘）",
    )
    events_group.add_argument(
        "--once",
        action="store_true",
        help="单次拉取最新事件页后退出",
    )
    events_group.add_argument(
        "--duration-minutes",
        type=float,
        default=0.0,
        help="持续采集窗口时长（分钟，适用于 GitHub Actions 定时运行，例如 8）",
    )
    events_group.add_argument(
        "--poll-interval",
        type=int,
        default=EVENT_POLL_INTERVAL_SECONDS,
        help=f"最小轮询间隔秒数（默认: {EVENT_POLL_INTERVAL_SECONDS}，同时遵守 X-Poll-Interval）",
    )
    events_group.add_argument(
        "--max-events",
        type=int,
        default=0,
        help="单次运行最多处理的 PushEvent 数量（0 表示不限）",
    )
    events_group.add_argument(
        "--max-pages",
        type=int,
        default=3,
        help="每轮最多拉取的事件页数（GitHub Events API 最多 3 页，默认: 3）",
    )
    events_group.add_argument(
        "--archive-dir",
        type=str,
        default=None,
        help="事件报告输出目录（--output-dir 的兼容别名，默认: ./scan_reports）",
    )
    events_group.add_argument(
        "--cursor-file",
        type=str,
        default=None,
        help=f"事件游标状态文件路径（默认: {EVENT_CURSOR_FILE}）",
    )

    # ===== 通用参数 =====
    common_group = parser.add_argument_group("通用配置")
    common_group.add_argument(
        "--token",
        type=str,
        help="GitHub Personal Access Token（可选，默认从环境变量/.env 读取）",
    )
    common_group.add_argument(
        "--output-dir",
        type=str,
        default=None,
        help="报告输出目录（全仓与 Events 模式统一默认: ./scan_reports）",
    )
    common_group.add_argument(
        "--summary-json",
        type=str,
        default=None,
        help="可选：写入机器可读的本次运行摘要 JSON（供 GitHub Actions 读取）",
    )
    common_group.add_argument(
        "--mask-secrets",
        action="store_true",
        default=MASK_SECRETS,
        help="启用密钥掩码脱敏（默认不脱敏，完整输出原始匹配内容）",
    )
    common_group.add_argument(
        "--dashboard",
        action="store_true",
        help="启动本地实时 HTML Web 看板（默认 http://127.0.0.1:8765，可单独运行或与扫描模式组合）",
    )
    common_group.add_argument(
        "--dashboard-host",
        type=str,
        default=DASHBOARD_HOST,
        help=f"本地看板绑定地址（默认: {DASHBOARD_HOST}）",
    )
    common_group.add_argument(
        "--dashboard-port",
        type=int,
        default=DASHBOARD_PORT,
        help=f"本地看板监听端口（默认: {DASHBOARD_PORT}）",
    )

    return parser


def main(argv: Optional[List[str]] = None) -> int:
    """主函数，返回进程退出码。"""
    print_banner()
    parser = build_parser()
    args = parser.parse_args(argv)

    has_clone_urls = bool(args.clone_url or args.clone_urls_file)
    has_scan_mode = any([args.user, args.org, args.repo, args.auto, args.events, has_clone_urls])
    if not has_scan_mode and not args.dashboard:
        parser.print_help()
        log_err("请至少指定一个模式 (--user, --org, --repo, --auto, --clone-url, --events 或 --dashboard)")
        return 1

    # 独立看板模式：仅启动本地实时 HTML 页面查看已有报告与跨进程扫描进度（无需 Token）
    if args.dashboard and not has_scan_mode:
        srv = create_dashboard_server(
            host=args.dashboard_host,
            port=args.dashboard_port,
            reports_dir=args.output_dir or args.archive_dir,
        )
        host_addr, port_num = srv.server_address
        log_info(f"本地实时看板已启动: http://{host_addr}:{port_num} (按 Ctrl+C 退出)")
        try:
            srv.serve_forever(poll_interval=0.5)
        except KeyboardInterrupt:
            log_warn("用户停止本地实时看板")
        finally:
            stop_dashboard_server(srv)
        return 0

    tokens = parse_github_tokens(
        os.getenv("GITHUB_TOKENS", ""),
        args.token or os.getenv("GITHUB_TOKEN") or GITHUB_TOKEN,
    )
    token = ",".join(tokens) if len(tokens) > 1 else (tokens[0] if tokens else "")
    # 纯本地浅克隆指定 URL 或 --repo --shallow-clone 无需 GitHub Token
    needs_token = not (has_clone_urls or (args.repo and args.shallow_clone))
    if needs_token and not validate_github_token(token):
        return 1

    dashboard_server = None
    if args.dashboard:
        try:
            dashboard_server, _thread, url = start_dashboard_in_background(
                host=args.dashboard_host,
                port=args.dashboard_port,
                reports_dir=args.output_dir or args.archive_dir,
            )
            log_info(f"本地实时看板已随扫描启动: {url}")
        except OSError as exc:
            log_warn(f"本地看板启动失败（不影响主扫描任务）: {exc}")

    if args.events:
        if args.event_scope != "public" and not args.event_target:
            log_err(f"--event-scope {args.event_scope} 必须配合 --event-target 使用")
            stop_dashboard_server(dashboard_server)
            return 1
        if args.event_scope == "repo" and "/" not in (args.event_target or ""):
            log_err("--event-scope repo 的 --event-target 必须为 owner/repo 格式")
            stop_dashboard_server(dashboard_server)
            return 1

        try:
            resolved_out_dir = args.output_dir or args.archive_dir
            archiver = EventArchiver(
                output_dir=resolved_out_dir,
                cursor_file=args.cursor_file,
            )
            with GitHubEventsClient(token=tokens[0] if tokens else "") as client:
                monitor = GitHubEventMonitor(
                    client=client,
                    archiver=archiver,
                    scope=args.event_scope,
                    target=args.event_target,
                    poll_interval_seconds=args.poll_interval,
                    mask_secrets=args.mask_secrets,
                )
                monitor.run(
                    once=args.once,
                    continuous=args.continuous,
                    duration_minutes=args.duration_minutes,
                    max_events=args.max_events,
                    max_pages=args.max_pages,
                    summary_json_path=args.summary_json,
                )
            return 0
        except KeyboardInterrupt:
            log_warn("用户中断采集")
            return 0
        except GitHubAuthError as exc:
            log_err(f"认证失败: {exc}")
            return 1
        except Exception as exc:
            log_err(f"Events 采集过程中发生错误: {exc}")
            import traceback
            traceback.print_exc()
            return 1
        finally:
            stop_dashboard_server(dashboard_server)

    # 全仓扫描 / 本地浅克隆模式
    if args.output_dir:
        os.environ["OUTPUT_DIR"] = args.output_dir

    try:
        skip_scanned = not args.no_skip_scanned
        clone_urls: List[str] = list(args.clone_url or [])
        if args.clone_urls_file:
            if not os.path.isfile(args.clone_urls_file):
                log_err(f"仓库地址列表文件不存在: {args.clone_urls_file}")
                return 1
            with open(args.clone_urls_file, "r", encoding="utf-8") as f:
                for line in f:
                    stripped = line.strip()
                    if stripped and not stripped.startswith("#"):
                        clone_urls.append(stripped)
            if not clone_urls:
                log_err(f"仓库地址列表文件为空: {args.clone_urls_file}")
                return 1

        use_shallow = bool(args.shallow_clone or clone_urls)
        scanner = CloudScanner(
            token if needs_token or (token and not args.no_api_fallback) else "",
            skip_scanned=skip_scanned,
            timeout_minutes=args.timeout_minutes,
            output_dir=args.output_dir,
            mask_secrets=args.mask_secrets,
            summary_json_path=args.summary_json,
            use_shallow_clone=use_shallow,
            clone_timeout_seconds=args.clone_timeout,
            fallback_to_api=not args.no_api_fallback,
            max_files_per_repo=args.max_files_per_repo,
            max_repo_scan_seconds=args.max_repo_seconds,
        )

        # 监听 SIGINT/SIGTERM 触发优雅收尾，确保已扫出的报告与摘要安全落盘
        previous_handlers = {}
        if threading.current_thread() is threading.main_thread():
            def _handle_stop_signal(signum, _frame):
                log_warn(f"收到终止信号 ({signum})，正在安全保存当前扫描结果并退出...")
                scanner.request_stop()

            for sig_name in ("SIGINT", "SIGTERM"):
                sig = getattr(signal, sig_name, None)
                if sig is not None:
                    try:
                        previous_handlers[sig] = signal.getsignal(sig)
                        signal.signal(sig, _handle_stop_signal)
                    except (ValueError, OSError):
                        pass

        try:
            if clone_urls:
                report_path = scanner.scan_clone_urls(clone_urls)
            elif args.user:
                report_path = scanner.scan_user(args.user)
            elif args.org:
                report_path = scanner.scan_organization(args.org)
            elif args.repo:
                report_path = scanner.scan_single_repo(args.repo)
            else:
                report_path = scanner.scan_ai_projects(
                    max_repos=args.max_repos,
                    discovery_mode=args.discovery_mode,
                    recent_days=args.recent_days,
                )
        finally:
            for sig, handler in previous_handlers.items():
                try:
                    signal.signal(sig, handler)
                except (ValueError, OSError):
                    pass

        log_info(f"报告已保存至: {report_path}")
        return 0
    except KeyboardInterrupt:
        log_warn("用户中断扫描")
        return 0
    except Exception as exc:
        log_err(f"扫描过程中发生错误: {exc}")
        import traceback
        traceback.print_exc()
        return 1
    finally:
        stop_dashboard_server(dashboard_server)


if __name__ == "__main__":
    sys.exit(main())
