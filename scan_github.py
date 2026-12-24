#!/usr/bin/env python3
"""
InCloud GitHub 云上扫描器 - 主程序
支持全仓扫描 (--user/--org/--repo/--auto) 与 GitHub Events API 新推送持续采集归档 (--events)
"""
import argparse
import os
import sys
from typing import List, Optional

from config import (
    ARCHIVE_DIR,
    EVENT_CURSOR_FILE,
    EVENT_POLL_INTERVAL_SECONDS,
    GITHUB_TOKEN,
    MASK_SECRETS,
)
from event_archiver import EventArchiver
from event_monitor import GitHubEventMonitor
from github_events import GitHubAuthError, GitHubEventsClient
from scanner import CloudScanner


def print_banner():
    """打印程序横幅"""
    banner = """
╔═══════════════════════════════════════════════════════════╗
║                                                           ║
║        InCloud GitHub 云上扫描器                          ║
║        AI API Key Scanner & Events Monitor                ║
║                                                           ║
║        Version: 2.0.0                                     ║
║                                                           ║
╚═══════════════════════════════════════════════════════════╝
"""
    print(banner)


def validate_github_token(token: str) -> bool:
    """验证 GitHub Token 是否存在"""
    if not token:
        print("❌ 错误: 未找到 GitHub Token")
        print("\n请按以下步骤设置：")
        print("1. 设置环境变量 GITHUB_TOKEN（或在 .env 文件中配置）")
        print("2. 或通过 --token 参数传入 GitHub Personal Access Token")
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

  # 对接 GitHub Events API 持续采集新推送消息并按日归档汇总
  python scan_github.py --events --once
  python scan_github.py --events --continuous
  python scan_github.py --events --duration-minutes 8 --max-events 120
  python scan_github.py --events --event-scope org --event-target openai --continuous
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
        "--no-skip-scanned",
        action="store_true",
        help="不跳过已扫描的仓库，强制重新扫描",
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

    return parser


def main(argv: Optional[List[str]] = None) -> int:
    """主函数，返回进程退出码。"""
    print_banner()
    parser = build_parser()
    args = parser.parse_args(argv)

    if not any([args.user, args.org, args.repo, args.auto, args.events]):
        parser.print_help()
        print("\n❌ 错误: 请至少指定一个模式 (--user, --org, --repo, --auto 或 --events)")
        return 1

    token = args.token or os.getenv("GITHUB_TOKEN") or GITHUB_TOKEN
    if not validate_github_token(token):
        return 1

    if args.events:
        if args.event_scope != "public" and not args.event_target:
            print(f"❌ 错误: --event-scope {args.event_scope} 必须配合 --event-target 使用")
            return 1
        if args.event_scope == "repo" and "/" not in (args.event_target or ""):
            print("❌ 错误: --event-scope repo 的 --event-target 必须为 owner/repo 格式")
            return 1

        try:
            resolved_out_dir = args.output_dir or args.archive_dir
            archiver = EventArchiver(
                output_dir=resolved_out_dir,
                cursor_file=args.cursor_file,
            )
            with GitHubEventsClient(token=token) as client:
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
            print("\n⚠️  用户中断采集")
            return 0
        except GitHubAuthError as exc:
            print(f"\n❌ 认证失败: {exc}")
            return 1
        except Exception as exc:
            print(f"\n❌ Events 采集过程中发生错误: {exc}")
            import traceback
            traceback.print_exc()
            return 1

    # 全仓扫描模式
    if args.output_dir:
        os.environ["OUTPUT_DIR"] = args.output_dir

    try:
        skip_scanned = not args.no_skip_scanned
        scanner = CloudScanner(
            token,
            skip_scanned=skip_scanned,
            output_dir=args.output_dir,
            mask_secrets=args.mask_secrets,
            summary_json_path=args.summary_json,
        )

        if args.user:
            report_path = scanner.scan_user(args.user)
        elif args.org:
            report_path = scanner.scan_organization(args.org)
        elif args.repo:
            report_path = scanner.scan_single_repo(args.repo)
        else:
            report_path = scanner.scan_ai_projects(max_repos=args.max_repos)

        print("\n✅ 扫描完成！")
        print(f"📄 报告已保存至: {report_path}")
        return 0
    except KeyboardInterrupt:
        print("\n\n⚠️  用户中断扫描")
        return 0
    except Exception as exc:
        print(f"\n❌ 扫描过程中发生错误: {exc}")
        import traceback
        traceback.print_exc()
        return 1


if __name__ == "__main__":
    sys.exit(main())
