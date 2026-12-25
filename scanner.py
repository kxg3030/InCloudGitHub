"""
主扫描器模块 - 整合全仓扫描流程
"""
import time
from datetime import datetime
from pathlib import Path
from typing import Callable, Dict, List, Optional
from config import (
    AUTO_DISCOVERY_MODE,
    CORE_MIN_RATE_LIMIT_REMAINING,
    DEFAULT_SCAN_TIMEOUT_MINUTES,
    LIVE_STATUS_FILE,
    MAX_FILES_PER_REPO,
    MAX_REPO_SCAN_SECONDS,
    OUTPUT_DIR,
    RECENT_PUSH_DAYS,
    SHALLOW_CLONE_TIMEOUT_SECONDS,
    format_app_time,
    now_app_time,
)
from console_logger import (
    log_done,
    log_err,
    log_hit,
    log_hit_detail,
    log_info,
    log_ok,
    log_scan,
    log_skip,
    log_wait,
    log_warn,
)
from github_scanner import CoreRateLimitExceededError, GitHubScanner, prioritize_repo_files
from live_status import LiveStatusTracker
from report_generator import ReportGenerator
from scan_history import ScanHistory
from secret_detector import SecretDetector
from shallow_clone_scanner import ShallowCloneError, ShallowCloneScanner, normalize_and_validate_clone_url

# 保留真实类引用，避免单测 patch("scanner.GitHubScanner") 时 isinstance 报错
_REAL_GITHUB_SCANNER_CLS = GitHubScanner


class ScanInterruptedError(RuntimeError):
    """单仓扫描中途触发总超时或外部中断信号，携带前半段命中并禁止误标该仓为已扫描。"""

    def __init__(
        self,
        message: str,
        reason: str = "timeout",
        partial_findings: Optional[List[Dict]] = None,
    ):
        self.reason = reason
        self.partial_findings: List[Dict] = list(partial_findings or [])
        super().__init__(message)


class CloudScanner:
    """云上扫描器 - 主要扫描逻辑"""

    def __init__(
        self,
        github_token: str = "",
        skip_scanned: bool = True,
        timeout_minutes: int = DEFAULT_SCAN_TIMEOUT_MINUTES,
        output_dir: Optional[str] = None,
        mask_secrets: Optional[bool] = None,
        summary_json_path: Optional[str] = None,
        use_shallow_clone: bool = False,
        clone_timeout_seconds: int = SHALLOW_CLONE_TIMEOUT_SECONDS,
        fallback_to_api: bool = True,
        allow_local_file_clone: bool = False,
        max_files_per_repo: int = MAX_FILES_PER_REPO,
        max_repo_scan_seconds: int = MAX_REPO_SCAN_SECONDS,
        monotonic_fn: Callable[[], float] = time.monotonic,
        live_tracker: Optional[LiveStatusTracker] = None,
    ):
        """
        初始化扫描器

        Args:
            github_token: GitHub Personal Access Token（纯浅克隆模式扫描指定 URL/单仓时可为空）
            skip_scanned: 是否跳过已扫描的仓库 (默认: True)
            timeout_minutes: 扫描总超时时间（分钟），默认 45 分钟（为 Actions 60 分钟上限预留安全收尾余量）
            output_dir: 报告输出目录
            mask_secrets: 是否对密钥和代码行做掩码脱敏
            summary_json_path: 可选的运行摘要 JSON 输出路径（供 Actions 精确解析）
            use_shallow_clone: 是否使用本地安全浅克隆方式读取仓库文件
            clone_timeout_seconds: 单仓浅克隆超时时间（秒），默认 60 秒
            fallback_to_api: 浅克隆失败或超时时，若可用是否自动回退到 REST API 扫描
            allow_local_file_clone: 仅限测试用，允许克隆本地路径仓库
            max_files_per_repo: API 模式下单仓最多扫描文件数（0 表示不限，默认 250）
            max_repo_scan_seconds: API 模式下单仓最大耗时秒数（0 表示不限，默认 180 秒）
            monotonic_fn: 单调时钟函数（便于测试注入）
        """
        self.use_shallow_clone = use_shallow_clone
        self.fallback_to_api = fallback_to_api
        self.github_scanner: Optional[GitHubScanner] = None
        if github_token:
            try:
                self.github_scanner = GitHubScanner(github_token)
            except ImportError:
                if not use_shallow_clone:
                    raise
                log_warn("未安装 PyGithub，浅克隆模式将禁用 API 自动回退")
        self.secret_detector = SecretDetector()
        self.shallow_clone_scanner = ShallowCloneScanner(
            detector=self.secret_detector,
            clone_timeout_seconds=clone_timeout_seconds,
            allow_local_file=allow_local_file_clone,
        )
        self.report_generator = ReportGenerator(
            output_dir=output_dir,
            mask_secrets=mask_secrets,
        )
        self.scan_history = ScanHistory()
        self.skip_scanned = skip_scanned
        self.timeout_seconds = max(0.0, float(timeout_minutes) * 60.0)
        self.max_files_per_repo = max(0, int(max_files_per_repo))
        self.max_repo_scan_seconds = max(0.0, float(max_repo_scan_seconds))
        self._monotonic = monotonic_fn
        self.scan_start_time: Optional[float] = None
        self.scan_start_mono: Optional[float] = None
        self.scan_deadline_mono: Optional[float] = None
        self._stop_requested = False
        self._stop_reason = "completed"
        self._last_core_remaining: Optional[int] = None
        self.summary_json_path = summary_json_path
        self.last_run_summary: Optional[Dict] = None
        if live_tracker is not None:
            self.live_tracker = live_tracker
        elif output_dir is not None and Path(output_dir).resolve() != Path(OUTPUT_DIR).resolve():
            # 隔离输出目录（如离线单测临时目录）时，不污染主工作区的 scan_history/live_status.json
            self.live_tracker = LiveStatusTracker(
                status_file=str(Path(output_dir) / ".live_status.json")
            )
        else:
            self.live_tracker = LiveStatusTracker(status_file=LIVE_STATUS_FILE)

    def _current_core_remaining(self) -> Optional[int]:
        if self._last_core_remaining is not None:
            return self._last_core_remaining
        if isinstance(self.github_scanner, _REAL_GITHUB_SCANNER_CLS):
            _, rem = self.github_scanner.is_core_rate_limit_low(CORE_MIN_RATE_LIMIT_REMAINING)
            if isinstance(rem, int):
                self._last_core_remaining = rem
                return rem
        return None

    def _publish_hits_to_tracker(self, findings: List[Dict]):
        if not findings:
            return
        enriched = []
        for item in findings:
            pat = item.get("pattern", "")
            rule_desc = (
                ReportGenerator.explain_pattern(pat)
                if pat
                else item.get("secret_type", "未知规则")
            )
            copy_item = dict(item)
            copy_item["rule"] = rule_desc
            enriched.append(copy_item)
        self.live_tracker.record_hits(enriched, source="resp")

    def request_stop(self):
        """供 SIGINT/SIGTERM 信号处理器触发优雅退出并保存当前已扫结果。"""
        self._stop_requested = True

    def _init_run_timer(self):
        self.scan_start_time = time.time()
        self.scan_start_mono = self._monotonic()
        self.scan_deadline_mono = (
            self.scan_start_mono + self.timeout_seconds
            if self.timeout_seconds > 0
            else None
        )
        self._stop_reason = "completed"

    def _elapsed_minutes(self) -> float:
        if self.scan_start_mono is not None:
            return max(0.0, (self._monotonic() - self.scan_start_mono) / 60.0)
        if self.scan_start_time is not None:
            return max(0.0, (time.time() - self.scan_start_time) / 60.0)
        return 0.0

    def _is_timeout(self) -> bool:
        if self.scan_deadline_mono is not None:
            return self._monotonic() >= self.scan_deadline_mono
        if self.scan_start_time is not None and self.timeout_seconds > 0:
            return (time.time() - self.scan_start_time) >= self.timeout_seconds
        return False

    def _check_timeout(self, current_idx: int, total_repos: int) -> bool:
        if self._is_timeout():
            elapsed_minutes = self._elapsed_minutes()
            log_warn(f"扫描超时（已运行 {elapsed_minutes:.1f} 分钟）")
            log_info(
                f"已完成 {current_idx}/{total_repos} 个仓库的扫描，"
                f"剩余 {total_repos - current_idx} 个将在下次扫描时处理"
            )
            return True
        return False

    def _check_core_rate_limit(self, completed_idx: int, total_repos: int) -> bool:
        """
        在纯 REST API 扫描模式下检查 Core 剩余配额。
        低于安全水位（默认 50）时提前安全结束本轮，保留剩余未扫仓库不标记已扫描。
        """
        if self.use_shallow_clone or self.github_scanner is None:
            return False
        checker = getattr(self.github_scanner, "is_core_rate_limit_low", None)
        if not callable(checker):
            return False
        res = checker(CORE_MIN_RATE_LIMIT_REMAINING)
        if not (isinstance(res, tuple) and len(res) == 2):
            return False
        is_low, remaining = res
        if isinstance(remaining, int):
            self._last_core_remaining = remaining
        if is_low:
            log_wait(
                f"GitHub Core API 剩余配额低于安全水位 ({remaining} < {CORE_MIN_RATE_LIMIT_REMAINING})，"
                f"提前安全保存报告（已完成 {completed_idx}/{total_repos}，剩余 {total_repos - completed_idx} 个留待下轮）"
            )
            return True
        return False

    def _flush_progress(
        self,
        all_findings: List[Dict],
        scan_start_time: datetime,
        scan_type: str,
        report_path: str,
        stop_reason: str = "in_progress",
    ):
        """
        实时原子刷新报告文件与 .run_summary.json，确保即使遭遇不可捕获中断（如 Runner 硬超时），
        前面已扫出的敏感信息与摘要依然完好保存在磁盘上。
        """
        written_path = self.report_generator.generate_report(
            all_findings,
            scan_start_time,
            scan_type=scan_type,
            output_path=report_path,
        )
        run_summary = self.report_generator.build_run_summary(
            report_path=written_path,
            scan_results=all_findings,
            scan_type=scan_type,
            stop_reason=stop_reason,
        )
        self.last_run_summary = run_summary
        if self.summary_json_path:
            self.report_generator.write_run_summary(run_summary, self.summary_json_path)

    def _scan_repo_batch(
        self,
        repos_to_scan: List[Dict],
        scan_type: str,
        scan_start_time: Optional[datetime] = None,
        report_path: Optional[str] = None,
    ) -> List[Dict]:
        """统一执行一批仓库的扫描，内置总超时、Core 低配额、中断信号保护与命中实时落盘。"""
        all_findings: List[Dict] = []
        total = len(repos_to_scan)
        width = len(str(max(total, 1)))
        effective_start = scan_start_time or now_app_time()

        for idx, repo in enumerate(repos_to_scan, 1):
            if self._stop_requested:
                self._stop_reason = "interrupted"
                msg = (
                    f"收到停止信号，提前保存当前结果（已完成 {idx - 1}/{total}，剩余 {total - idx + 1} 个留待下轮）"
                )
                log_warn(msg)
                self.live_tracker.add_log("WARN", msg)
                break
            if self._check_timeout(idx - 1, total):
                self._stop_reason = "timeout"
                self.live_tracker.add_log("WARN", f"达到总超时上限，已完成 {idx - 1}/{total}")
                break
            if self._check_core_rate_limit(idx - 1, total):
                self._stop_reason = "rate_limit"
                self.live_tracker.add_log("WAIT", f"Core 剩余配额不足，已完成 {idx - 1}/{total}")
                break
            log_scan(f"[{idx:>{width}}/{total}] {repo['full_name']}")
            self.live_tracker.update(
                stage="扫描仓库中",
                current_target=repo["full_name"],
                completed_units=idx - 1,
                total_units=total,
                rate_limit_remaining=self._current_core_remaining(),
            )
            self.live_tracker.add_log("SCAN", f"[{idx}/{total}] {repo['full_name']}")
            try:
                findings = self._scan_repository(repo, scan_type=scan_type)
                if findings:
                    all_findings.extend(findings)
                    self._publish_hits_to_tracker(findings)
                    self.live_tracker.add_log(
                        "HIT",
                        f"{repo['full_name']} 发现 {len(findings)} 个潜在问题",
                    )
                    if report_path:
                        self._flush_progress(
                            all_findings,
                            effective_start,
                            scan_type=scan_type,
                            report_path=report_path,
                        )
                self.live_tracker.update(
                    completed_units=idx,
                    total_units=total,
                    rate_limit_remaining=self._current_core_remaining(),
                    report_path=report_path if (findings and report_path) else None,
                )
            except CoreRateLimitExceededError as exc:
                self._stop_reason = "rate_limit"
                if exc.partial_findings:
                    all_findings.extend(exc.partial_findings)
                    self._publish_hits_to_tracker(exc.partial_findings)
                    if report_path:
                        self._flush_progress(
                            all_findings,
                            effective_start,
                            scan_type=scan_type,
                            report_path=report_path,
                            stop_reason="rate_limit",
                        )
                log_wait(
                    f"扫描 {repo['full_name']} 中途触发 Core 配额上限，已保留前半段命中且不标记该仓为已扫描，"
                    f"剩余 {total - idx + 1} 个仓库留待下轮继续"
                )
                self.live_tracker.add_log("WAIT", f"{repo['full_name']} 中途触发 Core 限流，提前保存")
                break
            except ScanInterruptedError as exc:
                self._stop_reason = exc.reason
                if exc.partial_findings:
                    all_findings.extend(exc.partial_findings)
                    self._publish_hits_to_tracker(exc.partial_findings)
                    if report_path:
                        self._flush_progress(
                            all_findings,
                            effective_start,
                            scan_type=scan_type,
                            report_path=report_path,
                            stop_reason=exc.reason,
                        )
                log_warn(
                    f"扫描 {repo['full_name']} 中途触发 {exc.reason}，已保留前半段命中且不标记该仓为已扫描，"
                    f"剩余 {total - idx + 1} 个仓库留待下轮继续"
                )
                self.live_tracker.add_log("WARN", f"{repo['full_name']} 中途触发 {exc.reason}，提前保存")
                break
            except KeyboardInterrupt:
                self._stop_reason = "interrupted"
                log_warn(
                    f"扫描 {repo['full_name']} 时收到中断信号，提前保存已扫出的 {len(all_findings)} 条命中"
                )
                self.live_tracker.add_log("WARN", "收到中断信号，保存已扫结果")
                break
        return all_findings

    def _finalize_report(
        self,
        all_findings: List[Dict],
        scan_start_time: datetime,
        scan_type: str,
        report_path: Optional[str] = None,
    ) -> str:
        log_info("生成报告...")
        final_path = self.report_generator.generate_report(
            all_findings,
            scan_start_time,
            scan_type=scan_type,
            output_path=report_path,
        )
        run_summary = self.report_generator.build_run_summary(
            report_path=final_path,
            scan_results=all_findings,
            scan_type=scan_type,
            stop_reason=self._stop_reason,
        )
        self.last_run_summary = run_summary
        if self.summary_json_path:
            self.report_generator.write_run_summary(run_summary, self.summary_json_path)

        self.live_tracker.finish(
            stop_reason=self._stop_reason,
            report_path=final_path,
            rate_limit_remaining=self._current_core_remaining(),
        )
        log_done(
            f"扫描完成 ({self._stop_reason}) | 命中数: {len(all_findings)} | 报告文件: {final_path}",
            has_hits=len(all_findings) > 0,
        )
        return final_path

    def scan_user(self, username: str) -> str:
        """扫描指定用户的所有公开仓库"""
        log_info(f"开始扫描用户: {username}")
        scan_start_time = now_app_time()
        self._init_run_timer()
        run_report_path = self.report_generator.build_report_path(scan_start_time)
        self.live_tracker.start(mode=f"user:{username}", stage="获取用户仓库列表")

        repos = self.github_scanner.get_user_repos(username)
        log_info(f"找到 {len(repos)} 个公开仓库")

        repos_to_scan, skipped_count = self._filter_scanned_repos(repos)
        if skipped_count > 0:
            log_skip(f"跳过 {skipped_count} 个已扫描的仓库")
            log_info(f"需要扫描 {len(repos_to_scan)} 个新仓库")

        all_findings = self._scan_repo_batch(
            repos_to_scan,
            scan_type=f"user:{username}",
            scan_start_time=scan_start_time,
            report_path=run_report_path,
        )
        return self._finalize_report(
            all_findings,
            scan_start_time,
            scan_type=f"user:{username}",
            report_path=run_report_path,
        )

    def scan_organization(self, org_name: str) -> str:
        """扫描指定组织的所有公开仓库"""
        log_info(f"开始扫描组织: {org_name}")
        scan_start_time = now_app_time()
        self._init_run_timer()
        run_report_path = self.report_generator.build_report_path(scan_start_time)
        self.live_tracker.start(mode=f"org:{org_name}", stage="获取组织仓库列表")

        repos = self.github_scanner.get_org_repos(org_name)
        log_info(f"找到 {len(repos)} 个公开仓库")

        repos_to_scan, skipped_count = self._filter_scanned_repos(repos)
        if skipped_count > 0:
            log_skip(f"跳过 {skipped_count} 个已扫描的仓库")
            log_info(f"需要扫描 {len(repos_to_scan)} 个新仓库")

        all_findings = self._scan_repo_batch(
            repos_to_scan,
            scan_type=f"org:{org_name}",
            scan_start_time=scan_start_time,
            report_path=run_report_path,
        )
        return self._finalize_report(
            all_findings,
            scan_start_time,
            scan_type=f"org:{org_name}",
            report_path=run_report_path,
        )

    def scan_ai_projects(
        self,
        max_repos: int = 50,
        discovery_mode: str = AUTO_DISCOVERY_MODE,
        recent_days: int = RECENT_PUSH_DAYS,
    ) -> str:
        """自动搜索并扫描 AI 相关项目（支持 hybrid / repos / code 三种发现模式）"""
        log_info(
            f"开始自动搜索 AI 相关项目（目标: {max_repos} 个未扫描仓库, "
            f"discovery={discovery_mode}, recent_days={recent_days}）"
        )
        scan_start_time = now_app_time()
        self._init_run_timer()
        run_report_path = self.report_generator.build_report_path(scan_start_time)
        self.live_tracker.start(
            mode=f"auto:{discovery_mode}",
            stage=f"搜索候选 AI 仓库 (目标 {max_repos})",
            total_units=max_repos,
        )

        def is_scanned(repo_full_name: str) -> bool:
            return self.scan_history.is_scanned(repo_full_name)

        search_kwargs = {
            "max_repos": max_repos,
            "skip_filter": is_scanned if self.skip_scanned else None,
            "discovery_mode": discovery_mode,
            "recent_days": recent_days,
        }
        if isinstance(self.github_scanner, _REAL_GITHUB_SCANNER_CLS):
            search_kwargs["deadline_monotonic"] = self.scan_deadline_mono

        repos_to_scan = self.github_scanner.search_ai_repos(**search_kwargs)
        log_info(f"找到 {len(repos_to_scan)} 个待扫描的仓库")

        all_findings = self._scan_repo_batch(
            repos_to_scan,
            scan_type=f"auto:{discovery_mode}",
            scan_start_time=scan_start_time,
            report_path=run_report_path,
        )
        return self._finalize_report(
            all_findings,
            scan_start_time,
            scan_type=f"auto:{discovery_mode}",
            report_path=run_report_path,
        )

    def scan_single_repo(self, repo_full_name: str) -> str:
        """扫描单个仓库"""
        log_scan(f"单个仓库: {repo_full_name}")
        scan_start_time = now_app_time()
        self._init_run_timer()
        run_report_path = self.report_generator.build_report_path(scan_start_time)
        self.live_tracker.start(
            mode=f"single:{repo_full_name}",
            stage="扫描单个仓库",
            total_units=1,
        )
        self.live_tracker.update(current_target=repo_full_name)

        repo_info = {
            "full_name": repo_full_name,
            "url": f"https://github.com/{repo_full_name}",
            "clone_url": f"https://github.com/{repo_full_name}.git",
        }
        try:
            findings = self._scan_repository(repo_info, scan_type=f"single:{repo_full_name}")
            if findings:
                self._publish_hits_to_tracker(findings)
        except CoreRateLimitExceededError as exc:
            self._stop_reason = "rate_limit"
            log_wait(f"扫描 {repo_full_name} 中途触发 Core 配额上限，保存已扫出的部分结果且不标记为已扫描")
            findings = exc.partial_findings
            self._publish_hits_to_tracker(findings)
        except ScanInterruptedError as exc:
            self._stop_reason = exc.reason
            log_warn(f"扫描 {repo_full_name} 中途触发 {exc.reason}，保存已扫出的部分结果且不标记为已扫描")
            findings = exc.partial_findings
            self._publish_hits_to_tracker(findings)
        except KeyboardInterrupt:
            self._stop_reason = "interrupted"
            log_warn(f"扫描 {repo_full_name} 时收到中断信号，提前退出")
            findings = []
        return self._finalize_report(
            findings,
            scan_start_time,
            scan_type=f"single:{repo_full_name}",
            report_path=run_report_path,
        )

    def scan_clone_urls(self, urls: List[str]) -> str:
        """
        本地浅克隆扫描指定的一个或多个仓库 URL（无需 GitHub Token）。
        单仓失败或超时自动跳过，不中断整体批次；结果保存至 scan_reports/scan_resp_report_*.txt。
        """
        log_info(f"开始本地浅克隆扫描（共 {len(urls)} 个目标地址）")
        scan_start_time = now_app_time()
        self._init_run_timer()
        run_report_path = self.report_generator.build_report_path(scan_start_time)
        self.live_tracker.start(
            mode="shallow-clone",
            stage="本地安全浅克隆扫描",
            total_units=len(urls),
        )

        repos: List[Dict] = []
        for raw_url in urls:
            try:
                full_name, repo_url, clone_url = normalize_and_validate_clone_url(
                    raw_url,
                    allow_local_file=self.shallow_clone_scanner.allow_local_file,
                )
            except ShallowCloneError as exc:
                log_warn(f"忽略非法仓库地址: {exc}")
                continue
            repos.append(
                {
                    "full_name": full_name,
                    "url": repo_url,
                    "clone_url": clone_url,
                }
            )

        repos_to_scan, skipped_count = self._filter_scanned_repos(repos)
        if skipped_count > 0:
            log_skip(f"跳过 {skipped_count} 个已扫描的仓库")
        log_info(f"待浅克隆扫描 {len(repos_to_scan)} 个仓库")

        all_findings: List[Dict] = []
        total = len(repos_to_scan)
        width = len(str(max(total, 1)))
        prev_shallow_flag = self.use_shallow_clone
        self.use_shallow_clone = True
        try:
            for idx, repo in enumerate(repos_to_scan, 1):
                if self._stop_requested:
                    self._stop_reason = "interrupted"
                    break
                if self._check_timeout(idx - 1, total):
                    self._stop_reason = "timeout"
                    break
                log_scan(f"[{idx:>{width}}/{total}] {repo['full_name']} (shallow-clone)")
                self.live_tracker.update(
                    stage="本地浅克隆扫描中",
                    current_target=repo["full_name"],
                    completed_units=idx - 1,
                    total_units=total,
                )
                self.live_tracker.add_log("SCAN", f"[{idx}/{total}] {repo['full_name']} (shallow-clone)")
                try:
                    findings = self._scan_repository(repo, scan_type="shallow-clone")
                    if findings:
                        all_findings.extend(findings)
                        self._publish_hits_to_tracker(findings)
                        self.live_tracker.add_log(
                            "HIT",
                            f"{repo['full_name']} 发现 {len(findings)} 个潜在问题",
                        )
                        self._flush_progress(
                            all_findings,
                            scan_start_time,
                            scan_type="shallow-clone",
                            report_path=run_report_path,
                        )
                    self.live_tracker.update(
                        completed_units=idx,
                        total_units=total,
                        report_path=run_report_path if findings else None,
                    )
                except KeyboardInterrupt:
                    self._stop_reason = "interrupted"
                    break
        finally:
            self.use_shallow_clone = prev_shallow_flag

        return self._finalize_report(
            all_findings,
            scan_start_time,
            scan_type="shallow-clone",
            report_path=run_report_path,
        )

    def _filter_scanned_repos(self, repos: List[Dict]) -> tuple:
        if not self.skip_scanned:
            return repos, 0

        repos_to_scan = []
        skipped_count = 0
        for repo in repos:
            repo_name = repo.get("full_name", "")
            if self.scan_history.is_scanned(repo_name):
                skipped_count += 1
            else:
                repos_to_scan.append(repo)
        return repos_to_scan, skipped_count

    def _log_findings_detail(self, findings: List[Dict]):
        """输出统一格式的实时 [HIT] 命中明细（日志中密钥固定掩码脱敏，不向日志流泄露明文）。"""
        for item in findings:
            repo_url = item.get("repo_url", "N/A")
            file_path = item.get("file_path", "N/A")
            line_no = item.get("line_number")
            loc = f"{file_path}:{line_no}" if line_no else file_path
            pattern = item.get("pattern", "")
            rule_desc = (
                ReportGenerator.explain_pattern(pattern)
                if pattern
                else item.get("secret_type", "未知规则")
            )
            masked_key = self.report_generator._mask_secret(item.get("secret", ""))
            log_hit_detail(repo_url, loc, rule_desc, masked_key)

    def _scan_repository(self, repo: Dict, scan_type: str = "unknown") -> List[Dict]:
        repo_name = repo.get("full_name", "unknown")

        if self.use_shallow_clone:
            clone_url = repo.get("clone_url") or f"https://github.com/{repo_name}.git"
            findings, status = self.shallow_clone_scanner.scan_repo(
                raw_url=clone_url,
                repo_full_name=repo_name,
                repo_url=repo.get("url", f"https://github.com/{repo_name}"),
            )
            if status == "ok":
                if findings:
                    log_hit(f"  -> 发现 {len(findings)} 个潜在问题")
                    self._log_findings_detail(findings)
                else:
                    log_ok("  -> 未发现明显问题")
                self.scan_history.mark_as_scanned(repo_name, len(findings), f"{scan_type}:shallow")
                return findings

            # 浅克隆失败/超时：若允许回退且配置了 GitHub API 客户端，自动降级为 REST API 扫描
            if (
                self.fallback_to_api
                and self.github_scanner is not None
                and status in ("clone_failed", "clone_timeout", "git_not_found")
            ):
                log_warn(f"  -> 浅克隆失败 ({status})，自动降级为 GitHub API 扫描")
            else:
                log_skip(f"  -> 跳过仓库 ({status})")
                self.scan_history.mark_as_scanned(repo_name, 0, f"{scan_type}:{status}")
                return []

        if self.github_scanner is None:
            log_skip("  -> 未配置 GitHub Token，无法执行 API 扫描")
            return []

        findings = []
        scan_time = format_app_time(now_app_time())
        repo_deadline = (
            self._monotonic() + self.max_repo_scan_seconds
            if self.max_repo_scan_seconds > 0
            else None
        )
        effective_deadline = repo_deadline
        if self.scan_deadline_mono is not None:
            effective_deadline = (
                min(self.scan_deadline_mono, repo_deadline)
                if repo_deadline is not None
                else self.scan_deadline_mono
            )

        try:
            if isinstance(self.github_scanner, _REAL_GITHUB_SCANNER_CLS):
                files = self.github_scanner.get_repo_files(
                    repo["full_name"],
                    deadline_monotonic=effective_deadline,
                )
            else:
                files = self.github_scanner.get_repo_files(repo["full_name"])

            if self._stop_requested:
                raise ScanInterruptedError(
                    f"拉取 {repo_name} 文件列表后收到停止信号",
                    reason="interrupted",
                    partial_findings=[],
                )
            if self._is_timeout():
                raise ScanInterruptedError(
                    f"拉取 {repo_name} 文件列表期间达到总超时上限",
                    reason="timeout",
                    partial_findings=[],
                )

            if not files:
                if repo_deadline is not None and self._monotonic() >= repo_deadline:
                    log_warn(
                        f"  -> 单仓 {repo_name} 列目录耗时超限 ({self.max_repo_scan_seconds:.0f}s)，跳过该仓"
                    )
                    self.scan_history.mark_as_scanned(repo_name, 0, f"{scan_type}:repo-timeout")
                else:
                    self.scan_history.mark_as_scanned(repo_name, 0, f"{scan_type}:no-access")
                return findings

            # 先本地过滤不需要扫描的路径，再按密钥泄露概率排序并应用单仓文件数上限
            scannable_files = [
                file_info
                for file_info in files
                if self.secret_detector.should_scan_file(file_info["path"])
            ]
            scannable_files = prioritize_repo_files(scannable_files)

            repo_file_capped = False
            if self.max_files_per_repo > 0 and len(scannable_files) > self.max_files_per_repo:
                log_warn(
                    f"  -> 仓库 {repo_name} 可扫描文件数 ({len(scannable_files)}) 超过单仓上限 "
                    f"({self.max_files_per_repo})，优先扫描高价值配置与源码前 {self.max_files_per_repo} 个文件"
                )
                scannable_files = scannable_files[: self.max_files_per_repo]
                repo_file_capped = True

            repo_timed_out = False
            for file_idx, file_info in enumerate(scannable_files, 1):
                if self._stop_requested:
                    partial = self.secret_detector.filter_high_confidence(
                        self.secret_detector.deduplicate_findings(findings)
                    )
                    if partial:
                        log_hit(f"  -> 提前保存前半段命中的 {len(partial)} 个潜在问题")
                        self._log_findings_detail(partial)
                    raise ScanInterruptedError(
                        f"扫描 {repo_name} 中途收到停止信号",
                        reason="interrupted",
                        partial_findings=partial,
                    )

                if self._is_timeout():
                    partial = self.secret_detector.filter_high_confidence(
                        self.secret_detector.deduplicate_findings(findings)
                    )
                    if partial:
                        log_hit(f"  -> 提前保存前半段命中的 {len(partial)} 个潜在问题")
                        self._log_findings_detail(partial)
                    raise ScanInterruptedError(
                        f"扫描 {repo_name} 中途达到总超时上限（已运行 {self._elapsed_minutes():.1f} 分钟）",
                        reason="timeout",
                        partial_findings=partial,
                    )

                if repo_deadline is not None and self._monotonic() >= repo_deadline:
                    log_warn(
                        f"  -> 单仓 {repo_name} 扫描耗时超过上限 ({self.max_repo_scan_seconds:.0f}s)，"
                        f"已扫 {file_idx - 1}/{len(scannable_files)} 个文件，跳过剩余文件继续下一仓库"
                    )
                    repo_timed_out = True
                    break

                # 零开销检查 Core 剩余配额，防止超大仓库中途把最后 50 次配额打光
                checker = getattr(self.github_scanner, "is_core_rate_limit_low", None)
                if callable(checker):
                    check_res = checker(CORE_MIN_RATE_LIMIT_REMAINING)
                    if isinstance(check_res, tuple) and len(check_res) == 2 and check_res[0]:
                        partial = self.secret_detector.filter_high_confidence(
                            self.secret_detector.deduplicate_findings(findings)
                        )
                        if partial:
                            log_hit(f"  -> 提前保存前半段命中的 {len(partial)} 个潜在问题")
                            self._log_findings_detail(partial)
                        raise CoreRateLimitExceededError(
                            f"单仓扫描中途剩余 Core 配额不足 ({check_res[1]})",
                            remaining=check_res[1],
                            partial_findings=partial,
                        )

                content = self.github_scanner.get_file_content(
                    repo["full_name"],
                    file_info["path"],
                )
                if content:
                    secrets = self.secret_detector.detect_secrets_in_text(
                        content,
                        file_info["path"],
                    )
                    for secret in secrets:
                        secret["repo_url"] = repo.get("url", f"https://github.com/{repo_name}")
                        secret["repo_name"] = repo["full_name"]
                        secret["scan_time"] = scan_time
                        findings.append(secret)

            findings = self.secret_detector.deduplicate_findings(findings)
            findings = self.secret_detector.filter_high_confidence(findings)

            if findings:
                log_hit(f"  -> 发现 {len(findings)} 个潜在问题")
                self._log_findings_detail(findings)
            else:
                log_ok("  -> 未发现明显问题")

            history_tag = scan_type
            if repo_timed_out:
                history_tag = f"{scan_type}:repo-timeout"
            elif repo_file_capped:
                history_tag = f"{scan_type}:file-capped"
            self.scan_history.mark_as_scanned(repo_name, len(findings), history_tag)

        except (CoreRateLimitExceededError, ScanInterruptedError) as exc:
            # 保留当前仓库已扫出的部分命中，但绝不把未扫完的仓库误标为已扫描
            if not exc.partial_findings and findings:
                partial = self.secret_detector.filter_high_confidence(
                    self.secret_detector.deduplicate_findings(findings)
                )
                if partial:
                    log_hit(f"  -> 提前保存前半段命中的 {len(partial)} 个潜在问题")
                    self._log_findings_detail(partial)
                exc.partial_findings = partial
            raise
        except Exception as e:
            error_msg = str(e)
            if "403" in error_msg or "Forbidden" in error_msg:
                log_skip("  -> 无权访问")
                self.scan_history.mark_as_scanned(repo_name, 0, f"{scan_type}:forbidden")
            else:
                log_err(f"  -> 扫描失败: {e}")
                self.scan_history.mark_as_scanned(repo_name, 0, f"{scan_type}:failed")

        return findings
