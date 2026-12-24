"""
主扫描器模块 - 整合全仓扫描流程
"""
import time
from datetime import datetime
from typing import Dict, List, Optional
from console_logger import log_done, log_err, log_hit, log_info, log_ok, log_scan, log_skip, log_warn
from github_scanner import GitHubScanner
from report_generator import ReportGenerator
from scan_history import ScanHistory
from secret_detector import SecretDetector


class CloudScanner:
    """云上扫描器 - 主要扫描逻辑"""

    def __init__(
        self,
        github_token: str,
        skip_scanned: bool = True,
        timeout_minutes: int = 50,
        output_dir: Optional[str] = None,
        mask_secrets: Optional[bool] = None,
        summary_json_path: Optional[str] = None,
    ):
        """
        初始化扫描器

        Args:
            github_token: GitHub Personal Access Token
            skip_scanned: 是否跳过已扫描的仓库 (默认: True)
            timeout_minutes: 扫描超时时间（分钟），默认 50 分钟
            output_dir: 报告输出目录
            mask_secrets: 是否对密钥和代码行做掩码脱敏
            summary_json_path: 可选的运行摘要 JSON 输出路径（供 Actions 精确解析）
        """
        self.github_scanner = GitHubScanner(github_token)
        self.secret_detector = SecretDetector()
        self.report_generator = ReportGenerator(
            output_dir=output_dir,
            mask_secrets=mask_secrets,
        )
        self.scan_history = ScanHistory()
        self.skip_scanned = skip_scanned
        self.timeout_seconds = timeout_minutes * 60
        self.scan_start_time: Optional[float] = None
        self.summary_json_path = summary_json_path
        self.last_run_summary: Optional[Dict] = None

    def _is_timeout(self) -> bool:
        if self.scan_start_time is None:
            return False
        return (time.time() - self.scan_start_time) >= self.timeout_seconds

    def _check_timeout(self, current_idx: int, total_repos: int) -> bool:
        if self._is_timeout():
            elapsed_minutes = (time.time() - self.scan_start_time) / 60
            log_warn(f"扫描超时（已运行 {elapsed_minutes:.1f} 分钟）")
            log_info(
                f"已完成 {current_idx}/{total_repos} 个仓库的扫描，"
                f"剩余 {total_repos - current_idx} 个将在下次扫描时处理"
            )
            return True
        return False

    def _finalize_report(
        self,
        all_findings: List[Dict],
        scan_start_time: datetime,
        scan_type: str,
    ) -> str:
        log_info("生成报告...")
        report_path = self.report_generator.generate_report(
            all_findings,
            scan_start_time,
            scan_type=scan_type,
        )
        run_summary = self.report_generator.build_run_summary(
            report_path=report_path,
            scan_results=all_findings,
            scan_type=scan_type,
        )
        self.last_run_summary = run_summary
        if self.summary_json_path:
            self.report_generator.write_run_summary(run_summary, self.summary_json_path)

        log_done(
            f"扫描完成 | 命中数: {len(all_findings)} | 报告文件: {report_path}",
            has_hits=len(all_findings) > 0,
        )
        return report_path

    def scan_user(self, username: str) -> str:
        """扫描指定用户的所有公开仓库"""
        log_info(f"开始扫描用户: {username}")
        scan_start_time = datetime.now()
        self.scan_start_time = time.time()

        repos = self.github_scanner.get_user_repos(username)
        log_info(f"找到 {len(repos)} 个公开仓库")

        repos_to_scan, skipped_count = self._filter_scanned_repos(repos)
        if skipped_count > 0:
            log_skip(f"跳过 {skipped_count} 个已扫描的仓库")
            log_info(f"需要扫描 {len(repos_to_scan)} 个新仓库")

        all_findings: List[Dict] = []
        total = len(repos_to_scan)
        width = len(str(max(total, 1)))
        for idx, repo in enumerate(repos_to_scan, 1):
            if self._check_timeout(idx - 1, total):
                break
            log_scan(f"[{idx:>{width}}/{total}] {repo['full_name']}")
            findings = self._scan_repository(repo, scan_type=f"user:{username}")
            all_findings.extend(findings)

        return self._finalize_report(all_findings, scan_start_time, scan_type=f"user:{username}")

    def scan_organization(self, org_name: str) -> str:
        """扫描指定组织的所有公开仓库"""
        log_info(f"开始扫描组织: {org_name}")
        scan_start_time = datetime.now()
        self.scan_start_time = time.time()

        repos = self.github_scanner.get_org_repos(org_name)
        log_info(f"找到 {len(repos)} 个公开仓库")

        repos_to_scan, skipped_count = self._filter_scanned_repos(repos)
        if skipped_count > 0:
            log_skip(f"跳过 {skipped_count} 个已扫描的仓库")
            log_info(f"需要扫描 {len(repos_to_scan)} 个新仓库")

        all_findings: List[Dict] = []
        total = len(repos_to_scan)
        width = len(str(max(total, 1)))
        for idx, repo in enumerate(repos_to_scan, 1):
            if self._check_timeout(idx - 1, total):
                break
            log_scan(f"[{idx:>{width}}/{total}] {repo['full_name']}")
            findings = self._scan_repository(repo, scan_type=f"org:{org_name}")
            all_findings.extend(findings)

        return self._finalize_report(all_findings, scan_start_time, scan_type=f"org:{org_name}")

    def scan_ai_projects(self, max_repos: int = 50) -> str:
        """自动搜索并扫描 AI 相关项目"""
        log_info(f"开始自动搜索 AI 相关项目（目标: {max_repos} 个未扫描仓库）")
        scan_start_time = datetime.now()
        self.scan_start_time = time.time()

        def is_scanned(repo_full_name: str) -> bool:
            return self.scan_history.is_scanned(repo_full_name)

        repos_to_scan = self.github_scanner.search_ai_repos(
            max_repos=max_repos,
            skip_filter=is_scanned if self.skip_scanned else None,
        )
        log_info(f"找到 {len(repos_to_scan)} 个待扫描的仓库")

        all_findings: List[Dict] = []
        total = len(repos_to_scan)
        width = len(str(max(total, 1)))
        for idx, repo in enumerate(repos_to_scan, 1):
            if self._check_timeout(idx - 1, total):
                break
            log_scan(f"[{idx:>{width}}/{total}] {repo['full_name']}")
            findings = self._scan_repository(repo, scan_type="auto:ai-projects")
            all_findings.extend(findings)

        return self._finalize_report(all_findings, scan_start_time, scan_type="auto:ai-projects")

    def scan_single_repo(self, repo_full_name: str) -> str:
        """扫描单个仓库"""
        log_scan(f"单个仓库: {repo_full_name}")
        scan_start_time = datetime.now()
        self.scan_start_time = time.time()

        repo_info = {
            "full_name": repo_full_name,
            "url": f"https://github.com/{repo_full_name}",
            "clone_url": f"https://github.com/{repo_full_name}.git",
        }
        findings = self._scan_repository(repo_info, scan_type=f"single:{repo_full_name}")
        return self._finalize_report(findings, scan_start_time, scan_type=f"single:{repo_full_name}")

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

    def _scan_repository(self, repo: Dict, scan_type: str = "unknown") -> List[Dict]:
        findings: List[Dict] = []
        scan_time = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        repo_name = repo.get("full_name", "unknown")

        try:
            files = self.github_scanner.get_repo_files(repo["full_name"])
            if not files:
                self.scan_history.mark_as_scanned(repo_name, 0, f"{scan_type}:no-access")
                return findings

            for file_info in files:
                if not self.secret_detector.should_scan_file(file_info["path"]):
                    continue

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
            else:
                log_ok("  -> 未发现明显问题")

            self.scan_history.mark_as_scanned(repo_name, len(findings), scan_type)

        except Exception as e:
            error_msg = str(e)
            if "403" in error_msg or "Forbidden" in error_msg:
                log_skip("  -> 无权访问")
                self.scan_history.mark_as_scanned(repo_name, 0, f"{scan_type}:forbidden")
            else:
                log_err(f"  -> 扫描失败: {e}")
                self.scan_history.mark_as_scanned(repo_name, 0, f"{scan_type}:failed")

        return findings
