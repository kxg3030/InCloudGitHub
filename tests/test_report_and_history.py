"""ReportGenerator、ScanHistory、GitHubScanner 与 CloudScanner 回归测试。"""
import json
import re
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import requests

from config import (
    AI_FILE_SCOPED_CODE_QUERIES,
    format_app_filename_ts,
    format_app_time,
    normalize_proxy_url,
    parse_github_tokens,
    resolve_app_timezone,
)
from github_scanner import (
    CoreRateLimitExceededError,
    GitHubScanner,
    GithubException,
    build_code_search_query,
    build_recent_repo_query,
    build_transient_http_retry,
    compute_exception_retry_wait_seconds,
    compute_rate_limit_wait_seconds,
    format_network_error_hint,
    is_github_rate_limit_error,
    prioritize_repo_files,
)
from report_generator import ReportGenerator
from scan_history import ScanHistory
from scanner import CloudScanner


SYNTHETIC_KEY = "sk-proj-Q7mK9pR2vX8nL4wZ_tB6yC3fH5jD1sA0eG2uN8rM4kP9vW7"
# 匹配常见 emoji、符号图标与 Unicode 框线字符
UNICODE_ICON_RE = re.compile(r"[\u2500-\u257F\u2600-\u27BF\U0001F300-\U0001FAFF]")


class TestReportGeneratorAndHistory(unittest.TestCase):
    def test_report_outputs_concise_unmasked_fields_without_unicode_icons(self):
        """报告仅保留时间、仓库地址、文件路径、匹配规则、代码片段，默认不脱敏且无多余图标。"""
        with tempfile.TemporaryDirectory() as tmpdir:
            generator = ReportGenerator(output_dir=tmpdir)
            findings = [
                {
                    "repo_url": "https://github.com/acme/demo",
                    "repo_name": "acme/demo",
                    "file_path": "app/config.py",
                    "line_number": 12,
                    "line_content": f'OPENAI_API_KEY = "{SYNTHETIC_KEY}"',
                    "secret": SYNTHETIC_KEY,
                    "pattern": r"sk-proj-[a-zA-Z0-9_-]{32,}",
                    "confidence": "high",
                    "scan_time": "2026-12-24 10:00:00",
                }
            ]
            report_path = generator.generate_report(
                findings,
                datetime.now() - timedelta(seconds=5),
                scan_type="auto:ai-projects",
            )
            self.assertRegex(Path(report_path).name, r"^scan_resp_report_\d{8}_\d{6}\.txt$")
            content = Path(report_path).read_text(encoding="utf-8")
            self.assertIsNone(UNICODE_ICON_RE.search(content), f"报告不应包含 Unicode 图标:\n{content}")
            self.assertIn("时间: 2026-12-24 10:00:00", content)
            self.assertIn("仓库地址: https://github.com/acme/demo", content)
            self.assertIn("文件路径: app/config.py:12", content)
            self.assertIn("匹配规则: OpenAI Project API Key (sk-proj-...)", content)
            self.assertIn(f'代码片段: OPENAI_API_KEY = "{SYNTHETIC_KEY}"', content)
            # 不应输出冗余的安全建议或风险框线
            self.assertNotIn("安全建议", content)
            self.assertNotIn("风险等级", content)
            self.assertNotIn("密钥内容", content)

    def test_report_supports_optional_masking_when_enabled(self):
        """显式启用 mask_secrets=True 时对密钥与代码行均脱敏。"""
        with tempfile.TemporaryDirectory() as tmpdir:
            generator = ReportGenerator(output_dir=tmpdir, mask_secrets=True)
            findings = [
                {
                    "repo_url": "https://github.com/acme/demo",
                    "repo_name": "acme/demo",
                    "file_path": "app/config.py",
                    "line_number": 12,
                    "line_content": f'OPENAI_API_KEY = "{SYNTHETIC_KEY}"',
                    "secret": SYNTHETIC_KEY,
                    "pattern": r"sk-proj-[a-zA-Z0-9_-]{32,}",
                    "confidence": "high",
                }
            ]
            report_path = generator.generate_report(
                findings,
                datetime.now(),
                scan_type="single:acme/demo",
            )
            content = Path(report_path).read_text(encoding="utf-8")
            self.assertNotIn(SYNTHETIC_KEY, content)
            self.assertIn("sk-p", content)

    def test_extract_centered_snippet_keeps_secret_visible_in_minified_single_line_json(self):
        """压缩单行 JSON 中密钥位于偏移 1200 处时，报告片段应围绕密钥居中截取而非截断前 500 字符。"""
        prefix = '{"items":[' + ('{"k":1},' * 150)
        suffix = ']}'
        minified = f'{prefix}{{"apiKey":"{SYNTHETIC_KEY}"}}{suffix}'
        centered = ReportGenerator.extract_centered_snippet(
            minified,
            highlight_token=SYNTHETIC_KEY,
            max_chars=240,
        )
        self.assertIn(SYNTHETIC_KEY, centered)
        self.assertTrue(centered.startswith("..."))
        self.assertLessEqual(len(centered), 250)

    def test_run_summary_json_is_machine_readable(self):
        """LBA-2: write_run_summary 写出准确 JSON 供 Actions 解析。"""
        with tempfile.TemporaryDirectory() as tmpdir:
            summary_path = Path(tmpdir) / "run_summary.json"
            findings = [
                {"repo_url": "https://github.com/a/b", "confidence": "high"},
                {"repo_url": "https://github.com/a/b", "confidence": "medium"},
            ]
            summary = ReportGenerator.build_run_summary(
                report_path="scan_reports/scan_resp_report_20261224_100000.txt",
                scan_results=findings,
                scan_type="auto:ai-projects",
            )
            ReportGenerator.write_run_summary(summary, str(summary_path))
            loaded = json.loads(summary_path.read_text(encoding="utf-8"))
            self.assertEqual(loaded["total_findings"], 2)
            self.assertEqual(loaded["high_count"], 1)
            self.assertEqual(loaded["medium_count"], 1)
            self.assertEqual(loaded["repos_count"], 1)
            self.assertTrue(loaded["has_findings"])
            self.assertEqual(loaded["report_path"], "scan_reports/scan_resp_report_20261224_100000.txt")

    def test_cloud_scanner_respects_output_dir_and_writes_summary(self):
        """LBA-4: CloudScanner 正确透传 output_dir 与 summary_json_path。"""
        with tempfile.TemporaryDirectory() as tmpdir:
            out_dir = Path(tmpdir) / "custom_reports"
            summary_file = Path(tmpdir) / "summary.json"
            history_file = Path(tmpdir) / "history.json"

            fake_gh = MagicMock()
            fake_gh.get_repo_files.return_value = [{"path": "app.py", "name": "app.py"}]
            fake_gh.get_file_content.return_value = f'OPENAI_API_KEY = "{SYNTHETIC_KEY}"\n'

            with patch("scanner.GitHubScanner", return_value=fake_gh), patch(
                "scanner.ScanHistory", return_value=ScanHistory(str(history_file))
            ):
                scanner = CloudScanner(
                    "dummy_token",
                    output_dir=str(out_dir),
                    summary_json_path=str(summary_file),
                )
                report_path = scanner.scan_single_repo("acme/demo")

            self.assertEqual(Path(report_path).parent, out_dir)
            self.assertTrue(Path(report_path).exists())
            summary = json.loads(summary_file.read_text(encoding="utf-8"))
            self.assertEqual(summary["total_findings"], 1)
            self.assertEqual(summary["high_count"], 1)
            self.assertEqual(summary["report_path"], report_path)

    def test_rate_limit_wait_handles_naive_and_aware_utc_datetimes(self):
        """LBA-5: UTC 速率限制计算兼容 naive 与 aware datetime 且有上限。"""
        now_utc = datetime(2026, 12, 24, 10, 0, 0, tzinfo=timezone.utc)
        naive_reset = datetime(2026, 12, 24, 10, 1, 0)
        aware_reset = datetime(2026, 12, 24, 10, 1, 0, tzinfo=timezone.utc)
        far_reset = datetime(2026, 12, 24, 12, 0, 0, tzinfo=timezone.utc)

        self.assertEqual(compute_rate_limit_wait_seconds(naive_reset, now_utc=now_utc), 70.0)
        self.assertEqual(compute_rate_limit_wait_seconds(aware_reset, now_utc=now_utc), 70.0)
        self.assertEqual(
            compute_rate_limit_wait_seconds(far_reset, now_utc=now_utc, max_wait_seconds=120),
            120.0,
        )

    def test_github_scanner_uses_git_tree_and_prunes_excluded_dirs(self):
        """LBA-5: 优先 Git Trees API 且自动过滤 node_modules 和超大文件。"""
        scanner = GitHubScanner.__new__(GitHubScanner)
        scanner._repo_cache = {}
        scanner._excluded_dirs = {"node_modules", "dist"}

        fake_repo = MagicMock()
        fake_repo.default_branch = "main"
        fake_repo.get_git_tree.return_value = SimpleNamespace(
            truncated=False,
            tree=[
                SimpleNamespace(type="blob", path="src/main.py", size=120, sha="s1"),
                SimpleNamespace(type="blob", path="node_modules/a/index.js", size=50, sha="s2"),
                SimpleNamespace(type="blob", path="big.json", size=5 * 1024 * 1024, sha="s3"),
                SimpleNamespace(type="tree", path="src", size=0, sha="s4"),
            ],
        )
        scanner.github = MagicMock()
        scanner.github.get_repo.return_value = fake_repo

        files = scanner.get_repo_files("acme/demo")
        self.assertEqual([f["path"] for f in files], ["src/main.py"])
        fake_repo.get_contents.assert_not_called()

    def test_build_recent_repo_query_contains_pushed_and_filters(self):
        since = datetime(2026, 12, 21, 8, 0, 0, tzinfo=timezone.utc)
        q = build_recent_repo_query("anthropic claude", since)
        self.assertEqual(q, "anthropic claude pushed:>=2026-12-21 fork:false archived:false")

    def test_code_search_file_scoped_queries_use_valid_rest_syntax_and_run_first(self):
        """REST /search/code 精准文件限定查询必须使用 filename:/extension: 且优先于宽泛关键词执行。"""
        self.assertEqual(
            build_code_search_query("OPENAI_API_KEY filename:.env"),
            "OPENAI_API_KEY filename:.env",
        )
        self.assertEqual(build_code_search_query("sk-proj-"), "sk-proj- in:file")

        self.assertGreaterEqual(len(AI_FILE_SCOPED_CODE_QUERIES), 6)
        for q in AI_FILE_SCOPED_CODE_QUERIES:
            self.assertTrue("filename:" in q or "extension:" in q, f"缺少文件限定符: {q}")
            self.assertNotIn("path:*", q, f"REST API 不支持 Web 通配 path:*: {q}")
            self.assertNotIn(" OR ", q, f"避免 REST 旧版解析器复杂 OR 语法: {q}")

        scanner = GitHubScanner.__new__(GitHubScanner)
        scanner._repo_cache = {}
        scanner._excluded_dirs = set()
        scanner._last_request_mono = {}
        scanner.wait_for_rate_limit = MagicMock(return_value=True)
        scanner.github = MagicMock()
        scanner.github.search_code.return_value = [
            SimpleNamespace(
                repository=SimpleNamespace(
                    private=False,
                    name="env-leak-demo",
                    full_name="acme/env-leak-demo",
                    html_url="https://github.com/acme/env-leak-demo",
                    clone_url="https://github.com/acme/env-leak-demo.git",
                    description="ai",
                    updated_at=datetime(2026, 12, 24, tzinfo=timezone.utc),
                )
            )
        ]

        with patch("github_scanner.time.sleep"):
            repos = scanner._search_ai_repos_by_code(max_repos=1)

        self.assertEqual([r["full_name"] for r in repos], ["acme/env-leak-demo"])
        first_query = scanner.github.search_code.call_args_list[0].args[0]
        self.assertEqual(first_query, AI_FILE_SCOPED_CODE_QUERIES[0])
        self.assertIn("filename:.env", first_query)

    def test_hybrid_search_combines_recent_repositories_and_code_search_without_duplicates(self):
        """hybrid 模式优先 /search/repositories (sort=updated)，不足由 /search/code 补齐且跨源去重。"""
        scanner = GitHubScanner.__new__(GitHubScanner)
        scanner._repo_cache = {}
        scanner._excluded_dirs = set()
        scanner.wait_for_rate_limit = MagicMock()
        scanner.github = MagicMock()

        def _fake_repo(full_name: str):
            return SimpleNamespace(
                private=False,
                name=full_name.split("/")[-1],
                full_name=full_name,
                html_url=f"https://github.com/{full_name}",
                clone_url=f"https://github.com/{full_name}.git",
                description="ai demo",
                updated_at=datetime(2026, 12, 24, tzinfo=timezone.utc),
            )

        # /search/repositories 返回 2 个最新活跃仓库（1 个在已扫描列表中应跳过，1 个保留）
        scanner.github.search_repositories.side_effect = [
            [_fake_repo("acme/already-scanned"), _fake_repo("acme/recent-ai")],
            [_fake_repo("acme/recent-claude")],
        ] + [[] for _ in range(10)]

        # /search/code 返回 1 个与上面重复的仓库 + 1 个全新仓库
        scanner.github.search_code.side_effect = [
            [
                SimpleNamespace(repository=_fake_repo("acme/recent-ai")),
                SimpleNamespace(repository=_fake_repo("acme/code-hit")),
            ]
        ] + [[] for _ in range(30)]

        with patch("github_scanner.time.sleep"):
            repos = scanner.search_ai_repos(
                max_repos=3,
                skip_filter=lambda name: name == "acme/already-scanned",
                discovery_mode="hybrid",
                recent_days=3,
            )

        names = [r["full_name"] for r in repos]
        self.assertEqual(names, ["acme/recent-ai", "acme/recent-claude", "acme/code-hit"])
        # 验证 /search/repositories 确实使用了 sort=updated, order=desc 与 pushed:>=
        first_call = scanner.github.search_repositories.call_args_list[0]
        self.assertEqual(first_call.kwargs["sort"], "updated")
        self.assertEqual(first_call.kwargs["order"], "desc")
        self.assertIn("pushed:>=", first_call.kwargs["query"])
        self.assertIn("fork:false archived:false", first_call.kwargs["query"])

    def test_code_search_rate_limit_sleeps_retries_and_aborts_instead_of_hammering(self):
        """遇 403 限流必须休眠退避并重试 1 次；持续 403 立即中止，绝不 0 秒连撞后续关键词。"""
        rate_exc = GithubException(
            403,
            {"message": "API rate limit exceeded for user ID 12345"},
            {"Retry-After": "42"},
        )
        self.assertTrue(is_github_rate_limit_error(rate_exc))
        self.assertEqual(compute_exception_retry_wait_seconds(rate_exc), 42.0)

        # 无头信息时回退默认 65 秒
        no_header_exc = GithubException(403, {"message": "API rate limit exceeded"})
        self.assertEqual(compute_exception_retry_wait_seconds(no_header_exc), 65.0)

        scanner = GitHubScanner.__new__(GitHubScanner)
        scanner._repo_cache = {}
        scanner._excluded_dirs = set()
        scanner._last_request_mono = {}
        scanner.wait_for_rate_limit = MagicMock()
        scanner.github = MagicMock()

        def _fake_repo(full_name: str):
            return SimpleNamespace(
                private=False,
                name=full_name.split("/")[-1],
                full_name=full_name,
                html_url=f"https://github.com/{full_name}",
                clone_url=f"https://github.com/{full_name}.git",
                description="ai",
                updated_at=datetime(2026, 12, 24, tzinfo=timezone.utc),
            )

        # 第 1 个词成功拿到 1 个仓；第 2 个词触发 403 -> 休眠重试 1 次 -> 再次 403 -> 立刻中止！
        scanner.github.search_code.side_effect = [
            [SimpleNamespace(repository=_fake_repo("acme/first-hit"))],
            rate_exc,
            rate_exc,
        ]
        sleep_calls = []

        with patch("github_scanner.time.sleep", side_effect=lambda s: sleep_calls.append(s)):
            repos = scanner._search_ai_repos_by_code(max_repos=10)

        self.assertEqual([r["full_name"] for r in repos], ["acme/first-hit"])
        # 只调用了 3 次（第 1 词 1 次 + 第 2 词失败与重试各 1 次），绝没有继续撞剩下 19 个词
        self.assertEqual(scanner.github.search_code.call_count, 3)
        self.assertIn(42.0, sleep_calls)

    def test_get_rate_limit_info_reads_code_search_bucket_from_raw_data(self):
        """即使 PyGithub 未暴露 .code_search 属性，也能从 raw_data.resources.code_search 读到真实 10/min 桶。"""
        scanner = GitHubScanner.__new__(GitHubScanner)
        scanner.github = MagicMock()
        scanner.github.get_rate_limit.return_value = SimpleNamespace(
            core=SimpleNamespace(remaining=4500, limit=5000, reset=datetime(2026, 12, 24, 12, 0, tzinfo=timezone.utc)),
            search=SimpleNamespace(remaining=28, limit=30, reset=datetime(2026, 12, 24, 11, 35, tzinfo=timezone.utc)),
            raw_data={
                "resources": {
                    "code_search": {"remaining": 0, "limit": 10, "reset": 1798083200},
                }
            },
        )
        info = scanner.get_rate_limit_info(bucket="code_search")
        self.assertEqual(info["limit"], 10)
        self.assertEqual(info["remaining"], 0)

    def test_full_scan_stops_early_on_low_core_quota_without_marking_unscanned_repos(self):
        """Core 配额 < 50 时提前安全落盘已扫报告，且不把剩余未扫仓库误写入 scanned_repos.json。"""
        with tempfile.TemporaryDirectory() as tmpdir:
            reports_dir = Path(tmpdir) / "scan_reports"
            history_file = Path(tmpdir) / "scanned_repos.json"

            fake_gh = MagicMock()
            fake_gh.search_ai_repos.return_value = [
                {"full_name": "acme/repo1", "url": "https://github.com/acme/repo1"},
                {"full_name": "acme/repo2", "url": "https://github.com/acme/repo2"},
            ]
            # 第 1 个仓扫前和扫中配额充足，扫完后进入第 2 个仓前配额降到 30 (< 50)
            fake_gh.is_core_rate_limit_low.side_effect = [
                (False, 500),  # repo1 扫前
                (False, 498),  # repo1 file1 读前
                (True, 30),    # repo2 扫前 -> 触发提前安全收尾
            ]
            fake_gh.get_repo_files.return_value = [{"path": "a.py", "name": "a.py"}]
            fake_gh.get_file_content.return_value = f'OPENAI_API_KEY = "{SYNTHETIC_KEY}"\n'

            history = ScanHistory(str(history_file))
            with patch("scanner.GitHubScanner", return_value=fake_gh), patch(
                "scanner.ScanHistory", return_value=history
            ):
                cloud = CloudScanner("tok", output_dir=str(reports_dir))
                report_path = cloud.scan_ai_projects(max_repos=2)

            text = Path(report_path).read_text(encoding="utf-8")
            self.assertIn("命中数: 1 | 涉及仓库: 1", text)
            self.assertIn(SYNTHETIC_KEY, text)
            # repo1 已扫完应入历史，repo2 未扫完绝不能误标为已扫描
            self.assertTrue(history.is_scanned("acme/repo1"))
            self.assertFalse(history.is_scanned("acme/repo2"))

    def test_mid_repo_core_rate_limit_preserves_partial_findings_and_leaves_repo_unmarked(self):
        """单仓扫描中途 403 限流时：保留前半段已命中的密钥并落盘，同时不把半途中断的仓库标为已扫描。"""
        with tempfile.TemporaryDirectory() as tmpdir:
            reports_dir = Path(tmpdir) / "scan_reports"
            history_file = Path(tmpdir) / "scanned_repos.json"

            fake_gh = MagicMock()
            fake_gh.search_ai_repos.return_value = [
                {"full_name": "acme/big-repo", "url": "https://github.com/acme/big-repo"},
                {"full_name": "acme/next-repo", "url": "https://github.com/acme/next-repo"},
            ]
            fake_gh.is_core_rate_limit_low.return_value = (False, 100)
            fake_gh.get_repo_files.return_value = [
                {"path": "first.py", "name": "first.py"},
                {"path": "second.py", "name": "second.py"},
            ]
            # 第 1 个文件命中，第 2 个文件突然 403 限流
            fake_gh.get_file_content.side_effect = [
                f'OPENAI_API_KEY = "{SYNTHETIC_KEY}"\n',
                CoreRateLimitExceededError("403 rate limit exceeded", remaining=0),
            ]

            history = ScanHistory(str(history_file))
            with patch("scanner.GitHubScanner", return_value=fake_gh), patch(
                "scanner.ScanHistory", return_value=history
            ):
                cloud = CloudScanner("tok", output_dir=str(reports_dir))
                report_path = cloud.scan_ai_projects(max_repos=2)

            text = Path(report_path).read_text(encoding="utf-8")
            self.assertIn("命中数: 1 | 涉及仓库: 1", text)
            self.assertIn(SYNTHETIC_KEY, text)
            # 两个未完整扫完的仓库都保留为未扫描，留待下轮继续
            self.assertFalse(history.is_scanned("acme/big-repo"))
            self.assertFalse(history.is_scanned("acme/next-repo"))

    def test_scan_history_can_read_existing_repo_history_readonly(self):
        existing = Path("scan_history/scanned_repos.json")
        if existing.exists():
            history = ScanHistory(str(existing))
            stats = history.get_statistics()
            self.assertGreater(stats["total_scanned"], 0)

    def test_scan_history_atomic_save_persists_valid_json(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            hist_file = Path(tmpdir) / "scanned_repos.json"
            history = ScanHistory(str(hist_file))
            history.mark_as_scanned("acme/demo", findings_count=2, scan_type="single:acme/demo")

            raw = json.loads(hist_file.read_text(encoding="utf-8"))
            self.assertEqual(raw["total_scanned"], 1)
            self.assertEqual(raw["repos"]["acme/demo"]["findings_count"], 2)

    def test_prioritize_repo_files_puts_env_and_configs_before_code_and_docs(self):
        """单仓文件截断前，高危 .env/secret 与配置文件必须排在源码与文档之前。"""
        files = [
            {"path": "docs/guide/intro.md", "size": 200},
            {"path": "src/services/client.py", "size": 500},
            {"path": "config/settings.yaml", "size": 300},
            {"path": ".env.production", "size": 120},
            {"path": "deep/nested/secret_keys.json", "size": 180},
        ]
        ordered = [item["path"] for item in prioritize_repo_files(files)]
        self.assertEqual(ordered[0], ".env.production")
        self.assertEqual(ordered[1], "deep/nested/secret_keys.json")
        self.assertEqual(ordered[2], "config/settings.yaml")
        self.assertEqual(ordered[3], "src/services/client.py")
        self.assertEqual(ordered[4], "docs/guide/intro.md")

    def test_recursive_get_repo_files_respects_dir_call_budget_when_tree_truncated(self):
        """大仓文件树截断降级递归时，受 max_dir_calls 预算限制，不会无限递归卡死。"""
        scanner = GitHubScanner.__new__(GitHubScanner)
        scanner._repo_cache = {}
        scanner._excluded_dirs = {"node_modules"}

        fake_repo = MagicMock()
        fake_repo.default_branch = "main"
        fake_repo.get_git_tree.return_value = SimpleNamespace(truncated=True, tree=[])

        def fake_get_contents(path=""):
            if path == "":
                return [
                    SimpleNamespace(type="file", path=".env", name=".env", size=80, sha="s0", download_url=None),
                    SimpleNamespace(type="dir", path="dir1", name="dir1"),
                    SimpleNamespace(type="dir", path="dir2", name="dir2"),
                    SimpleNamespace(type="dir", path="dir3", name="dir3"),
                ]
            return [
                SimpleNamespace(type="file", path=f"{path}/a.py", name="a.py", size=100, sha="s1", download_url=None),
                SimpleNamespace(type="dir", path=f"{path}/sub", name="sub"),
            ]

        fake_repo.get_contents.side_effect = fake_get_contents
        scanner.github = MagicMock()
        scanner.github.get_repo.return_value = fake_repo

        # 预算仅允许 2 次目录请求（根目录 + 1 个子目录）
        files = scanner.get_repo_files("acme/monorepo", max_dir_calls=2)
        self.assertEqual(fake_repo.get_contents.call_count, 2)
        self.assertIn(".env", [f["path"] for f in files])
        self.assertIn("dir1/a.py", [f["path"] for f in files])

    def test_incremental_flush_file_cap_and_per_repo_timeout_protect_batch(self):
        """
        验证三层防卡死与防丢报告保障：
        1. repo1 命中后立刻原子落盘报告与 summary（在 repo2 开扫前即可在磁盘读到）；
        2. repo2 文件数超过 max_files_per_repo=2 时优先扫 .env 并截断剩余文件；
        3. repo3 触发单仓超时（180s）时截断跳过，不拖死 repo4。
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            reports_dir = Path(tmpdir) / "scan_reports"
            summary_path = Path(tmpdir) / ".run_summary.json"
            history_file = Path(tmpdir) / "scanned_repos.json"

            now = [1000.0]
            flushed_before_repo2 = {"report_exists": False, "summary_hits": 0}

            fake_gh = MagicMock()
            fake_gh.search_ai_repos.return_value = [
                {"full_name": "acme/repo1", "url": "https://github.com/acme/repo1"},
                {"full_name": "acme/repo2", "url": "https://github.com/acme/repo2"},
                {"full_name": "acme/repo3-slow", "url": "https://github.com/acme/repo3-slow"},
                {"full_name": "acme/repo4-ok", "url": "https://github.com/acme/repo4-ok"},
            ]
            fake_gh.is_core_rate_limit_low.return_value = (False, 4000)

            def fake_get_files(repo_name):
                if repo_name == "acme/repo1":
                    return [{"path": "app.py", "name": "app.py", "size": 100}]
                if repo_name == "acme/repo2":
                    # 此时 repo1 的命中必须已经提前落盘到磁盘，即使后续强杀也不会丢失
                    txt_files = list(reports_dir.glob("scan_resp_report_*.txt"))
                    flushed_before_repo2["report_exists"] = len(txt_files) == 1
                    if summary_path.exists():
                        flushed_before_repo2["summary_hits"] = json.loads(
                            summary_path.read_text(encoding="utf-8")
                        )["total_findings"]
                    return [
                        {"path": "docs/a.md", "name": "a.md", "size": 100},
                        {"path": "docs/b.md", "name": "b.md", "size": 100},
                        {"path": "docs/c.md", "name": "c.md", "size": 100},
                        {"path": ".env", "name": ".env", "size": 50},
                    ]
                if repo_name == "acme/repo3-slow":
                    return [
                        {"path": "f1.py", "name": "f1.py", "size": 100},
                        {"path": "f2.py", "name": "f2.py", "size": 100},
                    ]
                return [{"path": "clean.py", "name": "clean.py", "size": 100}]

            fake_gh.get_repo_files.side_effect = fake_get_files

            repo2_fetched = []
            repo3_fetched = []

            def fake_get_content(repo_name, file_path):
                if repo_name == "acme/repo1":
                    return f'OPENAI_API_KEY = "{SYNTHETIC_KEY}"\n'
                if repo_name == "acme/repo2":
                    repo2_fetched.append(file_path)
                    if file_path == ".env":
                        return f'ANTHROPIC_API_KEY = "{SYNTHETIC_KEY}"\n'
                    return "hello"
                if repo_name == "acme/repo3-slow":
                    repo3_fetched.append(file_path)
                    # 扫完第 1 个文件耗时推进 200 秒，超过单仓上限 60 秒（但远未到总超时 45 分钟）
                    now[0] += 200.0
                    return "slow content"
                return "clean"

            fake_gh.get_file_content.side_effect = fake_get_content

            history = ScanHistory(str(history_file))
            with patch("scanner.GitHubScanner", return_value=fake_gh), patch(
                "scanner.ScanHistory", return_value=history
            ):
                cloud = CloudScanner(
                    "tok",
                    timeout_minutes=45,
                    output_dir=str(reports_dir),
                    summary_json_path=str(summary_path),
                    max_files_per_repo=2,
                    max_repo_scan_seconds=60,
                    monotonic_fn=lambda: now[0],
                )
                report_path = cloud.scan_ai_projects(max_repos=4)

            # 1. 验证 repo1 命中在 repo2 开始前就已落盘，且整轮只生成 1 份报告文件
            self.assertTrue(flushed_before_repo2["report_exists"])
            self.assertEqual(flushed_before_repo2["summary_hits"], 1)
            self.assertEqual(len(list(reports_dir.glob("scan_resp_report_*.txt"))), 1)

            # 2. 验证 repo2 仅扫描 2 个文件且 .env 排在最前被命中
            self.assertEqual(len(repo2_fetched), 2)
            self.assertEqual(repo2_fetched[0], ".env")

            # 3. 验证 repo3 触发单仓超时只扫 1 个文件即截断，且 repo4 正常完成
            self.assertEqual(repo3_fetched, ["f1.py"])
            self.assertTrue(history.is_scanned("acme/repo3-slow"))
            self.assertTrue(history.is_scanned("acme/repo4-ok"))
            self.assertEqual(
                history.history["repos"]["acme/repo3-slow"]["scan_type"],
                "auto:hybrid:repo-timeout",
            )

            # 4. 最终报告与 summary 汇总 2 条命中，状态 completed
            summary = json.loads(summary_path.read_text(encoding="utf-8"))
            self.assertEqual(summary["total_findings"], 2)
            self.assertEqual(summary["stop_reason"], "completed")
            self.assertEqual(Path(summary["report_path"]), Path(report_path))

    def test_global_timeout_mid_repo_saves_partial_findings_without_marking_repo(self):
        """单仓扫描中途达到总超时上限时，必须立即中断单仓、落盘所有已扫命中且不误标未完成仓库。"""
        with tempfile.TemporaryDirectory() as tmpdir:
            reports_dir = Path(tmpdir) / "scan_reports"
            summary_path = Path(tmpdir) / ".run_summary.json"
            history_file = Path(tmpdir) / "scanned_repos.json"

            now = [100.0]
            fake_gh = MagicMock()
            fake_gh.search_ai_repos.return_value = [
                {"full_name": "acme/repo1", "url": "https://github.com/acme/repo1"},
                {"full_name": "acme/repo2-huge", "url": "https://github.com/acme/repo2-huge"},
            ]
            fake_gh.is_core_rate_limit_low.return_value = (False, 4000)
            fake_gh.get_repo_files.side_effect = [
                [{"path": "ok.py", "name": "ok.py", "size": 100}],
                [
                    {"path": "a.py", "name": "a.py", "size": 100},
                    {"path": "b.py", "name": "b.py", "size": 100},
                    {"path": "c.py", "name": "c.py", "size": 100},
                ],
            ]

            def fake_get_content(repo_name, file_path):
                if repo_name == "acme/repo1":
                    now[0] += 10.0
                    return f'OPENAI_API_KEY = "{SYNTHETIC_KEY}"\n'
                if file_path == "a.py":
                    # 扫完第 1 个文件后推进时钟越过总超时 1 分钟（60s）
                    now[0] += 80.0
                    return f'ANTHROPIC_API_KEY = "{SYNTHETIC_KEY}"\n'
                raise AssertionError("总超时后不应继续拉取后续文件 b.py/c.py")

            fake_gh.get_file_content.side_effect = fake_get_content

            history = ScanHistory(str(history_file))
            with patch("scanner.GitHubScanner", return_value=fake_gh), patch(
                "scanner.ScanHistory", return_value=history
            ):
                cloud = CloudScanner(
                    "tok",
                    timeout_minutes=1,
                    output_dir=str(reports_dir),
                    summary_json_path=str(summary_path),
                    max_repo_scan_seconds=300,
                    monotonic_fn=lambda: now[0],
                )
                report_path = cloud.scan_ai_projects(max_repos=2)

            summary = json.loads(summary_path.read_text(encoding="utf-8"))
            self.assertEqual(summary["stop_reason"], "timeout")
            self.assertEqual(summary["total_findings"], 2)
            self.assertIn(SYNTHETIC_KEY, Path(report_path).read_text(encoding="utf-8"))
            self.assertTrue(history.is_scanned("acme/repo1"))
            # repo2 在总超时中断，不能被误标为已扫描
            self.assertFalse(history.is_scanned("acme/repo2-huge"))

    def test_raw_githubusercontent_direct_fetch_avoids_core_api_and_falls_back_on_error(self):
        """公开文件优先走 raw.githubusercontent.com 直链省 Core 配额；异常时回退 get_contents()。"""
        scanner = GitHubScanner.__new__(GitHubScanner)
        scanner._repo_cache = {}
        scanner._branch_cache = {"acme/demo": "main"}
        scanner._raw_session = MagicMock()
        scanner.github = MagicMock()

        # 场景 1: raw 直链 200 成功 -> 不触发任何 PyGithub get_repo/get_contents 请求
        ok_resp = MagicMock()
        ok_resp.status_code = 200
        ok_resp.headers = {"Content-Length": "40"}
        ok_resp.iter_content.return_value = [b'OPENAI_API_KEY = "hello"\n']
        ok_resp.__enter__.return_value = ok_resp
        ok_resp.__exit__.return_value = False
        scanner._raw_session.get.return_value = ok_resp

        text = scanner.get_file_content("acme/demo", "src/app.py")
        self.assertEqual(text, 'OPENAI_API_KEY = "hello"\n')
        scanner.github.get_repo.assert_not_called()

        # 场景 2: raw 直链返回 500 -> 自动回退到 PyGithub get_contents()
        err_resp = MagicMock()
        err_resp.status_code = 500
        err_resp.headers = {}
        err_resp.__enter__.return_value = err_resp
        err_resp.__exit__.return_value = False
        scanner._raw_session.get.return_value = err_resp

        fake_repo = MagicMock()
        fake_repo.get_contents.return_value = SimpleNamespace(
            size=20,
            decoded_content=b"fallback content",
        )
        scanner.github.get_repo.return_value = fake_repo

        text2 = scanner.get_file_content("acme/demo", "src/private.py")
        self.assertEqual(text2, "fallback content")
        fake_repo.get_contents.assert_called_once_with("src/private.py")

    def test_multi_token_parsing_and_rotation(self):
        tokens = parse_github_tokens("tok_a, tok_b\ntok_a", "tok_c")
        self.assertEqual(tokens, ["tok_a", "tok_b", "tok_c"])

        scanner = GitHubScanner.__new__(GitHubScanner)
        c1, c2 = MagicMock(), MagicMock()
        scanner._clients = [c1, c2]
        scanner._client_index = 0
        scanner.github = c1
        self.assertTrue(scanner.rotate_token())
        self.assertIs(scanner.github, c2)
        self.assertTrue(scanner.rotate_token())
        self.assertIs(scanner.github, c1)

    def test_proxy_url_normalization_and_ssl_eof_graceful_handling(self):
        """验证本机 https:// 代理自动修正为 http://、有界重试不碰 403/429，且 SSL EOF 不再抛未处理崩溃。"""
        self.assertEqual(normalize_proxy_url("https://127.0.0.1:10808"), "http://127.0.0.1:10808")
        self.assertEqual(normalize_proxy_url("https://localhost:7890"), "http://localhost:7890")
        self.assertEqual(normalize_proxy_url("127.0.0.1:10808"), "http://127.0.0.1:10808")
        self.assertEqual(normalize_proxy_url("socks5h://127.0.0.1:10808"), "socks5h://127.0.0.1:10808")

        retry = build_transient_http_retry()
        self.assertNotIn(403, retry.status_forcelist)
        self.assertNotIn(429, retry.status_forcelist)
        self.assertIn(503, retry.status_forcelist)

        ssl_exc = requests.exceptions.SSLError(
            "HTTPSConnectionPool(host='api.github.com', port=443): UNEXPECTED_EOF_WHILE_READING"
        )
        with patch.dict(
            "os.environ",
            {"HTTP_PROXY": "", "HTTPS_PROXY": "", "http_proxy": "", "https_proxy": ""},
            clear=False,
        ):
            hint = format_network_error_hint(ssl_exc)
            self.assertIn("SSL", hint)
            self.assertIn("PROXY", hint.upper())

        with patch.dict(
            "os.environ",
            {"HTTPS_PROXY": "http://alice:super_secret_pw@127.0.0.1:10808"},
            clear=False,
        ):
            masked_hint = format_network_error_hint(ssl_exc)
            self.assertIn("http://127.0.0.1:10808", masked_hint)
            self.assertNotIn("super_secret_pw", masked_hint)
            self.assertNotIn("alice", masked_hint)

        scanner = GitHubScanner.__new__(GitHubScanner)
        scanner._repo_cache = {}
        scanner._excluded_dirs = set()
        scanner._last_request_mono = {}
        scanner.github = MagicMock()
        scanner.github.get_rate_limit.side_effect = ssl_exc

        self.assertFalse(scanner.wait_for_rate_limit(bucket="search", min_remaining=2))
        with patch("github_scanner.time.sleep"):
            repos = scanner.search_recent_ai_repos(max_repos=5)
        self.assertEqual(repos, [])

    def test_report_and_filename_convert_utc_to_utc8_cross_day(self):
        """验证报告文件名时间戳、头部扫描时间与单条 ISO UTC 时间均统一按 UTC+8 输出。"""
        tz_cn = resolve_app_timezone("Asia/Shanghai")
        self.assertEqual(
            format_app_time("2026-12-24T19:57:35Z", tz=tz_cn),
            "2026-12-25 03:57:35",
        )
        self.assertEqual(
            format_app_filename_ts(datetime(2026, 12, 24, 21, 27, 57, tzinfo=timezone.utc), tz=tz_cn),
            "20261225_052757",
        )
        # 显式偏移如 UTC-5 同样支持
        tz_ny = resolve_app_timezone("UTC-5")
        self.assertEqual(
            format_app_time("2026-12-24T19:57:35Z", tz=tz_ny),
            "2026-12-24 14:57:35",
        )

        # 即使宿主 Linux 容器设置了 TZ=UTC，只要未显式覆写 APP_TIMEZONE，默认仍保持 UTC+8
        with patch.dict("os.environ", {"TZ": "UTC", "APP_TIMEZONE": ""}, clear=False):
            self.assertEqual(
                format_app_filename_ts(datetime(2026, 12, 24, 21, 27, 57, tzinfo=timezone.utc)),
                "20261225_052757",
            )
            self.assertEqual(
                format_app_time("2026-12-24T19:57:35Z"),
                "2026-12-25 03:57:35",
            )

        with tempfile.TemporaryDirectory() as tmpdir:
            with patch.dict("os.environ", {"APP_TIMEZONE": "Asia/Shanghai"}, clear=False):
                generator = ReportGenerator(output_dir=tmpdir)
                utc_start = datetime(2026, 12, 24, 21, 27, 57, tzinfo=timezone.utc)
                fixed_path = generator.build_report_path(utc_start)
                self.assertEqual(Path(fixed_path).name, "scan_resp_report_20261225_052757.txt")

                out = generator.generate_report(
                    [
                        {
                            "repo_url": "https://github.com/acme/tz-demo",
                            "repo_name": "acme/tz-demo",
                            "file_path": ".env",
                            "line_number": 1,
                            "line_content": f'OPENAI_API_KEY="{SYNTHETIC_KEY}"',
                            "secret": SYNTHETIC_KEY,
                            "pattern": r"sk-proj-[a-zA-Z0-9_-]{32,}",
                            "confidence": "high",
                            "scan_time": "2026-12-24T19:57:35Z",
                        }
                    ],
                    scan_start_time=utc_start,
                    scan_type="auto:hybrid",
                    output_path=fixed_path,
                )
                content = Path(out).read_text(encoding="utf-8")
                self.assertIn("扫描时间: 2026-12-25 05:27:57 - ", content)
                self.assertIn("(UTC+8,", content)
                self.assertIn("时间: 2026-12-25 03:57:35", content)
                self.assertNotIn("2026-12-24T19:57:35Z", content)


if __name__ == "__main__":
    unittest.main()
