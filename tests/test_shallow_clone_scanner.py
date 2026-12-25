"""安全浅克隆扫描器单元测试与真实本地 Git 隔离集成测试。"""
import os
import re
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

import scan_github
from scan_history import ScanHistory
from scanner import CloudScanner
from secret_detector import SecretDetector
from shallow_clone_scanner import (
    ShallowCloneError,
    ShallowCloneScanner,
    normalize_and_validate_clone_url,
)


SYNTHETIC_KEY = "sk-proj-Q7mK9pR2vX8nL4wZ_tB6yC3fH5jD1sA0eG2uN8rM4kP9vW7"
OUTSIDE_SECRET = "sk-ant-api03-M4kP9vW7uN8rG2eA0sD1jH5fC3yB6tZ_wL4nX8vR2pK9mQ7"


def _run_git(args, cwd):
    subprocess.run(
        ["git", "-c", "user.name=Test", "-c", "user.email=test@example.com", *args],
        cwd=str(cwd),
        check=True,
        capture_output=True,
        text=True,
    )


class TestShallowCloneSecurityAndConfig(unittest.TestCase):
    def test_url_whitelist_rejects_dangerous_protocols_and_option_injection(self):
        # 合法 GitHub HTTPS 与简写均应标准化通过
        self.assertEqual(
            normalize_and_validate_clone_url("https://github.com/acme/demo"),
            ("acme/demo", "https://github.com/acme/demo", "https://github.com/acme/demo.git"),
        )
        self.assertEqual(
            normalize_and_validate_clone_url("acme/demo"),
            ("acme/demo", "https://github.com/acme/demo", "https://github.com/acme/demo.git"),
        )

        # 危险协议、非白名单主机、内嵌凭据与参数注入必须全部拒绝
        bad_inputs = [
            "file:///etc/passwd",
            "ext::sh -c touch% /tmp/pwn",
            "ssh://git@github.com/acme/demo.git",
            "--upload-pack=evil",
            "https://user:pass@github.com/acme/demo.git",
            "https://evil.example.com/acme/demo.git",
            "https://github.com/acme/demo/extra",
            "https://github.com/../etc",
        ]
        for bad in bad_inputs:
            with self.assertRaises(ShallowCloneError, msg=f"应拒绝非法 URL: {bad}"):
                normalize_and_validate_clone_url(bad)

    def test_clone_command_and_env_enforce_all_safety_flags(self):
        scanner = ShallowCloneScanner(clone_timeout_seconds=60)
        cmd = scanner.build_git_clone_command(
            "https://github.com/acme/demo.git",
            "/tmp/target",
            use_blob_filter=True,
        )
        env = scanner.build_safe_git_env()

        # 环境变量防交互与禁 smudge
        self.assertEqual(env["GIT_TERMINAL_PROMPT"], "0")
        self.assertEqual(env["GIT_ASKPASS"], "")
        self.assertEqual(env["GIT_LFS_SKIP_SMUDGE"], "1")

        # 命令行强制安全隔离标志
        cmd_str = " ".join(cmd)
        self.assertIn("core.hooksPath=/dev/null", cmd_str)
        self.assertIn("core.symlinks=false", cmd_str)
        self.assertIn("core.fsmonitor=false", cmd_str)
        self.assertIn("protocol.ext.allow=never", cmd_str)
        self.assertIn("protocol.file.allow=never", cmd_str)
        self.assertIn("--depth=1", cmd)
        self.assertIn("--no-recurse-submodules", cmd)
        self.assertIn("--", cmd)

    def test_scan_directory_skips_symlinks_pointing_outside_temp_root(self):
        """防路径穿越：指向临时目录外的符号链接绝不被读取。"""
        with tempfile.TemporaryDirectory() as outer_dir:
            outer_path = Path(outer_dir)
            outside_secret_file = outer_path / "outside_secret.txt"
            outside_secret_file.write_text(f'ANTHROPIC_API_KEY = "{OUTSIDE_SECRET}"\n', encoding="utf-8")

            repo_dir = outer_path / "repo"
            repo_dir.mkdir()
            (repo_dir / "app.py").write_text(f'OPENAI_API_KEY = "{SYNTHETIC_KEY}"\n', encoding="utf-8")
            (repo_dir / "binary.dat").write_bytes(b"\x00\x01" + SYNTHETIC_KEY.encode("utf-8"))
            node_mod = repo_dir / "node_modules" / "pkg"
            node_mod.mkdir(parents=True)
            (node_mod / "leak.js").write_text(f'const k = "{OUTSIDE_SECRET}";\n', encoding="utf-8")

            link_path = repo_dir / "escape_link.txt"
            try:
                os.symlink(outside_secret_file, link_path)
                symlink_created = True
            except OSError:
                # Windows 非管理员且未开开发者模式时跳过符号链接创建，由模拟测试兜底
                symlink_created = False

            scanner = ShallowCloneScanner()
            findings = scanner.scan_directory(repo_dir, "acme/demo", "https://github.com/acme/demo")
            found_secrets = {item["secret"] for item in findings}
            self.assertIn(SYNTHETIC_KEY, found_secrets)
            if symlink_created:
                self.assertNotIn(OUTSIDE_SECRET, found_secrets)

    def test_scan_directory_explicitly_blocks_mocked_external_symlink(self):
        """即使在无 OS symlink 权限的环境下，也强制验证外部符号链接拦截分支。"""
        with tempfile.TemporaryDirectory() as tmpdir:
            repo_dir = Path(tmpdir) / "repo"
            repo_dir.mkdir()
            normal_file = repo_dir / "ok.py"
            normal_file.write_text(f'OPENAI_API_KEY = "{SYNTHETIC_KEY}"\n', encoding="utf-8")
            tricky_file = repo_dir / "evil_link.py"
            tricky_file.write_text(f'ANTHROPIC_API_KEY = "{OUTSIDE_SECRET}"\n', encoding="utf-8")

            orig_is_symlink = Path.is_symlink

            def fake_is_symlink(self_path):
                if self_path.name == "evil_link.py":
                    return True
                return orig_is_symlink(self_path)

            scanner = ShallowCloneScanner()
            with patch.object(Path, "is_symlink", fake_is_symlink):
                findings = scanner.scan_directory(repo_dir, "acme/demo", "https://github.com/acme/demo")

            found_secrets = {item["secret"] for item in findings}
            self.assertEqual(found_secrets, {SYNTHETIC_KEY})


class TestShallowCloneRealGitAndFallback(unittest.TestCase):
    def test_real_local_git_shallow_clone_scans_and_cleans_up_temp_dir(self):
        """真实本机 git 浅克隆端到端测试：检出关键字 + 扫完即删不残留临时目录。"""
        custom_pattern = r"CUSTOM_CLONE_MARKER_[A-Za-z0-9]{24}"
        custom_value = "CUSTOM_CLONE_MARKER_Q7mK9pR2vX8nL4wZtB6yC3fH"
        with tempfile.TemporaryDirectory() as workspace:
            ws = Path(workspace)
            src_repo = ws / "sample_repo"
            src_repo.mkdir()
            _run_git(["init", "-b", "main"], src_repo)
            (src_repo / "client.py").write_text(
                f'MARKER = "{custom_value}"\n',
                encoding="utf-8",
            )
            (src_repo / "readme.md").write_text("hello world\n", encoding="utf-8")
            _run_git(["add", "."], src_repo)
            _run_git(["commit", "-m", "init"], src_repo)

            created_temp_dirs = []
            orig_tempdir = tempfile.TemporaryDirectory

            class TrackingTempDir(orig_tempdir):
                def __enter__(self):
                    path = super().__enter__()
                    created_temp_dirs.append(Path(path))
                    return path

            scanner = ShallowCloneScanner(
                detector=SecretDetector(patterns=[custom_pattern]),
                clone_timeout_seconds=30,
                allow_local_file=True,
            )
            with patch("shallow_clone_scanner.tempfile.TemporaryDirectory", TrackingTempDir):
                findings, status = scanner.scan_repo(str(src_repo))

            self.assertEqual(status, "ok")
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0]["secret"], custom_value)
            self.assertEqual(findings[0]["file_path"], "client.py")
            # 确认临时目录已立即销毁不占磁盘
            self.assertEqual(len(created_temp_dirs), 1)
            self.assertFalse(created_temp_dirs[0].exists())

    def test_timeout_and_failure_do_not_abort_batch_and_fallback_works(self):
        """超时与失败自动降级/跳过，不中断后续仓库扫描，并输出 scan_resp_report_*.txt。"""
        with tempfile.TemporaryDirectory() as tmpdir:
            reports_dir = Path(tmpdir) / "scan_reports"
            history_file = Path(tmpdir) / "history.json"

            # 构造第 1 个超时，第 2 个失败，第 3 个成功命中
            with patch("scanner.ScanHistory", return_value=ScanHistory(str(history_file))):
                cloud = CloudScanner(
                    github_token="",
                    output_dir=str(reports_dir),
                    use_shallow_clone=True,
                    fallback_to_api=False,
                )
                cloud.shallow_clone_scanner.scan_repo = MagicMock(
                    side_effect=[
                        ([], "clone_timeout"),
                        ([], "clone_failed"),
                        (
                            [
                                {
                                    "repo_url": "https://github.com/acme/good",
                                    "repo_name": "acme/good",
                                    "file_path": "main.py",
                                    "line_number": 3,
                                    "line_content": f'OPENAI_API_KEY = "{SYNTHETIC_KEY}"',
                                    "secret": SYNTHETIC_KEY,
                                    "pattern": r"sk-proj-[a-zA-Z0-9_-]{32,}",
                                    "confidence": "high",
                                    "scan_time": "2026-12-24 11:00:00",
                                }
                            ],
                            "ok",
                        ),
                    ]
                )
                report_path = cloud.scan_clone_urls(
                    [
                        "https://github.com/acme/slow.git",
                        "https://github.com/acme/broken.git",
                        "https://github.com/acme/good.git",
                    ]
                )

            report_file = Path(report_path)
            self.assertTrue(report_file.exists())
            self.assertRegex(report_file.name, r"^scan_resp_report_\d{8}_\d{6}\.txt$")
            text = report_file.read_text(encoding="utf-8")
            self.assertIn("命中数: 1 | 涉及仓库: 1", text)
            self.assertIn(SYNTHETIC_KEY, text)

    def test_timeout_falls_back_to_api_when_enabled(self):
        """启用 fallback_to_api=True 且有 API 客户端时，clone 超时自动回退 REST API 扫描。"""
        with tempfile.TemporaryDirectory() as tmpdir:
            reports_dir = Path(tmpdir) / "scan_reports"
            history_file = Path(tmpdir) / "history.json"
            fake_gh = MagicMock()
            fake_gh.get_repo_files.return_value = [{"path": "cfg.py", "name": "cfg.py"}]
            fake_gh.get_file_content.return_value = f'OPENAI_API_KEY = "{SYNTHETIC_KEY}"\n'

            with patch("scanner.GitHubScanner", return_value=fake_gh), patch(
                "scanner.ScanHistory", return_value=ScanHistory(str(history_file))
            ):
                cloud = CloudScanner(
                    github_token="tok",
                    output_dir=str(reports_dir),
                    use_shallow_clone=True,
                    fallback_to_api=True,
                )
                cloud.shallow_clone_scanner.scan_repo = MagicMock(return_value=([], "clone_timeout"))
                report_path = cloud.scan_single_repo("acme/fallback-demo")

            text = Path(report_path).read_text(encoding="utf-8")
            self.assertIn(SYNTHETIC_KEY, text)
            fake_gh.get_repo_files.assert_called_once_with("acme/fallback-demo")

    def test_cli_clone_url_runs_without_github_token(self):
        """本地 --clone-url 启动不需要设置 GITHUB_TOKEN。"""
        with tempfile.TemporaryDirectory() as tmpdir:
            fake_scanner = MagicMock()
            fake_scanner.scan_clone_urls.return_value = str(Path(tmpdir) / "scan_resp_report_20261224_110000.txt")
            with patch.dict(os.environ, {}, clear=True), patch(
                "scan_github.GITHUB_TOKEN", ""
            ), patch("scan_github.CloudScanner", return_value=fake_scanner):
                rc = scan_github.main(
                    [
                        "--clone-url",
                        "https://github.com/acme/demo.git",
                        "--clone-timeout",
                        "45",
                        "--output-dir",
                        tmpdir,
                    ]
                )
            self.assertEqual(rc, 0)
            fake_scanner.scan_clone_urls.assert_called_once_with(["https://github.com/acme/demo.git"])


if __name__ == "__main__":
    unittest.main()
