"""ConsoleLogger 方案 1（纯 ASCII 标签 + 命中 ANSI 绿色高亮）单元测试。"""
import os
import re
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

from console_logger import ANSI_GREEN, ANSI_RESET, format_hit_detail_lines, format_log, should_use_color


UNICODE_ICON_RE = re.compile(r"[\u2500-\u257F\u2600-\u27BF\U0001F300-\U0001FAFF]")


class TestConsoleLogger(unittest.TestCase):
    def test_hit_uses_ansi_green_and_normal_uses_plain_bw(self):
        fixed_now = datetime(2026, 12, 24, 10, 47, 5)
        hit_line = format_log("HIT", "  -> 发现 2 个潜在问题", highlight_green=True, use_color=True, now=fixed_now)
        ok_line = format_log("OK", "  -> 未发现明显问题", highlight_green=False, use_color=True, now=fixed_now)
        scan_line = format_log("SCAN", "[ 1/50] acme/demo", highlight_green=False, use_color=True, now=fixed_now)

        self.assertTrue(hit_line.startswith(ANSI_GREEN))
        self.assertTrue(hit_line.endswith(ANSI_RESET))
        self.assertIn("[10:47:05] [HIT  ]   -> 发现 2 个潜在问题", hit_line)

        # 无问题与常规日志不带任何 ANSI 颜色转义码
        self.assertEqual(ok_line, "[10:47:05] [OK   ]   -> 未发现明显问题")
        self.assertEqual(scan_line, "[10:47:05] [SCAN ] [ 1/50] acme/demo")
        self.assertNotIn("\033[", ok_line)
        self.assertNotIn("\033[", scan_line)

        # UTC-aware 时间应自动转换为 UTC+8 展示
        utc_now = datetime(2026, 12, 24, 2, 47, 5, tzinfo=timezone.utc)
        utc_line = format_log("INFO", "utc convert", highlight_green=False, use_color=False, now=utc_now)
        self.assertEqual(utc_line, "[10:47:05] [INFO ] utc convert")

    def test_hit_detail_two_lines_align_exactly_at_url_column(self):
        fixed_now = datetime(2026, 12, 24, 3, 43, 16)
        line1, line2 = format_hit_detail_lines(
            repo_url="https://github.com/owner/repo",
            location="client.py:2",
            rule_desc="OpenAI Project API Key (sk-proj-...)",
            masked_key="sk-p****4567",
            use_color=False,
            now=fixed_now,
        )
        self.assertEqual(line1.index("https://"), line2.index("sk-p"))
        self.assertEqual(line1.index("https://"), 24)

        colored1, colored2 = format_hit_detail_lines(
            repo_url="https://github.com/owner/repo",
            location="client.py:2",
            rule_desc="OpenAI Project API Key (sk-proj-...)",
            masked_key="sk-p****4567",
            use_color=True,
            now=fixed_now,
        )
        self.assertTrue(colored1.startswith(ANSI_GREEN) and colored1.endswith(ANSI_RESET))
        self.assertTrue(colored2.startswith(ANSI_GREEN) and colored2.endswith(ANSI_RESET))

    def test_color_detection_supports_github_actions_and_respects_no_color(self):
        with patch.dict(os.environ, {"GITHUB_ACTIONS": "true"}, clear=True):
            self.assertTrue(should_use_color())
        with patch.dict(os.environ, {"GITHUB_ACTIONS": "true", "NO_COLOR": "1"}, clear=True):
            self.assertFalse(should_use_color())
        with patch.dict(os.environ, {"FORCE_COLOR": "1"}, clear=True):
            self.assertTrue(should_use_color())

    def test_no_unicode_icons_remain_in_python_source_files(self):
        """确保全部业务 Python 源码中已彻底清除 Emoji 与框线字符。"""
        py_files = [
            "config.py",
            "console_logger.py",
            "event_archiver.py",
            "event_models.py",
            "event_monitor.py",
            "github_events.py",
            "github_scanner.py",
            "live_status.py",
            "report_generator.py",
            "scan_github.py",
            "scan_history.py",
            "scanner.py",
            "secret_detector.py",
            "shallow_clone_scanner.py",
            "web_dashboard.py",
        ]
        for filename in py_files:
            content = Path(filename).read_text(encoding="utf-8")
            self.assertIsNone(
                UNICODE_ICON_RE.search(content),
                f"{filename} 仍包含多余的 Unicode 图标或框线字符",
            )


if __name__ == "__main__":
    unittest.main()
