"""EventArchiver 与 GitHubEventMonitor 端到端集成测试（统一 scan_reports/scan_event_report_*.txt、幂等去重、断点续采）。"""
import io
import json
import re
import tempfile
import unittest
from contextlib import redirect_stdout
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import MagicMock

from event_archiver import EventArchiver
from event_models import EventFinding, ZERO_SHA, compute_finding_id
from event_monitor import GitHubEventMonitor
from github_events import GitHubAuthError, GitHubEventsClient


SYNTHETIC_KEY_1 = "sk-proj-Q7mK9pR2vX8nL4wZ_tB6yC3fH5jD1sA0eG2uN8rM4kP9vW7"
SYNTHETIC_KEY_2 = "AIzaSyQ7mK9pR2vX8nL4wZ_tB6yC3fH5jD1sA0e"
UNICODE_ICON_RE = re.compile(r"[\u2500-\u257F\u2600-\u27BF\U0001F300-\U0001FAFF]")
EVENT_REPORT_NAME_RE = re.compile(r"^scan_event_report_\d{8}_\d{6}\.txt$")


def _make_response(status_code=200, json_data=None, headers=None, text=""):
    resp = MagicMock()
    resp.status_code = status_code
    resp.headers = headers or {}
    resp.text = text
    resp.json.return_value = json_data
    return resp


class TestEventArchiver(unittest.TestCase):
    def _sample_finding(self, event_id: str, created_at: str, secret: str, line_no: int = 10):
        fid = compute_finding_id("acme/demo", "abc12345", "app.py", line_no, secret)
        return EventFinding(
            finding_id=fid,
            event_id=event_id,
            event_created_at=created_at,
            archived_at="2026-12-24T00:05:00Z",
            repo_name="acme/demo",
            repo_url="https://github.com/acme/demo",
            actor="alice",
            ref="refs/heads/main",
            commit_sha="abc12345",
            commit_url="https://github.com/acme/demo/commit/abc12345",
            file_path="app.py",
            line_number=line_no,
            source="diff",
            secret_type="OpenAI API Key (Project)",
            confidence="high",
            secret=secret,
            line_content=f'OPENAI_API_KEY = "{secret}"',
            pattern="sk-proj-...",
        )

    def test_writes_scan_event_report_in_unified_format_and_deduplicates_idempotently(self):
        """输出到 scan_reports/scan_event_report_*.txt，格式与全仓报告统一且跨次幂等去重。"""
        with tempfile.TemporaryDirectory() as tmpdir:
            reports_dir = Path(tmpdir) / "scan_reports"
            archiver = EventArchiver(
                output_dir=str(reports_dir),
                cursor_file=str(Path(tmpdir) / "event_cursor.json"),
            )
            cursor = archiver.load_cursor("public")
            accumulated = []
            start_dt = datetime(2026, 12, 24, 9, 0, 0)

            f1 = self._sample_finding("e1", "2026-12-23T23:59:50Z", SYNTHETIC_KEY_1, 10)
            f2 = self._sample_finding("e2", "2026-12-24T00:00:10Z", SYNTHETIC_KEY_2, 20)

            res1 = archiver.archive_findings(
                [f1, f2],
                cursor=cursor,
                accumulated_findings=accumulated,
                scan_start_time=start_dt,
            )
            self.assertEqual(res1.written_count, 2)
            self.assertEqual(res1.skipped_duplicates, 0)
            self.assertIsNotNone(res1.report_path)

            report_file = Path(res1.report_path)
            self.assertEqual(report_file.parent, reports_dir)
            self.assertRegex(report_file.name, EVENT_REPORT_NAME_RE)

            # 重跑相同记录，应 100% 幂等去重
            res2 = archiver.archive_findings(
                [f1, f2],
                cursor=cursor,
                accumulated_findings=accumulated,
                scan_start_time=start_dt,
                report_path=report_file,
            )
            self.assertEqual(res2.written_count, 0)
            self.assertEqual(res2.skipped_duplicates, 2)

            content = report_file.read_text(encoding="utf-8")
            self.assertIsNone(UNICODE_ICON_RE.search(content))
            self.assertIn("扫描类型: events:public", content)
            self.assertIn("UTC+8", content)
            self.assertIn("命中数: 2 | 涉及仓库: 1", content)
            self.assertIn("[1]", content)
            # 2026-12-23T23:59:50Z / 2026-12-24T00:00:10Z 均已统一转换为 UTC+8
            self.assertIn("时间: 2026-12-24 07:59:50", content)
            self.assertIn("时间: 2026-12-24 08:00:10", content)
            self.assertNotIn("2026-12-23T23:59:50Z", content)
            self.assertIn("仓库地址: https://github.com/acme/demo", content)
            self.assertIn("文件路径: app.py:10", content)
            self.assertIn("匹配规则: OpenAI Project API Key (sk-proj-...)", content)
            self.assertIn(f'代码片段: OPENAI_API_KEY = "{SYNTHETIC_KEY_1}"', content)
            self.assertIn("[2]", content)
            self.assertIn(SYNTHETIC_KEY_2, content)

            # 文件命名时间戳遇到跨日 UTC 时应准确转为 UTC+8 次日
            cross_day_path = archiver.build_event_report_path(
                datetime(2026, 12, 24, 21, 27, 57, tzinfo=timezone.utc)
            )
            self.assertEqual(cross_day_path.name, "scan_event_report_20261225_052757.txt")

    def test_cursor_bounds_ids_and_isolates_scopes(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            archiver = EventArchiver(
                output_dir=str(Path(tmpdir) / "scan_reports"),
                cursor_file=str(Path(tmpdir) / "cursor.json"),
                max_cursor_ids=100,
                max_finding_ids=500,
            )
            c_pub = archiver.load_cursor("public")
            c_pub.etag = '"etag-pub"'
            c_pub.processed_event_ids = [str(i) for i in range(150)]
            c_pub.archived_finding_ids = [f"f{i}" for i in range(600)]
            archiver.save_cursor(c_pub)

            c_org = archiver.load_cursor("org:acme")
            c_org.etag = '"etag-org"'
            archiver.save_cursor(c_org)

            reloaded_pub = archiver.load_cursor("public")
            reloaded_org = archiver.load_cursor("org:acme")
            self.assertEqual(len(reloaded_pub.processed_event_ids), 100)
            self.assertEqual(reloaded_pub.processed_event_ids[0], "50")
            self.assertEqual(len(reloaded_pub.archived_finding_ids), 500)
            self.assertEqual(reloaded_pub.archived_finding_ids[0], "f100")
            self.assertEqual(reloaded_org.etag, '"etag-org"')


class TestGitHubEventMonitorEndToEnd(unittest.TestCase):
    def test_window_polling_saves_event_report_in_scan_reports_and_skips_empty_on_restart(self):
        """端到端：两轮窗口采集输出 scan_reports/scan_event_report_*.txt；重启无新命中不生成空文件。"""
        with tempfile.TemporaryDirectory() as tmpdir:
            reports_dir = str(Path(tmpdir) / "scan_reports")
            cursor_file = str(Path(tmpdir) / "event_cursor.json")
            summary_json = str(Path(tmpdir) / "run_summary.json")

            mock_session = MagicMock()
            mock_session.headers = {}

            events_page_1 = [
                {
                    "id": "9003",
                    "type": "WatchEvent",
                    "repo": {"name": "acme/other"},
                    "created_at": "2026-12-24T08:02:00Z",
                    "payload": {},
                },
                {
                    "id": "9002",
                    "type": "PushEvent",
                    "actor": {"login": "bob"},
                    "repo": {"name": "acme/cleanup"},
                    "created_at": "2026-12-24T08:01:00Z",
                    "payload": {"before": "a" * 40, "head": ZERO_SHA, "ref": "refs/heads/tmp"},
                },
                {
                    "id": "9001",
                    "type": "PushEvent",
                    "actor": {"login": "alice"},
                    "repo": {"name": "acme/ai-app"},
                    "created_at": "2026-12-24T08:00:00Z",
                    "payload": {"before": "1" * 40, "head": "2" * 40, "ref": "refs/heads/main"},
                },
            ]
            compare_resp = {
                "commits": [{"sha": "2" * 40, "commit": {"message": "feat: add client"}}],
                "files": [
                    {
                        "filename": "client.py",
                        "status": "modified",
                        "patch": f'@@ -1,1 +1,2 @@\n import os\n+OPENAI_API_KEY = "{SYNTHETIC_KEY_1}"',
                    }
                ],
            }

            mock_session.get.side_effect = [
                _make_response(
                    200,
                    json_data=events_page_1,
                    headers={"ETag": '"etag-r1"', "X-Poll-Interval": "60", "X-RateLimit-Remaining": "4950"},
                ),
                _make_response(
                    200,
                    json_data=compare_resp,
                    headers={"X-RateLimit-Remaining": "4949"},
                ),
                _make_response(
                    304,
                    headers={"ETag": '"etag-r1"', "X-Poll-Interval": "60", "X-RateLimit-Remaining": "4949"},
                ),
            ]

            clock = [0.0]

            def fake_monotonic():
                return clock[0]

            def fake_sleep(seconds):
                clock[0] += seconds

            archiver = EventArchiver(output_dir=reports_dir, cursor_file=cursor_file)
            client = GitHubEventsClient(token="tok", session=mock_session)
            monitor = GitHubEventMonitor(
                client=client,
                archiver=archiver,
                scope="public",
                poll_interval_seconds=60,
                sleep_fn=fake_sleep,
                monotonic_fn=fake_monotonic,
            )

            stdout_buf = io.StringIO()
            with redirect_stdout(stdout_buf):
                summary = monitor.run(
                    duration_minutes=1.5,
                    max_pages=1,
                    summary_json_path=summary_json,
                    install_signal_handlers=False,
                )

            log_output = stdout_buf.getvalue()
            # 实时 [HIT] 日志按两行对齐输出：第 1 行 仓库地址 | 文件路径:行号 | 匹配规则，第 2 行 24 格缩进脱敏密钥，不打印明文
            self.assertIn(
                "https://github.com/acme/ai-app | client.py:2 | OpenAI Project API Key (sk-proj-...)",
                log_output,
            )
            self.assertIn(f"\n{' ' * 24}sk-p", log_output)
            self.assertNotIn(SYNTHETIC_KEY_1, log_output)

            self.assertEqual(summary["polls_completed"], 2)
            self.assertEqual(summary["push_events_scanned"], 1)
            self.assertEqual(summary["push_events_skipped"], 1)
            self.assertEqual(summary["total_findings"], 1)
            self.assertEqual(summary["high_count"], 1)
            self.assertTrue(summary["has_findings"])
            self.assertEqual(summary["stop_reason"], "window_elapsed")

            # 验证第 2 轮携带了 If-None-Match
            third_call_kwargs = mock_session.get.call_args_list[2][1]
            self.assertEqual(third_call_kwargs["headers"]["If-None-Match"], '"etag-r1"')

            # 验证生成在 scan_reports/scan_event_report_*.txt 且原文未脱敏
            report_file = Path(summary["report_path"])
            self.assertTrue(report_file.exists())
            self.assertEqual(report_file.parent, Path(reports_dir))
            self.assertRegex(report_file.name, EVENT_REPORT_NAME_RE)
            self.assertIn(SYNTHETIC_KEY_1, report_file.read_text(encoding="utf-8"))
            self.assertEqual(json.loads(Path(summary_json).read_text(encoding="utf-8"))["report_path"], str(report_file))

            # 重启新 monitor，再次收到相同事件：不重调 compare 且不生成多余的空报告文件
            mock_session_2 = MagicMock()
            mock_session_2.headers = {}
            mock_session_2.get.return_value = _make_response(
                200,
                json_data=events_page_1,
                headers={"ETag": '"etag-r2"', "X-Poll-Interval": "60", "X-RateLimit-Remaining": "4948"},
            )
            monitor2 = GitHubEventMonitor(
                client=GitHubEventsClient(token="tok", session=mock_session_2),
                archiver=EventArchiver(output_dir=reports_dir, cursor_file=cursor_file),
                scope="public",
            )
            summary2 = monitor2.run(once=True, max_pages=1, install_signal_handlers=False)
            self.assertEqual(summary2["push_events_scanned"], 0)
            self.assertEqual(summary2["total_findings"], 0)
            self.assertEqual(summary2["report_path"], "")
            self.assertEqual(mock_session_2.get.call_count, 1)
            self.assertEqual(len(list(Path(reports_dir).glob("scan_event_report_*.txt"))), 1)

    def test_inner_poll_stops_immediately_when_deadline_reached_and_saves_progress(self):
        """单轮内处理大量 PushEvent 期间触发窗口截止时，应立即停止并落盘已完成部分。"""
        with tempfile.TemporaryDirectory() as tmpdir:
            reports_dir = str(Path(tmpdir) / "scan_reports")
            cursor_file = str(Path(tmpdir) / "event_cursor.json")

            events = [
                {
                    "id": "9102",
                    "type": "PushEvent",
                    "actor": {"login": "bob"},
                    "repo": {"name": "acme/repo2"},
                    "created_at": "2026-12-24T09:01:00Z",
                    "payload": {"before": "1" * 40, "head": "2" * 40, "ref": "refs/heads/main"},
                },
                {
                    "id": "9101",
                    "type": "PushEvent",
                    "actor": {"login": "alice"},
                    "repo": {"name": "acme/repo1"},
                    "created_at": "2026-12-24T09:00:00Z",
                    "payload": {"before": "3" * 40, "head": "4" * 40, "ref": "refs/heads/main"},
                },
            ]
            compare_resp = {
                "commits": [{"sha": "4" * 40, "commit": {"message": "add"}}],
                "files": [
                    {
                        "filename": "app.py",
                        "status": "added",
                        "patch": f'@@ -0,0 +1,1 @@\n+OPENAI_API_KEY = "{SYNTHETIC_KEY_1}"',
                    }
                ],
            }

            clock = [0.0]

            def fake_get(url, *args, **kwargs):
                if "/events" in url:
                    return _make_response(
                        200,
                        json_data=events,
                        headers={"ETag": '"e1"', "X-Poll-Interval": "60", "X-RateLimit-Remaining": "4900"},
                    )
                clock[0] += 65.0
                return _make_response(
                    200,
                    json_data=compare_resp,
                    headers={"X-RateLimit-Remaining": "4899"},
                )

            mock_session = MagicMock()
            mock_session.headers = {}
            mock_session.get.side_effect = fake_get

            monitor = GitHubEventMonitor(
                client=GitHubEventsClient(token="tok", session=mock_session),
                archiver=EventArchiver(output_dir=reports_dir, cursor_file=cursor_file),
                monotonic_fn=lambda: clock[0],
                sleep_fn=lambda s: None,
            )
            summary = monitor.run(
                duration_minutes=1.0,
                max_events=0,
                max_pages=1,
                install_signal_handlers=False,
            )
            self.assertEqual(summary["push_events_scanned"], 1)
            self.assertEqual(summary["total_findings"], 1)
            self.assertEqual(summary["stop_reason"], "window_elapsed")
            self.assertTrue(Path(summary["report_path"]).exists())
            cursor = EventArchiver(output_dir=reports_dir, cursor_file=cursor_file).load_cursor("public")
            self.assertEqual(cursor.processed_event_ids, ["9101"])

    def test_window_mode_exits_immediately_on_low_quota_without_sleeping_300s(self):
        """定时窗口模式剩余配额 < 50 时不原地干等 300s，立即安全退出并保留已扫报告。"""
        with tempfile.TemporaryDirectory() as tmpdir:
            reports_dir = str(Path(tmpdir) / "scan_reports")
            cursor_file = str(Path(tmpdir) / "event_cursor.json")

            events = [
                {
                    "id": "9202",
                    "type": "PushEvent",
                    "actor": {"login": "bob"},
                    "repo": {"name": "acme/repo2"},
                    "created_at": "2026-12-24T09:01:00Z",
                    "payload": {"before": "1" * 40, "head": "2" * 40, "ref": "refs/heads/main"},
                },
                {
                    "id": "9201",
                    "type": "PushEvent",
                    "actor": {"login": "alice"},
                    "repo": {"name": "acme/repo1"},
                    "created_at": "2026-12-24T09:00:00Z",
                    "payload": {"before": "3" * 40, "head": "4" * 40, "ref": "refs/heads/main"},
                },
            ]
            compare_resp = {
                "commits": [{"sha": "4" * 40, "commit": {"message": "add"}}],
                "files": [
                    {
                        "filename": "app.py",
                        "status": "added",
                        "patch": f'@@ -0,0 +1,1 @@\n+OPENAI_API_KEY = "{SYNTHETIC_KEY_1}"',
                    }
                ],
            }

            mock_session = MagicMock()
            mock_session.headers = {}
            mock_session.get.side_effect = [
                _make_response(
                    200,
                    json_data=events,
                    headers={"ETag": '"e1"', "X-Poll-Interval": "60", "X-RateLimit-Remaining": "50"},
                ),
                # 扫完第 1 条 PushEvent 后配额降为 49 (< 50)
                _make_response(
                    200,
                    json_data=compare_resp,
                    headers={"X-RateLimit-Remaining": "49", "X-RateLimit-Reset": "1798090000"},
                ),
            ]
            sleep_calls = []

            monitor = GitHubEventMonitor(
                client=GitHubEventsClient(token="tok", session=mock_session),
                archiver=EventArchiver(output_dir=reports_dir, cursor_file=cursor_file),
                sleep_fn=lambda s: sleep_calls.append(s),
                monotonic_fn=lambda: 0.0,
            )
            summary = monitor.run(
                duration_minutes=55.0,
                max_events=0,
                max_pages=1,
                install_signal_handlers=False,
            )

            self.assertEqual(summary["stop_reason"], "rate_limited_window_exit")
            self.assertEqual(summary["total_findings"], 1)
            self.assertTrue(Path(summary["report_path"]).exists())
            # 绝不进入 300s 休眠干等
            self.assertEqual(sleep_calls, [])

    def test_auth_error_propagates_immediately(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            mock_session = MagicMock()
            mock_session.headers = {}
            mock_session.get.return_value = _make_response(status_code=401, text="Bad credentials")
            monitor = GitHubEventMonitor(
                client=GitHubEventsClient(token="bad", session=mock_session),
                archiver=EventArchiver(
                    output_dir=str(Path(tmpdir) / "scan_reports"),
                    cursor_file=str(Path(tmpdir) / "c.json"),
                ),
            )
            with self.assertRaises(GitHubAuthError):
                monitor.run(once=True, install_signal_handlers=False)


if __name__ == "__main__":
    unittest.main()
