"""EventArchiver 与 GitHubEventMonitor 端到端集成测试（幂等归档、跨日分片、断点续采、持续轮询）。"""
import json
import re
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock

from event_archiver import EventArchiver
from event_models import EventFinding, ZERO_SHA, compute_finding_id
from event_monitor import GitHubEventMonitor
from github_events import GitHubAuthError, GitHubEventsClient


SYNTHETIC_KEY_1 = "sk-proj-AbCdEf0123456789_GhIjKlMnOpQrStUvWxYz01234567"
SYNTHETIC_KEY_2 = "AIzaSyAbCdEf0123456789_GhIjKlMnOpQrStUv"
UNICODE_ICON_RE = re.compile(r"[\u2500-\u257F\u2600-\u27BF\U0001F300-\U0001FAFF]")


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

    def test_idempotent_daily_sharding_and_summary_rebuild(self):
        """跨 UTC 午夜按日分片归档、重跑幂等不重复、每日纯文本汇总与 scan_reports 格式统一且不脱敏。"""
        with tempfile.TemporaryDirectory() as tmpdir:
            archiver = EventArchiver(
                archive_dir=str(Path(tmpdir) / "archives"),
                cursor_file=str(Path(tmpdir) / "cursor.json"),
            )
            f1 = self._sample_finding("e1", "2026-12-23T23:59:50Z", SYNTHETIC_KEY_1, 10)
            f2 = self._sample_finding("e2", "2026-12-24T00:00:10Z", SYNTHETIC_KEY_2, 20)

            res1 = archiver.archive_findings([f1, f2])
            self.assertEqual(res1.written_count, 2)
            self.assertEqual(res1.skipped_duplicates, 0)
            self.assertEqual(res1.touched_dates, ["2026-12-23", "2026-12-24"])

            # 重跑相同记录，应 100% 幂等去重
            res2 = archiver.archive_findings([f1, f2])
            self.assertEqual(res2.written_count, 0)
            self.assertEqual(res2.skipped_duplicates, 2)

            day1_jsonl = (Path(tmpdir) / "archives/events/2026-12-23.jsonl").read_text(encoding="utf-8").splitlines()
            day2_jsonl = (Path(tmpdir) / "archives/events/2026-12-24.jsonl").read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(day1_jsonl), 1)
            self.assertEqual(len(day2_jsonl), 1)
            self.assertEqual(json.loads(day1_jsonl[0])["secret"], SYNTHETIC_KEY_1)

            day1_txt = (Path(tmpdir) / "archives/summaries/2026-12-23.txt").read_text(encoding="utf-8")
            self.assertIsNone(UNICODE_ICON_RE.search(day1_txt))
            self.assertIn("[1]", day1_txt)
            self.assertIn("时间: 2026-12-23T23:59:50Z", day1_txt)
            self.assertIn("仓库地址: https://github.com/acme/demo", day1_txt)
            self.assertIn("文件路径: app.py:10", day1_txt)
            self.assertIn("匹配规则: OpenAI Project API Key (sk-proj-...)", day1_txt)
            self.assertIn(f'代码片段: OPENAI_API_KEY = "{SYNTHETIC_KEY_1}"', day1_txt)
            self.assertIn("命中数: 1", day1_txt)

    def test_cursor_bounds_processed_ids_and_isolates_scopes(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            archiver = EventArchiver(
                archive_dir=str(Path(tmpdir) / "archives"),
                cursor_file=str(Path(tmpdir) / "cursor.json"),
                max_cursor_ids=100,
            )
            c_pub = archiver.load_cursor("public")
            c_pub.etag = '"etag-pub"'
            c_pub.processed_event_ids = [str(i) for i in range(150)]
            archiver.save_cursor(c_pub)

            c_org = archiver.load_cursor("org:acme")
            c_org.etag = '"etag-org"'
            archiver.save_cursor(c_org)

            reloaded_pub = archiver.load_cursor("public")
            reloaded_org = archiver.load_cursor("org:acme")
            self.assertEqual(len(reloaded_pub.processed_event_ids), 100)
            self.assertEqual(reloaded_pub.processed_event_ids[0], "50")
            self.assertEqual(reloaded_org.etag, '"etag-org"')


class TestGitHubEventMonitorEndToEnd(unittest.TestCase):
    def test_window_polling_archives_findings_sends_etag_and_dedups_on_restart(self):
        """端到端：两轮窗口采集（第 1 轮命中归档，第 2 轮 ETag 304 退出）+ 重启后游标断点续采。"""
        with tempfile.TemporaryDirectory() as tmpdir:
            archive_dir = str(Path(tmpdir) / "archives")
            cursor_file = str(Path(tmpdir) / "event_cursor.json")
            summary_json = str(Path(tmpdir) / "run_summary.json")

            mock_session = MagicMock()
            mock_session.headers = {}

            # 第 1 轮：page 1 返回 1 条有效 PushEvent + 1 条删分支 + 1 条 WatchEvent；
            # 接着 compare API 返回含敏感密钥的 diff；然后 page 2 返回空列表（因为 page 1 有事件且未遇旧游标）；
            # Wait：事件条数=3 < per_page，客户端仍会按 max_pages 查，除非我们传 max_pages=1。
            # 这里用 max_pages=1 模拟精准单页多轮轮询，并在第 2 轮返回 304。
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
                # 第 1 轮 fetch_events_page
                _make_response(
                    200,
                    json_data=events_page_1,
                    headers={"ETag": '"etag-r1"', "X-Poll-Interval": "60", "X-RateLimit-Remaining": "4950"},
                ),
                # 第 1 轮 compare API (针对 event 9001)
                _make_response(
                    200,
                    json_data=compare_resp,
                    headers={"X-RateLimit-Remaining": "4949"},
                ),
                # 第 2 轮 fetch_events_page -> 304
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

            archiver = EventArchiver(archive_dir=archive_dir, cursor_file=cursor_file)
            client = GitHubEventsClient(token="tok", session=mock_session)
            monitor = GitHubEventMonitor(
                client=client,
                archiver=archiver,
                scope="public",
                poll_interval_seconds=60,
                sleep_fn=fake_sleep,
                monotonic_fn=fake_monotonic,
            )

            # 窗口设为 1.5 分钟（90 秒）：第 1 轮在 t=0s 执行并 sleep 60s -> t=60s 第 2 轮 304 -> 剩余 30s < 60s 安全结束
            summary = monitor.run(
                duration_minutes=1.5,
                max_pages=1,
                summary_json_path=summary_json,
                install_signal_handlers=False,
            )

            self.assertEqual(summary["polls_completed"], 2)
            self.assertEqual(summary["push_events_scanned"], 1)
            self.assertEqual(summary["push_events_skipped"], 1)
            self.assertEqual(summary["total_findings"], 1)
            self.assertEqual(summary["high_count"], 1)
            self.assertEqual(summary["medium_count"], 0)
            self.assertTrue(summary["has_findings"])
            self.assertEqual(summary["stop_reason"], "window_elapsed")

            # 验证第 2 轮携带了 If-None-Match
            third_call_kwargs = mock_session.get.call_args_list[2][1]
            self.assertEqual(third_call_kwargs["headers"]["If-None-Match"], '"etag-r1"')

            # 验证落盘文件均存在且原文未脱敏
            jsonl_path = Path(archive_dir) / "events/2026-12-24.jsonl"
            txt_path = Path(archive_dir) / "summaries/2026-12-24.txt"
            self.assertTrue(jsonl_path.exists())
            self.assertTrue(txt_path.exists())
            self.assertIn(SYNTHETIC_KEY_1, jsonl_path.read_text(encoding="utf-8"))
            self.assertIn(SYNTHETIC_KEY_1, txt_path.read_text(encoding="utf-8"))
            self.assertEqual(json.loads(Path(summary_json).read_text(encoding="utf-8"))["total_findings"], 1)

            # 重启一个新 monitor，再次收到相同事件 9001/9002，不应重复调用 compare API
            mock_session_2 = MagicMock()
            mock_session_2.headers = {}
            mock_session_2.get.return_value = _make_response(
                200,
                json_data=events_page_1,
                headers={"ETag": '"etag-r2"', "X-Poll-Interval": "60", "X-RateLimit-Remaining": "4948"},
            )
            monitor2 = GitHubEventMonitor(
                client=GitHubEventsClient(token="tok", session=mock_session_2),
                archiver=EventArchiver(archive_dir=archive_dir, cursor_file=cursor_file),
                scope="public",
            )
            summary2 = monitor2.run(once=True, max_pages=1, install_signal_handlers=False)
            self.assertEqual(summary2["push_events_scanned"], 0)
            self.assertEqual(summary2["total_findings"], 0)
            # 仅调用了 1 次 /events，没有重调 compare API
            self.assertEqual(mock_session_2.get.call_count, 1)

    def test_auth_error_propagates_immediately(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            mock_session = MagicMock()
            mock_session.headers = {}
            mock_session.get.return_value = _make_response(status_code=401, text="Bad credentials")
            monitor = GitHubEventMonitor(
                client=GitHubEventsClient(token="bad", session=mock_session),
                archiver=EventArchiver(
                    archive_dir=str(Path(tmpdir) / "a"),
                    cursor_file=str(Path(tmpdir) / "c.json"),
                ),
            )
            with self.assertRaises(GitHubAuthError):
                monitor.run(once=True, install_signal_handlers=False)


if __name__ == "__main__":
    unittest.main()
