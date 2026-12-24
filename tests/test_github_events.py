"""GitHub Events API 客户端与 Unified Diff 解析单元测试。"""
import unittest
from unittest.mock import MagicMock

from event_models import ZERO_SHA, parse_push_event
from github_events import (
    GitHubAuthError,
    GitHubEventsClient,
    parse_unified_diff_added_lines,
)
from secret_detector import SecretDetector


SYNTHETIC_KEY = "sk-proj-Q7mK9pR2vX8nL4wZ_tB6yC3fH5jD1sA0eG2uN8rM4kP9vW7"


def _make_response(status_code=200, json_data=None, headers=None, text=""):
    resp = MagicMock()
    resp.status_code = status_code
    resp.headers = headers or {}
    resp.text = text
    resp.json.return_value = json_data
    return resp


class TestUnifiedDiffParser(unittest.TestCase):
    def test_parses_multiple_hunks_with_exact_target_line_numbers(self):
        patch_text = "\n".join([
            "@@ -10,4 +10,5 @@ def connect():",
            " import os",
            "-OLD_KEY = 'none'",
            f'+OPENAI_API_KEY = "{SYNTHETIC_KEY}"',
            " client = None",
            "\\ No newline at end of file",
            "@@ -50,2 +51,3 @@ def helper():",
            " pass",
            "+EXTRA_LINE = 1",
        ])
        added = parse_unified_diff_added_lines(
            patch=patch_text,
            file_path="app/client.py",
            commit_sha="deadbeef1234",
        )
        self.assertEqual(len(added), 2)
        self.assertEqual(added[0].line_number, 11)
        self.assertIn(SYNTHETIC_KEY, added[0].content)
        self.assertEqual(added[1].line_number, 52)
        self.assertEqual(added[1].content, "EXTRA_LINE = 1")


class TestPushEventParsing(unittest.TestCase):
    def test_parses_new_github_push_event_without_commits_array(self):
        """适配 GitHub 2025-10 起移除 payload.commits 的新 PushEvent 格式。"""
        raw = {
            "id": "55001122",
            "type": "PushEvent",
            "actor": {"login": "alice"},
            "repo": {"name": "acme/bot"},
            "created_at": "2026-12-24T01:23:45Z",
            "payload": {
                "ref": "refs/heads/main",
                "before": "1111111111111111111111111111111111111111",
                "head": "2222222222222222222222222222222222222222",
            },
        }
        parsed = parse_push_event(raw)
        self.assertIsNotNone(parsed)
        self.assertEqual(parsed.event_id, "55001122")
        self.assertEqual(parsed.repo_name, "acme/bot")
        self.assertEqual(parsed.event_date_utc, "2026-12-24")
        self.assertFalse(parsed.is_branch_deletion)
        self.assertFalse(parsed.is_new_branch_push)

    def test_ignores_non_push_events_and_malformed_payloads(self):
        self.assertIsNone(parse_push_event({"id": "1", "type": "WatchEvent"}))
        self.assertIsNone(parse_push_event({"id": "2", "type": "PushEvent", "repo": {}}))
        self.assertIsNone(parse_push_event("invalid"))


class TestGitHubEventsClient(unittest.TestCase):
    def setUp(self):
        self.detector = SecretDetector()

    def test_fetch_events_page_304_not_modified_and_timeout_passed(self):
        mock_session = MagicMock()
        mock_session.headers = {}
        mock_session.get.return_value = _make_response(
            status_code=304,
            headers={
                "ETag": '"etag-v1"',
                "X-Poll-Interval": "60",
                "X-RateLimit-Remaining": "4999",
            },
        )
        client = GitHubEventsClient(token="dummy", session=mock_session)
        result = client.fetch_events_page(scope="public", etag='"etag-v1"', page=1)

        self.assertTrue(result.not_modified)
        self.assertEqual(result.etag, '"etag-v1"')
        self.assertEqual(result.poll_interval, 60)
        _, kwargs = mock_session.get.call_args
        self.assertEqual(kwargs["headers"]["If-None-Match"], '"etag-v1"')
        self.assertIsInstance(kwargs["timeout"], tuple)

    def test_fetch_events_page_401_raises_auth_error(self):
        mock_session = MagicMock()
        mock_session.headers = {}
        mock_session.get.return_value = _make_response(status_code=401, text="Bad credentials")
        client = GitHubEventsClient(token="bad", session=mock_session)
        with self.assertRaises(GitHubAuthError):
            client.fetch_events_page(scope="public")

    def test_fetch_events_page_429_reports_rate_limited(self):
        mock_session = MagicMock()
        mock_session.headers = {}
        mock_session.get.return_value = _make_response(
            status_code=429,
            headers={"Retry-After": "90", "X-RateLimit-Remaining": "0"},
            text="secondary rate limit",
        )
        client = GitHubEventsClient(token="tok", session=mock_session)
        res = client.fetch_events_page(scope="org", target="my-org")
        self.assertTrue(res.rate_limited)
        self.assertEqual(res.retry_after, 90)

    def test_fetch_push_changes_skips_branch_deletion_without_http(self):
        mock_session = MagicMock()
        mock_session.headers = {}
        client = GitHubEventsClient(token="tok", session=mock_session)
        event = parse_push_event(
            {
                "id": "10",
                "type": "PushEvent",
                "repo": {"name": "acme/demo"},
                "payload": {"before": "a" * 40, "head": ZERO_SHA, "ref": "refs/heads/old"},
            }
        )
        lines, status = client.fetch_push_changes(event, self.detector.should_scan_file)
        self.assertEqual(lines, [])
        self.assertEqual(status, "skipped_delete")
        mock_session.get.assert_not_called()

    def test_fetch_push_changes_falls_back_from_compare_404_to_single_commit(self):
        """Force Push 导致 compare 404 时，自动降级调用 commits/{head} 获取 diff。"""
        mock_session = MagicMock()
        mock_session.headers = {}
        mock_session.get.side_effect = [
            _make_response(status_code=404, headers={"X-RateLimit-Remaining": "4900"}),
            _make_response(
                status_code=200,
                headers={"X-RateLimit-Remaining": "4899"},
                json_data={
                    "sha": "b" * 40,
                    "commit": {"message": "add api config"},
                    "files": [
                        {
                            "filename": "node_modules/ignore.js",
                            "status": "added",
                            "patch": f"@@ -0,0 +1,1 @@\n+const k = '{SYNTHETIC_KEY}'",
                        },
                        {
                            "filename": "removed.py",
                            "status": "removed",
                            "patch": f"@@ -1,1 +0,0 @@\n-k = '{SYNTHETIC_KEY}'",
                        },
                        {
                            "filename": "app/config.py",
                            "status": "modified",
                            "patch": f'@@ -5,1 +5,2 @@\n x = 1\n+OPENAI_API_KEY = "{SYNTHETIC_KEY}"',
                        },
                    ],
                },
            ),
        ]
        client = GitHubEventsClient(token="tok", session=mock_session)
        event = parse_push_event(
            {
                "id": "11",
                "type": "PushEvent",
                "repo": {"name": "acme/demo"},
                "payload": {"before": "a" * 40, "head": "b" * 40, "ref": "refs/heads/main"},
            }
        )
        lines, status = client.fetch_push_changes(event, self.detector.should_scan_file)
        self.assertEqual(status, "commit")
        diff_lines = [ln for ln in lines if ln.source == "diff"]
        self.assertEqual(len(diff_lines), 1)
        self.assertEqual(diff_lines[0].file_path, "app/config.py")
        self.assertEqual(diff_lines[0].line_number, 6)

    def test_fetch_push_changes_uses_single_commit_for_new_branch_push(self):
        """新分支首次推送（before 全零）直接调用 commits/{head}。"""
        mock_session = MagicMock()
        mock_session.headers = {}
        mock_session.get.return_value = _make_response(
            status_code=200,
            headers={"X-RateLimit-Remaining": "4880"},
            json_data={
                "sha": "c" * 40,
                "commit": {"message": "init"},
                "files": [
                    {
                        "filename": "bot.py",
                        "status": "added",
                        "patch": f'@@ -0,0 +1,1 @@\n+API = "{SYNTHETIC_KEY}"',
                    }
                ],
            },
        )
        client = GitHubEventsClient(token="tok", session=mock_session)
        event = parse_push_event(
            {
                "id": "12",
                "type": "PushEvent",
                "repo": {"name": "acme/new"},
                "payload": {"before": ZERO_SHA, "head": "c" * 40, "ref": "refs/heads/feat"},
            }
        )
        lines, status = client.fetch_push_changes(event, self.detector.should_scan_file)
        self.assertEqual(status, "commit")
        self.assertEqual(mock_session.get.call_count, 1)
        self.assertIn("/commits/", mock_session.get.call_args[0][0])
        self.assertTrue(any(SYNTHETIC_KEY in ln.content for ln in lines))


if __name__ == "__main__":
    unittest.main()
