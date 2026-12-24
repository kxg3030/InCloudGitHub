"""本地实时 Web 看板、SSE 流、报告解析器与 LiveStatusTracker 回归测试。"""
import json
import tempfile
import unittest
from pathlib import Path

import requests

from live_status import LiveStatusTracker, read_live_status
from web_dashboard import (
    classify_vendor,
    mask_snippet_text,
    parse_report_file,
    start_dashboard_in_background,
    stop_dashboard_server,
)


SYNTHETIC_KEY = "sk-proj-Q7mK9pR2vX8nL4wZ_tB6yC3fH5jD1sA0eG2uN8rM4kP9vW7"
SYNTHETIC_ANT = "sk-ant-api03-Q7mK9pR2vX8nL4wZ_tB6yC3fH5jD1sA0eG2uN8rM4kP"


class TestLiveStatusAndDashboard(unittest.TestCase):
    def test_live_status_tracker_writes_masked_progress_atomically(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            status_path = Path(tmpdir) / "live_status.json"
            tracker = LiveStatusTracker(status_file=str(status_path))
            tracker.start(mode="auto:hybrid", stage="搜索仓库", total_units=10)
            tracker.update(
                stage="扫描仓库中",
                current_target="acme/ai-app",
                completed_units=4,
                total_units=10,
                rate_limit_remaining=4321,
            )
            tracker.record_hits(
                [
                    {
                        "repo_url": "https://github.com/acme/ai-app",
                        "repo_name": "acme/ai-app",
                        "file_path": ".env",
                        "line_number": 3,
                        "rule": "OpenAI Project API Key (sk-proj-...)",
                        "confidence": "high",
                        "secret": SYNTHETIC_KEY,
                        "line_content": f'OPENAI_API_KEY="{SYNTHETIC_KEY}"',
                        "base_url": "https://relay.acme-ai.net/v1",
                    }
                ],
                source="resp",
            )
            tracker.finish(stop_reason="completed", report_path="scan_reports/scan_resp_report_20261224_150000.txt")

            raw_text = status_path.read_text(encoding="utf-8")
            # 实时状态文件绝不落盘明文密钥
            self.assertNotIn(SYNTHETIC_KEY, raw_text)
            data = read_live_status(str(status_path))
            self.assertEqual(data["state"], "completed")
            self.assertEqual(data["progress_percent"], 100.0)
            self.assertEqual(data["hits_count"], 1)
            self.assertEqual(data["high_count"], 1)
            self.assertEqual(data["rate_limit_remaining"], 4321)
            self.assertEqual(data["recent_hits"][0]["base_url"], "https://relay.acme-ai.net/v1")
            self.assertIn("sk-p", data["recent_hits"][0]["snippet"])

    def test_parse_report_file_and_mask_snippet(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            rpt = Path(tmpdir) / "scan_resp_report_20261224_150000.txt"
            rpt.write_text(
                "\n".join([
                    "InCloudGitHub 扫描报告",
                    "扫描时间: 2026-12-24 15:00:00 - 2026-12-24 15:01:00 (耗时 60秒)",
                    "扫描类型: 自动双源扫描（最新活跃仓库 + Code Search）",
                    "命中数: 1 | 涉及仓库: 1",
                    "",
                    "-" * 80,
                    "[1]",
                    "时间: 2026-12-24 15:00:20",
                    "仓库地址: https://github.com/acme/demo",
                    "文件路径: config/.env:8",
                    "匹配规则: OpenAI Project API Key (sk-proj-...)",
                    "关联地址: https://gateway.acme.dev/v1",
                    f'代码片段: OPENAI_API_KEY = "{SYNTHETIC_KEY}"',
                    "",
                ]),
                encoding="utf-8",
            )
            meta, items = parse_report_file(rpt, reveal=False)
            self.assertEqual(meta["source"], "resp")
            self.assertEqual(meta["hits_count"], 1)
            self.assertEqual(len(items), 1)
            self.assertEqual(items[0]["vendor"], "OpenAI")
            self.assertEqual(items[0]["line_number"], 8)
            self.assertEqual(items[0]["base_url"], "https://gateway.acme.dev/v1")
            self.assertNotIn(SYNTHETIC_KEY, items[0]["snippet"])
            self.assertIn("sk-p", items[0]["snippet"])
            self.assertEqual(classify_vendor("Anthropic Claude API Key (sk-ant-...)"), "Anthropic")
            self.assertNotIn(SYNTHETIC_ANT, mask_snippet_text(f'key="{SYNTHETIC_ANT}"'))

    def test_dashboard_http_endpoints_security_masking_and_sse(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            reports_dir = Path(tmpdir) / "scan_reports"
            history_dir = Path(tmpdir) / "scan_history"
            reports_dir.mkdir()
            history_dir.mkdir()
            live_file = history_dir / "live_status.json"

            # 写入全仓报告与 Events 报告样本
            (reports_dir / "scan_resp_report_20261224_150000.txt").write_text(
                "\n".join([
                    "InCloudGitHub 扫描报告",
                    "命中数: 1 | 涉及仓库: 1",
                    "-" * 40,
                    "[1]",
                    "时间: 2026-12-24 15:00:01",
                    "仓库地址: https://github.com/acme/resp-app",
                    "文件路径: .env:2",
                    "匹配规则: OpenAI Project API Key (sk-proj-...)",
                    f'代码片段: OPENAI_API_KEY="{SYNTHETIC_KEY}"',
                ]),
                encoding="utf-8",
            )
            (reports_dir / "scan_event_report_20261224_150500.txt").write_text(
                "\n".join([
                    "InCloudGitHub 扫描报告",
                    "命中数: 1 | 涉及仓库: 1",
                    "-" * 40,
                    "[1]",
                    "时间: 2026-12-24 15:05:01",
                    "仓库地址: https://github.com/acme/event-app",
                    "文件路径: app.py:12",
                    "匹配规则: Anthropic Claude API Key (sk-ant-...)",
                    f'代码片段: ANTHROPIC_API_KEY="{SYNTHETIC_ANT}"',
                ]),
                encoding="utf-8",
            )
            (history_dir / "scanned_repos.json").write_text(
                json.dumps({"total_scanned": 42, "repos": {"acme/resp-app": {"findings_count": 1}}}),
                encoding="utf-8",
            )

            tracker = LiveStatusTracker(status_file=str(live_file))
            tracker.start(mode="auto:hybrid", stage="扫描中", total_units=5)
            tracker.update(completed_units=2, total_units=5, current_target="acme/resp-app", rate_limit_remaining=4800)

            server, _thread, url = start_dashboard_in_background(
                host="127.0.0.1",
                port=0,
                reports_dir=str(reports_dir),
                history_dir=str(history_dir),
                live_status_file=str(live_file),
                dashboard_token="secret-dash-token",
            )
            try:
                # 1. HTML 首页与安全头
                r_html = requests.get(f"{url}/", timeout=5)
                self.assertEqual(r_html.status_code, 200)
                self.assertIn("InCloudGitHub 实时扫描看板", r_html.text)
                self.assertEqual(r_html.headers.get("X-Frame-Options"), "DENY")
                self.assertEqual(r_html.headers.get("X-Content-Type-Options"), "nosniff")

                # 2. /api/status 实时进度
                r_status = requests.get(f"{url}/api/status", timeout=5)
                self.assertEqual(r_status.status_code, 200)
                st = r_status.json()
                self.assertEqual(st["live"]["state"], "running")
                self.assertEqual(st["live"]["progress_percent"], 40.0)
                self.assertEqual(st["history"]["total_scanned_repos"], 42)
                self.assertEqual(st["reports_summary"]["total"], 2)

                # 3. /api/reports
                r_rep = requests.get(f"{url}/api/reports", timeout=5)
                self.assertEqual(r_rep.status_code, 200)
                self.assertEqual(len(r_rep.json()["reports"]), 2)

                # 4. /api/findings 默认脱敏 + 过滤
                r_find = requests.get(f"{url}/api/findings", timeout=5)
                self.assertEqual(r_find.status_code, 200)
                fd = r_find.json()
                self.assertEqual(fd["total"], 2)
                self.assertEqual(fd["source_counts"]["resp"], 1)
                self.assertEqual(fd["source_counts"]["event"], 1)
                self.assertNotIn(SYNTHETIC_KEY, r_find.text)
                self.assertNotIn(SYNTHETIC_ANT, r_find.text)

                r_evt = requests.get(f"{url}/api/findings?source=event&vendor=Anthropic", timeout=5)
                self.assertEqual(r_evt.json()["total"], 1)

                # 5. reveal=1 鉴权闸门
                self.assertEqual(requests.get(f"{url}/api/findings?reveal=1", timeout=5).status_code, 401)
                self.assertEqual(
                    requests.get(
                        f"{url}/api/findings?reveal=1",
                        headers={"X-API-Token": "wrong"},
                        timeout=5,
                    ).status_code,
                    401,
                )
                r_ok = requests.get(
                    f"{url}/api/findings?reveal=1",
                    headers={"X-API-Token": "secret-dash-token"},
                    timeout=5,
                )
                self.assertEqual(r_ok.status_code, 200)
                self.assertIn(SYNTHETIC_KEY, r_ok.text)

                # 6. /api/stream SSE 推送
                with requests.get(f"{url}/api/stream", stream=True, timeout=5) as r_sse:
                    self.assertEqual(r_sse.status_code, 200)
                    self.assertIn("text/event-stream", r_sse.headers.get("Content-Type", ""))
                    lines = []
                    for raw_line in r_sse.iter_lines(chunk_size=1, decode_unicode=True):
                        lines.append(raw_line)
                        if raw_line.startswith("data: "):
                            break
                    self.assertTrue(any(ln == "event: status" for ln in lines))
                    data_line = next(ln for ln in lines if ln.startswith("data: "))
                    sse_payload = json.loads(data_line[len("data: "):])
                    self.assertEqual(sse_payload["live"]["current_target"], "acme/resp-app")
            finally:
                stop_dashboard_server(server)


if __name__ == "__main__":
    unittest.main()
