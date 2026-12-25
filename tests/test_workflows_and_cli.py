"""GitHub Actions 工作流完整性与 CLI 参数契约校验测试。"""
import re
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

import yaml

import scan_github


WORKFLOWS_DIR = Path(".github/workflows")


class TestWorkflowsAndCLI(unittest.TestCase):
    def test_workflows_layout_and_valid_yaml(self):
        """确认冗余 auto-scan.yml 已移除，其余 3 个工作流 YAML 语法与安全规范合规。"""
        self.assertFalse((WORKFLOWS_DIR / "auto-scan.yml").exists())
        expected = {"scheduled-scan.yml", "manual-scan.yml", "event-monitor.yml"}
        actual = {p.name for p in WORKFLOWS_DIR.glob("*.yml")}
        self.assertEqual(actual, expected)

        event_wf = yaml.safe_load((WORKFLOWS_DIR / "event-monitor.yml").read_text(encoding="utf-8"))
        # PyYAML 中裸 `on:` 可能解析为布尔键 True
        on_section = event_wf.get("on", event_wf.get(True, {}))
        self.assertEqual(on_section["schedule"][0]["cron"], "17 * * * *")
        dispatch_inputs = on_section["workflow_dispatch"]["inputs"]
        self.assertEqual(dispatch_inputs["duration_minutes"]["default"], 55)
        self.assertEqual(dispatch_inputs["max_events"]["default"], 0)
        self.assertEqual(event_wf["jobs"]["event-monitor"]["timeout-minutes"], 62)
        event_wf_raw = (WORKFLOWS_DIR / "event-monitor.yml").read_text(encoding="utf-8")
        self.assertIn("--output-dir \"$OUTPUT_DIR\"", event_wf_raw)
        self.assertNotIn("archives/", event_wf_raw)

        sched_wf = yaml.safe_load((WORKFLOWS_DIR / "scheduled-scan.yml").read_text(encoding="utf-8"))
        sched_on = sched_wf.get("on", sched_wf.get(True, {}))
        self.assertEqual(sched_on["schedule"][0]["cron"], "37 */2 * * *")
        self.assertEqual(sched_on["workflow_dispatch"]["inputs"]["max_repos"]["default"], 120)
        self.assertEqual(sched_on["workflow_dispatch"]["inputs"]["discovery_mode"]["default"], "hybrid")
        self.assertEqual(sched_on["workflow_dispatch"]["inputs"]["recent_days"]["default"], 3)
        sched_raw = (WORKFLOWS_DIR / "scheduled-scan.yml").read_text(encoding="utf-8")
        self.assertIn("--discovery-mode \"$DISCOVERY_MODE\"", sched_raw)
        self.assertIn("--recent-days \"$RECENT_DAYS\"", sched_raw)
        self.assertIn("--timeout-minutes 45", sched_raw)
        self.assertNotIn("--shallow-clone", sched_raw)

        manual_raw = (WORKFLOWS_DIR / "manual-scan.yml").read_text(encoding="utf-8")
        self.assertIn("--timeout-minutes 45", manual_raw)

        for wf_path in sorted(WORKFLOWS_DIR.glob("*.yml")):
            raw = wf_path.read_text(encoding="utf-8")
            parsed = yaml.safe_load(raw)
            self.assertIsInstance(parsed, dict, f"{wf_path.name} 解析失败")
            self.assertIn("jobs", parsed, f"{wf_path.name} 缺少 jobs")

            # 禁止残留过期文案与旧 Bug
            self.assertNotIn("发现的问题总数:", raw, f"{wf_path.name} 仍含过期文案")
            self.assertNotIn("reportFiles[0]", raw, f"{wf_path.name} 仍硬编码读取最旧报告")
            self.assertNotIn("gaocaipeng", raw, f"{wf_path.name} 仍含硬编码个人信息")
            self.assertNotIn("2540225402@qq.com", raw, f"{wf_path.name} 仍含硬编码邮箱")
            self.assertIn("github-actions[bot]", raw, f"{wf_path.name} 应使用 github-actions[bot]")
            self.assertIn("set -o pipefail", raw, f"{wf_path.name} 应开启 pipefail 防止管道掩盖失败")
            self.assertIn("PYTHONUNBUFFERED: '1'", raw, f"{wf_path.name} 应开启无缓冲实时日志输出")
            self.assertIn("python -u scan_github.py", raw, f"{wf_path.name} 应以 -u 无缓冲模式运行")
            self.assertIn("--summary-json .run_summary.json", raw)
            # 全部工作流统一升级至原生 Node 24 Action 版本，消除 Node 20 弃用告警
            self.assertIn("actions/checkout@v6", raw, f"{wf_path.name} 应使用 actions/checkout@v6")
            self.assertIn("actions/setup-python@v6", raw, f"{wf_path.name} 应使用 actions/setup-python@v6")
            self.assertIn("actions/upload-artifact@v6", raw, f"{wf_path.name} 应使用 actions/upload-artifact@v6")
            self.assertNotIn("actions/checkout@v4", raw)
            self.assertNotIn("actions/setup-python@v5", raw)
            self.assertNotIn("actions/upload-artifact@v4", raw)

            # 全部工作流统一显式设置东八区时区，确保文件名与报告时间戳为 UTC+8
            wf_env = parsed.get("env") or {}
            self.assertEqual(wf_env.get("TZ"), "Asia/Shanghai", f"{wf_path.name} 应设置 TZ=Asia/Shanghai")
            self.assertEqual(
                wf_env.get("APP_TIMEZONE"),
                "Asia/Shanghai",
                f"{wf_path.name} 应设置 APP_TIMEZONE=Asia/Shanghai",
            )
            self.assertNotIn("执行时间 (UTC)", raw, f"{wf_path.name} 应统一使用 UTC+8 展示执行时间")

            # 确认已彻底禁用 Issue 创建权限与步骤（仅做扫描，不上报任何 Issue）
            permissions = parsed.get("permissions") or {}
            self.assertNotIn("issues", permissions, f"{wf_path.name} 不应启用 issues 权限")

            # 检查所有 step：不得启用 Issue 创建步骤、不得直接插值 github.event.inputs、并校验内嵌 Python 代码语法
            for job_cfg in parsed["jobs"].values():
                for step in job_cfg.get("steps", []):
                    uses = str(step.get("uses") or "")
                    self.assertNotIn(
                        "actions/github-script",
                        uses,
                        f"{wf_path.name} step '{step.get('name')}' 不应启用 Issue 创建脚本",
                    )
                    run_script = step.get("run")
                    if isinstance(run_script, str):
                        self.assertIsNone(
                            re.search(r"\$\{\{\s*github\.event\.inputs\.", run_script),
                            f"{wf_path.name} step '{step.get('name')}' 的 run 脚本直接拼接了 inputs",
                        )
                        for py_match in re.finditer(
                            r"python\s+-\s+<<\s+'PY'\n(.*?)\nPY(?:\n|$)",
                            run_script,
                            re.DOTALL,
                        ):
                            compile(py_match.group(1), f"{wf_path.name}:{step.get('name')}", "exec")

    def test_cli_validates_events_scope_arguments(self):
        rc_missing_mode = scan_github.main(["--token", "tok"])
        self.assertEqual(rc_missing_mode, 1)

        rc_missing_target = scan_github.main(
            ["--events", "--event-scope", "org", "--token", "tok"]
        )
        self.assertEqual(rc_missing_target, 1)

        rc_bad_repo = scan_github.main(
            ["--events", "--event-scope", "repo", "--event-target", "invalid_repo", "--token", "tok"]
        )
        self.assertEqual(rc_bad_repo, 1)

    def test_cli_dispatches_events_mode_cleanly(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            fake_monitor = MagicMock()
            fake_monitor.run.return_value = {"total_findings": 0}
            with patch("scan_github.GitHubEventMonitor", return_value=fake_monitor):
                rc = scan_github.main(
                    [
                        "--events",
                        "--once",
                        "--token",
                        "tok",
                        "--archive-dir",
                        tmpdir,
                        "--cursor-file",
                        str(Path(tmpdir) / "cursor.json"),
                    ]
                )
            self.assertEqual(rc, 0)
            fake_monitor.run.assert_called_once()


    def test_cli_parses_timeout_and_per_repo_guardrail_flags(self):
        parser = scan_github.build_parser()
        args = parser.parse_args(
            [
                "--auto",
                "--timeout-minutes",
                "40",
                "--max-files-per-repo",
                "150",
                "--max-repo-seconds",
                "90",
            ]
        )
        self.assertEqual(args.timeout_minutes, 40)
        self.assertEqual(args.max_files_per_repo, 150)
        self.assertEqual(args.max_repo_seconds, 90)


if __name__ == "__main__":
    unittest.main()
