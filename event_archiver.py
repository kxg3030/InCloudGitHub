"""
GitHub Events 增量游标管理与 scan_reports/scan_event_report_*.txt 统一归档报告模块
"""
import json
import os
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Set

from config import (
    EVENT_CURSOR_FILE,
    EVENT_CURSOR_MAX_FINDING_IDS,
    EVENT_CURSOR_MAX_IDS,
    OUTPUT_DIR,
    format_app_filename_ts,
    format_app_time,
    get_app_timezone_label,
    now_app_time,
    to_app_timezone,
)
from console_logger import log_warn
from event_models import EventCursorState, EventFinding, utc_now_iso
from report_generator import ReportGenerator


def _atomic_write_text(target: Path, content: str):
    """同目录临时文件 + fsync + os.replace 原子写盘，避免中断损坏文件。"""
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = target.with_name(f".{target.name}.tmp.{os.getpid()}")
    try:
        with open(tmp_path, "w", encoding="utf-8") as f:
            f.write(content)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_path, target)
    except Exception:
        if tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass
        raise


@dataclass(frozen=True)
class ArchiveWriteResult:
    """单次归档写入结果统计。"""

    written_count: int
    skipped_duplicates: int
    written_findings: List[EventFinding]
    report_path: Optional[str]


class EventArchiver:
    """
    负责：
    1. 按 scope 持久化增量游标（ETag + 有界 processed_event_ids + 有界 archived_finding_ids）到 scan_history/event_cursor.json；
    2. 将新命中的推送记录统一以分块纯文本格式写入 scan_reports/scan_event_report_YYYYMMDD_HHMMSS.txt（与全仓报告格式完全一致）；
    3. 可选写入 run_summary.json 供 GitHub Actions 精确消费。
    """

    def __init__(
        self,
        output_dir: Optional[str] = None,
        cursor_file: Optional[str] = None,
        max_cursor_ids: int = EVENT_CURSOR_MAX_IDS,
        max_finding_ids: int = EVENT_CURSOR_MAX_FINDING_IDS,
        archive_dir: Optional[str] = None,
    ):
        # 兼容旧参数名 archive_dir，优先使用显式 output_dir，默认输出至 ./scan_reports
        resolved_dir = (
            output_dir
            if output_dir is not None
            else (archive_dir if archive_dir is not None else os.getenv("OUTPUT_DIR", OUTPUT_DIR))
        )
        resolved_cursor = (
            cursor_file if cursor_file is not None else os.getenv("EVENT_CURSOR_FILE", EVENT_CURSOR_FILE)
        )

        self.output_dir = Path(resolved_dir)
        self.cursor_file = Path(resolved_cursor)
        self.max_cursor_ids = max(100, int(max_cursor_ids))
        self.max_finding_ids = max(500, int(max_finding_ids))

        self.output_dir.mkdir(parents=True, exist_ok=True)
        self.cursor_file.parent.mkdir(parents=True, exist_ok=True)

    # ===== 游标读写 =====

    def _load_cursor_store(self) -> Dict:
        if self.cursor_file.exists():
            try:
                with open(self.cursor_file, "r", encoding="utf-8") as f:
                    data = json.load(f)
                if isinstance(data, dict) and isinstance(data.get("scopes"), dict):
                    return data
            except Exception as exc:
                log_warn(f"加载事件游标失败 ({exc})，将初始化空游标")
        return {"version": 1, "scopes": {}, "updated_at": None}

    def load_cursor(self, scope_key: str) -> EventCursorState:
        store = self._load_cursor_store()
        raw_scope = store["scopes"].get(scope_key)
        return EventCursorState.from_dict(scope_key, raw_scope)

    def save_cursor(self, cursor: EventCursorState):
        if len(cursor.processed_event_ids) > self.max_cursor_ids:
            cursor.processed_event_ids = cursor.processed_event_ids[-self.max_cursor_ids:]
        if len(cursor.archived_finding_ids) > self.max_finding_ids:
            cursor.archived_finding_ids = cursor.archived_finding_ids[-self.max_finding_ids:]

        store = self._load_cursor_store()
        store["version"] = 1
        store["scopes"][cursor.scope_key] = cursor.to_dict()
        store["updated_at"] = utc_now_iso()
        _atomic_write_text(
            self.cursor_file,
            json.dumps(store, indent=2, ensure_ascii=False) + "\n",
        )

    # ===== 报告路径与写入 =====

    def build_event_report_path(self, report_time: Optional[datetime] = None) -> Path:
        ts = format_app_filename_ts(report_time)
        return self.output_dir / f"scan_event_report_{ts}.txt"

    def deduplicate_against_cursor(
        self,
        findings: Iterable[EventFinding],
        cursor: EventCursorState,
    ) -> tuple:
        """基于游标内已归档的 finding_id 集合做幂等去重，返回 (new_findings, skipped_count)。"""
        known_ids: Set[str] = set(cursor.archived_finding_ids)
        new_findings: List[EventFinding] = []
        skipped = 0

        for item in findings:
            if item.finding_id in known_ids:
                skipped += 1
                continue
            known_ids.add(item.finding_id)
            cursor.archived_finding_ids.append(item.finding_id)
            new_findings.append(item)

        return new_findings, skipped

    def write_event_report(
        self,
        findings: List[EventFinding],
        scope_key: str,
        scan_start_time: datetime,
        report_path: Optional[Path] = None,
    ) -> Path:
        """
        以与 scan_reports/scan_resp_report_*.txt 完全一致的分块纯文本格式写出 Events 扫描报告。
        """
        report_time = now_app_time()
        start_time = to_app_timezone(scan_start_time)
        target_path = report_path if report_path is not None else self.build_event_report_path(report_time)

        duration = max(0.0, (report_time - start_time).total_seconds())
        duration_str = (
            f"{int(duration // 60)}分{int(duration % 60)}秒"
            if duration >= 60
            else f"{int(duration)}秒"
        )
        repos_count = len({item.repo_url for item in findings}) if findings else 0
        tz_label = get_app_timezone_label()

        lines: List[str] = [
            "InCloudGitHub 扫描报告",
            f"扫描时间: {format_app_time(start_time)} - {format_app_time(report_time)} ({tz_label}, 耗时 {duration_str})",
            f"扫描类型: events:{scope_key}",
            f"命中数: {len(findings)} | 涉及仓库: {repos_count}",
            "",
        ]

        if not findings:
            lines.append("未发现匹配项。")
        else:
            lines.append("-" * 80)
            for idx, item in enumerate(findings, 1):
                lines.extend(
                    ReportGenerator.format_finding_block(
                        index=idx,
                        scan_time=format_app_time(item.event_created_at),
                        repo_url=item.repo_url,
                        file_path=item.file_path,
                        line_number=item.line_number,
                        pattern=item.pattern,
                        snippet=item.line_content or item.secret,
                        fallback_rule=item.secret_type,
                        highlight_token=item.secret,
                    )
                )

        _atomic_write_text(target_path, "\n".join(lines).rstrip() + "\n")
        return target_path

    def archive_findings(
        self,
        findings: Iterable[EventFinding],
        cursor: EventCursorState,
        accumulated_findings: List[EventFinding],
        scan_start_time: datetime,
        report_path: Optional[Path] = None,
    ) -> ArchiveWriteResult:
        """
        幂等去重并原子更新本次运行的 scan_event_report_*.txt。
        仅当本次存在新命中时创建/刷新报告文件，避免 0 命中产生大量空文件。
        """
        new_findings, skipped = self.deduplicate_against_cursor(findings, cursor)
        if not new_findings:
            return ArchiveWriteResult(
                written_count=0,
                skipped_duplicates=skipped,
                written_findings=[],
                report_path=str(report_path) if report_path else None,
            )

        accumulated_findings.extend(new_findings)
        actual_path = self.write_event_report(
            findings=accumulated_findings,
            scope_key=cursor.scope_key,
            scan_start_time=scan_start_time,
            report_path=report_path,
        )
        return ArchiveWriteResult(
            written_count=len(new_findings),
            skipped_duplicates=skipped,
            written_findings=new_findings,
            report_path=str(actual_path),
        )

    @staticmethod
    def write_run_summary(summary: Dict, summary_path: str) -> str:
        target = Path(summary_path)
        _atomic_write_text(target, json.dumps(summary, indent=2, ensure_ascii=False) + "\n")
        return str(target)
