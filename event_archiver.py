"""
GitHub Events 增量游标管理、按日 JSONL 幂等归档与每日 Markdown 汇总模块
"""
import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Set

from config import ARCHIVE_DIR, EVENT_CURSOR_FILE, EVENT_CURSOR_MAX_IDS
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


def _escape_md_cell(value: str) -> str:
    return value.replace("|", "\\|").replace("\r", " ").replace("\n", " ")


@dataclass(frozen=True)
class ArchiveWriteResult:
    """单次归档写入结果统计。"""

    written_count: int
    skipped_duplicates: int
    written_findings: List[EventFinding]
    touched_dates: List[str]
    archive_files: List[str]
    summary_files: List[str]


class EventArchiver:
    """
    负责：
    1. 按 scope 持久化增量游标（ETag + 有界 processed_event_ids）到 event_cursor.json；
    2. 按 UTC 事件日期幂等归档命中记录到 archives/events/YYYY-MM-DD.jsonl；
    3. 基于当日完整 JSONL 重建同源一致的每日汇总 archives/summaries/YYYY-MM-DD.md；
    4. 可选写入 run_summary.json 供 GitHub Actions 精确消费。
    """

    def __init__(
        self,
        archive_dir: Optional[str] = None,
        cursor_file: Optional[str] = None,
        max_cursor_ids: int = EVENT_CURSOR_MAX_IDS,
    ):
        resolved_archive = archive_dir if archive_dir is not None else os.getenv("ARCHIVE_DIR", ARCHIVE_DIR)
        resolved_cursor = cursor_file if cursor_file is not None else os.getenv("EVENT_CURSOR_FILE", EVENT_CURSOR_FILE)

        self.archive_dir = Path(resolved_archive)
        self.events_dir = self.archive_dir / "events"
        self.summaries_dir = self.archive_dir / "summaries"
        self.cursor_file = Path(resolved_cursor)
        self.max_cursor_ids = max(100, int(max_cursor_ids))

        self.events_dir.mkdir(parents=True, exist_ok=True)
        self.summaries_dir.mkdir(parents=True, exist_ok=True)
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
                print(f"⚠️  加载事件游标失败 ({exc})，将初始化空游标")
        return {"version": 1, "scopes": {}, "updated_at": None}

    def load_cursor(self, scope_key: str) -> EventCursorState:
        store = self._load_cursor_store()
        raw_scope = store["scopes"].get(scope_key)
        return EventCursorState.from_dict(scope_key, raw_scope)

    def save_cursor(self, cursor: EventCursorState):
        # 严格截断为有界滑动窗口，避免 JSON 无界增长
        if len(cursor.processed_event_ids) > self.max_cursor_ids:
            cursor.processed_event_ids = cursor.processed_event_ids[-self.max_cursor_ids:]

        store = self._load_cursor_store()
        store["version"] = 1
        store["scopes"][cursor.scope_key] = cursor.to_dict()
        store["updated_at"] = utc_now_iso()
        _atomic_write_text(
            self.cursor_file,
            json.dumps(store, indent=2, ensure_ascii=False) + "\n",
        )

    # ===== 按日 JSONL 归档 =====

    def get_event_archive_path(self, date_str: str) -> Path:
        return self.events_dir / f"{date_str}.jsonl"

    def get_summary_path(self, date_str: str) -> Path:
        return self.summaries_dir / f"{date_str}.md"

    def load_daily_findings(self, date_str: str) -> List[EventFinding]:
        archive_path = self.get_event_archive_path(date_str)
        if not archive_path.exists():
            return []

        records: List[EventFinding] = []
        with open(archive_path, "r", encoding="utf-8") as f:
            for line_no, raw_line in enumerate(f, 1):
                stripped = raw_line.strip()
                if not stripped:
                    continue
                try:
                    data = json.loads(stripped)
                    records.append(EventFinding.from_dict(data))
                except Exception as exc:
                    print(f"⚠️  跳过损坏的归档行 {archive_path}:{line_no}: {exc}")
        return records

    def archive_findings(self, findings: Iterable[EventFinding]) -> ArchiveWriteResult:
        """按事件 UTC 日期分组，基于 finding_id 幂等追加 JSONL，并重建受影响日期的每日汇总。"""
        grouped: Dict[str, List[EventFinding]] = {}
        for item in findings:
            grouped.setdefault(item.event_date_utc, []).append(item)

        written_count = 0
        skipped_duplicates = 0
        written_findings: List[EventFinding] = []
        touched_dates: List[str] = []
        archive_files: List[str] = []
        summary_files: List[str] = []

        for date_str in sorted(grouped.keys()):
            archive_path = self.get_event_archive_path(date_str)
            existing_records = self.load_daily_findings(date_str)
            existing_ids: Set[str] = {r.finding_id for r in existing_records}

            new_records: List[EventFinding] = []
            for candidate in grouped[date_str]:
                if candidate.finding_id in existing_ids:
                    skipped_duplicates += 1
                    continue
                existing_ids.add(candidate.finding_id)
                new_records.append(candidate)

            if new_records:
                archive_path.parent.mkdir(parents=True, exist_ok=True)
                with open(archive_path, "a", encoding="utf-8") as f:
                    for record in new_records:
                        f.write(json.dumps(record.to_dict(), ensure_ascii=False) + "\n")
                    f.flush()
                    os.fsync(f.fileno())
                written_count += len(new_records)
                written_findings.extend(new_records)
                existing_records.extend(new_records)

            summary_path = self.get_summary_path(date_str)
            if new_records or (existing_records and not summary_path.exists()):
                self.rebuild_daily_summary(date_str, records=existing_records)
                touched_dates.append(date_str)
                archive_files.append(str(archive_path))
                summary_files.append(str(summary_path))

        return ArchiveWriteResult(
            written_count=written_count,
            skipped_duplicates=skipped_duplicates,
            written_findings=written_findings,
            touched_dates=touched_dates,
            archive_files=archive_files,
            summary_files=summary_files,
        )

    def rebuild_daily_summary(
        self,
        date_str: str,
        records: Optional[List[EventFinding]] = None,
    ) -> Path:
        """基于当日 JSONL 全量记录重建简洁的每日 Markdown 汇总（仅保留核心字段，无图标）。"""
        all_records = records if records is not None else self.load_daily_findings(date_str)
        summary_path = self.get_summary_path(date_str)

        total = len(all_records)
        unique_repos = sorted({r.repo_name for r in all_records})

        lines: List[str] = [
            f"# GitHub Events 每日归档汇总 ({date_str} UTC)",
            "",
            f"- 更新时间 (UTC): {utc_now_iso()}",
            f"- 归档文件: `archives/events/{date_str}.jsonl`",
            f"- 命中数: {total} | 涉及仓库: {len(unique_repos)}",
            "",
        ]

        if not all_records:
            lines.append("当日暂无命中记录。")
        else:
            lines.append("| 时间 (UTC) | 仓库地址 | 文件路径 | 匹配规则 | 代码片段 |")
            lines.append("|---|---|---|---|---|")
            for item in all_records:
                loc = f"{item.file_path}:{item.line_number}" if item.line_number else item.file_path
                rule_desc = (
                    ReportGenerator.explain_pattern(item.pattern)
                    if item.pattern
                    else item.secret_type
                )
                snippet = item.line_content.strip()[:300]
                lines.append(
                    f"| {_escape_md_cell(item.event_created_at)} "
                    f"| {_escape_md_cell(item.repo_url)} "
                    f"| `{_escape_md_cell(loc)}` "
                    f"| {_escape_md_cell(rule_desc)} "
                    f"| `{_escape_md_cell(snippet)}` |"
                )

        _atomic_write_text(summary_path, "\n".join(lines).rstrip() + "\n")
        return summary_path

    @staticmethod
    def write_run_summary(summary: Dict, summary_path: str) -> str:
        target = Path(summary_path)
        _atomic_write_text(target, json.dumps(summary, indent=2, ensure_ascii=False) + "\n")
        return str(target)
