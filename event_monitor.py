"""
GitHub Events API 持续采集与匹配编排器
支持：
- 单次快照模式（--once）
- 定时窗口微批模式（--duration-minutes N，适用于 GitHub Actions）
- 本地常驻流式轮询模式（--continuous，响应 SIGINT/SIGTERM 优雅退出）
"""
import signal
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Dict, List, Optional, Set

from config import (
    EVENT_CURSOR_FILE,
    EVENT_MAX_RATE_LIMIT_WAIT_SECONDS,
    EVENT_MIN_RATE_LIMIT_REMAINING,
    EVENT_POLL_INTERVAL_SECONDS,
    LIVE_STATUS_FILE,
    MASK_SECRETS,
    format_app_time,
    now_app_time,
)
from console_logger import (
    log_done,
    log_hit,
    log_hit_detail,
    log_idle,
    log_info,
    log_poll,
    log_wait,
    log_warn,
)
from event_archiver import EventArchiver
from event_models import (
    AddedDiffLine,
    EventCursorState,
    EventFinding,
    PushEventRecord,
    compute_finding_id,
    utc_now_iso,
)
from github_events import GitHubAuthError, GitHubEventsClient, GitHubEventsError
from live_status import LiveStatusTracker
from report_generator import ReportGenerator
from secret_detector import SecretDetector


class GitHubEventMonitor:
    """持续监听 GitHub PushEvent、匹配敏感信息并按日归档汇总。"""

    def __init__(
        self,
        client: GitHubEventsClient,
        detector: Optional[SecretDetector] = None,
        archiver: Optional[EventArchiver] = None,
        scope: str = "public",
        target: Optional[str] = None,
        poll_interval_seconds: int = EVENT_POLL_INTERVAL_SECONDS,
        min_rate_limit_remaining: int = EVENT_MIN_RATE_LIMIT_REMAINING,
        max_rate_limit_wait_seconds: int = EVENT_MAX_RATE_LIMIT_WAIT_SECONDS,
        mask_secrets: Optional[bool] = None,
        sleep_fn: Callable[[float], None] = time.sleep,
        monotonic_fn: Callable[[], float] = time.monotonic,
        live_tracker: Optional[LiveStatusTracker] = None,
    ):
        self.client = client
        self.detector = detector if detector is not None else SecretDetector()
        self.archiver = archiver if archiver is not None else EventArchiver()
        self.scope = scope
        self.target = target
        self.scope_key = scope if scope == "public" else f"{scope}:{target}"
        self.poll_interval_seconds = max(1, int(poll_interval_seconds))
        self.min_rate_limit_remaining = max(0, int(min_rate_limit_remaining))
        self.max_rate_limit_wait_seconds = max(1, int(max_rate_limit_wait_seconds))
        self.mask_secrets = MASK_SECRETS if mask_secrets is None else mask_secrets
        self._sleep = sleep_fn
        self._monotonic = monotonic_fn
        self._stop_requested = False
        if live_tracker is not None:
            self.live_tracker = live_tracker
        elif Path(self.archiver.cursor_file).resolve() != Path(EVENT_CURSOR_FILE).resolve():
            self.live_tracker = LiveStatusTracker(
                status_file=str(Path(self.archiver.cursor_file).parent / ".live_status.json")
            )
        else:
            self.live_tracker = LiveStatusTracker(status_file=LIVE_STATUS_FILE)

    def request_stop(self):
        self._stop_requested = True

    @staticmethod
    def _mask_value(secret: str) -> str:
        if len(secret) <= 8:
            return "*" * len(secret)
        return f"{secret[:4]}{'*' * (len(secret) - 8)}{secret[-4:]}"

    def _match_added_lines(
        self,
        event: PushEventRecord,
        added_lines: List[AddedDiffLine],
    ) -> List[EventFinding]:
        if not added_lines:
            return []

        # 按 (file_path, commit_sha, source) 分组批量检测
        grouped: Dict[tuple, List[AddedDiffLine]] = {}
        for line in added_lines:
            grouped.setdefault((line.file_path, line.commit_sha, line.source), []).append(line)

        raw_findings: List[Dict] = []
        for (file_path, commit_sha, source), group_lines in grouped.items():
            pairs = [(item.line_number, item.content) for item in group_lines]
            hits = self.detector.detect_secrets_in_lines(pairs, file_path=file_path)
            for hit in hits:
                hit["commit_sha"] = commit_sha
                hit["source"] = source
                raw_findings.append(hit)

        deduped = self.detector.deduplicate_findings(raw_findings)
        filtered = self.detector.filter_high_confidence(deduped)
        if not filtered:
            return []

        archived_at = utc_now_iso()
        results: List[EventFinding] = []
        for item in filtered:
            raw_secret = item["secret"]
            raw_line = item["line_content"]
            commit_sha = item.get("commit_sha") or event.head
            finding_id = compute_finding_id(
                repo_name=event.repo_name,
                commit_sha=commit_sha,
                file_path=item["file_path"],
                line_number=item["line_number"],
                secret=raw_secret,
            )

            stored_secret = self._mask_value(raw_secret) if self.mask_secrets else raw_secret
            stored_line = (
                raw_line.replace(raw_secret, stored_secret)
                if self.mask_secrets and raw_secret
                else raw_line
            )
            commit_url = (
                f"{event.repo_url}/commit/{commit_sha}"
                if commit_sha
                else event.repo_url
            )

            results.append(
                EventFinding(
                    finding_id=finding_id,
                    event_id=event.event_id,
                    event_created_at=event.created_at,
                    archived_at=archived_at,
                    repo_name=event.repo_name,
                    repo_url=event.repo_url,
                    actor=event.actor,
                    ref=event.ref,
                    commit_sha=commit_sha,
                    commit_url=commit_url,
                    file_path=item["file_path"],
                    line_number=int(item["line_number"]),
                    source=item.get("source", "diff"),
                    secret_type=item.get("secret_type")
                    or self.detector.identify_secret_type(raw_secret, item.get("pattern", "")),
                    confidence=item["confidence"],
                    secret=stored_secret,
                    line_content=stored_line,
                    pattern=item["pattern"],
                )
            )
        return results

    def _compute_rate_limit_sleep(
        self,
        reset_epoch: Optional[int],
        retry_after: Optional[int],
    ) -> float:
        if retry_after is not None and retry_after > 0:
            return float(min(retry_after, self.max_rate_limit_wait_seconds))
        if reset_epoch is not None:
            now_epoch = datetime.now(timezone.utc).timestamp()
            wait_sec = max(1.0, reset_epoch - now_epoch + 5.0)
            return float(min(wait_sec, self.max_rate_limit_wait_seconds))
        return float(min(self.poll_interval_seconds, self.max_rate_limit_wait_seconds))

    def _poll_once(
        self,
        cursor: EventCursorState,
        processed_set: Set[str],
        accumulated_findings: List[EventFinding],
        scan_start_dt: datetime,
        current_report_path: Optional[Path] = None,
        max_pages: int = 3,
        remaining_event_budget: Optional[int] = None,
        deadline: Optional[float] = None,
    ) -> Dict:
        """执行单次轮询：拉取新事件页 -> 过滤已处理 -> 拉取 Diff 匹配 -> 归档至 scan_event_report_*.txt 并更新游标。"""
        poll_stats = {
            "not_modified": False,
            "rate_limited": False,
            "raw_events_seen": 0,
            "push_events_scanned": 0,
            "push_events_skipped": 0,
            "new_findings": [],
            "written_count": 0,
            "report_path": str(current_report_path) if current_report_path else None,
            "poll_interval": self.poll_interval_seconds,
            "retry_after": None,
            "rate_limit_reset": None,
            "rate_limit_remaining": self.client.last_rate_limit_remaining,
        }

        collected_push_events: List[PushEventRecord] = []
        newest_id_this_poll: Optional[str] = None
        new_etag = cursor.etag

        for page in range(1, max(1, max_pages) + 1):
            page_result = self.client.fetch_events_page(
                scope=self.scope,
                target=self.target,
                etag=cursor.etag if page == 1 else None,
                page=page,
            )
            poll_stats["poll_interval"] = max(self.poll_interval_seconds, page_result.poll_interval)
            poll_stats["rate_limit_remaining"] = page_result.rate_limit_remaining
            poll_stats["rate_limit_reset"] = page_result.rate_limit_reset

            if page == 1 and page_result.etag:
                new_etag = page_result.etag
            if page == 1 and page_result.newest_event_id:
                newest_id_this_poll = page_result.newest_event_id

            if page_result.rate_limited:
                poll_stats["rate_limited"] = True
                poll_stats["retry_after"] = page_result.retry_after
                break

            if page_result.not_modified:
                poll_stats["not_modified"] = True
                break

            poll_stats["raw_events_seen"] += page_result.raw_event_count
            if page_result.raw_event_count == 0:
                break

            reached_known_event = False
            for push_event in page_result.push_events:
                if push_event.event_id in processed_set:
                    reached_known_event = True
                    continue
                collected_push_events.append(push_event)

            if reached_known_event:
                break

        # 按时间从旧到新处理（API 返回为从新到旧），保证中断后游标推进有序
        collected_push_events.reverse()
        batch_findings: List[EventFinding] = []
        budget = remaining_event_budget

        for push_event in collected_push_events:
            if self._stop_requested:
                break
            if deadline is not None and self._monotonic() >= deadline:
                break
            if budget is not None and budget <= 0:
                break
            if (
                self.client.last_rate_limit_remaining is not None
                and self.client.last_rate_limit_remaining < self.min_rate_limit_remaining
            ):
                poll_stats["rate_limited"] = True
                poll_stats["rate_limit_reset"] = self.client.last_rate_limit_reset
                break

            try:
                added_lines, status_tag = self.client.fetch_push_changes(
                    event=push_event,
                    should_scan_file=self.detector.should_scan_file,
                )
            except GitHubAuthError:
                raise
            except GitHubEventsError as exc:
                log_warn(f"获取 {push_event.repo_name} 变更失败，保留待后续重试: {exc}")
                continue

            if status_tag == "rate_limited":
                poll_stats["rate_limited"] = True
                poll_stats["rate_limit_reset"] = self.client.last_rate_limit_reset
                break

            # 记录已处理事件 ID
            processed_set.add(push_event.event_id)
            cursor.processed_event_ids.append(push_event.event_id)
            if budget is not None:
                budget -= 1

            if status_tag in ("skipped_delete", "skipped_inaccessible"):
                poll_stats["push_events_skipped"] += 1
                continue

            poll_stats["push_events_scanned"] += 1
            findings = self._match_added_lines(push_event, added_lines)
            if findings:
                log_hit(
                    f"  -> [{push_event.repo_name}] event={push_event.event_id} "
                    f"head={push_event.head[:8]} 命中 {len(findings)} 条敏感信息"
                )
                for item in findings:
                    loc = f"{item.file_path}:{item.line_number}" if item.line_number else item.file_path
                    rule_desc = (
                        ReportGenerator.explain_pattern(item.pattern)
                        if item.pattern
                        else item.secret_type
                    )
                    masked_key = self._mask_value(item.secret)
                    log_hit_detail(item.repo_url, loc, rule_desc, masked_key)
                batch_findings.extend(findings)

        if batch_findings:
            write_result = self.archiver.archive_findings(
                findings=batch_findings,
                cursor=cursor,
                accumulated_findings=accumulated_findings,
                scan_start_time=scan_start_dt,
                report_path=current_report_path,
            )
            poll_stats["new_findings"] = write_result.written_findings
            poll_stats["written_count"] = write_result.written_count
            poll_stats["report_path"] = write_result.report_path
            cursor.total_findings_archived += write_result.written_count

        cursor.etag = new_etag
        if newest_id_this_poll:
            cursor.last_event_id = newest_id_this_poll
        cursor.total_events_seen += poll_stats["raw_events_seen"]
        cursor.total_push_events_scanned += poll_stats["push_events_scanned"]
        cursor.last_poll_at = utc_now_iso()
        poll_stats["rate_limit_remaining"] = self.client.last_rate_limit_remaining
        self.archiver.save_cursor(cursor)

        return poll_stats

    def run(
        self,
        once: bool = False,
        continuous: bool = False,
        duration_minutes: float = 0.0,
        max_events: int = 0,
        max_pages: int = 3,
        summary_json_path: Optional[str] = None,
        install_signal_handlers: bool = True,
    ) -> Dict:
        """
        运行 GitHub Events 采集监控主循环。
        模式优先级：
        - once=True：仅拉取一轮后退出；
        - duration_minutes > 0：在窗口期内持续轮询后退出（适用于 Actions）；
        - continuous=True：无限持续轮询，收到 SIGINT/SIGTERM 优雅退出。
        """
        if not once and not continuous and duration_minutes <= 0:
            once = True

        prev_sigint = None
        prev_sigterm = None
        if install_signal_handlers:
            def _handle_stop(signum, _frame):
                log_warn(f"收到停止信号 ({signum})，正在安全落盘并退出...")
                self.request_stop()

            try:
                prev_sigint = signal.getsignal(signal.SIGINT)
                signal.signal(signal.SIGINT, _handle_stop)
                if hasattr(signal, "SIGTERM"):
                    prev_sigterm = signal.getsignal(signal.SIGTERM)
                    signal.signal(signal.SIGTERM, _handle_stop)
            except ValueError:
                # 非主线程调用时跳过信号注册
                install_signal_handlers = False

        cursor = self.archiver.load_cursor(self.scope_key)
        processed_set: Set[str] = set(cursor.processed_event_ids)

        started_at = utc_now_iso()
        scan_start_dt = now_app_time()
        start_mono = self._monotonic()
        deadline = start_mono + duration_minutes * 60.0 if duration_minutes > 0 else None

        polls_completed = 0
        total_raw_events = 0
        total_push_scanned = 0
        total_push_skipped = 0
        all_new_findings: List[EventFinding] = []
        total_written = 0
        run_report_path: Optional[Path] = None
        consecutive_errors = 0
        stop_reason = "completed"

        log_info(
            f"启动 GitHub Events 采集监控 | scope={self.scope_key} | "
            f"mode={'once' if once else ('continuous' if continuous else f'window:{duration_minutes}m')} | "
            f"mask_secrets={self.mask_secrets}"
        )
        self.live_tracker.start(
            mode=f"events:{self.scope_key}",
            stage="监听 GitHub Events 实时推送流",
            total_units=max_events if max_events > 0 else 0,
        )

        try:
            while not self._stop_requested:
                if deadline is not None and self._monotonic() >= deadline:
                    stop_reason = "window_elapsed"
                    break

                remaining_budget: Optional[int] = None
                if max_events > 0:
                    remaining_budget = max_events - (total_push_scanned + total_push_skipped)
                    if remaining_budget <= 0:
                        stop_reason = "max_events_reached"
                        break

                try:
                    stats = self._poll_once(
                        cursor=cursor,
                        processed_set=processed_set,
                        accumulated_findings=all_new_findings,
                        scan_start_dt=scan_start_dt,
                        current_report_path=run_report_path,
                        max_pages=max_pages,
                        remaining_event_budget=remaining_budget,
                        deadline=deadline,
                    )
                    consecutive_errors = 0
                except GitHubAuthError:
                    stop_reason = "auth_error"
                    raise
                except GitHubEventsError as exc:
                    consecutive_errors += 1
                    backoff = min(5 * (2 ** (consecutive_errors - 1)), 120)
                    log_warn(f"轮询异常 (第 {consecutive_errors} 次): {exc}")
                    if once or (deadline is not None and self._monotonic() + backoff >= deadline):
                        stop_reason = "network_error"
                        break
                    log_wait(f"退避等待 {backoff} 秒后重试...")
                    self._sleep(backoff)
                    continue

                polls_completed += 1
                total_raw_events += stats["raw_events_seen"]
                total_push_scanned += stats["push_events_scanned"]
                total_push_skipped += stats["push_events_skipped"]
                total_written += stats["written_count"]
                if stats["report_path"]:
                    run_report_path = Path(stats["report_path"])

                if stats["not_modified"]:
                    msg = (
                        f"[第 {polls_completed} 轮] 304 Not Modified（无新事件，不消耗核心配额，"
                        f"剩余配额: {stats['rate_limit_remaining']}）"
                    )
                    log_idle(msg)
                    self.live_tracker.add_log("IDLE", msg)
                else:
                    msg = (
                        f"[第 {polls_completed} 轮] 拉取事件 {stats['raw_events_seen']} 条 | "
                        f"扫描 Push {stats['push_events_scanned']} | 跳过 {stats['push_events_skipped']} | "
                        f"新归档命中 {stats['written_count']} | 剩余配额: {stats['rate_limit_remaining']}"
                    )
                    log_poll(msg, has_hits=stats["written_count"] > 0)
                    self.live_tracker.add_log(
                        "HIT" if stats["written_count"] > 0 else "POLL",
                        msg,
                    )

                if stats["new_findings"]:
                    self.live_tracker.record_hits(
                        [
                            {
                                "scan_time": format_app_time(item.event_created_at),
                                "archived_at": format_app_time(item.archived_at),
                                "repo_url": item.repo_url,
                                "repo_name": item.repo_name,
                                "file_path": item.file_path,
                                "line_number": item.line_number,
                                "rule": (
                                    ReportGenerator.explain_pattern(item.pattern)
                                    if item.pattern
                                    else item.secret_type
                                ),
                                "confidence": item.confidence,
                                "secret": item.secret,
                                "line_content": item.line_content,
                            }
                            for item in stats["new_findings"]
                        ],
                        source="event",
                    )

                self.live_tracker.update(
                    stage=f"Events 第 {polls_completed} 轮完成",
                    current_target=f"scope={self.scope_key} | Push 已扫 {total_push_scanned}",
                    completed_units=total_push_scanned + total_push_skipped,
                    total_units=max_events if max_events > 0 else 0,
                    rate_limit_remaining=stats["rate_limit_remaining"],
                    report_path=str(run_report_path) if run_report_path else None,
                )

                if once:
                    stop_reason = "once_completed"
                    break

                if max_events > 0 and (total_push_scanned + total_push_skipped) >= max_events:
                    stop_reason = "max_events_reached"
                    break

                if stats["rate_limited"]:
                    # 定时窗口模式（如 GitHub Actions）触达低配额/限流后立刻安全收尾，
                    # 立即把已扫描归档推送回仓库，避免原地干等 300s；本地 --continuous 模式则休眠等待恢复
                    if deadline is not None and not continuous:
                        log_wait(
                            f"窗口模式触达速率限制 (剩余配额: {stats['rate_limit_remaining']})，"
                            "立即结束本轮并保存已扫报告（下个整点自动接力）"
                        )
                        stop_reason = "rate_limited_window_exit"
                        break
                    wait_sec = self._compute_rate_limit_sleep(
                        stats["rate_limit_reset"],
                        stats["retry_after"],
                    )
                    log_wait(f"触发速率限制，休眠 {wait_sec:.0f} 秒后继续...")
                    self._sleep(wait_sec)
                    continue

                wait_interval = float(stats["poll_interval"])
                if deadline is not None:
                    remaining_window = deadline - self._monotonic()
                    if remaining_window <= 1.0:
                        stop_reason = "window_elapsed"
                        break
                    # 如果剩余窗口比正常轮询间隔短，且已至少执行过一轮，则不再空等直接结束
                    if remaining_window < wait_interval:
                        stop_reason = "window_elapsed"
                        break

                self._sleep(wait_interval)
        finally:
            # 无论何种退出，最终再确保游标落盘
            self.archiver.save_cursor(cursor)
            if install_signal_handlers:
                try:
                    if prev_sigint is not None:
                        signal.signal(signal.SIGINT, prev_sigint)
                    if prev_sigterm is not None and hasattr(signal, "SIGTERM"):
                        signal.signal(signal.SIGTERM, prev_sigterm)
                except ValueError:
                    pass

        high_count = sum(1 for f in all_new_findings if f.confidence == "high")
        medium_count = sum(1 for f in all_new_findings if f.confidence == "medium")
        low_count = sum(1 for f in all_new_findings if f.confidence == "low")
        repos_count = len({f.repo_name for f in all_new_findings})

        run_summary = {
            "mode": "event_monitor",
            "scope": self.scope_key,
            "started_at": started_at,
            "finished_at": utc_now_iso(),
            "stop_reason": stop_reason,
            "polls_completed": polls_completed,
            "raw_events_seen": total_raw_events,
            "push_events_scanned": total_push_scanned,
            "push_events_skipped": total_push_skipped,
            "total_findings": total_written,
            "matched_findings": len(all_new_findings),
            "high_count": high_count,
            "medium_count": medium_count,
            "low_count": low_count,
            "repos_count": repos_count,
            "has_findings": total_written > 0,
            "report_path": str(run_report_path) if run_report_path else "",
            "cursor_file": str(self.archiver.cursor_file),
            "rate_limit_remaining": self.client.last_rate_limit_remaining,
        }

        if summary_json_path:
            self.archiver.write_run_summary(run_summary, summary_json_path)

        self.live_tracker.finish(
            stop_reason=stop_reason,
            report_path=str(run_report_path) if run_report_path else "",
            rate_limit_remaining=self.client.last_rate_limit_remaining,
        )
        report_hint = f" | 报告: {run_report_path}" if run_report_path else ""
        log_done(
            f"Events 采集结束 ({stop_reason}) | 轮询 {polls_completed} 次 | "
            f"扫描 Push {total_push_scanned} 次 | 新归档 {total_written} 条 "
            f"(高危 {high_count}, 中危 {medium_count}){report_hint}",
            has_hits=total_written > 0,
        )
        return run_summary
