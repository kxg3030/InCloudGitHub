"""
GitHub Events API 客户端与 Unified Diff 解析器
支持 ETag/304 条件请求、X-Poll-Interval、限流感知，以及 PushEvent 的 Compare -> Commit 自动降级。
"""
import re
from typing import Callable, Dict, List, Optional, Tuple
from urllib.parse import quote

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

from config import (
    EVENT_HTTP_CONNECT_TIMEOUT,
    EVENT_HTTP_READ_TIMEOUT,
    EVENT_PER_PAGE,
    EVENT_POLL_INTERVAL_SECONDS,
    GITHUB_API_BASE_URL,
    MAX_PATCH_CHARS,
    configure_network_proxy,
)
from event_models import (
    AddedDiffLine,
    EventPageResult,
    PushEventRecord,
    parse_push_event,
)


_HUNK_HEADER_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")


class GitHubAuthError(RuntimeError):
    """GitHub Token 无效或被吊销（401），调用方必须立即终止。"""


class GitHubEventsError(RuntimeError):
    """可恢复的 GitHub Events HTTP/网络异常。"""

    def __init__(self, message: str, status_code: Optional[int] = None):
        self.status_code = status_code
        super().__init__(message)


def parse_unified_diff_added_lines(
    patch: str,
    file_path: str,
    commit_sha: str,
    max_patch_chars: int = MAX_PATCH_CHARS,
) -> List[AddedDiffLine]:
    """
    解析 GitHub API 返回的 Unified Diff patch，仅提取本次推送的新增行（'+'）并还原目标文件真实行号。
    """
    if not patch:
        return []

    bounded_patch = patch[:max_patch_chars] if len(patch) > max_patch_chars else patch
    added_lines: List[AddedDiffLine] = []
    current_new_line: Optional[int] = None

    for raw_line in bounded_patch.splitlines():
        hunk_match = _HUNK_HEADER_RE.match(raw_line)
        if hunk_match:
            current_new_line = int(hunk_match.group(1))
            continue

        if current_new_line is None:
            continue

        if raw_line.startswith("+++ ") or raw_line.startswith("--- "):
            continue
        if raw_line.startswith("\\"):
            # 例如 "\ No newline at end of file"
            continue
        if raw_line.startswith("+"):
            added_lines.append(
                AddedDiffLine(
                    file_path=file_path,
                    line_number=current_new_line,
                    content=raw_line[1:],
                    commit_sha=commit_sha,
                    source="diff",
                )
            )
            current_new_line += 1
        elif raw_line.startswith("-"):
            # 删除行不推进新文件行号
            continue
        else:
            # 上下文未变更行推进新文件行号
            current_new_line += 1

    return added_lines


def _safe_int_header(headers: Dict[str, str], key: str) -> Optional[int]:
    val = headers.get(key)
    if val is None:
        return None
    try:
        return int(str(val).strip())
    except (ValueError, TypeError):
        return None


def _is_rate_limit_response(status_code: int, headers: Dict[str, str], body_text: str) -> bool:
    if status_code == 429:
        return True
    if status_code != 403:
        return False
    remaining = _safe_int_header(headers, "X-RateLimit-Remaining")
    if remaining == 0:
        return True
    if headers.get("Retry-After"):
        return True
    lowered = body_text.lower()
    return "rate limit" in lowered or "secondary rate" in lowered or "abuse" in lowered


class GitHubEventsClient:
    """GitHub Events & Commit Diff REST API 客户端。"""

    def __init__(
        self,
        token: str = "",
        base_url: str = GITHUB_API_BASE_URL,
        connect_timeout: float = EVENT_HTTP_CONNECT_TIMEOUT,
        read_timeout: float = EVENT_HTTP_READ_TIMEOUT,
        session: Optional[requests.Session] = None,
    ):
        configure_network_proxy()
        self.base_url = base_url.rstrip("/")
        self.timeout = (connect_timeout, read_timeout)
        self._owns_session = session is None
        self.session = session if session is not None else requests.Session()
        if self._owns_session:
            retry = Retry(
                total=3,
                connect=3,
                read=2,
                status=2,
                backoff_factor=1.0,
                status_forcelist=(500, 502, 503, 504),
                allowed_methods=frozenset(["GET", "HEAD"]),
                raise_on_status=False,
            )
            adapter = HTTPAdapter(max_retries=retry)
            self.session.mount("https://", adapter)
            self.session.mount("http://", adapter)
        self.session.headers.update(
            {
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": "2022-11-28",
                "User-Agent": "InCloudGitHub-EventMonitor/2.0",
            }
        )
        if token:
            self.session.headers["Authorization"] = f"Bearer {token}"

        self.last_rate_limit_remaining: Optional[int] = None
        self.last_rate_limit_reset: Optional[int] = None

    def close(self):
        if self._owns_session:
            self.session.close()

    def __enter__(self) -> "GitHubEventsClient":
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        self.close()

    def _update_rate_limit_headers(self, headers: Dict[str, str]):
        remaining = _safe_int_header(headers, "X-RateLimit-Remaining")
        reset = _safe_int_header(headers, "X-RateLimit-Reset")
        if remaining is not None:
            self.last_rate_limit_remaining = remaining
        if reset is not None:
            self.last_rate_limit_reset = reset

    def _build_events_url(self, scope: str, target: Optional[str]) -> str:
        if scope == "public":
            return f"{self.base_url}/events"
        if not target:
            raise ValueError(f"事件范围 '{scope}' 必须提供 target 参数")
        if scope == "org":
            return f"{self.base_url}/orgs/{quote(target, safe='')}/events"
        if scope == "user":
            return f"{self.base_url}/users/{quote(target, safe='')}/events/public"
        if scope == "repo":
            if "/" not in target:
                raise ValueError("repo 范围的 target 必须为 owner/repo 格式")
            owner, repo_name = target.split("/", 1)
            return (
                f"{self.base_url}/repos/"
                f"{quote(owner, safe='')}/{quote(repo_name, safe='')}/events"
            )
        raise ValueError(f"不支持的事件范围: {scope}")

    def fetch_events_page(
        self,
        scope: str = "public",
        target: Optional[str] = None,
        etag: Optional[str] = None,
        page: int = 1,
        per_page: int = EVENT_PER_PAGE,
    ) -> EventPageResult:
        """
        拉取单页 GitHub Events。
        仅第 1 页附带 If-None-Match，命中 304 时不计入核心配额。
        """
        url = self._build_events_url(scope, target)
        headers: Dict[str, str] = {}
        if etag and page == 1:
            headers["If-None-Match"] = etag

        params = {
            "per_page": max(1, min(per_page, 100)),
            "page": max(1, page),
        }

        try:
            resp = self.session.get(url, params=params, headers=headers, timeout=self.timeout)
        except requests.RequestException as exc:
            raise GitHubEventsError(f"拉取 Events API 网络错误: {exc}") from exc

        self._update_rate_limit_headers(resp.headers)
        poll_interval = _safe_int_header(resp.headers, "X-Poll-Interval") or EVENT_POLL_INTERVAL_SECONDS
        resp_etag = resp.headers.get("ETag") or etag

        if resp.status_code == 304:
            return EventPageResult(
                push_events=[],
                raw_event_count=0,
                newest_event_id=None,
                etag=resp_etag,
                poll_interval=poll_interval,
                not_modified=True,
                rate_limit_remaining=self.last_rate_limit_remaining,
                rate_limit_reset=self.last_rate_limit_reset,
            )

        if resp.status_code == 401:
            raise GitHubAuthError("GitHub Token 无效或已过期 (401 Unauthorized)")

        if _is_rate_limit_response(resp.status_code, resp.headers, resp.text):
            return EventPageResult(
                push_events=[],
                raw_event_count=0,
                newest_event_id=None,
                etag=resp_etag,
                poll_interval=poll_interval,
                not_modified=False,
                rate_limit_remaining=self.last_rate_limit_remaining,
                rate_limit_reset=self.last_rate_limit_reset,
                rate_limited=True,
                retry_after=_safe_int_header(resp.headers, "Retry-After"),
            )

        if resp.status_code != 200:
            raise GitHubEventsError(
                f"Events API 返回非预期状态码 {resp.status_code}",
                status_code=resp.status_code,
            )

        try:
            items = resp.json()
        except ValueError as exc:
            raise GitHubEventsError(f"Events API JSON 解析失败: {exc}") from exc

        if not isinstance(items, list):
            raise GitHubEventsError("Events API 返回体不是事件列表")

        newest_event_id: Optional[str] = None
        if items and isinstance(items[0], dict) and items[0].get("id"):
            newest_event_id = str(items[0]["id"])

        push_events: List[PushEventRecord] = []
        for item in items:
            parsed = parse_push_event(item)
            if parsed is not None:
                push_events.append(parsed)

        return EventPageResult(
            push_events=push_events,
            raw_event_count=len(items),
            newest_event_id=newest_event_id,
            etag=resp_etag,
            poll_interval=poll_interval,
            not_modified=False,
            rate_limit_remaining=self.last_rate_limit_remaining,
            rate_limit_reset=self.last_rate_limit_reset,
        )

    def _extract_added_lines_from_payload(
        self,
        data: Dict,
        default_commit_sha: str,
        should_scan_file: Callable[[str], bool],
    ) -> List[AddedDiffLine]:
        added: List[AddedDiffLine] = []

        # 1. 提取每个改动文件的 diff 新增行
        files = data.get("files")
        if isinstance(files, list):
            for file_obj in files:
                if not isinstance(file_obj, dict):
                    continue
                if file_obj.get("status") == "removed":
                    continue
                filename = str(file_obj.get("filename") or "")
                if not filename or not should_scan_file(filename):
                    continue
                patch = file_obj.get("patch")
                if not isinstance(patch, str) or not patch:
                    continue
                added.extend(
                    parse_unified_diff_added_lines(
                        patch=patch,
                        file_path=filename,
                        commit_sha=default_commit_sha,
                    )
                )

        # 2. 提取 commit message（Compare API 返回 commits 列表，单 Commit API 返回 commit 对象）
        commits = data.get("commits")
        if isinstance(commits, list):
            for commit_item in commits:
                if not isinstance(commit_item, dict):
                    continue
                sha = str(commit_item.get("sha") or default_commit_sha)
                commit_meta = commit_item.get("commit")
                msg = (
                    str(commit_meta.get("message") or "")
                    if isinstance(commit_meta, dict)
                    else ""
                )
                for idx, msg_line in enumerate(msg.splitlines(), 1):
                    if msg_line.strip():
                        added.append(
                            AddedDiffLine(
                                file_path="<commit-message>",
                                line_number=idx,
                                content=msg_line,
                                commit_sha=sha,
                                source="commit_message",
                            )
                        )
        elif isinstance(data.get("commit"), dict):
            msg = str(data["commit"].get("message") or "")
            sha = str(data.get("sha") or default_commit_sha)
            for idx, msg_line in enumerate(msg.splitlines(), 1):
                if msg_line.strip():
                    added.append(
                        AddedDiffLine(
                            file_path="<commit-message>",
                            line_number=idx,
                            content=msg_line,
                            commit_sha=sha,
                            source="commit_message",
                        )
                    )

        return added

    def _get_json_endpoint(self, url: str) -> Tuple[int, Optional[Dict], bool]:
        """调用单个 REST JSON 端点，返回 (status_code, json_data, is_rate_limited)。"""
        try:
            resp = self.session.get(url, timeout=self.timeout)
        except requests.RequestException as exc:
            raise GitHubEventsError(f"请求 {url} 网络异常: {exc}") from exc

        self._update_rate_limit_headers(resp.headers)
        if resp.status_code == 401:
            raise GitHubAuthError("GitHub Token 无效或已过期 (401 Unauthorized)")
        if _is_rate_limit_response(resp.status_code, resp.headers, resp.text):
            return resp.status_code, None, True
        if resp.status_code != 200:
            return resp.status_code, None, False
        try:
            payload = resp.json()
        except ValueError:
            return resp.status_code, None, False
        return 200, payload if isinstance(payload, dict) else None, False

    def fetch_push_changes(
        self,
        event: PushEventRecord,
        should_scan_file: Callable[[str], bool],
    ) -> Tuple[List[AddedDiffLine], str]:
        """
        获取单条 PushEvent 对应的增量新增行与 commit message。
        策略：
        1. 分支删除（head 全零）直接跳过；
        2. 常规推送优先 Compare API (before...head)；
        3. 首次建分支（before 全零）或 Force Push 导致 compare 404/422 时降级单 Commit API (commits/head)。
        """
        if event.is_branch_deletion:
            return [], "skipped_delete"

        owner, repo_name = event.repo_name.split("/", 1)
        repo_path = f"{quote(owner, safe='')}/{quote(repo_name, safe='')}"

        # 路径 1：常规推送先尝试 Compare API
        if not event.is_new_branch_push:
            compare_url = (
                f"{self.base_url}/repos/{repo_path}/compare/"
                f"{quote(event.before, safe='')}...{quote(event.head, safe='')}"
            )
            status, data, rate_limited = self._get_json_endpoint(compare_url)
            if rate_limited:
                return [], "rate_limited"
            if status == 200 and data is not None:
                lines = self._extract_added_lines_from_payload(
                    data=data,
                    default_commit_sha=event.head,
                    should_scan_file=should_scan_file,
                )
                return lines, "compare"
            if status in (403, 409):
                return [], "skipped_inaccessible"
            # 404 / 422（例如 force push 导致 before 丢失）继续降级单 commit API

        # 路径 2：新分支首次推送或 compare 降级 -> 单 Commit API
        commit_url = f"{self.base_url}/repos/{repo_path}/commits/{quote(event.head, safe='')}"
        status, data, rate_limited = self._get_json_endpoint(commit_url)
        if rate_limited:
            return [], "rate_limited"
        if status == 200 and data is not None:
            lines = self._extract_added_lines_from_payload(
                data=data,
                default_commit_sha=event.head,
                should_scan_file=should_scan_file,
            )
            return lines, "commit"
        if status in (403, 404, 409, 422):
            return [], "skipped_inaccessible"
        return [], f"http_{status}"
