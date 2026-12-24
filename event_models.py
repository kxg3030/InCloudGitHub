"""
GitHub Events API 领域模型与外部边界解析（外紧内松）
"""
import hashlib
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple


ZERO_SHA = "0" * 40


def utc_now_iso() -> str:
    """返回标准 UTC ISO-8601 时间戳（精确到秒）。"""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def extract_utc_date(iso_timestamp: Optional[str]) -> str:
    """从 ISO-8601 时间戳解析 UTC 日期 YYYY-MM-DD，无效时回退今日 UTC。"""
    if iso_timestamp and isinstance(iso_timestamp, str):
        candidate = iso_timestamp.strip()
        if len(candidate) >= 10:
            date_part = candidate[:10]
            try:
                datetime.strptime(date_part, "%Y-%m-%d")
                return date_part
            except ValueError:
                pass
    return datetime.now(timezone.utc).strftime("%Y-%m-%d")


def compute_finding_id(
    repo_name: str,
    commit_sha: str,
    file_path: str,
    line_number: int,
    secret: str,
) -> str:
    """生成确定性命中 ID，用于跨轮次/重跑归档的幂等去重。"""
    raw = f"{repo_name}|{commit_sha}|{file_path}|{line_number}|{secret}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:24]


@dataclass(frozen=True)
class PushEventRecord:
    """GitHub Events API PushEvent 标准化对象。"""

    event_id: str
    repo_name: str
    repo_url: str
    actor: str
    ref: str
    before: str
    head: str
    created_at: str
    inline_commits: Tuple[Tuple[str, str], ...] = ()

    @property
    def is_branch_deletion(self) -> bool:
        return not self.head or self.head == ZERO_SHA

    @property
    def is_new_branch_push(self) -> bool:
        return not self.before or self.before == ZERO_SHA

    @property
    def event_date_utc(self) -> str:
        return extract_utc_date(self.created_at)


@dataclass(frozen=True)
class AddedDiffLine:
    """一次 Push 中提取出的单条新增代码行或 commit message。"""

    file_path: str
    line_number: int
    content: str
    commit_sha: str
    source: str = "diff"


@dataclass(frozen=True)
class EventFinding:
    """归档单条命中记录（JSONL 单行 schema）。"""

    finding_id: str
    event_id: str
    event_created_at: str
    archived_at: str
    repo_name: str
    repo_url: str
    actor: str
    ref: str
    commit_sha: str
    commit_url: str
    file_path: str
    line_number: int
    source: str
    secret_type: str
    confidence: str
    secret: str
    line_content: str
    pattern: str

    @property
    def event_date_utc(self) -> str:
        return extract_utc_date(self.event_created_at)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "finding_id": self.finding_id,
            "event_id": self.event_id,
            "event_created_at": self.event_created_at,
            "archived_at": self.archived_at,
            "repo_name": self.repo_name,
            "repo_url": self.repo_url,
            "actor": self.actor,
            "ref": self.ref,
            "commit_sha": self.commit_sha,
            "commit_url": self.commit_url,
            "file_path": self.file_path,
            "line_number": self.line_number,
            "source": self.source,
            "secret_type": self.secret_type,
            "confidence": self.confidence,
            "secret": self.secret,
            "line_content": self.line_content,
            "pattern": self.pattern,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "EventFinding":
        if not isinstance(data, dict):
            raise ValueError("EventFinding data must be a dict")
        return cls(
            finding_id=str(data["finding_id"]),
            event_id=str(data.get("event_id", "")),
            event_created_at=str(data.get("event_created_at", "")),
            archived_at=str(data.get("archived_at", "")),
            repo_name=str(data.get("repo_name", "")),
            repo_url=str(data.get("repo_url", "")),
            actor=str(data.get("actor", "")),
            ref=str(data.get("ref", "")),
            commit_sha=str(data.get("commit_sha", "")),
            commit_url=str(data.get("commit_url", "")),
            file_path=str(data.get("file_path", "")),
            line_number=int(data.get("line_number", 0)),
            source=str(data.get("source", "diff")),
            secret_type=str(data.get("secret_type", "")),
            confidence=str(data.get("confidence", "medium")),
            secret=str(data.get("secret", "")),
            line_content=str(data.get("line_content", "")),
            pattern=str(data.get("pattern", "")),
        )


@dataclass
class EventCursorState:
    """单监听范围的增量游标状态。"""

    scope_key: str
    etag: Optional[str] = None
    last_event_id: Optional[str] = None
    processed_event_ids: List[str] = field(default_factory=list)
    archived_finding_ids: List[str] = field(default_factory=list)
    total_events_seen: int = 0
    total_push_events_scanned: int = 0
    total_findings_archived: int = 0
    last_poll_at: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "scope_key": self.scope_key,
            "etag": self.etag,
            "last_event_id": self.last_event_id,
            "processed_event_ids": list(self.processed_event_ids),
            "archived_finding_ids": list(self.archived_finding_ids),
            "total_events_seen": self.total_events_seen,
            "total_push_events_scanned": self.total_push_events_scanned,
            "total_findings_archived": self.total_findings_archived,
            "last_poll_at": self.last_poll_at,
        }

    @classmethod
    def from_dict(cls, scope_key: str, data: Dict[str, Any]) -> "EventCursorState":
        if not isinstance(data, dict):
            return cls(scope_key=scope_key)
        raw_ids = data.get("processed_event_ids")
        processed_ids = (
            [str(item) for item in raw_ids if item is not None]
            if isinstance(raw_ids, list)
            else []
        )
        raw_finding_ids = data.get("archived_finding_ids")
        archived_finding_ids = (
            [str(item) for item in raw_finding_ids if item is not None]
            if isinstance(raw_finding_ids, list)
            else []
        )
        return cls(
            scope_key=scope_key,
            etag=str(data["etag"]) if data.get("etag") else None,
            last_event_id=str(data["last_event_id"]) if data.get("last_event_id") else None,
            processed_event_ids=processed_ids,
            archived_finding_ids=archived_finding_ids,
            total_events_seen=int(data.get("total_events_seen", 0)),
            total_push_events_scanned=int(data.get("total_push_events_scanned", 0)),
            total_findings_archived=int(data.get("total_findings_archived", 0)),
            last_poll_at=str(data["last_poll_at"]) if data.get("last_poll_at") else None,
        )


@dataclass(frozen=True)
class EventPageResult:
    """单页 GitHub Events API 拉取结果。"""

    push_events: List[PushEventRecord]
    raw_event_count: int
    newest_event_id: Optional[str]
    etag: Optional[str]
    poll_interval: int
    not_modified: bool
    rate_limit_remaining: Optional[int]
    rate_limit_reset: Optional[int]
    rate_limited: bool = False
    retry_after: Optional[int] = None


def parse_push_event(raw: Any) -> Optional[PushEventRecord]:
    """
    在外部 API 边界严格解析单个 GitHub Event JSON；非 PushEvent 或缺少关键字段返回 None。
    兼容 GitHub 2025-10-07 起移除 PushEvent.payload.commits 后的新 payload（仅含 before/head）。
    """
    if not isinstance(raw, dict):
        return None
    if raw.get("type") != "PushEvent":
        return None

    event_id = raw.get("id")
    repo = raw.get("repo")
    payload = raw.get("payload")
    if not event_id or not isinstance(repo, dict) or not isinstance(payload, dict):
        return None

    repo_name = repo.get("name")
    if not isinstance(repo_name, str) or "/" not in repo_name:
        return None

    actor_obj = raw.get("actor")
    actor = str(actor_obj.get("login", "unknown")) if isinstance(actor_obj, dict) else "unknown"

    before = str(payload.get("before") or "")
    head = str(payload.get("head") or "")
    ref = str(payload.get("ref") or "")
    created_at = str(raw.get("created_at") or utc_now_iso())

    # 兼容旧格式或测试桩中可能存在的 payload.commits
    inline_commits: List[Tuple[str, str]] = []
    raw_commits = payload.get("commits")
    if isinstance(raw_commits, list):
        for commit in raw_commits:
            if isinstance(commit, dict):
                sha = str(commit.get("sha") or "")
                message = str(commit.get("message") or "")
                if sha or message:
                    inline_commits.append((sha, message))

    return PushEventRecord(
        event_id=str(event_id),
        repo_name=repo_name,
        repo_url=f"https://github.com/{repo_name}",
        actor=actor,
        ref=ref,
        before=before,
        head=head,
        created_at=created_at,
        inline_commits=tuple(inline_commits),
    )
