"""
GitHub 仓库扫描模块（全仓扫描模式）
"""
import math
import time
from datetime import datetime, timedelta, timezone
from typing import Callable, Dict, List, Optional, Set, Tuple

from config import (
    AI_REPO_SEARCH_QUERIES,
    AI_SEARCH_KEYWORDS,
    AUTO_DISCOVERY_MODE,
    CODE_SEARCH_DELAY_SECONDS,
    CORE_MIN_RATE_LIMIT_REMAINING,
    EXCLUDED_DIRS,
    GITHUB_TOKEN,
    MAX_CODE_SEARCH_ITEMS_PER_KEYWORD,
    MAX_FILE_SIZE_BYTES,
    MAX_REPO_SEARCH_ITEMS_PER_QUERY,
    MAX_REPOS_PER_SEARCH,
    RECENT_PUSH_DAYS,
    REPO_SEARCH_DELAY_SECONDS,
    SEARCH_RATE_LIMIT_FALLBACK_SLEEP,
)
from console_logger import log_err, log_info, log_scan, log_skip, log_wait, log_warn

try:
    from github import Github, GithubException
except ImportError:  # 允许仅使用 --events 或浅克隆模式时在无 PyGithub 环境下导入与测试
    Github = None

    class GithubException(Exception):
        def __init__(self, status: int = 0, data: Optional[Dict] = None, headers: Optional[Dict] = None):
            self.status = status
            self.data = data
            self.headers = headers or {}
            super().__init__(f"GithubException({status}, {data})")


class CoreRateLimitExceededError(RuntimeError):
    """GitHub Core API 配额不足或耗尽（403/429），触发提前安全收尾而不误标剩余仓库。"""

    def __init__(self, message: str, remaining: Optional[int] = None, partial_findings: Optional[List[Dict]] = None):
        self.remaining = remaining
        self.partial_findings: List[Dict] = list(partial_findings or [])
        super().__init__(message)


def build_recent_repo_query(keyword: str, since_utc: datetime) -> str:
    """构造 /search/repositories 查询：仅搜近期有推送、非 Fork、未归档的活跃公开仓库。"""
    since_date = since_utc.astimezone(timezone.utc).strftime("%Y-%m-%d")
    return f"{keyword} pushed:>={since_date} fork:false archived:false"


def is_github_rate_limit_error(exc: GithubException) -> bool:
    """判断 GithubException 是否为速率限制（403/429）。"""
    status = getattr(exc, "status", 0)
    if status == 429:
        return True
    if status != 403:
        return False

    headers = getattr(exc, "headers", None) or {}
    lower_headers = {str(k).lower(): str(v) for k, v in headers.items()}
    if lower_headers.get("x-ratelimit-remaining") == "0" or lower_headers.get("retry-after"):
        return True

    msg = f"{getattr(exc, 'data', '')} {exc}".lower()
    return "rate limit" in msg or "secondary rate" in msg or "abuse" in msg


def compute_exception_retry_wait_seconds(
    exc: GithubException,
    now_utc: Optional[datetime] = None,
    fallback_seconds: int = SEARCH_RATE_LIMIT_FALLBACK_SLEEP,
    max_wait_seconds: int = 180,
) -> float:
    """从 403/429 响应头精确计算退避休眠秒数，缺省时退回 fallback_seconds。"""
    headers = getattr(exc, "headers", None) or {}
    lower_headers = {str(k).lower(): str(v).strip() for k, v in headers.items()}

    retry_after = lower_headers.get("retry-after")
    if retry_after:
        try:
            wait = float(int(retry_after))
            return max(5.0, min(wait, float(max_wait_seconds)))
        except ValueError:
            pass

    reset_header = lower_headers.get("x-ratelimit-reset")
    if reset_header:
        try:
            reset_dt = datetime.fromtimestamp(int(reset_header), tz=timezone.utc)
            wait = compute_rate_limit_wait_seconds(
                reset_dt,
                now_utc=now_utc,
                buffer_seconds=5,
                max_wait_seconds=max_wait_seconds,
            )
            return max(5.0, wait)
        except (ValueError, OSError):
            pass

    return float(max(5, min(fallback_seconds, max_wait_seconds)))


def compute_rate_limit_wait_seconds(
    reset_time: datetime,
    now_utc: Optional[datetime] = None,
    buffer_seconds: int = 10,
    max_wait_seconds: int = 300,
) -> float:
    """
    安全计算距离速率限制重置的等待秒数（统一按 UTC 对齐，兼容 naive/aware datetime）。
    """
    current = now_utc if now_utc is not None else datetime.now(timezone.utc)
    if current.tzinfo is None:
        current = current.replace(tzinfo=timezone.utc)

    reset_utc = (
        reset_time.replace(tzinfo=timezone.utc)
        if reset_time.tzinfo is None
        else reset_time.astimezone(timezone.utc)
    )
    raw_wait = (reset_utc - current).total_seconds() + buffer_seconds
    return max(0.0, min(raw_wait, float(max_wait_seconds)))


class GitHubScanner:
    """GitHub 仓库扫描器"""

    def __init__(self, token: str = GITHUB_TOKEN):
        """
        初始化 GitHub 扫描器

        Args:
            token: GitHub Personal Access Token
        """
        if not token:
            raise ValueError("GitHub Token is required. Please set GITHUB_TOKEN in .env file")
        if Github is None:
            raise ImportError("PyGithub 未安装，请执行 pip install -r requirements.txt")

        self.github = Github(
            token,
            timeout=30,
            retry=None,
        )
        self._repo_cache: Dict[str, object] = {}
        self._excluded_dirs = set(EXCLUDED_DIRS)
        self._last_request_mono: Dict[str, float] = {}

    def _throttle_bucket(self, bucket: str, min_interval_seconds: float):
        """基于单调时钟对指定接口桶做主动硬节流，避免短时间打满 10/min 或 30/min 配额。"""
        if min_interval_seconds <= 0:
            return
        last_map = getattr(self, "_last_request_mono", None)
        if last_map is None:
            last_map = {}
            self._last_request_mono = last_map

        now_mono = time.monotonic()
        last_mono = last_map.get(bucket)
        if last_mono is not None:
            elapsed = now_mono - last_mono
            if elapsed < min_interval_seconds:
                time.sleep(min_interval_seconds - elapsed)
        last_map[bucket] = time.monotonic()

    def _get_repo(self, repo_full_name: str):
        """缓存 Repository 对象，避免每个文件都额外触发一次 /repos/{owner}/{repo} 请求。"""
        repo = self._repo_cache.get(repo_full_name)
        if repo is None:
            repo = self.github.get_repo(repo_full_name)
            self._repo_cache[repo_full_name] = repo
        return repo

    def is_core_rate_limit_low(
        self,
        min_remaining: int = CORE_MIN_RATE_LIMIT_REMAINING,
    ) -> Tuple[bool, Optional[int]]:
        """
        零额外请求检查 Core API 剩余配额（读取 PyGithub 响应头缓存属性 rate_limiting）。
        当 remaining < min_remaining 时返回 (True, remaining)。
        """
        rate_tuple = getattr(self.github, "rate_limiting", None)
        if (
            isinstance(rate_tuple, tuple)
            and len(rate_tuple) == 2
            and isinstance(rate_tuple[0], int)
            and isinstance(rate_tuple[1], int)
            and rate_tuple[1] > 0
        ):
            remaining = rate_tuple[0]
            return remaining < min_remaining, remaining
        return False, None

    def get_rate_limit_info(self, bucket: str = "core") -> Dict:
        """
        获取 API 速率限制信息（支持 core / search / code_search）。
        兼容 PyGithub 2.1.1 未暴露 .code_search 属性的情况：自动从 raw_data.resources 读取。
        """
        rate_limit = self.github.get_rate_limit()
        target = getattr(rate_limit, bucket, None)
        if target is not None and hasattr(target, "remaining") and hasattr(target, "reset"):
            return {
                "remaining": target.remaining,
                "limit": target.limit,
                "reset": target.reset,
            }

        raw_data = getattr(rate_limit, "raw_data", None)
        if isinstance(raw_data, dict):
            resources = raw_data.get("resources")
            if isinstance(resources, dict) and isinstance(resources.get(bucket), dict):
                bucket_raw = resources[bucket]
                reset_epoch = int(bucket_raw.get("reset", 0))
                return {
                    "remaining": int(bucket_raw.get("remaining", 0)),
                    "limit": int(bucket_raw.get("limit", 0)),
                    "reset": datetime.fromtimestamp(reset_epoch, tz=timezone.utc),
                }

        fallback = rate_limit.core
        return {
            "remaining": fallback.remaining,
            "limit": fallback.limit,
            "reset": fallback.reset,
        }

    def wait_for_rate_limit(self, bucket: str = "core", min_remaining: int = 10):
        """等待速率限制重置（UTC 对齐且带有界等待上限）。"""
        info = self.get_rate_limit_info(bucket=bucket)
        if info["remaining"] < min_remaining:
            wait_time = compute_rate_limit_wait_seconds(info["reset"], buffer_seconds=5)
            if wait_time > 0:
                log_wait(
                    f"GitHub {bucket} API 剩余配额不足 ({info['remaining']}/{info['limit']})，"
                    f"等待 {wait_time:.0f} 秒..."
                )
                time.sleep(wait_time)

    def get_user_repos(self, username: str) -> List[Dict]:
        """获取指定用户的所有公开仓库"""
        try:
            user = self.github.get_user(username)
            repos = []
            for repo in user.get_repos():
                if not repo.private:
                    repos.append(
                        {
                            "name": repo.name,
                            "full_name": repo.full_name,
                            "url": repo.html_url,
                            "clone_url": repo.clone_url,
                            "description": repo.description,
                            "updated_at": repo.updated_at,
                        }
                    )
            return repos
        except GithubException as e:
            log_err(f"获取用户仓库失败: {e}")
            return []

    def get_org_repos(self, org_name: str) -> List[Dict]:
        """获取指定组织的所有公开仓库"""
        try:
            org = self.github.get_organization(org_name)
            repos = []
            for repo in org.get_repos():
                if not repo.private:
                    repos.append(
                        {
                            "name": repo.name,
                            "full_name": repo.full_name,
                            "url": repo.html_url,
                            "clone_url": repo.clone_url,
                            "description": repo.description,
                            "updated_at": repo.updated_at,
                        }
                    )
            return repos
        except GithubException as e:
            log_err(f"获取组织仓库失败: {e}")
            return []

    def _format_repo_record(self, repo) -> Dict:
        return {
            "name": repo.name,
            "full_name": repo.full_name,
            "url": repo.html_url,
            "clone_url": repo.clone_url,
            "description": repo.description,
            "updated_at": repo.updated_at,
        }

    def search_recent_ai_repos(
        self,
        max_repos: int = MAX_REPOS_PER_SEARCH,
        recent_days: int = RECENT_PUSH_DAYS,
        skip_filter: Optional[Callable[[str], bool]] = None,
        seen_repos: Optional[Set[str]] = None,
    ) -> List[Dict]:
        """
        使用 GitHub /search/repositories（pushed:>= + sort=updated&order=desc）
        专抓最近活跃更新的 AI 公开仓库，按方向均分配额避免单一关键词垄断。
        """
        if max_repos <= 0:
            return []

        all_repos: List[Dict] = []
        seen = seen_repos if seen_repos is not None else set()
        skipped_count = 0
        since_utc = datetime.now(timezone.utc) - timedelta(days=max(1, int(recent_days)))
        queries = AI_REPO_SEARCH_QUERIES
        per_query_quota = max(1, math.ceil(max_repos / max(len(queries), 1)))

        log_info(
            f"通过 /search/repositories 搜索最近 {max(1, int(recent_days))} 天活跃 AI 仓库 "
            f"(目标: {max_repos}, 每方向基础配额: {per_query_quota})"
        )

        rate_limit_hits = 0
        for keyword in queries:
            if len(all_repos) >= max_repos:
                break
            query = build_recent_repo_query(keyword, since_utc)
            for attempt in range(2):
                try:
                    self._throttle_bucket("search", REPO_SEARCH_DELAY_SECONDS)
                    self.wait_for_rate_limit(bucket="search", min_remaining=2)
                    log_scan(f"最新仓库搜索: {query}")

                    results = self.github.search_repositories(
                        query=query,
                        sort="updated",
                        order="desc",
                    )

                    added_this_query = 0
                    inspected = 0
                    for repo in results:
                        inspected += 1
                        if (
                            len(all_repos) >= max_repos
                            or added_this_query >= per_query_quota
                            or inspected > MAX_REPO_SEARCH_ITEMS_PER_QUERY
                        ):
                            break
                        if repo.private or repo.full_name in seen:
                            continue
                        seen.add(repo.full_name)

                        if skip_filter and skip_filter(repo.full_name):
                            skipped_count += 1
                            log_skip(f"  -> 已扫描: {repo.full_name}")
                            continue

                        all_repos.append(self._format_repo_record(repo))
                        added_this_query += 1
                    break
                except GithubException as e:
                    if is_github_rate_limit_error(e):
                        rate_limit_hits += 1
                        if attempt == 0 and rate_limit_hits <= 2:
                            wait_sec = compute_exception_retry_wait_seconds(e)
                            log_wait(
                                f"/search/repositories 触发限流，休眠 {wait_sec:.0f} 秒后重试 '{keyword}'..."
                            )
                            time.sleep(wait_sec)
                            continue
                        log_warn(
                            f"/search/repositories 持续触发限流，停止继续搜索（已收集 {len(all_repos)} 个仓库）"
                        )
                        return all_repos
                    log_warn(f"最新仓库搜索 '{keyword}' 出错: {e}")
                    break

        log_info(
            f"/search/repositories 获取 {len(all_repos)} 个最新活跃未扫仓库（跳过 {skipped_count} 个已扫描）"
        )
        return all_repos

    def _search_ai_repos_by_code(
        self,
        max_repos: int = MAX_REPOS_PER_SEARCH,
        skip_filter: Optional[Callable[[str], bool]] = None,
        seen_repos: Optional[Set[str]] = None,
    ) -> List[Dict]:
        """
        使用 GitHub /search/code 按高精准关键词补充候选仓库：
        - 主动硬节流 >= 7s/次（GitHub code_search 限速 10 次/分钟）；
        - 检查独立的 code_search 桶；
        - 每词限制最多遍历 1 页（30 条）防止 PyGithub 隐式翻多页打光配额；
        - 遇 403/429 限流时强制休眠等待窗口重置后最多重试 1 次，绝不 0 秒连撞。
        """
        if max_repos <= 0:
            return []

        all_repos: List[Dict] = []
        seen = seen_repos if seen_repos is not None else set()
        skipped_count = 0
        per_keyword_quota = max(2, math.ceil(max_repos / max(len(AI_SEARCH_KEYWORDS), 1)))
        rate_limit_hits = 0

        for keyword in AI_SEARCH_KEYWORDS:
            if len(all_repos) >= max_repos:
                break
            for attempt in range(2):
                try:
                    self._throttle_bucket("code_search", CODE_SEARCH_DELAY_SECONDS)
                    self.wait_for_rate_limit(bucket="code_search", min_remaining=1)
                    log_scan(f"代码关键词搜索: {keyword}")

                    query = f"{keyword} in:file"
                    results = self.github.search_code(query)

                    added_this_kw = 0
                    inspected = 0
                    for code in results:
                        inspected += 1
                        if (
                            len(all_repos) >= max_repos
                            or added_this_kw >= per_keyword_quota
                            or inspected > MAX_CODE_SEARCH_ITEMS_PER_KEYWORD
                        ):
                            break

                        repo = code.repository
                        if repo.private or repo.full_name in seen:
                            continue
                        seen.add(repo.full_name)

                        if skip_filter and skip_filter(repo.full_name):
                            skipped_count += 1
                            log_skip(f"  -> 已扫描: {repo.full_name}")
                            continue

                        all_repos.append(self._format_repo_record(repo))
                        added_this_kw += 1
                    break
                except GithubException as e:
                    if is_github_rate_limit_error(e):
                        rate_limit_hits += 1
                        if attempt == 0 and rate_limit_hits <= 2:
                            wait_sec = compute_exception_retry_wait_seconds(e)
                            log_wait(
                                f"/search/code 触发 10次/分 限流，休眠 {wait_sec:.0f} 秒后重试 '{keyword}'..."
                            )
                            time.sleep(wait_sec)
                            continue
                        log_warn(
                            f"/search/code 持续触发限流，立即停止搜索避免风控（已收集 {len(all_repos)} 个仓库）"
                        )
                        return all_repos
                    log_warn(f"代码搜索 '{keyword}' 时出错: {e}")
                    break

        log_info(
            f"/search/code 补充 {len(all_repos)} 个未扫仓库（跳过 {skipped_count} 个已扫描）"
        )
        return all_repos

    def search_ai_repos(
        self,
        max_repos: int = MAX_REPOS_PER_SEARCH,
        skip_filter: Optional[Callable[[str], bool]] = None,
        discovery_mode: str = AUTO_DISCOVERY_MODE,
        recent_days: int = RECENT_PUSH_DAYS,
    ) -> List[Dict]:
        """
        搜索 AI 相关的 GitHub 公开项目：
        - hybrid（默认）：优先通过 /search/repositories 抓取约 70% 最新活跃仓库，再用 /search/code 补齐剩余名额；
        - repos：仅使用 /search/repositories 按 pushed:>= 与 sort=updated 抓最新活跃仓库；
        - code：仅使用 /search/code 搜索代码关键词。
        """
        mode = (discovery_mode or AUTO_DISCOVERY_MODE).strip().lower()
        seen_repos: Set[str] = set()

        if mode == "repos":
            return self.search_recent_ai_repos(
                max_repos=max_repos,
                recent_days=recent_days,
                skip_filter=skip_filter,
                seen_repos=seen_repos,
            )

        if mode == "code":
            return self._search_ai_repos_by_code(
                max_repos=max_repos,
                skip_filter=skip_filter,
                seen_repos=seen_repos,
            )

        # hybrid 模式：优先最新活跃仓库（约 70%），剩余配额（含不足部分）由 Code Search 补齐
        recent_target = max(1, int(math.ceil(max_repos * 0.7)))
        combined = self.search_recent_ai_repos(
            max_repos=recent_target,
            recent_days=recent_days,
            skip_filter=skip_filter,
            seen_repos=seen_repos,
        )

        remaining = max_repos - len(combined)
        if remaining > 0:
            code_repos = self._search_ai_repos_by_code(
                max_repos=remaining,
                skip_filter=skip_filter,
                seen_repos=seen_repos,
            )
            combined.extend(code_repos)

        log_info(f"双源发现汇总: 共获取 {len(combined)} 个待扫描的未扫描仓库 (mode={mode})")
        return combined

    def _is_excluded_path(self, path: str) -> bool:
        parts = [part for part in path.replace("\\", "/").split("/") if part]
        return any(part in self._excluded_dirs for part in parts[:-1])

    def get_repo_files(self, repo_full_name: str, path: str = "") -> List[Dict]:
        """
        获取仓库中的文件列表：
        - 根路径优先使用 Git Trees API（1 次请求拿全量文件树，极大节省配额）；
        - 树截断或指定子路径时降级递归 get_contents，并在进入子目录前先做 EXCLUDED_DIRS 剪枝。
        """
        try:
            repo = self._get_repo(repo_full_name)
        except GithubException as e:
            if is_github_rate_limit_error(e):
                raise CoreRateLimitExceededError(f"获取仓库元数据触发 Core 限流: {e}", remaining=0) from e
            if e.status == 403:
                log_skip("  -> 无权访问 (403 Forbidden)")
            else:
                log_warn(f"获取仓库元数据失败: {e}")
            return []

        if not path:
            try:
                tree = repo.get_git_tree(repo.default_branch, recursive=True)
                if not getattr(tree, "truncated", False):
                    files: List[Dict] = []
                    for element in tree.tree:
                        if element.type != "blob":
                            continue
                        if self._is_excluded_path(element.path):
                            continue
                        size = getattr(element, "size", 0) or 0
                        if size > MAX_FILE_SIZE_BYTES:
                            continue
                        files.append(
                            {
                                "path": element.path,
                                "name": element.path.rsplit("/", 1)[-1],
                                "size": size,
                                "sha": element.sha,
                            }
                        )
                    return files
            except GithubException as e:
                if is_github_rate_limit_error(e):
                    raise CoreRateLimitExceededError(f"获取仓库文件树触发 Core 限流: {e}", remaining=0) from e
                # 空仓库 (409) 或无权访问 (403/404) 直接返回，其他情况降级递归
                if e.status in (403, 404, 409):
                    log_skip(f"  -> 跳过仓库文件树 ({e.status})")
                    return []

        return self._get_repo_files_recursive(repo, path)

    def _get_repo_files_recursive(self, repo, path: str = "") -> List[Dict]:
        try:
            contents = repo.get_contents(path)
            if not isinstance(contents, list):
                contents = [contents]

            files: List[Dict] = []
            for content in contents:
                if content.type == "dir":
                    if content.name in self._excluded_dirs:
                        continue
                    files.extend(self._get_repo_files_recursive(repo, content.path))
                else:
                    size = getattr(content, "size", 0) or 0
                    if size > MAX_FILE_SIZE_BYTES:
                        continue
                    files.append(
                        {
                            "path": content.path,
                            "name": content.name,
                            "download_url": content.download_url,
                            "size": size,
                            "sha": content.sha,
                        }
                    )
            return files
        except GithubException as e:
            if is_github_rate_limit_error(e):
                raise CoreRateLimitExceededError(f"递归列出文件触发 Core 限流: {e}", remaining=0) from e
            if e.status == 403:
                log_skip("  -> 无权访问 (403 Forbidden)")
            else:
                log_warn(f"获取文件列表失败: {e}")
            return []

    def get_file_content(self, repo_full_name: str, file_path: str) -> Optional[str]:
        """获取文件内容（复用缓存的 Repository 对象并跳过超大/二进制文件）。"""
        try:
            repo = self._get_repo(repo_full_name)
            content = repo.get_contents(file_path)
            if isinstance(content, list):
                return None
            if (getattr(content, "size", 0) or 0) > MAX_FILE_SIZE_BYTES:
                return None

            try:
                return content.decoded_content.decode("utf-8")
            except (UnicodeDecodeError, AssertionError):
                return None
        except GithubException as e:
            if is_github_rate_limit_error(e):
                raise CoreRateLimitExceededError(
                    f"读取文件 {repo_full_name}/{file_path} 触发 Core 限流: {e}",
                    remaining=0,
                ) from e
            if e.status not in (403, 404):
                log_warn(f"读取文件失败 {repo_full_name}/{file_path}: {e}")
            return None
