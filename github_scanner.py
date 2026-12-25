"""
GitHub 仓库扫描模块（全仓扫描模式）
"""
import math
import os
import time
from datetime import datetime, timedelta, timezone
from typing import Callable, Dict, List, Optional, Set, Tuple
from urllib.parse import quote, urlparse

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

from config import (
    AI_FILE_SCOPED_CODE_QUERIES,
    AI_REPO_SEARCH_QUERIES,
    AI_SEARCH_KEYWORDS,
    AUTO_DISCOVERY_MODE,
    CODE_SEARCH_DELAY_SECONDS,
    CORE_MIN_RATE_LIMIT_REMAINING,
    EXCLUDED_DIRS,
    GITHUB_TOKEN,
    MAX_CODE_SEARCH_ITEMS_PER_KEYWORD,
    MAX_FILE_SIZE_BYTES,
    MAX_RECURSIVE_DIR_CALLS,
    MAX_REPO_SEARCH_ITEMS_PER_QUERY,
    MAX_REPOS_PER_SEARCH,
    RECENT_PUSH_DAYS,
    REPO_SEARCH_DELAY_SECONDS,
    SEARCH_RATE_LIMIT_FALLBACK_SLEEP,
    configure_network_proxy,
    parse_github_tokens,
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


def build_transient_http_retry() -> Retry:
    """
    构造有界瞬断重试策略：
    - 仅重试瞬时连接/TLS 断流与 500/502/503/504 网关异常；
    - 绝不自动盲重试 403/429 速率限制，避免短时间连撞风控。
    """
    return Retry(
        total=3,
        connect=3,
        read=2,
        status=2,
        backoff_factor=1.0,
        status_forcelist=(500, 502, 503, 504),
        allowed_methods=frozenset(["GET", "HEAD"]),
        raise_on_status=False,
    )


def _sanitize_proxy_for_log(raw_url: str) -> str:
    """脱敏代理 URL 中的认证信息，日志仅保留 scheme://host:port。"""
    if not raw_url:
        return ""
    parsed = urlparse(raw_url)
    if not parsed.hostname:
        return "<configured-proxy>"
    host = f"[{parsed.hostname}]" if ":" in parsed.hostname else parsed.hostname
    port = f":{parsed.port}" if parsed.port else ""
    scheme = parsed.scheme or "http"
    return f"{scheme}://{host}{port}"


def format_network_error_hint(exc: Exception) -> str:
    """将常见 SSLEOFError / ProxyError 转换为直观的中文排障提示（不泄露任何凭据）。"""
    text = str(exc)
    lower = text.lower()
    active_proxy = _sanitize_proxy_for_log(os.getenv("HTTPS_PROXY") or os.getenv("HTTP_PROXY") or "")
    if "unexpected_eof_while_reading" in lower or "ssl" in lower:
        if active_proxy:
            return (
                f"访问 GitHub 发生 SSL 连接中断 ({type(exc).__name__})。"
                f"当前已配置代理 {active_proxy}，请确认代理端口已启动且使用 http:// 协议头（勿用 https://）。"
            )
        return (
            f"直连 api.github.com 发生 SSL 握手断流 ({type(exc).__name__})。"
            "常见于本机未开启代理或未配置环境变量，请在 .env 中取消注释并设置 "
            "HTTP_PROXY=http://127.0.0.1:<代理端口> 与 HTTPS_PROXY=http://127.0.0.1:<代理端口> 后重试。"
        )
    if "proxy" in lower:
        return f"代理连接失败 ({type(exc).__name__})，请检查 .env 中的 HTTP_PROXY / HTTPS_PROXY 地址与端口是否存活。"
    return f"GitHub 网络请求异常 ({type(exc).__name__}): {text[:180]}"


_HIGH_VALUE_FILE_MARKERS = (
    ".env",
    "secret",
    "credential",
    "token",
    "apikey",
    "api_key",
    "key",
)
_CONFIG_FILE_MARKERS = (
    "config",
    "setting",
    "docker-compose",
    "application.",
    "appsettings",
)
_CONFIG_EXTENSIONS = (
    ".env",
    ".yml",
    ".yaml",
    ".toml",
    ".ini",
    ".conf",
    ".cfg",
    ".properties",
    ".json",
)
_CODE_EXTENSIONS = (
    ".py",
    ".ts",
    ".tsx",
    ".js",
    ".jsx",
    ".mjs",
    ".cjs",
    ".go",
    ".java",
    ".kt",
    ".cs",
    ".rb",
    ".php",
    ".rs",
    ".sh",
    ".ps1",
    ".bat",
    ".ipynb",
)


def prioritize_repo_files(files: List[Dict]) -> List[Dict]:
    """
    按密钥泄露概率对单仓文件排序（纯函数）：
    0: .env / secret / credential / token / key 等高危文件名
    1: 配置文件（config/settings/.yaml/.toml/.json 等）
    2: 业务源码文件（.py/.ts/.js/.go/.ipynb 等）
    3: 其余文本与文档文件（.md/.txt 等）
    同优先级内按目录更浅、体积更小优先，确保大仓截断时优先覆盖最可能含密钥的文件。
    """
    def _sort_key(item: Dict) -> Tuple[int, int, int, str]:
        raw_path = str(item.get("path") or "")
        normalized = raw_path.replace("\\", "/")
        lower_path = normalized.lower()
        name = lower_path.rsplit("/", 1)[-1]
        depth = normalized.count("/")
        size = int(item.get("size") or 0)

        if name.startswith(".env") or any(marker in name for marker in _HIGH_VALUE_FILE_MARKERS):
            tier = 0
        elif (
            any(marker in name for marker in _CONFIG_FILE_MARKERS)
            or any(name.endswith(ext) for ext in _CONFIG_EXTENSIONS)
        ):
            tier = 1
        elif any(name.endswith(ext) for ext in _CODE_EXTENSIONS):
            tier = 2
        else:
            tier = 3
        return (tier, depth, size, lower_path)

    return sorted(files, key=_sort_key)


_CODE_SEARCH_QUALIFIERS = ("filename:", "extension:", "in:file", "path:")


def build_code_search_query(term: str) -> str:
    """
    构造兼容 GitHub REST /search/code 旧版引擎的查询字符串：
    - 已含 filename:/extension:/in:file 等限定符的精准查询直接透传；
    - 纯关键词自动补全 `in:file`。
    """
    cleaned = term.strip()
    lowered = cleaned.lower()
    if any(q in lowered for q in _CODE_SEARCH_QUALIFIERS):
        return cleaned
    return f"{cleaned} in:file"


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

    def __init__(self, token: str = GITHUB_TOKEN, tokens: Optional[List[str]] = None):
        """
        初始化 GitHub 扫描器（支持单 Token 或多 Token 轮换池，且支持 raw.githubusercontent.com 直链省配额下载）

        Args:
            token: GitHub Personal Access Token（也支持逗号分隔的多 Token 字符串）
            tokens: 可选多 Token 列表
        """
        resolved_tokens = list(tokens or [])
        if not resolved_tokens:
            resolved_tokens = parse_github_tokens(token if "," in str(token or "") else "", token)
        if not resolved_tokens:
            raise ValueError("GitHub Token is required. Please set GITHUB_TOKEN in .env file")
        if Github is None:
            raise ImportError("PyGithub 未安装，请执行 pip install -r requirements.txt")

        configure_network_proxy()
        self._tokens: List[str] = resolved_tokens
        self._clients: List[object] = [
            Github(tok, timeout=30, retry=build_transient_http_retry()) for tok in self._tokens
        ]
        self._client_index = 0
        self.github = self._clients[0]
        self._repo_cache: Dict[str, object] = {}
        self._branch_cache: Dict[str, str] = {}
        self._excluded_dirs = set(EXCLUDED_DIRS)
        self._last_request_mono: Dict[str, float] = {}
        self._raw_session = requests.Session()
        adapter = HTTPAdapter(max_retries=build_transient_http_retry())
        self._raw_session.mount("https://", adapter)
        self._raw_session.mount("http://", adapter)
        self._raw_session.headers.update({"User-Agent": "InCloudGitHub-Scanner/2.1"})

    def rotate_token(self) -> bool:
        """在多 Token 池中轮换到下一个 GitHub 客户端；单 Token 时返回 False。"""
        clients = getattr(self, "_clients", None)
        if not clients or len(clients) <= 1:
            return False
        self._client_index = (getattr(self, "_client_index", 0) + 1) % len(clients)
        self.github = clients[self._client_index]
        return True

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

    def wait_for_rate_limit(
        self,
        bucket: str = "core",
        min_remaining: int = 10,
        deadline_monotonic: Optional[float] = None,
    ) -> bool:
        """
        等待速率限制重置（UTC 对齐且带有界等待上限）。
        返回 True 表示可以继续请求，返回 False 表示超出时间窗口或网络/SSL 不可达应提前中止。
        """
        try:
            info = self.get_rate_limit_info(bucket=bucket)
        except requests.RequestException as exc:
            log_err(format_network_error_hint(exc))
            return False

        if info["remaining"] < min_remaining:
            wait_time = compute_rate_limit_wait_seconds(info["reset"], buffer_seconds=5)
            if wait_time > 0:
                if deadline_monotonic is not None:
                    remaining_budget = deadline_monotonic - time.monotonic()
                    if remaining_budget <= 0 or wait_time > remaining_budget:
                        log_warn(
                            f"GitHub {bucket} API 需等待 {wait_time:.0f}s 超出本轮剩余时间窗口，"
                            "提前结束等待以保存当前结果"
                        )
                        return False
                log_wait(
                    f"GitHub {bucket} API 剩余配额不足 ({info['remaining']}/{info['limit']})，"
                    f"等待 {wait_time:.0f} 秒..."
                )
                time.sleep(wait_time)
        return True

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
        except requests.RequestException as e:
            log_err(format_network_error_hint(e))
            return []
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
        except requests.RequestException as e:
            log_err(format_network_error_hint(e))
            return []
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
        deadline_monotonic: Optional[float] = None,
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
            if deadline_monotonic is not None and time.monotonic() >= deadline_monotonic:
                log_warn("/search/repositories 达到本轮时间窗口上限，提前结束仓库发现")
                break
            query = build_recent_repo_query(keyword, since_utc)
            for attempt in range(2):
                try:
                    self._throttle_bucket("search", REPO_SEARCH_DELAY_SECONDS)
                    if self.wait_for_rate_limit(
                        bucket="search",
                        min_remaining=2,
                        deadline_monotonic=deadline_monotonic,
                    ) is False:
                        return all_repos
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
                        if deadline_monotonic is not None and time.monotonic() >= deadline_monotonic:
                            return all_repos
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
                            if deadline_monotonic is not None and (
                                time.monotonic() + wait_sec > deadline_monotonic
                            ):
                                log_warn(
                                    f"/search/repositories 限流退避 ({wait_sec:.0f}s) 超出剩余时间窗口，停止搜索"
                                )
                                return all_repos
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
                except requests.RequestException as e:
                    log_err(format_network_error_hint(e))
                    return all_repos

        log_info(
            f"/search/repositories 获取 {len(all_repos)} 个最新活跃未扫仓库（跳过 {skipped_count} 个已扫描）"
        )
        return all_repos

    def _search_ai_repos_by_code(
        self,
        max_repos: int = MAX_REPOS_PER_SEARCH,
        skip_filter: Optional[Callable[[str], bool]] = None,
        seen_repos: Optional[Set[str]] = None,
        deadline_monotonic: Optional[float] = None,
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
        # 精准文件限定查询（filename:.env / extension:json,yml）优先于宽泛关键词，去重保序
        search_terms: List[str] = list(dict.fromkeys([*AI_FILE_SCOPED_CODE_QUERIES, *AI_SEARCH_KEYWORDS]))
        per_keyword_quota = max(2, math.ceil(max_repos / max(len(search_terms), 1)))
        rate_limit_hits = 0

        for keyword in search_terms:
            if len(all_repos) >= max_repos:
                break
            if deadline_monotonic is not None and time.monotonic() >= deadline_monotonic:
                log_warn("/search/code 达到本轮时间窗口上限，提前结束代码搜索")
                break
            for attempt in range(2):
                try:
                    self._throttle_bucket("code_search", CODE_SEARCH_DELAY_SECONDS)
                    if self.wait_for_rate_limit(
                        bucket="code_search",
                        min_remaining=1,
                        deadline_monotonic=deadline_monotonic,
                    ) is False:
                        return all_repos
                    query = build_code_search_query(keyword)
                    log_scan(f"代码关键词搜索: {query}")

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
                        if deadline_monotonic is not None and time.monotonic() >= deadline_monotonic:
                            return all_repos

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
                            if deadline_monotonic is not None and (
                                time.monotonic() + wait_sec > deadline_monotonic
                            ):
                                log_warn(
                                    f"/search/code 限流退避 ({wait_sec:.0f}s) 超出剩余时间窗口，停止搜索"
                                )
                                return all_repos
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
                except requests.RequestException as e:
                    log_err(format_network_error_hint(e))
                    return all_repos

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
        deadline_monotonic: Optional[float] = None,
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
                deadline_monotonic=deadline_monotonic,
            )

        if mode == "code":
            return self._search_ai_repos_by_code(
                max_repos=max_repos,
                skip_filter=skip_filter,
                seen_repos=seen_repos,
                deadline_monotonic=deadline_monotonic,
            )

        # hybrid 模式：优先最新活跃仓库（约 70%），剩余配额（含不足部分）由 Code Search 补齐
        recent_target = max(1, int(math.ceil(max_repos * 0.7)))
        combined = self.search_recent_ai_repos(
            max_repos=recent_target,
            recent_days=recent_days,
            skip_filter=skip_filter,
            seen_repos=seen_repos,
            deadline_monotonic=deadline_monotonic,
        )

        remaining = max_repos - len(combined)
        if remaining > 0 and (
            deadline_monotonic is None or time.monotonic() < deadline_monotonic
        ):
            code_repos = self._search_ai_repos_by_code(
                max_repos=remaining,
                skip_filter=skip_filter,
                seen_repos=seen_repos,
                deadline_monotonic=deadline_monotonic,
            )
            combined.extend(code_repos)

        log_info(f"双源发现汇总: 共获取 {len(combined)} 个待扫描的未扫描仓库 (mode={mode})")
        return combined

    def _is_excluded_path(self, path: str) -> bool:
        parts = [part for part in path.replace("\\", "/").split("/") if part]
        return any(part in self._excluded_dirs for part in parts[:-1])

    def get_repo_files(
        self,
        repo_full_name: str,
        path: str = "",
        deadline_monotonic: Optional[float] = None,
        max_dir_calls: int = MAX_RECURSIVE_DIR_CALLS,
    ) -> List[Dict]:
        """
        获取仓库中的文件列表：
        - 根路径优先使用 Git Trees API（1 次请求拿全量文件树，极大节省配额）；
        - 树截断或指定子路径时降级递归 get_contents，受 max_dir_calls 与 deadline_monotonic 双重保护，
          并在进入子目录前先做 EXCLUDED_DIRS 剪枝，防止超大仓库无限递归卡死。
        """
        if deadline_monotonic is not None and time.monotonic() >= deadline_monotonic:
            return []

        try:
            repo = self._get_repo(repo_full_name)
        except requests.RequestException as e:
            log_err(format_network_error_hint(e))
            return []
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
                default_branch = getattr(repo, "default_branch", None) or "main"
                branch_cache = getattr(self, "_branch_cache", None)
                if isinstance(branch_cache, dict):
                    branch_cache[repo_full_name] = default_branch
                tree = repo.get_git_tree(default_branch, recursive=True)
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
                log_warn(
                    f"  -> 仓库 {repo_full_name} 文件树过大已被 GitHub 截断，"
                    f"降级为受限递归列目录（上限 {max_dir_calls} 个目录）"
                )
            except GithubException as e:
                if is_github_rate_limit_error(e):
                    raise CoreRateLimitExceededError(f"获取仓库文件树触发 Core 限流: {e}", remaining=0) from e
                # 空仓库 (409) 或无权访问 (403/404) 直接返回，其他情况降级递归
                if e.status in (403, 404, 409):
                    log_skip(f"  -> 跳过仓库文件树 ({e.status})")
                    return []

        budget = {"remaining_dir_calls": max(1, int(max_dir_calls)), "truncated": False}
        return self._get_repo_files_recursive(
            repo,
            path,
            deadline_monotonic=deadline_monotonic,
            budget=budget,
        )

    def _get_repo_files_recursive(
        self,
        repo,
        path: str = "",
        deadline_monotonic: Optional[float] = None,
        budget: Optional[Dict] = None,
    ) -> List[Dict]:
        if deadline_monotonic is not None and time.monotonic() >= deadline_monotonic:
            return []
        if budget is not None:
            if budget["remaining_dir_calls"] <= 0:
                budget["truncated"] = True
                return []
            budget["remaining_dir_calls"] -= 1

        try:
            contents = repo.get_contents(path)
            if not isinstance(contents, list):
                contents = [contents]

            files: List[Dict] = []
            subdirs = []
            # 先收当前目录的文件，再按预算遍历子目录，确保根目录 .env / 配置文件最先进入列表
            for content in contents:
                if content.type == "dir":
                    if content.name in self._excluded_dirs:
                        continue
                    subdirs.append(content)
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

            for subdir in subdirs:
                if deadline_monotonic is not None and time.monotonic() >= deadline_monotonic:
                    break
                if budget is not None and budget["remaining_dir_calls"] <= 0:
                    budget["truncated"] = True
                    break
                files.extend(
                    self._get_repo_files_recursive(
                        repo,
                        subdir.path,
                        deadline_monotonic=deadline_monotonic,
                        budget=budget,
                    )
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

    def _fetch_raw_file_content(
        self,
        repo_full_name: str,
        file_path: str,
        branch: str,
    ) -> Tuple[bool, Optional[str]]:
        """
        通过 raw.githubusercontent.com 直链下载公开仓库文件内容（不消耗 GitHub REST Core 5000/h 配额）。
        返回 (handled, content)：
        - handled=True 表示已得到明确结果（成功返回文本，或 404/二进制/超限无需回退）；
        - handled=False 表示网络异常或非预期状态码，调用方回退至 PyGithub get_contents()。
        """
        session = getattr(self, "_raw_session", None)
        if session is None:
            return False, None

        encoded_path = "/".join(quote(seg, safe="") for seg in file_path.lstrip("/").split("/"))
        url = f"https://raw.githubusercontent.com/{repo_full_name}/{quote(branch, safe='')}/{encoded_path}"
        try:
            with session.get(url, timeout=(6.0, 15.0), stream=True) as resp:
                if resp.status_code == 404:
                    return True, None
                if resp.status_code != 200:
                    return False, None
                content_len = resp.headers.get("Content-Length")
                if content_len:
                    try:
                        if int(content_len) > MAX_FILE_SIZE_BYTES:
                            return True, None
                    except ValueError:
                        pass
                chunks: List[bytes] = []
                total = 0
                for chunk in resp.iter_content(chunk_size=16384):
                    if not chunk:
                        continue
                    total += len(chunk)
                    if total > MAX_FILE_SIZE_BYTES:
                        return True, None
                    chunks.append(chunk)
                raw_bytes = b"".join(chunks)
                if b"\x00" in raw_bytes[:1024]:
                    return True, None
                try:
                    return True, raw_bytes.decode("utf-8")
                except UnicodeDecodeError:
                    return True, None
        except requests.RequestException:
            return False, None

    def get_file_content(self, repo_full_name: str, file_path: str) -> Optional[str]:
        """
        获取文件内容：
        1. 优先通过 raw.githubusercontent.com 直链下载（零 Core API 配额消耗）；
        2. 失败或私有仓无权直连时自动回退到 PyGithub get_contents() API。
        """
        branch_cache = getattr(self, "_branch_cache", None)
        branch = branch_cache.get(repo_full_name) if isinstance(branch_cache, dict) else None
        if not branch:
            repo_cached = self._repo_cache.get(repo_full_name)
            if repo_cached is not None:
                branch = getattr(repo_cached, "default_branch", None)
        if branch:
            handled, text = self._fetch_raw_file_content(repo_full_name, file_path, branch)
            if handled:
                return text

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
        except requests.RequestException as e:
            log_warn(format_network_error_hint(e))
            return None
        except GithubException as e:
            if is_github_rate_limit_error(e):
                if self.rotate_token():
                    log_warn("当前 Token 触发 Core 限流，已轮换到 Token 池中的下一个 Token")
                raise CoreRateLimitExceededError(
                    f"读取文件 {repo_full_name}/{file_path} 触发 Core 限流: {e}",
                    remaining=0,
                ) from e
            if e.status not in (403, 404):
                log_warn(f"读取文件失败 {repo_full_name}/{file_path}: {e}")
            return None
