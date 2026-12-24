"""
GitHub 仓库扫描模块（全仓扫描模式）
"""
import time
from datetime import datetime, timezone
from typing import Callable, Dict, List, Optional

from config import (
    AI_SEARCH_KEYWORDS,
    EXCLUDED_DIRS,
    GITHUB_TOKEN,
    MAX_FILE_SIZE_BYTES,
    MAX_REPOS_PER_SEARCH,
    SEARCH_DELAY_SECONDS,
)
from console_logger import log_err, log_info, log_scan, log_skip, log_wait, log_warn

try:
    from github import Github, GithubException
except ImportError:  # 允许仅使用 --events 模式时在无 PyGithub 环境下导入与测试
    Github = None

    class GithubException(Exception):
        def __init__(self, status: int = 0, data: Optional[Dict] = None):
            self.status = status
            self.data = data
            super().__init__(f"GithubException({status})")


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

    def _get_repo(self, repo_full_name: str):
        """缓存 Repository 对象，避免每个文件都额外触发一次 /repos/{owner}/{repo} 请求。"""
        repo = self._repo_cache.get(repo_full_name)
        if repo is None:
            repo = self.github.get_repo(repo_full_name)
            self._repo_cache[repo_full_name] = repo
        return repo

    def get_rate_limit_info(self, bucket: str = "core") -> Dict:
        """获取 API 速率限制信息（支持 core 与 search 桶）。"""
        rate_limit = self.github.get_rate_limit()
        target = getattr(rate_limit, bucket, rate_limit.core)
        return {
            "remaining": target.remaining,
            "limit": target.limit,
            "reset": target.reset,
        }

    def wait_for_rate_limit(self, bucket: str = "core", min_remaining: int = 10):
        """等待速率限制重置（UTC 对齐且带有界等待上限）。"""
        info = self.get_rate_limit_info(bucket=bucket)
        if info["remaining"] < min_remaining:
            wait_time = compute_rate_limit_wait_seconds(info["reset"])
            if wait_time > 0:
                log_wait(f"GitHub {bucket} API 速率限制即将耗尽，等待 {wait_time:.0f} 秒...")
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

    def search_ai_repos(
        self,
        max_repos: int = MAX_REPOS_PER_SEARCH,
        skip_filter: Optional[Callable[[str], bool]] = None,
    ) -> List[Dict]:
        """搜索 AI 相关的 GitHub 项目"""
        all_repos: List[Dict] = []
        seen_repos = set()
        skipped_count = 0

        for keyword in AI_SEARCH_KEYWORDS:
            try:
                log_scan(f"搜索关键词: {keyword}")
                self.wait_for_rate_limit(bucket="search", min_remaining=2)

                query = f"{keyword} in:file"
                results = self.github.search_code(query, order="desc")

                for code in results:
                    if len(all_repos) >= max_repos:
                        break

                    repo = code.repository
                    if repo.private or repo.full_name in seen_repos:
                        continue

                    seen_repos.add(repo.full_name)

                    if skip_filter and skip_filter(repo.full_name):
                        skipped_count += 1
                        log_skip(f"  -> 已扫描: {repo.full_name}")
                        continue

                    all_repos.append(
                        {
                            "name": repo.name,
                            "full_name": repo.full_name,
                            "url": repo.html_url,
                            "clone_url": repo.clone_url,
                            "description": repo.description,
                            "updated_at": repo.updated_at,
                        }
                    )

                time.sleep(SEARCH_DELAY_SECONDS)

                if len(all_repos) >= max_repos:
                    log_info(
                        f"已找到 {len(all_repos)} 个未扫描的仓库（跳过 {skipped_count} 个已扫描）"
                    )
                    break

            except GithubException as e:
                log_warn(f"搜索 '{keyword}' 时出错: {e}")
                continue

        if skipped_count > 0 and len(all_repos) < max_repos:
            log_info(f"找到 {len(all_repos)} 个未扫描的仓库（跳过 {skipped_count} 个已扫描）")

        return all_repos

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
            if e.status not in (403, 404):
                log_warn(f"读取文件失败 {repo_full_name}/{file_path}: {e}")
            return None
