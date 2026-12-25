"""
安全浅克隆本地只读扫描模块
安全边界保障：
1. 严格 URL 白名单校验（防协议逃逸与 git 选项注入，默认仅允许 https://github.com/owner/repo[.git]）；
2. 防交互卡死：GIT_TERMINAL_PROMPT=0、禁用 ASKPASS、单仓 subprocess 超时控制；
3. 安全隔离：结构化 argv (shell=False)、-c core.hooksPath=/dev/null、-c core.symlinks=false、
   -c core.fsmonitor=false、禁用 LFS filter、-c protocol.ext.allow=never、--no-recurse-submodules；
4. 只读磁盘扫描：跳过指向临时目录外的符号链接（防路径穿越）、排除二进制与超限大文件、不执行任何仓库内脚本；
5. 扫完即删：使用 tempfile.TemporaryDirectory + Windows 只读文件清理兜底，每扫完 1 个仓库立即销毁临时目录。
"""
import os
import re
import shutil
import stat
import subprocess
import tempfile
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlparse

from config import (
    MAX_FILE_SIZE_BYTES,
    SHALLOW_CLONE_TIMEOUT_SECONDS,
    format_app_time,
    now_app_time,
)
from console_logger import log_warn
from secret_detector import SecretDetector


_REPO_SEGMENT_RE = re.compile(r"^[A-Za-z0-9_.-]+$")
_ALLOWED_HTTPS_HOSTS = {"github.com"}


class ShallowCloneError(RuntimeError):
    """浅克隆输入非法或运行异常。"""


def normalize_and_validate_clone_url(
    raw_url: str,
    allow_local_file: bool = False,
) -> Tuple[str, str, str]:
    """
    校验并标准化仓库地址，返回 (repo_full_name, repo_url, clone_url)。
    生产模式下仅允许 https://github.com/<owner>/<repo>[.git]，彻底阻止 file://、ext::、ssh:// 与参数注入。
    """
    if not isinstance(raw_url, str):
        raise ShallowCloneError("仓库地址必须为字符串")
    cleaned = raw_url.strip()
    if not cleaned or cleaned.startswith("-") or any(ch in cleaned for ch in ("\r", "\n", "\x00")):
        raise ShallowCloneError(f"非法仓库地址: {raw_url!r}")

    # 支持简写 owner/repo
    if "://" not in cleaned and not allow_local_file:
        parts = cleaned.rstrip("/").split("/")
        if len(parts) == 2 and all(_REPO_SEGMENT_RE.match(p) for p in parts):
            owner, repo = parts[0], parts[1].removesuffix(".git")
            if owner not in (".", "..") and repo not in (".", "..") and repo:
                full_name = f"{owner}/{repo}"
                return full_name, f"https://github.com/{full_name}", f"https://github.com/{full_name}.git"
        raise ShallowCloneError(f"仅支持 https://github.com/owner/repo 或 owner/repo 格式: {raw_url!r}")

    parsed = urlparse(cleaned)

    is_windows_drive = bool(re.match(r"^[A-Za-z]:[\\/]", cleaned))
    if allow_local_file and (parsed.scheme in ("", "file") or is_windows_drive):
        if parsed.scheme == "file":
            local_path = Path(
                parsed.path.lstrip("/")
                if os.name == "nt" and re.match(r"^/[A-Za-z]:", parsed.path)
                else parsed.path
            )
        else:
            local_path = Path(cleaned)
        repo_name = local_path.name.removesuffix(".git") or "local-repo"
        full_name = f"local/{repo_name}"
        return full_name, f"https://github.com/{full_name}", str(local_path)

    if parsed.scheme != "https":
        raise ShallowCloneError(f"出于安全限制，仅允许 https 协议克隆，拒绝: {parsed.scheme!r}")
    if parsed.username or parsed.password:
        raise ShallowCloneError("仓库 URL 不允许内嵌凭据")
    host = (parsed.hostname or "").lower()
    if host not in _ALLOWED_HTTPS_HOSTS:
        raise ShallowCloneError(f"仅允许白名单主机 ({', '.join(sorted(_ALLOWED_HTTPS_HOSTS))})，拒绝: {host!r}")

    path_parts = [p for p in parsed.path.strip("/").split("/") if p]
    if len(path_parts) != 2:
        raise ShallowCloneError(f"GitHub 仓库路径格式错误，应为 /owner/repo: {raw_url!r}")

    owner = path_parts[0]
    repo = path_parts[1].removesuffix(".git")
    if (
        not repo
        or owner in (".", "..")
        or repo in (".", "..")
        or not _REPO_SEGMENT_RE.match(owner)
        or not _REPO_SEGMENT_RE.match(repo)
    ):
        raise ShallowCloneError(f"仓库名包含非法字符: {raw_url!r}")

    full_name = f"{owner}/{repo}"
    repo_url = f"https://github.com/{full_name}"
    clone_url = f"{repo_url}.git"
    return full_name, repo_url, clone_url


def _force_remove_readonly(func, path, _exc_info):
    """Windows 下清理 .git/objects/pack 等只读文件的兜底回调。"""
    try:
        os.chmod(path, stat.S_IWRITE)
        func(path)
    except OSError:
        pass


def _safe_rmtree(path: Path):
    if not path.exists():
        return
    if os.name == "nt":
        # Python 3.12+ 支持 onexc，同时兼容 3.10 的 onerror
        shutil.rmtree(path, onerror=_force_remove_readonly)
    else:
        shutil.rmtree(path, ignore_errors=True)


def _is_within_directory(root_resolved: Path, candidate: Path) -> bool:
    try:
        resolved = candidate.resolve(strict=True)
        resolved.relative_to(root_resolved)
        return True
    except (OSError, ValueError):
        return False


class ShallowCloneScanner:
    """安全浅克隆 + 本地只读扫描器。"""

    def __init__(
        self,
        detector: Optional[SecretDetector] = None,
        clone_timeout_seconds: int = SHALLOW_CLONE_TIMEOUT_SECONDS,
        max_file_size_bytes: int = MAX_FILE_SIZE_BYTES,
        allow_local_file: bool = False,
    ):
        self.detector = detector if detector is not None else SecretDetector()
        self.clone_timeout_seconds = max(5, int(clone_timeout_seconds))
        self.max_file_size_bytes = max(1024, int(max_file_size_bytes))
        self.allow_local_file = allow_local_file

    def build_safe_git_env(self) -> Dict[str, str]:
        """构造防交互、禁 LFS smudge 与禁系统配置干扰的子进程环境。"""
        env = os.environ.copy()
        env["GIT_TERMINAL_PROMPT"] = "0"
        env["GIT_ASKPASS"] = ""
        env["SSH_ASKPASS"] = ""
        env["GIT_LFS_SKIP_SMUDGE"] = "1"
        env["GIT_CONFIG_NOSYSTEM"] = "1"
        return env

    def build_git_clone_command(
        self,
        clone_url: str,
        target_dir: str,
        use_blob_filter: bool = True,
    ) -> List[str]:
        """构造结构化安全 git clone 命令参数（严禁 shell=True）。"""
        cmd = [
            "git",
            "-c", "core.hooksPath=/dev/null",
            "-c", "core.symlinks=false",
            "-c", "core.fsmonitor=false",
            "-c", "filter.lfs.smudge=",
            "-c", "filter.lfs.process=",
            "-c", "filter.lfs.required=false",
            "-c", "protocol.ext.allow=never",
        ]
        if not self.allow_local_file:
            cmd.extend(["-c", "protocol.file.allow=never"])

        cmd.extend(
            [
                "clone",
                "--depth=1",
                "--single-branch",
                "--no-tags",
                "--no-recurse-submodules",
                "--quiet",
            ]
        )
        if use_blob_filter:
            cmd.append(f"--filter=blob:limit={self.max_file_size_bytes}")

        cmd.extend(["--", clone_url, target_dir])
        return cmd

    def _run_clone(self, clone_url: str, target_dir: str) -> Tuple[bool, str]:
        """执行浅克隆；若远端不支持 --filter 则自动降级不带 --filter 重试一次。"""
        env = self.build_safe_git_env()

        for attempt, use_filter in enumerate((True, False)):
            cmd = self.build_git_clone_command(
                clone_url=clone_url,
                target_dir=target_dir,
                use_blob_filter=use_filter,
            )
            try:
                proc = subprocess.run(
                    cmd,
                    shell=False,
                    env=env,
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=self.clone_timeout_seconds,
                )
            except FileNotFoundError:
                log_warn("未检测到 git 可执行文件，无法使用浅克隆模式")
                return False, "git_not_found"
            except subprocess.TimeoutExpired:
                log_warn(f"浅克隆超时 (>{self.clone_timeout_seconds}s): {clone_url}")
                return False, "clone_timeout"

            if proc.returncode == 0:
                return True, "ok"

            stderr_text = (proc.stderr or "").strip()
            stderr_lower = stderr_text.lower()
            filter_unsupported = (
                use_filter
                and attempt == 0
                and (
                    "filtering not recognized" in stderr_lower
                    or "does not support filtering" in stderr_lower
                    or "filter" in stderr_lower and "not supported" in stderr_lower
                )
            )
            if filter_unsupported:
                # 清理残留目标目录后回退为普通 --depth=1 重试
                _safe_rmtree(Path(target_dir))
                continue

            short_err = stderr_text.splitlines()[-1][:200] if stderr_text else f"exit={proc.returncode}"
            log_warn(f"浅克隆失败 ({short_err}): {clone_url}")
            return False, "clone_failed"

        return False, "clone_failed"

    def scan_directory(
        self,
        root_dir: Path,
        repo_full_name: str,
        repo_url: str,
    ) -> List[Dict]:
        """
        对已克隆的本地目录执行严格只读扫描：
        - 不跟随符号链接（followlinks=False）；
        - 显式跳过任何指向临时目录之外的符号链接（防路径穿越）；
        - 原地剪枝 .git / node_modules 等排除目录；
        - 跳过二进制文件与超过 MAX_FILE_SIZE_BYTES 的文件。
        """
        root_resolved = root_dir.resolve()
        excluded_dirs = set(self.detector.excluded_dirs)
        excluded_dirs.add(".git")
        scan_time = format_app_time(now_app_time())
        findings: List[Dict] = []

        for dirpath, dirnames, filenames in os.walk(root_resolved, topdown=True, followlinks=False):
            current_dir = Path(dirpath)

            # 原地剪枝：排除目录 + 跳过目录符号链接
            kept_dirs: List[str] = []
            for dname in dirnames:
                if dname in excluded_dirs:
                    continue
                candidate_dir = current_dir / dname
                if candidate_dir.is_symlink():
                    continue
                kept_dirs.append(dname)
            dirnames[:] = kept_dirs

            for fname in filenames:
                file_path = current_dir / fname

                # 防路径穿越：检查符号链接是否指向临时目录外
                if file_path.is_symlink():
                    if not _is_within_directory(root_resolved, file_path):
                        continue
                    # 即使是内部符号链接也不重复扫描，避免循环或重复计数
                    continue

                try:
                    rel_path = file_path.relative_to(root_resolved).as_posix()
                except ValueError:
                    continue

                if not self.detector.should_scan_file(rel_path):
                    continue

                try:
                    stat_res = file_path.lstat()
                except OSError:
                    continue
                if not stat.S_ISREG(stat_res.st_mode):
                    continue
                if stat_res.st_size == 0 or stat_res.st_size > self.max_file_size_bytes:
                    continue

                # 只读读取原始字节并跳过含空字节的二进制文件
                try:
                    with open(file_path, "rb") as f:
                        raw_bytes = f.read(self.max_file_size_bytes + 1)
                except OSError:
                    continue

                if len(raw_bytes) > self.max_file_size_bytes or b"\x00" in raw_bytes:
                    continue

                try:
                    text = raw_bytes.decode("utf-8")
                except UnicodeDecodeError:
                    continue

                secrets = self.detector.detect_secrets_in_text(text, file_path=rel_path)
                for secret in secrets:
                    secret["repo_url"] = repo_url
                    secret["repo_name"] = repo_full_name
                    secret["scan_time"] = scan_time
                    findings.append(secret)

        findings = self.detector.deduplicate_findings(findings)
        findings = self.detector.filter_high_confidence(findings)
        return findings

    def scan_repo(
        self,
        raw_url: str,
        repo_full_name: Optional[str] = None,
        repo_url: Optional[str] = None,
    ) -> Tuple[List[Dict], str]:
        """
        浅克隆单个仓库至临时目录 -> 只读扫描 -> 立即销毁临时目录。
        返回 (findings, status_tag)，status_tag 为 ok / invalid_url / clone_timeout / clone_failed / git_not_found。
        """
        try:
            norm_name, norm_repo_url, norm_clone_url = normalize_and_validate_clone_url(
                raw_url,
                allow_local_file=self.allow_local_file,
            )
        except ShallowCloneError as exc:
            log_warn(f"跳过非法仓库地址: {exc}")
            return [], "invalid_url"

        effective_name = repo_full_name or norm_name
        effective_repo_url = repo_url or norm_repo_url

        with tempfile.TemporaryDirectory(prefix="incloud_shallow_") as tmp_root:
            repo_dir = Path(tmp_root) / "repo"
            try:
                ok, status = self._run_clone(norm_clone_url, str(repo_dir))
                if not ok:
                    return [], status
                findings = self.scan_directory(
                    root_dir=repo_dir,
                    repo_full_name=effective_name,
                    repo_url=effective_repo_url,
                )
                return findings, "ok"
            finally:
                # 显式先清理可能存在只读属性的 .git 对象，确保 Windows 下 TemporaryDirectory 退出不报错不残留
                _safe_rmtree(repo_dir)
