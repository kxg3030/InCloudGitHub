"""
扫描历史管理模块 - 跟踪已扫描的仓库，避免重复扫描
"""
import json
import os
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional
from config import format_app_time, now_app_time
from console_logger import log_info, log_warn


class ScanHistory:
    """扫描历史管理器"""

    def __init__(self, history_file: Optional[str] = None):
        """
        初始化扫描历史管理器

        Args:
            history_file: 历史记录文件路径，默认为 scan_history/scanned_repos.json
        """
        if history_file is None:
            history_dir = Path("scan_history")
            history_dir.mkdir(exist_ok=True)
            self.history_file = history_dir / "scanned_repos.json"
        else:
            self.history_file = Path(history_file)
            self.history_file.parent.mkdir(exist_ok=True, parents=True)

        self.history = self._load_history()

    def _load_history(self) -> Dict:
        """从文件加载扫描历史"""
        if self.history_file.exists():
            try:
                with open(self.history_file, "r", encoding="utf-8") as f:
                    data = json.load(f)
                if isinstance(data, dict) and isinstance(data.get("repos"), dict):
                    return data
                log_warn("扫描历史结构异常，将重新初始化")
            except Exception as e:
                log_warn(f"加载扫描历史失败: {e}，将创建新历史记录")
        return {"repos": {}, "total_scanned": 0, "last_updated": None}

    def _save_history(self):
        """原子保存扫描历史到文件，防止中断损坏 JSON"""
        self.history_file.parent.mkdir(exist_ok=True, parents=True)
        tmp_file = self.history_file.with_name(f".{self.history_file.name}.tmp.{os.getpid()}")
        try:
            with open(tmp_file, "w", encoding="utf-8") as f:
                json.dump(self.history, f, indent=2, ensure_ascii=False)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp_file, self.history_file)
        except Exception as e:
            log_warn(f"保存扫描历史失败: {e}")
            if tmp_file.exists():
                try:
                    tmp_file.unlink()
                except OSError:
                    pass

    def is_scanned(self, repo_full_name: str) -> bool:
        return repo_full_name in self.history["repos"]

    def get_scan_info(self, repo_full_name: str) -> Optional[Dict]:
        return self.history["repos"].get(repo_full_name)

    def mark_as_scanned(
        self,
        repo_full_name: str,
        findings_count: int = 0,
        scan_type: str = "unknown",
    ):
        now_str = format_app_time(now_app_time())
        existing = self.history["repos"].get(repo_full_name, {})
        self.history["repos"][repo_full_name] = {
            "first_scan": existing.get("first_scan", now_str),
            "last_scan": now_str,
            "findings_count": findings_count,
            "scan_type": scan_type,
            "scan_count": existing.get("scan_count", 0) + 1,
        }

        self.history["total_scanned"] = len(self.history["repos"])
        self.history["last_updated"] = now_str
        self._save_history()

    def get_scanned_repos(self) -> List[str]:
        return list(self.history["repos"].keys())

    def get_scanned_count(self) -> int:
        return self.history["total_scanned"]

    def clear_history(self):
        self.history = {"repos": {}, "total_scanned": 0, "last_updated": None}
        self._save_history()
        log_info("扫描历史已清空")

    def remove_repo(self, repo_full_name: str):
        if repo_full_name in self.history["repos"]:
            del self.history["repos"][repo_full_name]
            self.history["total_scanned"] = len(self.history["repos"])
            self.history["last_updated"] = format_app_time(now_app_time())
            self._save_history()
            log_info(f"已从历史记录中移除: {repo_full_name}")
        else:
            log_warn(f"仓库不在历史记录中: {repo_full_name}")

    def get_statistics(self) -> Dict:
        total_findings = sum(
            repo_info.get("findings_count", 0)
            for repo_info in self.history["repos"].values()
        )
        repos_with_findings = sum(
            1
            for repo_info in self.history["repos"].values()
            if repo_info.get("findings_count", 0) > 0
        )
        return {
            "total_scanned": self.history["total_scanned"],
            "total_findings": total_findings,
            "repos_with_findings": repos_with_findings,
            "last_updated": self.history["last_updated"],
        }

    def print_statistics(self):
        stats = self.get_statistics()
        log_info(
            f"扫描历史统计 | 总仓库: {stats['total_scanned']} | "
            f"总命中: {stats['total_findings']} | 有问题仓库: {stats['repos_with_findings']} | "
            f"最后更新: {stats['last_updated'] or 'N/A'}"
        )
