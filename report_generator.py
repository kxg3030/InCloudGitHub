"""
报告生成模块（极简直观纯文本格式，无多余 Unicode 图标）
"""
import json
import os
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional
from config import (
    MASK_SECRETS,
    OUTPUT_DIR,
    format_app_filename_ts,
    format_app_time,
    get_app_timezone_label,
    now_app_time,
    to_app_timezone,
)
from secret_detector import SecretDetector


_MAX_LINE_PREVIEW_CHARS = 500


class ReportGenerator:
    """扫描报告生成器"""

    def __init__(
        self,
        output_dir: Optional[str] = None,
        mask_secrets: Optional[bool] = None,
    ):
        """
        初始化报告生成器

        Args:
            output_dir: 输出目录（为 None 时实时读取 OUTPUT_DIR 环境变量）
            mask_secrets: 是否对密钥和代码行做掩码脱敏（默认 False，不脱敏）
        """
        resolved_dir = output_dir if output_dir is not None else os.getenv("OUTPUT_DIR", OUTPUT_DIR)
        self.output_dir = resolved_dir
        self.mask_secrets = MASK_SECRETS if mask_secrets is None else mask_secrets
        self._ensure_output_dir()

    def _ensure_output_dir(self):
        """确保输出目录存在"""
        os.makedirs(self.output_dir, exist_ok=True)

    def build_report_path(self, scan_start_time: Optional[datetime] = None) -> str:
        """为单次运行固定生成一个报告文件路径（使用目标时区命名），供增量刷新与最终收尾复用同一文件。"""
        ts = format_app_filename_ts(scan_start_time)
        return os.path.join(self.output_dir, f"scan_resp_report_{ts}.txt")

    def generate_report(
        self,
        scan_results: List[Dict],
        scan_start_time: datetime,
        scan_type: str = "auto",
        output_path: Optional[str] = None,
    ) -> str:
        """
        生成简洁直观的纯文本扫描报告（原子写入，防止中途强杀导致半截报告）：
        仅保留时间、仓库地址、文件路径、匹配规则与关键代码片段，不包含多余图标或框线。
        """
        self._ensure_output_dir()
        report_time = now_app_time()
        start_time = to_app_timezone(scan_start_time)
        if output_path:
            filepath = str(output_path)
            parent = os.path.dirname(filepath)
            if parent:
                os.makedirs(parent, exist_ok=True)
        else:
            timestamp = format_app_filename_ts(report_time)
            filename = f"scan_resp_report_{timestamp}.txt"
            filepath = os.path.join(self.output_dir, filename)

        duration = max(0.0, (report_time - start_time).total_seconds())
        duration_str = (
            f"{int(duration // 60)}分{int(duration % 60)}秒"
            if duration >= 60
            else f"{int(duration)}秒"
        )
        repos_count = len({r.get("repo_url") for r in scan_results}) if scan_results else 0
        tz_label = get_app_timezone_label()

        lines: List[str] = [
            "InCloudGitHub 扫描报告",
            f"扫描时间: {format_app_time(start_time)} - {format_app_time(report_time)} ({tz_label}, 耗时 {duration_str})",
            f"扫描类型: {self._format_scan_type(scan_type)}",
            f"命中数: {len(scan_results)} | 涉及仓库: {repos_count}",
            "",
        ]

        if not scan_results:
            lines.append("未发现匹配项。")
        else:
            lines.append("-" * 80)
            for idx, finding in enumerate(scan_results, 1):
                scan_time = format_app_time(finding.get("scan_time") or report_time)
                repo_url = finding.get("repo_url", "N/A")
                file_path = finding.get("file_path", "N/A")
                line_number = finding.get("line_number")
                pattern = finding.get("pattern", "")
                secret = finding.get("secret", "")
                line_content = finding.get("line_content") or secret
                snippet = self._format_line_content(line_content, secret)

                lines.extend(
                    self.format_finding_block(
                        index=idx,
                        scan_time=scan_time,
                        repo_url=repo_url,
                        file_path=file_path,
                        line_number=line_number,
                        pattern=pattern,
                        snippet=snippet,
                        base_url=finding.get("base_url", ""),
                        highlight_token=(
                            self._mask_secret(secret) if (self.mask_secrets and secret) else secret
                        ),
                    )
                )

        target = Path(filepath)
        tmp = target.with_name(f".{target.name}.tmp.{os.getpid()}")
        with open(tmp, "w", encoding="utf-8") as f:
            f.write("\n".join(lines).rstrip() + "\n")
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, target)

        return filepath

    @staticmethod
    def extract_centered_snippet(
        snippet: str,
        highlight_token: str = "",
        max_chars: int = _MAX_LINE_PREVIEW_CHARS,
    ) -> str:
        """
        对超长单行（如压缩 JSON/JS）以命中密钥为中心截取前后文窗口，
        避免固定截断前 500 字符把真实命中位置截丢。
        """
        cleaned = (snippet or "").strip()
        if len(cleaned) <= max_chars:
            return cleaned
        if highlight_token:
            pos = cleaned.find(highlight_token)
            if pos >= 0:
                if pos + len(highlight_token) <= max_chars:
                    return cleaned[:max_chars] + "..."
                half = max(40, (max_chars - len(highlight_token)) // 2)
                start = max(0, pos - half)
                end = min(len(cleaned), start + max_chars)
                prefix = "..." if start > 0 else ""
                suffix = "..." if end < len(cleaned) else ""
                return f"{prefix}{cleaned[start:end]}{suffix}"
        return cleaned[:max_chars] + "..."

    @classmethod
    def format_finding_block(
        cls,
        index: int,
        scan_time: str,
        repo_url: str,
        file_path: str,
        line_number: Optional[int],
        pattern: str,
        snippet: str,
        fallback_rule: str = "",
        base_url: str = "",
        highlight_token: str = "",
    ) -> List[str]:
        """生成统一的分块纯文本单条命中记录（供全仓报告与 Events 每日汇总共用）。"""
        location = f"{file_path}:{line_number}" if line_number else file_path
        rule_desc = cls.explain_pattern(pattern) if pattern else (fallback_rule or "未知规则")
        cleaned_snippet = cls.extract_centered_snippet(
            snippet,
            highlight_token=highlight_token,
            max_chars=_MAX_LINE_PREVIEW_CHARS,
        )
        block = [
            f"[{index}]",
            f"时间: {scan_time}",
            f"仓库地址: {repo_url}",
            f"文件路径: {location}",
            f"匹配规则: {rule_desc}",
        ]
        if base_url:
            block.append(f"关联地址: {base_url}")
        block.extend([f"代码片段: {cleaned_snippet}", ""])
        return block

    @staticmethod
    def build_run_summary(
        report_path: str,
        scan_results: List[Dict],
        scan_type: str,
        stop_reason: str = "completed",
    ) -> Dict:
        """构建稳定的机器可读运行摘要（供 GitHub Actions / CLI 集成使用）。"""
        high_count = sum(1 for r in scan_results if r.get("confidence") == "high")
        medium_count = sum(1 for r in scan_results if r.get("confidence") == "medium")
        low_count = sum(1 for r in scan_results if r.get("confidence") == "low")
        repos_count = len({r.get("repo_url") for r in scan_results}) if scan_results else 0
        return {
            "mode": "repo_scan",
            "scan_type": scan_type,
            "stop_reason": stop_reason,
            "report_path": report_path,
            "total_findings": len(scan_results),
            "high_count": high_count,
            "medium_count": medium_count,
            "low_count": low_count,
            "repos_count": repos_count,
            "has_findings": len(scan_results) > 0,
            "generated_at": format_app_time(now_app_time()),
        }

    @staticmethod
    def write_run_summary(summary: Dict, summary_path: str) -> str:
        """原子写入运行摘要 JSON。"""
        target = Path(summary_path)
        target.parent.mkdir(parents=True, exist_ok=True)
        tmp = target.with_name(f".{target.name}.tmp.{os.getpid()}")
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(summary, f, indent=2, ensure_ascii=False)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, target)
        return str(target)

    def _format_scan_type(self, scan_type: str) -> str:
        type_map = {
            "auto:hybrid": "自动双源扫描（最新活跃仓库 + Code Search）",
            "auto:repos": "自动扫描（最新活跃仓库 /search/repositories）",
            "auto:code": "自动扫描（Code Search）",
            "auto:ai-projects": "自动搜索 AI 项目",
            "shallow-clone": "本地安全浅克隆扫描",
            "user": "指定用户扫描",
            "org": "指定组织扫描",
            "single": "单个仓库扫描",
        }
        for key, value in type_map.items():
            if scan_type.startswith(key):
                return value
        return scan_type

    def _format_line_content(self, line_content: str, secret: str) -> str:
        cleaned = line_content.strip()
        highlight = secret
        if self.mask_secrets and secret:
            masked = self._mask_secret(secret)
            cleaned = cleaned.replace(secret, masked)
            highlight = masked
        return self.extract_centered_snippet(cleaned, highlight_token=highlight)

    def _identify_secret_type(self, secret: str, pattern: str = "") -> str:
        return SecretDetector.identify_secret_type(secret, pattern)

    @staticmethod
    def explain_pattern(pattern: str) -> str:
        """将正则表达式模式转换为简洁易读的纯文本规则说明（无图标）。"""
        if not pattern:
            return "未知规则"
        if "sk-or-v1-" in pattern:
            return "OpenRouter API Key (sk-or-v1-...)"
        if "sk-proj-" in pattern:
            return "OpenAI Project API Key (sk-proj-...)"
        if "sk-svcacct-" in pattern:
            return "OpenAI Service Account API Key (sk-svcacct-...)"
        if "sk-admin-" in pattern:
            return "OpenAI Admin API Key (sk-admin-...)"
        if "sk-ant-" in pattern:
            return "Anthropic Claude API Key (sk-ant-...)"
        if pattern.startswith("sk-") or "sk-[" in pattern:
            return "OpenAI / Compatible API Key (sk-...)"
        if "AIza" in pattern:
            return "Google AI Studio / Gemini API Key (AIza...)"
        if r"AQ\." in pattern:
            return "Google Vertex AI Express API Key (AQ....)"
        if "PRIVATE KEY" in pattern:
            return "GCP Service Account Private Key (Vertex AI)"
        if "ABSK" in pattern:
            return "AWS Bedrock API Key (ABSK...)"
        if "AKIA|ASIA" in pattern:
            return "AWS Access Key ID (AKIA/ASIA...)"
        if pattern.startswith("hf_") or "hf_[" in pattern:
            return "Hugging Face Token (hf_...)"
        if pattern.startswith("gsk_") or "gsk_[" in pattern:
            return "Groq API Key (gsk_...)"
        if pattern.startswith("xai-") or "xai-[" in pattern:
            return "xAI API Key (xai-...)"
        if "r8_" in pattern:
            return "Replicate API Token (r8_...)"
        if "pplx-" in pattern:
            return "Perplexity API Key (pplx-...)"
        if "fw_" in pattern:
            return "Fireworks AI API Key (fw_...)"
        if "AWS_BEARER_TOKEN_BEDROCK" in pattern or "BEDROCK_API_KEY" in pattern or "bedrockApiKey" in pattern:
            return "AWS Bedrock API Key 赋值"
        if "AWS_SECRET_ACCESS_KEY" in pattern or "aws_secret_access_key" in pattern or "awsSecretAccessKey" in pattern:
            return "AWS Secret Access Key 赋值 (Bedrock / IAM)"
        if (
            "AZURE_ANTHROPIC" in pattern
            or "AZURE_CLAUDE" in pattern
            or "ANTHROPIC_FOUNDRY" in pattern
            or "AZURE_AI_FOUNDRY" in pattern
            or "AZURE_AI_API_KEY" in pattern
            or "AZURE_INFERENCE" in pattern
            or "azureAnthropicApiKey" in pattern
            or "azureClaudeApiKey" in pattern
            or "anthropicFoundryApiKey" in pattern
            or "azureAiFoundryApiKey" in pattern
        ):
            return "Azure Claude / AI Foundry 密钥赋值"
        if (
            "AZURE_OPENAI" in pattern
            or "azure_openai" in pattern
            or "AZURE_API_KEY" in pattern
            or "azureOpenAIApiKey" in pattern
            or "azureOpenaiApiKey" in pattern
            or "azureApiKey" in pattern
        ):
            return "Azure OpenAI (GPT) 密钥赋值"
        if "VERTEX_" in pattern or "GOOGLE_CLOUD_API_KEY" in pattern or "vertexApiKey" in pattern or "vertexAiApiKey" in pattern:
            return "Google Vertex AI 密钥赋值"
        if "OPENROUTER_API_KEY" in pattern or "openrouter_api_key" in pattern or "openrouterApiKey" in pattern or "OpenRouterApiKey" in pattern:
            return "OpenRouter API Key 赋值"
        if "OPENAI_API_KEY" in pattern or "openai_api_key" in pattern or "OPENAI_KEY" in pattern:
            return "OPENAI_API_KEY 环境变量赋值"
        if "ANTHROPIC_AUTH_TOKEN" in pattern:
            return "ANTHROPIC_AUTH_TOKEN 环境变量赋值"
        if "ANTHROPIC_API_KEY" in pattern or "anthropic_api_key" in pattern:
            return "ANTHROPIC_API_KEY 环境变量赋值"
        if "CLAUDE_API_KEY" in pattern or "claude_api_key" in pattern:
            return "CLAUDE_API_KEY 环境变量赋值"
        if "GOOGLE_GENAI_API_KEY" in pattern or "GOOGLE_GENERATIVE_AI_API_KEY" in pattern:
            return "Google GenAI / Gemini API Key 赋值"
        if "GEMINI_API_KEY" in pattern or "gemini_api_key" in pattern or "geminiApiKey" in pattern or "GeminiApiKey" in pattern:
            return "Google AI Studio / Gemini API Key 赋值"
        if "GOOGLE_API_KEY" in pattern or "google_api_key" in pattern or "googleApiKey" in pattern:
            return "GOOGLE_API_KEY 赋值"
        if "DEEPSEEK_API_KEY" in pattern:
            return "DEEPSEEK_API_KEY 环境变量赋值"
        if "DASHSCOPE_API_KEY" in pattern:
            return "阿里云百炼 DASHSCOPE_API_KEY 赋值"
        if "MOONSHOT_API_KEY" in pattern:
            return "Moonshot (Kimi) API Key 赋值"
        if "ZHIPU_API_KEY" in pattern:
            return "智谱 AI (GLM) API Key 赋值"
        if "PERPLEXITY_API_KEY" in pattern:
            return "Perplexity API Key 赋值"
        if "REPLICATE_API_TOKEN" in pattern:
            return "Replicate API Token 赋值"
        if "OPENROUTER_API_KEY" in pattern:
            return "OPENROUTER_API_KEY 环境变量赋值"
        if "GROQ_API_KEY" in pattern:
            return "GROQ_API_KEY 环境变量赋值"
        if "XAI_API_KEY" in pattern:
            return "XAI_API_KEY 环境变量赋值"
        if "HUGGINGFACE_API_KEY" in pattern:
            return "HUGGINGFACE_API_KEY 环境变量赋值"
        if "HF_TOKEN" in pattern:
            return "HF_TOKEN 环境变量赋值"
        if "COHERE_API_KEY" in pattern:
            return "COHERE_API_KEY 环境变量赋值"
        if "AI_API_KEY" in pattern or "ai_api_key" in pattern:
            return "AI_API_KEY 环境变量赋值"
        if "CHAT_API_KEY" in pattern or "chat_api_key" in pattern:
            return "CHAT_API_KEY 环境变量赋值"
        if "openaiApiKey" in pattern or "openAIKey" in pattern or "OpenaiApiKey" in pattern:
            return "openaiApiKey/openAIKey 属性/变量赋值"
        if "anthropicApiKey" in pattern or "AnthropicApiKey" in pattern:
            return "anthropicApiKey 属性/变量赋值"
        if "chatApiKey" in pattern or "ChatApiKey" in pattern:
            return "chatApiKey 属性/变量赋值"
        if "apiKey" in pattern or "ApiKey" in pattern:
            return "apiKey 属性/变量赋值"
        if "api_key" in pattern.lower():
            return "通用 API_KEY/api_key 变量赋值"
        return f"正则模式: {pattern[:60]}..." if len(pattern) > 60 else f"正则模式: {pattern}"

    def _explain_pattern(self, pattern: str) -> str:
        return self.explain_pattern(pattern)

    def _mask_secret(self, secret: str) -> str:
        if len(secret) <= 8:
            return "*" * len(secret)
        return f"{secret[:4]}{'*' * (len(secret) - 8)}{secret[-4:]}"

    def generate_summary(self, report_path: str, total_findings: int) -> str:
        return (
            "\n"
            + "-" * 80
            + f"\n扫描完成 | 命中数: {total_findings} | 报告文件: {report_path}\n"
            + "-" * 80
            + "\n"
        )
