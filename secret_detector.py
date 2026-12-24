"""
敏感信息检测模块
"""
import re
from typing import Dict, Iterable, List, Optional, Tuple
from config import EXCLUDED_DIRS, EXCLUDED_EXTENSIONS, SENSITIVE_PATTERNS


_CONFIDENCE_RANK = {"low": 1, "medium": 2, "high": 3}

# 词边界示例关键词：避免误杀 latest / contest / attest 等包含 test 子串的正常词
_EXAMPLE_LINE_PATTERN = re.compile(
    r"\b(?:example|sample|demo|placeholder|your[_-]api[_-]key|changeme|change[_-]me|"
    r"replace[_-]me|replace[_-]with|insert[_-]your)\b",
    re.IGNORECASE,
)

# 注释行里的示例提示词
_COMMENT_PREFIXES = ("#", "//", "/*", "*", "<!--")

# 密钥本身的占位符特征（只拦截明显连续占位符，不误杀真实密钥中的单个下划线）
_SECRET_PLACEHOLDER_PATTERNS = [
    re.compile(r"x{6,}", re.IGNORECASE),
    re.compile(r"y{6,}", re.IGNORECASE),
    re.compile(r"z{6,}", re.IGNORECASE),
    re.compile(r"_{3,}"),
    re.compile(r"-{4,}"),
    re.compile(r"\*{3,}"),
    re.compile(
        r"(?:placeholder|your[_-]?api[_-]?key|changeme|change[_-]?me|replace[_-]?me|"
        r"insert[_-]?here|example[_-]?key|sample[_-]?key|demo[_-]?key)",
        re.IGNORECASE,
    ),
]

# 明显顺序字符拼凑的假密钥特征（在去前缀后的密钥正文小写视图上检测）
_ALPHA_SEQ_6 = ("abcdef", "fedcba")
_DIGIT_SEQ_6 = (
    "012345",
    "123456",
    "234567",
    "345678",
    "456789",
    "987654",
    "876543",
    "765432",
    "654321",
    "543210",
)
_ALPHA_LOWER = "abcdefghijklmnopqrstuvwxyz"
_ALPHA_SEQ_8 = tuple(
    seq
    for i in range(len(_ALPHA_LOWER) - 7)
    for seq in (_ALPHA_LOWER[i : i + 8], _ALPHA_LOWER[i : i + 8][::-1])
)
_DIGIT_SEQ_8 = (
    "01234567",
    "12345678",
    "23456789",
    "98765432",
    "87654321",
    "76543210",
)

# 明确指向特定 AI 厂商或云平台 AI 服务的规则关键词
_VENDOR_PATTERN_MARKERS = (
    "OPENAI",
    "ANTHROPIC",
    "CLAUDE",
    "GEMINI",
    "GOOGLE_API_KEY",
    "GOOGLEAPIKEY",
    "VERTEX",
    "GOOGLE_CLOUD_API_KEY",
    "BEDROCK",
    "AWS_SECRET_ACCESS_KEY",
    "AWSSECRETACCESSKEY",
    "DEEPSEEK",
    "OPENROUTER",
    "GROQ",
    "XAI",
    "HUGGINGFACE",
    "HF_TOKEN",
    "COHERE",
    "AZURE_OPENAI",
    "AZUREOPENAI",
    "AZURE_ANTHROPIC",
    "AZUREANTHROPIC",
    "AZURE_CLAUDE",
    "AZURECLAUDE",
    "ANTHROPIC_FOUNDRY",
    "ANTHROPICFOUNDRY",
    "AZURE_AI_",
    "AZUREAIFOUNDRY",
    "AZURE_INFERENCE",
    "AZURE_API_KEY",
    "AZUREAPIKEY",
    "AI_API_KEY",
    "CHAT_API_KEY",
)


class SecretDetector:
    """敏感信息检测器"""

    def __init__(self, patterns: Optional[List[str]] = None):
        """
        初始化检测器

        Args:
            patterns: 正则表达式模式列表，默认使用 config.SENSITIVE_PATTERNS
        """
        pattern_list = SENSITIVE_PATTERNS if patterns is None else patterns
        self.patterns = [re.compile(pattern) for pattern in pattern_list]
        self.excluded_extensions = tuple(ext.lower() for ext in EXCLUDED_EXTENSIONS)
        self.excluded_dirs = set(EXCLUDED_DIRS)

    def should_scan_file(self, file_path: str) -> bool:
        """
        判断文件是否应该被扫描

        Args:
            file_path: 文件路径

        Returns:
            是否应该扫描
        """
        normalized = file_path.replace("\\", "/")
        lower_path = normalized.lower()

        if any(lower_path.endswith(ext) for ext in self.excluded_extensions):
            return False

        path_parts = [part for part in normalized.split("/") if part]
        # 只检查目录段（排除文件名本身，例如 .env 文件不应被 'env' 目录名排除）
        dir_parts = path_parts[:-1]
        if any(part in self.excluded_dirs for part in dir_parts):
            return False

        return True

    def detect_secrets_in_text(self, text: str, file_path: str = "") -> List[Dict]:
        """
        在完整文本中检测敏感信息

        Args:
            text: 要检测的文本内容
            file_path: 文件路径（用于报告）

        Returns:
            检测到的敏感信息列表
        """
        if not text:
            return []
        lines = list(enumerate(text.splitlines(), 1))
        return self.detect_secrets_in_lines(lines, file_path=file_path)

    def detect_secrets_in_lines(
        self,
        lines: Iterable[Tuple[int, str]],
        file_path: str = "",
    ) -> List[Dict]:
        """
        在带行号的代码行序列中检测敏感信息（复用于全量扫描与 Diff 新增行扫描）

        Args:
            lines: (line_number, line_content) 序列
            file_path: 文件路径

        Returns:
            检测到的敏感信息列表
        """
        findings: List[Dict] = []

        for line_num, line in lines:
            if not line:
                continue
            for pattern in self.patterns:
                for match in pattern.finditer(line):
                    # 如果正则包含捕获组（如环境变量赋值），提取纯密钥值
                    if match.lastindex and match.group(1):
                        secret = match.group(1)
                    else:
                        secret = match.group(0)

                    if self._is_likely_example(line, secret):
                        continue

                    confidence = self._calculate_confidence(secret, line, pattern.pattern)
                    findings.append(
                        {
                            "file_path": file_path,
                            "line_number": line_num,
                            "line_content": line.strip(),
                            "secret": secret,
                            "secret_type": self.identify_secret_type(secret, pattern.pattern),
                            "pattern": pattern.pattern,
                            "confidence": confidence,
                        }
                    )

        return findings

    @staticmethod
    def _is_comment_line(line: str) -> bool:
        stripped = line.lstrip()
        return stripped.startswith(_COMMENT_PREFIXES)

    @staticmethod
    def _has_strong_prefix(secret: str) -> bool:
        if secret.startswith("sk-or-v1-") and len(secret) >= 70:
            return True
        if secret.startswith(("sk-proj-", "sk-ant-", "sk-svcacct-")) and len(secret) >= 40:
            return True
        if secret.startswith("sk-") and len(secret) >= 35:
            return True
        if secret.startswith("AIza") and len(secret) == 39:
            return True
        if secret.startswith("AQ.") and len(secret) >= 38:
            return True
        if secret.startswith("-----BEGIN ") and "PRIVATE KEY-----" in secret and len(secret) >= 80:
            return True
        if secret.startswith("ABSK") and len(secret) >= 44:
            return True
        if secret.startswith(("AKIA", "ASIA")) and len(secret) == 20:
            return True
        if secret.startswith("hf_") and len(secret) >= 30:
            return True
        if secret.startswith(("gsk_", "xai-")) and len(secret) >= 35:
            return True
        return False

    @staticmethod
    def _has_sequential_fake_pattern(body: str) -> bool:
        """
        检测明显由连续字母/数字顺序拼凑的假密钥：
        1. 同时包含 6 位连续字母（abcdef/fedcba）与 6 位连续数字（如 123456/012345）；
        2. 或包含 >=8 位连续字母/数字顺序串（如 abcdefgh / 12345678）。
        单次 6 位短顺序串不单独拦截，避免误杀高熵随机真密钥。
        """
        lowered = body.lower()
        has_alpha_6 = any(seq in lowered for seq in _ALPHA_SEQ_6)
        has_digit_6 = any(seq in lowered for seq in _DIGIT_SEQ_6)
        if has_alpha_6 and has_digit_6:
            return True
        if any(seq in lowered for seq in _ALPHA_SEQ_8):
            return True
        if any(seq in lowered for seq in _DIGIT_SEQ_8):
            return True
        return False

    def _is_likely_example(self, line: str, secret: str) -> bool:
        """
        判断是否可能是示例代码或占位符
        """
        if not secret:
            return True

        is_pem_private_key = secret.startswith("-----BEGIN ") and "PRIVATE KEY-----" in secret

        # 字符多样性过低（例如 sk-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa）视为占位符
        body = secret
        if is_pem_private_key:
            # 只检查 PEM 头尾之间的私钥体，避免 -----BEGIN/END----- 触发占位符误杀
            _, _, body = secret.partition("PRIVATE KEY-----")
            body, _, _ = body.partition("-----END")
            body = body.replace("\\n", "")
        else:
            for prefix in (
                "sk-or-v1-",
                "sk-proj-",
                "sk-ant-",
                "sk-svcacct-",
                "sk-",
                "AIza",
                "AQ.",
                "ABSK",
                "AKIA",
                "ASIA",
                "hf_",
                "gsk_",
                "xai-",
            ):
                if body.startswith(prefix):
                    body = body[len(prefix):]
                    break
        if len(set(body)) <= 4:
            return True

        # 检查密钥自身的占位符模式（PEM 私钥跳过头部，仅检查正文）
        check_target = body if is_pem_private_key else secret
        for placeholder_re in _SECRET_PLACEHOLDER_PATTERNS:
            if placeholder_re.search(check_target):
                return True

        # 检查连续字母/数字顺序拼凑的假密钥（如 abcdef + 123456）
        if self._has_sequential_fake_pattern(body):
            return True

        # 检查代码行中的词边界示例词
        if _EXAMPLE_LINE_PATTERN.search(line):
            return True

        return False

    def _calculate_confidence(self, secret: str, line: str, pattern: str = "") -> str:
        """
        计算置信度 (high / medium / low)
        """
        is_comment = self._is_comment_line(line)
        strong_prefix = self._has_strong_prefix(secret)

        if strong_prefix and not is_comment:
            return "high"

        if strong_prefix and is_comment:
            return "medium"

        pattern_upper = pattern.upper()
        is_vendor_assignment = any(marker in pattern_upper for marker in _VENDOR_PATTERN_MARKERS)

        if is_vendor_assignment and len(secret) >= 20 and not is_comment:
            return "medium"

        # 通用 API_KEY/apiKey 需要更高字符复杂度才判中危
        has_alpha = any(ch.isalpha() for ch in secret)
        has_digit = any(ch.isdigit() for ch in secret)
        if not is_comment and len(secret) >= 24 and len(set(secret)) >= 10 and has_alpha and has_digit:
            return "medium"

        return "low"

    @staticmethod
    def identify_secret_type(secret: str, pattern: str = "") -> str:
        """
        识别密钥类型（供报告与事件归档统一复用）
        """
        if secret.startswith("sk-or-v1-"):
            return "OpenRouter API Key"
        if secret.startswith("sk-proj-"):
            return "OpenAI API Key (Project)"
        if secret.startswith("sk-svcacct-"):
            return "OpenAI API Key (Service Account)"
        if secret.startswith("sk-ant-"):
            return "Anthropic API Key (Claude)"
        if secret.startswith("sk-"):
            return "OpenAI / Compatible API Key"
        if secret.startswith("AIza"):
            return "Google AI Studio / Gemini API Key"
        if secret.startswith("AQ."):
            return "Google Vertex AI API Key (Express)"
        if secret.startswith("-----BEGIN ") and "PRIVATE KEY-----" in secret:
            return "GCP Service Account Private Key (Vertex AI)"
        if secret.startswith("ABSK"):
            return "AWS Bedrock API Key"
        if secret.startswith(("AKIA", "ASIA")):
            return "AWS Access Key ID (Bedrock / IAM)"
        if secret.startswith("hf_"):
            return "Hugging Face Access Token"
        if secret.startswith("gsk_"):
            return "Groq API Key"
        if secret.startswith("xai-"):
            return "xAI API Key"

        context = f"{pattern} {secret}".lower()
        if any(
            k in context
            for k in (
                "azure_anthropic",
                "azureanthropic",
                "azure_claude",
                "azureclaude",
                "anthropic_foundry",
                "anthropicfoundry",
                "azure_ai_foundry",
                "azureaifoundry",
                "azure_ai_api_key",
                "azure_inference",
            )
        ):
            return "Azure Claude / AI Foundry 密钥"
        if any(
            k in context
            for k in ("azure_openai", "azureopenai", "azure_api_key", "azureapikey")
        ):
            return "Azure OpenAI (GPT) 密钥"
        if "bedrock" in context:
            return "AWS Bedrock 相关密钥"
        if "aws_secret_access_key" in context or "awssecretaccesskey" in context:
            return "AWS Secret Access Key (Bedrock / IAM)"
        if "vertex" in context or "google_cloud_api_key" in context:
            return "Google Vertex AI 相关密钥"
        if "openrouter" in context:
            return "OpenRouter 相关密钥"
        if "openai" in context:
            return "OpenAI 相关密钥"
        if "anthropic" in context or "claude" in context:
            return "Anthropic 相关密钥"
        if "gemini" in context or "google_api_key" in context or "googleapikey" in context:
            return "Google AI Studio / Gemini 相关密钥"
        if "deepseek" in context:
            return "DeepSeek 相关密钥"
        if "groq" in context:
            return "Groq 相关密钥"
        if "xai" in context:
            return "xAI 相关密钥"
        if "huggingface" in context or "hf_token" in context:
            return "Hugging Face 相关密钥"
        if "cohere" in context:
            return "Cohere 相关密钥"
        if "api_key" in context or "apikey" in context:
            return "通用 API Key"
        return "未知类型密钥"

    def filter_high_confidence(self, findings: List[Dict]) -> List[Dict]:
        """
        过滤出高/中置信度的发现
        """
        return [f for f in findings if f.get("confidence") in ("high", "medium")]

    def deduplicate_findings(self, findings: List[Dict]) -> List[Dict]:
        """
        按 (file_path, secret) 去除重复发现，冲突时保留置信度更高的条目
        """
        best_by_key: Dict[Tuple[str, str], Dict] = {}
        order: List[Tuple[str, str]] = []

        for finding in findings:
            key = (finding.get("file_path", ""), finding.get("secret", ""))
            existing = best_by_key.get(key)
            if existing is None:
                best_by_key[key] = finding
                order.append(key)
            else:
                new_rank = _CONFIDENCE_RANK.get(finding.get("confidence", "low"), 0)
                old_rank = _CONFIDENCE_RANK.get(existing.get("confidence", "low"), 0)
                if new_rank > old_rank:
                    best_by_key[key] = finding

        return [best_by_key[k] for k in order]
