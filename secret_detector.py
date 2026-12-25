"""
敏感信息检测模块（双引擎：正则模式匹配 + 香农熵 / 可选 BPE Token Efficiency 随机性过滤）
"""
import math
import re
import urllib.parse
from collections import Counter
from typing import Dict, Iterable, List, Optional, Tuple
from config import (
    ENABLE_BPE_TOKEN_EFFICIENCY,
    EXCLUDED_DIRS,
    EXCLUDED_EXTENSIONS,
    MAX_BPE_TOKEN_EFFICIENCY,
    MIN_SHANNON_ENTROPY_GENERIC,
    MIN_SHANNON_ENTROPY_HEX,
    MIN_SHANNON_ENTROPY_STRONG_PREFIX,
    SENSITIVE_PATTERNS,
)


_CONFIDENCE_RANK = {"low": 1, "medium": 2, "high": 3}
_HEX_CHARS = frozenset("0123456789abcdefABCDEF")
_BPE_ENCODER_UNSET = object()
_CACHED_BPE_ENCODER: object = _BPE_ENCODER_UNSET

# 标识符段边界示例/测试/假密钥关键词：
# 使用 (?<![A-Za-z0-9]) / (?![A-Za-z0-9]) 使下划线 _ 与连字符 - 均可作词边界，
# 拦截 fake_key / test_api_key / # Fake key / <redacted>，同时绝不误杀 latest / contest / attest 等正常词
_EXAMPLE_LINE_PATTERN = re.compile(
    r"(?<![A-Za-z0-9])(?:"
    r"example|sample|demo|placeholder|your[_-]api[_-]key|changeme|change[_-]me|"
    r"replace[_-]me|replace[_-]with|insert[_-]your|"
    r"fake|test|testing|mock|dummy|stub|fixture|redacted|synthetic|"
    r"offline[_-]?replay|not[_-]?a[_-]?(?:real[_-]?)?key"
    r")(?![A-Za-z0-9])",
    re.IGNORECASE,
)

# 驼峰命名中的明显测试/造假标识符（如 fakeApiKey / testSecret / newMockCredentialsProvider），
# 不误杀 latestToken / contestApiKey
_EXAMPLE_CAMELCASE_LINE_PATTERN = re.compile(
    r"(?<![A-Za-z])(?:fake|test|mock|dummy|stub|sample|example|placeholder)(?=[A-Z])"
    r"|(?<=[a-z0-9])(?:Fake|Test|Mock|Dummy|Stub|Sample|Example|Placeholder|Redacted)(?=[A-Z]|[^A-Za-z0-9]|$)"
)

# API Key 去前缀正文内明显的造假/测试/占位单词（真随机密钥出现 4+ 字母固定英文词概率极低）
_SECRET_OBVIOUS_FAKE_WORD_RE = re.compile(
    r"(?:fake|test|mock|dummy|stub|sample|example|placeholder|changeme|"
    r"redacted|synthetic|fixture|offline|replay|secret|leaked|plaintext|"
    r"invalid|expired|revoked|notreal|yourkey|mykey|validkey|wrongkey|"
    r"badkey|deadbeef|cafebabe|foobar|qwerty|asdfgh|zxcvbn)",
    re.IGNORECASE,
)

# API Key 正文内由分隔符或首尾界定的短测试/占位词（避免随机串偶发 3 字母误杀）
_SECRET_DELIMITED_FAKE_TOKEN_RE = re.compile(
    r"(?:^|[-_.])(?:e2e|dev|local|demo|foo|bar|baz|tmp|temp|none|null|xxx|yyy|zzz)(?:$|[-_.])",
    re.IGNORECASE,
)

# 纯同大小写英文词 + 尾部短数字串拼凑的假 Key（如 ghostleak9999、OFFLINEREPLAY000）；调用处排除纯 hex
_MONO_CASE_TRAILING_DIGITS_RE = re.compile(r"^(?:[a-z]{6,}|[A-Z]{6,})\d{3,6}$")

# 代码变量属性引用误匹配（如 const GEMINI_API_KEY = process.env.GEMINI_API_KEY）
_CODE_EXPRESSION_VALUE_RE = re.compile(
    r"^(?:process\.env|import\.meta\.env|os\.environ|os\.getenv|window\.env|"
    r"self\.config|config|settings|env)\.[A-Za-z0-9_.-]+$",
    re.IGNORECASE,
)

# 人工编造的 3 字母 + 3 数字常见假序列（如 abc123、def456、xyz789、123abc）
_COMMON_ALPHANUM_FAKE_CHUNKS = (
    "abc123",
    "123abc",
    "def456",
    "456def",
    "ghi789",
    "789ghi",
    "xyz123",
    "xyz456",
    "xyz789",
    "789xyz",
    "uvw456",
    "rst123",
    "jkl345",
    "mno678",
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
    # 拦截连续 4 字符重复块拼凑的假 Key（如 AAAA1111BBBB2222）
    re.compile(r"([a-zA-Z0-9])\1{3,}.*([a-zA-Z0-9])\2{3,}"),
    # AWS 官方文档固定示例密钥
    re.compile(r"AKIA(?:IOSFODNN7|I44QH8DHB)EXAMPLE", re.IGNORECASE),
    re.compile(r"EXAMPLEKEY$", re.IGNORECASE),
    re.compile(
        r"(?:placeholder|your[_-]?api[_-]?key|your[_-]?key|my[_-]?api[_-]?key|"
        r"changeme|change[_-]?me|replace[_-]?me|insert[_-]?here|"
        r"example[_-]?key|sample[_-]?key|demo[_-]?key|dummy[_-]?key|fake[_-]?key|"
        r"mock[_-]?key|test[_-]?key|not[_-]?a[_-]?key|redacted)",
        re.IGNORECASE,
    ),
]

# 上下文伴随 Base URL / Endpoint 提取（借鉴 Github-API-scan 的 (Key, Base_URL) 上下文关联思路）
_CONTEXT_BASE_URL_ASSIGN_RE = re.compile(
    r"(?:base[_-]?url|api[_-]?base|openai[_-]?api[_-]?base|openai[_-]?base[_-]?url|"
    r"anthropic[_-]?base[_-]?url|azure[_-]?openai[_-]?endpoint|endpoint|api[_-]?endpoint|"
    r"api[_-]?url|proxy[_-]?url)\s*[:=]\s*[\"']?(https?://[^\s\"'<>`,;)}\]]+)[\"']?",
    re.IGNORECASE,
)
_CONTEXT_AZURE_URL_RE = re.compile(r"https://[\w-]+\.openai\.azure\.com[^\s\"'<>`,;)}\]]*", re.IGNORECASE)
_BASE_URL_BLACKLIST_SUBSTRINGS = (
    "localhost",
    "127.0.0.1",
    "0.0.0.0",
    "example.com",
    "test.com",
    "placeholder",
    "your-api",
    "my-api",
    "docs.python.org",
    "stackoverflow.com",
    "github.com",
    "raw.githubusercontent.com",
)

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
    "DASHSCOPE",
    "MOONSHOT",
    "ZHIPU",
    "PERPLEXITY",
    "REPLICATE",
    "OPENROUTER",
    "GROQ",
    "XAI",
    "HUGGINGFACE",
    "HF_TOKEN",
    "COHERE",
    "GOOGLE_GENAI",
    "GOOGLE_GENERATIVE_AI",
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

    def __init__(
        self,
        patterns: Optional[List[str]] = None,
        enable_bpe_filter: Optional[bool] = None,
        bpe_encoder: Optional[object] = None,
        max_bpe_token_efficiency: Optional[float] = None,
    ):
        """
        初始化检测器

        Args:
            patterns: 正则表达式模式列表，默认使用 config.SENSITIVE_PATTERNS
            enable_bpe_filter: 是否在环境具备 tiktoken 时启用 BPE Token Efficiency 过滤
            bpe_encoder: 可选注入的 BPE 分词器对象（需实现 encode(text) -> Sequence，便于离线单测）
            max_bpe_token_efficiency: BPE 压缩比上限（字符数/token 数 >= 该值判为可读文本而非随机密钥）
        """
        pattern_list = SENSITIVE_PATTERNS if patterns is None else patterns
        self.patterns = [re.compile(pattern) for pattern in pattern_list]
        self.excluded_extensions = tuple(ext.lower() for ext in EXCLUDED_EXTENSIONS)
        self.excluded_dirs = set(EXCLUDED_DIRS)
        self.enable_bpe_filter = (
            ENABLE_BPE_TOKEN_EFFICIENCY if enable_bpe_filter is None else bool(enable_bpe_filter)
        )
        self._bpe_encoder = bpe_encoder
        self.max_bpe_token_efficiency = (
            MAX_BPE_TOKEN_EFFICIENCY
            if max_bpe_token_efficiency is None
            else float(max_bpe_token_efficiency)
        )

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

    @staticmethod
    def decode_escaped_variants(line: str) -> List[str]:
        """
        解码行内的 URL 编码、Unicode 转义（\\uXXXX）与反斜杠转义（\\/、\\-），
        捕获 JSON/JS/配置中被转义混淆的密钥；若无转义特征则零开销直接返回原文。
        """
        variants = [line]
        if not line:
            return variants
        if not any(marker in line for marker in ("\\u", "\\/", "\\-", "%")):
            return variants

        decoded = line
        if "%" in decoded:
            try:
                decoded = urllib.parse.unquote(decoded)
            except Exception:
                pass
        if "\\u" in decoded:
            try:
                decoded = re.sub(
                    r"\\u([0-9a-fA-F]{4})",
                    lambda m: chr(int(m.group(1), 16)),
                    decoded,
                )
            except Exception:
                pass
        decoded = decoded.replace("\\/", "/").replace("\\-", "-")
        if decoded != line:
            variants.append(decoded)
        return variants

    @staticmethod
    def extract_context_base_url(
        line_map: Dict[int, str],
        target_line_num: int,
        window: int = 10,
    ) -> str:
        """
        在命中行前后 ±window 行内提取伴随的 Base URL / Azure Endpoint（过滤 localhost/示例域名），
        便于识别自建中转站或 Azure 专属入口。
        """
        best_dist: Optional[int] = None
        best_url = ""
        for ln in range(target_line_num - window, target_line_num + window + 1):
            text = line_map.get(ln)
            if not text:
                continue
            dist = abs(ln - target_line_num)
            candidates: List[str] = []
            for m in _CONTEXT_BASE_URL_ASSIGN_RE.finditer(text):
                candidates.append(m.group(1).rstrip(".,;"))
            for m in _CONTEXT_AZURE_URL_RE.finditer(text):
                candidates.append(m.group(0).rstrip(".,;"))

            for url in candidates:
                lower_url = url.lower()
                if any(bad in lower_url for bad in _BASE_URL_BLACKLIST_SUBSTRINGS):
                    continue
                if best_dist is None or dist < best_dist:
                    best_dist = dist
                    best_url = url
        return best_url

    def detect_secrets_in_lines(
        self,
        lines: Iterable[Tuple[int, str]],
        file_path: str = "",
    ) -> List[Dict]:
        """
        在带行号的代码行序列中检测敏感信息（复用于全量扫描与 Diff 新增行扫描）：
        - 支持转义变体解码复扫；
        - 同一行存在重叠命中时保留更长匹配、丢弃被包含的短子串；
        - 自动关联前后 ±10 行内的 Base URL / Endpoint 上下文。
        """
        materialized = list(lines)
        if not materialized:
            return []

        line_map = {ln: text for ln, text in materialized if text}
        findings: List[Dict] = []

        for line_num, line in materialized:
            if not line:
                continue

            line_candidates: List[Tuple[int, int, str, str, str]] = []
            for variant in self.decode_escaped_variants(line):
                for pattern in self.patterns:
                    for match in pattern.finditer(variant):
                        if match.lastindex and match.group(1):
                            secret = match.group(1)
                            span_start, span_end = match.span(1)
                        else:
                            secret = match.group(0)
                            span_start, span_end = match.span(0)

                        if self._is_likely_example(variant, secret):
                            continue

                        confidence = self._calculate_confidence(secret, variant, pattern.pattern)
                        line_candidates.append(
                            (span_start, span_end, secret, pattern.pattern, confidence)
                        )

            if not line_candidates:
                continue

            # 重叠长命中覆盖短命中：按密钥长度降序、置信度降序选择，丢弃被更长命中包含的短子串
            line_candidates.sort(
                key=lambda item: (len(item[2]), _CONFIDENCE_RANK.get(item[4], 0)),
                reverse=True,
            )
            kept_secrets: List[str] = []
            seen_secret_patterns = set()
            base_url = self.extract_context_base_url(line_map, line_num)

            for _start, _end, secret, pat_str, confidence in line_candidates:
                if (secret, pat_str) in seen_secret_patterns:
                    continue
                if any(secret != other and secret in other for other in kept_secrets):
                    continue
                seen_secret_patterns.add((secret, pat_str))
                kept_secrets.append(secret)

                record = {
                    "file_path": file_path,
                    "line_number": line_num,
                    "line_content": line.strip(),
                    "secret": secret,
                    "secret_type": self.identify_secret_type(secret, pat_str),
                    "pattern": pat_str,
                    "confidence": confidence,
                }
                if base_url:
                    record["base_url"] = base_url
                findings.append(record)

        return findings

    @staticmethod
    def _is_comment_line(line: str) -> bool:
        stripped = line.lstrip()
        return stripped.startswith(_COMMENT_PREFIXES)

    @staticmethod
    def _has_strong_prefix(secret: str) -> bool:
        if secret.startswith("sk-or-v1-") and len(secret) >= 70:
            return True
        if secret.startswith(("sk-proj-", "sk-ant-", "sk-svcacct-", "sk-admin-")) and len(secret) >= 40:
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
        if secret.startswith(("gsk_", "xai-", "r8_", "pplx-", "fw_")) and len(secret) >= 35:
            return True
        return False

    @staticmethod
    def calculate_shannon_entropy(text: str) -> float:
        """计算字符串的香农信息熵（bits/char）。"""
        if not text:
            return 0.0
        length = len(text)
        counts = Counter(text)
        return -sum((count / length) * math.log2(count / length) for count in counts.values())

    def _get_bpe_encoder(self) -> Optional[object]:
        """懒加载可选 tiktoken cl100k_base 分词器；未安装或离线加载失败时静默降级为 None。"""
        if self._bpe_encoder is not None:
            return self._bpe_encoder
        if not self.enable_bpe_filter:
            return None

        global _CACHED_BPE_ENCODER
        if _CACHED_BPE_ENCODER is _BPE_ENCODER_UNSET:
            try:
                import tiktoken  # type: ignore

                _CACHED_BPE_ENCODER = tiktoken.get_encoding("cl100k_base")
            except Exception:
                _CACHED_BPE_ENCODER = None
        return _CACHED_BPE_ENCODER

    def calculate_bpe_token_efficiency(self, text: str) -> Optional[float]:
        """
        Betterleaks 同款 BPE Token Efficiency（字符数 / BPE token 数）。
        人类可读英文词组会被压缩为少量 token（比值偏高，通常 >= 3.2）；
        真正随机生成的密钥难以压缩（比值偏低，通常 1.3~2.3）。
        未启用或无分词器时返回 None。
        """
        if not text:
            return None
        encoder = self._get_bpe_encoder()
        if encoder is None:
            return None
        try:
            tokens = encoder.encode(text)
        except Exception:
            return None
        if not tokens:
            return None
        return len(text) / len(tokens)

    @staticmethod
    def _is_human_readable_phrase(body: str) -> bool:
        """
        零依赖识别人工书写的自然语言词组与 URL/CSS Slug 型假密钥：
        例如 my_super_secret_openai_token、local-dev-anthropic-api-key、
        hynix-to-invest-10-billion-in-ai-semiconductor-fund-5103379。
        规则：按 _/- 切分后至少 3 段，且每一段要么是同大小写纯 ASCII 字母词、要么是纯数字，
        其中纯字母词段 >= 3（真随机密钥几乎不可能完全由纯单词段+纯数字段构成而无字母数字混排段）。
        """
        if not body:
            return False
        segments = [seg for seg in re.split(r"[_-]+", body) if seg]
        if len(segments) < 3:
            return False

        alpha_segments = []
        for seg in segments:
            if not seg.isascii():
                return False
            if seg.isalpha():
                alpha_segments.append(seg)
            elif seg.isdigit():
                continue
            else:
                # 存在字母与数字混排的随机块（如 Q7mK9p、api03），放行给真实密钥
                return False

        if len(alpha_segments) < 3:
            return False

        # 全部字母段必须同为全小写或同为全大写（拦截 slug / 常量名，不误杀随机大小写混排）
        all_lower = all(seg.islower() for seg in alpha_segments)
        all_upper = all(seg.isupper() for seg in alpha_segments)
        if not (all_lower or all_upper):
            return False

        avg_len = sum(len(seg) for seg in alpha_segments) / len(alpha_segments)
        return avg_len >= 2.0

    @staticmethod
    def _is_in_url_path_context(line: str, secret: str) -> bool:
        """
        判断命中串是否直接作为 HTTP(S) URL 路径段出现（例如 https://.../news/sk-hynix-to-invest-...）。
        查询参数 ?api_key=sk-... 前导字符为 '=' 而非 '/'，不受此拦截。
        """
        if not line or not secret:
            return False
        idx = line.find(secret)
        if idx <= 0:
            return False
        if line[idx - 1] != "/":
            return False
        prefix_slice = line[max(0, idx - 200) : idx]
        # 向前查找最近的分隔符，判断是否处于 http:// 或 https:// 连续 URL 路径中
        token = re.split(r"[\s\"'<>()\[\]{},;]", prefix_slice)[-1]
        return bool(re.match(r"^https?://[^\s\"'<>]+/$", token, re.IGNORECASE))

    def _is_low_randomness_secret(
        self,
        body: str,
        strong_prefix: bool,
        is_pem_private_key: bool,
    ) -> bool:
        """
        随机性双引擎评估（香农熵 + 自然语言词组识别 + 可选 BPE Token Efficiency）。
        针对不同密钥形态使用独立安全阈值，避免误杀 32/64 位十六进制密钥（最大理论熵仅 4.0）。
        """
        if not body:
            return True

        entropy = self.calculate_shannon_entropy(body)
        is_hex = all(ch in _HEX_CHARS for ch in body)

        if strong_prefix or is_pem_private_key:
            min_entropy = MIN_SHANNON_ENTROPY_STRONG_PREFIX
        elif is_hex:
            min_entropy = MIN_SHANNON_ENTROPY_HEX
        else:
            min_entropy = MIN_SHANNON_ENTROPY_GENERIC

        if entropy < min_entropy:
            return True

        if is_pem_private_key:
            return False

        if self._is_human_readable_phrase(body):
            return True

        efficiency = self.calculate_bpe_token_efficiency(body)
        if efficiency is not None:
            # 强前缀密钥使用更严格阈值，防止误杀偶发可压缩子串；非强前缀环境变量使用标准阈值
            bpe_threshold = (
                max(self.max_bpe_token_efficiency + 0.6, 3.8)
                if strong_prefix
                else self.max_bpe_token_efficiency
            )
            if efficiency >= bpe_threshold:
                return True

        return False

    @staticmethod
    def _has_sequential_fake_pattern(body: str) -> bool:
        """
        检测明显由规律字符/顺序字符拼凑的假密钥：
        1. 同时包含 6 位连续字母（abcdef/fedcba）与 6 位连续数字（如 123456/012345）；
        2. 或包含 >=8 位连续字母/数字顺序串（如 abcdefgh / 12345678）；
        3. 或包含 >=3 对同向递增/递减的交替字母数字串（如 a1b2c3 / b2c3d4 / 1a2b3c / c3b2a1）；
        4. 或包含常见 3 字母+3 数字人工假段（如 abc123 / def456 / xyz789 / 123abc）；
        5. 或包含 >=4 对双字符成对连续递增/递减串（如 99887766 / 11223344 / aabbccdd）。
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
        if any(chunk in lowered for chunk in _COMMON_ALPHANUM_FAKE_CHUNKS):
            return True

        # 检测 >=3 对同向递增/递减的交替字母数字序列（如 a1b2c3、1a2b3c、c3b2a1）
        n = len(lowered)
        for i in range(0, n - 5):
            c0, c1, c2, c3, c4, c5 = lowered[i : i + 6]
            if c0.isalpha() and c2.isalpha() and c4.isalpha() and c1.isdigit() and c3.isdigit() and c5.isdigit():
                d_alpha_1 = ord(c2) - ord(c0)
                d_alpha_2 = ord(c4) - ord(c2)
                d_digit_1 = ord(c3) - ord(c1)
                d_digit_2 = ord(c5) - ord(c3)
                if d_alpha_1 in (1, -1) and d_alpha_1 == d_alpha_2 == d_digit_1 == d_digit_2:
                    return True
            elif c0.isdigit() and c2.isdigit() and c4.isdigit() and c1.isalpha() and c3.isalpha() and c5.isalpha():
                d_digit_1 = ord(c2) - ord(c0)
                d_digit_2 = ord(c4) - ord(c2)
                d_alpha_1 = ord(c3) - ord(c1)
                d_alpha_2 = ord(c5) - ord(c3)
                if d_digit_1 in (1, -1) and d_digit_1 == d_digit_2 == d_alpha_1 == d_alpha_2:
                    return True

        # 检测 >=4 对双字符成对连续递增/递减（如 99887766、11223344、aabbccdd）
        for i in range(0, n - 7):
            p0, p1, p2, p3, p4, p5, p6, p7 = lowered[i : i + 8]
            if p0 == p1 and p2 == p3 and p4 == p5 and p6 == p7:
                if (
                    (p0.isdigit() and p2.isdigit() and p4.isdigit() and p6.isdigit())
                    or (p0.isalpha() and p2.isalpha() and p4.isalpha() and p6.isalpha())
                ):
                    step = ord(p2) - ord(p0)
                    if step in (1, -1) and (ord(p4) - ord(p2)) == step and (ord(p6) - ord(p4)) == step:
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
                "sk-ant-api03-",
                "sk-ant-admin01-",
                "sk-ant-",
                "sk-svcacct-",
                "sk-admin-",
                "sk-",
                "AIza",
                "AQ.",
                "ABSK",
                "AKIA",
                "ASIA",
                "hf_",
                "gsk_",
                "xai-",
                "r8_",
                "pplx-",
                "fw_",
            ):
                if body.startswith(prefix):
                    body = body[len(prefix):]
                    break
        if len(set(body)) <= 4:
            return True

        # 拦截代码变量引用被环境变量正则误捕（如 process.env.GEMINI_API_KEY）
        if not is_pem_private_key and _CODE_EXPRESSION_VALUE_RE.match(secret.strip()):
            return True

        # 检查密钥自身的占位符模式（PEM 私钥跳过头部，仅检查正文）
        check_target = body if is_pem_private_key else secret
        for placeholder_re in _SECRET_PLACEHOLDER_PATTERNS:
            if placeholder_re.search(check_target):
                return True

        # 检查密钥正文内明显的测试/造假/占位英文词（如 fake / test / mock / secret / replay / offline）
        if not is_pem_private_key:
            if _SECRET_OBVIOUS_FAKE_WORD_RE.search(body):
                return True
            if _SECRET_DELIMITED_FAKE_TOKEN_RE.search(body):
                return True
            if not all(ch in _HEX_CHARS for ch in body) and _MONO_CASE_TRAILING_DIGITS_RE.match(body):
                return True

        # 检查连续字母/数字、交替序列（如 a1b2c3）及双字符成对顺序拼凑的假密钥
        if self._has_sequential_fake_pattern(body):
            return True

        # URL 路径段误报拦截（例如 https://.../news/sk-hynix-to-invest-...）
        if not is_pem_private_key and self._is_in_url_path_context(line, secret):
            return True

        # 通用裸 sk- 必须包含数字或大小写混排（防止纯小写/纯大写长英文连词误报）
        if (
            secret.startswith("sk-")
            and not secret.startswith(("sk-or-v1-", "sk-proj-", "sk-ant-", "sk-svcacct-", "sk-admin-"))
            and not any(ch.isdigit() for ch in body)
            and (body.islower() or body.isupper())
        ):
            return True

        # 双引擎随机性评估：香农熵 + 自然语言/Slug 词组拦截 + 可选 BPE Token Efficiency
        strong_prefix = self._has_strong_prefix(secret)
        if self._is_low_randomness_secret(
            body=body,
            strong_prefix=strong_prefix,
            is_pem_private_key=is_pem_private_key,
        ):
            return True

        # 检查代码行中的明显示例/测试/造假词（同时覆盖 snake_case/kebab-case 与 CamelCase 标识符）
        if _EXAMPLE_LINE_PATTERN.search(line) or _EXAMPLE_CAMELCASE_LINE_PATTERN.search(line):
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
        if secret.startswith("sk-admin-"):
            return "OpenAI API Key (Admin)"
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
        if secret.startswith("r8_"):
            return "Replicate API Token"
        if secret.startswith("pplx-"):
            return "Perplexity API Key"
        if secret.startswith("fw_"):
            return "Fireworks AI API Key"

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
        if "gemini" in context or "google_api_key" in context or "googleapikey" in context or "google_genai" in context or "google_generative_ai" in context:
            return "Google AI Studio / Gemini 相关密钥"
        if "deepseek" in context:
            return "DeepSeek 相关密钥"
        if "dashscope" in context:
            return "阿里云百炼 (DashScope) 相关密钥"
        if "moonshot" in context:
            return "Moonshot (Kimi) 相关密钥"
        if "zhipu" in context:
            return "智谱 AI (GLM) 相关密钥"
        if "perplexity" in context:
            return "Perplexity 相关密钥"
        if "replicate" in context:
            return "Replicate 相关密钥"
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
