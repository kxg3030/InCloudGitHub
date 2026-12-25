"""
配置文件 - InCloud GitHub 云上扫描器
"""
import os
import re
from datetime import datetime, timedelta, timezone, tzinfo
from typing import List, Optional, Union
from urllib.parse import urlparse
from dotenv import load_dotenv

try:
    from zoneinfo import ZoneInfo
except ImportError:  # pragma: no cover
    ZoneInfo = None

# 加载环境变量
load_dotenv()

_UTC8_TZ = timezone(timedelta(hours=8))
_UTC8_ZONE_ALIASES = frozenset(
    {
        "asia/shanghai",
        "asia/chongqing",
        "asia/hong_kong",
        "asia/taipei",
        "asia/singapore",
        "asia/beijing",
        "prc",
        "cst",
        "beijing",
    }
)
_FIXED_OFFSET_RE = re.compile(
    r"^(?:UTC|GMT)?\s*([+-])\s*(\d{1,2})(?::?(\d{2}))?$",
    re.IGNORECASE,
)


def resolve_app_timezone(tz_name: Optional[str] = None) -> tzinfo:
    """
    解析应用输出时区（默认东八区 Asia/Shanghai / UTC+8）。
    支持：
    - 固定偏移格式：UTC+8 / UTC+08:00 / +08:00 / +8 / GMT-5 / UTC；
    - IANA 时区名（如 Asia/Shanghai、America/New_York）；
      在 Windows 缺少 tzdata 时，对东八区常用名称自动回退到标准库固定偏移 UTC+8，零额外依赖。
    """
    raw = (
        tz_name
        if tz_name is not None
        else (os.getenv("APP_TIMEZONE") or "Asia/Shanghai")
    ).strip()
    if not raw:
        return _UTC8_TZ

    upper = raw.upper()
    if upper in ("UTC", "GMT", "Z", "UTC+0", "UTC-0", "+0", "+00:00"):
        return timezone.utc

    match = _FIXED_OFFSET_RE.match(raw)
    if match:
        sign = 1 if match.group(1) == "+" else -1
        hours = int(match.group(2))
        minutes = int(match.group(3) or 0)
        if hours <= 23 and minutes <= 59:
            return timezone(timedelta(hours=sign * hours, minutes=sign * minutes))

    if ZoneInfo is not None:
        try:
            return ZoneInfo(raw)
        except Exception:
            pass

    if raw.lower() in _UTC8_ZONE_ALIASES:
        return _UTC8_TZ
    return _UTC8_TZ


def get_app_timezone() -> tzinfo:
    """实时获取当前生效的应用输出时区（默认 UTC+8）。"""
    return resolve_app_timezone()


def get_app_timezone_label(tz: Optional[tzinfo] = None) -> str:
    """返回紧凑时区标签（如 UTC+8、UTC+5:30、UTC）。"""
    resolved = tz or get_app_timezone()
    offset = datetime.now(resolved).utcoffset() or timedelta(0)
    total_minutes = int(offset.total_seconds() // 60)
    if total_minutes == 0:
        return "UTC"
    sign = "+" if total_minutes > 0 else "-"
    abs_minutes = abs(total_minutes)
    hours, minutes = divmod(abs_minutes, 60)
    if minutes == 0:
        return f"UTC{sign}{hours}"
    return f"UTC{sign}{hours}:{minutes:02d}"


def now_app_time(tz: Optional[tzinfo] = None) -> datetime:
    """返回带应用时区信息（默认 UTC+8）的当前 aware datetime。"""
    return datetime.now(tz or get_app_timezone())


def to_app_timezone(dt: datetime, tz: Optional[tzinfo] = None) -> datetime:
    """
    将 datetime 规范化为目标时区的 aware datetime：
    - aware datetime（如 UTC）按真实瞬间换算到目标时区；
    - naive datetime 视为已是目标时区时间并补齐 tzinfo（向后兼容现有调用方与单测）。
    """
    resolved = tz or get_app_timezone()
    if dt.tzinfo is None:
        return dt.replace(tzinfo=resolved)
    return dt.astimezone(resolved)


def format_app_time(
    value: Optional[Union[datetime, str]] = None,
    fmt: str = "%Y-%m-%d %H:%M:%S",
    tz: Optional[tzinfo] = None,
) -> str:
    """
    将 datetime 或带时区的 ISO-8601 字符串（如 GitHub API 的 2026-12-24T19:57:35Z）
    统一转换为应用时区（默认 UTC+8）格式化输出；无时区标识的已格式化字符串原样保留。
    """
    resolved = tz or get_app_timezone()
    if value is None:
        return now_app_time(resolved).strftime(fmt)
    if isinstance(value, datetime):
        return to_app_timezone(value, resolved).strftime(fmt)

    text = str(value).strip()
    if not text:
        return now_app_time(resolved).strftime(fmt)

    if text.endswith(("Z", "z")) or re.search(r"[+-]\d{2}:?\d{2}$", text):
        normalized_iso = text[:-1] + "+00:00" if text.endswith(("Z", "z")) else text
        # 兼容 Python 3.10 fromisoformat：将 +0800 转为 +08:00
        normalized_iso = re.sub(r"([+-]\d{2})(\d{2})$", r"\1:\2", normalized_iso)
        try:
            parsed = datetime.fromisoformat(normalized_iso)
            if parsed.tzinfo is not None:
                return parsed.astimezone(resolved).strftime(fmt)
        except ValueError:
            pass
    return text


def format_app_filename_ts(
    dt: Optional[datetime] = None,
    tz: Optional[tzinfo] = None,
) -> str:
    """生成用于报告文件命名的目标时区时间戳 YYYYMMDD_HHMMSS（默认 UTC+8）。"""
    resolved = tz or get_app_timezone()
    target = to_app_timezone(dt, resolved) if dt is not None else now_app_time(resolved)
    return target.strftime("%Y%m%d_%H%M%S")


APP_TIMEZONE = (os.getenv("APP_TIMEZONE") or "Asia/Shanghai").strip() or "Asia/Shanghai"


def normalize_proxy_url(raw_url: str) -> str:
    """
    规范化代理地址：
    1. 裸 host:port（如 127.0.0.1:10808）自动补全 http://；
    2. 本机回环 https://127.0.0.1:... 或 https://localhost:... 自动修正为 http://，
       避免 urllib3 2.x 对本机 HTTP 代理发起 TLS-in-TLS 握手触发 SSLEOFError。
    """
    cleaned = (raw_url or "").strip()
    if not cleaned:
        return ""
    if "://" not in cleaned:
        cleaned = f"http://{cleaned}"
    parsed = urlparse(cleaned)
    host = (parsed.hostname or "").lower()
    if parsed.scheme.lower() == "https" and host in ("127.0.0.1", "localhost", "::1"):
        cleaned = "http://" + cleaned[len("https://") :]
    return cleaned


def configure_network_proxy() -> str:
    """
    统一同步 PROXY_URL / HTTP_PROXY / HTTPS_PROXY 环境变量供 PyGithub 与 requests 共用，
    并自动修正本机代理的 https:// scheme 误配。返回当前生效的 HTTPS 代理地址（无则空串）。
    """
    proxy_url = normalize_proxy_url(os.getenv("PROXY_URL") or os.getenv("GITHUB_PROXY_URL") or "")
    http_proxy = normalize_proxy_url(os.getenv("HTTP_PROXY") or os.getenv("http_proxy") or "")
    https_proxy = normalize_proxy_url(os.getenv("HTTPS_PROXY") or os.getenv("https_proxy") or "")

    effective_http = http_proxy or proxy_url
    effective_https = https_proxy or proxy_url or http_proxy

    if effective_http:
        os.environ["HTTP_PROXY"] = effective_http
        os.environ["http_proxy"] = effective_http
    if effective_https:
        os.environ["HTTPS_PROXY"] = effective_https
        os.environ["https_proxy"] = effective_https
    return effective_https


EFFECTIVE_HTTPS_PROXY = configure_network_proxy()


def _parse_bool_env(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in ("1", "true", "yes", "on")


def parse_github_tokens(raw_tokens: Optional[str] = None, fallback_token: str = "") -> list:
    """解析逗号/换行分隔的多 GitHub Token 池（向后兼容单 GITHUB_TOKEN）。"""
    source = raw_tokens if raw_tokens is not None else os.getenv("GITHUB_TOKENS", "")
    tokens = []
    if source:
        for part in source.replace("\n", ",").split(","):
            cleaned = part.strip()
            if cleaned and cleaned not in tokens:
                tokens.append(cleaned)
    single = (fallback_token or os.getenv("GITHUB_TOKEN", "")).strip()
    if single and single not in tokens:
        tokens.append(single)
    return tokens


# GitHub 配置（支持单 GITHUB_TOKEN 或逗号分隔 GITHUB_TOKENS 多 Token 轮换池）
GITHUB_TOKEN = os.getenv("GITHUB_TOKEN", "")
GITHUB_TOKENS = parse_github_tokens(os.getenv("GITHUB_TOKENS", ""), GITHUB_TOKEN)

# 扫描与输出配置
SCAN_INTERVAL_HOURS = int(os.getenv("SCAN_INTERVAL_HOURS", 24))
OUTPUT_DIR = os.getenv("OUTPUT_DIR", "./scan_reports")
ARCHIVE_DIR = os.getenv("ARCHIVE_DIR", OUTPUT_DIR)
EVENT_CURSOR_FILE = os.getenv("EVENT_CURSOR_FILE", "./scan_history/event_cursor.json")
LIVE_STATUS_FILE = os.getenv("LIVE_STATUS_FILE", "./scan_history/live_status.json")

# 本地实时看板默认配置（默认仅绑定本机回环 127.0.0.1，防止局域网/公网暴露）
DASHBOARD_HOST = os.getenv("DASHBOARD_HOST", "127.0.0.1").strip() or "127.0.0.1"
DASHBOARD_PORT = int(os.getenv("DASHBOARD_PORT", 8765))
DASHBOARD_TOKEN = os.getenv("DASHBOARD_TOKEN", "").strip()

# 默认不做脱敏（保留可选开关用于需要脱敏的场景）
MASK_SECRETS = _parse_bool_env("MASK_SECRETS", False)

# 文件大小、单仓上限、超时与 Diff 安全上限（避免大仓/大文件/大补丁导致内存膨胀或超时卡死）
MAX_FILE_SIZE_BYTES = int(os.getenv("MAX_FILE_SIZE_BYTES", 1024 * 1024))
MAX_PATCH_CHARS = int(os.getenv("MAX_PATCH_CHARS", 512 * 1024))
SHALLOW_CLONE_TIMEOUT_SECONDS = int(os.getenv("SHALLOW_CLONE_TIMEOUT_SECONDS", 60))
DEFAULT_SCAN_TIMEOUT_MINUTES = int(os.getenv("SCAN_TIMEOUT_MINUTES", 45))
MAX_FILES_PER_REPO = int(os.getenv("MAX_FILES_PER_REPO", 250))
MAX_REPO_SCAN_SECONDS = int(os.getenv("MAX_REPO_SCAN_SECONDS", 180))
MAX_RECURSIVE_DIR_CALLS = int(os.getenv("MAX_RECURSIVE_DIR_CALLS", 40))

# 密钥随机性双引擎阈值（香农熵内置零依赖；若环境安装 tiktoken 自动启用 Betterleaks 同款 BPE Token Efficiency）
MIN_SHANNON_ENTROPY_STRONG_PREFIX = float(os.getenv("MIN_SHANNON_ENTROPY_STRONG_PREFIX", 2.6))
MIN_SHANNON_ENTROPY_HEX = float(os.getenv("MIN_SHANNON_ENTROPY_HEX", 3.0))
MIN_SHANNON_ENTROPY_GENERIC = float(os.getenv("MIN_SHANNON_ENTROPY_GENERIC", 3.4))
ENABLE_BPE_TOKEN_EFFICIENCY = _parse_bool_env("ENABLE_BPE_TOKEN_EFFICIENCY", True)
MAX_BPE_TOKEN_EFFICIENCY = float(os.getenv("MAX_BPE_TOKEN_EFFICIENCY", 3.2))

# GitHub Events API 采集配置
GITHUB_API_BASE_URL = os.getenv("GITHUB_API_BASE_URL", "https://api.github.com")
EVENT_POLL_INTERVAL_SECONDS = int(os.getenv("EVENT_POLL_INTERVAL_SECONDS", 60))
EVENT_HTTP_CONNECT_TIMEOUT = float(os.getenv("EVENT_HTTP_CONNECT_TIMEOUT", 10.0))
EVENT_HTTP_READ_TIMEOUT = float(os.getenv("EVENT_HTTP_READ_TIMEOUT", 30.0))
EVENT_MIN_RATE_LIMIT_REMAINING = int(os.getenv("EVENT_MIN_RATE_LIMIT_REMAINING", 50))
EVENT_MAX_RATE_LIMIT_WAIT_SECONDS = int(os.getenv("EVENT_MAX_RATE_LIMIT_WAIT_SECONDS", 300))
EVENT_CURSOR_MAX_IDS = int(os.getenv("EVENT_CURSOR_MAX_IDS", 2000))
EVENT_CURSOR_MAX_FINDING_IDS = int(os.getenv("EVENT_CURSOR_MAX_FINDING_IDS", 10000))
EVENT_PER_PAGE = int(os.getenv("EVENT_PER_PAGE", 100))

# AI 相关的敏感信息模式（越具体的前缀越靠前，环境变量赋值使用捕获组提取纯密钥值）
# 全面覆盖：Anthropic、OpenAI、AWS Bedrock Claude、OpenRouter、
# Google AI Studio / Gemini API、Vertex AI Gemini、Azure Claude、Azure GPT 等
SENSITIVE_PATTERNS = [
    # ===== 强格式前缀密钥（特定前缀必须排在通用 sk- 之前；加负向后行断言防止命中英文词尾或 URL 路径） =====
    # OpenAI Project / Service Account / Admin API Key
    r"(?<![A-Za-z0-9_-])sk-proj-[a-zA-Z0-9_-]{32,}",
    r"(?<![A-Za-z0-9_-])sk-svcacct-[a-zA-Z0-9_-]{32,}",
    r"(?<![A-Za-z0-9_-])sk-admin-[a-zA-Z0-9_-]{32,}",
    # Anthropic Claude API Key
    r"(?<![A-Za-z0-9_-])sk-ant-[a-zA-Z0-9_-]{32,}",
    # OpenRouter API Key
    r"(?<![A-Za-z0-9_-])sk-or-v1-[0-9a-fA-F]{64}\b",
    # OpenAI 及兼容格式密钥（legacy/DeepSeek/One-API 均为纯字母数字，不含连字符，避免误抓 sk-hynix-to-invest-... 等 URL slug）
    r"(?<![A-Za-z0-9_/-])sk-[a-zA-Z0-9]{32,}(?![A-Za-z0-9_-])",
    # Google AI Studio / Gemini API Key
    r"(?<![A-Za-z0-9_-])AIza[0-9A-Za-z_-]{35}\b",
    # Google Vertex AI Express Mode API Key
    r"\bAQ\.[A-Za-z0-9_-]{35,}\b",
    # GCP Service Account JSON 私钥（Vertex AI 认证）
    r'"private_key"[\s]*:[\s]*"(-----BEGIN (?:RSA )?PRIVATE KEY-----\\n[A-Za-z0-9+/=\\n]{60,}(?:-----END (?:RSA )?PRIVATE KEY-----(?:\\n)?)?)"',
    # AWS Bedrock API Key (Bearer Token)
    r"\bABSK[A-Za-z0-9+/=_-]{40,}",
    # AWS IAM Access Key ID (Bedrock SigV4 认证)
    r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b",
    # Hugging Face Access Token
    r"(?<![A-Za-z0-9_-])hf_[a-zA-Z0-9]{30,}\b",
    # Groq API Key
    r"(?<![A-Za-z0-9_-])gsk_[a-zA-Z0-9]{32,}\b",
    # xAI (Grok) API Key
    r"(?<![A-Za-z0-9_/-])xai-[a-zA-Z0-9_-]{32,}",
    # Replicate / Perplexity / Fireworks 强前缀密钥
    r"\br8_[a-zA-Z0-9]{32,}\b",
    r"(?<![A-Za-z0-9_/-])pplx-[a-zA-Z0-9]{32,}\b",
    r"\bfw_[a-zA-Z0-9]{32,}\b",

    # ===== 常见环境变量名模式 (snake_case，使用 \b 防止被更短的子串变量名抢先匹配) =====
    # Azure Claude / Azure AI Foundry
    r'\bAZURE_ANTHROPIC_API_KEY[\s]*=[\s]*["\']?([a-zA-Z0-9_-]{20,})["\']?',
    r'\bAZURE_CLAUDE_API_KEY[\s]*=[\s]*["\']?([a-zA-Z0-9_-]{20,})["\']?',
    r'\bANTHROPIC_FOUNDRY_API_KEY[\s]*=[\s]*["\']?([a-zA-Z0-9_-]{20,})["\']?',
    r'\bAZURE_AI_FOUNDRY_API_KEY[\s]*=[\s]*["\']?([a-zA-Z0-9_-]{20,})["\']?',
    r'\bAZURE_AI_API_KEY[\s]*=[\s]*["\']?([a-zA-Z0-9_-]{20,})["\']?',
    r'\bAZURE_INFERENCE_CREDENTIAL[\s]*=[\s]*["\']?([a-zA-Z0-9_-]{20,})["\']?',

    # Azure GPT (Azure OpenAI)
    r'\bAZURE_OPENAI_KEY[\s]*=[\s]*["\']?([a-zA-Z0-9_-]{20,})["\']?',
    r'\bAZURE_OPENAI_API_KEY[\s]*=[\s]*["\']?([a-zA-Z0-9_-]{20,})["\']?',
    r'\bazure_openai_api_key[\s]*=[\s]*["\']?([a-zA-Z0-9_-]{20,})["\']?',
    r'\bAZURE_OPENAI_TOKEN[\s]*=[\s]*["\']?([a-zA-Z0-9_-]{20,})["\']?',
    r'\bAZURE_API_KEY[\s]*=[\s]*["\']?([a-zA-Z0-9_-]{20,})["\']?',

    # OpenAI
    r'\bOPENAI_API_KEY[\s]*=[\s]*["\']?([a-zA-Z0-9_-]{20,})["\']?',
    r'\bopenai_api_key[\s]*=[\s]*["\']?([a-zA-Z0-9_-]{20,})["\']?',
    r'\bOPENAI_KEY[\s]*=[\s]*["\']?([a-zA-Z0-9_-]{20,})["\']?',

    # Anthropic / Claude
    r'\bANTHROPIC_AUTH_TOKEN[\s]*=[\s]*["\']?([a-zA-Z0-9_-]{20,})["\']?',
    r'\bANTHROPIC_API_KEY[\s]*=[\s]*["\']?([a-zA-Z0-9_-]{20,})["\']?',
    r'\banthropic_api_key[\s]*=[\s]*["\']?([a-zA-Z0-9_-]{20,})["\']?',
    r'\bCLAUDE_API_KEY[\s]*=[\s]*["\']?([a-zA-Z0-9_-]{20,})["\']?',
    r'\bclaude_api_key[\s]*=[\s]*["\']?([a-zA-Z0-9_-]{20,})["\']?',

    # AWS Bedrock Claude & AWS IAM Secret
    r'\bAWS_BEARER_TOKEN_BEDROCK[\s]*=[\s]*["\']?([A-Za-z0-9+/=_-]{20,})["\']?',
    r'\bBEDROCK_API_KEY[\s]*=[\s]*["\']?([A-Za-z0-9+/=_-]{20,})["\']?',
    r'\bAWS_SECRET_ACCESS_KEY[\s]*[:=][\s]*["\']?([A-Za-z0-9/+=]{40})["\']?',
    r'\baws_secret_access_key[\s]*[:=][\s]*["\']?([A-Za-z0-9/+=]{40})["\']?',

    # OpenRouter
    r'\bOPENROUTER_API_KEY[\s]*=[\s]*["\']?([a-zA-Z0-9_-]{20,})["\']?',
    r'\bopenrouter_api_key[\s]*=[\s]*["\']?([a-zA-Z0-9_-]{20,})["\']?',

    # Google AI Studio / Gemini API（含新一代 google-genai 与 Vercel AI SDK 变量）
    r'\bGOOGLE_GENAI_API_KEY[\s]*=[\s]*["\']?([a-zA-Z0-9._-]{20,})["\']?',
    r'\bGOOGLE_GENERATIVE_AI_API_KEY[\s]*=[\s]*["\']?([a-zA-Z0-9._-]{20,})["\']?',
    r'\bGOOGLE_API_KEY[\s]*=[\s]*["\']?([a-zA-Z0-9._-]{20,})["\']?',
    r'\bgoogle_api_key[\s]*=[\s]*["\']?([a-zA-Z0-9._-]{20,})["\']?',
    r'\bGEMINI_API_KEY[\s]*=[\s]*["\']?([a-zA-Z0-9._-]{20,})["\']?',
    r'\bgemini_api_key[\s]*=[\s]*["\']?([a-zA-Z0-9._-]{20,})["\']?',

    # Google Vertex AI Gemini
    r'\bVERTEX_AI_API_KEY[\s]*=[\s]*["\']?([a-zA-Z0-9._-]{20,})["\']?',
    r'\bVERTEX_API_KEY[\s]*=[\s]*["\']?([a-zA-Z0-9._-]{20,})["\']?',
    r'\bGOOGLE_CLOUD_API_KEY[\s]*=[\s]*["\']?([a-zA-Z0-9._-]{20,})["\']?',

    # DeepSeek / Groq / xAI / Hugging Face / Cohere / 主流云厂商与推理平台
    r'\bDEEPSEEK_API_KEY[\s]*=[\s]*["\']?([a-zA-Z0-9_-]{20,})["\']?',
    r'\bDASHSCOPE_API_KEY[\s]*=[\s]*["\']?([a-zA-Z0-9_-]{20,})["\']?',
    r'\bMOONSHOT_API_KEY[\s]*=[\s]*["\']?([a-zA-Z0-9_-]{20,})["\']?',
    r'\bZHIPU_API_KEY[\s]*=[\s]*["\']?([a-zA-Z0-9_-]{20,})["\']?',
    r'\bPERPLEXITY_API_KEY[\s]*=[\s]*["\']?([a-zA-Z0-9_-]{20,})["\']?',
    r'\bREPLICATE_API_TOKEN[\s]*=[\s]*["\']?([a-zA-Z0-9_-]{20,})["\']?',
    r'\bGROQ_API_KEY[\s]*=[\s]*["\']?([a-zA-Z0-9_-]{20,})["\']?',
    r'\bXAI_API_KEY[\s]*=[\s]*["\']?([a-zA-Z0-9_-]{20,})["\']?',
    r'\bHUGGINGFACE_API_KEY[\s]*=[\s]*["\']?([a-zA-Z0-9_-]{20,})["\']?',
    r'\bHF_TOKEN[\s]*=[\s]*["\']?([a-zA-Z0-9_-]{20,})["\']?',
    r'\bCOHERE_API_KEY[\s]*=[\s]*["\']?([a-zA-Z0-9_-]{20,})["\']?',

    # AI / Chat / 通用 API Key
    r'\bAI_API_KEY[\s]*=[\s]*["\']?([a-zA-Z0-9_-]{20,})["\']?',
    r'\bai_api_key[\s]*=[\s]*["\']?([a-zA-Z0-9_-]{20,})["\']?',
    r'\bCHAT_API_KEY[\s]*=[\s]*["\']?([a-zA-Z0-9_-]{20,})["\']?',
    r'\bchat_api_key[\s]*=[\s]*["\']?([a-zA-Z0-9_-]{20,})["\']?',
    r'\bAPI_KEY[\s]*=[\s]*["\']?([a-zA-Z0-9_-]{20,})["\']?',
    r'\bapi_key[\s]*=[\s]*["\']?([a-zA-Z0-9_-]{20,})["\']?',

    # ===== camelCase 和 PascalCase 模式 =====
    r'\bazureAnthropicApiKey[\s]*[:=][\s]*["\']([a-zA-Z0-9_-]{20,})["\']',
    r'\bazureClaudeApiKey[\s]*[:=][\s]*["\']([a-zA-Z0-9_-]{20,})["\']',
    r'\banthropicFoundryApiKey[\s]*[:=][\s]*["\']([a-zA-Z0-9_-]{20,})["\']',
    r'\bazureAiFoundryApiKey[\s]*[:=][\s]*["\']([a-zA-Z0-9_-]{20,})["\']',
    r'\bazureOpenAIApiKey[\s]*[:=][\s]*["\']([a-zA-Z0-9_-]{20,})["\']',
    r'\bazureOpenaiApiKey[\s]*[:=][\s]*["\']([a-zA-Z0-9_-]{20,})["\']',
    r'\bazureApiKey[\s]*[:=][\s]*["\']([a-zA-Z0-9_-]{20,})["\']',
    r'\bopenaiApiKey[\s]*[:=][\s]*["\']([a-zA-Z0-9_-]{20,})["\']',
    r'\bOpenaiApiKey[\s]*[:=][\s]*["\']([a-zA-Z0-9_-]{20,})["\']',
    r'\bopenAIKey[\s]*[:=][\s]*["\']([a-zA-Z0-9_-]{20,})["\']',
    r'\banthropicApiKey[\s]*[:=][\s]*["\']([a-zA-Z0-9_-]{20,})["\']',
    r'\bAnthropicApiKey[\s]*[:=][\s]*["\']([a-zA-Z0-9_-]{20,})["\']',
    r'\bopenrouterApiKey[\s]*[:=][\s]*["\']([a-zA-Z0-9_-]{20,})["\']',
    r'\bOpenRouterApiKey[\s]*[:=][\s]*["\']([a-zA-Z0-9_-]{20,})["\']',
    r'\bgeminiApiKey[\s]*[:=][\s]*["\']([a-zA-Z0-9._-]{20,})["\']',
    r'\bGeminiApiKey[\s]*[:=][\s]*["\']([a-zA-Z0-9._-]{20,})["\']',
    r'\bgoogleApiKey[\s]*[:=][\s]*["\']([a-zA-Z0-9._-]{20,})["\']',
    r'\bvertexApiKey[\s]*[:=][\s]*["\']([a-zA-Z0-9._-]{20,})["\']',
    r'\bvertexAiApiKey[\s]*[:=][\s]*["\']([a-zA-Z0-9._-]{20,})["\']',
    r'\bbedrockApiKey[\s]*[:=][\s]*["\']([A-Za-z0-9+/=_-]{20,})["\']',
    r'\bawsSecretAccessKey[\s]*[:=][\s]*["\']([A-Za-z0-9/+=]{40})["\']',
    r'\bchatApiKey[\s]*[:=][\s]*["\']([a-zA-Z0-9_-]{20,})["\']',
    r'\bChatApiKey[\s]*[:=][\s]*["\']([a-zA-Z0-9_-]{20,})["\']',
    r'\bapiKey[\s]*[:=][\s]*["\']([a-zA-Z0-9_-]{20,})["\']',
    r'\bApiKey[\s]*[:=][\s]*["\']([a-zA-Z0-9_-]{20,})["\']',
]

# GitHub /search/repositories 最新活跃 AI 仓库检索关键词（配合 pushed:>= 与 sort=updated）
AI_REPO_SEARCH_QUERIES = [
    "openai",
    "anthropic claude",
    "gemini",
    "openrouter",
    "bedrock claude",
    "vertex ai gemini",
    "azure openai",
    "langchain OR llm OR agent",
]

# 自动模式默认发现策略：hybrid（最新活跃仓库 + Code Search 互补）/ repos / code
AUTO_DISCOVERY_MODE = os.getenv("AUTO_DISCOVERY_MODE", "hybrid")
RECENT_PUSH_DAYS = int(os.getenv("RECENT_PUSH_DAYS", 7))

# GitHub REST /search/code 精准文件限定查询（严格遵循旧版 REST 语法：filename:/extension: + -test -example 降噪，禁用仅网页版支持的 path:*.env 与括号 OR）
AI_FILE_SCOPED_CODE_QUERIES = [
    "OPENAI_API_KEY filename:.env -test -example",
    "OPENAI_API_KEY filename:.env.production -test",
    "ANTHROPIC_API_KEY filename:.env -test -example",
    "GEMINI_API_KEY filename:.env -test -example",
    "GOOGLE_GENAI_API_KEY filename:.env -test -example",
    "OPENROUTER_API_KEY filename:.env -test -example",
    "AZURE_OPENAI_API_KEY filename:.env -test -example",
    "AWS_BEARER_TOKEN_BEDROCK filename:.env -test -example",
    "OPENAI_API_KEY filename:docker-compose.yml -test",
    "API_KEY filename:terraform.tfvars -test",
    "sk-proj- extension:json -test -example",
    "sk-ant- extension:json -test -example",
    "sk-proj- extension:yml -test -example",
    "sk-ant- extension:yaml -test -example",
    "AIzaSy extension:json -test -example",
]

# GitHub 搜索关键词（高精准前缀与主流云厂商环境变量优先）
AI_SEARCH_KEYWORDS = [
    "sk-ant-",
    "sk-proj-",
    "sk-or-v1-",
    "AWS_BEARER_TOKEN_BEDROCK",
    "AZURE_OPENAI_API_KEY",
    "AZURE_ANTHROPIC_API_KEY",
    "ANTHROPIC_FOUNDRY_API_KEY",
    "GEMINI_API_KEY",
    "VERTEX_AI_API_KEY",
    "OPENROUTER_API_KEY",
    "OPENAI_API_KEY",
    "ANTHROPIC_API_KEY",
    "ANTHROPIC_AUTH_TOKEN",
    "AIzaSy",
    "AI_API_KEY",
    "chat_api_key",
    "chatApiKey",
    "openai api",
    "anthropic claude",
    "gpt api",
    "apiKey",
]

# 要排除的文件扩展名
EXCLUDED_EXTENSIONS = [
    ".jpg", ".jpeg", ".png", ".gif", ".bmp", ".svg", ".ico", ".webp",
    ".mp4", ".avi", ".mov", ".wmv", ".mp3", ".wav",
    ".zip", ".tar", ".gz", ".rar", ".7z", ".whl",
    ".exe", ".dll", ".so", ".dylib", ".bin", ".pyc",
    ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx",
    ".woff", ".woff2", ".ttf", ".eot",
    ".min.js", ".min.css", ".map", ".lock",
]

# 要排除的目录
EXCLUDED_DIRS = [
    "node_modules",
    ".git",
    "dist",
    "build",
    "__pycache__",
    "venv",
    ".venv",
    "env",
    "vendor",
    "target",
    ".next",
    ".nuxt",
    "coverage",
]

# GitHub API 速率限制与防撞墙节流配置
MAX_REPOS_PER_SEARCH = 100
SEARCH_DELAY_SECONDS = 2
CORE_MIN_RATE_LIMIT_REMAINING = int(os.getenv("CORE_MIN_RATE_LIMIT_REMAINING", 50))
REPO_SEARCH_DELAY_SECONDS = float(os.getenv("REPO_SEARCH_DELAY_SECONDS", 2.5))
CODE_SEARCH_DELAY_SECONDS = float(os.getenv("CODE_SEARCH_DELAY_SECONDS", 7.0))
SEARCH_RATE_LIMIT_FALLBACK_SLEEP = int(os.getenv("SEARCH_RATE_LIMIT_FALLBACK_SLEEP", 65))
MAX_CODE_SEARCH_ITEMS_PER_KEYWORD = int(os.getenv("MAX_CODE_SEARCH_ITEMS_PER_KEYWORD", 30))
MAX_REPO_SEARCH_ITEMS_PER_QUERY = int(os.getenv("MAX_REPO_SEARCH_ITEMS_PER_QUERY", 60))
