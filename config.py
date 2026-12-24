"""
配置文件 - InCloud GitHub 云上扫描器
"""
import os
from dotenv import load_dotenv

# 加载环境变量
load_dotenv()


def _parse_bool_env(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in ("1", "true", "yes", "on")


# GitHub 配置
GITHUB_TOKEN = os.getenv("GITHUB_TOKEN", "")

# 扫描与输出配置
SCAN_INTERVAL_HOURS = int(os.getenv("SCAN_INTERVAL_HOURS", 24))
OUTPUT_DIR = os.getenv("OUTPUT_DIR", "./scan_reports")
ARCHIVE_DIR = os.getenv("ARCHIVE_DIR", OUTPUT_DIR)
EVENT_CURSOR_FILE = os.getenv("EVENT_CURSOR_FILE", "./scan_history/event_cursor.json")

# 默认不做脱敏（保留可选开关用于需要脱敏的场景）
MASK_SECRETS = _parse_bool_env("MASK_SECRETS", False)

# 文件大小与 Diff 安全上限（避免大文件/大补丁导致内存膨胀）
MAX_FILE_SIZE_BYTES = int(os.getenv("MAX_FILE_SIZE_BYTES", 1024 * 1024))
MAX_PATCH_CHARS = int(os.getenv("MAX_PATCH_CHARS", 512 * 1024))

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
SENSITIVE_PATTERNS = [
    # ===== 强格式前缀密钥 =====
    # OpenAI Project / Service Account API Key
    r"sk-proj-[a-zA-Z0-9_-]{32,}",
    r"sk-svcacct-[a-zA-Z0-9_-]{32,}",
    # Anthropic Claude API Key
    r"sk-ant-[a-zA-Z0-9_-]{32,}",
    # OpenAI 及兼容格式密钥
    r"sk-[a-zA-Z0-9_-]{32,}",
    # Google AI (Gemini) API Key
    r"AIza[0-9A-Za-z_-]{35}",
    # Hugging Face Access Token
    r"hf_[a-zA-Z0-9]{30,}",
    # Groq API Key
    r"gsk_[a-zA-Z0-9]{32,}",
    # xAI (Grok) API Key
    r"xai-[a-zA-Z0-9_-]{32,}",

    # ===== 常见环境变量名模式 (snake_case) =====
    # OpenAI
    r'OPENAI_API_KEY[\s]*=[\s]*["\']?([a-zA-Z0-9_-]{20,})["\']?',
    r'openai_api_key[\s]*=[\s]*["\']?([a-zA-Z0-9_-]{20,})["\']?',
    r'OPENAI_KEY[\s]*=[\s]*["\']?([a-zA-Z0-9_-]{20,})["\']?',

    # Anthropic / Claude
    r'ANTHROPIC_AUTH_TOKEN[\s]*=[\s]*["\']?([a-zA-Z0-9_-]{20,})["\']?',
    r'ANTHROPIC_API_KEY[\s]*=[\s]*["\']?([a-zA-Z0-9_-]{20,})["\']?',
    r'anthropic_api_key[\s]*=[\s]*["\']?([a-zA-Z0-9_-]{20,})["\']?',
    r'CLAUDE_API_KEY[\s]*=[\s]*["\']?([a-zA-Z0-9_-]{20,})["\']?',
    r'claude_api_key[\s]*=[\s]*["\']?([a-zA-Z0-9_-]{20,})["\']?',

    # Google AI / Gemini
    r'GOOGLE_API_KEY[\s]*=[\s]*["\']?([a-zA-Z0-9_-]{20,})["\']?',
    r'GEMINI_API_KEY[\s]*=[\s]*["\']?([a-zA-Z0-9_-]{20,})["\']?',

    # DeepSeek / OpenRouter / Groq / xAI
    r'DEEPSEEK_API_KEY[\s]*=[\s]*["\']?([a-zA-Z0-9_-]{20,})["\']?',
    r'OPENROUTER_API_KEY[\s]*=[\s]*["\']?([a-zA-Z0-9_-]{20,})["\']?',
    r'GROQ_API_KEY[\s]*=[\s]*["\']?([a-zA-Z0-9_-]{20,})["\']?',
    r'XAI_API_KEY[\s]*=[\s]*["\']?([a-zA-Z0-9_-]{20,})["\']?',

    # Hugging Face / Cohere / Azure OpenAI
    r'HUGGINGFACE_API_KEY[\s]*=[\s]*["\']?([a-zA-Z0-9_-]{20,})["\']?',
    r'HF_TOKEN[\s]*=[\s]*["\']?([a-zA-Z0-9_-]{20,})["\']?',
    r'COHERE_API_KEY[\s]*=[\s]*["\']?([a-zA-Z0-9_-]{20,})["\']?',
    r'AZURE_OPENAI_KEY[\s]*=[\s]*["\']?([a-zA-Z0-9_-]{20,})["\']?',
    r'AZURE_OPENAI_API_KEY[\s]*=[\s]*["\']?([a-zA-Z0-9_-]{20,})["\']?',

    # AI / Chat / 通用 API Key
    r'AI_API_KEY[\s]*=[\s]*["\']?([a-zA-Z0-9_-]{20,})["\']?',
    r'ai_api_key[\s]*=[\s]*["\']?([a-zA-Z0-9_-]{20,})["\']?',
    r'CHAT_API_KEY[\s]*=[\s]*["\']?([a-zA-Z0-9_-]{20,})["\']?',
    r'chat_api_key[\s]*=[\s]*["\']?([a-zA-Z0-9_-]{20,})["\']?',
    r'API_KEY[\s]*=[\s]*["\']?([a-zA-Z0-9_-]{20,})["\']?',
    r'api_key[\s]*=[\s]*["\']?([a-zA-Z0-9_-]{20,})["\']?',

    # ===== camelCase 和 PascalCase 模式 =====
    r'openaiApiKey[\s]*[:=][\s]*["\']([a-zA-Z0-9_-]{20,})["\']',
    r'OpenaiApiKey[\s]*[:=][\s]*["\']([a-zA-Z0-9_-]{20,})["\']',
    r'openAIKey[\s]*[:=][\s]*["\']([a-zA-Z0-9_-]{20,})["\']',
    r'anthropicApiKey[\s]*[:=][\s]*["\']([a-zA-Z0-9_-]{20,})["\']',
    r'AnthropicApiKey[\s]*[:=][\s]*["\']([a-zA-Z0-9_-]{20,})["\']',
    r'chatApiKey[\s]*[:=][\s]*["\']([a-zA-Z0-9_-]{20,})["\']',
    r'ChatApiKey[\s]*[:=][\s]*["\']([a-zA-Z0-9_-]{20,})["\']',
    r'apiKey[\s]*[:=][\s]*["\']([a-zA-Z0-9_-]{20,})["\']',
    r'ApiKey[\s]*[:=][\s]*["\']([a-zA-Z0-9_-]{20,})["\']',
]

# GitHub 搜索关键词
AI_SEARCH_KEYWORDS = [
    "openai api",
    "anthropic claude",
    "gpt api",
    "AI_API_KEY",
    "ANTHROPIC_AUTH_TOKEN",
    "chat_api_key",
    "apiKey",
    "sk-ant-",
    "sk-proj-",
    "OPENAI_API_KEY",
    "chatApiKey",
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

# GitHub API 速率限制
MAX_REPOS_PER_SEARCH = 100
SEARCH_DELAY_SECONDS = 2
