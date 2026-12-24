"""SecretDetector 缺陷复现与全覆盖回归测试。"""
import unittest

from secret_detector import SecretDetector


# 合成测试凭据（完全虚构的高熵伪随机串，仅用于离线正则单测）
SYNTHETIC_OPENAI_PROJ = "sk-proj-AbCdEf0123456789_GhIjKlMnOpQrStUvWxYz01234567"
SYNTHETIC_ANTHROPIC = "sk-ant-api03-AbCdEf0123456789_GhIjKlMnOpQrStUvWxYz012345"
SYNTHETIC_GEMINI = "AIzaSyAbCdEf0123456789_GhIjKlMnOpQrStUv"
SYNTHETIC_OPENAI_LEGACY = "sk-AbCdEf0123456789GhIjKlMnOpQrStUvWxYz0123456789"
SYNTHETIC_HF = "hf_AbCdEf0123456789GhIjKlMnOpQrStUvWx"
SYNTHETIC_GROQ = "gsk_AbCdEf0123456789GhIjKlMnOpQrStUvWxYz"
SYNTHETIC_XAI = "xai-AbCdEf0123456789GhIjKlMnOpQrStUvWxYz"
SYNTHETIC_OPENROUTER = "sk-or-v1-" + "0123456789abcdef" * 4
SYNTHETIC_BEDROCK_ABSK = "ABSKQmVkcm9ja0FwaUtleV9TeW50aGV0aWNfMDEyMzQ1Njc4OWFiY2RlZmdoaWprbG1ub3A="
SYNTHETIC_AWS_AKIA = "AKIA9A8B7C6D5E4F3G2H"
SYNTHETIC_AWS_SECRET = "wJalrXUtnFEMI/K7MDENG/bPxRfiCY9A8B7C6D5E"
SYNTHETIC_VERTEX_AQ = "AQ.Ab8RN6SynthKey0123456789_GhIjKlMnOpQrStUvWxYz0123"
SYNTHETIC_GCP_PEM = (
    "-----BEGIN PRIVATE KEY-----\\n"
    "MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQC9Synth0123456789+/=\\n"
    "-----END PRIVATE KEY-----\\n"
)
SYNTHETIC_AZURE_CLAUDE = "azClauDe9a8b7c6d5e4f3g2h1i0j9k8l7m6n"
SYNTHETIC_AZURE_GPT = "azGptKey9a8b7c6d5e4f3g2h1i0j9k8l7m6n"
SYNTHETIC_ENV_TOKEN = "tok_9a8b7c6d5e4f3g2h1i0j9k8l7m6n"


class TestSecretDetector(unittest.TestCase):
    def setUp(self):
        self.detector = SecretDetector()

    def test_detects_underscore_keys_without_false_filtering(self):
        """LBA-1: 包含合法单下划线的 OpenAI/Anthropic/Gemini 密钥不应被占位符规则误杀。"""
        text = "\n".join([
            f'key1 = "{SYNTHETIC_OPENAI_PROJ}"',
            f'key2 = "{SYNTHETIC_ANTHROPIC}"',
            f'key3 = "{SYNTHETIC_GEMINI}"',
        ])
        findings = self.detector.deduplicate_findings(
            self.detector.detect_secrets_in_text(text, "app/client.py")
        )
        found_secrets = {item["secret"] for item in findings}
        self.assertIn(SYNTHETIC_OPENAI_PROJ, found_secrets)
        self.assertIn(SYNTHETIC_ANTHROPIC, found_secrets)
        self.assertIn(SYNTHETIC_GEMINI, found_secrets)
        for item in findings:
            self.assertEqual(item["confidence"], "high")

    def test_detects_additional_ai_provider_prefixes(self):
        """支持 Hugging Face / Groq / xAI 前缀与 DeepSeek 环境变量。"""
        text = "\n".join([
            f'HF = "{SYNTHETIC_HF}"',
            f'GROQ = "{SYNTHETIC_GROQ}"',
            f'XAI = "{SYNTHETIC_XAI}"',
            f'DEEPSEEK_API_KEY="{SYNTHETIC_ENV_TOKEN}"',
        ])
        findings = self.detector.deduplicate_findings(
            self.detector.detect_secrets_in_text(text, "settings.py")
        )
        by_secret = {item["secret"]: item for item in findings}
        self.assertEqual(by_secret[SYNTHETIC_HF]["confidence"], "high")
        self.assertIn("Hugging Face", by_secret[SYNTHETIC_HF]["secret_type"])
        self.assertEqual(by_secret[SYNTHETIC_GROQ]["confidence"], "high")
        self.assertEqual(by_secret[SYNTHETIC_XAI]["confidence"], "high")
        self.assertEqual(by_secret[SYNTHETIC_ENV_TOKEN]["confidence"], "medium")
        self.assertIn("DeepSeek", by_secret[SYNTHETIC_ENV_TOKEN]["secret_type"])

    def test_detects_all_eight_major_ai_and_cloud_providers(self):
        """完整覆盖：Anthropic、OpenAI、AWS Bedrock Claude、OpenRouter、Google AI Studio、Vertex AI、Azure Claude、Azure GPT。"""
        text = "\n".join([
            f'ANTHROPIC_API_KEY="{SYNTHETIC_ANTHROPIC}"',
            f'OPENAI_API_KEY="{SYNTHETIC_OPENAI_PROJ}"',
            f'AWS_BEARER_TOKEN_BEDROCK="{SYNTHETIC_BEDROCK_ABSK}"',
            f'AWS_ACCESS_KEY_ID="{SYNTHETIC_AWS_AKIA}"',
            f'AWS_SECRET_ACCESS_KEY="{SYNTHETIC_AWS_SECRET}"',
            f'OPENROUTER_API_KEY="{SYNTHETIC_OPENROUTER}"',
            f'GEMINI_API_KEY="{SYNTHETIC_GEMINI}"',
            f'VERTEX_AI_API_KEY="{SYNTHETIC_VERTEX_AQ}"',
            f'  "private_key": "{SYNTHETIC_GCP_PEM}",',
            f'AZURE_ANTHROPIC_API_KEY="{SYNTHETIC_AZURE_CLAUDE}"',
            f'azureOpenAIApiKey: "{SYNTHETIC_AZURE_GPT}"',
        ])
        findings = self.detector.filter_high_confidence(
            self.detector.deduplicate_findings(
                self.detector.detect_secrets_in_text(text, "cloud_config.py")
            )
        )
        by_secret = {item["secret"]: item for item in findings}

        self.assertEqual(by_secret[SYNTHETIC_ANTHROPIC]["confidence"], "high")
        self.assertIn("Anthropic", by_secret[SYNTHETIC_ANTHROPIC]["secret_type"])

        self.assertEqual(by_secret[SYNTHETIC_OPENAI_PROJ]["confidence"], "high")
        self.assertIn("OpenAI", by_secret[SYNTHETIC_OPENAI_PROJ]["secret_type"])

        self.assertEqual(by_secret[SYNTHETIC_BEDROCK_ABSK]["confidence"], "high")
        self.assertIn("AWS Bedrock", by_secret[SYNTHETIC_BEDROCK_ABSK]["secret_type"])

        self.assertEqual(by_secret[SYNTHETIC_AWS_AKIA]["confidence"], "high")
        self.assertIn("AWS Access Key", by_secret[SYNTHETIC_AWS_AKIA]["secret_type"])

        self.assertEqual(by_secret[SYNTHETIC_AWS_SECRET]["confidence"], "medium")
        self.assertIn("AWS Secret Access Key", by_secret[SYNTHETIC_AWS_SECRET]["secret_type"])

        # OpenRouter 专属规则优先于通用 sk-，正确归类为 OpenRouter
        self.assertEqual(by_secret[SYNTHETIC_OPENROUTER]["confidence"], "high")
        self.assertEqual(by_secret[SYNTHETIC_OPENROUTER]["secret_type"], "OpenRouter API Key")

        self.assertEqual(by_secret[SYNTHETIC_GEMINI]["confidence"], "high")
        self.assertIn("Google AI Studio", by_secret[SYNTHETIC_GEMINI]["secret_type"])

        self.assertEqual(by_secret[SYNTHETIC_VERTEX_AQ]["confidence"], "high")
        self.assertIn("Vertex AI", by_secret[SYNTHETIC_VERTEX_AQ]["secret_type"])

        # GCP Service Account PEM 私钥不应被 ----- 占位符规则误杀
        pem_hits = [item for item in findings if "PRIVATE KEY-----" in item["secret"]]
        self.assertEqual(len(pem_hits), 1)
        self.assertEqual(pem_hits[0]["confidence"], "high")
        self.assertIn("Vertex AI", pem_hits[0]["secret_type"])

        self.assertEqual(by_secret[SYNTHETIC_AZURE_CLAUDE]["confidence"], "medium")
        self.assertIn("Azure Claude", by_secret[SYNTHETIC_AZURE_CLAUDE]["secret_type"])

        self.assertEqual(by_secret[SYNTHETIC_AZURE_GPT]["confidence"], "medium")
        self.assertIn("Azure OpenAI", by_secret[SYNTHETIC_AZURE_GPT]["secret_type"])

    def test_detects_env_assignment_and_extracts_pure_secret_value(self):
        """LBA-1: 环境变量赋值规则应检出并提取纯密钥值（不含变量名）。"""
        text = (
            f'OPENAI_API_KEY="{SYNTHETIC_OPENAI_PROJ}"\n'
            f'ANTHROPIC_AUTH_TOKEN="{SYNTHETIC_ENV_TOKEN}"\n'
        )
        findings = self.detector.deduplicate_findings(
            self.detector.detect_secrets_in_text(text, ".env.prod")
        )
        found_secrets = {item["secret"] for item in findings}
        self.assertIn(SYNTHETIC_OPENAI_PROJ, found_secrets)
        self.assertIn(SYNTHETIC_ENV_TOKEN, found_secrets)
        proj_hits = [f for f in findings if f["secret"] == SYNTHETIC_OPENAI_PROJ]
        self.assertEqual(len(proj_hits), 1)
        self.assertEqual(proj_hits[0]["confidence"], "high")

    def test_does_not_misfilter_words_containing_test_substring(self):
        """LBA-1: 变量名含 latest/contest 等带 test 子串的正常代码不应被误杀。"""
        text = f'latest_token = "{SYNTHETIC_OPENAI_LEGACY}"\n'
        findings = self.detector.detect_secrets_in_text(text, "config/runtime.py")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["secret"], SYNTHETIC_OPENAI_LEGACY)
        self.assertEqual(findings[0]["confidence"], "high")

    def test_filters_genuine_examples_and_low_entropy_placeholders(self):
        """真实示例代码、连续占位符和低熵重复字符应被过滤。"""
        text = "\n".join([
            'OPENAI_API_KEY = "sk-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"',
            'OPENAI_API_KEY = "your_api_key_here_12345678901234567890"',
            'api_key = "sk-proj-________placeholder________1234567890"',
            f'# example: "{SYNTHETIC_OPENAI_LEGACY}"',
            'OPENAI_API_KEY = "sk-****************************************"',
            'OPENAI_API_KEY = "sk-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"',
        ])
        findings = self.detector.detect_secrets_in_text(text, "docs/setup.py")
        self.assertEqual(findings, [])

    def test_comment_line_downgrades_strong_prefix_to_medium(self):
        text = f'# backup: "{SYNTHETIC_OPENAI_LEGACY}"\n'
        findings = self.detector.detect_secrets_in_text(text, "app/main.py")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["confidence"], "medium")

    def test_detect_secrets_in_lines_preserves_exact_line_numbers(self):
        lines = [
            (42, f'OPENAI_API_KEY = "{SYNTHETIC_OPENAI_PROJ}"'),
            (99, "normal = 123"),
        ]
        findings = self.detector.deduplicate_findings(
            self.detector.detect_secrets_in_lines(lines, file_path="src/bot.py")
        )
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["line_number"], 42)
        self.assertEqual(findings[0]["file_path"], "src/bot.py")

    def test_should_scan_file_excludes_dirs_and_binaries(self):
        self.assertFalse(self.detector.should_scan_file("node_modules/pkg/index.js"))
        self.assertFalse(self.detector.should_scan_file("assets/logo.PNG"))
        self.assertFalse(self.detector.should_scan_file("frontend/dist/bundle.js"))
        self.assertFalse(self.detector.should_scan_file("web/app.min.js"))
        self.assertTrue(self.detector.should_scan_file("src/ai/client.py"))
        self.assertTrue(self.detector.should_scan_file(".env.production"))
        self.assertTrue(self.detector.should_scan_file("env"))


if __name__ == "__main__":
    unittest.main()
