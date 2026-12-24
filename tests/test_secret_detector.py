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
