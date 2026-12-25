"""SecretDetector 缺陷复现与全覆盖回归测试。"""
import unittest

from secret_detector import SecretDetector


# 合成测试凭据（完全虚构的高熵非顺序伪随机串，仅用于离线正则单测）
SYNTHETIC_OPENAI_PROJ = "sk-proj-Q7mK9pR2vX8nL4wZ_tB6yC3fH5jD1sA0eG2uN8rM4kP9vW7"
SYNTHETIC_ANTHROPIC = "sk-ant-api03-Q7mK9pR2vX8nL4wZ_tB6yC3fH5jD1sA0eG2uN8rM4kP"
SYNTHETIC_GEMINI = "AIzaSyQ7mK9pR2vX8nL4wZ_tB6yC3fH5jD1sA0e"
SYNTHETIC_OPENAI_LEGACY = "sk-Q7mK9pR2vX8nL4wZtB6yC3fH5jD1sA0eG2uN8rM4kP9vW7"
SYNTHETIC_HF = "hf_Q7mK9pR2vX8nL4wZtB6yC3fH5jD1sA0eG2u"
SYNTHETIC_GROQ = "gsk_Q7mK9pR2vX8nL4wZtB6yC3fH5jD1sA0eG2uN"
SYNTHETIC_XAI = "xai-Q7mK9pR2vX8nL4wZtB6yC3fH5jD1sA0eG2uN"
SYNTHETIC_OPENROUTER = "sk-or-v1-" + "9f4c2a8b7d1e6053" * 4
SYNTHETIC_BEDROCK_ABSK = "ABSKQmVkcm9ja0FwaUtleV9TeW50aGV0aWNfUTdtSzlwUjJ2WDhuTDR3Wl90QjZ5"
SYNTHETIC_AWS_AKIA = "AKIA9A8B7C6D5E4F3G2H"
SYNTHETIC_AWS_SECRET = "wJalrXUtnFEMI/K7MDENG/bPxRfiCY9A8B7C6D5E"
SYNTHETIC_VERTEX_AQ = "AQ.Ab8RN6SynthKeyQ7mK9pR2vX8nL4wZ_tB6yC3fH5jD1sA0eG2"
SYNTHETIC_GCP_PEM = (
    "-----BEGIN PRIVATE KEY-----\\n"
    "MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQC9SynthQ7mK9pR2vX+/=\\n"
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

    def test_filters_sequential_fake_keys_without_dropping_random_keys(self):
        """拦截含 abcdef + 123456 及超长连续顺序字符的假 Key，同时保留仅含单段短顺序的随机 Key。"""
        fake_text = "\n".join([
            '"OPENAI_API_KEY=sk-proj-abcdefghijklmnop123456",',
            'OPENAI_API_KEY = "sk-proj-abcdefQ9mK2vX123456wZ7pR4"',
            'OPENAI_API_KEY = "sk-123456_Q9mK_AbCdEf_vX8nL4wZ"',
            'OPENAI_API_KEY = "sk-fedcbaQ9mK2vX654321wZ7pR4"',
            'OPENROUTER_API_KEY = "sk-or-v1-' + "0123456789abcdef" * 4 + '"',
            'OPENAI_API_KEY = "sk-proj-abcdefghQ9mK2vX8nL4wZ7pR4"',
            'OPENAI_API_KEY = "sk-proj-Q9mK2vX12345678wZ7pR4nL8"',
        ])
        self.assertEqual(
            self.detector.detect_secrets_in_text(fake_text, "plugin-log-store.test.mjs"),
            [],
        )

        # 边界保护：仅偶然出现 6 位 abcdef 或 6 位 123456 的高熵随机 Key 不应误杀
        only_alpha_6 = "sk-proj-Q7mK9pR2vX_abcdef_tB6yC3fH5jD1sA0eG2uN8rM4"
        only_digit_6 = "sk-proj-Q7mK9pR2vX_123456_tB6yC3fH5jD1sA0eG2uN8rM4"
        boundary_text = f'key_a = "{only_alpha_6}"\nkey_b = "{only_digit_6}"\n'
        findings = self.detector.deduplicate_findings(
            self.detector.detect_secrets_in_text(boundary_text, "app/client.py")
        )
        found_secrets = {item["secret"] for item in findings}
        self.assertEqual(found_secrets, {only_alpha_6, only_digit_6})
        for item in findings:
            self.assertEqual(item["confidence"], "high")

    def test_shannon_entropy_filters_low_entropy_repeats_while_preserving_hex_and_random_keys(self):
        """香农熵引擎拦截低熵循环伪密钥，同时保留真实 32/64 位十六进制密钥与高熵随机密钥。"""
        low_entropy_text = "\n".join([
            'k1 = "sk-proj-ab12ab12ab12ab12ab12ab12ab12ab12ab12"',
            'k2 = "sk-or-v1-' + "deadbeef" * 8 + '"',
            'OPENAI_API_KEY = "secretsecretsecretsecret"',
            'AZURE_OPENAI_API_KEY = "deadbeefdeadbeefdeadbeefdeadbeef"',
        ])
        self.assertEqual(self.detector.detect_secrets_in_text(low_entropy_text, "fake.py"), [])

        # 真实 32 位十六进制 Azure OpenAI 密钥（最大理论熵 4.0）与 64 位 OpenRouter 密钥必须保留
        azure_hex_32 = "4a8f1c9b2e7d0365f1a8c4e2b9d70361"
        valid_text = "\n".join([
            f'AZURE_OPENAI_API_KEY = "{azure_hex_32}"',
            f'OPENROUTER_API_KEY = "{SYNTHETIC_OPENROUTER}"',
        ])
        findings = self.detector.deduplicate_findings(
            self.detector.detect_secrets_in_text(valid_text, "prod.env")
        )
        by_secret = {item["secret"]: item for item in findings}
        self.assertIn(azure_hex_32, by_secret)
        self.assertEqual(by_secret[azure_hex_32]["confidence"], "medium")
        self.assertIn(SYNTHETIC_OPENROUTER, by_secret)
        self.assertEqual(by_secret[SYNTHETIC_OPENROUTER]["confidence"], "high")

    def test_human_readable_phrase_filter_blocks_english_fake_keys(self):
        """零依赖自然语言词组过滤：拦截人工英文拼接假密钥，减少环境变量规则误报。"""
        human_fakes = "\n".join([
            'OPENAI_API_KEY = "my_super_secret_openai_token"',
            'ANTHROPIC_API_KEY = "local-dev-anthropic-api-key"',
            'AZURE_OPENAI_API_KEY = "DEVELOPMENT_OPENAI_KEY_VALUE"',
            'k = "sk-proj-my-local-dev-openai-key-for-testing"',
            'OPENAI_API_KEY = "dummy_key_9x8y7z6w5v4u3t2s"',
        ])
        self.assertEqual(self.detector.detect_secrets_in_text(human_fakes, "config.py"), [])

    def test_optional_bpe_token_efficiency_filters_compressible_phrases_and_keeps_random_keys(self):
        """Betterleaks 同款 BPE Token Efficiency：可高度压缩的人类可读驼峰词组被拦截，随机高熵密钥保留。"""
        class _FakeBPEEncoder:
            def encode(self, text: str):
                # 模拟 cl100k_base：英文驼峰单词压成少量 token，随机混排拆成大量短 token
                if "SuperSecret" in text:
                    return [101, 102, 103, 104, 105, 106]  # 29 chars / 6 = 4.83 >= 3.2
                return list(range(max(1, len(text) // 2)))  # ~2.0 < 3.2

        detector = SecretDetector(
            enable_bpe_filter=True,
            bpe_encoder=_FakeBPEEncoder(),
            max_bpe_token_efficiency=3.2,
        )
        camel_fake = "MySuperSecretOpenaiTokenValue"
        random_val = "Q7mK9pR2vX8nL4wZ_tB6yC3fH5jD1sA0e"
        text = (
            f'OPENAI_API_KEY = "{camel_fake}"\n'
            f'OPENAI_API_KEY = "{random_val}"\n'
        )
        findings = detector.detect_secrets_in_text(text, "app.py")
        found_secrets = {item["secret"] for item in findings}
        self.assertNotIn(camel_fake, found_secrets)
        self.assertIn(random_val, found_secrets)
        self.assertGreater(detector.calculate_bpe_token_efficiency(camel_fake), 3.2)
        self.assertLess(detector.calculate_bpe_token_efficiency(random_val), 3.2)

    def test_decodes_escaped_variants_extracts_context_base_url_and_filters_aws_doc_examples(self):
        """融合能力：转义解码、上下文 Base URL 关联、重叠长命中覆盖、AWS 示例与 4 字符重复块过滤、新平台识别。"""
        escaped_key = SYNTHETIC_OPENAI_PROJ.replace("-", r"\u002d")
        text = "\n".join([
            'OPENAI_BASE_URL = "https://relay.acme-gateway.io/v1"',
            f'OPENAI_API_KEY = "{escaped_key}"',
            'AWS_EXAMPLE = "AKIAIOSFODNN7EXAMPLE"',
            'QUAD_REPEAT = "sk-ant-api03-AAAA1111BBBB2222CCCC3333DDDD4444EEEE5555FFFF6666"',
            'GOOGLE_GENAI_API_KEY = "AIzaSyQ7mK9pR2vX8nL4wZ_tB6yC3fH5jD1sA0e"',
            'DASHSCOPE_API_KEY = "ds_Q7mK9pR2vX8nL4wZtB6yC3fH5jD1sA0e"',
            'REPLICATE = "r8_Q7mK9pR2vX8nL4wZtB6yC3fH5jD1sA0eG2uN8"',
            'PERPLEXITY = "pplx-Q7mK9pR2vX8nL4wZtB6yC3fH5jD1sA0eG2uN8"',
        ])
        findings = self.detector.deduplicate_findings(
            self.detector.detect_secrets_in_text(text, "app/config.py")
        )
        by_secret = {item["secret"]: item for item in findings}

        # 转义后的 sk-proj- 被成功还原检出，并正确关联上一行的中转站 Base URL
        self.assertIn(SYNTHETIC_OPENAI_PROJ, by_secret)
        self.assertEqual(by_secret[SYNTHETIC_OPENAI_PROJ].get("base_url"), "https://relay.acme-gateway.io/v1")

        # AWS 官方文档固定示例与 AAAA1111BBBB2222 重复块被过滤
        self.assertNotIn("AKIAIOSFODNN7EXAMPLE", by_secret)
        self.assertFalse(any("AAAA1111" in s for s in by_secret))

        # 新平台前缀与新官方变量名检出
        self.assertIn("AIzaSyQ7mK9pR2vX8nL4wZ_tB6yC3fH5jD1sA0e", by_secret)
        self.assertIn("ds_Q7mK9pR2vX8nL4wZtB6yC3fH5jD1sA0e", by_secret)
        self.assertIn("r8_Q7mK9pR2vX8nL4wZtB6yC3fH5jD1sA0eG2uN8", by_secret)
        self.assertIn("pplx-Q7mK9pR2vX8nL4wZtB6yC3fH5jD1sA0eG2uN8", by_secret)

    def test_filters_sk_url_slugs_word_suffixes_and_kebab_phrases_while_keeping_real_sk_keys(self):
        """复现 scan_event_report_20261224_071123.txt 误报：拦截 URL slug、英文词尾 risk-/task- 与 AWS 示例，同时保留真实 sk- 密钥。"""
        false_positives = "\n".join([
            '{"url":"https://www.investing.com/news/stock-market-news/sk-hynix-to-invest-10-billion-in-ai-semiconductor-fund-5103379"}',
            '{"url":"https://www.investing.com/news/stock-market-news/sk-hynix-says-it-will-invest-10-billion-in-ai-semiconductors-5103252"}',
            'slug = "sk-hynix-to-invest-10-billion-in-ai-semiconductor-fund-5103379"',
            'slug2 = "sk-proj-hynix-to-invest-10-billion-in-ai-semiconductor-5103379"',
            'cls = "risk-adjusted-portfolio-performance-metrics-2026"',
            'job = "task-scheduler-worker-queue-identifier-2026"',
            'plain = "sk-thisisalonglowercaseenglishwordwithoutdigits"',
            'arn = "arn:aws:iam::123456789012:user/alice/access-key/AKIAIOSFODNN7EXAMPLE"',
            'arn2 = "user/svc-deploy/access-key/AKIAI44QH8DHBEXAMPLE"',
        ])
        self.assertEqual(self.detector.detect_secrets_in_text(false_positives, "live.json"), [])

        # 真实形态的 legacy sk-、DeepSeek 32 位 hex、URL 查询参数中的 sk-proj-、sk-admin- 仍必须稳定检出
        # 通过运行时拼接构造合成样本，避免静态源码字面量触发 GitHub Push Protection
        deepseek_hex = "sk-" + "9f4c2a8b" + "7d1e6053" + "a9b4c7d2" + "e8f10365"
        admin_key = "sk-admin-" + "Q7mK9pR2vX8nL4wZ" + "_tB6yC3fH5jD1sA0eG2uN8rM4kP9vW7"
        valid_text = "\n".join([
            f'legacy = "{SYNTHETIC_OPENAI_LEGACY}"',
            f'deepseek = "{deepseek_hex}"',
            f'url = "https://api.acme.dev/chat?api_key={SYNTHETIC_OPENAI_PROJ}"',
            f'admin = "{admin_key}"',
        ])
        findings = self.detector.deduplicate_findings(
            self.detector.detect_secrets_in_text(valid_text, "client.py")
        )
        found_secrets = {item["secret"] for item in findings}
        self.assertEqual(
            found_secrets,
            {SYNTHETIC_OPENAI_LEGACY, deepseek_hex, SYNTHETIC_OPENAI_PROJ, admin_key},
        )
        for item in findings:
            self.assertEqual(item["confidence"], "high")

    def test_filters_obvious_fake_test_words_alternating_sequences_and_env_refs(self):
        """复现近期报告中的典型假 Key：拦截 fake/test/mock/secret/redacted、a1b2c3/abc123/99887766 及 process.env 引用，同时保留真 Key。"""
        junk_lines = "\n".join([
            'api_key = "sk-test-abc123def456ghi789012345678901234"',
            'api_key = "sk-fake-xyz789uvw456rst123012345678901234"',
            f'let fake_key = "{SYNTHETIC_ANTHROPIC}";',
            f'const test_api_key = "{SYNTHETIC_OPENAI_PROJ}";',
            f'const testApiKey = "{SYNTHETIC_OPENAI_PROJ}";',
            f'const creds = newMockCredentialsProvider("{SYNTHETIC_AWS_AKIA}");',
            f'("{SYNTHETIC_AWS_AKIA}.", "<redacted>."),',
            'let k1 = "sk-ant-api03-99887766554433221100aabbccddeeff";',
            'apiKey: "sk-ant-api03-supersecret9876",',
            'apiKey: "sk-ant-api03-leakedsecret1234",',
            'apiKey: "sk-ant-api03-ghostleak9999",',
            'apiKey: "sk-ant-api03-validkey1111",',
            'apiKey: "sk-ant-api03-rotatedsecret2222",',
            'const secret = "sk-ant-api03-plaintextneverretained9999";',
            'api_key = "sk-e2e-boot-secret-openai"',
            'MASTER_KEY = "sk-integration-hide-secrets-7426-synthetic-master"',
            'result = redact("aws_secret_access_key=a1b2c3d4e5f6g7h8i9j0a1b2c3d4e5f6g7h8i9j0")',
            '"api_key=a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6",',
            '"output": "Your API key is sk-abc123xyz456def789ghi012jkl345mno",',
            'common = dict(aws_access_key="AKIAOFFLINEREPLAY000")',
            "const GEMINI_API_KEY = process.env.GEMINI_API_KEY ?? ''",
        ])
        self.assertEqual(self.detector.detect_secrets_in_text(junk_lines, "src/app.py"), [])

        # 边界保护：含 test 子串的正常英文词（latest/contest/attest）及正常真实形态密钥仍应稳定检出
        valid_lines = "\n".join([
            f'latest_api_key = "{SYNTHETIC_OPENAI_PROJ}"',
            f'contestToken = "{SYNTHETIC_ANTHROPIC}"',
            f'attest_key = "{SYNTHETIC_GEMINI}"',
        ])
        findings = self.detector.deduplicate_findings(
            self.detector.detect_secrets_in_text(valid_lines, "src/prod.py")
        )
        found_secrets = {item["secret"] for item in findings}
        self.assertEqual(
            found_secrets,
            {SYNTHETIC_OPENAI_PROJ, SYNTHETIC_ANTHROPIC, SYNTHETIC_GEMINI},
        )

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
