# 🔍 InCloudGitHub — AI API Key Scanner & Events Monitor

自动化扫描 GitHub 仓库与 **GitHub Events API 实时推送流**，发现、匹配并按日归档 AI API 密钥（OpenAI、Anthropic Claude、Google Gemini、Hugging Face、Groq、xAI、DeepSeek、Azure OpenAI 等）。

> ⚠️ **私有仓库安全提示**：本工具默认输出**未脱敏**的原始匹配密钥与代码行（可通过 `--mask-secrets` 开启脱敏）。请务必仅在**本地环境**或**私有 GitHub 仓库（Private Repository）**中开启自动提交报告/归档功能；公开仓库推送未脱敏密钥会引发二次泄露，并可能被 GitHub Push Protection 拦截。

---

## 核心能力

1. **GitHub Events API 持续推送监听、匹配与按日归档（新增）**
   - 适配 GitHub 2025-10 起最新的 `PushEvent` 契约（基于 `before`/`head` 自动调用 Compare API，新分支或 Force Push 自动降级单 Commit API）。
   - 解析 Unified Diff 仅扫描本次推送的新增行（`+`）及 Commit Message，精确还原目标文件行号，大幅节省 API 配额。
   - 支持 `ETag` / `If-None-Match`（304 不扣配额）、严格遵守 `X-Poll-Interval` 与 `X-RateLimit-*` 限流保护。
   - **双模式运行**：
     - 本地 CLI 常驻轮询（`--events --continuous`，支持 `Ctrl+C` / `SIGTERM` 优雅落盘）；
     - GitHub Actions 定时窗口增量采集（`event-monitor.yml`，每 15 分钟采集 8 分钟并回写游标与归档）。
   - **幂等归档与同源汇总**：
     - 游标持久化：`scan_history/event_cursor.json`（按 scope 独立维护 `ETag` 与有界滑动窗口 `processed_event_ids`）；
     - 原始结构化明细：`archives/events/YYYY-MM-DD.jsonl`（基于确定性 `finding_id` 幂等去重）；
     - 每日可读汇总：`archives/summaries/YYYY-MM-DD.txt`（由当日 JSONL 全量重建，与 `scan_reports/*.txt` 保持统一的分块纯文本格式）。

2. **既有全仓扫描（已修复核心缺陷）**
   - 支持 `--auto`、`--user`、`--org`、`--repo` 四种全仓扫描模式。
   - 优先使用 GitHub Git Trees API 一次请求拉取文件树，降级递归时提前剪枝 `EXCLUDED_DIRS`，显著降低 API 配额消耗。
   - 修复下划线占位符误杀、环境变量捕获组提取、`--output-dir` 失效、UTC 时区速率限制计算与报告摘要解析问题。

---

## 快速开始

### 1. 安装依赖（本地运行）

```bash
pip install -r requirements.txt
```

配置 GitHub Token（环境变量或 `.env` 文件）：

```bash
export GITHUB_TOKEN=ghp_your_token_here
```

### 2. GitHub Events API 持续采集与归档

```bash
# 单次拉取当前最新公开推送事件并归档
python scan_github.py --events --once

# 本地常驻持续轮询（尊重 ETag 与 X-Poll-Interval，Ctrl+C 优雅停止并落盘）
python scan_github.py --events --continuous

# 定时窗口采集（运行 8 分钟，最多处理 120 个 PushEvent，适合定时任务 / Actions）
python scan_github.py --events --duration-minutes 8 --max-events 120

# 仅监听指定组织 / 用户 / 单个仓库的推送事件
python scan_github.py --events --event-scope org --event-target your-org --continuous
python scan_github.py --events --event-scope user --event-target your-user --once
python scan_github.py --events --event-scope repo --event-target owner/repo --once

# 如需对输出做脱敏掩码，显式传入 --mask-secrets
python scan_github.py --events --once --mask-secrets
```

### 3. 全仓扫描

```bash
python scan_github.py --auto --max-repos 50
python scan_github.py --user username
python scan_github.py --org organization_name
python scan_github.py --repo owner/repo_name --output-dir ./custom_reports
```

---

## GitHub Actions 工作流（已整合去重）

在仓库 `Settings → Secrets and variables → Actions` 中添加 Secret `GH_SCAN_TOKEN`（classic token 勾选 `public_repo`）：

| 工作流文件 | 触发方式 | 用途 |
|---|---|---|
| [.github/workflows/event-monitor.yml](.github/workflows/event-monitor.yml) | 每 15 分钟定时 + 手动 | 持续监听 GitHub Events API 新推送，按日归档至 `archives/` 并更新游标（不创建 Issue） |
| [.github/workflows/scheduled-scan.yml](.github/workflows/scheduled-scan.yml) | 每天 UTC 02:00 + 手动 | 每日自动搜索并全仓扫描 AI 仓库，提交精简报告至 `scan_reports/`（不创建 Issue） |
| [.github/workflows/manual-scan.yml](.github/workflows/manual-scan.yml) | 仅手动触发 | 按需扫描指定用户、组织、单仓或自动搜索项目（不创建 Issue） |

---

## 归档与目录说明

```text
archives/
├── events/YYYY-MM-DD.jsonl       # 按事件 UTC 日期分片的幂等结构化明细（JSONL）
└── summaries/YYYY-MM-DD.txt      # 与 scan_reports/*.txt 格式统一的每日分块纯文本汇总
scan_history/
├── scanned_repos.json            # 全仓扫描已扫描仓库历史
└── event_cursor.json             # GitHub Events API 按 scope 隔离的增量游标
scan_reports/
└── scan_report_YYYYMMDD_HHMMSS.txt  # 全仓扫描报告
```

---

## 运行自动化测试

```bash
python -m unittest discover -s tests -v
```

---

## 免责声明与许可证

本工具仅用于合法的安全研究与安全审计。本项目采用 [MIT](LICENSE) 许可证。
