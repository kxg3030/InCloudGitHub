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
     - GitHub Actions 每小时无缝接力持续采集（`event-monitor.yml`，每小时整点启动、每轮持续运行 55 分钟、不限事件条数，结束后自动回写游标与归档）。
   - **统一归档与幂等去重**：
     - 游标与去重状态：`scan_history/event_cursor.json`（按 scope 独立维护 `ETag`、有界 `processed_event_ids` 与 `archived_finding_ids`）；
     - 统一纯文本报告：`scan_reports/scan_event_report_YYYYMMDD_HHMMSS.txt`（仅当有新命中时生成，与 `scan_reports/scan_resp_report_*.txt` 格式完全统一）。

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

# 定时窗口采集（运行 55 分钟、不限事件条数，适合每小时接力 / Actions）
python scan_github.py --events --duration-minutes 55 --max-events 0

# 仅监听指定组织 / 用户 / 单个仓库的推送事件
python scan_github.py --events --event-scope org --event-target your-org --continuous
python scan_github.py --events --event-scope user --event-target your-user --once
python scan_github.py --events --event-scope repo --event-target owner/repo --once

# 如需对输出做脱敏掩码，显式传入 --mask-secrets
python scan_github.py --events --once --mask-secrets
```

### 3. 全仓扫描 & 本地安全浅克隆扫描

```bash
# REST API 全仓扫描（--auto 默认 hybrid：优先 /search/repositories 近 N 天活跃仓库 + /search/code 互补）
python scan_github.py --auto --max-repos 120 --discovery-mode hybrid --recent-days 3
python scan_github.py --auto --max-repos 120 --discovery-mode repos --recent-days 1
python scan_github.py --user username
python scan_github.py --org organization_name
python scan_github.py --repo owner/repo_name --output-dir ./custom_reports

# 本地安全浅克隆扫描（只读、禁 hooks/子模块、防符号链接穿越、60s 超时、扫完即删）
# 1) 直接扫描指定公开仓库 URL（无需 GitHub Token）
python scan_github.py --clone-url https://github.com/owner/repo.git
python scan_github.py --clone-urls-file repos.txt --clone-timeout 60

# 2) 单仓浅克隆（无需 GitHub Token）
python scan_github.py --repo owner/repo_name --shallow-clone

# 3) 配合 --auto / --user / --org 使用浅克隆加速（失败自动降级 API，可加 --no-api-fallback 仅跳过）
python scan_github.py --auto --max-repos 120 --shallow-clone
```

---

## GitHub Actions 工作流（已整合去重）

在仓库 `Settings → Secrets and variables → Actions` 中添加 Secret `GH_SCAN_TOKEN`（classic token 勾选 `public_repo`）：

| 工作流文件 | 触发方式 | 用途 |
|---|---|---|
| [.github/workflows/event-monitor.yml](.github/workflows/event-monitor.yml) | 每小时整点接力 + 手动 | 每轮持续 55 分钟监听 GitHub Events API 新推送（不限条数），统一输出至 `scan_reports/scan_event_report_*.txt`（不创建 Issue） |
| [.github/workflows/scheduled-scan.yml](.github/workflows/scheduled-scan.yml) | 每 2 小时定时 + 手动 | 每轮双源扫描最多 120 个仓库（优先 `/search/repositories` 近 3 天最新推送活跃 AI 仓库 + `/search/code` 互补，纯 API 不克隆本地），提交精简报告至 `scan_reports/scan_resp_report_*.txt`（不创建 Issue） |
| [.github/workflows/manual-scan.yml](.github/workflows/manual-scan.yml) | 仅手动触发 | 按需扫描指定用户、组织、单仓或自动搜索项目（不创建 Issue） |

---

## 归档与目录说明

```text
scan_reports/
├── scan_resp_report_YYYYMMDD_HHMMSS.txt   # 全仓扫描报告（scheduled / manual）
└── scan_event_report_YYYYMMDD_HHMMSS.txt  # Events 推送实时监测报告（event-monitor）
scan_history/
├── scanned_repos.json                     # 全仓扫描已扫描仓库历史
└── event_cursor.json                      # GitHub Events API 按 scope 隔离的游标与去重状态
```

---

## 运行自动化测试

```bash
python -m unittest discover -s tests -v
```

---

## 免责声明与许可证

本工具仅用于合法的安全研究与安全审计。本项目采用 [MIT](LICENSE) 许可证。
