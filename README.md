# HYGON Quality Gate

[English](README.en.md) · [接入模板](examples/workflows/quality-gate.yml) · [门禁策略](policies/pr/hygon-pr-gate-v1.2.yaml) · [安全问题反馈](SECURITY.md)

HYGON Quality Gate 在 GitHub Pull Request 中检查**代码合规、代码质量和代码安全**。它检查本次 PR 引入的提交、变更文件和新增行，不替代开源前的全仓审计。

**如何看结果：** 🔴 强制阻断，需修复后重跑；🟡 仅提示，需复核但不单独阻断；⚠️ 扫描无效，检查未完成，不能放行。任一组未通过，汇总检查 `Checks / All required checks` 就不会通过。

## 代码合规 · Code compliance

| 检查项 | 判定条件 | 处理 |
| --- | --- | --- |
| 提交身份 | 作者、提交者的姓名或邮箱，提交标题或正文命中[禁用身份规则](policies/brand/forbidden-identities-v1.yaml) | 🔴 强制阻断 |
| 路径与文本 | 变更路径或新增文本命中禁用身份规则 | 🔴 强制阻断 |
| 根目录许可证与声明 | 删除、改写或重排原有 `LICENSE`、`NOTICE`、`COPYING` 内容（含 `.md`、`.txt`）；允许保留原文并补充 | 🔴 强制阻断 |
| 原文件头 | 删除或替换原版权、SPDX 声明，或破坏已识别的许可证正文、授权条件和免责声明 | 🔴 强制阻断 |
| 新增 SPDX | 新增标识不在[准入清单](policies/base/hygon-open-source-v1.4.yaml)内，或使用未经批准的复合表达式 | 🔴 强制阻断 |
| 新增 HYGON 源码 | 已有 HYGON 版权声明，但既无 SPDX，也无可完整识别的许可证声明 | 🔴 强制阻断 |
| 平台名称：路径 | 新增、复制或重命名后的文件名、目录名含 `DCU` 词元 | 🔴 强制阻断 |
| 平台名称：内容 | README、文档、代码注释、标识符、日志及提示等新增行含 `DCU` 词元；精确核准的内容除外 | 🔴 强制阻断 |
| 新增源码归属 | 除上述阻断情形外，版权或许可证声明不完整，需确认原创、上游或第三方来源 | 🟡 仅提示 |
| 第三方清单 | 修改、移动或删除根目录 `THIRD_PARTY_NOTICES.md` | 🟡 仅提示 |
| 用户可见输出 | 日志、报错或帮助信息出现需复核的 `AMD` / `XGMI` 表述 | 🟡 仅提示 |
| 二进制制品 | 文件头与后缀匹配的 ZIP 格式 `.pt`、`.tar`、`.tgz` 不扫描内部内容，需人工核对来源、许可和内容 | 🟡 仅提示 |

源码文件头检查前 **100 行**。自动准入的单一 SPDX 标识为 `MIT`、`BSD-3-Clause`、`Apache-2.0`、`OpenMDW-1.1`。保留原权利人声明，不要给所有上游文件统一加 HYGON 版权。必须保留的上游 API、环境变量或原样文件，需在中央策略中审核精确例外；内容例外不豁免新路径。

## 代码质量 · Code quality

| 检查项 | 判定条件 | 处理 |
| --- | --- | --- |
| Git 路径与链接 | 路径含控制字符；符号链接指向绝对路径或仓库外部 | 🔴 强制阻断 |
| 超大文件 | 新增、复制的 Git Blob 超过 50 MiB，或已有文件本次首次超过 50 MiB | 🔴 强制阻断 |
| 文本编码 | 引入非法 UTF-8、替换字符 `U+FFFD` 或危险控制字符 | 🔴 强制阻断 |
| Python 语法 | 扫描解释器确认语法错误 | 🔴 强制阻断 |
| YAML / yamllint | 确定的语法错误、重复键；Actions 工作流不是单文档映射 | 🔴 强制阻断 |
| Ruff | `E9*`、`F7*`、`F823`，如非法控制流、局部变量赋值前引用 | 🔴 强制阻断 |
| ShellCheck | Shell 脚本的 `error` 级问题 | 🔴 强制阻断 |
| actionlint | 工作流语法、表达式等错误 | 🔴 强制阻断 |
| 较大文件 | 超过 10 MiB 且未触发上述 50 MiB 阻断条件；仍受文本扫描上限约束 | 🟡 仅提示 |
| 语法复核 | 原生语法检查确认仅改注释且问题已存在；识别出的 Helm 模板需渲染后验证 | 🟡 仅提示 |
| Ruff | `F63*`、`F82*`（不含 `F823`），包括 `F821`、`F822` | 🟡 仅提示 |
| ShellCheck / actionlint | ShellCheck 的 `warning`、`info`；actionlint 的 `runner-label` | 🟡 仅提示 |
| 工作流依赖 | 外部 Action 或可复用工作流未固定完整提交 SHA，或 `docker://` 镜像未固定摘要 | 🟡 仅提示 |

**独立的扫描上限：** 超过 16 MiB 的待扫描文本、无法识别的二进制文件或无法完成的分析会导致 ⚠️ 扫描无效。它与 Git 文件大小规则分别判定。例如，20 MiB 的文本即使只触发大文件提示，也不能通过门禁。

## 代码安全 · Code security

| 检查项 | 判定条件 | 处理 |
| --- | --- | --- |
| 挖矿 | 脚本或配置命中已知矿工程序、矿池通信协议等特征 | 🔴 强制阻断 |
| 读取密码与凭证 | 命中读取系统密码库、浏览器登录数据、SSH 私钥、Git/云平台凭证、Kubernetes 配置或服务账号令牌等操作 | 🔴 强制阻断 |
| 批量导出 | 整体导出 Secrets、GitHub 上下文或进程环境等高风险操作 | 🔴 强制阻断 |
| 日志泄露与外传 | 检测到将敏感凭证写入日志或作为请求数据发送 | 🔴 强制阻断 |
| GitHub 令牌 | 硬编码符合完整格式的经典或细粒度 PAT、OAuth、GitHub App 用户/安装令牌、刷新令牌 | 🔴 强制阻断 |
| 模型服务密钥 | 符合 DeepSeek 等服务共用格式的密钥，或命中 OpenAI、Anthropic 等专用规则 | 🔴 强制阻断 |
| 私钥正文 | 检出 OpenSSH、RSA、EC、DSA、PKCS#8 等私钥材料，包括加密私钥 | 🔴 强制阻断 |
| 其他专用凭证 | Gitleaks 命中[专用凭证规则清单](src/hygon_quality_security/scanner_parsers.py)，如 GitLab、npm、PyPI、云服务、Webhook 凭证 | 🔴 强制阻断 |
| 通用疑似密钥 | 只有高随机性或通用密钥特征，未命中专用阻断规则 | 🟡 仅提示 |

[静态检查](src/hygon_pr_gate/pr_security.py)不执行 PR 代码，不联网验证密钥。完整格式即可触发，不能据此认定凭证有效或确定发行方。SSH **公钥**、占位符或正常引用 CI Secret 本身不等同于泄露。

Gitleaks 检查 PR 引入的提交。**只在最后一次提交删除密钥，不能消除历史泄露。** 如果是真实凭证，先撤销或轮换、排查使用记录，再清理相关提交。不要在 PR 评论里粘贴原值。

## 接入与排查

1. 将[调用模板](examples/workflows/quality-gate.yml)复制到目标仓库的 `.github/workflows/quality-gate.yml`，将 `pull_request.branches` 设为实际要保护的**目标分支**。
2. 将模板里的 `QUALITY_GATE_REF` 替换为 `stable`（统一升级），或经审核的完整提交 SHA（固定版本）。确认 Runner Group 允许该引用。
3. 提交测试 PR，确认三个检查组都有结果。在对应分支的 Ruleset 或分支保护中，将 **`Checks / All required checks`** 设为必需检查。
4. 失败时打开 PR 的 **Checks → 对应检查 → Job Summary**，查看文件、行号、处理建议及实际运行的门禁版本和 SHA。若显示 `Invalid Scan`，先查失败阶段、扫描镜像、资源限制和报告是否生成。

> 合入门禁不自动拦截直接推送、新建分支或独立 CI。自托管 CI 执行 PR 代码前，调度端应核对同一提交 SHA 的授权和可信检查结果。新提交不能沿用旧结果。

<details>
<summary>维护者参考：Runner 配置与本地验证</summary>


### 版本一致性

可复用 Workflow 使用 `job.workflow_repository` 和 `job.workflow_sha` 检出门禁引擎。
因此，Workflow、策略和引擎始终来自调用方选定的同一 Commit，不需要维护第二个内嵌的
引擎 SHA。

### Runner 要求

默认 Runner 标签为：

```json
["self-hosted", "linux", "x64", "quality"]
```

Runner 必须提供：

- Git、Docker、Bash、GNU timeout 和兼容工作流所用 Action 的 Runner；
- Python 3.9+、可写临时目录及 PyYAML；
- 策略文件
  [`policies/quality-security/hygon-quality-security-v1.1.yaml`](policies/quality-security/hygon-quality-security-v1.1.yaml)
  中固定版本的扫描镜像；
- 隔离、可销毁或具备等效加固措施的执行环境。

优先复用已有 Python 和 PyYAML；缺少 PyYAML 时在 `RUNNER_TEMP` 创建独立 venv，
安装 `PyYAML==6.0.3`。此时需要 venv/ensurepip 和 PyPI 网络访问；不会自动下载
Python，也不修改系统环境。预装 PyYAML 可避免这一步联网。
优先选择 PATH 中的 Python 3.12；可通过 `HYGON_PYTHON` 指定已有解释器（其次为激活的 venv）。
Python 3.9 是引擎最低版本，不代表能解析所有项目的新语法。建议门禁节点统一预装
Python 3.12.13 和 PyYAML；其他仓库 CI 的构建/测试解释器不必随之更换。

原生分析按候选数量、字符串长度、计算量和时间设置预算；超限为 Invalid Scan。
工作流内原生进程另限制 4 GiB 虚拟内存、600 秒 CPU 时间和 35 分钟墙钟时间，
Docker 扫描器继续使用独立的资源限制。阶段日志帮助区分卡在 Git、原生分析还是外部扫描器。
错误输出仅保留退出码和安全的故障分类，避免原始 stderr 中源码/密钥泄漏。
镜像不会自动重拉，磁盘不会自动清理，失败不会自动重试或跳过。

所有扫描镜像（包括 Gitleaks）必须在 Runner 初始化阶段预装。PR 执行期间不会联网拉取镜像；镜像缺失
或摘要不匹配时，相应检查会返回 `Invalid Scan`，不会静默通过。Runner 交付或清理后，
应逐项使用 `docker image inspect` 核对策略 `images` 中 Gitleaks、Ruff、quality-tools 的镜像引用。

公开仓库允许不受信任的 PR 使用自建 Runner 前，必须审查 GitHub 的 Fork Workflow
审批设置。

### 本地开发与验证

以下命令适用于 Linux 环境：

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -e .
PYTHONPATH=src .venv/bin/python tests/pr_gate_self_test.py
PYTHONPATH=src .venv/bin/python -m unittest discover -s tests -p 'test_*.py' -v
.venv/bin/python tests/runner_bootstrap_integration.py -v
python3 -m compileall -q src tests
```

预装 Gitleaks、Ruff、quality-tools 三个 Docker 镜像后，再执行真实扫描器集成测试（无需 Semgrep）：

```bash
PYTHONPATH=src .venv/bin/python tests/gitleaks_integration.py
PYTHONPATH=src .venv/bin/python tests/real_tools_integration.py --output /tmp/quality-gate-integration
```

测试命令与测试通过是不同的：发布前须确认 Linux 自测、启动环境测试和真实扫描器
集成测试结果；本地单测通过不能替代完整验证。

开发和安全说明请参阅 [CONTRIBUTING.md](CONTRIBUTING.md) 和
[SECURITY.md](SECURITY.md)。


</details>

[贡献指南](CONTRIBUTING.md) · [Apache-2.0](LICENSE) · [NOTICE](NOTICE)
