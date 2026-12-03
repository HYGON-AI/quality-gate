# HYGON Quality Gate

HYGON Quality Gate 是面向 Pull Request（PR）的增量质量、安全与开源合规门禁，
仅检查本次 PR 引入的提交、文件及变更行。

[English documentation](README.en.md)

二进制制品处理：后缀和文件头匹配的 `.pt`（ZIP 格式）、`.tar`（ustar 头及校验和）、
`.tgz`（gzip 头）不做敏感字段文本扫描，报告明确提示“内容未扫描，需人工审核”。
这不代表内部内容安全或完整性已验证；须人工核实来源、许可证和内容。门禁不会加载模型、
反序列化或解压执行。路径、大小及其他检查不变；改后缀的纯文本仍扫描，未知二进制及旧式
pickle `.pt` 仍返回 Invalid Scan。此规则不是压缩包内部源码的免检或安全认证。

本文描述 `v2.0.14`。固定版本标签保持不变，`stable` 是集中升级的滚动入口。

v2.0.14 修复二进制制品文本扫描策略及 Python 3.9 自测环境，见 [发布说明](docs/releases/v2.0.14.md)。

v2.0.13 将当前 PR 策略的单文件文本扫描上限从 4 MiB 提升为 16 MiB，
使知识索引等中型文本完整参与检查；不跳过超限文本，也不改变现有违规判定。
16 MiB 以上文本仍按扫描无效处理。历史 v1.1 策略和大文件提示/阻断阈值不变。
见 [发布说明](docs/releases/v2.0.13.md)。

v2.0.12 从 PR 门禁移除 Semgrep；Code security 仅保留 Gitleaks 密钥检查。
不再提供 Python/JS/TS 静态安全风险检查，不将未扫描解释为安全通过。
其他质量、合规及扫描执行失败的阻断策略不变。见 [发布说明](docs/releases/v2.0.12.md)。

v2.0.11 修复 Python 内核名称等内部变量的候选组合超限导致整次扫描无效的问题；
超限值若被运行时输出读取，仍按扫描无效阻断，不提高资源上限或跳过文件。
见 [发布说明](docs/releases/v2.0.11.md)。

v2.0.10 避免对分支中未变化的候选值重复合并，改善大型 Python 参数文件的分析效率；
仅将 `.github/workflows/` 直属 YAML 文件按工作流检查，子目录配置继续做普通 YAML 检查。
资源上限和真实工作流检查保持启用。见 [发布说明](docs/releases/v2.0.10.md)。

v2.0.9 修复长链加法表达式触发敏感字段分析深度上限的问题，覆盖 lightop 构建脚本场景；
保留字符串拼接检测、增量来源和资源保护。见 [发布说明](docs/releases/v2.0.9.md)。

v2.0.8 修复 Python 分支分析内存膨胀、Git 子模块误读及仓库配置隐藏必需检查的问题；
补充资源保护、扫描器故障分类和 Python 版本诊断；已批准的 `OpenMDW-1.1` 纳入自动准入。
完整改动和测试要求见 [发布说明](docs/releases/v2.0.8.md)。

v2.0.7 将三个检查组统一命名为代码合规、代码质量、代码安全，汇总名称不变。
PR 门禁移除 Lizard、YAML 纯排版、ShellCheck style 和 CRLF 提醒；Semgrep 仅扫描
Python/JS/TS，明确声明 C/C++ 不在安全扫描范围。保留扫描的未知解析异常、工具故障和缺失报告仍阻断。

## 快速接入

1. 将 [`examples/workflows/quality-gate.yml`](examples/workflows/quality-gate.yml)
   复制到目标仓库的 `.github/workflows/quality-gate.yml`。
2. 根据目标仓库实际情况调整 `pull_request.branches`。
3. 将 `QUALITY_GATE_REF` 替换为已审核的发布 Tag 或完整 Commit SHA。

以下示例使用固定版本 [`v2.0.8`](https://github.com/HYGON-AI/quality-gate/releases/tag/v2.0.8)：

```yaml
jobs:
  checks:
    name: Checks
    uses: HYGON-AI/quality-gate/.github/workflows/pr-quality-gate.yml@v2.0.8
    permissions:
      contents: read
```

完整 Commit SHA 具有更强的不可变性，适合需要严格固定版本的仓库；如需集中升级，
也可以使用经过审核的发布 Tag。

已采用集中升级的仓库继续使用 `@stable`，无需每次修改调用文件。Runner Group 的
Selected workflows 必须允许对应引用，例如
`HYGON-AI/quality-gate/.github/workflows/pr-quality-gate.yml@refs/tags/stable`。

在目标仓库的分支保护或 Ruleset 中，将以下检查设置为 Required Check：

```text
Checks / All required checks
```

## 检查项

| Job | 检查内容 |
| --- | --- |
| Code compliance | <ol><li>Commit 作者、提交者、邮箱及提交信息</li><li>LICENSE/NOTICE/COPYING、原版权声明和 SPDX 标识</li><li><code>THIRD_PARTY_NOTICES.md</code> 变更</li><li>新增内容中的组织与平台表述</li></ol> |
| Code quality | <ol><li>危险符号链接、异常路径、Git Blob 和大文件</li><li>UTF-8 编码及异常字符</li><li>Python/YAML 语法及 Workflow 引用</li><li>Ruff 高置信度规则</li><li>ShellCheck 非 style 诊断</li><li>actionlint Workflow 有效性</li><li>yamllint 语法与重复键</li></ol> |
| Code security | Gitleaks 密钥泄露检测，仅提示且脱敏，不因命中阻断；不包含 Semgrep 静态安全扫描 |
| All required checks | <ol><li>汇总前述检查结果</li><li>生成统一的分支保护检查项和 Job Summary</li></ol> |

目标仓库中未固定到完整 Commit SHA 的 Action 和 reusable workflow 引用会被报告为
提示项，但不会阻断合并。

每个检查组都会将完整报告写入 Job 日志和 GitHub Job Summary。阻断项和提示项还会
生成经过转义的文件/行注解。页面提示按同文件同规则聚合，最多展示十条提示；
详细提示折叠保留在 Summary，减少重复告警。

## 门禁范围

本仓库仅包含：

- 可复用的 PR Workflow；
- 一套统一且集中审核的增量门禁策略；
- Workflow 运行所需的最小 Python 实现；
- 原生测试和扫描器输出测试。

任意公开或私有仓库均可调用同一已审核版本，无需逐仓登记 Profile。PR 门禁只阻断
高置信度的增量问题，例如不合规身份字段、确定的语法错误、许可证文件或
原版权声明破坏、不受支持的 SPDX 新增。密钥及 DCU/AMD/XGMI 词法命中仅提示，
不得据此机械修改上游版权、真实后端和 API/ABI 名称。

`Code compliance` 按不区分大小写的规则匹配
[阻断名单](policies/brand/forbidden-identities-v1.yaml)，覆盖新增、复制或重命名后的路径、
新增文本行，以及 PR 引入的提交元数据。命中时，该检查失败并在报告中标出位置。
`nmz` 匹配独立词或后接数字的节点名。`bw` 只拦截 `bw1000`、`bw1100` 和 `bw1101`，忽略大小写。
编号前后须有分隔，例如 `runner_bw1101` 和 `节点nmz4` 会命中，紧邻英文字母或数字的更长标识符会跳过。
根目录 `.github/workflows/` 下的 `.yml`
和 `.yaml` 文件的路径和内容豁免 `workflow_exempt_blocking_patterns`。即使 PR 只改了工作流，
提交的作者和提交者姓名、邮箱、标题及正文也要通过完整阻断名单的检查。
文件仅通过重命名移出豁免范围时，报告会注明命中行的内容未修改。

普通 YAML 支持多文档和自定义标签的语法检查，不执行对象构造；明确语法错误、
重复键仍阻断，Actions Workflow 必须为单文档映射。已识别的 Helm 模板提示需渲染
验证，不宣称模板已通过。仅改注释且其余内容完全不变的已有语法问题降为提示；
这不等于完整的基线语义差分，也不能保证识别所有模板或语言版本。

扫描器失败、镜像或报告缺失仍是 `Invalid Scan`，与源码违规分开说明，不能静默通过。

### 文件头检查边界

- 已批准 SPDX 单一标识：`MIT`、`BSD-3-Clause`、`Apache-2.0`、`OpenMDW-1.1`。
  OpenMDW-1.1 按已批准许可证处理，不表示其法律条款与 MIT 相同；其他标识及复合表达式仍需审批。
- 原版权/SPDX 声明允许空白、换行和常见注释包装变化；权利人、年份和声明内容不能删除或替换。
- 完整标准 MIT、BSD-3-Clause 正文和 Apache-2.0 标准声明头可在没有 SPDX 时识别；
  原正文的授权条件、免责声明被删除或改写仍阻断，新增 SPDX 不能替代原正文。
- 仅有许可证名称、残缺正文或无法识别的变体，不被推断成已准入许可证。
  来源不明、缺少声明的新增源码仅提示；含 HYGON 声明但既无 SPDX 又无可完整识别许可证的新增源码仍阻断。
- 不要求所有上游代码添加 HYGON Copyright，不自动修改文件，不自动判断 H1/H2/H3 或原创归属。
- 识别仍受策略文件头扫描行数限制；这不是任意许可证全文识别或法律适用性证明。

四个 Job 的内部 ID 和 `Checks / All required checks` 保持不变；前三项展示名称更新为表中名称。
摘要默认展示结论、阻断/提示计数及实际版本和 SHA；
扫描详情折叠，无适用文件显示“无需检查”。门禁通过不代表已经满足全部仓库合并规则。

本仓库不包含全仓开源合规审计 Skill、全仓质量安全审计 Skill、历史重写 Skill、
整改报告、目标仓库源码、凭据、缓存或 Runner 运行数据。

仓库模式、上游来源、第三方登记、完整许可证义务、全仓文件头、历史元数据以及全量
质量和安全覆盖，仍由周期性全仓审计负责。受保护外部契约的精确例外必须在统一策略中
集中审核，不能由不受信任的调用方传入。

## 版本一致性

可复用 Workflow 使用 `job.workflow_repository` 和 `job.workflow_sha` 检出门禁引擎。
因此，Workflow、策略和引擎始终来自调用方选定的同一 Commit，不需要维护第二个内嵌的
引擎 SHA。

## Runner 要求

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
Python 3.9 是引擎最低版本，不代表能解析所有项目的新语法。建议三个门禁节点统一预装
Python 3.12.13 和 PyYAML；其他仓库 CI 的构建/测试解释器不必随之更换。

原生分析按候选数量、字符串长度、计算量和时间设置预算；超限为 Invalid Scan。
工作流内原生进程另限制 4 GiB 虚拟内存、600 秒 CPU 时间和 35 分钟墙钟时间，
Docker 扫描器继续使用独立的资源限制。阶段日志帮助区分卡在 Git、原生分析还是外部扫描器。
错误输出仅保留退出码和安全的故障分类，避免原始 stderr 中源码/密钥泄漏。
镜像不会自动重拉，磁盘不会自动清理，失败不会自动重试或跳过。

所有扫描镜像（包括 Gitleaks）必须在 Runner 初始化阶段预装。PR 执行期间不会联网拉取镜像；镜像缺失
或摘要不匹配时，相应检查会返回 `Invalid Scan`，不会静默通过。Runner 交付或清理后，
应逐项使用 `docker image inspect` 核对策略 `images` 中 Gitleaks、Ruff、quality-tools 的镜像引用。
Semgrep 配置仅为历史诊断保留，不是当前 PR 门禁的运行依赖。

公开仓库允许不受信任的 PR 使用自建 Runner 前，必须审查 GitHub 的 Fork Workflow
审批设置。

## 本地开发与验证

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

## License

本项目使用 Apache License 2.0，详见 [LICENSE](LICENSE) 和 [NOTICE](NOTICE)。
