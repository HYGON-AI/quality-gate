# HYGON Quality Gate

[English](README.en.md) · [接入模板](examples/workflows/quality-gate.yml) · [门禁策略](policies/pr/hygon-pr-gate-v1.2.yaml) · [安全问题反馈](SECURITY.md)

HYGON Quality Gate 在 GitHub Pull Request 中检查**代码合规、代码质量和代码安全**。它检查本次 PR 引入的提交、变更文件和新增行，不替代开源前的全仓审计。

**如何看结果：** 🔴 强制阻断，需修复后重跑；🟡 仅提示，需复核但不单独阻断；⚠️ 扫描无效，检查未完成，不能放行。任一组未通过，汇总检查 `Checks / All required checks` 就不会通过。

## 可选：强制使用 GitHub 隐藏邮箱

门禁维护方通过 PR 更新[中央策略](policies/pr/hygon-pr-gate-v1.2.yaml)中的
`require_noreply_repositories`。按目标仓库 `OWNER/REPO` 全名匹配，忽略大小写。
同仓和 Fork PR 均使用被调用门禁版本内的名单，不读取来源分支的配置或 Actions 变量。
未列入的仓库保持原检查。名单缺失、为空或格式错误时扫描无效。
引用含此策略的版本后，无需修改业务仓工作流。合规摘要显示“隐藏邮箱检查：已启用 / 未启用”。

启用后，`Code compliance` 检查 PR 引入的每条提交的作者和提交者邮箱，包括同步的上游提交。
允许 GitHub 新旧版 noreply 地址、带下划线的企业托管账号及符合该格式的机器人地址。
域名必须完整匹配 `users.noreply.github.com`；仅提交者另允许 `noreply@github.com`。
不按姓名、提交标题或机器人标识豁免。此检查只验证格式，不验证账号归属，不会阻止首次推送。
从 [GitHub 邮箱设置](https://github.com/settings/emails) 复制本人的地址，运行
`git config --local user.email "YOUR_NOREPLY_EMAIL"`。已有提交不会自动更新，切勿把上游作者改成自己。

## 门禁检查一览

<table>
  <thead>
    <tr>
      <th width="15%" align="center">门禁类型</th>
      <th width="19%" align="left">检查项</th>
      <th width="51%" align="left">判定条件</th>
      <th width="15%" align="center">处理结果</th>
    </tr>
  </thead>
  <tbody>
    <tr>
      <th rowspan="12" align="center" valign="top">
        <h3 align="center">🟦&nbsp;代码合规</h3>
        <strong>Code compliance</strong>
      </th>
      <td>提交身份</td>
      <td>作者、提交者的姓名或邮箱，提交标题或正文命中<a href="policies/brand/forbidden-identities-v1.yaml">禁用身份规则</a></td>
      <td align="center">🔴&nbsp;强制阻断</td>
    </tr>
    <tr>
      <td>路径与文本</td>
      <td>变更路径或新增文本命中禁用身份规则</td>
      <td align="center">🔴&nbsp;强制阻断</td>
    </tr>
    <tr>
      <td>根目录法律文件</td>
      <td>删除、改写或重排原有 <code>LICENSE</code>、<code>NOTICE</code>、<code>COPYING</code> 内容（含 <code>.md</code>、<code>.txt</code>）；允许保留原文并补充</td>
      <td align="center">🔴&nbsp;强制阻断</td>
    </tr>
    <tr>
      <td>原文件头</td>
      <td>删除或替换原版权、SPDX 声明，或破坏已识别的许可证正文、授权条件和免责声明</td>
      <td align="center">🔴&nbsp;强制阻断</td>
    </tr>
    <tr>
      <td>新增 SPDX</td>
      <td>新增标识不在<a href="policies/base/hygon-open-source-v1.4.yaml">准入清单</a>内，或使用未经批准的复合表达式</td>
      <td align="center">🔴&nbsp;强制阻断</td>
    </tr>
    <tr>
      <td>新增 HYGON 源码</td>
      <td>已有 HYGON 版权声明，但既无 SPDX，也无可完整识别的许可证声明</td>
      <td align="center">🔴&nbsp;强制阻断</td>
    </tr>
    <tr>
      <td>平台名称：路径</td>
      <td>新增、复制或重命名后的文件名、目录名含 <code>DCU</code> 词元</td>
      <td align="center">🔴&nbsp;强制阻断</td>
    </tr>
    <tr>
      <td>平台名称：内容</td>
      <td>README、文档、代码注释、标识符、日志及提示等新增行含 <code>DCU</code> 词元；精确核准的内容除外</td>
      <td align="center">🔴&nbsp;强制阻断</td>
    </tr>
    <tr>
      <td>新增源码归属</td>
      <td>除上述阻断情形外，版权或许可证声明不完整，需确认原创、上游或第三方来源</td>
      <td align="center">🟡&nbsp;仅提示</td>
    </tr>
    <tr>
      <td>第三方清单</td>
      <td>修改、移动或删除根目录 <code>THIRD_PARTY_NOTICES.md</code></td>
      <td align="center">🟡&nbsp;仅提示</td>
    </tr>
    <tr>
      <td>用户可见输出</td>
      <td>日志、报错或帮助信息出现需复核的 <code>AMD</code> / <code>XGMI</code> 表述</td>
      <td align="center">🟡&nbsp;仅提示</td>
    </tr>
    <tr>
      <td>二进制制品</td>
      <td>识别到支持的归档、模型、字节码或媒体格式，或精确匹配中央核准样本。未扫描内部内容，需人工核对来源、许可和内容</td>
      <td align="center">🟡&nbsp;仅提示</td>
    </tr>
    <tr>
      <th rowspan="13" align="center" valign="top">
        <h3 align="center">🟪&nbsp;代码质量</h3>
        <strong>Code quality</strong>
      </th>
      <td>Git 路径与链接</td>
      <td>路径含控制字符；符号链接指向绝对路径或仓库外部</td>
      <td align="center">🔴&nbsp;强制阻断</td>
    </tr>
    <tr>
      <td>超大文件</td>
      <td>新增、复制的 Git Blob 超过 50 MiB，或已有文件本次首次超过 50 MiB</td>
      <td align="center">🔴&nbsp;强制阻断</td>
    </tr>
    <tr>
      <td>文本编码</td>
      <td>引入非法 UTF-8、替换字符 <code>U+FFFD</code> 或危险控制字符</td>
      <td align="center">🔴&nbsp;强制阻断</td>
    </tr>
    <tr>
      <td>Python 语法</td>
      <td>扫描解释器确认语法错误</td>
      <td align="center">🔴&nbsp;强制阻断</td>
    </tr>
    <tr>
      <td>YAML / yamllint</td>
      <td>确定的语法错误、重复键；Actions 工作流不是单文档映射</td>
      <td align="center">🔴&nbsp;强制阻断</td>
    </tr>
    <tr>
      <td>Ruff</td>
      <td><code>E9*</code>、<code>F7*</code>、<code>F823</code>，如非法控制流、局部变量赋值前引用</td>
      <td align="center">🔴&nbsp;强制阻断</td>
    </tr>
    <tr>
      <td>ShellCheck</td>
      <td>Shell 脚本的 <code>error</code> 级问题</td>
      <td align="center">🔴&nbsp;强制阻断</td>
    </tr>
    <tr>
      <td>actionlint</td>
      <td>工作流语法、表达式等错误</td>
      <td align="center">🔴&nbsp;强制阻断</td>
    </tr>
    <tr>
      <td>较大文件</td>
      <td>超过 10 MiB 且未触发上述 50 MiB 阻断条件；仍受文本扫描上限约束</td>
      <td align="center">🟡&nbsp;仅提示</td>
    </tr>
    <tr>
      <td>语法复核</td>
      <td>原生语法检查确认仅改注释且问题已存在；识别出的 Helm 模板需渲染后验证</td>
      <td align="center">🟡&nbsp;仅提示</td>
    </tr>
    <tr>
      <td>Ruff</td>
      <td><code>F63*</code>、<code>F82*</code>（不含 <code>F823</code>），包括 <code>F821</code>、<code>F822</code></td>
      <td align="center">🟡&nbsp;仅提示</td>
    </tr>
    <tr>
      <td>ShellCheck<br>actionlint</td>
      <td>ShellCheck 的 <code>warning</code>、<code>info</code>；actionlint 的 <code>runner-label</code></td>
      <td align="center">🟡&nbsp;仅提示</td>
    </tr>
    <tr>
      <td>工作流依赖</td>
      <td>外部 Action 或可复用工作流未固定完整提交 SHA，或 <code>docker://</code> 镜像未固定摘要</td>
      <td align="center">🟡&nbsp;仅提示</td>
    </tr>
    <tr>
      <th rowspan="9" align="center" valign="top">
        <h3 align="center">🟩&nbsp;代码安全</h3>
        <strong>Code security</strong>
      </th>
      <td>挖矿</td>
      <td>脚本或配置命中已知矿工程序、矿池通信协议等特征</td>
      <td align="center">🔴&nbsp;强制阻断</td>
    </tr>
    <tr>
      <td>读取密码与凭证</td>
      <td>命中读取系统密码库、浏览器登录数据、SSH 私钥、Git/云平台凭证、Kubernetes 配置或服务账号令牌等操作</td>
      <td align="center">🔴&nbsp;强制阻断</td>
    </tr>
    <tr>
      <td>批量导出</td>
      <td>整体导出 Secrets、GitHub 上下文或进程环境等高风险操作</td>
      <td align="center">🔴&nbsp;强制阻断</td>
    </tr>
    <tr>
      <td>日志泄露与外传</td>
      <td>检测到将敏感凭证写入日志或作为请求数据发送</td>
      <td align="center">🔴&nbsp;强制阻断</td>
    </tr>
    <tr>
      <td>GitHub 令牌</td>
      <td>硬编码符合完整格式的经典或细粒度 PAT、OAuth、GitHub App 用户/安装令牌、刷新令牌</td>
      <td align="center">🔴&nbsp;强制阻断</td>
    </tr>
    <tr>
      <td>模型服务密钥</td>
      <td>符合 DeepSeek 等服务共用格式的密钥，或命中 OpenAI、Anthropic 等专用规则</td>
      <td align="center">🔴&nbsp;强制阻断</td>
    </tr>
    <tr>
      <td>私钥正文</td>
      <td>检出 OpenSSH、RSA、EC、DSA、PKCS#8 等私钥材料，包括加密私钥</td>
      <td align="center">🔴&nbsp;强制阻断</td>
    </tr>
    <tr>
      <td>其他专用凭证</td>
      <td>Gitleaks 命中<a href="src/hygon_quality_security/scanner_parsers.py">专用凭证规则清单</a>，如 GitLab、npm、PyPI、云服务、Webhook 凭证</td>
      <td align="center">🔴&nbsp;强制阻断</td>
    </tr>
    <tr>
      <td>通用疑似密钥</td>
      <td>只有高随机性或通用密钥特征，未命中专用阻断规则</td>
      <td align="center">🟡&nbsp;仅提示</td>
    </tr>
  </tbody>
</table>

### 判定说明

源码文件头检查前 **100 行**。自动准入的单一 SPDX 标识为 `MIT`、`BSD-3-Clause`、`Apache-2.0`、`OpenMDW-1.1`。保留原权利人声明，不要给所有上游文件统一加 HYGON 版权。必须保留的上游 API、环境变量或原样文件，需在中央策略中审核精确例外；内容例外不豁免新路径。

**二进制制品：** 门禁按后缀和文件头结构识别 ZIP 格式的 `.pt`、`.tar`、`.tgz`、MLIR（`.mlir.bytes`、`.mlirbc`）、Clang 设备包（`.co`）及部分 WebP、BMP、WebM、MP4 文件。识别成功只提示人工复核，不代表内容安全。给文本换后缀仍按文本检查。

**特殊样本：** 对没有固定文件头的原始数据（如 `.f32le`），请提交样本来源、用途、许可和固定提交供门禁维护者复核。仅可在[中央策略](policies/pr/hygon-pr-gate-v1.2.yaml)的 `reviewed_binary_samples` 中按目标仓库、区分大小写的完整相对路径、Git 文件原始内容的 SHA-256 三项核准。[配置示例](docs/releases/v2.0.19.md)。名单默认空；改内容、换路径或换仓库均需重新核准。路径、大小、链接等检查仍生效。

**独立的扫描上限：** 超过 16 MiB 的待扫描文本、未识别且未核准的二进制文件或无法完成的分析会导致 ⚠️ 扫描无效，不能合入。例如，20 MiB 的文本即使只触发 Git 大文件提示，也不能通过门禁。

[静态检查](src/hygon_pr_gate/pr_security.py)不执行 PR 代码，不联网验证密钥。完整格式即可触发，不能据此认定凭证有效或确定发行方。SSH **公钥**、占位符或正常引用 CI Secret 本身不等同于泄露。

**子进程传参：** Python 子进程传入 `env`，静态命令只打印模块路径、版本或常量，不按泄露处理。打印环境变量全集、把凭证写入日志或外发仍阻断。动态命令不享受此例外。

Gitleaks 检查 PR 引入的提交。**只在最后一次提交删除密钥，不能消除历史泄露。** 如果是真实凭证，先撤销或轮换、排查使用记录，再清理相关提交。不要在 PR 评论里粘贴原值。

## 接入与排查

1. 将[调用模板](examples/workflows/quality-gate.yml)复制到目标仓库的 `.github/workflows/quality-gate.yml`，将 `pull_request.branches` 设为实际要保护的**目标分支**。
2. 将模板里的 `QUALITY_GATE_REF` 替换为 `stable`（统一升级），或经审核的完整提交 SHA（固定版本）。确认 Runner Group 允许该引用。
3. 提交测试 PR，确认三个检查组都有结果。在对应分支的 Ruleset 或分支保护中，将 **`Checks / All required checks`** 设为必需检查。
4. 打开 **Actions → 本次 Quality Gate 运行 → Summary**，在 `Checks / All required checks` 下查看 **PR 门禁报告**。先看三组结果和阻断数，再按文件、行号定位问题，展开「整改建议」。报告末尾列出门禁版本和执行 SHA。
5. 若显示「扫描无效」，打开对应 Job 的日志，检查失败步骤、镜像和资源限制。「摘要缺失」不等于零问题；明细过长时优先展示阻断项，完整扫描结果保留在各 Job 日志中。是否通过取决于实际检查结果，不取决于报告是否展示。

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
