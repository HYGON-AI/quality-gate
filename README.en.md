# HYGON Quality Gate

[中文](README.md) · [Workflow template](examples/workflows/quality-gate.yml) · [Gate policy](policies/pr/hygon-pr-gate-v1.2.yaml) · [Report a security issue](SECURITY.md)

The gate checks the commits, files and lines introduced by a GitHub pull request. It does not replace a repository-wide audit before publication.

**Reading the results:** 🔴 Block means fix and rerun. 🟡 Advisory means review; the finding alone does not prevent merging. ⚠️ Invalid Scan means the scan could not finish. All three groups must succeed for `Checks / All required checks` to pass.

## Code compliance

| Check | Condition | Result |
| --- | --- | --- |
| Commit identity | Author, committer, email, subject or body matches a [prohibited identity](policies/brand/forbidden-identities-v1.yaml) | 🔴 Block |
| Paths and text | A changed path or added line matches a prohibited identity | 🔴 Block |
| Root legal files | Removal, rewriting or reordering of existing `LICENSE`, `NOTICE` or `COPYING` content, including `.md` and `.txt` variants | 🔴 Block |
| Existing headers | Removed or replaced copyright, SPDX, recognized license terms or disclaimers | 🔴 Block |
| New SPDX declarations | Unapproved ID or compound expression outside the [admission policy](policies/base/hygon-open-source-v1.4.yaml) | 🔴 Block |
| New HYGON source | HYGON notice without SPDX or a recognized complete license notice | 🔴 Block |
| Platform names in paths | A `DCU` token in a new, copied or renamed destination path | 🔴 Block |
| Platform names in text | A `DCU` token in added documentation, comments, identifiers, logs or other text outside approved exceptions | 🔴 Block |
| New source of uncertain origin | Other incomplete copyright or license declarations | 🟡 Advisory |
| Third-party inventory | Modification, removal or move of root `THIRD_PARTY_NOTICES.md` | 🟡 Advisory |
| Visible output | `AMD` or `XGMI` wording requiring review in messages, errors or help | 🟡 Advisory |
| Binary artifacts | ZIP-based `.pt`, `.tar` and `.tgz` with recognized headers. Contents are not scanned; verify provenance, licensing and contents manually | 🟡 Advisory |

Source header checks cover the first **100 lines**. Approved individual SPDX IDs are `MIT`, `BSD-3-Clause`, `Apache-2.0` and `OpenMDW-1.1`. Preserve original notices. Do not add HYGON copyright indiscriminately. Exact upstream interface or file exceptions require central review and do not exempt new paths.

## Code quality

| Check | Condition | Result |
| --- | --- | --- |
| Paths and symlinks | Control characters in paths, absolute symlink targets or links escaping the repository | 🔴 Block |
| Oversized files | A new or copied Git blob over 50 MiB, or a file newly crossing that threshold | 🔴 Block |
| Encoding | Introduced invalid UTF-8, replacement characters (`U+FFFD`) or dangerous control characters | 🔴 Block |
| Python syntax | Syntax error under the gate interpreter | 🔴 Block |
| YAML / yamllint | Definite syntax errors, duplicate keys or an Actions workflow that is not a single mapping document | 🔴 Block |
| Ruff | `E9*`, `F7*`, `F823`, including invalid control flow or a local name referenced before assignment | 🔴 Block |
| ShellCheck | Shell script errors | 🔴 Block |
| actionlint | Workflow errors, including invalid syntax or expressions | 🔴 Block |
| Large files | Over 10 MiB without triggering the 50 MiB blocker; the text limit still applies | 🟡 Advisory |
| Syntax review | Native checks detect pre-existing errors in a comment-only edit, or identify a Helm template requiring rendered validation | 🟡 Advisory |
| Ruff | `F63*` and `F82*` except `F823`, including `F821` and `F822` | 🟡 Advisory |
| ShellCheck / actionlint | ShellCheck warnings and info; actionlint `runner-label` diagnostics | 🟡 Advisory |
| Workflow dependencies | An external action or reusable workflow not pinned to a full commit SHA, or a `docker://` image without a digest | 🟡 Advisory |

**Separate coverage limit:** Text over 16 MiB, unknown binary formats or incomplete analysis cause ⚠️ Invalid Scan. For example, a 20 MiB text file cannot pass even though the Git size check alone is advisory.

## Code security

| Check | Condition | Result |
| --- | --- | --- |
| Mining | Known miner names or pool protocols in scripts or configuration | 🔴 Block |
| Password and credential access | Detected reads of password stores, browser logins, SSH private keys, Git/cloud credentials, Kubernetes configuration or service account tokens | 🔴 Block |
| Bulk disclosure | Dumps of Secrets, GitHub context or process environment | 🔴 Block |
| Logs and transfers | Detected credential disclosure in logs or outbound request data | 🔴 Block |
| GitHub tokens | Hardcoded classic or fine-grained PATs, OAuth, App user/installation or refresh tokens matching complete formats | 🔴 Block |
| Model service keys | Key formats shared by services including DeepSeek, or provider rules for OpenAI, Anthropic and others | 🔴 Block |
| Private keys | OpenSSH, RSA, EC, DSA, PKCS#8 and other private key material, including encrypted keys | 🔴 Block |
| Other dedicated credentials | Gitleaks hits on [listed rules](src/hygon_quality_security/scanner_parsers.py), including GitLab, npm, PyPI, cloud services and webhooks | 🔴 Block |
| Generic suspected secrets | High entropy or a generic pattern without a dedicated blocking match | 🟡 Advisory |

[Static checks](src/hygon_pr_gate/pr_security.py) do not run PR code or test credentials online. Matching a format does not prove validity or identify an issuer. SSH public keys, placeholders and ordinary CI secret references are not leaks by themselves.

Gitleaks checks commits introduced by the PR. **Deleting a key in a later commit does not remove the exposure.** Revoke or rotate real credentials, investigate usage and clean the affected history. Never paste secret values into PR comments.

## Setup and troubleshooting

1. Copy the [workflow template](examples/workflows/quality-gate.yml) to `.github/workflows/quality-gate.yml` and set `pull_request.branches` to the intended **base branches**.
2. Replace `QUALITY_GATE_REF` with `stable` for central upgrades or a reviewed full commit SHA for a fixed revision. Allow the reference in the runner group.
3. Open a test PR. Check that all three groups report results and require **`Checks / All required checks`** in the matching ruleset or branch protection.
4. Open **Checks → failing group → Job Summary** for file locations, remediation, gate version and SHA. For `Invalid Scan`, check the failing stage, images, resource limits and reports.

> A merge check does not automatically restrict direct pushes, branch creation or other CI. Before executing PR code on self-hosted runners, require authorization and trusted checks for the same head SHA. Never reuse an earlier verdict for a new commit.

<details>
<summary>For maintainers: runner setup and local tests</summary>

### Version consistency

The reusable workflow checks out its engine from `job.workflow_repository` at
`job.workflow_sha`. The workflow, policies, and engine therefore always come
from the same Commit selected by the caller; there is no second embedded engine
SHA to maintain.

### Runner requirements

The default runner labels are:

```json
["self-hosted", "linux", "x64", "quality"]
```

The runner must provide:

- Git, Docker, GNU timeout, Python 3.9+, and PyYAML;
- the scanner images pinned in
  [`policies/quality-security/hygon-quality-security-v1.1.yaml`](policies/quality-security/hygon-quality-security-v1.1.yaml);
- an isolated, disposable, or equivalently hardened execution environment.

The action prefers existing Python 3.12 on PATH, with optional HYGON_PYTHON or
active-venv precedence. Python 3.9 is the engine minimum, not a guarantee that it
can parse newer project syntax. This does not change the repository's CI runtime.
The action reuses existing Python and PyYAML. If PyYAML is missing, it creates
an isolated venv in `RUNNER_TEMP` and installs `PyYAML==6.0.3`. This requires
venv/ensurepip and PyPI connectivity. Python itself is never downloaded;
preinstalled PyYAML avoids network bootstrap.

All scanner images, including Gitleaks, must be preloaded during runner provisioning. The PR
workflow never pulls images from the network. If an image is missing or its
digest does not match the policy, the affected check returns `Invalid Scan`
instead of silently passing. After provisioning or cleanup, validate each
Gitleaks, Ruff and quality-tools reference in the policy's `images` map with `docker image inspect`.

Before allowing untrusted pull requests in a public repository to use
self-hosted runners, review GitHub's Fork Workflow approval settings.

### Local development and validation

The following commands target a Linux environment:

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -e .
PYTHONPATH=src .venv/bin/python tests/pr_gate_self_test.py
PYTHONPATH=src .venv/bin/python -m unittest discover -s tests -p 'test_*.py' -v
.venv/bin/python tests/runner_bootstrap_integration.py -v
python3 -m compileall -q src tests
```

After preinstalling the three required images (Gitleaks, Ruff, quality-tools), run:

```bash
PYTHONPATH=src .venv/bin/python tests/gitleaks_integration.py
PYTHONPATH=src .venv/bin/python tests/real_tools_integration.py --output /tmp/quality-gate-integration
```

These commands are verification requirements, not a claim that all tests have passed.
Release acceptance requires Linux, bootstrap and real-scanner integration results.
PR advisories are deduplicated with at most ten UI hints; full advisory details
remain collapsed in the Summary.

See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md) for
development and security guidance.


</details>

[Contributing](CONTRIBUTING.md) · [Apache-2.0](LICENSE) · [NOTICE](NOTICE)
