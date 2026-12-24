# HYGON Quality Gate

[中文](README.md) · [Workflow template](examples/workflows/quality-gate.yml) · [Gate policy](policies/pr/hygon-pr-gate-v1.2.yaml) · [Report a security issue](SECURITY.md)

The gate checks the commits, files and lines introduced by a GitHub pull request. It does not replace a repository-wide audit before publication.

**Reading the results:** 🔴 Block means fix and rerun. 🟡 Advisory means review; the finding alone does not prevent merging. ⚠️ Invalid Scan means the scan could not finish. All three groups must succeed for `Checks / All required checks` to pass.

## Optional: require GitHub noreply email addresses

Gate maintainers update `require_noreply_repositories` in the
[central policy](policies/pr/hygon-pr-gate-v1.2.yaml) by reviewed PR. Both fork and
same-repository PRs match the full target `OWNER/REPO` case-insensitively against
the called gate revision, not the source branch or Actions variables. Unlisted
repositories keep existing checks. Missing, empty or malformed lists invalidate the scan.
No caller YAML changes are needed when using a version with this policy. The compliance
summary shows whether the check was enabled.

Code compliance checks both email fields on every incoming commit, including upstream
syncs. GitHub ID-based, legacy, managed-user and bot addresses must match the exact
`users.noreply.github.com` domain. Underscores in logins are allowed. Only the committer
may also use `noreply@github.com`. This validates format, not ownership, and cannot
prevent disclosure on the initial push. Copy your address from [GitHub settings](https://github.com/settings/emails)
and run `git config --local user.email "YOUR_NOREPLY_EMAIL"`. Existing commits are
unchanged. Do not replace upstream authors with yourself.

## Pull request checks

<table>
  <thead>
    <tr>
      <th width="16%" align="center">Group</th>
      <th width="20%" align="left">Check</th>
      <th width="49%" align="left">Condition</th>
      <th width="15%" align="center">Result</th>
    </tr>
  </thead>
  <tbody>
    <tr>
      <th rowspan="12" align="center" valign="top">
        <h3 align="center">🟦&nbsp;Code<br>compliance</h3>
      </th>
      <td>Commit identity</td>
      <td>Author, committer, email, subject or body matches a <a href="policies/brand/forbidden-identities-v1.yaml">prohibited identity</a></td>
      <td align="center">🔴&nbsp;Block</td>
    </tr>
    <tr>
      <td>Paths and text</td>
      <td>A changed path or added line matches a prohibited identity</td>
      <td align="center">🔴&nbsp;Block</td>
    </tr>
    <tr>
      <td>Root legal files</td>
      <td>Removal, rewriting or reordering of existing <code>LICENSE</code>, <code>NOTICE</code> or <code>COPYING</code> content, including <code>.md</code> and <code>.txt</code> variants</td>
      <td align="center">🔴&nbsp;Block</td>
    </tr>
    <tr>
      <td>Existing headers</td>
      <td>Removed or replaced copyright, SPDX, recognized license terms or disclaimers</td>
      <td align="center">🔴&nbsp;Block</td>
    </tr>
    <tr>
      <td>New SPDX declarations</td>
      <td>Unapproved ID or compound expression outside the <a href="policies/base/hygon-open-source-v1.4.yaml">admission policy</a></td>
      <td align="center">🔴&nbsp;Block</td>
    </tr>
    <tr>
      <td>New HYGON source</td>
      <td>HYGON notice without SPDX or a recognized complete license notice</td>
      <td align="center">🔴&nbsp;Block</td>
    </tr>
    <tr>
      <td>Platform names in paths</td>
      <td>A <code>DCU</code> token in a new, copied or renamed destination path</td>
      <td align="center">🔴&nbsp;Block</td>
    </tr>
    <tr>
      <td>Platform names in text</td>
      <td>A <code>DCU</code> token in added documentation, comments, identifiers, logs or other text outside approved exceptions</td>
      <td align="center">🔴&nbsp;Block</td>
    </tr>
    <tr>
      <td>New source of uncertain origin</td>
      <td>Other incomplete copyright or license declarations</td>
      <td align="center">🟡&nbsp;Advisory</td>
    </tr>
    <tr>
      <td>Third-party inventory</td>
      <td>Modification, removal or move of root <code>THIRD_PARTY_NOTICES.md</code></td>
      <td align="center">🟡&nbsp;Advisory</td>
    </tr>
    <tr>
      <td>Visible output</td>
      <td><code>AMD</code> or <code>XGMI</code> wording requiring review in messages, errors or help</td>
      <td align="center">🟡&nbsp;Advisory</td>
    </tr>
    <tr>
      <td>Binary artifacts</td>
      <td>Recognized archives, models, bytecode, media or exactly approved samples. Contents are not scanned; verify provenance, licensing and contents manually</td>
      <td align="center">🟡&nbsp;Advisory</td>
    </tr>
    <tr>
      <th rowspan="13" align="center" valign="top">
        <h3 align="center">🟪&nbsp;Code<br>quality</h3>
      </th>
      <td>Paths and symlinks</td>
      <td>Control characters in paths, absolute symlink targets or links escaping the repository</td>
      <td align="center">🔴&nbsp;Block</td>
    </tr>
    <tr>
      <td>Oversized files</td>
      <td>A new or copied Git blob over 50 MiB, or a file newly crossing that threshold</td>
      <td align="center">🔴&nbsp;Block</td>
    </tr>
    <tr>
      <td>Encoding</td>
      <td>Introduced invalid UTF-8, replacement characters (<code>U+FFFD</code>) or dangerous control characters</td>
      <td align="center">🔴&nbsp;Block</td>
    </tr>
    <tr>
      <td>Python syntax</td>
      <td>Syntax error under the gate interpreter</td>
      <td align="center">🔴&nbsp;Block</td>
    </tr>
    <tr>
      <td>YAML / yamllint</td>
      <td>Definite syntax errors, duplicate keys or an Actions workflow that is not a single mapping document</td>
      <td align="center">🔴&nbsp;Block</td>
    </tr>
    <tr>
      <td>Ruff</td>
      <td><code>E9*</code>, <code>F7*</code>, <code>F823</code>, including invalid control flow or a local name referenced before assignment</td>
      <td align="center">🔴&nbsp;Block</td>
    </tr>
    <tr>
      <td>ShellCheck</td>
      <td>Shell script errors</td>
      <td align="center">🔴&nbsp;Block</td>
    </tr>
    <tr>
      <td>actionlint</td>
      <td>Workflow errors, including invalid syntax or expressions</td>
      <td align="center">🔴&nbsp;Block</td>
    </tr>
    <tr>
      <td>Large files</td>
      <td>Over 10 MiB without triggering the 50 MiB blocker; the text limit still applies</td>
      <td align="center">🟡&nbsp;Advisory</td>
    </tr>
    <tr>
      <td>Syntax review</td>
      <td>Native checks detect pre-existing errors in a comment-only edit, or identify a Helm template requiring rendered validation</td>
      <td align="center">🟡&nbsp;Advisory</td>
    </tr>
    <tr>
      <td>Ruff</td>
      <td><code>F63*</code> and <code>F82*</code> except <code>F823</code>, including <code>F821</code> and <code>F822</code></td>
      <td align="center">🟡&nbsp;Advisory</td>
    </tr>
    <tr>
      <td>ShellCheck<br>actionlint</td>
      <td>ShellCheck warnings and info; actionlint <code>runner-label</code> diagnostics</td>
      <td align="center">🟡&nbsp;Advisory</td>
    </tr>
    <tr>
      <td>Workflow dependencies</td>
      <td>An external action or reusable workflow not pinned to a full commit SHA, or a <code>docker://</code> image without a digest</td>
      <td align="center">🟡&nbsp;Advisory</td>
    </tr>
    <tr>
      <th rowspan="9" align="center" valign="top">
        <h3 align="center">🟩&nbsp;Code<br>security</h3>
      </th>
      <td>Mining</td>
      <td>Known miner names or pool protocols in scripts or configuration</td>
      <td align="center">🔴&nbsp;Block</td>
    </tr>
    <tr>
      <td>Password and credential access</td>
      <td>Detected reads of password stores, browser logins, SSH private keys, Git/cloud credentials, Kubernetes configuration or service account tokens</td>
      <td align="center">🔴&nbsp;Block</td>
    </tr>
    <tr>
      <td>Bulk disclosure</td>
      <td>Dumps of Secrets, GitHub context or process environment</td>
      <td align="center">🔴&nbsp;Block</td>
    </tr>
    <tr>
      <td>Logs and transfers</td>
      <td>Detected credential disclosure in logs or outbound request data</td>
      <td align="center">🔴&nbsp;Block</td>
    </tr>
    <tr>
      <td>GitHub tokens</td>
      <td>Hardcoded classic or fine-grained PATs, OAuth, App user/installation or refresh tokens matching complete formats</td>
      <td align="center">🔴&nbsp;Block</td>
    </tr>
    <tr>
      <td>Model service keys</td>
      <td>Key formats shared by services including DeepSeek, or provider rules for OpenAI, Anthropic and others</td>
      <td align="center">🔴&nbsp;Block</td>
    </tr>
    <tr>
      <td>Private keys</td>
      <td>OpenSSH, RSA, EC, DSA, PKCS#8 and other private key material, including encrypted keys</td>
      <td align="center">🔴&nbsp;Block</td>
    </tr>
    <tr>
      <td>Other dedicated credentials</td>
      <td>Gitleaks hits on <a href="src/hygon_quality_security/scanner_parsers.py">listed rules</a>, including GitLab, npm, PyPI, cloud services and webhooks</td>
      <td align="center">🔴&nbsp;Block</td>
    </tr>
    <tr>
      <td>Generic suspected secrets</td>
      <td>High entropy or a generic pattern without a dedicated blocking match</td>
      <td align="center">🟡&nbsp;Advisory</td>
    </tr>
  </tbody>
</table>

### How to interpret the checks

Source header checks cover the first **100 lines**. Approved individual SPDX IDs are `MIT`, `BSD-3-Clause`, `Apache-2.0` and `OpenMDW-1.1`. Preserve original notices. Do not add HYGON copyright indiscriminately. Exact upstream interface or file exceptions require central review and do not exempt new paths.

**Binary artifacts:** The gate matches suffix and header structure for ZIP-based `.pt`, `.tar`, `.tgz`, MLIR (`.mlir.bytes`, `.mlirbc`), Clang offload bundles (`.co`) and selected WebP, BMP, WebM and MP4 layouts. Recognition prompts manual review, not a safety verdict. Renamed text is still scanned.

**Opaque fixtures:** For headerless data such as `.f32le`, provide the source, purpose, license and pinned commit for maintainer review. Only the [central policy](policies/pr/hygon-pr-gate-v1.2.yaml) can approve a fixture in `reviewed_binary_samples` by target repository, case-sensitive relative Git path and SHA-256 of the complete blob contents. See the [example](docs/releases/v2.0.19.md). The list defaults to empty. Changing any of the three values requires a new review. Path, size and link checks still apply.

**Separate coverage limit:** Text over 16 MiB, unrecognized and unapproved binaries or incomplete analysis cause ⚠️ Invalid Scan. For example, a 20 MiB text file cannot pass even though the Git size check alone is advisory.

[Static checks](src/hygon_pr_gate/pr_security.py) do not run PR code or test credentials online. Matching a format does not prove validity or identify an issuer. SSH public keys, placeholders and ordinary CI secret references are not leaks by themselves.

**Child environments:** Passing `env` to a static Python probe printing only a module path, version or literal is not disclosure. Dumping the environment, logging or sending credentials still blocks. Dynamic commands do not get this exception.

Gitleaks checks commits introduced by the PR. **Deleting a key in a later commit does not remove the exposure.** Revoke or rotate real credentials, investigate usage and clean the affected history. Never paste secret values into PR comments.

## Setup and troubleshooting

1. Copy the [workflow template](examples/workflows/quality-gate.yml) to `.github/workflows/quality-gate.yml` and set `pull_request.branches` to the intended **base branches**.
2. Replace `QUALITY_GATE_REF` with `stable` for central upgrades or a reviewed full commit SHA for a fixed revision. Allow the reference in the runner group.
3. Open a test PR. Check that all three groups report results and require **`Checks / All required checks`** in the matching ruleset or branch protection.
4. Open **Actions → the Quality Gate run → Summary**. The report under `Checks / All required checks` lists all three groups, blocking and advisory counts, affected files and lines, collapsible remediation, and the gate version and SHA.
5. For an invalid scan, inspect the failed step, images and resource limits in the corresponding job log. A missing summary does not mean zero findings. Large reports show blockers first; the individual job logs retain the full results. The check outcome is independent of report presentation.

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
PR advisories are deduplicated with at most ten UI hints. See the corresponding
job log for full advisory details.

See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md) for
development and security guidance.


</details>

[Contributing](CONTRIBUTING.md) · [Apache-2.0](LICENSE) · [NOTICE](NOTICE)
