# Distinguish subprocess parameters and binary fixtures

Treat a Python child environment separately from the value it prints. Only
recognize a bounded, literal interpreter probe with a known-safe output
shape. Keep the original alias tracking and all other checks. Unknown
expressions and parse errors retain the original verdict; never run a probe.

Recognize a binary fixture from a matching suffix and a bounded structured
header, not its extension alone. Cover MLIR (including IFRT envelopes),
Clang offload bundles and selected media containers. Report uninspected
contents for manual review. Do not execute, extract or deserialize them.

For opaque data, the gate repository alone can approve a non-executable
regular binary blob by target repository, exact Git path and SHA-256 of
its complete contents. Default to an empty list. Text remains text even
when listed. A missing or mismatched approval never grants an exemption.
Preserve path, size, link, identity, credential and external scanner checks.

Test real Git objects, malformed headers, renamed text, different callers,
changed bytes and negative disclosure cases. Keep the shared workflow's
job names, permissions and existing repository configuration unchanged.
