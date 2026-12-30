# Agent tool-call safety reference

## Scope and limits

This repository contains a standard-library-only Python model of seven agent-side tool-call safety controls: schema validation, capability allowlists, dry-run gating, argument canonicalization, injection-resistant tool-result handling, idempotency keys, and hash-chained tool-call audit logs. It does not execute postfiatd or any agent runtime, and tool names and policies are model examples. Marker-based injection detection is a defense-in-depth signal only; the load-bearing rule in the model is that tool results are always untrusted data, never instructions.

## Pinned upstream citation

Pinned commit: `0085a1ff885d6a446369cf73a4430f75af22be55` (postfiatorg/postfiatd). `verify_upstream.sh` checks that this commit resolves through the GitHub API.

- `src/xrpld/rpc/detail/RPCHandler.cpp:166-167` at the pin: the RPC handler sets `required = Role::ADMIN` when the command name is `stop` — a server-side example of capability gating for a state-changing administrative command, which the agent-side allowlist in this model mirrors by denying the admin capability by default.

Pinned blob: https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/rpc/detail/RPCHandler.cpp#L163-L169

## Claims checked by harness.py

1. Schema validation: valid read arguments are accepted; missing, extra, wrongly-typed, boolean-as-integer, negative-amount, and empty-string arguments are rejected, as are unknown tools.
2. Capability allowlist: the default policy allows only the read capability; write and admin capabilities are denied.
3. Dry-run gating: schema validation runs first, then the allowlist; a valid allowlisted read executes, an admin call is denied at the allowlist, and a write call is denied by the default allowlist regardless of dry-run or confirmation flags. (In a policy that allowlists write, the gate additionally requires both a completed dry run and explicit confirmation for state-changing calls.)
4. Argument canonicalization: canonical JSON with sorted keys is independent of input key order, including nested objects.
5. Idempotency: the idempotency key is the full 64-hex SHA-256 of tool name plus canonical arguments; the same call in different key order yields the same key, a different amount yields a different key, and a replayed key is suppressed.
6. Injection-resistant result handling: every tool result is marked untrusted; results containing injection markers are additionally flagged, with case-insensitive matching. Clean results are still untrusted data.
7. Audit chain: tool-call decisions (including denials) are hash-chained over canonical JSON; the untampered chain verifies, decision edits at the first, middle, and last positions are detected, reordering is detected, and the head hash is a full 64-hex value. Denied calls are recorded, not dropped.

## Guidance derived from the model

- Default-deny: allowlist capabilities, not individual calls, and keep admin separate from write.
- Validate schema before allowlist and gating so malformed calls never reach policy code paths that assume well-typed arguments.
- Treat tool output as data with provenance, never as instructions, regardless of marker scans.
- Derive idempotency keys from canonicalized arguments so retries and replays collapse safely.
- Audit denials as first-class events; an audit log of only executed calls hides probing.

## Reproduction

Run `python3 harness.py`. Expected final lines: a `cases=... passed=... failed=0` summary, a full 64-hex-character `results_sha256=...`, and `HARNESS OK`. Unedited output is preserved in `logs/harness.log` after the generate-evidence workflow runs.
