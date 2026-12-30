# Index

| Claim | Harness case(s) | Source |
| --- | --- | --- |
| Schema validation accept/reject | schema-accept-read, schema-reject-missing, schema-reject-extra, schema-reject-type, schema-reject-bool-as-int, schema-reject-negative, schema-reject-empty-string, schema-reject-unknown-tool | harness.py model |
| Capability allowlist default-deny | allowlist-read-allowed, allowlist-write-denied, allowlist-admin-denied | harness.py model; src/xrpld/rpc/detail/RPCHandler.cpp:166-167 at pin 0085a1ff885d6a446369cf73a4430f75af22be55 |
| Dry-run gating order | gate-read-executes, gate-schema-first, gate-allowlist-denial, gate-write-needs-dry-run | harness.py model |
| Argument canonicalization | canonical-key-order, canonical-nested | harness.py model |
| Idempotency keys and replay | idempotency-stable, idempotency-distinct, idempotency-replay | harness.py model |
| Injection-resistant result handling | result-clean-untrusted, result-injection-flagged, result-injection-case-insensitive | harness.py model |
| Hash-chained audit log | audit-chain-verifies, audit-head-full-hash, audit-tamper-pos-0/1/2, audit-reorder-detected, denied-call-audited | harness.py model |
| Upstream pin resolves | logs/upstream-pin.log | verify_upstream.sh |
