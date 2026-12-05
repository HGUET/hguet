# Security policy

HGUET is unreleased and has no supported production version. It is non-custodial transaction intelligence. No result authorizes signing or guarantees execution, safety or total spending.

## Reporting vulnerabilities

Use GitHub private vulnerability reporting if enabled. If unavailable, open a public issue requesting a private channel without publishing exploit details or sensitive information. No response SLA is promised.

Include exact commit, platform, synthetic reproduction, expected/actual behavior and affected trust boundary. Do not test with real funds or against unauthorized third-party infrastructure. Never share private keys, unpublished customer transactions, RPC credentials or confidential reports.

## Boundaries

Offline commands must not contact the network. Explicit simulation sends original bytes to the chosen provider; historical audit sends a public identifier and verifies returned signatures, not ledger inclusion. Provider metadata and later state are untrusted. Independently configure policy, issuer trust anchors, network and endpoint. Unknown evidence is not zero or safety.

No HGUET backend, remote license enforcement, telemetry, key custody, signing or broadcasting. The former standalone signer and refusal-only command are removed from source. Signed intent and signature verification remain analytical checks, not authorization.

HTML is passive and escaped with a restrictive CSP but can contain sensitive data. Digests do not authenticate a publisher by themselves. Verify exact package provenance and checksums; no public package approved. Demo fixtures are synthetic and unsigned; never broadcast.

[Threat model](docs/architecture/security.md) · [Limitations](LIMITATIONS.md) · [Release gates](docs/release/community-0.1.0/RELEASE_GATES.md)
