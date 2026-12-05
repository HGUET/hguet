# Threat model and trust boundaries

HGUET is a non-custodial analytical engine, not a signing enforcement point. No result authorizes a transaction.

| Boundary | Threat | Current controls / required follow-up |
| --- | --- | --- |
| Original input | Malformed, oversized or ambiguous bytes | Bounded parser, strict signature checks, negative tests; expand independent corpus |
| Policy / intent | Untrusted claims, stale or substituted trust anchors | Independently configured issuer/network/time/policy, exact message binding; matches never approve |
| RPC | Malicious metadata, missing fields, inconsistent state | Explicit HTTPS, no redirects, bounded responses, JSON-RPC ID and expected genesis checks; provider claims remain untrusted |
| RPC privacy | Disclosure of unsigned transaction or credentials | Offline local views; explicit simulation; redact endpoint secrets; future shared-client network/address policy and total budgets |
| Reports | Untrusted strings, sensitive content | Passive escaped HTML, restrictive CSP, local files; no authenticity claim from hash alone |
| Runtime tests | False assurance from synthetic data | Independent SDK/LiteSVM/Agave fixtures, exact-source evidence, separate public historical observations |
| Distribution | Dependency compromise or artifact substitution | Locked builds, audits, SBOM, checksums/provenance, consumer checks; current gates open |

Trusted configuration is an operator assumption, not hardware attestation. TLS and expected genesis equality do not prove consensus or ledger inclusion. A valid signature does not establish signer purpose. A missing observation is not zero.

Offline commands must not call network services. No keys, signing, broadcasting, HGUET backend or telemetry. The signer subsystem is retired. The [retained analysis invariants](signer-scope.md) and source tripwire prohibit approval, signing and broadcasting.

[Security policy](../../SECURITY.md) · [Limitations](../../LIMITATIONS.md) · [Evidence model](evidence.md)
