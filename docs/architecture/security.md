# Security model

Untrusted inputs: transaction bytes, intent envelopes, RPC replies, files, agent-supplied requests and report contents. Trusted configuration: independently selected RPC endpoint, network, policy, issuer key and clock. Verify canonical structure, bounded lengths and signatures independently; reject invalid input; preserve DENY when proven and uncertainty otherwise.

Offline paths must not contact the network. Explicit simulation discloses original bytes to the chosen provider, historical audit sends a public identifier. TLS does not authenticate blockchain truth. No private keys, signing, broadcasting, remote account or telemetry. HTML is escaped, passive and potentially confidential. Supply-chain controls and testing are required; neither automated tests nor attestations establish absence of vulnerabilities.

See [security policy](../../SECURITY.md), [limitations](../../LIMITATIONS.md), [release gates](../release/community-0.1.0/RELEASE_GATES.md).
