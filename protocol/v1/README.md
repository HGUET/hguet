# Local v1 contracts

- [PaymentIntent](payment-intent.schema.json) and [signed envelope](signed-payment-intent.schema.json): independently issued exact-message restrictions; not a service invoice.
- [SecurityVerdict](security-verdict.schema.json): scoped findings and uncertainty.
- [Signing boundary](signing-boundary.schema.json), [agent request](signer-agent-request.schema.json), [refusal](signer-refusal.schema.json): local, refusal-only, no keys or authorization.

Run python scripts/validate_json_contracts.py from the repository root. See [CLI](../../docs/CLI.md). These are local JSON contracts, not a remote protocol.
