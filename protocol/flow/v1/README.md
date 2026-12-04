# Asset Flow v1 — developer preview

Run `hguet flow FILE --offline [--encoding binary|base64|base58] [--json]`.
Bounded stdin (-) accepted. Exit 0 means the inventory was produced, not that
the transaction is safe; exit 40 gives a versioned hguet_flow_error. No network,
Cloud, keys, signing or broadcasting. Existing analysis v1/v2 unchanged.

The original-wire view emits one edge per decoded quantity declaration. Account
endpoints retain original message indices and nullable static addresses.
Mint/burn use a null supply-side endpoint; no invented account. Totals group
only SOL or a declared exact token program/mint pair. Unchecked transfers
retain individual edges but are excluded from grouped totals. Amounts and
totals are decimal strings, aggregated with u128. Different declared decimals
for the same mint/program produce a conflict marker; no display conversion.

Debit is the sum of decoded transfer, funding, nonce withdrawal and burn
declarations, not wallet-specific gross spending. Mint does not count as a
debit. Repeated and self transfers are not netted. Expected transfer fees are
part of the transfer amount, separately annotated, never added to debit.
Expected fee total only includes instructions with a declared fee and is not
actual network or token fee. Zero category subtotal means no decoded quantity
in that category. Unquantified instructions, unknown assets and unresolved
endpoints have separate index lists. No inference of total execution effects,
rent, hooks, actual fees or net changes.

The embedded program report is the evidence source; each edge's JSON Pointer
resolves to its instruction. The schema references the existing program
schema by logical identifier urn:hguet:programs:v1. Register the local
`protocol/programs/v1/report.schema.json` under that identifier before
validating (no network resolution). See `testing/runtime/flow_preview.py`.

This contract is the original-wire slice of Phase 2.1. Separate RPC correlation, authority and historical audit contracts now exist. Full semantic reconciliation of CPI/net/state remains incomplete. No public release or independent audit claimed.

The SDK suite also checks totals greater than u64 and self-transfers. The existing actual ALT and Token-2022 fee runtime tests now compare flow declarations too, including a rejected wrong-fee transaction, whose declaration must not become an observed debit. These checks do not imply execution of the other SDK fixtures.

## Verification

Run the applicable current independent SDK/CLI, runtime and contract checks. Earlier development results do not qualify a new source. See [engineering baseline](../../../docs/release/community-0.1.0/ALPHA_CANDIDATE.md) and [release gates](../../../docs/release/community-0.1.0/RELEASE_GATES.md). No complete release or independent security certification is claimed.
