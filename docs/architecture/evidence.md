# Evidence Engine — design specification

**Initial offline API implemented; qualification pending.** `OfflineAnalysis::evidence()` returns the separately versioned `hguet_offline_evidence` v1 report. It binds instruction IDs and data digests to message and transaction hashes, separates signature checks from decoded declarations, and exposes unsupported layouts and unresolved address gaps. Raw payloads are not embedded. Existing CLI contracts are unchanged. The opt-in `OfflineAnalysis::asset_graph()` provides v1 gross asset declarations linked to instruction evidence, with message-index account nodes, supply endpoints and instruction-local unknown assets. It reuses the existing flow semantics and does not infer balances or add expected fees to debit. The opt-in `OfflineAnalysis::authority_graph()` provides v1 authority requests linked to instruction evidence and local address nodes. It retains requested role changes and delegate limits in instruction order, without inferring actual permissions or final state. The opt-in `OfflineAnalysis::unified()` produces a v1 unified report with one shared evidence inventory, asset and authority views, and explicit equal-address correlations between authority targets and resolved movement endpoints. Correlation does not establish causation, runtime effects or permission. Initial historical reconciliation is implemented through `hguet::reconciliation::replay`: it validates captured signed wire, preserves the untrusted metadata separately and compares statically resolved declared SOL endpoints with explicit native delta rows. The reported fee is isolated and only successful provider status permits a numerical remainder. Historical reconciliation v2 retains pre/post token program identities in a separate evidence sidecar, preserving existing RPC JSON contracts. Token comparisons require matching program, mint, static account identity, complete balance pairs and consistent declared decimals. Expected token fees are not attributed; missing identities, one-sided balances and failed execution remain explicit limitations. Simulation reconciliation v1 uses the same native and token comparison functions through an explicit single-provider transport. The original simulation JSON contract is unchanged; the program identity sidecar is returned only by the extended API. Simulation observations and fees are not historical execution. CPI intelligence v1 links decoded token calls and extension hints to original parent instructions and, for decoded token calls, to matching complete token balance rows with paired program identities. It retains the count of unrepresented calls and distinguishes missing recordings from empty ones. No causal attribution, call stack reconstruction or additive CPI totals are inferred. Multi-source historical evidence v1 compares two to eight explicitly supplied captures of one signature, with caller-declared source and origin labels. Wire and slot mismatches prevent field comparisons; normalized field disagreement and missing coverage remain separate. No vote or source independence is inferred. Deployment intelligence v1 reuses the bounded Loader-v3 parser to validate captured account owner, executable flags, ProgramData pointer and reported deployment slot. It hashes full captured data and allocated payload separately, compares authority and payload changes within a declared genesis/program identity, and links static invocation addresses without claiming historical code identity. PDA derivation, verified provenance, ELF validation, live collection and other loaders remain unsupported. The first DeFi declaration decoder is available through the opt-in `OfflineAnalysis::defi()` API: source-pinned Orca Whirlpool classic swap and swap_v2 arguments, token program and mint roles, remaining account slice declarations and explicit unsupported-layout gaps. The archived Jupiter v6 route decoder adds ordered route-local steps and raw quote constraints without asserting DAG validity or actual fills. See [DeFi declaration intelligence](defi.md). Provider authentication, network identity, capture freshness, multi-source simulation and persisted replay remain proposed.

The engine must answer what it reports, what supports each statement and what cannot be inferred. Evidence classes are not an ordinal trust score.

| Class | Meaning | Does not establish |
| --- | --- | --- |
| Original wire | Bytes, offsets, compiled instructions, declared accounts | Runtime effects or current permissions |
| Cryptographic check | Exact bytes/hash and signature verification outcome | Intent, finality, authorization |
| Provider observation | Named source's reported metadata, state or simulation at a context | Independent truth or atomic consistency |
| Controlled runtime | Observed outcome for a specified runtime/configuration | Actual public-chain execution |
| Derived claim | Deterministic inference with references to inputs and rule | More than its stated assumptions |
| Missing / conflicting | Absent, unsupported, stale, inconsistent or rejected evidence | Zero, safety or absence of an effect |

## Proposed data model

Each evidence item has a stable local ID, subject, kind, source identity, content digest where meaningful, observed time/slot where available, bounds and limitations. Raw inputs and normalized values remain distinguishable. Each derived claim links to evidence IDs, identifies its rule/version and states its scope. No circular derivations. References must resolve within the report or an explicitly included artifact manifest.

Use checked integer arithmetic and decimal-string serialization. Represent absent or unknown values explicitly, never as fabricated zero. Keep known zero distinct from not applicable, unsupported, missing and conflicting. Preserve transaction/message identities and repeated instruction multiplicity.

## Source and temporal policy

Operator explicitly selects providers. Preserve origin grouping so two URLs behind the same upstream are not independent. Do not expose credentials in IDs, reports or logs. Record slot, requested commitment, collection context, freshness and disagreement separately; never infer consensus/finality from provider agreement. Current account reads cannot replace historical metadata. Re-observation must preserve provenance and mark superseded interpretations rather than silently overwrite them within a case.

## Correlation

Correlate declarations, CPI, net balances, authority and program observations by explicit account/asset identity and temporal scope. Avoid summing different representations of the same event. Keep failed-transaction fees distinct from rolled-back changes. Unknown mint, unresolved ALT, opaque programs and unavailable data remain visible.

## Acceptance tests

- Every claim has valid evidence references and scope; missing evidence fails closed.
- Signature-only changes preserve message identity but not full transaction identity.
- Conflicting provider inputs remain conflicting; identical upstream origins do not create independent corroboration.
- Large integers round-trip losslessly; zero is distinct from unknown.
- Deterministic offline replay, bounded input/graph traversal, no implicit network.
- Existing contracts preserved or explicitly versioned with migration documentation.

No generic risk score or signing authorization is part of this design.
