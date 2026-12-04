# Local-only qualification request

Version 0.1.0-alpha.1. The commit containing this marker is the candidate source. Run applicable locked crypto, runtime, supply-chain, fuzz, performance, Agave, read-only public history and distribution checks on this exact source. No remote service or paid protocol acceptance applies. Inspect actual artifacts before recording PASS. No tag or publication.

Qualification checkpoint: combined report v2 identity, signature-only regression, local framework import cleanup and ASan lock drift evidence. Preserve current refusal-only semantics. Run all applicable workflows again; no publication.

Cargo canonicalization: removed redundant version qualification of the sole remaining hashbrown dependency in both lockfiles; package entries and checksums unchanged. Re-run locked checks.

Report identity qualification also covers independent two-signer SDK fixtures: fully signed, partially signed, and invalid signature taking precedence over a missing slot. No prior qualification is implied.
