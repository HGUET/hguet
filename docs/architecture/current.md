# Current architecture

| Crate | Responsibility |
| --- | --- |
| hguet-core | Bounded wire parsing, signatures, signed intent and offline Loader-v3 account-data parser |
| hguet-policy | Restrictive independent local rules |
| hguet-rpc | Explicit HTTPS advisory simulation and read-only state/history |
| hguet-signer | Experimental refusal-only local boundary, no keys or signing |
| hguet-cli (library + binary) | Inventory, flow, authority, diff, audit, reports, CLI and demos |

Original wire, CPI observations, balance differences and later state remain separate. Provider observations are untrusted. No signing approval, custody, account, HGUET backend or hidden network. The Loader-v3 parser is an internal foundation only: raw account data parsing does not verify account owner, executable status, PDA linkage or deployed behavior.

Next extract reusable intelligence API without duplicating semantics. Future Professional Desktop consumes that API locally. See [roadmap](../release/community-0.1.0/ROADMAP.md).
