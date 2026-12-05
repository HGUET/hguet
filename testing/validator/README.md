# Local Agave validator comparison

Native Rust test-only executable: `testing/rust-runtime/src/bin/local-validator.rs`. Pinned Agave v2.3.13, official asset SHA-256 verified before extraction. It covers legacy/v0, not v1 or live public chain execution.

The workflow starts a fresh Linux network namespace with only loopback enabled. The native driver refuses other interfaces and checks namespace identity before startup and each RPC call. Only fixed loopback HTTP RPC is supported; redirects and proxies are disabled. Disposable SDK keys and a temporary validator home/ledger remain outside the evidence directory. No keys or ledger are published.

Three finalized comparisons: legacy transfer (500 lamports), atomic rollback (0), v0 ALT transfer (501). Original wire, independent SDK signatures, actual recipient balance, fee and exact pre/post rows are compared with the offline report and historical decoder. ALT data and warmup are checked before use.

The production CLI retains HTTPS and pinned public genesis requirements. A separate test-only replay adapter decodes bounded captured getTransaction metadata, explicitly without source authentication or independent execution proof. This does not claim public consensus verification.

The Rust driver passed all three real cases plus its two unit tests at [83d999d](https://github.com/HGUET/hguet/actions/runs/47518600245). The Python driver and final Solders requirements are retired. See [workflow](../../.github/workflows/validator-local.yml) for exact commands. Qualify current source separately.
