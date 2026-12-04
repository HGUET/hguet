# Linux signer sandbox — mandatory Bubblewrap launcher

> **Transitional subsystem reference — not a product roadmap item.** The implemented signer remains refusal-only while its standalone process and related tooling are reviewed for retirement. Do not extend or port this subsystem mechanically. See [signer scope review](signer-scope.md). Existing checks remain applicable until an explicit reviewed change removes their corresponding functionality.

**Status: optional operator-controlled Linux launcher implemented; all signing remains BLOCK.** A stricter [protected operator launch with a durable one-use replay journal](protected-signer-replay.md) is available as a separate prototype entrypoint. It requires root-owned policy/code/ELF and a dedicated non-root service identity; it does not turn this sandbox into a trusted signing enclave. This is not a wallet, hardware signer, secure enclave, signed release or complete OS security proof. The standalone Rust refusal binary still exists and can be run directly without a sandbox; that path likewise cannot sign.

## How to run

On Linux x86_64 or AArch64, install the operating system's trusted Bubblewrap package at /usr/bin/bwrap. Build the Rust HGUET no-key signer, verify its exact expected SHA-256 **from an independently trusted source**, and provide a strictly shaped agent JSON file on stdin:

~~~sh
cargo build -p hguet-signer --bin hguet-signer-isolate
SIGNER_BIN="$(realpath target/debug/hguet-signer-isolate)"
# A local build hash is suitable only for demos; pin a separately verified digest for real use.
EXPECTED_SHA256="$(sha256sum "$SIGNER_BIN" | cut -d' ' -f1)"
python3 scripts/run_signer_sandbox.py \
  --binary "$SIGNER_BIN" \
  --binary-sha256 "$EXPECTED_SHA256" \
  --network devnet \
  --trusted-key 2iXtA8oeZqUU5pofxK971TCEvFGfems2AcDRaZHKD2pQ \
  < agent-request.json
~~~

The public key above is a **synthetic, non-secret, test-only identity**. The operator must own the real trust configuration and verify the signer binary outside any agent request. The launcher takes no RPC URL, wallet key, approval flag or arbitrary command.

Exit **20** requires a valid block-only signer-refusal result *from inside a successful sandbox*. Exit **40**, with no signer report, is mandatory when Bubblewrap is missing, the hash differs, process creation or namespaces or seccomp fail, an unknown Linux architecture is used, or the sandboxed process claims an ALLOW/signature/broadcast. No ordinary unsandboxed fallback exists.

## Runtime restrictions when a sandbox actually launches

- Bubblewrap requires a new network, PID, IPC, mount and user namespace, no shared host network, restricted further user namespaces, a new session, child death on parent exit, and all capabilities dropped.
- The subprocess starts with a cleared environment. Only read-only host runtime libraries under /usr and available library directories are shared. Host home, /etc, working directory, wallet paths, IPC sockets, and host device nodes are **not** mounted. Private /tmp, empty /dev and namespace-scoped /proc are used.
- A regular, executable, non-group/world-writable hguet-signer-isolate file is opened with O_NOFOLLOW, hashed and pinned to an operator-supplied SHA-256. Bubblewrap mounts the **same open file descriptor** read-only. Replacing its pathname after verification cannot swap the executable inode.
- The mandatory, architecture-checked classic-BPF seccomp filter denies direct socket/network calls, fork/clone, mount and namespace manipulation, ptrace/process memory, kernel module and keyring operations, BPF, perf and io_uring. It kills mismatched audit architectures and x86_64 x32 syscalls. This is **a denylist defense in depth**, not a comprehensive syscall allowlist or formal proof.
- The untrusted agent supplies a bounded JSON message (64 KiB) and a transaction no larger than 16 KiB, which the already implemented Rust isolation module strictly parses and checks against an independently pinned Ed25519 PaymentIntent signer. The signer has no private keys, signing backend or broadcast action.

## Security limitations and release blockers

1. **Not an enforced universal entrypoint.** The bare Rust refusal binary can still run without the launcher; while BLOCK-only that is harmless, but a production device signer must ensure untrusted code cannot reach its device except through the enforced, attested OS isolation service.
2. **Host parent and supply chain are trusted assumptions.** An attacker controlling the launcher, trusted digest, executable, Bubblewrap installation, OS kernel, process startup or operator key can undermine isolation. A hash computed from the same untrusted build is not an authenticity proof.
3. **Broad library tree.** A read-only /usr is mounted to support dynamically linked Rust. A more minimal verified runtime bundle, protected provisioning, hardened OS service identity, MAC policy and signed binaries are needed.
4. **No resource governance.** A 12-second launcher timeout and bounded input exist, but cgroup CPU/memory/pid quotas and integrity-protected launch configuration do not.
5. **Kernel dependence.** Some Linux hosts and CI runners disallow unprivileged user namespaces. That is a genuine **sandbox unavailable** state: refusal exit 40, no signer report. No equivalent isolation is claimed for Windows, macOS or unsupported Linux ABIs.
6. **Signing is still prohibited.** No wallet device or secret exists; the execution-time bound for SOL, fees, CPI, hooks, ALT, delegates, and gross token spending remains incomplete. Replay prevention, trusted clock, hardware custody and secure user confirmation are still future work.

## Tests

- scripts/check_signer_sandbox.py verifies architecture-specific seccomp instructions, mandatory namespace options, rejection of forged ALLOW, missing-Bubblewrap failure and file-inode pinning against pathname replacement.
- scripts/check_signer_sandbox_runtime.py attempts the real Bubblewrap launch when the runner permits it. It checks valid and invalid synthetic pinned keys and the executable digest. If required kernel namespaces are unavailable, it explicitly reports a **skipped runtime sandbox test** and verifies no unsandboxed fallback (exit 40 and empty stdout). Do not call that a successful live sandbox test.
- The existing Rust and CLI tests validate signature and message checks, strictly allowed agent input and unconditional block-only outcomes.

See [Trusted Signer Isolation threat model](trusted-signer-isolation.md).

## Minimum Bubblewrap version and supported platforms

`--disable-userns` / `--assert-userns-disabled` (no nested user namespace inside the sandbox)
need **Bubblewrap >= 0.8.0**. `run_signer_sandbox.py` runs `bwrap --version` and refuses to launch
(exit 40, "unsupported Bubblewrap ... no weaker sandbox is used") below that. The flags are never
dropped to suit an old host.

| Platform | bubblewrap | Status |
|----------|-----------|--------|
| Ubuntu 24.04+, Debian 13 | 0.9+ / 0.11 | supported, live-tested |
| Debian 12 | 0.8.0 | meets the minimum (not live-tested here) |
| Ubuntu 22.04 | 0.6.1 | **unsupported**: launcher fails closed; CI asserts exactly that |

On Ubuntu 24.04+ unprivileged user namespaces are restricted by AppArmor
(`kernel.apparmor_restrict_unprivileged_userns=1`). Depending on the kernel, an unprivileged
`bwrap` then fails with `loopback: Failed RTM_NEWADDR: Operation not permitted`. Operators must
either grant `/usr/bin/bwrap` a userns profile or set the sysctl to 0; the CI runner does the latter.
Neither changes the sandbox flags.

## Bubblewrap user namespace requirement

`--unshare-all` only *tries* to create a user namespace (`--unshare-user-try`),
and bwrap refuses `--disable-userns` without a hard `--unshare-user`
(observed with bubblewrap 0.11.1). The launcher therefore passes
`--unshare-user` explicitly. Before this, every live launch failed closed
with exit 40, so the runtime test only ever reported SKIP.
