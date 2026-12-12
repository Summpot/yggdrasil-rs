# Refactoring ledger

## Starting point

At `43125611` the workspace contains the daemon/library and ten local crates.
The Go trees under `thirdparty/` are reference implementations. The DLLs in
`lib/` are platform inputs. Keep both groups unchanged.

| Path | Authority and callers at baseline |
| --- | --- |
| Identity | `types` owns key bytes and signatures. `crypto` converts keys and encrypts. `address` derives node addresses and routed subnets. |
| Startup | Modern CLI, compat and service arguments feed `config` and `Core`. The binary wires admin, links, multicast, TUN and shutdown. |
| Peer | Config, multicast and admin feed `link::Links`. URI options, transport setup, authenticated adoption, retry state and metrics share one file. The link implements the multicast listener factory. |
| Data | TUN → IPv6 and MTU handling → session → path lookup/forwarding → link → wire. The reverse path delivers decrypted local payloads to TUN or session proto. Transit traffic stays encrypted. |
| Control | Link events drive the binary's routing runtime. The routing crate owns tree, peer, path and bloom decisions. The binary tracks channels and ports separately. |
| Introspection | Admin CLI → client → TCP or Unix JSON lines → server → core/router/links. Remote queries travel through nodeinfo callbacks and encrypted sessions. |

Recent examples include TUN routes (`6e7ba60`), RTT (`2e117f9`) and Go
compatibility (`4312561`). All edited `main.rs`. RTT and compatibility also
edited `links.rs`, `routing.rs` and `admin_server.rs`. Cargo metadata shows an
acyclic package graph. Runtime callbacks and state ownership need separate review.

## Verification

Use Rust 1.100.1 and the checked-in lockfile for comparisons.

- `cargo test --workspace --locked --all-features --no-fail-fast -- --test-threads=1`
  passed 104 tests on Windows x64 and 105 on Debian x64 under WSL, including a
  Unix link. No tests were ignored. No live TUN, service or container was required.
- `cargo clippy --workspace --locked --all-targets --all-features --message-format short`
  exited successfully with 53 source diagnostics on Windows. Cargo also reported
  unused manifest entries. `cargo fmt --all -- --check` failed in 17 files.
- Check a batch with `cargo test --locked -p <package>`, inspect consumers and
  `git diff --check`, then repeat workspace checks across boundaries.
  Compare public exports, aliases and serialized fields even when no internal
  caller exists. Keep tests for both accepted and rejected inputs.

## Queue and decisions

- [x] Inventory dependencies, baseline CLI and public API, pin config CLI outputs.
- [x] Redact credentials and traffic keys. A trace capture failed before redaction
  and passed afterwards with a two-manager encrypted round trip.
- [x] Declare the OS randomness feature at its use in types. Standalone Linux
  checks previously failed in address, config, multicast, tun, types and wire.
  CI checks each crate with its own default features.
- [x] Centralize the Ed25519 seed layout and PEM handling. With the original
  executable, 133 PEM comparisons matched. Reversed delimiters previously
  panicked and now yield a configuration error. Use the existing locked
  zeroize and subtle primitives for key cleanup and comparison.
- [x] Keep direct SalsaBox and precomputed NaCl paths distinct. Both work
  together for generated keypairs. The existing raw-byte vector yields
  different ciphertext, now pinned for each path.
- [x] Share generated platform defaults while preserving missing-field
  defaults for existing files. Retire listeners before rebinding. Tie
  discovery status and refresh to task lifetime. Tests cover simulated
  address changes, failed starts and rapid restarts with no matching NIC.
- [x] Keep one partial frame alive across outgoing writes and keepalives.
  Both fragment tests failed before the fix and pass on Windows and Linux.
- [x] Share live signature replies and the reserved-port rule in wire.
  The unused public Router method signs local key first. The live handler
  signs requester first. Preserve both pending an external API decision.
- [x] Give the wire crate ownership of varints, packet tags and peering
  digests. Pin existing signed and encrypted bytes, truncation and tamper
  handling. Keep the public session enum and link version imports.
- [x] Serialize session promotion and pending traffic per peer. One transition
  advances keys. Explicit wrapping preserves release nonce rollover in debug.
- [x] Trim unused dependency declarations and scope Tokio features. Recheck
  crate isolation independently of workspace feature unification.
- [x] Make pending remote replies cancellable. A single waiter per peer and
  query kind reflects the protocol's lack of request IDs. A late reply to a
  replaced request remains indistinguishable from a reply to the new one.
- [x] Separate admin transport, dispatch and response contracts. Preserve
  pre-registration reserved commands, handler overrides, Go field names,
  client defaults and peer error field omission. Cap input during reads.
- [x] Share filesystem socket binding. Reject a regular file or symlink at
  an endpoint that was previously unlinked. Still use a trusted parent
  directory. The metadata check and unlink are separate operations.
- [x] Isolate admin CLI and service installation inputs. Test emitted service
  arguments through Clap and protect existing config files during creation.
- [x] Share config output while keeping legacy input and action precedence.
  The Windows executables matched on 42 help/error probes and 70 config
  probes, masking generated random keys only. Run CLI tests with
  `cargo test --locked -p yggdrasil --test cli_admin --test cli_config`.
- [x] Separate URI parsing, source binding, dialing, listeners and admission.
  Standalone stream adapters still use two-byte lengths. The live peer
  protocol uses varints. Oversized frames and backoff values return errors.
  Source binding now works on a single-thread runtime.
- [x] Retire aliases with the listener, await multicast socket closure and
  cancel incomplete handshakes. Reject stale registration after a restart
  and concurrent duplicate URIs. On Linux the four listener regression
  tests passed 30 consecutive runs. Both platforms tested all transports.
- [x] Validate URL key pins independently for externally supplied streams.
  Keep opaque stream labels and per-transport priority and SNI behavior.
  Exclude every decoded peering password option from WebSocket HTTP
  requests. Preserve proxy path and other query bytes. A local capture
  previously contained the password. The original admin URI is unchanged.
- [x] Wait for both peer events before testing rates. Repeating the Linux
  baseline test reproduced 28 failures in a 160-run series. The revised
  test passed 100 consecutive attempts.
- [x] Measure RTT on the local stream before sending the router event.
  Preserve the public key-only fallback for the manual update hook.
  A failed keepalive now follows the same disconnect path as other writes.
- [x] Tie retry tasks to the configured URI and source. Stop cancels open
  streams and pending dials. Temporary disconnect still permits reconnects.
  A successful admin removal cancels retries for the exact original URI.
  Defer changing the existing error for a down peer or introducing distinct
  removal by interface. Both change how callers identify a peer.
- [ ] Isolate routing, discovery and TUN changes from daemon orchestration.
- [ ] Remove verified dead edges and recheck workspace, CLI, packaging and API.

The vendored Go code uses keyed BLAKE2b for non-empty peering passwords.
Existing Rust peers use BLAKE2b-512 over password followed by public key.
Keep Rust bytes stable pending a negotiated compatibility plan.

Preserve the observed double `/64/64` suffix, distinct CLI precedence rules,
permissive legacy PEM reader and existing peer admission policy. Changing these
requires a compatibility decision. The Dockerfile and release instructions invoke
`gen-conf` (the binary accepts `generate-config` and `genconf`). CI names absent
Steam packages and a missing `yggdrasil-core` container target. Track packaging
separately from local Rust test results.
