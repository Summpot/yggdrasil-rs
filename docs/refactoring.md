# Refactoring ledger

## Finding a rule

Run `cargo test --locked -p <package>` for one package. Commands below
continue after `cargo test --locked` and can run without a TUN device.

| Change | Start here | Focused checks |
| --- | --- | --- |
| Key material and persisted config | `yggdrasil-types/src/keys.rs`, `yggdrasil-config/src/{config,key_file,defaults}.rs` | `-p yggdrasil-types -p yggdrasil-config`, `-p yggdrasil --test cli_config` |
| Address derivation and installed route | `yggdrasil-address`, `yggdrasil-tun/src/tun.rs` | `-p yggdrasil-address -p yggdrasil-tun` |
| Versions, peering digest and packet bytes | `yggdrasil-wire/src/{peering,packet,framing}.rs` | `-p yggdrasil-wire`, `-p yggdrasil-link --lib handshake` |
| Peer options, admission and lifetime | `yggdrasil-link/src/links/`, `yggdrasil-link/src/peer_handler.rs` | `-p yggdrasil-link --test uri_contract --test admission --test listeners --test retry` |
| Discovery | `yggdrasil-multicast/src/multicast/`, `src/daemon/discovery.rs` | `-p yggdrasil-multicast`, `-p yggdrasil --bin yggdrasil discovery` |
| Secret derivation and session promotion | `yggdrasil-crypto`, `yggdrasil-session/src/{manager,info}.rs` | `-p yggdrasil-crypto -p yggdrasil-session` |
| Routing and delivery | `yggdrasil-routing/src/router/` for decisions, `src/routing/` for live queues | `-p yggdrasil-routing`, `-p yggdrasil --bin yggdrasil routing` |
| Local and remote admin queries | `src/admin_server/`, `src/admin/responses.rs`, `src/nodeinfo.rs` | `-p yggdrasil --lib`, `-p yggdrasil --test admin_contract --test cli_admin` |
| Startup and services | `src/daemon.rs`, `src/daemon/`, `src/service.rs` | `-p yggdrasil --bin yggdrasil daemon`, `-p yggdrasil --bin yggdrasil service` |

Package paths start in `crates/`. Check the full workspace for changes to
public types or shared rules. Build targets live in `.github/workflows/_targets.yml`.
Run `actionlint` for workflow edits. Image bootstrap lives in `docker/entrypoint.sh`
and its two-container check in `docker/integration.py`.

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

## Scope after the refactor

At `4c44aad` the same eleven packages still form an acyclic graph.
Regular dependency declarations across package and target tables fell
from 131 to 108, development declarations rose from one to three and
the lockfile went from 380 to 371 packages. Internal edges fell from
30 to 26. The following list includes development dependencies.

| Package | Local dependencies |
| --- | --- |
| types | None |
| address, config, crypto, wire | types |
| tun | address |
| multicast | types, wire |
| link | address, multicast, types, wire |
| routing | address, types, wire |
| session | crypto, types, wire |
| root | All local packages except crypto |

The main entry point went from 1,278 to 133 lines, the links manager
file from 2,413 to 257 and the admin server file from 1,469 to 290.
Those file counts include moved tests. Across `src`, `crates` and `tests`,
a separate estimate counts 17,447 → 16,042 non-test Rust lines across
61 → 113 implementation files. Test lines rose from 2,216 to 9,242.
This counts blanks and comments and classifies test files and trailing
`cfg(test)` modules as tests. The figure measures code volume only.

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
- [x] Retire aliases with the listener, release multicast sockets and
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
- [x] Reject a non-empty allowlist that contains no valid key before binding.
  Keep config round trips, mixed lists and the existing application to
  inbound and outbound links. Limiting it to inbound links as implied by
  the help text needs an explicit policy decision.
- [x] Bind the port, sender and last signature request to one registration.
  A stale disconnect previously removed the new port. Control messages
  now await channel capacity without holding a lock or calling Tokio's
  blocking sender. Forwarding and path probes stay best effort. Tests
  exercise backpressure, replacement during dispatch and closed streams.
- [x] Split session delivery from route discovery and avoid copying encrypted
  packets into temporary buffers. Check first-packet delivery, replay,
  signed path acceptance, loop prevention and bloom filtering without TUN.
- [x] Check the declared minimum toolchain in CI. The original locked
  service-manager → which → home chain selected 0.5.12 requiring Rust
  1.88. With only home adjusted to 0.5.11, Rust 1.85.1 checked all workspace
  targets and features on Windows.
- [x] Publish admin state after binding. Stop closes keepalive sessions and
  waits for the listener. Test failed bind, immediate restart and last drop.
- [x] Keep daemon wiring separate from CLI, discovery, admin, peers and TUN.
  Direct signal waiting avoids a lost wakeup. Cancel background reads before
  device teardown. Weak session callbacks and scoped tasks release the core.
  Real TCP loopback with a group password, nodeinfo, remote debug queries
  and disconnect passed 25 consecutive times per OS. Rerun with
  `cargo test --locked -p yggdrasil --bin yggdrasil loopback_peers_exchange`.
- [x] Share address and subnet derivation with TUN route prefixes. A temporary
  release harness compared 65,792 IPv6 and subnet results, text forms and
  recovered partial keys against the original. All matched. The all-zero
  input no longer overflows in debug builds.
- [x] Keep the installed route with the active TUN device, cancel retired
  I/O and let the TUN adapter own the session MTU. Share IPv6 header checks
  on ingress. Keep the existing default and narrowing rules. Repeat the
  encrypted TCP loopback with IPv6 delivery 25 times per OS. This tests
  the daemon queues without creating an interface or changing host routes.
- [x] Verify the bundled Wintun bytes while holding a read handle and load
  by absolute path. Leave unexpected files intact. Both filename slots
  occupied by different contents now prevent TUN startup. Test extraction
  and retry in temporary directories without loading the driver.
- [x] Keep the port index in sync on disconnect and reassignment, including
  512 operations against a single-table model. Remove unused ancestry,
  cache and counter state. Only authenticated responses affect latency.
- [x] Check signatures and publish accepted tree changes in one place.
  Re-rooting previously failed to notify existing peers in two tests.
  Group the challenge, response and pending announcements by peer. New
  peers get a snapshot. Other peers get only changed entries, excluding
  the latest relay and the subject.
- [x] Share the cycle-checked ancestry walk. Preserve incomplete ancestry
  for diagnostics, strict forwarding progress, same-peer link priority,
  incumbent stability and the grace tick after losing a parent. Temporary
  Rust differential tests against `6d03d9d` agreed on 65,536 lookups in
  2,048 graphs and on 8,192 parent selections. Permanent tests cover real
  signed transitions, costs, priority, stale information and loops.
- [x] Bind each top-level message to its wire tag. Check all 256 byte
  values, exact signed bytes and truncation. Keep raw payloads for
  keepalive and bloom messages. Tree, path and traffic codecs now live
  under `yggdrasil-wire/src/packet/` with unchanged public import paths.
- [x] Let the router prepare a lookup and claim the first buffered packet
  once. Both cached and live notifications sign Unix seconds and coordinates.
  Preserve valid unsolicited notifications and the plain lookup API.
- [x] Replace all-pairs bloom merging with two passes over tree members.
  Compare against per-recipient unions for 96 rounds. Preserve delayed
  bit removal and the 3,600-round refresh. Reject trailing data at ingress.
  Compared 65,536 inputs with bits-and-blooms v3.7.0 in Go before and
  after simplifying Murmur3. Keep 18 vectors in the Rust suite.
- [x] Avoid allocating a set on every IPv6 destination lookup. Exercise
  collisions, peer retirement and partial-key fallback.
- [x] Derive 8 artifact names, 8 archives and 6 native test targets from
  the build list. All consumed fields match the old matrices. Remove
  stale Steam exclusions. Fail on missing binaries or failed tests.
- [x] Restrict new default Unix service configs at creation. An install
  simulation with umask 022 exposed mode 0644 before. With 022 and 000
  the new mode is 0600. Do not chmod existing files. With --username the
  installer may differ from the service account. Keep the current umask
  and ACL policy pending an ownership decision. Provision a private file
  readable by the intended account before installing in that case.
- [x] Generate a container identity only at startup. Use a complete file
  and an exclusive link. Eight concurrent starts shared one identity.
  Test this run's artifact before publishing debug tags. Both the prior
  container test package and its test target were absent.
- [x] Validate tags before file or shell use. Archive Unix executables
  with mode 0755. Share image packaging and assemble the current digests
  without changing job identities or permissions. Ran actionlint, local
  matrix and archive checks and simulated three release tag variants.
- [x] Tie delayed transport setup to both startup and listener identity.
  Keep concurrent control queues independent within a batch. Each stream
  retains its order. A blocked required send still delays batch completion.
- [x] Retain active session identity across lock waits. A busy session
  used to block writes to unrelated peers. Both concurrency tests passed
  100 times per OS. Verify zero sequences, unsigned key rollover, replay
  and simultaneous acknowledgments. Install advertised keys before
  deriving secrets. For 60 buffered promotions on Windows in a debug
  build, median time fell from 80.915 to 39.398 ms over 27 samples each.
- [x] Discard idle pending messages in the daemon maintenance loop. Renew
  a stalled handshake on the first write after SESSION_TIMEOUT. A real
  dropped-Ack simulation failed after 61 seconds before the change and
  delivered the latest message afterwards, including writes every 5 s.
  Explicit library cleanup still uses creation time. Do not automatically
  remove established sessions without a plan to retain anti-replay state.
- [x] Separate annotated HJSON from parsing. Keep the generated sample
  byte-compatible apart from random keys. Escape credentials, string
  values and interface names. Continue to omit PrivateKeyPath and
  LogLookups in this sample only. Redact credential and plaintext fields
  in configuration and session diagnostics.
- [x] Verify multicast identity during peering. The mismatch test failed
  before the fix and passed 30 times per OS after it. Keep the advertised
  IPv6 scope and the original admin URI. Bound background connection
  setup by the default 30 s link timeout. Four stalled accepts and six
  outbound attempts were still open after 36 s before. All ten closed
  at about 30 s and the six configured peers retried at about 32 s.
  Directly managed library streams keep their own deadlines.
- [x] Omit credentials from link, multicast and admin Debug formatting.
  Keep the wire URI, authentication bytes and request echo. For Linux
  and Android, use the same device binding checks for SOCKS and QUIC.
  A missing device previously contacted a proxy and connected over QUIC
  on Linux. Reject names the kernel would truncate or treat as an unbind.
  Windows and other platforms retain the existing no-op for this option.
- [x] Separate proxy negotiation, destination encoding and response parsing.
  Check method rejection, authentication failure and coalesced tunnel data.
  All ten direct transport / password combinations passed on a private
  Linux eth0. With a proxy on lo, 24 combinations returned 288/288 echoes.
  Use `--interface-peer` for private eth0 in the Linux mesh check.
- [x] Coalesce repeated multicast dials by key and scoped socket address.
  A stalled TLS connection previously allowed duplicate attempts.
  The retry and independent-address regression passed 40 times per OS.
  Both live multicast checks passed on Linux. Distinct advertisements
  remain unbounded. A general resource limit requires a policy decision.
- [x] Replay buffered WebSocket bytes after an HTTP upgrade. Bound the
  upgrade header, preserve the first frame and cover fragmented input.
  An in-memory 4,130-byte input went from 4,130 reads to four. The public
  stream kept its previous auto traits after a rustdoc API comparison.
- [x] Select the existing ring provider for standalone links as well as the
  manager. Share TLS and QUIC setup while keeping key logging off for QUIC.
  Validate the explicit peering key before verifying a signature. Keep
  extension handling and derive fixed TLV lengths from their actual fields.
- [x] Read live multicast state for admin requests. The private Linux
  interface checks exposed stale results across hotplug. Repeated stop,
  interface removal and restart now retire only listeners created by
  that factory, even if another listener uses the interface name.
- [x] Release stream sockets on either registry removal or task exit.
  Binding the same port now works even with the original runtime parked.
  QUIC connections still share an endpoint. Do not close them on retirement.
  Probe Unix stream sockets without blocking before removing stale paths.
  In isolated Linux processes, four duplicate admin starts left the first
  identity reachable. Six pairs of concurrent starts admitted one owner per
  pair. Both a killed and a cleanly stopped daemon could be replaced.
- [ ] Review remaining lint diagnostics and high-risk runtime changes.
- [ ] Recheck workspace, CLI, platform-specific coverage and public API.

## Two independent changes

These are historical edits and a static review of the current change paths.
The tests below measure fault detection. They do not measure future edit time.

- RTT tracking in `2e117f9` touched eight files. The live path updated a
  metric in `main.rs` using the remote port. Today the link protocol times
  the reply, `peer_handler.rs` records it on that stream and `metrics.rs`
  stores microseconds. The daemon no longer looks up a connection to write
  this sample. The router still validates the challenge and smooths its own
  latency in `router/control.rs` and `peer.rs`. Changing the admin units or
  field names also involves `links/snapshot.rs`, `admin_server/peers.rs`,
  the peer response schema and CLI, subject to compatibility review.
- TUN routes in `6e7ba60` touched seven files, including manifests and the
  lockfile. Its `main.rs` edits were log settings unrelated to adding a
  route. At the baseline, device and route state could change separately.
  The adapter in `yggdrasil-tun/src/tun.rs` now publishes the owned route
  with the device. The address crate owns the network prefix. Changing
  route ownership leaves peer handling and daemon assembly alone.

Neither of these local rules requires a shared source edit. New dependencies
can still contend on `Cargo.toml` and `Cargo.lock`. New configuration fields
touch the config schema and the appropriate consumer. Cross-component startup
order still belongs to `src/daemon.rs`.

The Debian experiment used a temporary archive of `299b256` and a separate
build directory. Each step ran the following checks offline with one test thread.

```sh
cargo test --locked -p yggdrasil-link --test admission --test duplex --no-fail-fast
cargo test --locked -p yggdrasil-tun --lib
cargo test --locked -p yggdrasil-routing --lib
```

| Injected fault | Link | TUN | Routing |
| --- | --- | --- | --- |
| None, both before and after | 14/14 | 4/4 | 26/26 |
| Store zero for the live RTT | 13/14 | 4/4 | 26/26 |
| Claim an already installed route | 14/14 | 3/4 | 26/26 |

Only the stream measurement and route ownership tests failed for their
respective faults. These unit and duplex tests require no host route changes.
Use the isolated mesh check below for real route creation and teardown.

## Routing checkpoint

At `3425c4c` the locked workspace passed 268 tests on Windows and 270
on Debian. No tests were ignored. The table shows local release-mode
medians in milliseconds per 2,000 calls on Windows x64. The temporary
harness used 64 deterministic peer keys and three alternating runs with
seven samples per build. These isolate specific operations. They do not
measure network throughput.

| Operation | Prior revision | Before | At `3425c4c` |
| --- | --- | ---: | ---: |
| Maintenance with separate roots | `10d1cac` | 20.874 | 2.375 |
| Lookup via a direct child | `10d1cac` | 27.025 | 9.756 |
| Collect after draining 4,096 announcements | `e882f8e` | 130.549 | 0.073 |
| Refresh filters with all peers on the tree | `da013a6` | 440.707 | 17.112 |
| Known IPv6 destination | `ade8bef` | 4.344 | 0.802 |
| Unknown node address | `ade8bef` | 11.640 | 3.086 |

## Linux integration checkpoint

At `dae37a7`, a Debian user namespace ran two real daemons with separate
network namespaces, virtual Ethernet and TUN devices. The temporary matrix
covered TCP, TLS, WS, WSS, QUIC, Unix and multicast with and without a group
password. Each connected pair exchanged nodeinfo and 12 IPv6 echoes in two
directions, up to MTU 1500. All 624 echoes returned.

| Listener / dialer | Data checks | Also stopped within limits |
| --- | ---: | ---: |
| Original / original | 12/14 | 3/14 |
| Original / current | 14/14 | 14/14 |
| Current / original | 12/14 | 10/14 |
| Current / current | 14/14 | 14/14 |

The original dialer failed on WS and WSS with a password and no explicit
path. Adding a slash worked in all four reruns. The stop limits were 6 s
per process and 10 s for its peer to observe a disconnect. With an old
QUIC dialer, two longer reruns took about 62 s to detect the disconnect
on both listener versions. The configured idle timeout is 60 s.

Rerun with `python3 tests/linux_mesh.py --transport tcp` after
`cargo build --locked` on Linux. All 14 current combinations passed with
this script. Use `--dialer <binary>` to compare builds. No host route,
external peer or privileged service is needed.

Additional local integration runs used temporary fixtures in the same
isolation. At `3be0c5c` three Rust nodes covered six key orders on five
transports. The relay had no end-to-end session and all 480 echoes returned.
The paired Rust and vendored Go TCP runs passed 144/144 echoes after waiting
for address readiness. Six 67-second idle tests all recovered. Two original
Rust processes needed forced shutdown. Go removed its idle session and
both Rust builds retained theirs. With scoped proxy exclusions, no-password
interoperability included TLS, WS, QUIC, Unix, multicast and a Rust WSS
listener. Go does not offer a WSS listener. At `55113f1` 32 SOCKS and
TLS through SOCKS fixture combinations passed 384/384 echoes, including eight
mixed with the original binary. The proxy only forwarded to the test peer.

## Compatibility decisions

The vendored Go code uses keyed BLAKE2b for non-empty peering passwords.
Existing Rust peers use BLAKE2b-512 over password followed by public key.
Keep Rust bytes stable pending a negotiated compatibility plan.

All four Rust/Go TCP attempts with a non-empty peering password were
rejected, including the original Rust binary in both roles. This is
separate from end-to-end GroupPassword.

The original Rust and Go network listeners do not enforce a URI key pin.
Unix listeners in Rust do. A network listener policy change needs review.
For outbound connections the configured or discovered keys are checked.
The Rust admin client sends `name` and reads one JSON line. Go uses
`request` and may pretty-print the response. Keep the existing Rust
contract and avoid automatically replaying mutations.

Preserve the observed double `/64/64` suffix, distinct CLI precedence rules,
permissive legacy PEM reader and existing peer admission policy. Changing these
requires a compatibility decision.

The transport verifier for self-signed peers accepts certificates and TLS
handshake signatures without checking them. This is existing policy on both
stream TLS and QUIC. Peer authentication happens separately and does not
check that the TLS certificate belongs to the peer key. Changing this needs
a compatible identity binding and interoperability tests. Stream TLS still
honors an explicit `SSLKEYLOGFILE`. QUIC does not enable key logging.

Admin responses can echo credentials and status queries can still
include a peer URI. Keep these wire responses compatible and restrict
access to the admin endpoint. Diagnostic redaction does not change them.

Network interface enumeration still runs on multicast reception. Changing
its cadence affects when an interface loses eligibility. Keep the current
refresh behavior until the allowed delay is defined.

The old Dockerfile and release instructions used `gen-conf`, which exits 2.
Generating a key during image build would reuse it across containers.
The entrypoint and health command passed with real binaries and BusyBox in
isolated filesystems. The Docker engine, image build, hosted CI and registry
have not run locally.

The release job has read-only contents permission. Confirm permission to
edit releases and the tag policy for build metadata before changing either.
Local tests cover archive names and dry runs only.
