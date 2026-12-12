# Verification and batch history

These results cover `43125611` through `22d2302`. See the
[guide](refactoring.md) for rule owners and outstanding decisions.
The [starting point](#starting-point), [baseline](#baseline-verification),
[fault checks](#independent-fault-checks), [mesh runs](#linux-network-checks)
and [completed batches](#completed-batches) give the context for the
latest results. Use `git log --reverse --oneline 43125611..22d2302` for
the individual commits.

## Latest verification

At `22d2302`, the locked suites used the same configuration as the
[baseline](#baseline-verification). Each native workspace run covered
51 targets with zero ignored tests. All 104 Windows and 105 Debian
baseline test functions ran, including 14 whose module paths changed.
Comparing the Debian test functions found 85 bodies identical after
ignoring whitespace. Review of the remaining 20 included the two SOCKS
checks that now share assertions. No new test skips or lint allowances
were added.

| Revision | Environment | Toolchain | Executed tests |
| --- | --- | --- | --- |
| `22d2302` | Windows x64 | 1.100.1 | 322 each, serial and default parallel |
| `22d2302` | Debian x64 under WSL | 1.100.1 | 330 each, serial and default parallel |
| `22d2302` | Windows x64 and Debian x64 | 1.85.1 | 322 and 330 serial |
| `22d2302` | Linux arm64 GNU under QEMU | 1.100.1 | 68 root and 254 crate tests, excluding the separate CLI runs |
| `cff83b6` | Linux x64 musl on Debian | 1.100.1 | 329 serial |
| `cff83b6` | Linux arm64 GNU and musl under QEMU | 1.100.1 | 329 each, including eight CLI tests |

At `37fe070` all ten subcrates checked independently on Debian. Focused
link, TUN and routing checks passed 14, 4 and 26 tests. At `cff83b6` we
ran the 18 commands in the [guide table](refactoring.md#finding-a-rule)
individually there. The Linux route change brought the standalone TUN
tests to five on Debian. Seven passed on Windows. The new ownership
test also passed on arm64 GNU. The real [route checks](#linux-network-checks)
ran on Debian x64.

All eight CI targets passed `cargo check` with all features and targets
at `cff83b6`. The macOS x64 and arm64 checks used Darwin headers from
Zig. Windows arm64 used Clang and local SDK headers. These are
cross-checks without native execution or linking. The Linux GNU and musl
binaries were linked. Both musl binaries had no dynamic dependencies in
`readelf`. No Wintun driver was loaded and no system service was installed.

The two commits after `cff83b6` changed the Linux test harness and route
teardown. At `22d2302` checks completed on Windows and Debian x64 and
for macOS arm64. Clippy reported one existing warning on both native
platforms for the 11-argument public `Links::adopt_stream`. Keep that
signature for existing callers. Formatting, cargo-machete, actionlint
and the whitespace check passed. The interrupted musl and fault injection
reruns at `22d2302` are excluded.

At `37fe070` Windows and Debian documentation builds passed with rustdoc
warnings treated as errors. The 245 CLI and PEM comparisons on Windows
at `37fe070` and on Debian at `cff83b6` matched the baseline, masking
generated random keys only.
Reversed PEM markers and an entirely invalid allowlist were tested
separately. See [completed batches](#completed-batches) for both changes.

The Windows rustdoc JSON comparison at `37fe070` covered all eleven
packages. Of 2,201 entries, none were removed. There were 67 additions
including re-exports and trait implementations. The raw comparison
flagged four differences. An unchanged external program compiled and
ran against `43125611` and `22d2302` on Debian. It checked the two
re-exported u16 version constants, session tag conversions for all 256
bytes and independent input lifetimes for `chop_slice`. It also checked
public adapter traits, spawnable QUIC constructors, Unix frame reads and
the thread-safety bounds of `TunAdapter` and its start and stop futures.
This sample cannot prove SemVer compatibility, inspect all attributes
or cover unknown consumers.

### CLI test diagnosis

One earlier Debian run and two ARM GNU runs under QEMU and PRoot
reached the ten-second limit. The original Debian harness then passed
175 repetitions across two runs. On ARM, a traced reproduction showed
`execve` returning `EFAULT` before the CLI started. The child exited with
127. The mock server kept waiting for a connection. This accounts for
the traced failure. The cause of the earlier Debian timeout is unknown.

At `cff83b6` the responder reports an exit before the reply immediately.
The ten-second limit and all protocol and output assertions remain.
An intentionally invalid subcommand used to fail after 10.15 seconds
with a timeout. It now reported status 2 and the parse error in 0.09
seconds. The revised Debian harness passed another 40 repetitions.

PRoot still failed to launch a child in four of eight ARM GNU repeats.
For the `cff83b6` ARM runs we used QEMU directly for both the test process
and the real CLI. A launcher at the expected binary path inside a private
mount namespace invoked QEMU on a hard link to the unmodified executable.
SHA-256 checks matched before and after. The launcher performs no retries.
An interrupted WSL session was discarded and its checks rerun.

## Independent fault checks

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
Use the isolated Linux mesh check for real route creation and teardown.

A second Debian experiment used separate Git archives of `43125611`
and `37fe070`. It ran the full locked workspace serially before the edits,
after each single fault and again after restoring the original source.
For the RTT trial, only the sample recorded for the live link changed.
The route trial claimed ownership on `AlreadyExists`. Neither trial ran
a daemon with access to host routes.

| Full workspace | Unmodified | Zero live RTT | Claim existing route | Restored |
| --- | ---: | ---: | ---: | ---: |
| `43125611` | 105/105 | 105/105 | 105/105 | 105/105 |
| `37fe070` | 329/329 | 328/329 | 328/329 | 329/329 |

The older suite missed both injected faults. At `37fe070` only
`the_stream_records_its_own_round_trip_before_notifying_routing` and
`only_a_route_added_by_this_device_is_owned` caught their respective
faults. After restoration, SHA-256 checks against the archives matched
all 75 original and 164 refactored input files.

## Linux network checks

The Linux check supports a direct pair or a third node as of `b86099a`.
Run these inside an unprivileged Linux account with the prerequisites in
`tests/linux_mesh.py` after `cargo build --locked`.

```sh
python3 tests/linux_mesh.py --transport tcp
python3 tests/linux_mesh.py --transport quic --relay
python3 tests/linux_mesh.py --transport multicast --relay --no-password
python3 tests/linux_mesh.py --transport wss --interface-peer
python3 tests/linux_tun_routes.py
```

The route check keeps a persistent TUN open in its own namespace so
kernel device removal cannot mask incorrect cleanup. Before `22d2302`
the daemon removed the route from table 101 and left its own route in
the main table. A second experiment showed that both the original binary
and the previous refactor removed replacements on another interface or
with a different protocol. The revised Linux teardown leaves those
replacements and a new gateway intact. It removes its own unchanged
route even with other matching prefixes in the main and secondary tables.

Separate runs with a pre-existing route of metric 256 preserved that
route but left TUN disabled on both builds, even on the same interface.
The unit test injecting `AlreadyExists` checks the ownership decision
when that specific error is available. The actual Linux dependency
wraps the duplicate in `ErrorKind::Other`. A route of metric 399 coexisted
and survived shutdown.

The single-packet check now uses iputils' reply timeout. With a three-second
deadline and a requested count of one, an unreachable peer triggered three
transmissions. The reply timeout sent one request. In the `22d2302` direct and
relayed matrix, an instrumented ping command confirmed exactly one sent
and received packet for each of 192 invocations. The 48 combinations cover
all seven transports with both password settings and ten interface-bound
network cases in each topology. Use `--relay` to insert a third process.
The endpoints must have a session with each other and no direct link.
The forwarding node must have no session, and retiring one link must
leave the other link connected. Multicast also checks interface removal.

At `cff83b6`, 14 additional relayed cases passed. Seven used an emulated
arm64 musl relay between x64 musl endpoints. The other seven put an
x64 musl relay between emulated arm64 GNU endpoints.

At `37fe070` all 13 combinations with the vendored Go daemon and no
peering password passed 156/156 echoes, 26 nodeinfo queries and shutdown.
In one run after a Go QUIC dialer exited, its Rust listener took 61.67 s to
remove it. Separate mixed-version probes allowed up to 80 s to observe
QUIC retirement. The regular mesh checks still use their original limits.

The 24 proxy combinations at `4c44aad` returned 288/288 echoes.
At `37fe070`, mixed pairs with the original Rust binary in each role
and explicit WebSocket paths returned 336/336 echoes and 56 nodeinfo
responses. Of 28 pairs, 26 shut down cleanly. The original WS and Unix
listeners each needed a forced stop after six seconds in a password run.
Two original QUIC dialers took about 62 seconds to disappear from peer
status.

A separate three-node stress run varied six key orders over five transports.
All 30 runs reached the requested reply counts and shut down. One QUIC
run needed an extra request, for 480 replies to 481 requests overall.
Twelve repeats of that topology per revision returned 192/192 replies on
each version. All 12 current runs shut down cleanly. The original needed a
forced stop in each. With a deliberate 500 ms receiver pause, three runs on
each build returned 48/51 replies starting at sequence two. Both versions
keep only the last pending message per peer while authenticating. This
reproduces a similar loss without proving the cause of the first one.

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

## Baseline verification

Use Rust 1.100.1 and the checked-in lockfile for comparisons.

- `cargo test --workspace --locked --all-features --no-fail-fast -- --test-threads=1`
  passed 104 tests on Windows x64 and 105 on Debian x64 under WSL, including a
  Unix link. No tests were ignored. No live TUN, service or container was required.
- `cargo clippy --workspace --locked --all-targets --all-features --message-format short`
  exited successfully with 53 source diagnostics on Windows. Cargo also reported
  unused manifest entries. `cargo fmt --all -- --check` failed in 17 files.
- Check a batch with `cargo test --locked -p <package>` and `git diff --check`.
  Inspect affected consumers and exercise their relevant contracts.
  Compare public exports, aliases and serialized fields even when no internal
  caller exists. Keep tests for both accepted and rejected inputs.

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
covered TCP, TLS, WS, WSS, QUIC, Unix and multicast with and without a peering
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

## Completed batches

<details>
<summary>Show the task history and evidence for earlier changes</summary>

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
- [x] Separate reads and writes on the public TCP, TLS, Unix and WebSocket
  adapters. With a pending receive, the baseline and the earlier refactor
  blocked send and close. The same external Unix client now does both and
  sees `Closed` on the read. Tests also cover a queued read and closing
  after writing one byte of a length prefix.
- [x] Keep partial two-byte frames with the reader. In an external Unix
  client, cancelling after any of the first four bytes made the next read
  treat payload as a length. All five cuts including zero now resume
  correctly. A real QUIC stream reproduced the same fault. Preserve stream
  EOF and reset errors. QUIC shares opening and accepting with the manager
  while retaining its own connection lifetime and error reporting.
- [x] Limit Linux route teardown to a matching device, table, protocol
  and on-link route. Check replacements in isolated networks with a
  persistent device, including a gateway change.
- [x] Report child exit before an admin reply with status and stderr.
  Keep the elapsed time bound, child cleanup and all response assertions.
- [x] Review critical runtime changes, the public API and the remaining
  Clippy diagnostic. Rerun the CLI, workspace, target and mesh checks.
- [x] Add an optional three-node Linux relay check and verify packet counts.
  Keep the one-message pending session behavior pending a buffering policy.

</details>
