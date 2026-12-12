# Refactoring guide

Changes from `43125611` through `22d2302` cover the daemon and ten local
crates. Start with [rule owners](#finding-a-rule) or
[two independent changes](#two-independent-changes). The
[decisions](#decisions-and-remaining-risks) describe behavior retained for
compatibility and changes that need review. See the
[verification record](refactoring-evidence.md) for the baseline, platform
matrix, network checks, measurements and batch history.

## Finding a rule

Package paths start in `crates/`. Run `cargo test --locked -p <package>`
for one package. Prefix each check below with `cargo test --locked`.
These checks run without a TUN device.

| Change | Start here | Focused checks |
| --- | --- | --- |
| Key material and persisted config | `yggdrasil-types/src/keys.rs`, `yggdrasil-config/src/{config,key_file,defaults,peers}.rs` | `-p yggdrasil-types -p yggdrasil-config`, `-p yggdrasil --test cli_config` |
| Address derivation and installed route | `yggdrasil-address`, `yggdrasil-tun/src/tun.rs`, `yggdrasil-tun/src/tun/linux.rs` | `-p yggdrasil-address -p yggdrasil-tun` |
| Versions, peering digest and packet bytes | `yggdrasil-wire/src/{peering,packet,framing}.rs` | `-p yggdrasil-wire`, `-p yggdrasil-link --lib handshake` |
| CLI spelling and input precedence | `src/cli.rs`, `src/compat.rs`, `src/config_commands.rs`, `src/admin_commands.rs` | `-p yggdrasil --test cli_config --test cli_admin` |
| Peer options, admission and lifetime | `yggdrasil-link/src/links/`, `yggdrasil-link/src/peer_handler.rs` | `-p yggdrasil-link --test uri_contract --test admission --test listeners --test retry` |
| Standalone Link adapters | `yggdrasil-link/src/{framed,quic,websocket}.rs` | `-p yggdrasil-link --lib framed`, `-p yggdrasil-link --test adapters --test websocket` |
| Discovery | `yggdrasil-multicast/src/multicast/`, `src/daemon/discovery.rs` | `-p yggdrasil-multicast`, `-p yggdrasil --bin yggdrasil discovery` |
| Secret derivation and session promotion | `yggdrasil-crypto`, `yggdrasil-session/src/{manager,info}.rs` | `-p yggdrasil-crypto -p yggdrasil-session` |
| Routing and delivery | `yggdrasil-routing/src/router/` for decisions, `src/routing/` for live queues | `-p yggdrasil-routing`, `-p yggdrasil --bin yggdrasil routing` |
| Local and remote admin queries | `src/admin_server/`, `src/admin/responses.rs`, `src/nodeinfo.rs` | `-p yggdrasil --lib`, `-p yggdrasil --test admin_contract --test cli_admin` |
| Startup and services | `src/daemon.rs`, `src/daemon/`, `src/service.rs` | `-p yggdrasil --bin yggdrasil daemon`, `-p yggdrasil --bin yggdrasil service` |

Choose the narrowest check for the changed rule and any affected caller.
Check the package by itself when changing dependencies. Workspace feature
unification can hide a missing declaration. For public types also check
downstream imports, serialized field names and external callers.

Build targets live in `.github/workflows/_targets.yml`. Image packaging
lives in `.github/actions/publish-image/`. Use `actionlint` for workflow
edits. Image bootstrap lives in `docker/entrypoint.sh` and its two-container
check in `docker/integration.py`.

Before starting a new transport, check the difference between a peer
stream and the public Link adapters. The daemon uses varints. Standalone
byte streams use a big-endian u16. WebSocket links carry binary messages.
Keep these limits and the two uses of a signature reply distinct. Peers
sign the requester's key first. The original public Router helper puts the
local key first.

The CLI emits the original mixed-case admin names. The server dispatches
case-insensitively, accepts both request keys and permits custom handlers.
Keep raw replies extensible. Tests pin CLI request fields separately
from the server catalog and reserved-command precedence.

## Scope after the refactor

At `22d2302` the same eleven packages still form an acyclic graph.
Regular dependency declarations across package and target tables fell
from 131 to 111, development declarations rose from one to three and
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

The link manager admits a stream. Its peer handler records live
measurements and emits events. The daemon maps those events to the
routing runtime. The routing crate decides where traffic should go,
and the runtime owns the channels that deliver it. Session callbacks
use a weak reference to the runtime. Device teardown belongs to the
TUN adapter. See the [original paths](refactoring-evidence.md#starting-point)
for comparison.

When changing a peer option, start in `links/uri.rs`. Outgoing transports
in `links/dial.rs` and incoming transports in `links/incoming.rs` hand off
to `links/admission.rs` for authentication and publication. Retry state
belongs to `links/retry.rs`. Avoid using a status snapshot as a source of
live peer identity. The routing runtime binds a sender to the current
local port, so a late disconnect cannot unregister its replacement.

The main entry point went from 1,278 to 133 lines, the links manager
file from 2,413 to 257 and the admin server file from 1,469 to 290.
Those file counts include moved tests. Across `src`, `crates` and `tests`,
a separate estimate counts 17,447 → 16,164 non-test Rust lines across
61 → 114 implementation files. Test lines rose from 2,216 to 9,553.
This includes blanks and comments and classifies test files and trailing
`cfg(test)` modules as tests. The figure measures code volume only.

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
  with the device. The address crate owns the network prefix. Linux
  checks the route it is about to remove in `tun/linux.rs`. The change
  in `22d2302` needed no edits in peer handling, CLI or daemon assembly.
  It added three Linux dependencies to the TUN manifest, all already
  resolved in the lockfile.

The earlier commits both touched `src/main.rs`. The RTT migration in
`b3f44fe` touched eight files including the removal of one update in
`main.rs`. It shares no changed file with the two-file ownership change
in `ff563a7` or the five-file Linux fix in `22d2302`. These commits
differ in scope. The narrower edits described above are a projection
based on the current callers.

New dependencies can still contend on `Cargo.toml` and `Cargo.lock`.
New configuration fields touch the config schema, generated examples
and the appropriate consumer.
Cross-component startup order still belongs to `src/daemon.rs`.

The following two tests can run independently.

```sh
cargo test --locked -p yggdrasil-link --test admission the_stream_records_its_own_round_trip_before_notifying_routing
cargo test --locked -p yggdrasil-tun --lib only_a_route_added_by_this_device_is_owned
```

In separate Debian archives we set the live RTT to zero or claimed
ownership of an existing route, one change at a time. All 105 original
tests passed with either fault. At `37fe070` exactly one of 329 tests
failed in the affected module for each fault. Both restored archives
passed. The [experiment](refactoring-evidence.md#independent-fault-checks)
also shows how to check the unaffected routing code independently.

## Behavior changes to review

- Out-of-order PEM delimiters now return an error. An allowlist with no
  valid keys fails before binding when the list was non-empty. Mixed lists
  retain their valid entries.
- Peering passwords stay out of HTTP upgrade URLs. Authentication still
  uses the configured password. Multicast links check the advertised key.
  Linux interface binding failures stop the dial, including SOCKS and QUIC.
- Admin input is bounded while reading the existing 1 MiB limit. Unix
  listeners refuse to unlink ordinary files, symlinks and live endpoints.
  Wintun loading verifies the bundled bytes before using an absolute path.
- The default Unix service creates new configuration files with mode 0600.
  Existing files keep their permissions. Containers generate an identity at
  first start if the default config is missing. Persist the file to keep the
  same identity across container replacement.
- Link setup in background tasks has a timeout. Replaced listeners and
  pending reads are retired with their owner. Linux shutdown checks the
  route identity before removal. See the [network evidence](refactoring-evidence.md#linux-network-checks).

## Reviewing and reverting changes

Use `git log --oneline 43125611..HEAD -- <path>` to find batches for a
rule. Read the callers and the tests together with the implementation.
Later batches touch some of the same lines. Revert dependent commits
newest first. For an isolated rollback, verify that later callers still
compile and that the focused checks above pass. A clean reverse patch
alone cannot establish either property.

## Decisions and remaining risks

The remaining work requires policy choices or platform access. The
highest impact decisions are peer identity binding, password negotiation,
admin exposure, session buffering and route conflicts. The following
sections describe current behavior and when to revisit it.

### Protocol and access

The non-empty allowlist still applies in both directions. Inbound-only
filtering would change outbound connectivity. Network listeners apply
the manager's allowlist with the existing per-URI distinction below.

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

Changing the public `Links::adopt_stream` signature would affect external
callers. Internally the admission step takes one peer description. Keep
the compatibility entry point until a versioned API migration can cover
those callers.

### Resource ownership

Concurrent nodeinfo queries to one key and query kind have no wire request
ID. A reply to an earlier call can reach its replacement. Changing this
requires a protocol decision. Pending session writes replace the previous
message. Queuing more needs an explicit memory and delivery policy.
Do not expire active sessions automatically without retaining replay state.

Only one multicast dial to a given scoped address and key is allowed at
a time. There is no global limit for distinct advertisements. Control
delivery still awaits the slowest required stream in each batch. Choosing
a cutoff or disconnect policy affects connectivity.

Standalone sends still require the caller to await completion. Cancelling a
partially written frame, or closing when the peer will not drain that write,
needs an explicit policy on delivery and timeouts. A cancelled read can now
retain up to one bounded frame per adapter. Live peer framing is separate.

On Linux, a pre-existing `200::/7` route at metric 256 can prevent TUN
startup. The locked library wraps the kernel error in a generic I/O
error even when the existing route points to the desired device. Both
versions leave the route alone. Reusing an existing route needs an
explicit policy for conflicts and ownership. Teardown compares the
current route with the installed one before deletion. The kernel offers
no per-installation identifier here. An identical replacement, or a
change between inspection and deletion, can remain indistinguishable.
Unknown route attributes prevent explicit deletion. A persistent TUN
can therefore need manual cleanup if the route changes.

### Files and publication

Keep parent directories for Unix sockets under the daemon owner's control.
The device and inode check reduces competing-start races but cannot make
the check and unlink atomic. The installer leaves existing configuration
permissions intact. A custom service username still needs a file ownership
policy when the account differs from the installer.

The old Dockerfile and release instructions used `gen-conf`, which exits 2.
Generating a key during image build would reuse it across containers.
The entrypoint and health command passed with real binaries and BusyBox in
isolated filesystems. The Docker engine, image build, hosted CI and registry
have not run locally.

The release manifest job has read-only contents permission. Confirm
permission to edit releases and the tag policy for build metadata before
changing either. Local tests cover archive names and dry runs only.
