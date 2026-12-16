# yggdrasil-rs

[Quick start](#quick-start) · [CLI reference](#cli-reference) · [Configuration](#configuration) · [Peer URIs](#supported-link-transports-and-peer-uris) · [Admin commands](#admin-control-and-diagnostics) · [Docker](#docker-deployment)

## Project overview

**yggdrasil-rs** is a Rust implementation of the Yggdrasil encrypted IPv6 mesh network.
Each node derives its IPv6 address and a routed `/64` subnet from its Ed25519 public key.
Peers can forward traffic across multiple hops while the endpoints maintain an encrypted
session. The `yggdrasil` executable runs the daemon, manages configuration and services,
and queries running nodes. The root package also exports a [Rust library](src/lib.rs).
For applications that supply their own network stack or need Tokio streams,
see [Embedding a node](#embedding-a-node).

The implementation targets wire compatibility with [yggdrasil-go](thirdparty/yggdrasil-go/)
and [Ironwood](thirdparty/ironwood/). The [peering handshake](crates/yggdrasil-link/src/handshake.rs)
and multicast advertisements require protocol **0.5**. The [packet formats](crates/yggdrasil-wire/src/packet.rs)
follow Ironwood, and [session payloads](crates/yggdrasil-node/src/proto.rs) use Yggdrasil's traffic and protocol tags.
See the [password compatibility note](#peering-passwords) when connecting to Go nodes.

## Key features

- Discover nearby peers over IPv6 multicast or configure persistent links with automatic retries.
- Route packets using a spanning tree, Bloom filters and path discovery. A relay can forward traffic without joining the endpoints' session.
- Pin peer identities, restrict direct links by public key and optionally require a shared password for end-to-end sessions.
- Connect the host through a TUN interface, or run without TUN for peering, forwarding and admin queries.
- Inspect peers, routing paths, sessions and local or remote node information from the CLI or a JSON socket.

## Installation and building from source

### Prebuilt binaries

Choose the archive for your OS and CPU from a published [GitHub release](https://github.com/Summpot/yggdrasil-rs/releases).
The [target matrix](.github/workflows/_targets.yml) defines eight builds. The
[release workflow](.github/workflows/release.yml) names archives `yggdrasil-<suffix>-<tag>.<extension>`,
including the tag's leading `v` when present.

| Platform | x86-64 target and suffix | ARM64 target and suffix | Extension |
| --- | --- | --- | --- |
| Linux (GNU) | `x86_64-unknown-linux-gnu` · `linux-amd64` | `aarch64-unknown-linux-gnu` · `linux-arm64` | `tar.gz` |
| Linux (musl) | `x86_64-unknown-linux-musl` · `linux-amd64-musl` | `aarch64-unknown-linux-musl` · `linux-arm64-musl` | `tar.gz` |
| Windows (MSVC) | `x86_64-pc-windows-msvc` · `windows-amd64` | `aarch64-pc-windows-msvc` · `windows-arm64` | `zip` |
| macOS | `x86_64-apple-darwin` · `macos-amd64` | `aarch64-apple-darwin` · `macos-arm64` | `tar.gz` |

Extract `yggdrasil` (`yggdrasil.exe` on Windows). The examples below assume that the
executable is on your `PATH`. You can also invoke it by its full path.

### Build from a checkout

[Cargo.toml](Cargo.toml) declares **Rust 1.91** as the minimum version and uses the
**2024 edition**. With Rust 1.91 or newer and Cargo, run the following from the repository root.

```sh
cargo build --locked
```

The default debug executable is `target/debug/yggdrasil` or `target\debug\yggdrasil.exe`.
CI builds the release binaries using the [shared build workflow](.github/workflows/_build-binaries.yml).

### TUN and platform requirements

The [TUN adapter](crates/yggdrasil-tun/src/tun.rs) configures the node's `/128` address
and `/64` subnet and attempts to add a route for `200::/7`. The process needs permission
to configure the device and routes. If TUN startup fails, the daemon logs the error and
continues without TUN. Check `get-tun` before testing host IPv6 traffic.

- **Linux** needs a usable `/dev/net/tun`. On shutdown the [Linux route code](crates/yggdrasil-tun/src/tun/linux.rs) checks that the route it added still matches before deleting it.
- **Windows** builds embed the matching [AMD64](lib/amd64/) or [ARM64](lib/arm64/) Wintun DLL. At TUN startup the [loader](crates/yggdrasil-tun/src/wintun_dll.rs) verifies or extracts `wintun.dll` beside the executable. If an existing copy differs, it leaves it intact and tries `yggdrasil.wintun.dll` for `yggdrasil.exe`. Use a trusted directory where the process can create the DLL if needed.

## Quick start

**Generate a private configuration once per node.** Keep it across restarts to retain the
same address. Skip generation if you have a configuration. The [example file](example.conf)
contains a publicly visible private key and is for reference only.

In a POSIX shell, create a private file without overwriting an existing configuration.

```sh
(
  umask 077
  set -C
  yggdrasil generate-config > yggdrasil.conf
)
```

In Windows PowerShell, use a private directory and save the output as UTF-8.

```powershell
yggdrasil.exe generate-config | Out-File -Encoding utf8 -NoClobber -FilePath yggdrasil.conf
```

Inspect the saved identity, then start the daemon in the foreground. This first run
uses a loopback admin endpoint on every OS and leaves the host's TUN settings alone.
The generated configuration enables local multicast discovery.

```sh
yggdrasil info --config yggdrasil.conf
yggdrasil run --config yggdrasil.conf --admin-listen tcp://127.0.0.1:9001 --if-name none
```

In another terminal, check the running node. The public key from `get-self` should
match `info`. An empty peer list is expected until a peer is configured or discovered.

```sh
yggdrasil -e tcp://127.0.0.1:9001 get-self
yggdrasil -e tcp://127.0.0.1:9001 get-node-info
yggdrasil -e tcp://127.0.0.1:9001 get-peers --json
```

Stop with **Ctrl+C** (Unix also accepts `SIGTERM`). To carry host IPv6 traffic,
restart the daemon without the `--if-name none` override.

```sh
yggdrasil run --config yggdrasil.conf --admin-listen tcp://127.0.0.1:9001
```

In the second terminal, check that TUN is enabled.

```sh
yggdrasil -e tcp://127.0.0.1:9001 get-tun
```

## CLI reference

`yggdrasil [OPTIONS] [COMMAND]` prints help when invoked without a command. Use
`yggdrasil help <command>` or `yggdrasil <command> --help` for details. Configuration and
[admin commands](#admin-control-and-diagnostics) are top-level subcommands.
[Service management](#system-service-management) uses `yggdrasil service <action>`.

| Option | Effect |
| --- | --- |
| `-h`, `--help` | Show help. |
| `-V`, `--version` | Show the package version. |
| `-L`, `--log-level LEVEL` | Console level. Choose `error`, `warn`, `info` (default), `debug` or `trace`. |
| `--log-file PATH` | Also log to a file. The default file filter starts at `trace`, with multicast and peer-handler logging limited to `warn`. |
| `-e`, `--endpoint ENDPOINT` | Select the admin **client** endpoint. Defaults to `tcp://localhost:9001` on every platform. |

A valid `RUST_LOG` filter overrides the default console and file filters in
[src/main.rs](src/main.rs). The default console filter limits the multicast module
to `error`. The [stream TLS implementation](crates/yggdrasil-link/src/tls.rs) also
supports `SSLKEYLOGFILE` for TLS key logging. Treat that file as sensitive.
`PROGRAMDATA` affects the Windows service path, and `YGGDRASIL_ADMIN_ENDPOINT`
is used by the Docker health check.

### Running the daemon

`yggdrasil run` (alias `start`) reads configuration in the following order.
[Command-line overrides](src/main.rs) apply after [input selection](src/config_commands/input.rs).

1. `--autoconf` generates a fresh configuration, even if a file was supplied.
2. `-c`, `--config PATH` reads a file.
3. `--stdin` or redirected standard input reads configuration up to EOF.
4. With no source or an empty stdin stream, `run` generates a fresh configuration in memory.

To reuse a service configuration, pass its path explicitly with `--config`.
These overrides affect only the current run.

| Option | Configuration field |
| --- | --- |
| `-a`, `--admin-listen ENDPOINT` | `AdminListen` |
| `-n`, `--if-name NAME` | `IfName` |
| `-m`, `--if-mtu MTU` | `IfMTU` |

### Configuration commands

[These commands](src/config_commands.rs) write to stdout. For `info`, `normalize-config`
and `export-key`, supply `-c`, `--config PATH` or pipe in a configuration.

| Command | Alias | Output and options |
| --- | --- | --- |
| `generate-config` | `genconf` | New identity and commented HJSON. Use `-j`, `--json` for JSON. |
| `generate-keys` | `genkeys` | Fresh private key, public key, IPv6 address and subnet. |
| `info` | `nodeinfo` | Address, subnet and public key. Select any with `-a`, `--address`, `-s`, `--subnet` or `-p`, `--public-key` (also `--publickey`). |
| `normalize-config` | `normaliseconf` | Parse and reserialize as HJSON, or JSON with `-j`, `--json`. Runtime checks such as peer admission happen separately. |
| `export-key` | `exportkey` | Ed25519 private key in PKCS#8 PEM format. |

Keep generated, normalized and exported output private. Normalization can include the
resolved inline key even when the input uses `PrivateKeyPath`. The subnet text from
`info`, `generate-keys`, `compat -subnet` and `get-self` retains the historical
`/64/64` suffix. The actual subnet length is [64 bits](crates/yggdrasil-address/src/lib.rs).

### Legacy flags

`yggdrasil compat` uses a [separate parser](src/compat.rs) and its own logging
settings. It accepts one or two leading hyphens on legacy flags, as in `-useconf`
and `--useconf`. For example, `yggdrasil compat -useconffile yggdrasil.conf -address`
prints the configured address.

- Input precedence is `-useconf` (stdin), `-useconffile PATH`, then `-autoconf`.
- `-version` takes highest priority, followed by `-genconf`, `-address`, `-subnet`, `-publickey`, `-normaliseconf` and `-exportkey`, regardless of argument order. With a configuration and no action, `compat` runs the daemon.
- `-json` selects JSON for generation or normalization. `-loglevel LEVEL` sets the daemon's compatibility-mode log level. `-logto VALUE` consumes its argument but has no effect. Unknown legacy flags are ignored.

## Configuration

The [configuration parser](crates/yggdrasil-config/src/config.rs) reads UTF-8 HJSON
or JSON. Use [example.conf](example.conf) for the annotated layout and
`generate-config` for a new identity and current [platform defaults](crates/yggdrasil-config/src/defaults.rs).
Omitted fields in a hand-written file can differ from generated defaults.

| Field | Behavior |
| --- | --- |
| `PrivateKey` | Hex-encoded 64-byte Ed25519 keypair (seed followed by public key). An absent or empty value with no key file generates a new key on each load. |
| `PrivateKeyPath` | Path to an Ed25519 [PEM key file](crates/yggdrasil-config/src/key_file.rs). Takes precedence over `PrivateKey`. |
| `Peers` | List of persistent outbound peer URIs. Generated list is empty. |
| `InterfacePeers` | Map of source interface names to lists of outbound URIs. [Device binding](crates/yggdrasil-link/src/interface.rs) for network dials is implemented on Linux and Android. |
| `Listen` | Incoming peer URIs. An empty list allows outbound peering and independent multicast discovery. |
| `AdminListen` | Admin endpoint. Empty or omitted selects the [platform default](#admin-control-and-diagnostics). `"none"` disables the socket. |
| `MulticastInterfaces` | Ordered [discovery rules](#multicast-discovery). An empty or omitted list disables discovery. |
| `AllowedPublicKeys` | List of 32-byte public keys in hex. An empty list allows any peer key. A nonempty list with no decodable keys fails startup. Mixed lists use the decodable entries. |
| `GroupPassword` | Optional [session authentication](crates/yggdrasil-session/src/group.rs). Endpoints must agree on this password. It leaves direct peering and transit forwarding unchanged. |
| `IfName` | `"auto"` requests `Yggdrasil` on Windows and `ygg0` elsewhere. Specify a name or use `"none"` or `"dummy"` to disable TUN. Generated Windows configs specify `Yggdrasil`. |
| `IfMTU` | Requested TUN MTU in bytes. The generated value and the adapter default are both `65535`. Zero or omission selects that default. |
| `NodeInfo` | Custom metadata returned on request. Use an object or `null` and keep secrets out of it. |
| `NodeInfoPrivacy` | Defaults to `false`. Set to `true` to omit the automatic `buildname`, `buildversion`, `buildplatform` and `buildarch` fields while retaining custom metadata. |
| `LogLookups` | The parser accepts this field. The Rust daemon currently ignores it. |

**Allowlist scope.** The Rust [link admission check](crates/yggdrasil-link/src/links/admission.rs)
applies `AllowedPublicKeys` to incoming, outgoing and multicast-discovered peers.
This is broader than the comment in `example.conf`. The allowlist does not restrict
access to host services across the mesh.

## Supported link transports and peer URIs

Use lowercase `scheme://` for [outbound peers](crates/yggdrasil-link/src/links/dial.rs).
[Listeners](crates/yggdrasil-link/src/links/incoming.rs) accept mixed-case schemes.
Specify a port for network peers and use brackets around IPv6 literals. Port `0`
on a network listener requests an automatically assigned port.

| Scheme and example | Dial | Listen | Transport |
| --- | --- | --- | --- |
| `tcp://[::1]:12357` | Yes | Yes | TCP |
| `tls://127.0.0.1:12357` | Yes | Yes | TLS over TCP |
| `quic://127.0.0.1:12357` | Yes | Yes | QUIC over UDP |
| `ws://127.0.0.1:12357/` | Yes | Yes | WebSocket |
| `wss://127.0.0.1:12357/` | Yes | Yes | WebSocket over TLS |
| `unix:///path/to/peer.sock` | Unix | Unix | Unix domain stream socket |
| `socks://127.0.0.1:1080/peer.example:12357` | Yes | No | SOCKS5 CONNECT to a TCP peer |
| `sockstls://127.0.0.1:1080/peer.example:12357` | Yes | No | SOCKS5 CONNECT followed by TLS to the peer |

The [SOCKS5 client](crates/yggdrasil-link/src/socks.rs) requires a numeric proxy IP,
defaults to port `1080` and accepts optional `user:pass@` before the proxy address.
The destination in the path must include its port. [WebSocket listeners](crates/yggdrasil-link/src/websocket/server.rs)
require the `ygg-ws` subprotocol for peering and answer `/health` and `/healthz` with HTTP 200.

### Connecting two local nodes

Generate two separate configurations. For a loopback test, set `IfName` to `"none"`
and `MulticastInterfaces` to `[]` in both. Keep each generated private key and edit
the following fields. Run each file with `yggdrasil run -c FILE` in its own terminal.

| Field | First node | Second node |
| --- | --- | --- |
| `AdminListen` | `"tcp://127.0.0.1:9001"` | `"tcp://127.0.0.1:9002"` |
| `Listen` | `["tls://127.0.0.1:12357"]` | `[]` |
| `Peers` | `[]` | `["tls://127.0.0.1:12357?priority=1&maxbackoff=10s"]` |

Query the second node. When `up` is `true`, replace `KEY` in the second command with
the peer's `key` from the first command. The reply comes from the first node over
an encrypted session.

```sh
yggdrasil -e tcp://127.0.0.1:9002 get-peers --json
yggdrasil -e tcp://127.0.0.1:9002 get-node-info KEY
```

### URI query options

The [URI parser](crates/yggdrasil-link/src/links/uri.rs) URL-decodes query pairs.
Separate options with `&` and quote the whole URI in a shell. Unknown names are ignored.

| Option | Meaning |
| --- | --- |
| `priority` | Integer from `0` (default) to `255`. The link uses the higher of the two advertised values. A `tls://` listener advertises zero. |
| `password` | Shared peering password, up to 64 bytes after decoding. A literal `+` must be encoded as `%2B`. |
| `key` | Pin a remote Ed25519 public key in hex. Repeat to accept any listed key. Pins are enforced on outbound dials and Unix socket listeners. Use `AllowedPublicKeys` for incoming network links. |
| `maxbackoff` | Cap on [exponential retry delay](crates/yggdrasil-link/src/links/retry.rs). Retries start at 2 seconds. The cap defaults to 4096 seconds and must be at least 5 seconds. Use one number and one unit (`ns`, `us`, `µs`, `ms`, `s`, `m` or `h`), such as `10s` or `1m`. |
| `sni` | Server name override for `tls`, `sockstls` and `quic` dials. IP-valued overrides are ignored. The `wss` dialer uses the fixed name `yggdrasil`. |
| `origin` | Set the HTTP `Origin` header for `ws` and `wss` dials. |

For `tls` and `quic` dials to an IPv6 literal, specify a server name, as in
`tls://[::1]:12357?sni=yggdrasil`. Otherwise the [URI parser](crates/yggdrasil-link/src/links/uri.rs)
can pass the bracketed address as a server name and the connection fails.

TLS and QUIC listeners use [self-signed certificates](crates/yggdrasil-link/src/links/server.rs).
Peer identity comes from the signed Ed25519 handshake. Use `key` to require a particular remote identity.

### Peering passwords

The Rust and bundled Go implementations differ for **nonempty** URI `password` and
multicast `Password` values. [Rust](crates/yggdrasil-wire/src/peering.rs) hashes the
password followed by the public key. The Go [handshake](thirdparty/yggdrasil-go/src/core/version.go)
and [multicast code](thirdparty/yggdrasil-go/src/multicast/multicast.go) use the password
as the BLAKE2b key. Matching nonempty strings therefore produce incompatible digests.
`GroupPassword` is a separate setting for end-to-end sessions.

### Multicast discovery

[Discovery](crates/yggdrasil-multicast/src/config.rs) uses IPv6 UDP beacons on
`[ff02::114]:9001` to advertise link-local TLS peers independently of `Listen`.
The [interface selector](crates/yggdrasil-multicast/src/multicast/interfaces.rs)
skips names beginning with `lo` and requires a link-local IPv6 address. It uses the
first matching `Regex` rule with `Beacon` or `Listen` enabled. In a hand-written
rule, omitted `Beacon` and `Listen` flags each default to `false`.

- `Beacon` advertises a TLS listener. `Port` selects its port, with `0` requesting a random port.
- `Listen` receives advertisements and triggers TLS dials pinned to the advertised key. `Priority` sets the dial priority. Use a value from 0 to 255.
- `Password` supplies the discovery and peering password. The generated rule uses an empty password, enables both directions and matches `.*` (`en.*` on macOS).

## Admin control and diagnostics

The daemon chooses a [platform endpoint](crates/yggdrasil-config/src/defaults.rs)
when `AdminListen` is empty. **The client always defaults to `tcp://localhost:9001`.**
Pass `-e` explicitly when the daemon listens elsewhere.

| Daemon platform | Default endpoint | Example query |
| --- | --- | --- |
| Linux | `unix:///var/run/yggdrasil.sock` | `yggdrasil -e unix:///var/run/yggdrasil.sock get-self` |
| macOS | `unix:///var/run/yggdrasil/yggdrasil.sock` | `yggdrasil -e unix:///var/run/yggdrasil/yggdrasil.sock get-self` |
| Windows and other platforms | `tcp://localhost:9001` | `yggdrasil get-self` |

The [admin client](src/admin.rs) and [server](src/admin_server/transport.rs) accept
`tcp://host:port`, a bare `host:port` or, on Unix, `unix:///absolute/path`.
Keep access local and restricted. The socket allows peer changes without a separate
login, and peer output can include the original URI with credentials.

### Commands

The [CLI](src/admin_commands.rs) accepts `-j`, `--json` on `admin-list` and every
`get-` command to print the response body as JSON.

| Command | Alias | Result |
| --- | --- | --- |
| `admin-list` | `list` | Available server commands, arguments and descriptions. |
| `get-self` | `getself` | Build, IPv6 address, subnet, routing entry count and public key. |
| `get-peers` | `getpeers` | Direct links, including disconnected persistent peers. `-s`, `--sort` accepts `default`, `cost` or `uptime`. JSON includes counters, rates and any recorded `last_error`. |
| `get-node-info [KEY]` | `getnodeinfo` | Local metadata if omitted, or remote metadata by hex public key. A remote query waits up to [six seconds](crates/yggdrasil-node/src/nodeinfo.rs). |
| `get-tree` | `gettree` | Known spanning tree entries and parents. |
| `get-paths` | `getpaths` | Established paths. |
| `get-sessions` | `getsessions` | Traffic sessions, uptime and byte counts. |
| `get-tun` | `gettun` | TUN status, configured interface name and MTU when enabled. |
| `add-peer URI` | `addpeer` | Request persistent dialing. `-i`, `--interface NAME` selects the source interface. Check `get-peers` for connection success. |
| `remove-peer URI` | `removepeer` | Remove an active link and its retries using the original URI. The CLI accepts `-i`, `--interface NAME`, but the server matches by URI alone. |
| `raw COMMAND [key=value ...]` | — | Send string arguments and print the JSON response body. |

[Peer changes](src/admin_server/peers.rs) affect the running daemon. Edit the file
for changes that should survive a restart. Removing a peer with no active link returns
`peer not found`.

Use `raw` for the remaining [server commands](tests/admin_contract.rs).
For the remote debug queries, replace `KEY` with the remote node's hex public key.

```sh
yggdrasil -e tcp://127.0.0.1:9001 raw getMulticastInterfaces
yggdrasil -e tcp://127.0.0.1:9001 raw debug_remotegetself key=KEY
yggdrasil -e tcp://127.0.0.1:9001 raw debug_remotegetpeers key=KEY
yggdrasil -e tcp://127.0.0.1:9001 raw debug_remotegettree key=KEY
```

### Socket protocol

Send one JSON object per line. The [server](src/admin_server.rs) accepts `name` or
`request` for the case-insensitive command name. `arguments` is optional.
Set `keepalive` to `true` to send another request on the same connection.

```json
{"name":"getPeers","arguments":{"sort":"cost"},"keepalive":true}
```

Replies echo the request and include `status` with either `"success"` and a
`response` body or `"error"` and an `error` message. The server allows up to
1 MiB per request line including the newline, with a 10-second read timeout.

## System service management

`yggdrasil service` delegates to the [native service manager](src/service.rs).
`install` registers the current executable with `run --config PATH --log-level LEVEL`
and an optional `--log-file PATH`. Put the executable in its intended location
before installation. To keep the identity from the quick start, pass the absolute
path to that file with `service install --config PATH`. Otherwise, the following
commands use the default service configuration path.

```sh
yggdrasil service install
yggdrasil service start
yggdrasil service status
```

Use `yggdrasil service stop` to stop it and `yggdrasil service uninstall` to remove
the registration. Every action accepts `--label NAME` (default `yggdrasil`) and
`--user` for user-level management where supported. Use the same label and level
for subsequent actions.

| [Install option](src/cli/service.rs) | Behavior |
| --- | --- |
| `--config PATH` | Select the configuration file. See the defaults below. |
| `--generate-config BOOL` | `true` (default) creates missing directories and a commented configuration if absent. `false` fails installation if the file is missing. Existing files are preserved. |
| `--autostart BOOL` | `true` (default) requests startup with the OS. Use `false` to opt out. Use `service start` to request an immediate start. |
| `--username USER` | Run under a specific account where supported. |
| `--working-directory PATH` | Set the service process's working directory. |
| `--log-level LEVEL`, `--log-file PATH` | Set the daemon's logging options. The level defaults to `info`. |
| `--disable-restart-on-failure` | Request that automatic restart on failure be disabled. |

[Default service configuration paths](src/service/config.rs) are `/etc/yggdrasil.conf`
on Unix except FreeBSD, `/usr/local/etc/yggdrasil.conf` on FreeBSD and
`%PROGRAMDATA%\Yggdrasil\yggdrasil.conf` on Windows. Windows falls back to
`C:\ProgramData\Yggdrasil\yggdrasil.conf` if `PROGRAMDATA` is unset.
Other platforms fall back to `yggdrasil.conf`. On Unix, newly generated files use
mode `0600` when no `--username` is specified.

## Docker deployment

The [release workflow](.github/workflows/release.yml) publishes a combined
`linux/amd64` and `linux/arm64` image to GitHub Container Registry under the
lowercase repository name. For a `vX.Y.Z` release, the combined tags are
`vX.Y.Z`, `latest`, `X.Y` and `X`. The [publish action](.github/actions/publish-image/action.yml)
also defines per-architecture tags such as `X.Y.Z-amd64` and `latest-arm64`.
Non-release builds use a `-debug-<arch>` suffix for branch, pull request and
commit tags, plus `latest-debug-<arch>` on the default branch.

The following Linux example shares the host network and allows the container to
configure the host's TUN interface and routes. Generate the configuration once,
review it, and keep the file when replacing the container.

```sh
docker pull ghcr.io/summpot/yggdrasil-rs:latest
(
  umask 077
  set -C
  docker run --rm ghcr.io/summpot/yggdrasil-rs:latest generate-config > config.hjson
)
```

After reviewing `config.hjson`, mount it read-only and query the running container.

```sh
docker run -d --name yggdrasil \
  --net=host --cap-add=NET_ADMIN --device=/dev/net/tun \
  -v "$PWD/config.hjson:/etc/yggdrasil/yggdrasil.conf:ro" \
  ghcr.io/summpot/yggdrasil-rs:latest

docker exec yggdrasil yggdrasil -e unix:///var/run/yggdrasil.sock get-peers --json
```

The [Alpine image](Dockerfile) defaults to `run --config /etc/yggdrasil/yggdrasil.conf`.
When the arguments begin with that exact sequence, the [entrypoint](docker/entrypoint.sh)
creates the configuration with `umask 077` if the path is missing and is not a symlink.
Generation needs a writable directory. Other commands and custom paths skip this step.

The health check runs `get-self` against `unix:///var/run/yggdrasil.sock` every
30 seconds. If you change `AdminListen`, set `YGGDRASIL_ADMIN_ENDPOINT` to the
matching URI in the container. This variable selects the health probe's destination
only. Disabling the admin socket prevents this check from succeeding.

## Embedding a node

Choose the crate by the I/O your application needs. Neither embedded crate
opens a TUN, configures host routes, starts multicast discovery, installs signal
handlers or serves an admin socket.

- [`yggdrasil-node`](crates/yggdrasil-node/) exposes encrypted routing and IPv6
  packets. `Node::start(&config)` returns the node and a bounded packet receiver.
  Obtain a sender with `node.sender()` and submit a checked `Ipv6Packet` with
  `send_ipv6`. Packet delivery is best effort. Dropping the receiver leaves
  transit forwarding active.
- [`yggdrasil-tcp`](crates/yggdrasil-tcp/) adds a userspace IPv6 TCP stack.
  It exposes listeners and Tokio `AsyncRead` and `AsyncWrite` streams. All
  sockets on a network share its identity, routes and background task.

For example, this function accepts one connection on the node's virtual
port 7000 and sends a greeting. Configure a reachable peer or link listener
in `config` first.

```rust
use tokio::io::AsyncWriteExt;
use yggdrasil_tcp::{Network, NodeConfig};

async fn greet(config: &NodeConfig) -> Result<(), Box<dyn std::error::Error>> {
    let network = Network::start(config).await?;
    let listener = network.listen(7000)?;
    println!("virtual endpoint {}", listener.local_addr());
    let mut stream = listener.accept().await?;
    stream.write_all(b"hello\n").await?;
    stream.shutdown().await?;
    tokio::io::copy(&mut stream, &mut tokio::io::sink()).await?;
    network.shutdown().await;
    Ok(())
}
```

Dial from another node with `network.connect(peer).await`, where `peer` is a
`SocketAddr` containing the remote node's IPv6 address and a nonzero port.
The socket API has no host TCP fallback. Dropping a pending dial cancels it.
Keep the network alive until the streams are finished. Explicit `shutdown`
also waits for the local tasks to exit. Peering URI validation and listener
binding happen during startup. A valid outbound peer can still be reconnecting
or discovering routes when startup completes.

Run `cargo test --locked -p yggdrasil-tcp` for loopback examples covering
concurrent streams, half-close, cancellation, port reuse and a three-node mesh.

## Workspace architecture

The [Cargo workspace](Cargo.toml) contains the root package and twelve member crates.

| Package | Responsibility |
| --- | --- |
| [`yggdrasil`](src/) | Daemon, CLI, admin client and server, service management and compatibility re-exports. |
| [`yggdrasil-node`](crates/yggdrasil-node/) | Core, peering lifecycle, node information, encrypted routing and IPv6 packet I/O. |
| [`yggdrasil-tcp`](crates/yggdrasil-tcp/) | Userspace TCP stack, asynchronous listeners and streams. |
| [`yggdrasil-types`](crates/yggdrasil-types/) | Key and signature types, peer ports, discovery contracts, size constants and errors. |
| [`yggdrasil-address`](crates/yggdrasil-address/) | IPv6 address and subnet derivation from public keys. |
| [`yggdrasil-wire`](crates/yggdrasil-wire/) | Packet encoding, framing, protocol tags and peering digests. |
| [`yggdrasil-crypto`](crates/yggdrasil-crypto/) | Ed25519 to X25519 key conversion and NaCl box encryption. |
| [`yggdrasil-routing`](crates/yggdrasil-routing/) | Spanning tree, Bloom filters, path discovery and forwarding decisions. |
| [`yggdrasil-session`](crates/yggdrasil-session/) | Encrypted session handshakes, group authentication, buffering and session state. |
| [`yggdrasil-link`](crates/yggdrasil-link/) | Transport adapters, peer handshakes, listeners, reconnects and link metrics. |
| [`yggdrasil-config`](crates/yggdrasil-config/) | Configuration parsing, serialization, key files and platform defaults. |
| [`yggdrasil-multicast`](crates/yggdrasil-multicast/) | Interface selection, beacon advertisements and peer discovery. |
| [`yggdrasil-tun`](crates/yggdrasil-tun/) | Virtual interface setup, packet I/O, route management and Windows driver preparation. |

## Development and testing

### Rust checks and tests

Run local checks from the workspace root.
`cargo test` runs the root package tests. Use `--workspace` for all member crates.

```sh
cargo check --all-targets
cargo check --workspace
cargo build --all-targets
cargo test
```

The root integration tests cover the [admin protocol](tests/admin_contract.rs),
[admin CLI](tests/cli_admin.rs), [configuration and legacy CLI](tests/cli_config.rs)
and [sensitive data in tracing output](tests/diagnostics.rs). To run just these suites,
or reproduce the [CI workspace test command](.github/workflows/build.yml), use the
respective command below.

```sh
cargo test --test admin_contract --test cli_admin --test cli_config --test diagnostics
cargo test --workspace --locked --all-features --no-fail-fast -- --test-threads=1
```

### Linux network tests

Run as an **unprivileged user** on Linux with Python 3, `unshare`, `nsenter`, `ip`,
`ping`, unprivileged user namespaces and a usable `/dev/net/tun`. Both scripts use
disposable namespaces and default to `target/debug/yggdrasil`. Each accepts an
alternate binary path as a positional argument.

```sh
cargo build --locked
python3 tests/linux_mesh.py
python3 tests/linux_mesh.py --transport tls --relay
python3 tests/linux_mesh.py --transport multicast
python3 tests/linux_tun_routes.py
```

[`linux_mesh.py`](tests/linux_mesh.py) checks peering, IPv6 pings, remote node
information and cleanup. `--relay` adds a third node and verifies that only the
endpoints establish traffic sessions. `--transport` accepts `tcp` (default), `tls`,
`ws`, `wss`, `quic`, `unix` or `multicast`. Use `--no-password` to omit the peering
password or `--dialer PATH` for a second build. `--interface-peer` exercises
`InterfacePeers` and cannot be combined with `unix` or `multicast`.

[`linux_tun_routes.py`](tests/linux_tun_routes.py) uses a persistent TUN to verify
that shutdown removes the daemon's own route and preserves pre-existing and
replacement routes.

### Docker image and integration test

The [Dockerfile](Dockerfile) copies a prebuilt executable. Before building, extract
`yggdrasil` from the matching Linux **musl** release archive into `binaries/yggdrasil`
at the repository root. The [CI job](.github/workflows/build.yml) uses the AMD64
musl artifact. With Docker and Python 3 available, run the same image test.

```sh
docker build --tag yggdrasil:test .
python3 docker/integration.py yggdrasil:test
```

[`docker/integration.py`](docker/integration.py) starts two containers on an internal
IPv6 network. It checks a read-only mounted configuration, automatic generation with
mode `0600`, health, distinct identities, multicast peering, remote node information
and identity retention after restart.

## License and acknowledgments

The Rust workspace declares **LGPL-3.0** in [Cargo.toml](Cargo.toml).
Thanks to the [Yggdrasil](https://github.com/yggdrasil-network/yggdrasil-go) and
[Ironwood](https://github.com/Arceliar/ironwood) contributors for the reference
implementations. The bundled [yggdrasil-go license](thirdparty/yggdrasil-go/LICENSE)
and [Ironwood license](thirdparty/ironwood/LICENSE) accompany their respective sources.
