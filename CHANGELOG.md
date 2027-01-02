# Changelog

All notable changes to TCPeer are documented in this file.

## [1.0-beta.162] - 2027-01-02

### Fixed
- Eliminated the `publishTunnel()` / `TunPacketSink` race by synchronizing TUN output swaps before closing the previous descriptor so in-place TUN updates can no longer kill `tunWriterJob` and silently drop inbound packets (`TcpPeerVpnService.kt`).
- Updated `tunWriterJob.invokeOnCompletion` to close the currently active primary socket (`directSocket` / `meshSockets[targetPeerId]`) instead of the stale initial `direct` reference.
- Replaced the degraded primary recovery loop (`TcpPeerVpnService.kt`) with a full `exchangePackets(..., runPeerToTun = false, runLiveness = false, runAddressRefresh = false)` session so recovered primary tunnels keep `pingRequests`, mesh routing (`directPeer`), `outputFlusher`, and byte statistics intact.
- Fixed the `disconnect()` race by snapshotting `directSocket`, `meshSockets`, `endpointMappingSockets`, and `activePeerOutputs` before cancelling `connectionJob`, ensuring `BYE!` is sent to the Exit Node on disconnect.
- Updated `preDirectControlLiveness` to use the encrypted `endpointMappingStreams[socket]` instead of raw cleartext socket streams.
- Scheduled `self._schedule_reset_peer_tcp_flows(peer_id)` on `PEER-DISCONNECTED` in `src/tcppeer/server.py` instead of calling `_reset_peer_tcp_flows(peer_id)` without awaiting it.

## [1.0-beta.161] - 2027-01-01

### Fixed
- Guard `TcpPeerProtocol.writeTppControl()` in `pingRequests` (`TcpPeerVpnService.kt`) with `runCatching` so a transient socket write failure no longer kills continuous TPP ping for all peers, cancel `pingRequests` cleanly in `exchangePackets()`'s `finally` block so re-punch never leaks a stale ping coroutine, and delay 3s before recording a timeout when a peer temporarily has no direct socket.

## [1.0-beta.160] - 2027-01-01

### Fixed
- Read live kernel IPv6 flags from `/proc/net/if_inet6` inside `selectStableLinkAddresses()` and the `kernelAddresses` fallback (`TcpPeerVpnService.kt`) so deprecated (`0x20`) prefixes are skipped whenever a non-deprecated stable IPv6 exists (keeping stable-only filtering and the `v1.0-beta.121` fallback when only deprecated stable IPv6 is present).
- Aligned Linux `discover_direct_ipv6()` (`server.py`) with the same stable-only + deprecated-fallback priority (`0x20` only when no non-deprecated stable IPv6 exists).

## [1.0-beta.159] - 2027-01-01

### Changed
- Renamed `TCP-IS-ALIVE!` to `YES-TCP-IS-ALIVE!` (`protocol.py`, `TcpPeerProtocol.kt`).
- Pluralized `WHERE-IS-THE-PROBE-PORT?` / `HERE-IS-THE-PROBE-PORT!` to `WHERE-ARE-THE-PROBE-PORTS?` / `HERE-ARE-THE-PROBE-PORTS!` (`protocol.py`, `coordinator.py`, `server.py`, `TcpPeerVpnService.kt`).

## [1.0-beta.158] - 2027-01-01

### Changed
- Renamed `GET-PROBE-PORTS` / `HERE'S-PROBE-PORTS` to `WHERE-IS-THE-PROBE-PORT?` / `HERE-IS-THE-PROBE-PORT!` (`protocol.py`, `coordinator.py`, `server.py`, `TcpPeerVpnService.kt`).
- Removed the `Peers:` header from `PEER-INFO` `Action: List` responses; clients now discover peer IDs directly from `Peer-<Peer-ID>-Device-Name` keys.

## [1.0-beta.157] - 2027-01-01

### Changed
- Added explicit `GET-PROBE-PORTS` → `HERE'S-PROBE-PORTS` request/response and removed `Probe-Port-IPv4`/`Probe-Port-IPv6` from `PORT-POOL-INFO` and `ENDPOINT-INFO` (`protocol.py`, `coordinator.py`, `server.py`, `TcpPeerVpnService.kt`).
- Simplified `PEER-INFO` `Action: List` to use `Peers: id1,id2,...` (removing `Count`) and `Peer-<Peer-ID>-<Field>` keys (removing redundant `Peer-ID` per entry).

## [1.0-beta.156] - 2027-01-01

### Fixed
- Close the bootstrap `:7444` socket with `RST` (`_close_with_reset`) after `BYE!` / `BYE-ACK` instead of `FIN`, use the standard `15s` `BYE!` timeout, rename the bootstrap response to `NEW-CONTROL-PORT` (only `Control-Port`), rename the control-port pool response to `PORT-POOL-INFO` (omitting `Port`, `Control-Port`, and `Address`), rename the `REGISTER` acknowledgement to `REGISTER-OK`, drop redundant `Control-Port` from client `AUTH`, and encrypt all `ENDPOINT-QUERY` / `ENDPOINT-INFO` / mapping / probe channels with `X25519MLKEM768` + `AES-256-GCM` (`protocol.py`, `coordinator.py`, `server.py`, `TcpPeerVpnService.kt`).
- Added explicit `GET-NEW-CONTROL-PORT` and `GET-PORT-POOL-INFO` requests (`coordinator.py`, `server.py`, `TcpPeerVpnService.kt`).
- Split `PEER-INFO` into dedicated commands (`PUNCH-REQUEST`, `OVERLAY-UPDATE`, `CLIENT-ERROR`, `RENAME-DEVICE`, `RENAME-OK`, `PEER-REMOVED`), replaced `List-End` and `Action: Device` with a single `PEER-INFO` (`Action: List-Request` → one `Action: List` response containing `Count` and indexed `Peer-<i>-*` fields).
- Registered missing `PEER-DISCONNECTED` command in `protocol.py` `COMMANDS` and updated missed `RENAME-DEVICE` senders in `server.py` and `TcpPeerVpnService.kt`.

## [1.0-beta.155] - 2027-01-01

### Added
- Dynamic coordinator-assigned `Control-Port` migration (`coordinator.py`, `server.py`, `TcpPeerVpnService.kt`): peers bootstrap on `:7444`, receive a unique random `Control-Port` (`10000..65535`, excluded from all peer port pools and `:7444`), close `:7444` using the encrypted `BYE!` / `BYE-ACK` flow, and re-open the control session on the assigned `Control-Port` to prevent NAT port collisions on `:7444`.

## [1.0-beta.154] - 2027-01-01

### Fixed
- Enforce strict IPv6-first coordinator control policy on Android (`TcpPeerVpnService.kt`) and Linux (`server.py`):
  - Android now checks live kernel global IPv6 addresses on the underlay interface when `LinkProperties` lags behind SLAAC/DAD before choosing the coordinator family, tracks `coordinatorHasIpv6` so IPv4-only coordinators never trigger reconnect loops, and re-resolves coordinator AAAA every 30s while control is on IPv4 to upgrade back to IPv6 as soon as AAAA + local IPv6 are available.
  - Linux `_open_coordinator_connection()` refreshes discovered addresses before selecting families so temporary IPv6 failures never fall back to IPv4 when IPv6 is available, tracks `_coordinator_has_ipv6`, and `_address_change_loop()` probes AAAA/IPv6 every 30s while on IPv4 to upgrade without dropping IPv4 when the coordinator is IPv4-only.
- Disallow duplicate port allocations in `coordinator.py` `_allocate_port_pool()`: remove the collision-allowing fallback and select exclusively from unused ports in `10000..65535` (raising `RuntimeError` if exhausted).

## [1.0-beta.153] - 2027-01-01

### Fixed
- Renamed `TPCP/2` command `PEER-DISCONECTED` to `PEER-DISCONNECTED` across `coordinator.py`, `server.py`, and `TcpPeerVpnService.kt`.

## [1.0-beta.152] - 2027-01-01

### Added
- Coordinator broadcasts `PEER-DISCONECTED` (with `Peer-ID`) to every other connected peer in the network whenever a peer is marked disconnected (`src/tcppeer/coordinator.py`).
- `server.py` and `TcpPeerVpnService.kt` unconditionally disconnect the peer on `PEER-DISCONECTED` (closing direct/mesh sockets, clearing state, resetting peer TCP flows on server, closing `tun0` if primary Exit Node, and marking the peer offline in the UI).

## [1.0-beta.151] - 2027-01-01

### Fixed
- Cancel `endpointMappingKeepaliveJob` and call `closeEndpointMappingSockets()` and `closeQuietly(coordinator)` in `runConnection()`'s `finally` block (`TcpPeerVpnService.kt`). Previously `endpointMappingKeepaliveJob` was never cancelled and `coordinatorControlJob`'s blocking `readControl()` stayed open until the next message arrived (causing `launch { connectMeshPeer(...) }` on a cancelled job to be silently discarded and keeping the peer stuck until toggling VPN off/on).
- Defer stale asynchronous `"PUNCH-FAILED"`, `"PUNCH-SUCCESS"`, and `"CONNECTION-DIED!!"` messages inside `readExpectedControl()` (`TcpPeerVpnService.kt`) so they no longer abort `REGISTER` / `ENDPOINT-INFO` with `ProtocolException`.
- Guard `PUNCH-FAILED` forwarding in `coordinator.py` so stale failures are never sent to a peer that has not completed `REGISTER` (`declared_ipv4`/`declared_ipv6`) or whose `last_punch_peer` does not match the sender.
- On peer disconnect in `coordinator.py`, cancel any deferred punch tasks, clear `_last_pair_family`, remove the disconnected peer from every other peer's `ready_for`, and clear `last_punch_peer` pointing to the disconnected peer so peers never keep trying stale ports after a peer goes offline.
- Skip `queryPublicEndpoint()` refreshes inside `endpointMappingKeepaliveJob` (`TcpPeerVpnService.kt`) whenever the job is cancelled or `coordinatorSocket` is already closed, preventing 16 concurrent EIM/EDM probe storms from hanging `runConnection()` after a coordinator restart.
- Track coordinator liveness with `coordinatorDead` (`TcpPeerVpnService.kt`), set on any write failure or control-loop exit, and verify `PUNCH-READY` succeeds before showing `"The direct connection was lost. Reconnecting."` so coordinator restarts enter the coordinator-reconnect flow instead of the direct-loss flow.
- Reject late `adoptMeshSocket()` calls when `coordinatorDead`, `disconnectRequested`, or `destroyed` is set, and mark `coordinatorDead` before clearing/closing `meshSockets` under `meshAdoptionLock` in `runConnection()`'s `finally` (`TcpPeerVpnService.kt`). Prevents an in-flight P2P mesh socket from adopting after coordinator teardown and pinning `runConnection()` open forever with zero coordinator/server sockets.
- Keep the coordinator session alive across primary direct-socket drops (`early-close` / `reset-or-drop`) with an in-place re-punch and VPN tunnel re-establishment loop in `runConnection()` (`TcpPeerVpnService.kt`), only tearing down the coordinator when `coordinatorDead` is actually `true`.
- Also close `direct` and `tunStreams.input` on clean EOF in `coordinatorControlJob.invokeOnCompletion` (`TcpPeerVpnService.kt`) so peers immediately reconnect when the coordinator restarts cleanly instead of staying in `exchangePackets()` with the old direct socket.
- Replace the raw `StreamWriter` with the `EncryptedStreamWriter` in `self._client_writers` after the `X25519MLKEM768` handshake (`src/tcppeer/coordinator.py`) so graceful shutdown `BYE!` messages are encrypted with `AES-256-GCM` instead of sending plaintext `TPCP` (which caused `Invalid encrypted frame length: 1414546256` on Android and 15s restart hangs).
- Probe `PING` on `self._coordinator_writer` immediately when an endpoint discovery socket fails with `ECONNREFUSED`/`ECONNRESET` (`src/tcppeer/server.py`), closing the dead coordinator control socket on write error instead of waiting for the 45s keepalive timeout.
- Fix `meshPunchActive` staying locked for the entire lifetime of `connectMeshPeer()` (`TcpPeerVpnService.kt`): release `meshPunchActive` immediately after `adoptMeshSocket()` (before entering the `while (true) { readData(...) }` data-plane loop), clear `meshPunchActive`, `meshConnecting`, and `meshReadySentAt` at the start of `connect()`, and guard the `PUNCH-GO` retry `finally` block with `connectionGeneration.get() == generation` so superseded generations cannot ignore future `PUNCH-GO` messages.
- Close any open coordinator probe listener for the matching family/port in `prepareDirectListener()` (`TcpPeerVpnService.kt`) before binding the passive direct listener, fixing `EADDRINUSE` on `IPV4` passive listener startup.
- Rebind the passive direct listener in `prepareDirectListener()` (`TcpPeerVpnService.kt`) when the requested `localPort` differs from the currently bound listener port, so port rotations after `CONNECTION-DIED!!` actually listen on the new port instead of silently staying on the old one.
- Prevent `PUNCH-GO` from overwriting `detail` with `"Opening a direct..."` when `meshPunchActive.add(punchPeer)` ignores the message, and guard `CONNECTION-DIED!!` / `establishTunnel()` `finally` so active retry progress and live replacement sockets are not overwritten back to `"The direct connection was lost. Reconnecting."`.
- Synchronize `EncryptedOutputStream.write()` and `flush()` (`PqCrypto.kt`) so concurrent data-plane writers cannot reorder `AES-256-GCM` sequence nonces on the wire and drop the stream.
- Update `self._registered_port_ipv6` / `self._registered_port_ipv4` from the matching `(local_port, public_port)` pool entry inside `_rotate_direct_port()` (`src/tcppeer/server.py`) so port rotations log and register the actual mapped public port for `new_port`.

## [1.0-beta.150] - 2027-01-01

### Added
- Pure-Python `NETLINK_SOCK_DIAG` (`SOCK_DESTROY`) reaper in `coordinator.py` that automatically destroys stale `SYN-RECV` sockets on `:7443` after `10s` (zero `ss` / zero subprocess).
- Coordinator-assigned separate random non-overlapping `Port-Pool-IPv4` and `Port-Pool-IPv6` sent in `ENDPOINT-INFO` (keeping `:7444` reserved strictly for control and assigning 8 independent random ports in `10000..65535` per family per peer across `coordinator.py`, `server.py`, and `TcpPeerVpnService.kt`; slot 0 is the primary public punch port instead of `:7444`).

### Fixed
- Update connecting status immediately after coordinator `AUTH-OK` and during `queryPoolPortIndefinitely()` (`TcpPeerVpnService.kt`) so the UI shows `"Discovering mapped IPv6/IPv4 port ($port)."` instead of appearing frozen on `"Authenticating with coordinator (X25519MLKEM768 + AES-256-GCM)."`.
- Fix permanent `"The direct connection was lost. Reconnecting."` / closed-`tun0` hang (`TcpPeerVpnService.kt`, `TcpPeerRuntime.kt`): use atomic `MutableStateFlow.update` CAS so concurrent transitions cannot overwrite `TCP6_DIRECT` back to `NO_DIRECT_CONNECTION`, clear stale `meshSockets[targetPeerId]` and trigger `PUNCH-READY` on `PEER-LIST` primary loss, and force clean reconnect (`closeQuietly(coordinatorSocket)` + `activePrimaryTunToPeer?.cancel()`) in `updateConnectedUsing()` when a primary socket recovers while `tunnel == null`.
- Exclude `:7444` from `_select_pool_ports()` and `_select_probe_port()` (`coordinator.py`) so the coordinator never selects `:7444` as a punch or inbound probe port.

## [1.0-beta.149] - 2026-12-31 — the BIGGEST update to TCPeer

### Added
- Pure-Python (`src/tcppeer/pq_crypto.py`) and pure-Kotlin (`PqCrypto.kt`) post-quantum hybrid **`X25519MLKEM768`** key encapsulation (FIPS 203 `ML-KEM-768` + RFC 7748 `X25519` + FIPS 202 `SHA3`/`SHAKE`, **zero C / zero JNI / zero OpenSSL 3.5 dependency**).
- Full-channel **`AES-256-GCM`** encryption (length-prefixed AEAD records with 64-bit monotonic sequence nonces and anti-MITM `HKDF-SHA256(salt=password, ikm=shared_secret, info=transcript_hash)`) on **both coordinator control AND all P2P/mesh direct tunnels** (including `AUTH`, `TPAP`, keepalives, `BYE!`, and all TUN data-plane IP packets).
- Symmetric `KEM-HELLO` / `KEM-REPLY` P2P handshake (role chosen deterministically by `my_peer_id < remote_peer_id`, safe under Simultaneous-Open).

### Changed
- Enforce `X25519MLKEM768 + AES-256-GCM` on coordinator and P2P connections with no cleartext fallback (removed optional `TCPPEER_CLEARTEXT` mode in `server.py`).
- Removed legacy HMAC-SHA256 `AUTH-CHALLENGE` / `AUTH-PROOF` (`src/tcppeer/auth.py`, `AuthProof.kt`, and `protocol.py`), authenticating peers with constant-time `Password` verification directly inside the encrypted `AES-256-GCM` channel.

### Fixed
- Fixed FIPS 202 `KECCAK_RC` round constants in `PqCrypto.kt` (including round 21 `0x8000000000008080`) so pure-Kotlin `SHA3`/`SHAKE` matches Python stdlib `hashlib` byte-for-byte.
- Removed duplicate `pq_handshake_p2p_async()` call in `_accept_direct()` (`server.py`).
- Increased `_try_exact()` timeout from `4.0s` to `12.0s` (`server.py`) so concurrent EDM guess windows do not abort exact-port Simultaneous-Open handshakes early.
- Removed `last_rst` port-guess prepends in `server.py` and `TcpPeerVpnService.kt` so clients strictly use only the exact port and coordinator-provided `Port-Guesses` (never forcing EIM peers into EDM mode).
- Retry `EADDRINUSE` (`isPortConflictOrUnavailable`) inside `raceDirectWithEdmGuesses()` (`TcpPeerVpnService.kt`) instead of failing immediately.
- Increased P2P `X25519MLKEM768` handshake `soTimeout` from `5s` to `15s` in `runConnection()`, `connectMeshPeer()`, and `handleAcceptedMeshSocket()` (`TcpPeerVpnService.kt`).
- Keep `directPunchRetryMessage(error)` visible across retries in `runConnection()` and update `detail` to `"Opening a direct TCP6/TCP4 connection (:$port)."` when `connectMeshPeer()` starts from `NO_DIRECT_CONNECTION`.

## [1.0-beta.148] - 2026-12-31

### Fixed
- Always reset `preferredPortOffsets` and initialize `activeDirectPorts` to the configured base port (`:7444`) on each fresh coordinator registration and in `closeResources()` (`TcpPeerVpnService.kt`), preventing rotated ports like `:7445` from persisting as the primary registered port across reconnects.
- Retry every port (`7444..7451`) in `ipv4PortPool` / `ipv6PortPool` indefinitely during coordinator registration (`queryPoolPortIndefinitely()` in `TcpPeerVpnService.kt`) until all 8 ports are actually mapped and registered instead of silently skipping ports after 1 or 3 failed attempts.

## [1.0-beta.147] - 2026-12-30

### Fixed
- Close only the VPN tunnel (`closeTunnelOnly()`) when the primary direct connection drops while `coordinatorSocket` is still alive (`PEER-LIST`, `CONNECTION-DIED!!`, `updateConnectedUsing()`, and `exchangePackets()` in `TcpPeerVpnService.kt`), keeping the coordinator and mesh alive so delayed `RST`s never tear down the coordinator; `establishTunnel()` automatically reactivates the VPN upon reconnect.
- Fall back to the coordinator reconnect flow (`closeQuietly(coordinatorSocket)` + `activePrimaryTunToPeer?.cancel()`) if sending `PUNCH-READY` after `CONNECTION-DIED!!` fails.
- Prioritize `"Connection lost; reconnecting on active network."` over `"The direct connection was lost. Reconnecting."` whenever the coordinator socket also died.
- Show `"Direct punch received RST; retrying peer-to-peer connection."` on `RST` failures and `"Direct punch timed out; retrying peer-to-peer connection."` on timeouts during direct punches (`TcpPeerVpnService.kt`, `MainActivity.kt`).

## [1.0-beta.146] - 2026-12-28

### Added
- Coordinated inbound-SYN probe socket flow (`START-COORDINATOR-PROBE-SOCK` / `COORDINATOR-PROBE-TEST` / `COORDINATOR-PROBE-OK` / `CLOSE-COORDINATOR-PROBE-SOCK`) probing the peer's mapped `port_pool` port (preferring `local=7444`, `3.0s` timeout to catch delayed `RST`s and detect CGNATs that send `RST` when a mapping exists) across coordinator, Linux, and Android (including `awaitPunchGo()`, `readExpectedControl()`, and `readDeviceList()`).
- Tear down the VPN tunnel and coordinator session immediately when `"The direct connection was lost."` occurs in `exchangePackets()` (`TcpPeerVpnService.kt`) instead of holding the dead tunnel open in `NO_DIRECT_CONNECTION` and risking getting stuck on it.

### Changed
- Renew DHCPv6-PD every `15s` in `_pd_loop()` (`server.py`).
- Increase `COORDINATOR-PROBE-OK` reply timeout to `3.0s` (`coordinator.py`).

## [1.0-beta.145] - 2026-12-26

### Fixed
- Automatically recover dead non-primary mesh peer sockets in both `connectMeshPeer()` and `acceptMeshConnections()` (`TcpPeerVpnService.kt`): record `lastRstEndpoints`, rotate the direct port for that family, send `CONNECTION-DIED!!`, and immediately send `PUNCH-READY` instead of leaving the mesh peer dead.
- Fix `"The direct connection was lost."` hang when the underlying network dies (`TcpPeerVpnService.kt`): cancel `activePrimaryTunToPeer` and close `coordinator` when `coordinatorControlJob` exits, tear down immediately if the post-drop `PUNCH-READY` write fails, and poll `coordinatorSocket` liveness during the `keepSessionAlive` wait instead of blocking indefinitely in `tunToPeer.join()`.
- Send `PUNCH-FAILED` and clear `meshReadySentAt` when `connectMeshPeer()` fails (`TcpPeerVpnService.kt`) so failed mesh punches immediately release the coordinator's `13s` busy lease instead of starving other peers.
- Race exact port and all EDM `Port-Guesses` **concurrently** via `raceDirectWithEdmGuesses()` in both `runConnection()` and `connectMeshPeer()` (`TcpPeerVpnService.kt`), matching `server.py`, retrying `ECONNREFUSED` throughout the full `4.0s` window so GT-P5200 and Galaxy A8+ connect to EDM/ADM peers in under 2s instead of looping sequentially.
- Clear stale `lastRstEndpoints` on `adoptMeshSocket()`, session restart, and disconnect (`TcpPeerVpnService.kt`) so an old RST port (like `:5468`) is never kept alive forever across unrelated sessions or network changes.
- Enforce a `5s` `soTimeout` during `AUTH` / `AUTH-PROOF` and address negotiation after `connect()` (`TcpPeerVpnService.kt`), restoring `soTimeout = 0` only once the tunnel is established, so a dropped/RST socket during negotiation fails fast instead of hanging.

## [1.0-beta.144] - 2026-12-26

### Fixed
- Guard `refreshConnectivityThenStop()` with `disconnectRequested.get() && connectionGeneration.get() == stopGeneration` and use `stopSelf(latestStartId)` so a delayed disconnect teardown never destroys a newly arrived `ACTION_CONNECT` session (`TcpPeerVpnService.kt`).
- Track `activeServiceInstance` and `destroyed` in `TcpPeerVpnService` so an old destroyed service instance whose coroutine returns late from blocking I/O can never wipe `TcpPeerRuntime`, remove the foreground notification, or stop a newly created service instance (`TcpPeerVpnService.kt`).
- Restore EDM (`src/tcppeer/edm.py`) and add matching Android `EdmPredictor.kt` (`PROBE_PORT_OFFSETS = [100, 101, 102]`, `MAX_PORT_GUESSES = 17`) to detect sequential endpoint-dependent NATs (e.g. +1 port per flow), advertise `IPv4-Port-Guesses`/`IPv6-Port-Guesses` on `REGISTER`, include `Port-Guesses` in non-local `PUNCH-GO` (`coordinator.py`), and try predicted ports on Android if the exact port fails (`TcpPeerVpnService.kt`).
- Cancel `stoppedJob`, `pendingDisconnectJob`, and `pendingRestartJob` cleanly across `connect()`, `disconnect()`, and `restartForNetworkChange()`, and reset `restartRequested` in `connect()`, fixing the Disconnect -> immediate Connect UI desync (button hidden while status shows Disconnected) and rapid network-change deadlocks (`TcpPeerVpnService.kt`).
- Cap consecutive direct Exit Node punch retries in `runConnection()` at 3 attempts before throwing to force full endpoint rediscovery and fresh coordinator registration on flapping/weak-signal networks instead of looping forever in `Opening a direct TCP6/TCP4 connection.` (`TcpPeerVpnService.kt`).
- Check `disconnectRequested.get()` and `ConnectionStatus.DISCONNECTED` in `onStartCommand(ACTION_CONNECT)` and ignore stale `updateConnecting()` updates after disconnect.
- When the primary Exit Node socket is removed from `meshSockets` (`connectedUsing = "-"`, `transport = "-"`), also close `directSocket` and transition `TcpPeerRuntime` + notification out of `TCP6_DIRECT`/`TCP4_DIRECT` to `NO_DIRECT_CONNECTION` so the Home screen and Peers screen stay in sync (`TcpPeerVpnService.kt`).
- Guard `connect()`'s `catch` block with `connectionGeneration.get() == generation` so a stale failed generation (e.g. `write failed`) never overwrites a newer connection's UI state or notification (`TcpPeerVpnService.kt`).
- Fix `TcpPeerVpnService.kt` structured concurrency crash when closing a dropped `directSocket` (remove `throw error` in `outputFlusher`, catch non-cancellation exceptions in `peerToTun`), restore `overlayIpv4`/`overlayIpv6` on per-peer reconnect, stop triggering false `"Underlying network changed"` restarts on reconnect, and reuse EDM `Port-Guesses` + `lastRstEndpoints` inside `connectMeshPeer`.
- Add coordinator-side unsolicited-SYN inbound policy probes (`DROP` / `RST` / `OPEN`) per IPv4/IPv6 family and latency-aware `PUNCH-GO` staggering (`coordinator.py`), so the `RST` peer opens its outbound NAT entry before the `DROP` peer sends its SYN and symmetric peers align their SYNs in flight.
- Fix `edm.py` `predict_ports()` to isolate the largest contiguous sequential cluster (`gaps <= 256`, `abs(step) <= 32`) when a single outlier port appears in an otherwise sequential ADM/EDM pool (e.g. S24 LTE pool with one random port next to `63270..63289`), while continuing to reject random EIM pools.
- Fix `coordinator.py` `PUNCH-FAILED` `min_wait` calculation to use `_peer_effective_latency_ms()` (ignoring TCP SYN-retransmission spikes like `3788ms`) instead of leaving peers stuck in the `13s` busy lease, and isolate IPv4 failure backoff when switching families.
- Retry `ConnectionRefusedError` up to 3 times inside the `4.0s` EDM guess window and log `refused_ports` in `EDM guess summary` (`src/tcppeer/server.py`), and keep all 8 pool listeners open across port rotations with lazy `_pool_listeners`/`_active_edm_peers` initialization for `Client`.
- Require `consecutive_misses >= 3` before closing a socket on `IS-TCP-ALIVE?` timeout and handle `CONNECTION-DIED!!` per-family with `lastRstEndpoints` prepended on concurrent retry guesses (`server.py`, `TcpPeerVpnService.kt`).

## [1.0-beta.143] - 2026-12-25

### Changed
- Use explicit `Add-Local-IPv4` / `Remove-Local-IPv4` / `Add-Local-IPv6` / `Remove-Local-IPv6` delta headers in `UPDATE-UNDERLAY-IPs` (never clearing a local address just because a field is omitted) across Android, Linux, and coordinator (`TcpPeerVpnService.kt`, `server.py`, `coordinator.py`).
- Extend primary-first candidate selection and rotate-on-failed-attempt cursor in `coordinator.py` to public (non-local) IPv4/IPv6 candidate pairs as well.

## [1.0-beta.142] - 2026-12-25

### Fixed
- Exclude RFC 4941 temporary, DAD-failed, deprecated, and tentative IPv6 addresses (`flags & 0x69`) in Android `discoverSecondarySystemAddresses()` so `REGISTER` and `UPDATE-UNDERLAY-IPs` never advertise temporary IPv6 addresses (`TcpPeerVpnService.kt`).
- Allow mixed-case control command names in `protocol.py` (case-insensitive allowlist matching) and `TcpPeerProtocol.kt`, use `UPDATE-UNDERLAY-IPs` consistently across Android, Linux, and coordinator, and include updated `Local-IPv4` / `Local-IPv4-Prefix` / `Local-IPv6` fields when they change.
- Prefer primary local IPv4/IPv6 candidate pairs first in `coordinator.py` and rotate to secondary addresses (e.g. hotspot interface) only after a failed punch attempt, resetting back to primary on `PUNCH-SUCCESS`.

## [1.0-beta.141] - 2026-12-25

### Fixed
- Add `UPDATE-UNDERLAY-IPS` control command so Android and Linux nodes send only added and removed secondary underlay IPv4/IPv6 addresses (e.g. when a hotspot interface like `ap_br_swlan0` comes up or changes IP after `REGISTER`), updating `peer.secondary_ipv4` and `peer.secondary_ipv6` on the coordinator without re-sending the full IP list (`TcpPeerVpnService.kt`, `server.py`, `coordinator.py`).
- Bind Android coordinator and endpoint-query IPv6 sockets to the discovered stable non-temporary IPv6 instead of wildcard `::` (`TcpPeerVpnService.kt`), and stop overwriting a valid declared IPv6 with `observed_address` during `REGISTER` (`coordinator.py`).

## [1.0-beta.140] - 2026-12-24

### Fixed
- Guard `preDirectControlLiveness` `writeCoordinatorControl` `PING` with `try/catch` (`break` on error) in `TcpPeerVpnService.kt` so an `ECONNRESET` during `BYE!` or session replacement no longer crashes the Android app.
- Ensure coordinator only closes/cleans up stale replaced sessions without affecting the newly authenticated connection (`coordinator.py`).

## [1.0-beta.139] - 2026-12-24

### Added
- Advertise secondary non-link-local IPv4 and IPv6 addresses from other system interfaces (e.g. mobile hotspot `ap_br_swlan0`) as comma-separated entries in `IPv4`/`IPv6` during `REGISTER` without touching `Local-IPv6` (`TcpPeerVpnService.kt`), and prefer matching secondary addresses when resolving local LAN candidates (`coordinator.py`).

## [Unreleased]

### Changed
- Coordinator (`coordinator.py`): key `_pool_cursor` entries by `peer_id` instead of argument tuple position so reversing `(A, B)` to `(B, A)` still excludes each peer's own previous port.
- Coordinator (`coordinator.py`): simplify `_select_pool_ports` to pure random selection (`secrets.choice`) while excluding each pair's immediately preceding port on both sides (no 35s cooldown).
- Coordinator (`coordinator.py`): always keep using local LAN candidates when available instead of falling back to public candidates on retry, and remove the 200ms stagger (`350ms` vs `550ms`) on local punches (`(350, 350)`).

## [1.0-beta.138] - 2026-12-23

### Fixed
- Move periodic `PEER-INFO List` refresh out of `coordinatorControlJob`'s read loop into its own coroutine (`TcpPeerVpnService.kt`) so `delay(DEVICE_REFRESH_INTERVAL_MS)` never pauses reading `PUNCH-GO`, `PING`, `PONG`, `BYE!`, or `Punch-Request` for 5s.

### Fixed
- Fix `Client._query_observed_endpoint` (`client.py`) dropping ports `7445..7451` during `REGISTER` due to an early `return` inside a `finally:` block, so Linux clients now register all 8 IPv4/IPv6 port-pool mappings instead of falling back to `:7444`.
- Wait for full 8-port `IPv4-Port-Pool`/`IPv6-Port-Pool` registration before coordinating `PUNCH-READY`/`PUNCH-GO` (with a 15s grace fallback), release `target_key` busy lease on `PUNCH-SUCCESS`, and restore single local-path attempt before public fallback (`coordinator.py`) to speed up mesh connects (e.g. A8+) and avoid falling back to `:7444`.
- Stop inserting global `tcppeer-open-input` `ACCEPT` rules into host `INPUT` firewall chains and clean up any legacy `tcppeer-open-input` rules (`exit_node.py`), so user firewall blocks are never bypassed.
- Allow Coordinator to re-coordinate `Simultaneous-Open` when both peers request `PUNCH-READY` >5s after a previous `PUNCH-SUCCESS` on the same coordinator sessions (`coordinator.py`), fixing stuck direct reconnects after data-plane timeouts.
- Handle `SIGTERM` in `server.py`, `client.py`, and `coordinator.py` and implement `BYE!` -> `BYE-ACK` -> `TCP RST` graceful teardown in `Coordinator` so `systemctl restart` cleanly tears down control and peer connections.

## [1.0-beta.137] - 2026-12-16

### Fixed
- Send All Peers packets strictly over direct TCP peer connections without propagating them across other peers or through the exit node (`server.py`, `TcpPeerVpnService.kt`).
- Remove post-`accept()` `SO_SNDBUF`/`SO_RCVBUF` locks in `_accept_direct` (`server.py`) so Linux `tcp_moderate_rcvbuf` auto-tunes receive windows instead of capping at 64 KB (`rwnd_limited`), and pass `limit=DIRECT_STREAM_BUFFER_LIMIT` on rotated direct listeners.
- Treat active `last_data_plane_rx` traffic as alive during the 4x `IS-TCP-ALIVE?` startup probes (`server.py`) so busy bulk streams are not closed as stale.
- Initialize `_preferred_port_offsets` in `Client.__init__` (`client.py`).
- Close coordinator and server control/mapping sockets with `SO_LINGER(1, 0)` + `transport.abort()` (`coordinator.py`, `server.py`) so restarting `tcppeer-server` on the same host does not leave `LAST-ACK` sockets blocking reconnects.

## [1.0-beta.136] - 2026-12-15

### Changed
- Omit `Peer-ID` header from `TPCP/2 BYE!` and `TPCP/2 BYE-ACK` frames.

## [1.0-beta.135] - 2026-12-15

### Added
- Implement graceful `TPCP/2 BYE!` -> `TPCP/2 BYE-ACK` -> `TCP RST` handshake (with 15s background wait on disconnect) for Mesh, Exit Node Direct, and Coordinator connections across Python and Android.

## [1.0-beta.134] - 2026-12-15

### Changed
- Send IPv6 before IPv4 in TPAP/1 `TPAP-GET` and `TPAP-REPLY` sequences across Python and Android.

## [1.0-beta.133] - 2026-12-15

### Changed
- Unify `TPAP-GET-IPV4`/`TPAP-GET-IPV6` into `TPAP-GET` and `TPAP-REPLY-IPV4`/`TPAP-REPLY-IPV6` into `TPAP-REPLY` with `IP-Protocol: IPv4` or `IP-Protocol: IPv6` across Python and Android.

## [1.0-beta.132] - 2026-12-15

### Changed
- Replace `REQ-ADDR` / `GET-ADDR` / `ADDR-INFO` with **TPAP/1** (TCPeer Address Protocol) over TPCP/2 using separate IPv4/IPv6 messages (`TPAP-GET-IPv4`, `TPAP-GET-IPv6`, `TPAP-REPLY-IPv4`, `TPAP-REPLY-IPv6`) with `Protocol: TPAP/1`, `Mode: initial | refresh`, `Current-IPv4` / `Current-IPv6`, and `Reason: initial | refresh | block-change` across Python and Android.
- Reload `server.toml` and `client.toml` every 15s on Linux so config changes apply immediately and push `TPAP-REPLY-IPv4` / `TPAP-REPLY-IPv6` (`Reason: block-change`) without restarting services.
- Exclude the `allpeers` IPv6 Host ID (`::616c:6c70:6565:7273`) from `_random_ipv6_iid` in `server.py`.
- Remove the temporary lockdown TUN from `TcpPeerVpnService.kt`, keeping `Block VPN Bypass` (`allowBypass()` disabled when active) with direct local network access preserved.

## [1.0-beta.131] - 2026-12-15

### Added
- Add **Block VPN Bypass** option (enabled by default, with toggle in Settings) in Android (`VpnConfiguration.kt`, `MainActivity.kt`, `TcpPeerVpnService.kt`): disables `allowBypass()` on the `VpnService.Builder` without using Android's native "Block connections without VPN" setting, while preserving direct local network access.

## [1.0-beta.130] - 2026-12-15

### Added
- Implement full DHCPv6-PD client lifecycle (`RENEW`, `REBIND`, `RELEASE`, `OPT_STATUS_CODE` handling, `T1`/`T2`/`IAID` tracking, and `T1`-aware refresh loop) in `pd.py` and `server.py`.
- Expand `tcppeer --help` and `tcppeer-devices --help` with all subcommands, flags, `--change-settings` sections/keys, and examples, and update `README.md`.

### Fixed
- Match IPv4 All Peers multicast strictly against each active subnet's broadcast address (`<subnet>.broadcast_address`, e.g. `172.16.255.255` for `/16`, `10.50.0.255` for `/24`) instead of any address ending in `.255` (`packet.py`, `server.py`, `client.py`, `TcpPeerProtocol.kt`, `TcpPeerVpnService.kt`).
- Drop inbound packets addressed to unassigned overlay IPs on the Exit Node instead of writing them back to `tcppeer0` and triggering kernel ICMP `Redirect Host` loops (`server.py`).
- Re-allocate persisted peer IPv4 addresses from the new pool when the configured IPv4 subnet or prefix length changes, and block only the subnet broadcast address rather than all `.255` addresses in `/16`+ pools (`server.py`, `state.py`).

## [1.0-beta.129] - 2026-12-15

### Added
- Support in-band PeerNet All Peers UDP/ICMP(v6) multicast to `<PD>::616c:6c70:6565:7273` (`"allpeers"` in ASCII) and IPv4 `<subnet>.255` across Python Exit Nodes, Linux clients, and Android clients: originators fan out to all connected peers, intermediate nodes deduplicate and forward with `TTL/Hop Limit - 1`, and recipients rewrite destination to their local overlay IPv4/IPv6 so kernels/apps reply in unicast.
- Rename `TPCP/2 ADDR-REQ` to `TPCP/2 REQ-ADDR` across Python and Android (`protocol.py`, `address_negotiation.py`, `server.py`, `AddressNegotiation.kt`, `TcpPeerProtocol.kt`).
- Add `--change-settings KEY=VALUE ...` to `tcppeer` and `tcppeer-devices` CLIs to update Exit Node, Client, and Coordinator TOML settings (`cli.py`, `devices_cli.py`, `config.py`).

## [1.0-beta.128] - 2026-12-14

### Fixed
- Avoid caching `secondaryAddressAssignments` in `TcpPeerVpnService.handleSecondaryAddrControl()` before preconditions and `establishTunnel()` succeed (rolling back on failure so periodic `GET-ADDR` retries TUN reconfiguration).
- Remove stale IPv4/IPv6 default routes and revert `resolvectl` DNS on the Linux client when receiving `Default-Route: no` (`client.py`).

## [1.0-beta.127] - 2026-12-13

### Changed
- Use `TPCP/2 ADDR-REQ` for initial address acquisition and `TPCP/2 GET-ADDR` for the 30s periodic address refresh once addresses are already configured (`protocol.py`, `address_negotiation.py`, `server.py`, `client.py`, `TcpPeerProtocol.kt`, `AddressNegotiation.kt`, `TcpPeerVpnService.kt`).
- Replace SQLite `.db` persistence with CP1252 `.tpsf` (TCPeer Storage File) in `state.py`, `coordinator_state.py`, `config.py`, `configurator.py`, `cli.py`, and `server.py` (with automatic `.db` -> `.tpsf` migration, separate `addresses.tpsf` with full IPv6 prefix, and live-only `sessions`).
- Support multi-Exit-Node mesh & TPCP negotiation: secondary Exit Nodes and Linux/Android clients negotiate `TPCP/2 ADDR-REQ` / `GET-ADDR` (30s) with other online Exit Nodes to add secondary overlay addresses without removing their own/primary IPs, ignore `ADDR-INFO` from non-Exit-Node or non-target peers, and add `/32` + `/128` host routes for out-of-subnet mesh peers (`server.py`, `client.py`, `AddressNegotiation.kt`, `TcpPeerVpnService.kt`, `tests/test_multi_exit_node.py`, `AddressNegotiationTest.kt`, `TcpPeerProtocolTest.kt`).
- Immediately update the IPv6 PD prefix for offline devices stored in `addresses.tpsf` when the Exit Node prefix changes (`server.py`).
- Show `-` for offline peer IP columns in `tcppeer-devices list` (`coordinator.py`).

## [1.0-beta.126] - 2026-12-13

### Changed
- Replace inner DHCPv4 and ICMPv6 RS/RA address negotiation with stateless `TPCP/2 ADDR-REQ` / `ADDR-INFO` over the direct TCP stream (`protocol.py`, `server.py`, `client.py`, `TcpPeerProtocol.kt`, `AddressNegotiation.kt`, `TcpPeerVpnService.kt`).
- Generate random in-memory IPv4 (from `pool_start..pool_end`) and full-octet random IPv6 Interface IDs per active peer without SQLite DHCP leases, preserving each peer's 64-bit host ID across prefix changes, refreshing via `TPCP/2 ADDR-REQ` every 30s, and pushing proactive `ADDR-INFO` updates on PD/fallback transitions.
- Swap the Android `VpnService` TUN interface in place when `ADDR-INFO` changes without tearing down the direct TCP or Coordinator connections (`TcpPeerVpnService.kt`).
- Verify newly established direct connections 4 times with `TPCP/2 IS-TCP-ALIVE?` / `TCP-IS-ALIVE!` (2s per probe, dropping immediately if any probe including the first fails) on both Android and Linux.
- Randomly and independently select each peer's port from its 8-port pool in Coordinator `_select_pool_ports` (e.g. `7444 <-> 7445`, `7451 <-> 7444`) instead of always pairing identical indices.

## [1.0-beta.125] - 2026-12-12

### Fixed
- Send an immediate `TPCP/2 PING` on newly established direct data-plane streams with an 8s startup `PONG` timeout on both Android (`TcpPeerVpnService.kt`) and Linux (`server.py`) so CGNAT-killed/stale connections are detected immediately instead of waiting 55s.
- Rotate the active local direct port across the 8-port pool whenever a direct connection resets or dies within 15s of establishing (`TcpPeerVpnService.kt` and `server.py`), instead of resetting back to `direct_port` (`7444`).

## [1.0-beta.124] - 2026-12-10

### Added
- Enforce DNS-only resolution for the Coordinator hostname by default, and add a **"Use IPv4/IPv6 Coordinator Addresses"** `SettingsSwitchCard` toggle in Android (`MainActivity.kt`, `VpnConfiguration.kt`, `TcpPeerVpnService.kt`) and Linux (`config.py`, `configurator.py`, `transport.py`) with separate IPv4 and IPv6 fields where leaving either blank skips that address family.
- Support multiple simultaneous Client, Exit Node, and Coordinator instances on Linux (`tcppeer-server@.service`, `tcppeer-client@.service`, `tcppeer-coordinator@.service`, `--instance` in `cli.py`, per-TUN `admin_socket` and isolated per-TUN nftables tables in `exit_node.py`).
- Advertise `router_lifetime = 0` in IPv6 RAs when Exit Node internet forwarding is disabled (`exit_node.enabled = false`), instructing Linux and Android clients to keep PeerNet overlay routes only without sending default internet traffic through the tunnel.
- Allow customizing the IPv6 fallback `/64` prefix (including GUA prefixes) and the IPv4 fallback subnet (restricted to private RFC 1918 ranges) in `config.py` and `configurator.py`.

### Fixed
- Exclude all `tcppeer*` TUN interfaces in `discover_direct_ipv4` and `discover_direct_ipv6` (`server.py`) so multi-instance clients do not bind to another instance's overlay address.

## [1.0-beta.123] - 2026-12-08

### Fixed
- Keep continuous `PING`/`PONG` liveness readers on Android `endpointMappingSockets` instead of only reading every 15s, and refresh lost ports in place without dropping the port pool (`TcpPeerVpnService.kt`).
- Keep continuous `PING`/`PONG` readers on Linux `endpoint_mapping` sockets (`server.py`) and preserve `IPv4-Port-Pool`/`IPv6-Port-Pool` and primary `Mapped-IPv*-Port` when refreshing individual ports.

## [1.0-beta.122] - 2026-12-01

### Fixed

- Refresh the Android physical interface's addresses on each connection. If Android still reports a stable IPv6 address as tentative, verify that the kernel can bind it before choosing the coordinator transport.

## [1.0-beta.121] - 2026-11-27

### Fixed
- Prefer non-deprecated stable IPv6 addresses (`selectStableLinkAddresses`) in `TcpPeerVpnService.kt`, falling back to valid non-temporary addresses instead of dropping IPv6 completely when a stable IPv6 address is marked deprecated, and log raw `LinkAddress` flags when IPv6 discovery is empty.

### Post-release revision

- Retry DHCPv6 Prefix Delegation and require three consecutive failures before falling back to a ULA prefix.
- Drop initial TCP SYN packets to offline peers so clients can retry instead of receiving an immediate TCP reset.

## [1.0-beta.120] - 2026-11-27

### Fixed
- Restore the passive `DirectListener` in `connectMeshPeer` whenever `openActiveDirect` fails after closing a conflicting listener (`TcpPeerVpnService.kt`), fixing permanent loss of the IPv6 listener on older kernels during local mesh punches.

## [1.0-beta.119] - 2026-11-27

### Fixed
- Forbid coordinator connection fallback to IPv4 whenever both local IPv6 and coordinator IPv6 are available (`server.py` and `TcpPeerVpnService.kt`), enforcing TCPeer's strict IPv6-only-when-available policy.

## [1.0-beta.118] - 2026-11-20

### Changed
- Size the `TppPingSheet` bottom sheet dynamically to its content without extra bottom window-inset padding below the Stop button, scrolling only when content reaches the screen height, and replace `"peer readiness"` wording with `"peer to be ready"` (`MainActivity.kt`).

## [1.0-beta.117] - 2026-11-20

### Changed
- Remove the `Security note` card from the Android Home screen and replace overly verbose/`yet` status messages with concise PeerNet/TCP4/TCP6 connection status strings (`MainActivity.kt`, `TcpPeerRuntime.kt`, `TcpPeerVpnService.kt`).

## [1.0-beta.116] - 2026-11-20

### Fixed
- Allow a bounded 2-second retry window with 15–75 ms jitter after `ConnectionRefusedError` / `ConnectException` (`TCP RST`) during simultaneous open (`transport.py`, `TcpPeerVpnService.kt`), fixing LTE IPv6 and CGNAT early-SYN `RST` races while still failing fast on dead ports.
- Disable automatic IPv6 link-local (`fe80::`) address generation on Linux TUN interfaces via `addrgenmode none` and flush `scope link` addresses (`tun.py`), and advertise the Exit Node's GUA/ULA (`_active_server_ipv6`) instead of `fe80::1` in Router Advertisements (`server.py`, `ra.py`).
- Harden `HostIpv6Isolation` and `ExitNodeFirewall` (`exit_node.py`) to drop all non-TUN, non-loopback ingress destined to PeerNet IPv6 addresses (`iifname != "tcppeer0" iifname != "lo"`), blocking both LAN and internet ingress.

## [1.0-beta.115] - 2026-11-18

### Fixed
- Only trigger underlay address-change reconnects when the active IPv4 or stable IPv6 address actually in use by TCPeer disappears or changes, ignoring unrelated secondary addresses on the interface (both Python `server.py` and Android `TcpPeerVpnService.kt`).
- Never fall back to temporary or deprecated IPv6 addresses during endpoint discovery; only stable IPv6 addresses are registered and used (both Python `server.py` and Android `TcpPeerVpnService.kt`).

## [1.0-beta.114] - 2026-11-18

### Fixed
- Detect physical IPv4 and stable IPv6 address changes on the Exit Node (`server.py`) as well as the Linux client (`client.py`), and refresh `_direct_bind_ipv4`/`_direct_bind_ipv6` on every coordinator reconnect so updated local addresses and newly mapped public ports are always advertised.
- Include exact non-temporary (stable) IPv6 addresses in Android's `handleUnderlyingNetwork` signature and trigger endpoint rediscovery whenever stable local IPv4/IPv6 addresses change, even within the same `/64` prefix or before direct connection adoption.

## [1.0-beta.113] - 2026-11-16

### Fixed
- Override `getLocalPort()` and `getLocalAddress()` in `OsTcpSocket` so all 8 `ENDPOINT-QUERY` keepalive sockets (`7444`–`7451`) register under their actual local ports instead of overwriting key `-1` and leaving `7444`–`7450` without keepalive `PING`s.
- Reply with `PONG` to `PING` keepalives on coordinator `ENDPOINT-QUERY` connections and enforce the same `keepalive_seconds` + `CONTROL_PONG_TIMEOUT_SECONDS` (15s) liveness probe and timeout as the main control channel.
- Read `PONG` with a 15s timeout on every `ENDPOINT-QUERY` keepalive `PING` in both the Exit Node (`server.py`) and Android (`TcpPeerVpnService.kt`), closing and refreshing dead NAT mappings immediately instead of letting receive buffers or half-open sockets linger.
- Unify control and data-plane keepalives on `PING`/`PONG` (while continuing to accept legacy `KEEPALIVE` probes for backward compatibility).
- Align coordinator (`AUTH` and `ENDPOINT-QUERY`) and `ENDPOINT-QUERY` keepalive timers with the data plane: `PING` every 15s, 45s without `PONG` threshold, and 10s final probe timeout.

## [1.0-beta.112] - 2026-11-16

### Fixed
- Align `Start-After-Ms` fallback timing with synchronized `Start-Ms` in the coordinator so peers without an initial clock-offset sample do not fire 200ms early against NAPT66 or CGNAT.
- Send an immediate `PING` (`T1`) before `PUNCH-READY` on Android and retry transient `EADDRNOTAVAIL` across all 8 pool ports during endpoint discovery.

## [1.0-beta.111] - 2026-11-15

### Changed
- Rename `Public IPv4` and `Public IPv6` labels on the Peers detail sheet to `Principal Public IPv4` and `Principal Public IPv6` to reflect multi-port pool connections, and rename `IPv4`/`IPv6` columns in `tcppeer-devices list` to `PRINCIPAL IPv4`/`PRINCIPAL IPv6`.
- Remove the obsolete `Direct transport port` input field from Android Settings and the interactive Linux `tcppeer-configure` CLI now that direct connections manage the 8-port pool automatically.

## [1.0-beta.110] - 2026-11-15 — Big Update

### Added
- Pre-open an 8-port direct TCP pool (`7444`–`7451` by default) with persistent `ENDPOINT-QUERY` keepalive mappings and passive listeners on both `IPv4` and `IPv6`, advertising `IPv4-Port-Pool` and `IPv6-Port-Pool` during `REGISTER`.
- Measure NTP-style clock offset (`T1`/`T2`/`T3`/`T4`, selecting the lowest-RTT sample) over coordinator `PING`/`PONG` messages so peers fire simultaneous-open `SYN` packets at a synchronized physical `Start-Ms`.
- Measure new-flow `IPv4-Connect-Ms` during `ENDPOINT-QUERY` and automatically shift the lower-latency peer's `Start-Ms` in the coordinator to compensate asymmetric new-flow delays (such as router queuing or CGNAT latency differences).

### Changed
- Cycle `(family, peer_pair)` across clean pre-warmed ports (`Local-Port` / `Port`) in `PUNCH-GO` whenever a punch fails or drops early, avoiding `TCP_CONNTRACK_CLOSE` (`RST`) poisoning across dual-CGNAT paths.
- Abort `TCP4`/`TCP6` active connect retry loops immediately on `ECONNREFUSED` (`ConnectionRefusedError` / `ConnectException`) instead of hammering a `RST`-poisoned four-tuple.
- Update [README.md](README.md) with the 8-port pool, `ENDPOINT-QUERY` keepalive behavior, clock-offset synchronization, and new-flow latency compensation.

## [1.0-beta.109] - 2026-11-15

### Added
- Stagger coordinator `PUNCH-GO` delays to open server NAT before CGNAT `SYN`, including `peer_id`-based tie-breaking for same-tier Android peers.
- Add `PUNCH-SUCCESS` notification to release coordinator busy punch leases early.

### Changed
- Bind the Android VPN service dynamically to the active underlying network.
- Ensure immediate stream drain on `KEEPALIVE`/`PONG` and `TPP-PONG` responses.

### Fixed
- Fix mesh hole-punching synchronization, older kernel listener fallback, and Android UI connection state reporting.
- Keep the `IPv4` `ENDPOINT-QUERY` mapping socket alive with `PING` keepalive when connected over `IPv6` tunnels, and remove redundant native `TCP_KEEPALIVE` on active TPCP mapping sockets.
- Fix underlay reconnection loop when `IPv6` appears and omit local `IPv6` without a usable public `IPv6`.
- Fix simultaneous-open socket teardown with native `SO_LINGER`.

## [1.0-beta.102] - 2026-11-12

### Added
- Implement host and LAN isolation for the Android VPN client and block unsolicited LAN forward traffic into `TUN` with nftables overlay prefix isolation.
- Add `PORT` retry for `FIN-WAIT` cleanup and align advertised WAN endpoints with discovery.

### Fixed
- Send TCP `RST` on disconnected peer and stale direct socket teardown.
- Pass `Peer-ID` in `AUTH`, align registered public addresses with active endpoints, prefer stable `IPv6` addresses, and format `IPv6` transport endpoints with port brackets across CLI and Android.
- Fix false public `IPv6` advertisement and use `WIFI_MODE_FULL_HIGH_PERF` WifiLock for screen-off stability.

## [1.0-beta.96] - 2026-11-07

### Fixed
- Initialize `_peer_hosts` and `_direct_target_endpoints` on the Linux client and query known peers in `_accept_direct`.
- Resolve accepted direct and mesh peers dynamically via HMAC proof verification.

## [1.0-beta.95] - 2026-11-06

### Added
- Add mutual `HMAC-SHA256` challenge-response authentication (`AUTH` / `AUTH-PROOF`) to direct P2P connections.

### Changed
- Strip redundant fields from the direct P2P `AUTH` handshake and remove unused `Endpoint` and `Transport` fields from the coordinator device directory.
- Keep Linux peer transport and endpoint as `-` until a direct connection is established, and initialize endpoint mapping writers on the Linux client.

## [1.0-beta.94] - 2026-11-06

### Fixed
- Fix closed `OsTcpSocket` address lookups and stale mesh endpoint state.

## [1.0-beta.93] - 2026-11-06

### Fixed
- Require matching `IPv4` prefix length for local LAN candidates.

## [1.0-beta.92] - 2026-11-03

### Fixed
- Fix dual-stack TCP simultaneous open and use public Android `Os` sockets across underlay reconnects.

## [1.0-beta.91] - 2026-11-03

### Fixed
- Fix Android service shutdown and TCP punch retries.

## [1.0-beta.90] - 2026-11-02

### Fixed
- Prevent duplicate Android `TPP-PONG` replies and restore strict data-plane `PONG` liveness.

## [1.0-beta.89] - 2026-11-01

### Fixed
- Keep sleeping mobile TCP sessions established and keep Android VPN sessions responsive in background.

## [1.0-beta.88] - 2026-11-01

### Fixed
- Rediscover `IPv6` when underlay prefixes change.

## [1.0-beta.87] - 2026-10-31

### Fixed
- Keep Android coordinator sessions alive and send coordinator peer lists atomically.

## [1.0-beta.86] - 2026-10-30

### Fixed
- Allow startup during Android VPN handover.

## [1.0-beta.85] - 2026-10-29

### Added
- Bypass TCPeer VPN routing for Android Auto.

## [1.0-beta.84] - 2026-10-27

### Fixed
- Keep Android VPN sessions responsive during sleep and align direct punch retry windows.

## [1.0-beta.83] - 2026-10-24

### Fixed
- Fix Android liveness and underlay selection.

## [1.0-beta.82] - 2026-10-24

### Fixed
- Stabilize direct mesh sessions.

## [1.0-beta.81] - 2026-10-23

### Fixed
- Retry TCP simultaneous-open within the punch window and remove primary listener race during hole punch.

## [1.0-beta.79] - 2026-10-20

### Fixed
- Stabilize coordinated simultaneous open and prevent data-plane liveness deadlocks.

## [1.0-beta.77] - 2026-10-16

### Changed
- Release TCPeer 1.0 Beta 77 (`PeerNet` isolation from LAN).

## [1.0-beta.72] - 2026-09-25

### Added
- Add legacy Android launcher icons and support Android 6 and newer.

## [1.0-beta.70] - 2026-09-24

### Changed
- Enable Nagle on TCPeer sockets and move TPP monitoring into a bottom sheet.

### Fixed
- Recover direct peers, Android mesh, and underlay handovers across network changes.

## [1.0-beta.66] - 2026-09-21

### Added
- Integrate `TPP-PING`/`TPP-PONG` into TPCP direct streams.

## [1.0-beta.59 - 1.0-beta.65] - 2026-09-20

### Fixed
- Finalize Android VPN teardown reliably across Android 9+, make disconnect authoritative, close TUN stream owners on disconnect, disable always-on VPN retention, and prevent stale VPN resurrection.
