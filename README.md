# TCPeer

TCPeer is an experimental dual-stack Layer 3 peer-to-peer VPN built around direct TCP connections.

TCP is the outer transport used for VPN traffic. A lightweight coordinator provides authentication, peer discovery, endpoint registration, device synchronization, and coordinated TCP simultaneous-open.

The coordinator does **not** relay tunneled traffic.

Once a direct connection is established, original IPv4 and IPv6 packets are transferred directly between peers as a raw IP byte stream.

> [!IMPORTANT]
> TCPeer encrypts **both** coordinator control connections and **all** direct P2P/mesh tunnels end-to-end with post-quantum hybrid **`X25519MLKEM768` + `AES-256-GCM`**.
>
> Key derivation uses anti-MITM **`HKDF-SHA256(salt=password, ikm=shared_secret, info=transcript_hash)`**, so even an active man-in-the-middle cannot decrypt or forge `AUTH`, control frames, or tunneled packets without knowing the network password.

---

## Features

TCPeer currently provides:

- Direct peer-to-peer TCP transport
- TCP over IPv4 and IPv6
- Coordinator-assisted peer discovery
- Separate IPv4 and IPv6 endpoint registration
- TCP simultaneous-open / TCP hole punching
- Post-quantum hybrid **`X25519MLKEM768` + `AES-256-GCM`** encryption (pure Python + pure Kotlin, zero C/JNI/OpenSSL 3.5) on both coordinator control and all P2P/mesh direct tunnels
- Anti-MITM `HKDF-SHA256(salt=password, ikm=shared_secret, info=transcript_hash)` key derivation with constant-time `Password` verification inside the encrypted channel (no cleartext fallback, no legacy `AUTH-CHALLENGE`/`AUTH-PROOF`)
- Coordinator-driven `Port-Guesses` only (clients never fabricate port guesses on EIM peers)
- Raw IPv4 and IPv6 Layer 3 tunneling
- In-band TPCP data-plane keepalive
- Linux TUN interface
- Native Android `VpnService` client
- Stateless TPAP/1 (TCPeer Address Protocol) over TPCP/2 with separate IPv4/IPv6 negotiation (`TPAP-GET` / `TPAP-REPLY` with `IP-Protocol: IPv4 | IPv6`, 30s refresh, and proactive `block-change` pushes)
- Live 15s config reload on Linux Server and Client (`server.toml` / `client.toml`) so subnet, prefix, DNS, and Exit Node changes apply without restarting services
- In-band PeerNet All Peers UDP/ICMP(v6) multicast to `<PD>::616c:6c70:6565:7273` (`allpeers` in ASCII) and `<ipv4_subnet>.broadcast_address` (e.g. `172.16.255.255` for `/16`, `10.50.0.255` for `/24`)
- Custom IPv4 PeerNet subnet sizes (`/16`, `/24`, etc.) with automatic random re-allocation when changing blocks or prefix lengths
- CLI settings management via `tcppeer --change-settings` and `tcppeer-devices --change-settings`
- Multi-Exit-Node mesh & secondary TPAP/1 over TPCP/2 address negotiation (preserving own/primary IPs, with `/32` and `/128` fallback mesh routes)
- Full DHCPv6 Prefix Delegation client (`SOLICIT`/`REQUEST`/`RENEW`/`REBIND`/`RELEASE` with `T1`-aware refresh, preserving 64-bit peer host IDs across prefix changes including offline `addresses.tpsf`)
- Automatic upstream DNS discovery (delivered via TPAP/1 `TPAP-REPLY`)
- Android **Block VPN Bypass** option (disables `allowBypass()` when enabled while preserving direct local network access)
- IPv4 and IPv6 forwarding
- NAT44
- NAT66
- nftables integration
- Optional nftables software flow offload
- Linux exit-node operation (with optional no-internet mode sending `Default-Route: no`)
- Customizable IPv4 RFC 1918 fallback subnets and IPv6 ULA/GUA `/64` fallback prefixes
- Multiple simultaneous Coordinator, Server / Exit Node, and Client instances on Linux (`@.service` systemd units, `--instance`, isolated per-TUN nftables tables)
- DNS-only Coordinator resolution by default, or optional manual IPv4/IPv6 Coordinator addresses
- Persistent CP1252 `.tpsf` (TCPeer Storage File) server and coordinator state (`state.tpsf` + `addresses.tpsf`)
- Device/peer synchronization
- Proactive TCP RST injection for active flows when a peer goes offline
- Automatic Android reconnection
- TPP / TCPPeerPing and `IS-TCP-ALIVE?` / `TCP-IS-ALIVE!` startup liveness over TPCP/2
- Coordinator-local administration (`tcppeer-devices`)
- Interactive Linux configuration (`configure.py`)
- systemd services

---

# Architecture

A normal TCPeer deployment consists of:

1. A coordinator
2. A Linux server / exit node
3. One or more Android or Linux clients

```text
                         CONTROL PLANE

                   +----------------------+
                   |     Coordinator      |
                   |                      |
                   | Authentication       |
                   | Peer discovery       |
                   | Endpoint discovery   |
                   | Connection sync      |
                   | Device state         |
                   +----------+-----------+
                              |
                    TCP control connections
                         /            \
                        /              \
                       /                \
          +-----------+----+       +----+-------------+
          | Android Client |       | Linux Server     |
          | VpnService     |       | / Exit Node      |
          +-----------+----+       +----+-------------+
                      \                 /
                       \               /
                        \             /
                    direct TCP4 / TCP6
                             |
                             |
                         DATA PLANE
                             |
                   raw IP packets
```

The coordinator participates only in the control plane.

Actual VPN packets travel directly between peers.

There is no coordinator traffic relay.

Mapped endpoints are refreshed after a failed punch, and Linux replenishes the
pre-bound candidate consumed by every attempt. A stale NAPT mapping therefore
causes a new coordinated attempt instead of requiring a service restart.

---

# Direct transport

TCPeer uses **TCP** as its outer transport.

It does not use an outer:

- UDP tunnel
- QUIC tunnel
- HTTP/3 tunnel
- WebRTC tunnel
- WireGuard transport
- coordinator packet relay

A direct connection can use:

```text
TCP4
```

or:

```text
TCP6
```

The IP family of the outer TCP connection is independent of the IP family of the tunneled packet.

For example:

```text
Outer connection:

IPv6
  |
 TCP
  |
  +-- raw IPv4 packet
  +-- raw IPv6 packet
```

---

# Raw-IP data stream

TCPeer adds no DATA frame, magic, length prefix, or per-packet metadata. Each validated IPv4 or IPv6 packet read from TUN is written byte-for-byte to the direct TCP stream. Packet boundaries come from the IP headers already present in the stream: IPv4 uses `Total Length`, while IPv6 uses its fixed 40-byte header plus `Payload Length`.

Adjacent packets may be coalesced into one operating-system TCP write so the
kernel can use larger segments and transport offloads efficiently. This is
write batching, not protocol framing: every inner packet remains unchanged and
the receiver still separates packets exclusively from their IP length fields.
Android bounds batching to a short interval and flushes payload-free TCP control
packets immediately so inner ACK, SYN, and FIN feedback is not delayed.

TPCP liveness and TPP messages share the direct TCP stream as independent top-level ASCII messages:

```text
TPCP/2 PING\r\n
\r\n
```

The receiver answers with a top-level `TPCP/2 PONG` message. This traffic keeps stateful NAT mappings active and makes a dead direct path observable even when no tunneled packets are being exchanged. TPP uses the same top-level TPCP syntax with the distinct `TPP-PING` and `TPP-PONG` commands. Detection is unambiguous from the first byte: high nibble `4` means IPv4, high nibble `6` means IPv6, and ASCII `T` begins TPCP. No DATA framing is used.

For graceful connection teardown across Coordinator, Endpoint-Mapping (`ENDPOINT-QUERY`), Exit Node Direct, and Mesh links, the closing peer sends `TPCP/2 BYE!` and waits up to 15 seconds (keeping Android's foreground service alive in the background during disconnect if needed) for `TPCP/2 BYE-ACK`. Upon receiving `BYE!`, the peer immediately replies with `TPCP/2 BYE-ACK` and terminates the TCP socket with `TCP RST` (`SO_LINGER(1, 0)`). After receiving `BYE-ACK` (or after the 15-second timeout), the initiator also terminates the socket with `TCP RST`. `RST` / early-close events are only treated as errors when the `BYE!` handshake did not occur.

---

## IPv4 DATA validation

The first nibble identifies IPv4:

```text
Version = 4
```

The IPv4 header contains the 16-bit:

```text
Total Length
```

field.

That value describes the complete IPv4 packet.

Conceptually:

```text
+----------------------+
| IPv4 header          |
|                      |
| Total Length = N     |
+----------------------+
| Remaining IPv4 data  |
|                      |
+----------------------+

Complete packet = N bytes
```

TCPeer uses this value to validate and trim the packet obtained from TUN before writing it directly to TCP.

IPv4 options are naturally included because `Total Length` covers the complete IPv4 packet.

---

## IPv6 DATA validation

IPv6 uses a fixed 40-byte base header.

The base header contains:

```text
Payload Length
```

For ordinary IPv6 packets, the complete packet length is therefore:

```text
40 + Payload Length
```

Conceptually:

```text
+----------------------+ 40 bytes
| IPv6 base header     |
|                      |
| Payload Length = N   |
+----------------------+
| IPv6 payload         | N bytes
+----------------------+

Complete packet = 40 + N bytes
```

TCPeer validates this length before writing the packet to the raw-IP stream.

---

# Inner protocols

The raw-IP data plane is not limited to TCP payloads.

TCPeer carries complete Layer 3 packets.

Examples include:

```text
IPv4 / TCP
IPv4 / UDP
IPv4 / ICMP
IPv4 / SCTP
IPv4 / DCCP

IPv6 / TCP
IPv6 / UDP
IPv6 / ICMPv6
IPv6 / SCTP
IPv6 / DCCP
```

TCPeer does not need to convert the inner transport header into separate metadata.

For example, an IPv6/TCP packet remains:

```text
+-------------------+
| IPv6 header       |
+-------------------+
| TCP header        |
+-------------------+
| TCP payload       |
+-------------------+
```

The complete byte sequence is transferred as the inner IPv6 packet.

The same principle applies to UDP, ICMP, ICMPv6, SCTP, DCCP, DNS, and other protocols carried inside IPv4 or IPv6. TPP and TPCP/2 address/liveness controls are top-level ASCII frames on the direct stream rather than inner IP packets.

---

# Packet path

## Android -> Linux

```text
Android application
        |
        v
Android IP stack
        |
        v
VpnService TUN
        |
        v
inner IP packet
        |
        v
raw IP packet
        |
        v
direct TCP connection
        |
        v
raw IP stream parser
        |
        v
inner IP packet
        |
        v
Linux tcppeer0
        |
        +------> routed network
        |
        +------> exit-node forwarding
        |
        +------> Internet
```

No TCPeer DATA framing is inserted between the two TUN endpoints; TCPD is not used.

---

## Linux -> Android

```text
Linux tcppeer0
        |
        v
inner IP packet
        |
        v
raw IP packet
        |
        v
direct TCP connection
        |
        v
raw IP stream parser
        |
        v
inner IP packet
        |
        v
Android VpnService TUN
        |
        v
Android IP stack
```

---

# Control plane vs data plane

TCPeer intentionally separates the control plane from the data plane.

## Control plane

The coordinator is responsible for information such as:

```text
Authentication
Peer registration
Peer discovery
Endpoint discovery
Device synchronization
Direct-connection coordination
Keepalive
Administration
```

Control-plane messages have their own protocol.

They are not inner IP packets.

### TCPeer Control Protocol

**TPCP** means **TCPeer Control Protocol**. It is TCPeer's application-layer
control protocol and is shared by Coordinators, Exit Nodes, Linux Clients, and
Android Clients. TPCP gives every implementation the same vocabulary and
state transitions for joining a PeerNet and arranging direct peer-to-peer
connections.

TPCP runs over a persistent TCP control connection between each peer and the
Coordinator. Messages are ASCII blocks terminated by an empty CRLF line,
encrypted end-to-end inside `AES-256-GCM` records after the `KEM-HELLO` /
`KEM-REPLY` (`X25519MLKEM768`) handshake. The first line contains the TPCP
wire-version identifier and a command; the remaining lines contain
command-specific `Name: Value` fields. The wire version is deliberately not
fixed in this document because it can change as the control protocol evolves.
Peers must use a mutually compatible version; an unsupported identifier is
rejected instead of being interpreted as a different message format.

TPCP is responsible for:

- Performing the `X25519MLKEM768` handshake (`KEM-HELLO` / `KEM-REPLY`) and validating `AUTH` passwords inside the encrypted `AES-256-GCM` channel
- Associating a Peer ID with an authenticated PeerNet
- Registering device name, platform, role, local and mapped address candidates, and overlay address information
- Reporting observed public IPv4 and IPv6 endpoints
- Distributing local and public connection candidates
- Coordinating TCP simultaneous-open and TCP hole punching
- Exchanging readiness and start signals for direct connections
- Negotiating PeerNet IPv4 and IPv6 address information
- Synchronizing online and offline device state
- Maintaining control-connection liveness with keepalives
- Reporting protocol errors and orderly disconnects

The Secret Key is never sent unencrypted. After `KEM-HELLO` / `KEM-REPLY`
establishes the `X25519MLKEM768` shared secret, both sides derive directional
`AES-256-GCM` keys with `HKDF-SHA256(salt=password, ikm=shared_secret,
info=transcript_hash)`. Only inside that encrypted channel do peers exchange
`AUTH` with the network password, which is verified in constant time. This
protects confidentiality and integrity of both control metadata and tunneled
data against passive observers and active MITM attackers.

The Coordinator uses TPCP only as a control-plane rendezvous point. It can
authenticate peers, observe their endpoints, select candidates, and tell both
sides when to begin simultaneous-open, but it does not relay their tunneled
traffic. Losing the TPCP connection affects discovery, state synchronization,
and future connection coordination; it does not turn the Coordinator into a
data-plane path.

TPCP primarily operates on the Coordinator control connection (`:7443`).

When a direct peer connection is established using the coordinator-assigned random TCP port pools (`Port-Pool-IPv4` / `Port-Pool-IPv6`, 8 independent random ports in `10000`–`65535` per family per peer, with `:7444` strictly reserved for local control and never used for punching/probing), both peers first perform a symmetric post-quantum encrypted handshake directly over that TCP socket:

1. Each peer sends `KEM-HELLO` with its `Peer-ID`, `KEM-Alg: X25519MLKEM768`, `Cipher: AES-256-GCM`, and a fresh ephemeral `KEM-Pub` (`1216 bytes`: `ML-KEM-768 || X25519`).
2. Role assignment is deterministic (`my_peer_id < remote_peer_id` is the initiator), safe under TCP Simultaneous-Open. The responder encapsulates to the initiator's public key and replies with `KEM-REPLY` (`KEM-CT`, `1120 bytes`).
3. Both peers derive directional `AES-256-GCM` session keys using `HKDF-SHA256(salt=password, ikm=shared_secret, info=transcript_hash)` and wrap the socket in length-prefixed AEAD records (`[uint32_be length][ciphertext + 16B tag]`).
4. Inside the encrypted channel, both peers exchange `AUTH` (`Peer-ID` and `Password`) and verify the password in constant time. Only then is the direct TCP socket adopted as the active Layer 3 tunnel.

Once adopted, the direct data-plane connection additionally carries `PING`, `PONG`, `TPP-PING`, and `TPP-PONG` as top-level ASCII messages. Liveness messages detect expired NAT state and half-open connections; TPP messages measure the direct peer path.

## Data plane

After direct connectivity and mutual authentication are established, the peer-to-peer data stream carries:

```text
raw binary IPv4/IPv6 packets, interleaved with top-level TPCP liveness and TPP messages
```

There is no TCPD translation layer between outer TCP and the inner IP packets.

---

# Coordinator

The coordinator handles TCPeer's control plane.

Its responsibilities include:

- Network authentication
- Peer authentication
- Peer registration
- Public endpoint observation
- IPv4 candidate registration
- IPv6 candidate registration
- Peer discovery
- Direct-connection coordination
- Device information synchronization
- Online/offline state
- Coordinator-local administration

The coordinator does **not** become the VPN data path.

If peers cannot establish the required direct connection, the coordinator does not become a packet relay.

---

# Authentication

Peers belonging to the same TCPeer network share a Secret Key (network password).

TCPeer uses post-quantum hybrid **`X25519MLKEM768` + `AES-256-GCM`** encryption and password-bound authentication on **both** the coordinator control connection and **all** direct peer-to-peer/mesh connections:

- **Coordinator control connection (`:7443`)**: The peer sends `KEM-HELLO` with a fresh ephemeral `X25519MLKEM768` public key (`1216 bytes`). The coordinator replies with `KEM-REPLY` (`1120-byte` ciphertext). Both sides derive directional `AES-256-GCM` keys with `HKDF-SHA256(salt=password, ikm=shared_secret, info=transcript_hash)`. The peer then sends `AUTH` (`Network`, `Peer-ID`, `Password`) **inside** the encrypted channel, and the coordinator verifies it in constant time.
- **Direct peer-to-peer / mesh connections (random `Port-Pool-IPv4` / `Port-Pool-IPv6`)**: Once the direct TCP socket connects (using the coordinator-assigned random 8-port pool per family in `10000`–`65535`, keeping `:7444` reserved strictly for control), both peers run the symmetric `KEM-HELLO` / `KEM-REPLY` handshake (`my_peer_id < remote_peer_id` is the initiator), wrap the stream in `AES-256-GCM` records with monotonic 64-bit sequence nonces/AAD, and mutually exchange and verify `AUTH` (`Peer-ID`, `Password`) inside the encrypted channel before adopting the socket for VPN traffic.

A fresh ephemeral `X25519MLKEM768` key pair is generated for every connection attempt on both the coordinator and direct P2P connections.

Because the network password is mixed into `HKDF-SHA256` as the salt alongside the transcript hash, an active MITM cannot derive the session keys or decrypt/forge traffic without knowing the Secret Key.

---

# TCP simultaneous-open

TCPeer can coordinate TCP simultaneous-open for direct connectivity through compatible NAT implementations.

Conceptually:

```text
Peer A                           Peer B
  |                                |
  | endpoint registration          |
  |------------------------------->|
  |                                |
  |        Coordinator             |
  |             |                  |
  |        synchronization         |
  |             |                  |
  |<------------+----------------->|
  |                                |
  |---- TCP SYN ----------->        |
  |        <----------- TCP SYN ----|
  |                                |
  |====== direct TCP stream =======|
```

Actual success depends on:

- NAT behavior
- Firewall behavior
- Source-port preservation
- Endpoint mapping behavior
- CGNAT behavior
- TCP simultaneous-open support
- Reachability between both peers

Restrictive or endpoint-dependent NAT implementations can prevent a direct connection.

---

# IPv4 and IPv6 direct connectivity

TCPeer tracks IPv4 and IPv6 direct endpoints independently.

A direct connection may therefore be:

```text
TCP4
```

or:

```text
TCP6
```

TCPeer prefers TCP6 for direct connections when both peers have usable IPv6 endpoints.

TCP4 remains available for networks where direct IPv6 connectivity is unavailable.

When the device has usable IPv6 and the coordinator resolves to IPv6, the
coordinator connection uses TCP6 without falling back to TCP4. A coordinator
session established over TCP4 skips IPv6 endpoint queries.

On each connection, Android refreshes the addresses on the selected physical
interface. If Android still reports a stable IPv6 address as tentative, TCPeer
checks whether the kernel can bind that address before using it to choose the
coordinator transport.

The inner VPN remains dual-stack regardless of which outer family is selected.

For example:

```text
TCP6 outer connection
        |
        +--- IPv4 inner traffic
        |
        +--- IPv6 inner traffic
```

is valid.

Likewise:

```text
TCP4 outer connection
        |
        +--- IPv4 inner traffic
        |
        +--- IPv6 inner traffic
```

is valid.

---

# Linux server

The Linux component provides the server side of the TCPeer Layer 3 tunnel.

It normally creates:

```text
tcppeer0
```

as a TUN interface.

The server can also operate as an Internet exit node.

Typical requirements:

- Linux
- Python 3.11+
- `/dev/net/tun`
- `ip`
- `nft`
- `sysctl`
- systemd for the provided service setup
- sufficient network privileges

---

# Linux client

Linux can also join a PeerNet as a non-routing client. It reuses the same TCP
endpoint discovery, TCP4/TCP6 simultaneous-open, deterministic direct-socket
arbitration, raw-IP stream, mesh, and TPP implementation as the Exit Node.

The selected `target_peer` must provide TPAP/1 over TPCP/2 address negotiation (`TPAP-GET` -> `TPAP-REPLY` with `IP-Protocol: IPv4 | IPv6`) so the client
can receive its overlay addresses. With `routing.use_exit_node = false`, only
the learned PeerNet IPv4 and IPv6 prefixes use `tcppeer0`; normal Internet and
DNS stay on the Linux host's upstream network. With it enabled, IPv4/IPv6
default routes and the received DNS servers use the selected Exit Node.

The Linux client remains direct-only: the coordinator authenticates and
coordinates TCP hole punching but never relays data, and an Exit Node does not
relay packets between two mesh peers that should have their own direct socket.

---

# Android client

The Android application is a native TCPeer client built around Android `VpnService`.

The Android client handles:

- Coordinator connection
- Authentication
- Peer discovery
- Direct TCP4/TCP6 establishment
- TUN/VPN configuration
- IPv4 routing
- IPv6 routing
- Raw-IP packet transfer
- Automatic reconnect
- Network-change handling
- Device information
- Traffic statistics
- TPP ping

The VPN socket used for TCPeer itself must remain outside the VPN route to prevent recursive tunneling.

Android's `VpnService.protect()` is used for this purpose.

---

# Android routing

TCPeer can install IPv4 and IPv6 routes through the Android VPN.

This allows the Linux peer to operate as an exit node.

Even when the Android option `Use Exit Node` is disabled, the Linux peer is
still required for address negotiation and routed TCPeer connectivity.

Disabling `Use Exit Node` only prevents normal internet traffic and exit-node
DNS from replacing the phone's own upstream connection. It does not remove the
need for a TCPeer server / exit node peer to assign IPv4 and IPv6 addresses.

Conceptually:

```text
Android application
       |
       v
default VPN route
       |
       v
TCPeer VpnService
       |
       v
protected direct TCP socket
       |
       v
physical Android network
       |
       v
Linux TCPeer server
       |
       v
Internet
```

The direct TCP socket itself is protected from the VPN so that TCPeer does not tunnel its own transport through itself.

---

# IPv4 and IPv6 addressing (TPAP/1 over TPCP/2)

TCPeer assigns IPv4 and IPv6 overlay addresses separately over the direct TCP stream using **TPAP/1** (TCPeer Address Protocol) inside **TPCP/2** instead of inner DHCPv4 or ICMPv6 RS/RA:

1. On initial connect, the client sends two `TPCP/2 TPAP-GET` messages (`Protocol: TPAP/1`, `IP-Protocol: IPv6` first and `IP-Protocol: IPv4` second, `Peer-ID`, `Mode: initial`).
2. The Exit Node assigns a random full-octet 64-bit IPv6 Interface ID (excluding `::616c:6c70:6565:7273`) combined with the active `/64` prefix and a random IPv4 host from `[ipv4] pool_start..pool_end` (excluding the subnet broadcast address), replying separately with `TPCP/2 TPAP-REPLY`:
   - `IP-Protocol: IPv6` (`Protocol: TPAP/1`, `Reason`, `IPv6`, `IPv6-Gateway`, `IPv6-Prefix`, `DNS-IPv6`, `Default-Route`)
   - `IP-Protocol: IPv4` (`Protocol: TPAP/1`, `Reason`, `IPv4`, `IPv4-Gateway`, `DNS-IPv4`, `Default-Route`)
3. Every 30 seconds, the client sends `TPAP-GET` (`IP-Protocol: IPv4` and `IPv6`) with `Mode: refresh` (`Current-IPv4` / `Current-IPv6`). Both Linux Server and Linux Client also reload their `.toml` config every 15 seconds, so changes to `[ipv4]`, `[ipv6]`, `[exit_node]`, or `[dns]` take effect immediately and push `TPAP-REPLY` (`Reason: block-change`) to connected peers.

When multiple Exit Nodes exist on a PeerNet, a secondary Exit Node negotiates an additional overlay address via `TPAP-GET` from the primary Exit Node without removing its own server IPs, and Linux/Android clients can likewise negotiate secondary `TPAP-REPLY` addresses with other online Exit Nodes while keeping their primary `target_peer` configuration intact.

### PeerNet All Peers Multicast

UDP and ICMP/ICMPv6 packets addressed to:

- **IPv6**: `<PD>::616c:6c70:6565:7273` (`"allpeers"` encoded in ASCII)
- **IPv4**: `<ipv4_subnet>.broadcast_address` (for example `10.50.0.255` on `/24` or `172.16.255.255` on `/16`)

are fanned out in-band strictly over direct peer TCP connections. Receiving peers deduplicate packets, deliver them locally by rewriting the destination address to their own local overlay IPv4/IPv6 so kernels and applications reply directly in unicast, and never propagate or forward them across other peers or through an Exit Node.

---

# DHCPv6 Prefix Delegation

The Linux TCPeer server can obtain an IPv6 prefix from its upstream network using DHCPv6 Prefix Delegation.

A delegated prefix can then be used for TCPeer's IPv6 network.

This allows TCPeer to provide routed IPv6 connectivity to VPN clients using upstream-delegated address space.

When a routable delegated prefix is available, IPv6 can operate without NAT66.

The server retries DHCPv6-PD and falls back to a ULA prefix only after three
consecutive failures.

When the configured topology requires translation, NAT66 can be enabled instead.

The exact behavior depends on the server configuration and upstream network.

---

# Exit node

The Linux server can operate as a TCPeer exit node.

Example configuration:

```toml
[exit_node]
enabled = true
nat44 = true
nat66 = true
software_flow_offload = true
```

When `enabled = true`, TCPeer configures:

- IPv4 forwarding
- IPv6 forwarding
- forwarding from the server TUN interface (e.g. `tcppeer0`)
- NAT44
- NAT66
- upstream-interface detection
- nftables rules
- optional software flow offload

If clients use directly routed IPv6 space, NAT66 can be disabled.

When `enabled = false` (**no-internet mode**), the server disables internet forwarding and NAT, and sends `Default-Route: no` in `TPCP/2 TPAP-REPLY` so Linux and Android clients only route PeerNet overlay prefixes through the tunnel.

### Custom fallback prefixes

When DHCPv6-PD is unavailable (or disabled), the server's `[ipv4]` and `[ipv6]` sections allow customizing:

- **Fallback IPv4 subnet**: any private RFC 1918 range (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`)
- **Fallback IPv6 `/64` prefix**: any unicast `/64` prefix, including both ULA (`fc00::/7`) and GUA prefixes

---

# NAT44 and NAT66

TCPeer uses nftables for forwarding and NAT.

For the default `tcppeer0` interface, TCPeer-managed tables include:

```text
tcppeer_forward
tcppeer_nat44
tcppeer_nat66
```

Additional instances on the same host use isolated per-TUN tables (`tcppeer_<tun>_forward`, `tcppeer_<tun>_nat44`, `tcppeer_<tun>_nat66`) so multiple servers do not overwrite each other's rules.

NAT rules apply to traffic arriving through the TCPeer TUN according to the configured exit-node behavior.

This also allows routed traffic behind a TCPeer peer to be handled where supported by the deployment.

---

# Software flow offload

TCPeer can optionally configure nftables software flow offloading.

Example:

```toml
[exit_node]
software_flow_offload = true
```

When supported by the kernel and current networking topology, eligible forwarded flows can enter an nftables flowtable.

If software flow offload cannot be used, normal forwarding remains available.

---

# DNS

TCPeer can discover DNS servers from the Linux server's active upstream network.

`TPCP/2 TPAP-REPLY` delivers discovered IPv4 and IPv6 DNS servers (`DNS-IPv4` / `DNS-IPv6`) to clients.

An empty configured DNS list can be used when automatic discovery is desired.

Example:

```toml
[ipv6]
dns = []
```

DNS itself receives no special TCPeer data framing.

A DNS packet remains an ordinary IPv4 or IPv6 packet in the tunnel.

---

# TPP / TCPPeerPing

TCPPeerPing, abbreviated **TPP**, is TCPeer's direct-path latency protocol. The
current protocol is carried as top-level TPCP messages on an established direct
TCP4 or TCP6 stream. It does not synthesize an inner IP packet and does not pass
through the TUN.

A probe and its reply use the existing TPCP version prefix:

```text
TPCP/2 TPP-PING\r\n
Identifier: 42\r\n
Timestamp-Ns: 123456789\r\n
\r\n

TPCP/2 TPP-PONG\r\n
Identifier: 42\r\n
Timestamp-Ns: 123456789\r\n
\r\n
```

`Identifier` and `Timestamp-Ns` are non-negative signed 64-bit decimal integers. The
receiver echoes both fields in `TPP-PONG`; the sender matches the identifier and
calculates RTT from its local monotonic clock. The direct stream itself identifies
the target peer, so TPP needs no overlay source or destination address. This also
makes the same implementation work over both TCP4 and TCP6.

`TPP-PING`/`TPP-PONG` are deliberately distinct from the Coordinator and
data-plane `PING`/`PONG` liveness probes: TPP produces a user-visible
measurement, while keepalive only verifies stream liveness. The Android app and
Linux CLI provide continuous TPP latency measurements for connected peers.

## Historical TPP format

Through TCPeer 1.0 Beta 65, TPP was an inner IPv6 protocol using Next Header 99
and the binary magic `TPP1`. Those probes were injected as IPv6 packets and were
therefore IPv6-only. The current TPCP-integrated format replaced that wire format;
legacy Next Header 99 probes are no longer generated or interpreted by TCPeer.

---

# Device information

TCPeer synchronizes information about known peers.

The Android interface can expose information such as:

- Peer ID
- Online/offline state
- Role
- Platform
- Direct transport
- TCP4/TCP6 state
- Principal Public IPv4
- Principal Public IPv6
- TCPeer IPv4
- TCPeer IPv6
- Direct endpoint
- Traffic counters
- Last-seen information

---

# Persistent state

The Linux server stores runtime information in CP1252-encoded `.tpsf` (TCPeer Storage File) files (automatically migrating legacy `.db` SQLite files on startup).

The default state files are:

```text
/var/lib/tcppeer/server/state.tpsf
/var/lib/tcppeer/server/addresses.tpsf
```

Persistent information can include:

- Peers and device display names
- Byte counters
- Overlay address assignments (`addresses.tpsf`, storing IPv4 and full IPv6 with prefix)

Direct connection transport, endpoint states, and active `sessions` are ephemeral: on disconnect or daemon restart, `sessions` are cleared and direct connection state is reset to `-` until a direct P2P session is actively established and authenticated.

Live TCP connections naturally do not survive a process restart.

After restart, TCPeer reconnects to the coordinator and performs discovery/direct-connection establishment again.

The coordinator separately persists its known-device directory in:

```text
/var/lib/tcppeer/coordinator/state.tpsf
```

Peer ID, display name, role, platform, last public IPv4/IPv6 candidates, overlay
addresses, and last-seen time survive a coordinator restart. Loaded
entries start offline and become online only after authentication and
registration complete again.

---

# Coordinator administration

The coordinator provides a local administrative Unix socket.

Typical path:

```text
/run/tcppeer/coordinator-admin.sock
```

Use the installed `tcppeer-devices` command instead of editing `.tpsf` files directly:

```bash
sudo tcppeer-devices list
sudo tcppeer-devices --instance 2 list
sudo tcppeer-devices remove PHONE_PEER_ID
sudo tcppeer-devices remove PHONE_PEER_ID --network home --yes
sudo tcppeer-devices --change-settings port=7453 stale_after_seconds=90
sudo tcppeer --change-settings ipv4.subnet=172.16.0.0/16 ipv4.server=172.16.0.1 ipv4.pool_start=172.16.0.10 ipv4.pool_end=172.16.255.250
```

Run `tcppeer --help` or `tcppeer-devices --help` for the full list of supported `--change-settings` sections and keys.

Removal asks for confirmation unless `--yes` is provided. If the Peer-ID is
present in more than one PeerNet, `--network` resolves the ambiguity. Removing
an online device first detaches its active coordinator session, then deletes
its persistent record. It does not delete or relay VPN packets.

The underlying local protocol also accepts:

```text
DELETE NETWORK PEER_ID
```

This administrative interface belongs to the control plane.

It is not used to carry tunneled packets.

---

# Default ports

Typical defaults are:

| Purpose | Protocol | Port |
|---|---|---:|
| Coordinator | TCP | 7443 |
| Local peer control port (reserved) | TCP | 7444 |
| Direct / mesh punch pools (`Port-Pool-IPv4` / `Port-Pool-IPv6`) | TCP | 8 random ports per family (`10000`–`65535`) |

`:7443` and `:7444` are configurable. The coordinator assigns separate, non-overlapping random 8-port pools for IPv4 and IPv6 in `ENDPOINT-INFO`, never selects `:7444` for punching or inbound SYN probes, and uses slot 0 of each family's pool as its primary public punch port.

TCPeer does not require an outer UDP data-plane port.

---

# Installation

Clone or extract the TCPeer source tree and enter the repository:

```bash
cd TCPeer
```

Install the Python package:

```bash
sudo python3 -m pip install . --break-system-packages
```

To force replacement of an existing installation:

```bash
sudo python3 -m pip install . \
  --break-system-packages \
  --force-reinstall
```

---

# `tcppeer.egg-info` permission problem

If installation fails with an error similar to:

```text
error: Cannot update time stamp of directory 'src/tcppeer.egg-info'
```

remove the generated metadata and reinstall:

```bash
sudo rm -rf src/tcppeer.egg-info

sudo python3 -m pip install . \
  --break-system-packages \
  --force-reinstall
```

---

# Interactive configuration

TCPeer includes an interactive Linux configurator.

Run:

```bash
sudo python3 configure.py
```

Typical configuration files include:

```text
/etc/tcppeer/coordinator.toml
/etc/tcppeer/server.toml
/etc/tcppeer/client.toml
```

The configurator also supports:

- **DNS-only vs manual Coordinator addressing**: resolves the Coordinator hostname via DNS by default, or lets you specify manual IPv4 and/or IPv6 Coordinator addresses (leaving either blank skips that address family).
- **Multiple instances on the same host**: if a default config already exists, `configure.py` prompts for an instance name/number (e.g. `2`), writes `<component>-<instance>.toml`, auto-increments the direct/listen port by `+10` without prompting, picks the next free `tcppeerN` TUN interface and `/run/tcppeer/<tun>-admin.sock`, and installs the matching systemd template unit (`tcppeer-coordinator@.service`, `tcppeer-server@.service`, or `tcppeer-client@.service`, e.g. `sudo systemctl restart tcppeer-client@2`).

---

# Coordinator service

Restart:

```bash
sudo systemctl restart tcppeer-coordinator
```

Status:

```bash
sudo systemctl status tcppeer-coordinator --no-pager -l
```

Follow logs:

```bash
sudo journalctl -f -u tcppeer-coordinator
```

---

# Server service

Restart:

```bash
sudo systemctl restart tcppeer-server
```

Status:

```bash
sudo systemctl status tcppeer-server --no-pager -l
```

Follow logs:

```bash
sudo journalctl -f -u tcppeer-server
```

Inspect recent logs:

```bash
sudo journalctl -u tcppeer-server -n 200 --no-pager
```

---

# Linux client service

```bash
sudo systemctl status tcppeer-client --no-pager -l
sudo journalctl -f -u tcppeer-client
```

`configure.py` offers **Coordinator**, **Exit Node / Server**, and **Client**.
It installs the matching configuration and unit. Installing the Python project
also installs `tcppeer-devices` and `tcppeer-client`.

---

# Inspecting the Linux tunnel

Show the TCPeer TUN interface:

```bash
ip address show tcppeer0
```

IPv4 routes:

```bash
ip -4 route
```

IPv6 routes:

```bash
ip -6 route
```

nftables:

```bash
sudo nft list ruleset
```

Forwarding:

```bash
sysctl net.ipv4.ip_forward
sysctl net.ipv6.conf.all.forwarding
```

---

# Building the Android application

TCPeer's Android application is built with Gradle.

Requirements include:

- JDK 17
- Android SDK
- Gradle wrapper from the repository

Build the debug APK:

```bash
./gradlew assembleDebug
```

A successful build ends with:

```text
BUILD SUCCESSFUL
```

The APK is generated at:

```text
android-app/build/outputs/apk/debug/android-app-debug.apk
```

Run Android unit tests and build:

```bash
./gradlew \
  :android-app:testDebugUnitTest \
  :android-app:assembleDebug
```

---

# Installing the Android APK

Using ADB:

```bash
adb install -r \
  android-app/build/outputs/apk/debug/android-app-debug.apk
```

Or copy the APK to the Android device and install it there.

---

# Android configuration

Typical Android configuration contains:

```text
Coordinator DNS Name (or Use IPv4/IPv6 Coordinator Addresses switch + IPv4/IPv6 fields)
Coordinator Port
PeerNet Name
Use Exit Node switch
Target / Preferred Peer ID
Protected Secret Key
Tunnel MTU
```

By default, Android resolves the Coordinator strictly via DNS. Enabling the **Use IPv4/IPv6 Coordinator Addresses** switch reveals separate IPv4 and IPv6 Coordinator fields; leaving either blank skips that address family.

The network name and Secret Key must match the coordinator configuration.

The target peer identifies the Linux server / exit node used by the Android client.

This remains necessary even when `Use Exit Node` is disabled, because the
Android client still needs that peer to negotiate and receive its VPN IPv4 and
IPv6 addresses.

---

# Peer ID and Device Name

TCPeer keeps two different names for every device:

- **Peer ID** is the stable protocol identity. The coordinator keys its
  persistent record by `Network + Peer ID`. Authentication, address leases,
  direct-connection arbitration, mesh sessions, TPP targets, and the target
  Exit Node all use this value.
- **Device Name** is the human-readable label shown in the Android Peers screen
  and by the `tcppeer` CLI. It may be changed without changing protocol
  identity.

Renaming a Device Name updates the existing coordinator record. It does not
create another peer, change its leases, or change its Peer ID. Conversely,
changing or losing a Peer ID makes the coordinator see a new device; the old
Peer ID remains as an offline persisted device until an administrator removes
it with `tcppeer-devices`.

## Linux Client identity

The configurator does not ask for a Client Peer ID. On the first Client
configuration it generates:

```text
linux_client-<UUID>
```

The UUID is random and the complete generated value is written to:

```text
/etc/tcppeer/client.toml
```

Running `configure.py` again reuses the Peer ID already stored in that file.
This prevents reconfiguration from creating a duplicate device. Removing the
configuration before running the configurator causes a new random Peer ID to
be generated.

The Linux Client's initial Device Name is the hostname. A renamed Device Name
is stored in the Client state database and survives service restarts and
reconfiguration. Use the following command to restore the current hostname as
the visible name:

```bash
tcppeer rename --automatic
```

## Linux Server / Exit Node identity

The configurator does not ask for a Server Peer ID. It derives the Peer ID from
the Linux hostname, limited to 64 printable ASCII characters:

```text
<hostname>
```

If no usable hostname exists, the fallback is:

```text
linux_server-<UUID>
```

The resulting identity is written to `/etc/tcppeer/server.toml` and printed at
the end of configuration. Because normal Server identity is hostname-based,
changing the hostname and regenerating the configuration may create a new Peer
ID. The Server Device Name also defaults to the hostname and can be renamed
independently with `tcppeer rename`.

## Android identity

Android does not expose an editable Peer ID field. On the first application
configuration TCPeer generates:

```text
android-<first 12 characters of a random UUID>
```

The value is committed to the app's private preferences and reused across VPN
disconnects, application restarts, device reboots, configuration changes, and
ordinary APK upgrades. Clearing TCPeer's application data or uninstalling it
removes that stored identity, so the next launch generates a new Peer ID and
the coordinator treats it as a new device.

The automatic Android Device Name is selected in this order:

1. Android's configured device name
2. Bluetooth device name
3. Hardware model name
4. `Android device` as a final fallback

The Peers screen can replace the visible name with a custom Device Name or
restore the automatic value. Neither operation changes the stored Android Peer
ID.

## Selecting an Exit Node

Fields that select a peer, including the Android `Target Peer ID` and the Linux
Client's configured target, require the stable Peer ID rather than the Device
Name. Device Names are allowed to change and do not have to be unique; Peer IDs
must remain unique inside a PeerNet.

---

# Linux CLI

The TCPeer CLI can inspect server state.

Examples:

```bash
tcppeer --config /etc/tcppeer/server.toml status
```

```bash
tcppeer --config /etc/tcppeer/server.toml peers
```

```bash
tcppeer --config /etc/tcppeer/server.toml leases
```

```bash
tcppeer --config /etc/tcppeer/server.toml sessions
```

```bash
tcppeer --config /etc/tcppeer/server.toml addresses
```

```bash
tcppeer --config /etc/tcppeer/server.toml transport
```

```bash
tcppeer --config /etc/tcppeer/server.toml stats
```

On a Linux Client, `tcppeer` automatically uses `/etc/tcppeer/client.toml`
when no server configuration exists:

```bash
tcppeer status
tcppeer peers
tcppeer ping "Device name"
tcppeer --peer-id ping PEER_ID
tcppeer rename "My device name"
tcppeer rename --automatic
```

For commands that select or display peers:

```text
(--peer-id: Optional. Use Peer ID instead of Device Name.)
```

`tcppeer rename` changes only the device name shown by PeerNet clients. The
stable Peer ID from the Linux configuration remains unchanged, so leases,
authentication, mesh identity, and the coordinator's persisted record are
updated in place instead of creating a second device.
Use `tcppeer rename --automatic` to restore the Linux hostname as the visible
device name.

The `tcppeer` CLI displays and accepts device names by default. Pass
`--peer-id` when you explicitly need stable Peer IDs, including when two
devices have the same visible name.

In `tcppeer peers`, the `TRANSPORT` and `ENDPOINT` columns reflect active, authenticated direct peer-to-peer connections (such as `TCP6 Direct` or `TCP4 Direct`). For peers that are offline or have not established an active direct tunnel yet, both fields are displayed as `-`.

An explicit Client configuration or named instance (`--instance`) is also accepted:

```bash
tcppeer --config /etc/tcppeer/client.toml status
tcppeer --instance 2 status
tcppeer --instance 2 peers
```

---

# Configuration overview

## Coordinator

Common coordinator configuration areas include:

| Section | Setting | Purpose |
|---|---|---|
| `listen` | `ipv4` | IPv4 listen address |
| `listen` | `ipv6` | IPv6 listen address |
| `listen` | `port` | Coordinator TCP port |
| `auth.networks` | network keys | TCPeer network Secret Keys |
| `runtime` | `log_level` | Logging |
| `runtime` | `max_message_size` | Control message limit |
| `runtime` | `keepalive_seconds` | Coordinator keepalive |
| `paths` | `state_db` | Persistent known-device database |

Typical coordinator port:

```text
7443/TCP
```

---

## Linux server

Common server configuration areas include:

| Section | Purpose |
|---|---|
| `coordinator` | Coordinator DNS/IP (`address`, `port`, `use_ips`, `ipv4`, `ipv6`) |
| `identity` | Network, Peer ID and Secret Key |
| `direct` | Direct TCP settings and target peer |
| `interface` | TUN interface and MTU |
| `exit_node` | Forwarding, NAT and flow offload |
| `ipv4` | IPv4 addressing and pool |
| `ipv6` | IPv6 addressing, PD and DNS |
| `paths` | Persistent `.tpsf` state and admin UNIX socket |
| `runtime` | Runtime/logging behavior |

Typical direct port pool (`direct_port` through `direct_port + 7`):

```text
7444-7451/TCP
```

For `Simultaneous-Open` across stateful NAT/CGNATs (including `RST`-sending CGNATs and NAPT66), peers pre-open `ENDPOINT-QUERY` keepalive mappings across the 8-port pool for the available address families (a TCP4 coordinator session skips IPv6 endpoint queries), run unified `PING`/`PONG` liveness (`15s` periodic `PING`, `45s` without `PONG`, `10s` final probe) and graceful `BYE!` -> `BYE-ACK` -> `TCP RST` teardown on both Coordinator (`AUTH` and `ENDPOINT-QUERY`) and data-plane streams, calibrate clock offset via `PING`/`PONG` (`T1`/`T2`/`T3`/`T4` min-RTT), and compensate new-flow `IPv4-Connect-Ms` delay via synchronized `Start-Ms` / `Local-Port` coordination.

## Linux client

| Section | Purpose |
|---|---|
| `coordinator` | Coordinator DNS/IP (`address`, `port`, `use_ips`, `ipv4`, `ipv6`) |
| `identity` | PeerNet, Peer-ID, and Secret Key |
| `direct` | TCP candidates, port, and address-assignment peer |
| `interface` | TUN name and MTU |
| `routing` | `use_exit_node` Internet/DNS policy |
| `paths` | Local `.tpsf` runtime state and admin UNIX socket |
| `runtime` | Logging |

---

# Raw-IP implementation

The sender validates the IP packet length and writes exactly that binary packet to the TCP stream. The receiver reads the first byte, selects IPv4, IPv6, or TPCP parsing, and obtains the remaining packet length from the native IP header. IPv4 `Total Length` and IPv6 `Payload Length` preserve boundaries even when TCP splits or coalesces stream segments.

Top-level `TPCP/2 PING` messages are sent every 15 seconds and receive a top-level `TPCP/2 PONG` (45 seconds without `PONG` triggers a final `PING` probe with a 10-second timeout). TPP probes use top-level `TPCP/2 TPP-PING` and `TPCP/2 TPP-PONG`. These commands are consumed by the direct-stream protocol parser and are never written to the TUN. Unknown TPCP commands, invalid IP versions, malformed lengths, or truncated packets close the direct connection.

The inner IPv4 or IPv6 packet remains intact, including transport headers, checksums, and application bytes. TCPeer performs no DATA encapsulation, header conversion, or reconstruction.

# MTU

The configured TUN MTU describes the exact raw inner IP packet. Only the underlay IP and TCP headers are added on the physical network.

# Performance

The raw-IP hot path performs only bounded IP-length validation. It does not need to:

```text
serialize TCPD
parse TCPD
convert IP metadata to ASCII
convert transport metadata to ASCII
reconstruct inner TCP headers
reconstruct inner UDP headers
reconstruct inner SCTP headers
reconstruct inner DCCP headers
convert the binary IP payload to text
recalculate inner transport checksums
```

On Android, the primary direct-stream reader reuses one maximum-size packet
buffer and writes only the valid IP packet range to the TUN. A copy is made
only when TUN backpressure requires queueing. This avoids per-packet allocation
and garbage-collection pressure on high-throughput connections.

The intended hot path is essentially:

```text
TUN
 |
 v
binary IP packet
 |
 v
raw IP stream writer
 |
 v
TCP stream
 |
 v
raw IP stream parser
 |
 v
binary IP packet
 |
 v
TUN
```

The actual throughput still depends on factors including:

- CPU performance
- Android `VpnService`
- TUN performance
- TCP congestion control
- TCP receive/send buffers
- outer network RTT
- packet sizes
- NAT/firewall behavior
- Wi-Fi or mobile-network performance
- kernel networking behavior

---

# Troubleshooting

## `Connection lost. Retrying`

Inspect the Linux side:

```bash
sudo journalctl -f -u tcppeer-server
```

Inspect the Android process:

```bash
logcat --pid=$(pidof com.tcppeer.android)
```

Both peers must run compatible TCPeer versions (raw-IP data plane + TPCP/2). Make sure both the Python package and Android APK are built/installed from the current source.

---

# Reinstalling the server after source changes

From the repository root:

```bash
sudo rm -rf src/tcppeer.egg-info
```

Then:

```bash
sudo python3 -m pip install . \
  --break-system-packages \
  --force-reinstall
```

Restart:

```bash
sudo systemctl restart tcppeer-server
```

Follow logs:

```bash
sudo journalctl -f -u tcppeer-server
```

---

# Rebuilding Android after source changes

```bash
./gradlew assembleDebug
```

APK:

```text
android-app/build/outputs/apk/debug/android-app-debug.apk
```

After installing the new APK, ensure the running Android application is actually the newly built version before debugging protocol incompatibilities.

---

# Direct connection debugging

Check server logs:

```bash
sudo journalctl -u tcppeer-server -n 200 --no-pager
```

Look for information about:

- Coordinator connection
- Endpoint registration
- Principal Public IPv4
- Principal Public IPv6
- Direct connection attempts
- TCP4
- TCP6
- Target Peer ID
- Connection establishment
- Connection closure

Also verify the relevant TCP direct port is reachable according to the network topology.

---

# IPv6 debugging

Inspect addresses:

```bash
ip -6 address
```

Inspect routes:

```bash
ip -6 route
```

Inspect TCPeer:

```bash
ip -6 address show tcppeer0
```

Inspect server logs:

```bash
sudo journalctl -u tcppeer-server -n 200 --no-pager
```

---

# IPv4 debugging

Inspect addresses:

```bash
ip -4 address
```

Routes:

```bash
ip -4 route
```

TCPeer:

```bash
ip -4 address show tcppeer0
```

---

# Exit-node debugging

Check forwarding:

```bash
sysctl net.ipv4.ip_forward
```

```bash
sysctl net.ipv6.conf.all.forwarding
```

Inspect nftables:

```bash
sudo nft list ruleset
```

Inspect default routes:

```bash
ip -4 route show default
```

```bash
ip -6 route show default
```

Inspect TCPeer logs:

```bash
sudo journalctl -u tcppeer-server -n 200 --no-pager
```

---

# Android debugging

Clear logcat:

```bash
logcat -c
```

Capture only the TCPeer process:

```bash
logcat --pid=$(pidof com.tcppeer.android) -v threadtime
```

Filter common TCPeer messages:

```bash
logcat -v threadtime | grep -iE 'TCPeer|TCPeerVpnService|ProtocolException'
```

Useful messages include:

```text
Direct IPV4 active connection established
Direct IPV6 active connection established
Connection failed
Connection lost
Retrying
```

---

# Development

Create a Python virtual environment:

```bash
python3 -m venv .venv
```

Activate it:

```bash
. .venv/bin/activate
```

Install the project for development:

```bash
python -m pip install -e '.[test]'
```

Run Python tests:

```bash
pytest
```

Build Android:

```bash
./gradlew assembleDebug
```

Run Android unit tests:

```bash
./gradlew :android-app:testDebugUnitTest
```

---

# Project layout

A typical TCPeer source tree contains:

```text
TCPeer/
├── android-app/
│   └── src/main/java/com/tcppeer/android/
│   │   ├── crypto/
│   │   ├── protocol/
│       ├── ui/
│       └── vpn/
│
├── src/
│   └── tcppeer/
│       ├── cli.py
│       ├── config.py
│       ├── configurator.py
│       ├── client.py
│       ├── coordinator.py
│       ├── coordinator_state.py
│       ├── devices_cli.py
│       ├── address_negotiation.py
│       ├── dhcp.py
│       ├── dns.py
│       ├── exit_node.py
│       ├── packet.py
│       ├── pd.py
│       ├── pq_crypto.py
│       ├── protocol.py
│       ├── ra.py
│       ├── server.py
│       ├── state.py
│       ├── systemd/
│       │   ├── tcppeer-client@.service
│       │   ├── tcppeer-coordinator@.service
│       │   └── tcppeer-server@.service
│       ├── transport.py
│       └── tun.py
│
├── tests/
│   ├── test_multi_and_config.py
│   └── test_pd.py
│
├── build.gradle.kts
├── settings.gradle.kts
├── pyproject.toml
└── README.md
```

---

# Security model

TCPeer encrypts both control-plane and data-plane traffic end-to-end with post-quantum hybrid `X25519MLKEM768` + `AES-256-GCM`.

## Provided

```text
Shared Secret Key bound into HKDF-SHA256(salt=password, ikm=shared_secret, info=transcript_hash)
Fresh ephemeral X25519MLKEM768 key exchange per connection (coordinator and direct P2P/mesh)
AES-256-GCM authenticated encryption for control messages and tunneled IP packets
64-bit monotonic sequence nonces and AAD per encrypted record
Protection against passive eavesdropping and active MITM without the network password
Constant-time password verification inside the encrypted channel
Direct peer-to-peer transport
```

## Not provided

```text
Outer TLS wrapper (TCPeer uses its own X25519MLKEM768 + AES-256-GCM framing)
Per-peer asymmetric identity certificates / PKI (security relies on the shared network Secret Key)
```

Examples:

```text
HTTPS
SSH
TLS-enabled applications
end-to-end encrypted application protocols
```

---

# Protocol summary

The Coordinator control stream uses TPCP for authentication, discovery, endpoint registration, and simultaneous-open coordination. Direct TCP4/TCP6 streams contain raw IP packets plus top-level TPCP `PING`/`PONG` and `TPP-PING`/`TPP-PONG` messages.

```text
Coordinator <-- TPCP control --> Peer
Peer <== direct TCP + (raw IPv4/IPv6 or TPCP liveness/TPP) ==> Peer
```

The Coordinator never relays this data plane. No TCPeer DATA framing is used.

# Development and AI assistance

TCPeer is primarily developed with the assistance of **OpenAI Codex**, with **Google Antigravity** also assisting in development at times.

TCPeer itself is an independent project; Codex and Antigravity were used as development assistants.

---

# License

TCPeer is licensed under the Apache License 2.0.

See:

```text
LICENSE
```

for the complete license text.
