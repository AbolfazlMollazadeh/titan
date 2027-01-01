# Security

## Properties of reverse tunnels

* TLS 1.3 only (rustls, AWS-LC), post-quantum hybrid key exchange X25519MLKEM768 preferred, no 0-RTT.
* Key exchange, cipher (AES-256-GCM first) and certificates are those of TLS 1.3. The handshake protects the choice against
  changes on the way, and there is no older protocol version to fall back to. Traffic keys are replaced within a connection before
  the limit of the cipher is reached.
* No session is resumed. Every link is a full handshake with fresh keys in which both sides prove their identity.
* Once a peer is paired and no pairing token is open, any other certificate ends the handshake before its signature is
  checked. While a token is open, unknown certificates get as far as the proof of the token, and no further.
* Handshakes at once: 16 per address, 128 for all strangers, 256 for the connected peer. Ten failures of an address
  within a minute block it for that minute.
* Each server has its own self-signed certificate; both sides pin the other's SHA-256 fingerprint.
* The pairing token contains the Iran certificate fingerprint and a random 256 bit secret. The secret is never
  sent: the peer proves possession with HMAC-SHA-256 over the TLS exporter value (RFC 8446 7.5) and its own
  certificate, so a proof cannot be replayed or relayed. The token works once and expires after 24 hours.
* The foreign server connects only to target ports on its own `allow_ports` list; an empty or missing list allows none.
  At creation the list comes from the token, i.e. from the administrator who copies it, and is shown. The peer cannot
  change it over the network. The token's port list is protected against copying errors, not against someone who can
  replace the whole token. `--allow-ports` overrides it.
* `titan token NAME` issues a new token. The current peer stays valid until another one enrolls with it.

## HEKATON

* Links use the same mutual TLS 1.3 as the other reverse transports. There is no mode without encryption and no
  negotiation that could be downgraded.
* The express lane encrypts every datagram with AES-256-GCM (AWS-LC). Its keys come from the exporter of the authenticated
  control connection (RFC 8446 7.5), are different per session and direction, and are replaced by HKDF after 2^22
  packets; the old ones are discarded. The packet number, a 64 bit counter, is the nonce and is never reused.
* Each packet is accepted once (window of 16384 packets). Packets from other addresses than the authenticated peer's,
  too short, altered, repeated or too old are dropped before they change any state, and are never answered.
* Limits: 16 MB unfinished bursts, 65536 remembered bursts, 8 MB reordering per connection, bounded queues everywhere.
* An attacker on the path can drop UDP. The tunnel then uses TCP; confidentiality and integrity do not change.
* The accelerator is opt-in, runs as BPF checked by the kernel's verifier, and is loaded by its own short-lived service. The
  engine keeps its reduced capabilities and has no access to the `bpf` system call.

## TITAN UDP and ESP

* Handshake: `Noise_IKpsk2_25519_AESGCM_SHA256` (library `snow`). Both ends have static X25519 keys and a pre-shared key; both prove themselves before any packet is accepted. New keys every
  180 seconds, forward secret.
* TITAN UDP seals every packet with AES-256-GCM (AWS-LC). The packet number is the nonce, counts up and is never reused; each worker has a key of its own. A window of 2048 packets per worker
  refuses repeated and old ones.
* ESP: the handshake runs inside IP protocol 50 or, if that is not answered, over the UDP port; it is the same handshake either way. Its keys go to the kernel (`rfc4106(gcm(aes))`, 32 byte key, replay window of the kernel). Only states and policies with TITAN's own interface number are
  created and removed; other IPsec configuration is left alone. If the key exchange fails, no packet leaves in clear text.
* `learn_peer` follows a client to another address only after a complete handshake from there.
* The pairing token of these two contains the private key of the foreign end, made on the Iran server, and the pre-shared key. Treat it like a password. The panel passes it over the encrypted node connection.
* A login for a SOCKS5 proxy is stored readable by root only, and is never returned, logged or put on a command line.

## Web panel and nodes

* TLS 1.3 only; there is no plain HTTP. The page is below a secret path, everything else answers 404 with an empty page.
* Password: Argon2id (19 MiB, 2 passes). Sessions: random 256 bit values, stored as hashes; they end after 2 hours without use
  and after 24 hours in any case. Cookies are `Secure`, `HttpOnly`, `SameSite=Strict`.
* Five wrong attempts per address are free, then waiting times from 30 seconds to 15 minutes.
* Every change needs a CSRF value and the right origin, and is written to the audit log. A strict content policy forbids
  foreign and inline scripts.
* Join codes: 30 minutes, one use, bound to the panel's key. Nodes prove themselves with their own certificate; a revoked
  one is refused at the handshake.
* The panel can ask a node for a fixed list of operations with checked parameters. There is no shell and no file access.
  Whoever controls the panel controls the tunnels of all nodes, including which local ports of a node they reach.
* Panel and agent run as root because the configuration belongs to root, but without capabilities (the panel: low ports
  only) in a systemd sandbox. The agent has no listener.
* An additional Iran server is a node like a foreign one: same pairing, same fixed list of operations, no panel and no listener for it.
* Forwarded ports of an IP tunnel, engine TITAN: the foreign engine listens on port 5298 of the tunnel's inner address only, bound to the
  tunnel's interface, answers only the peer address and connects only to allowed ports. GRE, IPIP and ICMP are neither encrypted nor authenticated, so whoever can
  forge packets of such a tunnel can also use this gate.
* Engine nftables: rules live in a table of TITAN's own for each tunnel, replaced in one step. No other table is read, changed or flushed. Traffic from the tunnel to anything but the allowed ports is dropped.
* Engine HAProxy: a process of its own for each tunnel with a file only root can read; the file is checked before it is used. The foreign server applies the same list of allowed ports.
* Host settings and services: only the listed kernel settings and the three service names in the source can be touched; the request carries a word, never a command or a path. Each change is logged
  in `/etc/titan/state/audit.log`, without secret values.
* Licence state is never asked for and there is no contact with any outside server.
* Connection Tests: the foreign end of a test listens on 127.0.0.1 for at most 15 minutes and serves only requests with a proof made with a key
  that was created for this one test. Temporary tunnels live as long and are removed by the engine itself if the panel disappears.
* A backup file contains all private keys.

## Threats

| Threat | Mitigation |
|---|---|
| Unauthorized peer | mutual certificate pinning; 10 failures per minute block a source for the rest of the minute |
| Replay | TLS/QUIC, session-bound enrollment proof, no early data |
| Iran server taken over | it reaches the allowed target ports on `target_host` and nothing else on the foreign server |
| Resource exhaustion | 256 concurrent handshakes, 10 s handshake limit, connection/flow/stream limits, bounded queues, QUIC address validation under load |
| Malicious configuration | strict schema, unknown fields refused, ports/addresses/loops/conflicts validated |
| Credential theft | files 0600 in 0700 directories; no secrets in logs, status or process list (`--token -`) |
| Management compromise | Unix socket 0600 plus peer UID check; no network listener |
| Engine compromise | only NET_ADMIN, NET_RAW and NET_BIND_SERVICE capabilities, systemd sandbox |
| Update tampering | SHA-256 verification, rollback. **No signature yet**, see below |

## Known limitations

1. **GRE, IPIP and ICMP, and the older tunnels of their kind except WireGuard, are neither encrypted nor authenticated.** Anyone who can forge the peer's address can inject
   packets. The panel and `titan methods` say "not encrypted" wherever they appear.
2. `allow_ports` covers TCP and UDP together. Tunnels created by 0.1.0-alpha.1 without it stay open for every port after
   an upgrade until they are restricted; `titan status` marks them as unrestricted.
3. Checksums detect damage, not a malicious archive. Releases are not signed because no signing key exists yet.
4. Private keys are stored unencrypted, readable by root.
5. The engine runs as root with reduced capabilities; there is no separate unprivileged data plane process.
6. Tunnel traffic is encrypted, not hidden. Its nature can be recognised by traffic analysis; the WSS
   certificate is self-signed. No claim of undetectability is made.
7. The user's source address is not passed to the target service (it sees 127.0.0.1).
8. ICMP: while a tunnel runs, the foreign server does not answer the tunnel's own echo messages by itself; ordinary pings are answered as before. No global setting is changed.
9. EoIP has no NAT support: Linux NAT classifies it as invalid and drops it.
10. While `titan bench NAME --serve` runs on a direct tunnel, TCP port 5299 is open on the tunnel address. It accepts one
    test from the peer's tunnel address, ends after its time, handles no other data and then closes.
11. No external security audit has been performed.
