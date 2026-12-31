# VIP

One IP tunnel engine with six outer forms. Both ends must be TITAN 0.1.3 or later.

| Profile | Outer packets | Port |
|---|---|---|
| UDP | UDP | yes |
| TCP | IP protocol 6 with a TCP header (PSH, ACK), **without a connection of the kernel**: no handshake, no repeating, no TCP inside TCP | yes |
| ICMP | IP protocol 1, echo request from the client, reply from the server; `icmp_type` and `icmp_code` change both directions | none |
| GRE | IP protocol 47, version 0, 4 byte header | none |
| IPIP | IP protocol 4 | none |
| Bare IP (`vip.bip`) | IP protocol 58 over IPv4 | none |

**Firewall.** Both servers and their provider must let the IP protocol of the profile through, not only a port. TITAN changes no firewall. A tunnel that stays in *Connecting* usually means that the
provider drops it: Connection Tests shows which profiles pass. TCP without a handshake is dropped by firewalls that track connections. All profiles but UDP need IPv4 between the servers.

## Settings

In the panel: choose what the tunnel is made for (Everyday, Full power, Quick, Light) and the encryption; the servers fill in the rest. *More settings* holds what is below. The names here are those of
`titan set` and of the files.

| Setting | Default | |
|---|---|---|
| `mode` / `role` | Iran server, foreign client | which end waits |
| `mtu` | 1320 | smaller if the path is smaller |
| `health_port` | 1234 | port inside the tunnel for the proof of data; both ends |
| `listen_ip`, `dst_ip`, `interface` | from the routing table | only addresses this server has |
| `enable_encryption` | true | false: every packet is still authenticated, but readable. Both ends |
| `algorithm` | aes-256-gcm | chacha20-poly1305, aes-128-gcm. Both ends |
| `psk` | made for this tunnel | your own (16 to 256 characters) is mixed in with PBKDF2. Both ends |
| `kdf_iterations` | 100000 | both ends |
| `icmp_type`, `icmp_code` | 0, 0 | ICMP only, both ends |
| `error_correction` | auto | strong, off. Repairs lost packets; needs 0.1.4 on both servers |
| `heartbeat_interval`, `heartbeat_timeout` | 10, 25 | seconds |
| `auto_reconnect` | true | false: a lost tunnel stays down until it is started |
| `auto_tuning`, `tuning_profile` | true, balanced | fast = Full power, latency = Quick, resource = Light, balanced = Everyday |
| `workers` | 0 = auto | |
| `batch_size` | 2048 | |
| `so_sndbuf`, `so_rcvbuf` | 0 = auto | bytes |
| `log_level` | info | panic, fatal, error, warn, info, debug, trace |

Inner addresses are chosen from 10.10.10.0/24, 10.10.11.0/24 and so on, whichever is free on both servers. Two tunnels with the same profile between the same servers need different numbers; TITAN chooses them.

## What it is not

* **Only TITAN to TITAN.** The packets are its own; no server of another product can be the other end, also where a setting has a name that is common elsewhere.
* Sending from an address that is not the server's own is not offered.
* A made-up connection does not hide anything. Nothing here is said to be invisible to inspection.
* There is no default secret: a secret that everybody knows protects nobody.

## Protection

Handshake `Noise_IKpsk2`, keys from the pairing token, new keys every 180 seconds, replay window. The profiles differ outside only.
