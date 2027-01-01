# Commands for scripts and repair

**You do not need this page to use TITAN: everything is done in the web panel.** `titan` without arguments opens a menu: the address of the panel, a new password, update and
removal, and **Tunnels and connection test**, which works without the panel:

1. *This is the IRAN server*: choose a method, give the address of the foreign server and the ports. It shows one **code**.
2. *This is the FOREIGN server*: paste the code. Nothing else is asked; it says when the tunnel is connected. The code holds the keys of the tunnel: keep it private.
3. *My tunnels*: status and logs, ports, start, stop, restart, delete, ping and speed through the tunnel.
4. *Connection test*: start it on both servers, each with the address of the other. It sends 250 kB each way with UDP, ESP, GRE, ICMP, TLS, TCP, WS, HEKATON, IPIP, Bare IP, AH, EtherIP, L2TP, 6in4, SCTP, DCCP, IPComp, UDP-Lite, HIP and MPLS-in-IP
   and shows on both servers what arrived, latency, and which methods suit the line. The same without the menu: `titan conntest PEER_IP` (`--json`, `--wait SECONDS`).
   Next to it in the same entry, the *protocol scan* (`titan protoscan PEER_IP`, `--routing`, `--json`, `--wait SECONDS`) tries 24 IP protocol numbers in half a minute, also some that TITAN has no tunnel for.
   `--routing` adds VRRP, PIM, RSVP, EIGRP, OSPF and IS-IS: only the number, no message a router would take. Some hosting companies watch for these; leave them out if in doubt.
   The connection test uses port 39517 (UDP, TCP) and 39518 (TCP) while it runs; firewalls of the servers must let these and the protocols in, or they count as blocked.

The commands below are what the engine offers to the panel, to scripts and for repair. All need root.

    titan methods                                                                 # all protocols, what works here and why not
    titan create --transport ip.udp --role iran --remote 198.51.100.2 --forward 443
    titan create --transport ip.udp --role foreign --remote 203.0.113.2 --token -   # token on stdin
    titan create --transport reverse.tcp --role iran --port 7000 --forward 443,8443
    titan create --transport reverse.tcp --role foreign --server 203.0.113.2 --port 7000 --token -

`ip.udp ip.esp ip.ipip ip.gre ip.rawtcp ip.icmp reverse.tcp reverse.ws reverse.hekaton`, the VIP profiles `vip.udp vip.tcp vip.icmp vip.gre vip.ipip vip.bip`, `ip.spoof`, `ip.fusion` (several IP protocols at once; `titan status NAME` shows each path), and for lines that let only some IP protocols through `ip.ah ip.etherip ip.l2tp ip.6in4 ip.sctp ip.dccp ip.ipcomp ip.udplite ip.hip ip.mpls`. `ip.rawtcp` (IP tunnel) and `reverse.tcp` are two different methods and never stand in for each other.
The names `gre`, `ipip`, `icmp`, `tcp`, `wss` and `hekaton` of older versions mean the same methods as before; `tcp` always is the reverse protocol.
Protocols of older versions cannot be created any more; `list`, `start`, `stop`, `set`, `backup` and so on work with existing ones.

| Option of `create` | Meaning |
|---|---|
| `--role` | iran or foreign: where this server stands. The transport role is `--side` |
| `--name` | 1-32 characters `A-Z a-z 0-9 - _`; default `<method>-<n>` |
| `--dry` | check everything and show what would be used; create nothing |
| `--stopped`, `--no-boot` | do not start now; do not start with the server. Independent of each other |
| `--remote`, `--local` | IP tunnels: peer and (optional) own outer address |
| `--address`, `--peer-address` | IP tunnels: inner network and peer inner address, given together |
| `--port` | tunnel port: Iran end of reverse tunnels (TCP), TITAN UDP and the second way for the key exchange of ESP (UDP, 51820) |
| `--forward` | Iran: `443`, `8000-8010`, `443=8443` (listen=target), suffix `/tcp`, `/udp`, `/both` |
| `--server`, `--token` | foreign end of a reverse tunnel; the token also for TITAN UDP and ESP |
| `--allow-ports` | foreign: allowed target ports instead of those in the token: a list, `none` or `any` |
| `--mode` | see the settings below |
| `--set KEY=VALUE` | any other setting |

Without a suffix a forward is TCP; for `hekaton` and IP tunnels it can be `/udp` or `/both` as well. At most 2048 listeners per tunnel.

| Command | |
|---|---|
| `list`, `status NAME`, `logs [NAME]` | state |
| `settings NAME`, `set NAME KEY=VALUE...` | show and change settings |
| `start`, `stop NAME [--once]`, `restart`, `delete NAME`; `token NAME` | `--once`: now only, the next start of the server is not affected |
| `boot NAME on\|off` | start it with the server or not |
| `config NAME` | what is stored next to what is in effect, without any key |
| `monitor [NAME]` | live view: traffic, packets, latency, load of the server; ends with q |
| `ping NAME [COUNT]` | echo requests through the tunnel. An error of the program is reported as such, not as loss |
| `iperf NAME serve`, `iperf NAME [--seconds N] [--streams N] [--udp] [--down]` | iperf3 through the tunnel; the server end listens on the inner address and ends by itself |
| `pool NAME [add\|remove\|replace ADDRESS...]` | source addresses of an IP tunnel |
| `system ...`, `services ...`, `audit`, `last-error`, `license` | see "The server itself" |
| `port ...` | port forwarding rules, see below |
| `bench NAME`, `diagnose [IP]`, `discover [IP]` | measure, look for bottlenecks, addresses |
| `kernel [upgrade]`, `accel [enable\|disable]` | `docs/KERNEL.md` |
| `panel ...`, `node ...` | `docs/PANEL.md`. On a node: `titan node join CODE [--force] \| status \| test \| leave`. A node belongs to one panel in one role: joining another is refused unless `--force` moves it deliberately |
| `update ARCHIVE [--check] \| --rollback [--old-config]`, `backup FILE`, `restore FILE`, `uninstall` | `docs/INSTALL.md` |
| `check-config [DIR]`, `purge`, `version` | |

`diagnose`, `list`, `status`, `bench`, `create` and `discover` accept `--json`.

## Port forwarding (Iran server; direct and reverse tunnels)

    titan port                                    # all rules with number, state, users, traffic
    titan port add TUNNEL 8080=80,5000-5010/udp --name Web --description "test shop"
    titan port edit TUNNEL NO --ports 8443=443
    titan port disable TUNNEL NO ; titan port enable TUNNEL NO ; titan port delete TUNNEL NO

A rule is tried first and refused if a port is used by another rule, another program or TITAN itself. The other rules
keep their users. Without the panel, allow new targets on the foreign server as well (next section but one).

## Balancers (Iran server)

    titan balancer                                                  all, with their tunnels and users
    titan balancer save web --ports 443 --tunnels main:2,backup --strategy least      strategies: least, round, latency, loss, quality, speed, failover, source
    titan balancer save web --ports 443 --tunnels main,hek,ws --strategy failover --max-loss 5      fallback: in this order, also when more than 5% is lost
    titan balancer start web ; titan balancer stop web ; titan balancer delete web

`--tunnels` takes names with an optional weight. Strategies: `least` (fewest users), `round` (in turn), `latency`, `failover` (in the given
order), `source` (same user, same tunnel). `--max-loss 1-50|off` belongs to `failover`: a tunnel that loses more of its packets gets no new users until it is good again. Allow the target ports on the foreign servers as for any other rule.

## Panel functions on the command line (server with the panel)

    titan panel tunnels                                    all tunnels with their two servers
    titan panel tunnel add "Tehran 2" Frankfurt hekaton --name main --ports 443,8080=80
    titan panel test 0 Frankfurt --dry                     what a comparison would do; 0 = this server
    titan panel test 0 Frankfurt [--full] [--protocols ip.udp,reverse.tcp] [--seconds 5] [--port 7000]
    titan panel speed main [--seconds 5] ; titan panel mtu main [--set 1400]
    titan panel link old-gre Frankfurt                      say which node is the far end of a direct tunnel made by hand
    titan panel tests [cancel]                             results, or stop the running test

They use the same checks and the same job as the pages, so a test started here is visible there. `--json` prints the full result.
Leaving with Ctrl-C does not end a test.

## Settings (`titan set`)

A change that fails to apply restores the previous settings.

| IP tunnels | |
|---|---|
| `peer_ip`, `local`, `tun_ip`, `tun_peer_ip` | outer address of the peer, own outer address, own and peer's inner address. The older names `remote`, `address`, `peer_address` work too |
| `role` | `server` (receives, waits) or `client` (sends first). TITAN UDP, ESP and ICMP; the two ends need different ones. GRE and IPIP have no such role |
| `mode` | `throughput`, `gaming` (one worker, short queues) or `throughput-gaming` |
| `port` | TITAN UDP and ESP |
| `tun_name` | name of the interface, 1-15 characters; default from the tunnel's name |
| `mtu` | 576-9000 or `auto`: measured |
| `ip_pool` | source addresses, comma separated. Only addresses this server really has |
| `gaming_src_idx` | which address of the pool is always used, 1 = first; `0` = not chosen: the next one is taken when a connection fails |
| `workers` | TITAN UDP and ICMP: 0 = by the CPUs this service may use, up to 128 |
| `busy_poll_us` | TITAN UDP and ICMP: 0 = off, up to 100000. Costs CPU time also while nothing happens |
| `offload` | TITAN UDP and ICMP: `false` stops handing large packets to the kernel |
| `socks_proxy`, `socks_auth` | TITAN UDP, client: SOCKS5 server `ADDRESS:PORT` that relays UDP, and its login. Give it as `socks_auth=-` and type it; it is never shown again |
| `nic` | network interface towards the peer; default: the routing table |
| `learn_peer` | TITAN UDP and ESP, server: follow the client to a new address after it has proven its identity |
| `spoof_ips`, `peer_spoof_ips` | Spoof only, both required: the forged source addresses of this end and of the other end, comma separated (several are used in turn). What one end puts in `spoof_ips`, the other puts in `peer_spoof_ips` |
| `spoof_port` | Spoof only: source port of the forged packets; `auto` = the tunnel port |
| `spoof_method` | Spoof only: the packet shape, the same at both ends: `udp` (the default), `tcp`, `icmp`, `ipip`, `gre` or `esp` |
| `proto_override` | Another IP protocol number, 0-255; `auto` (0) = the method's own. Only Spoof may really change it: the shape stays, only the number in the header changes, and it must be the same at both ends. Other methods are refused a number that is not theirs |
| `error_correction` | TITAN UDP, Spoof and VIP: `auto`, `strong` or `off` |
| `engine` | who forwards the ports: `titan`, `nftables` or `haproxy`. Set it on both ends |
| `flow_offload` | with nftables: use the kernel's flow table |
| `key`, `ttl` | GRE key or ICMP identifier; TTL of outer packets |
| `routes` | extra networks through the tunnel, comma separated; default routes are refused |
| `mss_clamp` | `true` adds a private nftables table that lowers TCP MSS for this tunnel |
| `rate_limit` | what this server sends, in Mbit/s including outer headers (1-30000), or `none`. GRE, IPIP |

| VIP only, see `docs/VIP.md` | |
|---|---|
| `enable_encryption` `algorithm` `psk` `kdf_iterations` `icmp_type` `icmp_code` `health_port` | must be the same on both ends. `psk=-` reads the secret from standard input |
| `heartbeat_interval` `heartbeat_timeout` `auto_reconnect` `auto_tuning` `tuning_profile` `batch_size` `so_sndbuf` `so_rcvbuf` `log_level` | of this end |

    titan create --transport vip.tcp --role iran --remote 198.51.100.2 --forward 443
    titan create --transport vip.tcp --role foreign --remote 203.0.113.2 --token -

Spoof, with the forged addresses of both ends (Iran claims 198.51.100.1, the foreign
server claims 203.0.113.9; both providers must let spoofed packets out). `--remote` is
the real address of the other server. Both lists are required, and the foreign end swaps
them; `spoof_method`, `spoof_port` and `proto_override` (if given) are the same at both
ends. Creating it on Iran prints the peer settings and the ready-to-run foreign command
(the pairing token is given on standard input, `--token -`, never in the command):

    titan create --transport ip.spoof --role iran --remote 203.0.113.2 --forward 443 \
        --set spoof_ips=198.51.100.1 --set peer_spoof_ips=203.0.113.9 \
        --set spoof_method=udp --set spoof_port=443
    titan create --transport ip.spoof --role foreign --remote 198.51.100.2 --token - \
        --set spoof_ips=203.0.113.9 --set peer_spoof_ips=198.51.100.1 \
        --set spoof_method=udp --set spoof_port=443

The same settings can be given as options of their own instead of `--set`:
`--spoof-ips`, `--peer-spoof-ips`, `--spoof-method`, `--spoof-port` and
`--proto-override`. Spoof settings on another transport, a missing list, a bad address
or method and a `proto_override` outside 0-255 are refused before the engine is asked.

A setting a method cannot use is refused with the reason, not stored and ignored.

| Reverse | |
|---|---|
| `port` `forward` `bind` | Iran |
| `mode` | Iran: `normal`, `strong` or `max` (very strong); the foreign server is told |
| `server` `target_host` | Foreign |
| `allow_ports` | Foreign: target ports the Iran server may request: `443,8000-8010`, `none` or `any`. New tunnels take the list from the token; nothing else is allowed |
| `connections` | Foreign: idle pool (TCP) or parallel links/lanes |
| `max_connections` `max_udp_flows` `udp_idle_secs` | both |

To pair a replacement foreign server, run `titan token NAME` on Iran and create the tunnel on the new server with
that token. A foreign tunnel that lost its pairing is deleted and created again the same way.

### Target ports

The foreign server decides which of its ports the tunnel may reach, for TCP and UDP alike. The list is fixed when the
tunnel is created. If Iran forwards to another port later, users of that port are refused and `titan status` shows it
as `Denied ports` on both servers until the foreign server allows it:

    titan set NAME allow_ports=443,8443,9443        # the complete list

`Used ports` on the foreign server lists what has been used since the engine started. It helps to restrict a tunnel
made by 0.1.0-alpha.1, which is still unrestricted (`any`).

### When to use `rate_limit`

There is no limit by default.


If TCP through a direct tunnel shows many retransmissions, a queue on the way is probably overflowing. Set the limit a
few percent below the rate the path really carries, on the server that sends. In the lab this reduced BBR's
retransmissions from 3-9 % to 0 and cost 2-6 % throughput. Do not expect it to help against random loss or a busy CPU,
and a value above the path's rate does nothing.

## The server itself

    titan system                              # load, memory, versions, and the three profiles
    titan system preview fast|balance|latency # present value, proposed value and effect of every kernel setting
    titan system apply PROFILE                # asks first. Remembers what was there before
    titan system restore                      # gives back what nobody else has changed since
    titan system forwarding on|off            # routing between interfaces, needed by the nftables engine
    titan system monitor on|off               # 100 echo requests per tunnel, 5 minutes after the start, then every 10 minutes
    titan services [start|stop|restart|reload|enable|disable haproxy|danted|sockd]

These settings affect the whole server, not only TITAN, so nothing but these commands (and the same buttons in the panel) changes them. Creating tunnels,
installing and updating never does. `services` knows these three names and no others. `titan audit` lists what was changed, when and by whom, without values that are secret.

## Benchmark

    titan bench NAME [--seconds N]                 # reverse: run on Iran, nothing to do on the peer
    titan bench NAME --serve                       # direct: first on one server ...
    titan bench NAME [--seconds N] [--cc cubic]    # ... then on the other

A test lasts a number of seconds per direction and has no byte limit: it takes what the path gives. On a fast path that is a lot
of traffic, 1 Gbit/s for 10 s in both directions is 2.5 GB. Ctrl-C ends it. The old `--budget` is accepted and has no effect.

* For QUIC and RAPTOR (Legacy) the traffic shown is what both servers counted. For TCP based transports it is calculated with the
  worst-case overhead, so it is higher than the real amount. One test runs at a time.
* Each direction starts with a warm-up that is not part of the result. `--seconds` (10) is the length of the measurement
  after it.
* `sustained` is what the receiver confirmed during the measurement, `peak` its best second. Neither is a guaranteed capacity:
  a few seconds say little about a whole day.
* `lost on the way` and `in the receiving socket` separate network loss from a receiver that was too slow.
* `This server` / `Peer server` show the busiest CPU and drop counters during the test.
* `--serve` listens on TCP port 5299 of the tunnel address only, accepts only the tunnel peer, and ends after one test.
  Open that port, and UDP, for the tunnel interface if a firewall blocks it. It is not authenticated beyond that,
  like all traffic of a direct tunnel.
* On ICMP tunnels of older versions the foreign server's kernel echoes every packet from Iran, so the wire carries more than the payload.

## Diagnose

    titan diagnose [PEER_IP] [--seconds N] [--json]      # run it on both servers while the tunnel is busy

Compares kernel counters over 5 seconds: load, SoftIRQ and steal per CPU, how received packets are spread, NIC queues,
RPS, interrupts, ring size, offloads, queueing discipline, TCP retransmissions, and drops in the NIC, driver, qdisc,
kernel backlog and UDP sockets. `FINDINGS` names what looks like the limit and what can be done about it.
**It only reads.** Advice such as `ethtool` or RPS commands is printed, never executed; try it when a short interruption
of the server's network is acceptable. The engine does not have to run. Counters cover the whole server, not only TITAN.
With PEER_IP the interface towards that address is examined, otherwise those of the default routes.

## States

`Stopped`, `Preparing`, `Verifying`, `Waiting` for the peer, `Connected`, `Degraded` (up, but a port or a service behind it is not), `Reconnecting`, `Failed`.
An IP tunnel is *Connected* only after data with a value of this very check has passed in both directions, not when its interface exists and not because a ping was
answered. `titan status NAME` shows the reason and the server it was seen on. New attempts wait longer each time, up to 30 seconds, with some chance in it; `stop` ends them at once.
