# Upgrade to 0.1.12

Where GitHub can be reached, the command of the installation also updates: it makes a backup in `/root` first. What follows is the way by hand.

From any version since 0.1.0-alpha.1. Tunnels, ports, keys, accounts, history and settings stay. Program and package both say `0.1.12`; the updater
accepts the archive by its contents and checksum, so the new file name (`TITAN-v...` instead of `HEKATON-v...`) needs no preparation.

**What is interrupted:** the engine restarts. TCP, WS, HEKATON, ICMP and other tunnels that run in TITAN reconnect within seconds and open connections
through them end. GRE, IPIP and other kernel tunnels go on without a gap; their forwarded ports, which pass the engine, are interrupted shortly.

## 1. Iran server with the panel, as root

Put the archive and its `.sha256` file into the same directory (ARM64: the `arm64` files), then:

    sha256sum -c TITAN-v0.1.12-linux-amd64.tar.gz.sha256
    titan backup /root/titan-before-0.1.12.tar.gz
    titan update TITAN-v0.1.12-linux-amd64.tar.gz
    titan version && titan list && titan node list

If the new version does not start, the old one is put back by itself. For a dry run before that, unpack the archive and run
`scripts/update.sh TITAN-v0.1.12-linux-amd64.tar.gz --check` from it: it checks files, processor and whether the new version can read your configuration, and changes nothing.
(`titan update ARCHIVE --check` works once 0.1.1 or later is installed.)

## 2. Every foreign and additional Iran server

    titan node update 'NODE NAME'

on the server with the panel (or panel: Nodes, Update) prints one command. Run it as root on the node. Nodes of older versions stay connected and
their tunnels work. New tunnels, tests and settings of 0.1.1 (Raw TCP: 0.1.2, VIP: 0.1.3, error correction: 0.1.4, fallback by packet loss: 0.1.6) are shown as *Upgrade required* until both servers have it.

## Way back to an older version

0.1.5 and older do not know the loss limit of a fallback. If one is set, the rollback stops before anything is changed. Take it out first, in the panel (balancer, *Edit*, *Never, only when
it is cut off*) or with `titan balancer save NAME --ports ... --tunnels ... --strategy failover --max-loss off`, then roll back.

0.1.3 does not know the setting `error_correction` nor the balancer strategies *quality*, *loss* and *speed*. If one of them is in use, the rollback stops before anything
is changed. First set `error_correction` to `auto` and give the balancer another strategy, then roll back.

## What happens to existing tunnels

| Tunnel | After the upgrade |
|---|---|
| GRE, IPIP, ICMP, TCP, HEKATON | the same methods as before, same files, same keys |
| WSS | called **WS**. Same file, same port, same TLS |
| GREv6, IPv4 over IPv6 and the others of its family, EoIP, VXLAN, GENEVE, WireGuard, TCPMux, UDP (RAPTOR), QUIC, WSS Pool, HTTP/2, gRPC, HTTP Upgrade | **Legacy**: run, stop, start, restart, edit, back up, delete as before. New ones cannot be created or tested |

Nothing is converted by itself. In the panel **Move to another method** on a legacy tunnel shows first what will be made and checks both servers. The new tunnel is
built beside the old one, takes over the ports only after data has passed both ways, and the old one stays stopped, not deleted. **Go back** returns to it.
