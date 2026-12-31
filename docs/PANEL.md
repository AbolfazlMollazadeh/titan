# Web panel

Runs on one Iran server and manages all others, Iran and foreign. One port, TLS 1.3, below a secret path: `https://SERVER:PORT/PATH/`. Every other address
answers 404 with an empty page.

| Section | Contents |
|---|---|
| Overview | counts, live throughput of the last two minutes, traffic in total, load of a server, what needs attention |
| Tunnels | create on two servers at once, state, speed test, MTU check, edit, start, stop, restart, delete |
| Ports | **Ports** and **Balancers**: every port of every tunnel, direct and reverse: add, edit, on/off, delete, several at once, traffic, users, health |
| Nodes | Iran servers and foreign servers: add, state, load, versions, update command, rename, revoke, remove |
| Connection Tests | compare protocols on one or many Iran-foreign paths, path check, history of all tests |
| Bandwidth & Traffic | history of 5 minutes to 24 hours, 24-hour observation, export as CSV or JSON |
| System | **Services** HAProxy, danted and sockd if installed; **Tuning** load, profiles of kernel settings with preview and way back, forwarding, regular checks; **Kernel check** compatibility, accelerator, load check; **Change log** |
| Logs | engine, both ends of tunnels, nodes, panel, audit log |
| The red cord | below the bar, on every page: pull it, click it or use the arrow keys to take the panel from black to light; kept in this browser |
| Settings | address, sign-in, sessions, certificate, versions, backup and update commands |

Overview, Tunnels, Ports, Nodes and Tests are in the bar at the top, on phones at the bottom. The other pages and signing out are behind
the three dots. **View as** limits every page to one server.

Totals count each tunnel once, at its Iran end. The strip with CPU, RAM, disk and swap always belongs to one server, which it
names. A value that is older than 45 seconds is shown as not available with the time of the last report, never as zero.

## Creating a tunnel

**New tunnel** asks for the category first (Reverse, Direct, VIP), then for the protocol, then for the two servers.

* Only the protocols of the chosen category are shown. One that cannot work between the chosen servers is shown with the reason: a missing kernel module, or *Upgrade required* on a node.
* **VIP** has one page: what the tunnel is made for (Everyday, Full power, Quick, Light), name, port, encryption and who starts. *More settings* has the rest, by subject: lost packets and reconnecting, protection, fine tuning, addresses; ICMP type and code only
  appear for ICMP, a tunnel port only for UDP and TCP. Settings that must match are written to both servers.
* *Iran* and *Foreign* say where a server stands. *Server (receives)* and *Client (sends first)* are the roles of the transport and can be chosen for TITAN UDP, ESP and ICMP. The page shows who starts,
  the inner interface and the addresses of both ends.
* **Advanced** has every setting of the method for both servers. A setting a method does not have is not shown.
* The review shows what both engines will really use, not what was typed. *Start now* and *Start with the servers* are independent.
* Both servers check and reserve first, then the receiving end starts, then the other. *Connected* is shown after data has passed in both directions; forwarded ports open after that.
  If one of the two servers fails, the other half is removed again. Pressing the button twice makes one tunnel.

The traffic of a tunnel between two nodes goes from one to the other. The panel's server only manages it.

| Mode of an IP tunnel | Meant for |
|---|---|
| Throughput | highest total: one worker per CPU, large buffers and batches |
| Gaming | lowest delay: one worker, no batching, short queues, one fixed source if you choose one |
| Throughput-Gaming | many players at once: all workers, medium queues |

GRE, IPIP and ESP run in the kernel and have no workers. There the mode only sets the buffers and the place in the output queue of ports that the TITAN engine
forwards, and the length of the queue of a rate limit; with nftables or HAProxy and without a rate limit it changes nothing.

| Mode of a Reverse tunnel | One large transfer uses | Links kept ready |
|---|---|---|
| Normal | 1 link | as before |
| Strong | up to 4 links | twice as many |
| Very strong | up to 8 links | four times as many |

## The page of a tunnel

**Overview** state, traffic, packets, latency. **Ports**. **Settings**: what is stored next to what is in use, on both ends, and the list of source addresses. **Checks**: ping,
iperf3 between the inner addresses, MTU, regular check of loss. A failed ping *program* is not shown as loss, and lost echo requests alone do not make a tunnel *Failed*.

Only what differs from the usual is listed; *Show more settings* has all of them. *Error correction* under Details says what is lost, added and repaired.

**Fallback** is a switch in the step *Forwarded ports* of a new tunnel, and *Add fallback* in the three dots of an existing one. Choose one to four protocols and their order; the proposal
stays in the same category (Reverse TCP: HEKATON, then WS; Direct UDP: Raw TCP, then ESP; VIP UDP: VIP TCP, then VIP ICMP). Each is a tunnel of its own, always connected. The ports move into a balancer
with the strategy *Fallback*. New users go to the next protocol when the one before

* is cut off (5 to 9 seconds in our lab), or
* loses more packets than the limit, 5% unless you choose another one (7 to 24 seconds in our lab, with users that move data).

After a quiet minute, with less than half of the limit, new users go back to the first one. If it fails again soon, the wait doubles each time, up to an hour. The page of the tunnel, the
balancer and the overview say which one is in use and why. *Remove fallback* gives the ports back to the tunnel and deletes the spares.

## Kernel settings

If a server uses cubic or has small buffers, the overview says so. The dialog lists every value that would change; **Fix it** applies the profile *Fast* to the whole server, *System > Tuning*
takes it back. *Leave it* hides the notice in this browser. TITAN never changes these settings by itself.

## Legacy tunnels

Tunnels with a protocol of an older version keep running and are marked **Legacy**. **Move to another method** shows first what will be made. The new tunnel is built and proven beside the
old one, then the ports change over; the old one is kept, stopped. **Go back** returns to it.

## Balancers

One public port on an Iran server, several of its tunnels behind it, also with different protocols and foreign servers. New users go
to the tunnel with the fewest users for its weight, in turn, to the one with the lowest round trip, the least loss, the best quality of both and jitter, the most speed per user, to the first one that is up (main and spare), or always to the
same one by their address. A tunnel that is down gets nobody. The target port is allowed on the foreign servers
automatically. A tunnel that belongs to a balancer cannot be deleted before it is taken out.

## What limits real users

A test between two servers can show 3 Gbit/s while a user gets 150 Mbit/s, because the user's way has more parts. Open the
tunnel, let somebody download through it and press **Check now**. For two seconds both servers look at the real connections, send nothing, and
the panel says which part is full: the line between the Iran server and the users, the way between the servers, a processor, the
users' devices or the service. No address of a user is shown or stored.

## Find the best tunnel

For everybody who does not know which protocol to take. Choose the two servers and what the tunnel is for, and press **Start**.

1. **Both servers are looked at:** CPUs and what is free of them, memory, AES in hardware, kernel, NAT. The weaker server decides the settings: one to eight links for one download, the profile, and ChaCha20 for VIP
   where a CPU cannot do AES. Protocols a server cannot run are left out, with the reason.
2. **Everything else is really tried**, one after another: built, connected, loaded, removed. Then the best three again, twice. About seven minutes; protocols that do not get through take longer. The page says before the start how much traffic it uses.
3. **One is recommended,** with the numbers that decided, two alternatives and what could be better on the servers.
4. **Install this tunnel** opens the last steps of *New tunnel* with the tested settings. The fallback is filled in; the first one travels in another kind of packet where possible, because a filter usually stops a kind.

| For | What counts |
|---|---|
| Everyday | download 25, one connection alone 25, round trip 20, upload 15, round trip under load 15 |
| Downloads | download 40, one connection alone 40, upload 20 |
| Games and calls | round trip under load 40, round trip 30, its slowest twentieth 30; every percent of lost probes takes a twentieth away |
| Small server | data per second of CPU 50, download 20, round trip 20, upload 10 |

Each value counts against the best one of the test. A value that is missing for one protocol counts for none. CPU use is that of the whole server, so other programs disturb it; test when the server is quiet.
It is a measurement of this moment: lines and filters change, so test again if a tunnel gets worse. If nothing gets through or the test is cancelled, nothing is recommended.

## Connection Tests

Choose Iran and foreign servers and press **Start tests**. Every Iran server is tested with every foreign one, up to 24 paths, one path
after another so that they do not compete. The page says first how long it takes. There is no byte limit: a test sends as much as
the path carries for the chosen seconds. **Cancel** also ends the paths that still wait; what was measured is kept. The list shows the chosen protocols only, the same way during the test
and afterwards; what a server cannot run is explained at the selection and under Diagnostics.

* Each protocol gets a tunnel of its own for the test, with its own addresses and port, which is removed afterwards, also after a
  failure, **Cancel** or a crash; each half also removes itself after its time. Existing tunnels, routes and ports are not changed. Two tests never run at once.
* For every protocol a real tunnel is built, connected, measured under load and removed. The page shows each of these steps live.
* Each test is a real tunnel with both ends and a real forwarded port, with the same code as a permanent one.
* Per round and direction: warm-up, then the chosen time (5 seconds unless you choose more), eight streams. Then one connection alone, because that is what a single download of a user
  gets. All protocols of a test get the same, in random order. The full test has three rounds and shows the median and the range.
* The receiving server counts. A round counts only if the packets were seen inside the tunnel under test, the other end proved who it is,
  and enough was measured in both directions.
* Download is foreign to Iran, upload is Iran to foreign. Ping is measured inside the tunnel, idle and during each transfer.
* Four winners: best download, best upload, lowest round trip, best balanced. Balanced = 100 x (0.35 x download / best download + 0.35 x upload / best upload + 0.30 x best
  round trip / round trip). Values too close to tell apart share the place. A result that is incomplete, failed or not proven never wins.
* While a test runs, further ones can be added to a queue. If only one method was chosen, only that one is tested and shown.
* It measures between two servers. It is not the speed of a user at home.

**Create tunnel** at a result opens the assistant with servers, method and settings filled in; keys, names and addresses are new. Nothing permanent exists before you confirm.

The speed test and the MTU check of one tunnel are in **Tunnels**. A new MTU is set on both ends, verified with packets of that size, and
taken back if they do not pass.

The two halves of a reverse tunnel recognise each other by certificate. Direct tunnels (GRE and its relatives) have none. If one was
made by hand or its node joined again, the panel looks for the node by itself: it asks nodes with a matching half to answer a fresh
key through the tunnel, and links only the one that does. If it finds none, use **Link node** in the speed test card or
`titan panel link TUNNEL NODE`. A tunnel that is not connected can be linked after a confirmation, marked as not verified.

## Forwarded ports

* A change is tried on the Iran server first (free ports, conflicts, rules of other tunnels). Then the node is allowed to
  serve the new targets, then the rule becomes active, then targets nobody needs any more are closed on the node. If a
  step fails, everything returns to the state before.
* Targets that are usually private (SSH, databases, Docker, the panel itself and so on) need an extra confirmation.
* If the node is offline, the rule is stored, marked, and completed when the node returns.
* Users of other rules stay connected.
* With a direct tunnel the engine on the Iran server hands each connection and each UDP packet through the tunnel to the engine on the
  foreign server, which delivers it, also to services that listen on 127.0.0.1 only. If the tunnel is down, nothing takes another way.
* IP tunnels have a choice of who forwards:

| Engine | Carries | Services on 127.0.0.1 | Needs |
|---|---|---|---|
| TITAN | TCP and UDP | yes | nothing |
| nftables | TCP and UDP, in the kernel, optional flow table | yes, through a separate rule on the foreign server | `nft`, and routing between interfaces on both servers |
| HAProxy | TCP only | yes | HAProxy 2.0 or newer |

  If the chosen one cannot run, the tunnel says so and stays with it; TITAN never changes to another one by itself. The list of allowed target ports counts for all three.

## How it reaches the nodes

The agent on a node, Iran or foreign, calls the panel's port and proves itself with its own certificate (mutual TLS 1.3, both sides
pinned). The panel can ask for a fixed list of things only: create, change, start, stop, restart and delete a tunnel, read logs,
switch the accelerator, run the load check, ping or iperf3 through a tunnel, apply a kernel profile, control the three known services, answer whether a port or name is free, take part in a test. There is no shell, no file access and no remote update. **Revoke** ends the
connection at once and for good.

## 24-hour observation

**Bandwidth & Traffic > Start observation**, or `titan panel observe start 24`. It only watches: throughput, bytes, peaks,
latency, jitter, loss, retransmissions, CPU, memory, connections, interruptions, node availability, accelerator state,
errors. It sends no test traffic. Values every 10 seconds, at most 7 days old; the database stays bounded (about 9000 rows
per tunnel or server and day). Export: `titan panel export FILE.csv` or `.json`. See `docs/ONE-DAY-TEST.md`.

## Command line of the panel

`titan panel status | setup | password | restart | stop | tunnels | tunnel add | test | link | speed | mtu | tests | observe [start H|stop] | export FILE [H] | remove`,
`titan node list | add NAME [--iran] | update NAME | revoke NAME | remove NAME`. Forgotten the password: `titan panel password`.
Panel and commands work on the same engine and files, so a change made in one is visible in the others.
