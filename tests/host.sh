#!/usr/bin/env bash
# The server itself, under the real sandboxed service, on a DISPOSABLE systemd machine without TITAN.
# usage: host.sh ARCHIVE     Uses haproxy and danted if they are installed.
set -u
A=$(realpath "$1"); HERE=$(cd -- "$(dirname -- "$0")" && pwd); F=0; export NO_COLOR=1
ok() { echo "PASS  $*"; }; bad() { echo "FAIL  $*"; F=1; }
! ip link show far0 >/dev/null 2>&1 || { echo 'far0 is left from another run' >&2; exit 2; }
[ ! -e /usr/local/bin/titan ] || { echo 'TITAN is already installed here' >&2; exit 2; }
W=$(mktemp -d); K='net.core.rmem_max net.core.wmem_max net.ipv4.tcp_rmem net.ipv4.tcp_congestion_control net.core.default_qdisc net.core.somaxconn net.ipv4.tcp_fastopen net.core.busy_poll net.ipv4.ip_forward net.core.netdev_max_backlog'
snap() { sysctl $K; }
snap >"$W/0"; tar xzf "$A" -C "$W"; N=$(echo "$W"/TITAN-*); "$N/install.sh" standalone >"$W/log" 2>&1 && ok 'installed' || bad "$(cat "$W/log")"
snap | diff - "$W/0" >"$W/d" && ok 'the installation changes no kernel setting' || bad "$(cat "$W/d")"
# a peer in a namespace
ip netns add far; ip link add far0 type veth peer name eth0 netns far; ip addr add 192.0.2.1/24 dev far0; ip link set far0 up
ip -n far addr add 192.0.2.2/24 dev eth0; ip -n far link set eth0 up; ip -n far link set lo up; mkdir -p "$W/far/etc"
ft() { TITAN_RUN=$W/far/run ip netns exec far titan "$@"; }
ip netns exec far titan engine --config "$W/far/etc" --run "$W/far/run" >"$W/far/log" 2>&1 & E=$!
ip netns exec far python3 "$HERE/traffic.py" serve 443 443 >/dev/null & S=$!; sleep 2
st() { titan status "$1" 2>/dev/null | awk -F': ' '/^Status/{print $2}'; }
up() { local _; for _ in $(seq 80); do [ "$(st "$1")" = Connected ] && return 0; sleep .5; done; titan status "$1"; titan logs "$1" | tail -5; return 1; }
user() { local _; for _ in $(seq 25); do timeout 5 python3 "$HERE/traffic.py" tcp 192.0.2.1 "$1" 2 50000 >/dev/null 2>&1 && return 0; sleep .5; done; return 1; }
i=0; for m in udp esp ipip gre icmp; do i=$((i+1))
  T=$(titan create --transport ip.$m --role iran --name n$m --remote 192.0.2.2 --address 10.88.$i.1/30 --peer-address 10.88.$i.2 --forward $((8100+i))=443/tcp $([ $m = esp ] && echo --port 51821) $([ $m = icmp ] && echo --key 77) 2>"$W/e") || { bad "$m: $(cat "$W/e")"; continue; }
  T=$(awk -F': ' '/^Pairing token/{print $2}' <<<"$T")
  # shellcheck disable=SC2046
  ft create --transport ip.$m --role foreign --name n$m --remote 192.0.2.1 --address 10.88.$i.2/30 --peer-address 10.88.$i.1 --allow-ports 443 $([ $m = icmp ] && echo --key 77) $([ -n "$T" ] && echo --token "$T") >/dev/null 2>"$W/e" || bad "$m: $(cat "$W/e")"
  o=$(up n$m) && python3 "$HERE/traffic.py" tcp 192.0.2.1 $((8100+i)) 2 50000 >/dev/null && ok "ip.$m works under the sandboxed service" || bad "ip.$m: $o"
done
snap | diff - "$W/0" >"$W/d" && ok 'making tunnels changes no kernel setting' || bad "$(cat "$W/d")"
titan system preview fast >"$W/p" && grep -q rmem_max "$W/p" && snap | diff -q - "$W/0" >/dev/null && ok 'a preview changes nothing' || bad preview
titan system apply fast </dev/null >"$W/x" 2>&1 && bad 'applied without a question' || ok 'applying needs a confirmation'
o=$(titan system apply fast --yes 2>&1) && [ "$(sysctl -n net.core.rmem_max)" = 67108864 ] && ok "profile Fast is in effect, $(sysctl -n net.ipv4.tcp_congestion_control)/$(sysctl -n net.core.default_qdisc)" || bad "apply: $o"
systemctl restart titan; sleep 2; [ "$(sysctl -n net.core.rmem_max)" = 67108864 ] && ok 'and stays after a restart' || bad 'lost after a restart'
sysctl -qw net.core.somaxconn=12345          # an administrator changes one of them
o=$(titan system restore --yes 2>&1); [ "$(sysctl -n net.core.somaxconn)" = 12345 ] && ok 'restore keeps what somebody else has changed' || bad "restore: $o"
sysctl -qw net.core.somaxconn="$(sed -n 's/^net.core.somaxconn = //p' "$W/0")"; snap | diff - "$W/0" >"$W/d" && ok '...and gives back all others' || bad "$(cat "$W/d")"
titan system forwarding on --yes >/dev/null; [ "$(sysctl -n net.ipv4.ip_forward)" = 1 ] && ok 'forwarding on request' || bad forwarding
ip netns exec far sysctl -qw net.ipv4.ip_forward=1; up ngre >/dev/null
titan set ngre engine=nftables >"$W/e" 2>&1 && ft set ngre engine=nftables >>"$W/e" 2>&1 && sleep 2 && user 8104 && ok 'nftables engine under the sandbox' || bad "nftables: $(cat "$W/e") $(titan status ngre)"
n=$(nft list tables | grep -c titan_ngre_fwd); systemctl restart titan; up ngre >/dev/null; [ "$n" = 1 ] && [ "$(nft list tables | grep -c titan_ngre_fwd)" = 1 ] && ok 'one table, also after a restart' || bad "$(nft list tables)"
if command -v haproxy >/dev/null; then
  titan set nudp engine=haproxy >"$W/e" 2>&1 && ft set nudp engine=haproxy >>"$W/e" 2>&1 && sleep 2 && user 8101 && ok "HAProxy engine under the sandbox, $(haproxy -v | awk 'NR==1{print $3}')" || bad "haproxy: $(cat "$W/e") $(titan status nudp) $(titan logs nudp | tail -5)"
  systemctl is-active -q haproxy && a=1 || a=0
  titan services stop haproxy >"$W/e" 2>&1 && ! systemctl is-active -q haproxy && user 8101 && ok 'service HAProxy stops, TITAN'"'"'s own one goes on' || bad "stop ($a): $(cat "$W/e")"
  titan services start haproxy >"$W/e" 2>&1 && systemctl is-active -q haproxy && ok 'and starts' || bad "start: $(cat "$W/e")"
  titan services disable haproxy >"$W/e" 2>&1; systemctl is-enabled -q haproxy && bad "disable: $(cat "$W/e")" || ok 'start with the server off'
  systemctl is-active -q haproxy && ok '...still running' || bad 'disable stopped it'
  titan services enable haproxy >/dev/null 2>&1; systemctl is-enabled -q haproxy && ok 'and on' || bad enable
  titan services reload haproxy >"$W/e" 2>&1 && ok reload || bad "$(cat "$W/e")"
else echo 'SKIP  haproxy is not installed'; fi
titan services | grep -qi danted && ok "services: $(titan services | tr -s ' \n' ' ' | cut -c1-200)" || bad services
titan services restart ssh >"$W/e" 2>&1 && bad 'another unit was accepted' || ok 'no other unit'
titan services restart "haproxy; id" >"$W/e" 2>&1 && bad injection || ok 'no command in a name'
titan audit | grep -q 'apply, fast' && ok 'the change log has it' || bad "$(titan audit)"
titan system monitor on --yes >/dev/null 2>&1 && titan system | grep -q 'every 10 minutes' && ok 'regular check on' || bad "$(titan system | head -20)"
titan system forwarding off --yes >/dev/null
kill $E $S; "$N/uninstall.sh" --yes --purge >/dev/null; ip link del far0; ip netns del far
[ -z "$(ip -o link | grep tt-)" ] && ! nft list tables | grep -q titan && [ -z "$(ip xfrm state)" ] && ok 'uninstalled, nothing left' || bad "left: $(ip -o link | grep tt-) $(nft list tables)"
snap | diff - "$W/0" >"$W/d" && ok 'the kernel settings are those of the beginning' || bad "$(cat "$W/d")"
rm -rf "$W"; exit $F
