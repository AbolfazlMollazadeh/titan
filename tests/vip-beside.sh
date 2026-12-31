#!/usr/bin/env bash
# VIP profiles beside the Direct tunnels of the same protocol, between the same two servers.
# Needs the kernel modules ip_gre and ipip.
set -u
. "$(dirname -- "$0")/lib.sh"
trap 'finish; [ $FAIL = 0 ]' EXIT
for n in us ir fo; do ip netns add $P$n; ns $n ip link set lo up; done
link us eth0 ir pub0; link ir eth0 fo eth0
ns us ip addr add 10.60.0.2/24 dev eth0; ns ir ip addr add 10.60.0.1/24 dev pub0
ns ir ip addr add 10.50.0.1/24 dev eth0; ns fo ip addr add 10.50.0.2/24 dev eth0
ns fo python3 "$HERE/traffic.py" serve 443 443 >/dev/null & PIDS+=($!)
engine ir; engine fo; i=0
for x in ip.gre vip.gre ip.ipip vip.ipip ip.icmp vip.icmp; do
  i=$((i+1)); n=${x//./-}; o=$(t ir create --transport $x --role iran --remote 10.50.0.2 --name $n --forward $((8000+i))=443/tcp --address 10.88.$i.1/30 --peer-address 10.88.$i.2 --json)
  T=$(python3 -Ic 'import json,sys; print(json.loads(sys.argv[1]).get("token") or "")' "$o")
  printf '%s' "$T" | t fo create --transport $x --role foreign --remote 10.50.0.1 --name $n --allow-ports 443 --address 10.88.$i.2/30 --peer-address 10.88.$i.1 ${T:+--token -} >/dev/null && ok "$x made" || bad "$x: $o"
done
i=0; for x in ip.gre vip.gre ip.ipip vip.ipip ip.icmp vip.icmp; do
  i=$((i+1)); wait_state ir ${x//./-} Connected 60 >/dev/null && ok "$x connected" || bad "$x: $(t ir status ${x//./-} | tail -3)"
done
i=0; for x in ip.gre vip.gre ip.ipip vip.ipip ip.icmp vip.icmp; do i=$((i+1)); check "$x payload intact" ns us timeout 40 python3 "$HERE/traffic.py" tcp 10.60.0.1 $((8000+i)) 2 200000; done
