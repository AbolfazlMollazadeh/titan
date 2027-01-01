#!/usr/bin/env bash
# What `titan` shows: a clear menu for tunnels, tests and this server.
# The spoof tester lives here only, not in the web panel.
set -u
T=${TITAN_BIN:-/usr/local/bin/titan}
CONF=${TITAN_CONFIG:-/etc/titan}
INSTALLER=https://raw.githubusercontent.com/AbolfazlMollazadeh/titan/main/install.sh
if [[ -t 1 && -z ${NO_COLOR:-} ]]; then E=$'\e[32m' R=$'\e[31m' D=$'\e[90m' B=$'\e[1m' Z=$'\e[0m'; else E='' R='' D='' B='' Z=''; fi

# ask PROMPT VAR; end of input leaves
ask()   { local _in; read -r -p "  $1: " _in || { echo; exit 0; }; printf -v "$2" '%s' "$_in"; }
yes()   { local a; ask "$1 (y/N)" a; [[ ${a,,} == y || ${a,,} == yes ]]; }
pause() { local _; read -r -p "  ${D}Press Enter${Z}" _ || exit 0; }
show()  { "$T" "$@" 2>&1 | sed 's/^/  /'; return "${PIPESTATUS[0]}"; }
dot()   { printf '  %s●%s %s\n' "$1" "$Z" "$2"; }
# A tidy section header: title, then a thin rule under it.
section() { printf '\n  %s%s%s\n  %s%s%s\n' "$B" "$1" "$Z" "$D" '----------------------------------------' "$Z"; }
# One aligned summary row: label padded, value after it.
row()   { printf '    %-22s %s\n' "$1" "$2"; }
# One menu line: "Name - what it does", aligned in two columns.
item() { local n=$1 l=$2; if [[ $l == *' - '* ]]; then printf '  %d. %-26s %s%s%s\n' "$n" "${l%% - *}" "$D" "${l#* - }" "$Z"; else printf '  %d. %s\n' "$n" "$l"; fi; }
# choose LABEL... ; the answer is in $c. In submenus 0 is Back.
choose() {
  local x i=0; echo
  for x in "$@"; do i=$((i + 1)); item $i "$x"; done; printf '  0. %s\n\n' "${ZLABEL:-Exit}"
  while :; do
    ask 'Select a number' c; [[ -z $c && -n ${CHOOSE_ENTER:-} ]] && { c=1; return; }
    [[ $c =~ ^[0-9]{1,2}$ ]] && c=$((10#$c)) && ((c <= $#)) && return
    printf '  %sPlease enter a number between 0 and %d.%s\n' "$R" $# "$Z"
  done
}
# The main menu: 0 is always the connection test, then LABEL... from 1
# ("#Title" is a section header, not numbered), Exit is the last number.
# The answer is in $c; 0 never exits here.
choose_main() {
  local x i=0 n=1; echo
  section 'Tests'
  item 0 'Connection test - what works between the two servers?'
  for x in "$@"; do
    if [[ $x == '#'* ]]; then section "${x#\#}"; continue; fi
    i=$((i + 1)); n=$((n + 1)); item $i "$x"
  done
  printf '  %s%s%s\n' "$D" '----------------------------------------' "$Z"
  printf '  %d. %s\n\n' $n 'Exit'
  while :; do
    ask 'Select a number' c
    [[ $c =~ ^[0-9]$ ]] && ((c <= n)) && return
    printf '  %sPlease enter a number between 0 and %d.%s\n' "$R" $n "$Z"
  done
}

# --- small validators: a typo is asked again, never a dead end
is_ipv4() { local a b c d; IFS=. read -r a b c d <<<"$1"; [[ $1 =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] && ((a<256 && b<256 && c<256 && d<256)) && [[ $1 != 0.* && $1 != 127.* && $1 != 255.255.255.255 ]]; }
is_ip() { is_ipv4 "$1" || [[ $1 == *:* ]]; }
# ask_ip PROMPT VAR [allow-empty]
ask_ip() { local v; while :; do ask "$1" v; v=${v//[[:space:]]/}
  [[ -z $v && -n ${3:-} ]] && { printf -v "$2" ''; return 1; }
  is_ip "$v" && { printf -v "$2" '%s' "$v"; return 0; }
  printf '  %sThat is not an IP address. Try again (0 = back).%s\n' "$R" "$Z"; [[ $v == 0 ]] && return 1; done; }
# ask_ips PROMPT VAR: one or more IPv4, comma separated
ask_ips() { local v x ok; while :; do ask "$1" v; v=${v//[[:space:]]/}; [[ $v == 0 ]] && return 1
  ok=1; [[ -n $v ]] || ok=0; local IFS=,; for x in $v; do is_ipv4 "$x" || ok=0; done; unset IFS
  ((ok)) && { printf -v "$2" '%s' "$v"; return 0; }
  printf '  %sGive IPv4 addresses like 198.51.100.1 or 198.51.100.1,198.51.100.2 (0 = back).%s\n' "$R" "$Z"; done; }
# ask_number PROMPT DEFAULT MIN MAX VAR: Enter = default, 0 = back.
ask_number() { local v; while :; do ask "$1 (Enter = $2)" v; v=${v//[[:space:]]/}; v=${v:-$2}
  [[ $v == 0 ]] && return 1
  [[ $v =~ ^[0-9]+$ ]] && ((10#$v >= $3 && 10#$v <= $4)) && { printf -v "$5" '%s' "$((10#$v))"; return 0; }
  printf '  %sPlease enter a number between %d and %d (0 = back).%s\n' "$R" "$3" "$4" "$Z"; done; }
# ask_token VAR: the same word on both servers; Enter = titan, 0 = back.
ask_token() { local v; while :; do ask 'Test word, same on both servers (Enter = titan)' v; v=${v//[[:space:]]/}; v=${v:-titan}
  [[ $v == 0 ]] && return 1
  [[ $v =~ ^[A-Za-z0-9_-]+$ ]] && { printf -v "$1" '%s' "$v"; return 0; }
  printf '  %sLetters, numbers, - and _ only, no spaces (0 = back).%s\n' "$R" "$Z"; done; }
# ask_sources VAR: forged IPv4 addresses, one, a list, or a small range like 198.51.100.0/30.
ask_sources() { local v x ip bits ok; while :; do
  ask 'Forged source IPs to test, e.g. 198.51.100.1 or 198.51.100.0/30' v; v=${v//[[:space:]]/}; [[ $v == 0 ]] && return 1
  ok=1; [[ -n $v ]] || ok=0; local IFS=,; for x in $v; do ip=${x%%/*}; is_ipv4 "$ip" || ok=0
    if [[ $x == */* ]]; then bits=${x#*/}; [[ $bits =~ ^[0-9]+$ ]] && ((bits >= 24 && bits <= 32)) || ok=0; fi; done; unset IFS
  ((ok)) && { printf -v "$1" '%s' "$v"; return 0; }
  printf '  %sIPv4 addresses like 198.51.100.1, a list with commas, or a range /24 to /32 (0 = back).%s\n' "$R" "$Z"; done; }
# ask_ports VAR: Enter = 443
ask_ports() { local v x ok; while :; do ask 'Ports for users, forwarded through the tunnel (Enter = 443), e.g. 443, 8080=80 or 5000-5010/udp' v; v=${v//[[:space:]]/}; v=${v:-443}
  [[ $v == 0 ]] && return 1
  ok=1; [[ $v =~ ^[0-9]+(-[0-9]+)?(=[0-9]+(-[0-9]+)?)?(/(tcp|udp|both))?(,[0-9]+(-[0-9]+)?(=[0-9]+(-[0-9]+)?)?(/(tcp|udp|both))?)*$ ]] || ok=0
  if ((ok)); then local IFS=',=-/'; for x in $v; do [[ $x =~ ^[0-9]+$ ]] && ((10#$x < 1 || 10#$x > 65535)) && ok=0; done; unset IFS; fi
  ((ok)) && { printf -v "$1" '%s' "$v"; return 0; }
  printf '  %sPorts look like 443 or 443,2053 or 8080=80, each 1-65535 (0 = back).%s\n' "$R" "$Z"; done; }
# ask_tunnel_port DEFAULT VAR: the port between the two servers, as in the panel.
# Enter = the panel default (a free one is found if it is taken); 0 = back.
ask_tunnel_port() { local v; while :; do ask "Tunnel port, between the two servers only (Enter = $1)" v; v=${v//[[:space:]]/}; v=${v:-$1}
  [[ $v == 0 ]] && return 1
  [[ $v =~ ^[0-9]+$ ]] && ((10#$v >= 1 && 10#$v <= 65535)) && { printf -v "$2" '%s' "$((10#$v))"; return 0; }
  printf '  %sA tunnel port is a number 1-65535 (0 = back).%s\n' "$R" "$Z"; done; }
# The mode/profile choice of the web panel, same names, order and default (Enter = first).
# ask_mode KIND VAR LABELVAR: reverse = Mode, vip = Made for, direct/spoof = Profile.
ask_mode() {
  local -a ids=() labels=() CHOOSE_ENTER=1 ZLABEL=Back
  case $1 in
    reverse) echo; echo "  ${B}Mode${Z} ${D}- how much this tunnel may spend. It can be changed later.${Z}"
      ids=(normal strong max)
      labels=('Normal      - one link per user connection, lightest (default)' \
              'Strong      - up to 4 links at once, more bandwidth on lossy paths' \
              'Very strong - up to 8 links per transfer, the most bandwidth and overhead');;
    vip) echo; echo "  ${B}Made for what?${Z} ${D}- the servers fill in the rest.${Z}"
      ids=(balanced fast latency resource)
      labels=('Everyday    - speed and delay in balance, right for most (default)' \
              'Full power  - downloads first, uses all the server has' \
              'Quick       - games and calls, every packet leaves at once' \
              'Light       - for small servers, one worker, little memory');;
    *) echo; echo "  ${B}Profile${Z} ${D}- what the tunnel is tuned for.${Z}"
      ids=(throughput gaming throughput-gaming)
      labels=('Throughput        - large buffers, a worker for every CPU, the usual choice (default)' \
              'Gaming            - one worker, no batching, lowest delay, less bandwidth' \
              'Throughput-Gaming - a worker for every CPU, shorter queues, downloads and games');;
  esac
  choose "${labels[@]}"; [[ $c -ge 1 ]] || return 1
  printf -v "$2" '%s' "${ids[c-1]}"; local _l=${labels[c-1]%% -*}; printf -v "$3" '%s' "${_l%"${_l##*[! ]}"}"
}
update() {
  local d; d=$(mktemp -d)
  if curl -fsSL --connect-timeout 15 -o "$d/install.sh" "$INSTALLER"; then bash "$d/install.sh"; else echo '  GitHub cannot be reached from this server. By hand: titan update ARCHIVE.tar.gz'; fi
  rm -rf "$d"
}
remove() { "$T" uninstall; [[ -x $T ]] || exit 0; }

# Target ports (right side of each mapping) of a --forward spec, for the foreign allow-list.
targets() {
  local out='' x t IFS=,; local -a parts=($1)
  for x in "${parts[@]}"; do x=${x%%/*}; t=${x#*=}; out=${out:+$out,}$t; done
  printf '%s' "$out"
}
IRANIP() { sed -n 's/^address *= *"\(.*\)"/\1/p' "$CONF/panel.toml" 2>/dev/null | head -n1; }
# One value of a flat JSON answer: text, number or true/false.
val() { grep -oE "\"$2\":(\"[^\"]*\"|[0-9]+|true|false)" <<<"$1" | head -n1 | sed -E 's/^"[^"]*"://; s/^"//; s/"$//'; }
# The code for the foreign server: everything its end needs, with a checksum against a part that was lost in copying.
code_of() { local x="1|$1"; printf '%s|%s' "$x" "$(printf '%s' "$x" | cksum | cut -d' ' -f1)" | base64 -w0; }

# IRAN server: three or four questions, then a code for the foreign server.
make_tunnel() {
  local tr=${1:-} port='' fwd remote=${2:-} s1='' s2='' ip out name tok kind=direct method='' mode='' modelabel='' ZLABEL=Back
  echo; echo "  ${B}IRAN server${Z} ${D}- you get a code at the end; paste it on the foreign server.${Z}"
  [[ -n $tr ]] || choose 'Direct   - ESP, TITAN FUSION, TITAN UDP, Raw TCP, ICMP, GRE, IPIP, AH, L2TP, SCTP and more' \
         'Reverse  - TCP, WS, HEKATON (the foreign server calls Iran)' \
         'VIP      - ICMP, GRE, TCP, UDP, IPIP, Bare IP, encrypted by TITAN' \
         'Spoof    - forged source address'
  local -a ids=() labels=() a=()
  # From the connection test: the method is known already.
  if [[ -n $tr ]]; then
    case $tr in reverse.*) kind=reverse;; vip.*) kind=vip;; ip.spoof) kind=spoof;; esac
    c=
  fi
  case $c in
    0) return;;
    1) ids=(ip.esp ip.fusion ip.udp ip.rawtcp ip.icmp ip.gre ip.ipip ip.ah ip.etherip ip.l2tp ip.6in4 ip.sctp ip.dccp ip.ipcomp ip.udplite ip.hip ip.mpls)
       labels=('ESP       - encrypted by the kernel, needs no open port' \
               'FUSION    - ESP, AH, GRE, L2TP and ICMP at once; if one is blocked, the others go on' \
               'TITAN UDP - encrypted, one UDP port' \
               'Raw TCP   - encrypted, where UDP is blocked' 'ICMP      - inside ping, not encrypted' \
               'GRE       - not encrypted' 'IPIP      - not encrypted' \
               'AH        - header of IPsec AH, protocol 51, encrypted' \
               'EtherIP   - Ethernet in IP, protocol 97, encrypted' \
               'L2TP      - directly on IP, protocol 115, encrypted' \
               '6in4      - IPv6 in IPv4, protocol 41, encrypted' \
               'SCTP      - protocol 132, encrypted' \
               'DCCP      - protocol 33, encrypted' \
               'IPComp    - protocol 108, encrypted' \
               'UDP-Lite  - protocol 136, encrypted' \
               'HIP       - protocol 139, encrypted' \
               'MPLS-in-IP- protocol 137, encrypted');;
    2) ids=(reverse.tcp reverse.ws reverse.hekaton) kind=reverse
       labels=('TCP       - TLS links' 'WS        - WebSocket inside TLS' 'HEKATON   - for long, lossy lines');;
    3) ids=(vip.icmp vip.gre vip.tcp vip.udp vip.ipip vip.bip) kind=vip
       labels=('ICMP      - inside ping, needs no open port' 'GRE       - needs no open port' 'TCP       - one TCP port' \
               'UDP       - one UDP port' 'IPIP      - smallest header' 'Bare IP   - needs its protocol let through');;
    4) tr=ip.spoof kind=spoof
       echo; echo "  ${B}Spoof${Z} ${D}- pick the packet shape. UDP is the default; try another if the line drops it.${Z}"
       choose 'UDP    - the default, start here' 'TCP    - looks like a connection' 'ICMP   - looks like ping' \
              'IPIP   - IP inside IP, smallest header' 'GRE    - GRE header' 'ESP    - looks like IPsec'
       [[ $c -ge 1 ]] || return
       method=(udp tcp icmp ipip gre esp); method=${method[c-1]};;
  esac
  if [[ -z $tr ]]; then choose "${labels[@]}"; [[ $c -ge 1 ]] || return; tr=${ids[c-1]}; fi
  # Spoof from the connection test still needs its shape.
  if [[ $kind == spoof && -z $method ]]; then
    echo; echo "  ${B}Spoof${Z} ${D}- pick the packet shape. UDP is the default; try another if the line drops it.${Z}"
    choose 'UDP    - the default, start here' 'TCP    - looks like a connection' 'ICMP   - looks like ping' \
           'IPIP   - IP inside IP, smallest header' 'GRE    - GRE header' 'ESP    - looks like IPsec'
    [[ $c -ge 1 ]] || return
    method=(udp tcp icmp ipip gre esp); method=${method[c-1]}
  fi
  a=(create --json --transport "$tr" --role iran)
  # The same questions as the web panel, in its order: mode/profile, the tunnel
  # port between the servers, then the forwarded ports for users.
  ask_mode "$kind" mode modelabel || return
  case $kind in
    vip) a+=(--set "tuning_profile=$mode");;
    *)   a+=(--mode "$mode");;
  esac
  # Protocols without a port of their own (ICMP, GRE, IPIP) get none, as in the panel.
  case $tr in
    # Those with only a number to tell tunnels apart choose a free one by themselves.
    ip.icmp|ip.gre|ip.ipip|ip.fusion|ip.ah|ip.etherip|ip.l2tp|ip.6in4|ip.sctp|ip.dccp|ip.ipcomp|ip.udplite|ip.hip|ip.mpls) port='';;
    reverse.*) ask_tunnel_port 7000 port || return; a+=(--port "$port");;
    *) ask_tunnel_port 51820 port || return; a+=(--port "$port");;
  esac
  if [[ $kind != reverse ]]; then
    [[ -n $remote ]] || ask_ip 'IP of the FOREIGN server' remote || return
    a+=(--remote "$remote")
  fi
  ask_ports fwd || return
  if [[ -n $port ]]; then
    local x IFS=,; for x in $fwd; do
      if [[ ${x%%[=/]*} == "$port" ]]; then
        echo "  ${R}Port $port is the tunnel's own port; it cannot be forwarded too. Nothing was made.${Z}"; return
      fi
    done; unset IFS
  fi
  if [[ $kind == spoof ]]; then
    echo "  ${D}Forged source addresses: addresses this tunnel claims to send from.${Z}"
    echo "  ${D}The foreign server gets the same two lists swapped, by itself.${Z}"
    ask_ips 'Forged IPs of THIS (Iran) server' s1 || return
    ask_ips 'Forged IPs of the FOREIGN server' s2 || return
    if [[ $s1 == "$s2" ]]; then echo "  ${R}The two lists must differ; nothing was made.${Z}"; return; fi
    a+=(--spoof-ips "$s1" --peer-spoof-ips "$s2" --set "spoof_method=${method:-udp}")
  fi
  section 'Review - check, then confirm'
  row 'Protocol:' "$tr"
  [[ $kind == spoof ]] && row 'Packet shape:' "${method:-udp}"
  [[ $kind == reverse ]] || row 'Foreign server:' "$remote"
  case $kind in
    reverse) row 'Mode:' "$modelabel";;
    vip)     row 'Made for:' "$modelabel";;
    *)       row 'Profile:' "$modelabel";;
  esac
  row 'Tunnel port:' "${port:-none for this protocol}"
  row 'Forwarded ports:' "$fwd"
  if [[ $kind == spoof ]]; then row 'Iran forged IPs:' "$s1"; row 'Foreign forged IPs:' "$s2"; fi
  echo
  yes 'Make it' || { echo '  Nothing was made.'; return; }
  if ! out=$("$T" "${a[@]}" --forward "$fwd" 2>&1); then echo; sed "s/^/  ${R}/; s/\$/$Z/" <<<"$out"; return; fi
  name=$(val "$out" name) tok=$(val "$out" token) ip=$(val "$out" local)
  # A reverse tunnel has no address of its own, and behind NAT the one of the interface is of no use.
  [[ -n $ip && $(val "$out" private) != true ]] || ip=$(IRANIP)
  [[ $ip =~ ^[0-9.]+$ ]] || ask 'Public IP of THIS (Iran) server' ip
  echo; dot "$E" "Made on this server: $name"
  printf '
  %sNow on the FOREIGN server:%s  titan  ->  Tunnels  ->  2  ->  paste this code:

' "$B" "$Z"
  printf '%s%s%s

' "$E" "$(code_of "$tr|$kind|$name|$ip|$port|$(targets "$fwd")|$s1|$s2|$(val "$out" peer_cidr)|$(val "$out" address)|$(val "$out" key)|$tok|$method|$mode")" "$Z"
  echo "  ${D}Keep it private: whoever has it can take the place of the foreign server.${Z}"
}

# FOREIGN server: paste the code, nothing else.
join_tunnel() {
  local code more dec x tr kind name ip port allow s1 s2 own peer key tok method mode sum out
  echo; echo "  ${B}FOREIGN server${Z} ${D}- paste the code that the Iran server showed.${Z}"
  ask 'Code' code; [[ -n $code ]] || return
  # A copy from a narrow screen may have line breaks in it.
  while read -r -t 0.4 more; do code+=$more; done
  dec=$(tr -cd 'A-Za-z0-9+/=' <<<"$code" | base64 -d 2>/dev/null | tr -d '\0') sum=${dec##*|} x=${dec%|*}
  if [[ $x != '1|'* || $sum != "$(printf '%s' "$x" | cksum | cut -d' ' -f1)" ]]; then
    echo "  ${R}The code is not complete. Copy all of it from the Iran server again.${Z}"; return
  fi
  IFS='|' read -r _ tr kind name ip port allow s1 s2 own peer key tok method mode <<<"$x"
  local -a a=(create --transport "$tr" --role foreign --name "$name" --allow-ports "$allow")
  [[ -z $tok ]] || a+=(--token -)
  case $kind in
    reverse) a+=(--server "$ip" --port "$port");;
    spoof) a+=(--remote "$ip" --spoof-ips "$s2" --peer-spoof-ips "$s1" --set "spoof_method=${method:-udp}")
       [[ -z $port ]] || a+=(--port "$port");;
    *) a+=(--remote "$ip")
       [[ -z $port ]] || a+=(--port "$port")
       # Without a token nothing else tells the addresses.
       [[ -n $tok ]] || { a+=(--address "$own" --peer-address "${peer%/*}"); [[ -z $key ]] || a+=(--key "$key"); };;
  esac
  # The mode/profile chosen on the Iran server, as the panel sets it on both ends.
  # A reverse tunnel's mode lives on the Iran end only; older codes carry none.
  if [[ -n ${mode:-} && $kind != reverse ]]; then
    if [[ $kind == vip ]]; then a+=(--set "tuning_profile=$mode"); else a+=(--mode "$mode"); fi
  fi
  if ! out=$(printf '%s\n' "$tok" | "$T" "${a[@]}" 2>&1); then echo; sed "s/^/  ${R}/; s/\$/$Z/" <<<"$out"; return; fi
  printf '\n  Connecting '
  for _ in $(seq 20); do
    if "$T" status "$name" 2>/dev/null | grep -q '^Status.*Connected'; then echo; dot "$E" "Connected: $name"; return; fi
    printf .; sleep 1
  done
  echo; dot "$R" "$name is set up, but the Iran server has not answered yet."
  echo "  ${D}It goes on trying. If it stays so, the line blocks this method: delete it on both servers and try another one.${Z}"
}

# Entry 0 of the main menu.
tests_menu() {
  ZLABEL=Back choose 'Connection test - the tunnels TITAN has, with ping and speed' \
                     'Protocol scan - which IP protocol numbers pass, also ones without a tunnel yet'
  case $c in 1) conn_test;; 2) proto_scan;; esac
}

# Both servers run this at the same time, like the connection test.
proto_scan() {
  local peer; local -a more=()
  echo; echo "  ${B}Protocol scan${Z} ${D}- 24 IP protocol numbers, in about half a minute.${Z}"
  echo "  ${D}Start it on BOTH servers, each with the IP of the other.${Z}"
  ask 'IP of the OTHER server' peer; [[ -n $peer ]] || return
  echo "  ${D}VRRP, PIM, RSVP, EIGRP, OSPF and IS-IS belong to routers. Some hosting companies watch for them. Same answer on both servers.${Z}"
  yes 'Test these six too' && more=(--routing)
  echo; show protoscan "$peer" "${more[@]}"
}

# Both servers run this at the same time; nothing but the address of the other one is needed.
conn_test() {
  local peer best f
  echo; echo "  ${B}Connection test${Z} ${D}- which protocols does the line let through, and how fast is each?${Z}"
  echo "  ${D}Start it on BOTH servers, each with the IP of the other. It waits until both are there, then takes about a minute and shows the bandwidth of each protocol.${Z}"
  ask 'IP of the OTHER server' peer; [[ -n $peer ]] || return
  f=$(mktemp); echo
  "$T" conntest "$peer" 2>&1 | tee "$f" | sed -u 's/^/  /'
  best=$(sed -nE 's/^  1\. .*\(([a-z0-9.]+)\)$/\1/p' "$f"); rm -f "$f"
  [[ -n $best ]] || return
  echo; echo "  ${D}On the foreign server you are done here: answer N, then paste the code of the Iran server.${Z}"
  yes "Is this the IRAN server, and make the tunnel with $best now?" && make_tunnel "$best" "$peer"
}

# Spoof tester: do forged-source packets, in all six shapes, reach the other
# server? CLI only, by design not in the web panel. Receiver first, then sender.
spoof_tester() {
  local ZLABEL=Back port window token target sources attempts
  section 'Spoof tester'
  echo "  ${D}Checks which forged source addresses and packet shapes reach the other server.${Z}"
  echo "  ${D}Two steps: start the RECEIVER on the other server first, then the SENDER here.${Z}"
  echo "  ${D}Use the same port and test word on both servers. The result table is on the receiver.${Z}"
  choose 'Receiver - run this FIRST, on the other server; it waits and shows the result' \
         'Sender - run this SECOND, on this server; it sends the test packets'
  case $c in
    0) return;;
    1) ask_number 'Test port' 51820 1 65535 port || return
       ask_number 'Wait how many seconds for the sender' 30 5 600 window || return
       ask_token token || return
       section 'Receiver - check, then start'
       row 'Role:' 'receiver (start this first)'
       row 'Test port:' "$port"
       row 'Waiting:' "$window seconds"
       row 'Test word:' "$token"
       echo; echo "  ${D}Then, on the other server: titan -> Spoof tester -> Sender, same port and test word.${Z}"
       yes 'Start waiting now' || { echo '  Nothing was started.'; return; }
       echo; show spoof-check receiver --port "$port" --window "$window" --token "$token"
       echo "  ${D}PASS = that source and shape got through well. weak = some arrived, many were lost.${Z}"
       echo "  ${D}Not listed = nothing arrived: the line drops that source or shape.${Z}";;
    2) ask_ip 'Real IP of the OTHER server (where the receiver waits)' target || return
       ask_sources sources || return
       ask_number 'Test port' 51820 1 65535 port || return
       ask_number 'Test packets per source and shape' 20 1 200 attempts || return
       ask_token token || return
       section 'Sender - check, then send'
       row 'Role:' 'sender (receiver must already be waiting)'
       row 'Other server:' "$target"
       row 'Forged sources:' "$sources"
       row 'Shapes:' 'all six: udp, tcp, icmp, ipip, gre, esp'
       row 'Test port:' "$port"
       row 'Packets each:' "$attempts"
       row 'Test word:' "$token"
       echo
       yes 'Send the test packets now' || { echo '  Nothing was sent.'; return; }
       echo; show spoof-check sender --target "$target" --sources "$sources" --port "$port" --attempts "$attempts" --token "$token"
       echo "  ${D}Done here. Read the PASS / weak table on the receiver server.${Z}";;
  esac
}

my_tunnels() {
  local ZLABEL=Back p; local -a names=()
  mapfile -t names < <("$T" list 2>/dev/null | sed -nE 's/^[0-9]+\.[[:space:]]+([A-Za-z0-9_-]+).*/\1/p')
  if [[ ${#names[@]} -eq 0 ]]; then echo '  No tunnels yet.'; return; fi
  section 'My tunnels'
  local i=0 n; for n in "${names[@]}"; do i=$((i + 1)); printf '  %d. %s\n' $i "$n"; done; echo
  ask 'Which one (Enter = back)' n; [[ $n =~ ^[0-9]{1,4}$ ]] && ((10#$n >= 1 && 10#$n <= ${#names[@]})) || return
  n=${names[10#$n-1]}
  choose 'Status and logs - is it connected, and what happened' 'Add a port - forward one more user port' 'Start - turn this tunnel on' 'Stop - turn this tunnel off' 'Restart - off and on again' 'Delete - remove this tunnel' 'Ping - delay through the tunnel' 'Speed test - measure between the two servers'
  case $c in
    1) show status "$n"; echo; show logs "$n";;
    2) ask 'Port, e.g. 2053 or 8080=443' p; [[ -z $p ]] || show port add "$n" "$p";;
    3) show start "$n";; 4) show stop "$n";; 5) show restart "$n";;
    6) yes "Delete $n" && show delete "$n";;
    7) show ping "$n";;
    8) # The tunnels of the Direct and VIP kind are measured between both servers.
       choose 'Measure now' 'Answer the other server (start this one first)'
       case $c in 1) show bench "$n";; 2) show bench "$n" --serve;; esac;;
  esac
}
# Make and manage tunnels from the command line, next to the web panel.
manage_tunnels() {
  while :; do
    section 'Tunnels'
    show list
    ZLABEL=Back choose 'Make a tunnel - this is the IRAN server; you get a code for the other end' 'Join a tunnel - this is the FOREIGN server; paste the code from Iran' 'My tunnels - status, ports, speed, start, stop, delete'
    case $c in 1) make_tunnel;; 2) join_tunnel;; 3) my_tunnels;; 0) return;; esac
    pause
  done
}

[[ $EUID -eq 0 ]] || { echo '  Root privileges required.'; exit 1; }
trap 'echo; exit 0' INT
while :; do
  printf '\n  %sTITAN TUNNEL%s  %sv%s%s\n  %s%s%s\n\n' "$B" "$Z" "$D" "$("$T" version 2>/dev/null | awk '{print $2}')" "$Z" "$D" '----------------------------------------' "$Z"
  "$T" list >/dev/null 2>&1 || dot "$R" 'The engine is not running: systemctl restart titan'
  if [[ -f $CONF/panel.toml ]]; then
    s=$("$T" panel status 2>&1)
    if grep -q '^State.*running' <<<"$s"; then dot "$E" 'The web panel is running'; else dot "$R" 'The web panel is not running'; fi
    printf '  %s%s%s\n' "$B" "$(sed -n 's/^Address *: //p' <<<"$s")" "$Z"
    echo "  ${D}The panel does tunnels, ports, servers and tests. You can also make and manage tunnels here by hand.${Z}"
    choose_main '#Tunnels' 'Tunnels - make and manage tunnels here' 'Spoof tester - which forged sources reach the other server' '#Server' 'New password - change the web panel password' 'Restart the panel - tunnels keep running' 'Update - install the newest TITAN' 'Uninstall - remove TITAN from this server'
    case $c in 0) tests_menu;; 1) manage_tunnels;; 2) spoof_tester;; 3) "$T" panel password;; 4) show panel restart;; 5) update;; 6) remove; continue;; 7) exit 0;; esac
  elif [[ -f $CONF/node.toml ]]; then
    dot "$E" 'This server is a node'
    echo "  ${D}Managed from the web panel on your Iran server; you can also make and manage tunnels here by hand.${Z}"
    choose_main '#Tunnels' 'Tunnels - make and manage tunnels here' 'Spoof tester - which forged sources reach the other server' '#Server' 'Panel connection - test the link to your panel' 'Leave the panel - tunnels keep running' 'Uninstall - remove TITAN from this server'
    case $c in 0) tests_menu;; 1) manage_tunnels;; 2) spoof_tester;; 3) show node test;; 4) yes 'Leave the panel?' && show node leave;; 5) remove; continue;; 6) exit 0;; esac
  else
    dot "$D" 'No web panel is set up on this server'
    choose_main '#Tunnels' 'Tunnels - make and manage tunnels here' 'Spoof tester - which forged sources reach the other server' '#Server' 'Set up the web panel - this is the IRAN server' 'Connect to a panel - this is the FOREIGN server' 'Uninstall - remove TITAN from this server'
    case $c in
      0) tests_menu;;
      1) manage_tunnels;;
      2) spoof_tester;;
      3) "$T" panel setup;;
      4) echo '  In the panel: Nodes, Add node, "TITAN is installed there already".'; ask 'Code' n; [[ -z $n ]] || printf '%s\n' "$n" | "$T" node join - 2>&1 | sed 's/^/  /';;
      5) remove; continue;; 6) exit 0;;
    esac
  fi
  pause
done
