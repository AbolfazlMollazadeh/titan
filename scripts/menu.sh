#!/usr/bin/env bash
# What `titan` shows. Tunnels, ports, servers, tests and logs are in the web panel; here is only what
# cannot be done there: its address, a lost password, update and removal.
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
# choose LABEL... ; the answer is in $c
choose() {
  local x i=0; echo
  for x in "$@"; do i=$((i + 1)); printf '  %d. %s\n' $i "$x"; done; printf '  0. %s\n\n' "${ZLABEL:-Exit}"
  while :; do
    ask 'Select' c; [[ $c =~ ^[0-9]$ ]] && ((c <= $#)) && return
    printf '  %sEnter a number between 0 and %d.%s\n' "$R" $# "$Z"
  done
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
  local tr=${1:-} port='' fwd remote=${2:-} s1='' s2='' ip out name tok kind=direct ZLABEL=Back
  echo; echo "  ${B}IRAN server${Z} ${D}- you get a code at the end; paste it on the foreign server.${Z}"
  [[ -n $tr ]] || choose 'Direct   - ESP, TITAN UDP, Raw TCP, ICMP, GRE, IPIP' \
         'Reverse  - TCP, WS, HEKATON (the foreign server calls Iran)' \
         'VIP      - ICMP, GRE, TCP, UDP, IPIP, Bare IP, encrypted by TITAN' \
         'Spoof    - forged source address'
  local -a ids=() labels=() a=()
  # From the connection test: the method is known already.
  if [[ -n $tr ]]; then [[ $tr != reverse.* ]] || kind=reverse; c=; fi
  case $c in
    0) return;;
    1) ids=(ip.esp ip.udp ip.rawtcp ip.icmp ip.gre ip.ipip)
       labels=('ESP       - encrypted by the kernel, needs no open port' 'TITAN UDP - encrypted, one UDP port' \
               'Raw TCP   - encrypted, where UDP is blocked' 'ICMP      - inside ping, not encrypted' \
               'GRE       - not encrypted' 'IPIP      - not encrypted');;
    2) ids=(reverse.tcp reverse.ws reverse.hekaton) kind=reverse
       labels=('TCP       - TLS links' 'WS        - WebSocket inside TLS' 'HEKATON   - for long, lossy lines');;
    3) ids=(vip.icmp vip.gre vip.tcp vip.udp vip.ipip vip.bip)
       labels=('ICMP      - inside ping, needs no open port' 'GRE       - needs no open port' 'TCP       - one TCP port' \
               'UDP       - one UDP port' 'IPIP      - smallest header' 'Bare IP   - needs its protocol let through');;
    4) tr=ip.spoof kind=spoof;;
  esac
  if [[ -z $tr ]]; then choose "${labels[@]}"; [[ $c -ge 1 ]] || return; tr=${ids[c-1]}; fi
  a=(create --json --transport "$tr" --role iran)
  if [[ $kind == reverse ]]; then
    ask 'Tunnel port (Enter = 7000)' port; port=${port:-7000}; a+=(--port "$port")
  else
    [[ -n $remote ]] || ask 'IP of the FOREIGN server' remote
    [[ -n $remote ]] || { echo "  ${R}Nothing was made: the IP is missing.${Z}"; return; }
    a+=(--remote "$remote")
  fi
  if [[ $kind == spoof ]]; then
    ask 'Forged IPs of THIS server (a,b)' s1; ask 'Forged IPs of the FOREIGN server (a,b)' s2
    a+=(--spoof-ips "$s1" --peer-spoof-ips "$s2")
  fi
  ask 'Ports for users (Enter = 443), e.g. 443,2053 or 8080=443' fwd; fwd=${fwd:-443}
  if ! out=$("$T" "${a[@]}" --forward "$fwd" 2>&1); then echo; sed "s/^/  ${R}/; s/\$/$Z/" <<<"$out"; return; fi
  name=$(val "$out" name) tok=$(val "$out" token) ip=$(val "$out" local)
  # A reverse tunnel has no address of its own, and behind NAT the one of the interface is of no use.
  [[ -n $ip && $(val "$out" private) != true ]] || ip=$(IRANIP)
  [[ $ip =~ ^[0-9.]+$ ]] || ask 'Public IP of THIS (Iran) server' ip
  echo; dot "$E" "Made on this server: $name"
  printf '\n  %sNow on the FOREIGN server:%s  titan  ->  Tunnels  ->  2  ->  paste this code:\n\n' "$B" "$Z"
  printf '%s%s%s\n\n' "$E" "$(code_of "$tr|$kind|$name|$ip|$port|$(targets "$fwd")|$s1|$s2|$(val "$out" peer_cidr)|$(val "$out" address)|$(val "$out" key)|$tok")" "$Z"
  echo "  ${D}Keep it private: whoever has it can take the place of the foreign server.${Z}"
}

# FOREIGN server: paste the code, nothing else.
join_tunnel() {
  local code more dec x tr kind name ip port allow s1 s2 own peer key tok sum out
  echo; echo "  ${B}FOREIGN server${Z} ${D}- paste the code that the Iran server showed.${Z}"
  ask 'Code' code; [[ -n $code ]] || return
  # A copy from a narrow screen may have line breaks in it.
  while read -r -t 0.4 more; do code+=$more; done
  dec=$(tr -cd 'A-Za-z0-9+/=' <<<"$code" | base64 -d 2>/dev/null | tr -d '\0') sum=${dec##*|} x=${dec%|*}
  if [[ $x != '1|'* || $sum != "$(printf '%s' "$x" | cksum | cut -d' ' -f1)" ]]; then
    echo "  ${R}The code is not complete. Copy all of it from the Iran server again.${Z}"; return
  fi
  IFS='|' read -r _ tr kind name ip port allow s1 s2 own peer key tok <<<"$x"
  local -a a=(create --transport "$tr" --role foreign --name "$name" --allow-ports "$allow")
  [[ -z $tok ]] || a+=(--token -)
  case $kind in
    reverse) a+=(--server "$ip" --port "$port");;
    spoof) a+=(--remote "$ip" --spoof-ips "$s2" --peer-spoof-ips "$s1");;
    *) a+=(--remote "$ip")
       # Without a token nothing else tells the addresses.
       [[ -n $tok ]] || { a+=(--address "$own" --peer-address "${peer%/*}"); [[ -z $key ]] || a+=(--key "$key"); };;
  esac
  if ! out=$(printf '%s\n' "$tok" | "$T" "${a[@]}" 2>&1); then echo; sed "s/^/  ${R}/; s/\$/$Z/" <<<"$out"; return; fi
  printf '\n  Connecting '
  for _ in $(seq 20); do
    if "$T" status "$name" 2>/dev/null | grep -q '^Status.*Connected'; then echo; dot "$E" "Connected: $name"; return; fi
    printf .; sleep 1
  done
  echo; dot "$R" "$name is set up, but the Iran server has not answered yet."
  echo "  ${D}It goes on trying. If it stays so, the line blocks this method: delete it on both servers and try another one.${Z}"
}

# Both servers run this at the same time; nothing but the address of the other one is needed.
conn_test() {
  local peer best f
  echo; echo "  ${B}Connection test${Z} ${D}- which protocols does the line between your two servers let through?${Z}"
  echo "  ${D}Start it on BOTH servers, each with the IP of the other. It waits until both are there, then takes 15 seconds.${Z}"
  ask 'IP of the OTHER server' peer; [[ -n $peer ]] || return
  f=$(mktemp); echo
  "$T" conntest "$peer" 2>&1 | tee "$f" | sed -u 's/^/  /'
  best=$(sed -nE 's/^  1\. .*\(([a-z.]+)\)$/\1/p' "$f"); rm -f "$f"
  [[ -n $best ]] || return
  echo; echo "  ${D}On the foreign server you are done here: answer N, then paste the code of the Iran server.${Z}"
  yes "Is this the IRAN server, and make the tunnel with $best now?" && make_tunnel "$best" "$peer"
}

my_tunnels() {
  local ZLABEL=Back p; local -a names=()
  mapfile -t names < <("$T" list 2>/dev/null | sed -nE 's/^[0-9]+\.[[:space:]]+([A-Za-z0-9_-]+).*/\1/p')
  if [[ ${#names[@]} -eq 0 ]]; then echo '  No tunnels yet.'; return; fi
  echo; local i=0 n; for n in "${names[@]}"; do i=$((i + 1)); printf '  %d. %s\n' $i "$n"; done; echo
  ask 'Which one (Enter = back)' n; [[ $n =~ ^[0-9]{1,4}$ ]] && ((10#$n >= 1 && 10#$n <= ${#names[@]})) || return
  n=${names[10#$n-1]}
  choose 'Status and logs' 'Add a port' Start Stop Restart Delete 'Ping through the tunnel' 'Speed test'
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
    echo; show list
    ZLABEL=Back choose 'This is the IRAN server: make a tunnel, get a code' 'This is the FOREIGN server: paste the code' 'My tunnels: status, ports, speed, start, stop, delete' 'Connection test: what works between the two servers?'
    case $c in 1) make_tunnel;; 2) join_tunnel;; 3) my_tunnels;; 4) conn_test;; 0) return;; esac
    pause
  done
}

[[ $EUID -eq 0 ]] || { echo '  Root privileges required.'; exit 1; }
trap 'echo; exit 0' INT
while :; do
  printf '\n%sTITAN TUNNEL%s %sv%s%s\n\n' "$B" "$Z" "$D" "$("$T" version 2>/dev/null | awk '{print $2}')" "$Z"
  "$T" list >/dev/null 2>&1 || dot "$R" 'The engine is not running: systemctl restart titan'
  if [[ -f $CONF/panel.toml ]]; then
    s=$("$T" panel status 2>&1)
    if grep -q '^State.*running' <<<"$s"; then dot "$E" 'The web panel is running'; else dot "$R" 'The web panel is not running'; fi
    printf '  %s%s%s\n' "$B" "$(sed -n 's/^Address *: //p' <<<"$s")" "$Z"
    echo "  ${D}The panel does tunnels, ports, servers and tests. You can also make and manage tunnels here by hand.${Z}"
    choose 'Tunnels and connection test' 'New password' 'Restart the panel (tunnels go on)' Update Uninstall
    case $c in 1) manage_tunnels;; 2) "$T" panel password;; 3) show panel restart;; 4) update;; 5) remove; continue;; 0) exit 0;; esac
  elif [[ -f $CONF/node.toml ]]; then
    dot "$E" 'This server is a node'
    echo "  ${D}Managed from the web panel on your Iran server; you can also make and manage tunnels here by hand.${Z}"
    choose 'Tunnels and connection test' 'Test the connection to the panel' 'Leave the panel (tunnels stay)' Uninstall
    case $c in 1) manage_tunnels;; 2) show node test;; 3) yes 'Leave the panel?' && show node leave;; 4) remove; continue;; 0) exit 0;; esac
  else
    dot "$D" 'No web panel is set up on this server'
    choose 'Tunnels and connection test' 'Set up the web panel here (Iran server)' 'Connect this server to a panel (foreign server)' Uninstall
    case $c in
      1) manage_tunnels;;
      2) "$T" panel setup;;
      3) echo '  In the panel: Nodes, Add node, "TITAN is installed there already".'; ask 'Code' n; [[ -z $n ]] || printf '%s\n' "$n" | "$T" node join - 2>&1 | sed 's/^/  /';;
      4) remove; continue;; 0) exit 0;;
    esac
  fi
  pause
done
