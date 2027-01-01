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
# Build one tunnel from the command line: the Iran half here, the ready command for the foreign server printed.
make_tunnel() {
  local tr name port fwd remote s1 s2 ip aport out rc ZLABEL=Back
  echo "  ${D}Make a tunnel. Set up each end on its own server; this makes the Iran end and prints the other.${Z}"
  choose 'Reverse  - the foreign server dials in to Iran' \
         'Direct   - Iran and the foreign server reach each other' \
         "VIP      - TITAN's own packets, between two TITAN servers" \
         'Spoof    - a Direct tunnel with a forged source address'
  local fam=$c; [[ $fam -ge 1 ]] || return
  local -a ids=() labels=()
  case $fam in
    1) ids=(reverse.tcp reverse.ws reverse.hekaton)
       labels=('TCP      - TLS links kept ready, one per user connection' \
               'WS       - WebSocket, always inside TLS' \
               'HEKATON  - TITAN own protocol for long, lossy paths');;
    2) ids=(ip.udp ip.rawtcp ip.icmp ip.esp ip.gre ip.ipip)
       labels=('TITAN UDP - one UDP port, encrypted. The usual choice' \
               'Raw TCP   - over TCP, encrypted. Where UDP is blocked' \
               'ICMP      - inside ping messages. A fallback (not encrypted)' \
               'ESP       - IPsec by the kernel. Needs IP protocol 50' \
               'GRE       - known by every router (not encrypted)' \
               'IPIP      - smallest overhead (not encrypted)');;
    3) ids=(vip.udp vip.tcp vip.icmp vip.gre vip.ipip vip.bip)
       labels=('UDP     - one port, passes most networks' \
               'TCP     - one TCP port, a lost packet holds up nothing else' \
               'ICMP    - no port at all, inside ping messages' \
               'GRE     - where the network lets GRE through' \
               'IPIP    - smallest header, most room for data' \
               'Bare IP - raw IP, needs the whole protocol let through');;
    4) tr=ip.spoof;;
  esac
  if [[ $fam -ne 4 ]]; then
    choose "${labels[@]}"; [[ ${c:-0} -ge 1 ]] || return; tr=${ids[c-1]}
  fi
  ask 'A name for it (Enter = automatic)' name
  local -a nameo=(); [[ -z $name ]] || nameo=(--name "$name")
  ip=$(IRANIP); [[ -n $ip ]] || ask 'Public IP of THIS (Iran) server' ip
  if [[ $tr == reverse.* ]]; then
    ask 'Tunnel port the foreign server connects to (e.g. 7000)' port
    ask 'Ports for users, e.g. 443 or 8080=443,2053=2053' fwd
    [[ -n $port && -n $fwd ]] || { echo "  ${R}A port and at least one forward are needed.${Z}"; return; }
    out=$("$T" create --transport "$tr" "${nameo[@]}" --role iran --port "$port" --forward "$fwd" 2>&1); rc=$?
  else
    ask 'Public IP of the FOREIGN server' remote
    ask 'Ports for users, e.g. 443 or 8080=443' fwd
    [[ -n $remote && -n $fwd ]] || { echo "  ${R}The foreign IP and at least one forward are needed.${Z}"; return; }
    local -a extra=()
    if [[ $tr == ip.spoof ]]; then
      echo "  ${D}Forged source addresses. Both providers must let spoofed packets out.${Z}"
      ask 'Forged source IPs of THIS server (comma separated)' s1
      ask 'Forged source IPs of the FOREIGN server' s2
      [[ -n $s1 && -n $s2 ]] || { echo "  ${R}Spoof needs both lists.${Z}"; return; }
      extra=(--spoof-ips "$s1" --peer-spoof-ips "$s2")
    fi
    out=$("$T" create --transport "$tr" "${nameo[@]}" --role iran --remote "$remote" --forward "$fwd" "${extra[@]}" 2>&1); rc=$?
  fi
  sed 's/^/  /' <<<"$out"
  [[ $rc -eq 0 ]] || return
  aport=$(targets "$fwd")
  echo; echo "  ${B}Now run this on the FOREIGN server${Z} ${D}(it asks for the pairing token above)${Z}:"
  if [[ $tr == reverse.* ]]; then
    echo "  ${E}titan create --transport $tr ${name:+--name $name }--role foreign --server $ip --port $port --token - --allow-ports $aport${Z}"
  elif [[ $tr == ip.spoof ]]; then
    echo "  ${E}echo 'TOKEN' | titan create --transport ip.spoof ${name:+--name $name }--role foreign --remote $ip --token - --spoof-ips $s2 --peer-spoof-ips $s1 --allow-ports $aport${Z}"
    echo "  ${D}Replace TOKEN with the pairing token shown above.${Z}"
  else
    echo "  ${E}titan create --transport $tr ${name:+--name $name }--role foreign --remote $ip --token - --allow-ports $aport${Z}"
  fi
  echo; echo "  ${D}Then here: titan status ${name:-the tunnel}. Add more ports later: titan port ...${Z}"
}

# Choose an existing tunnel by name into $pick; 1 if there are none or the user cancels.
pick_tunnel() {
  local names=() ZLABEL=Cancel
  mapfile -t names < <("$T" list 2>/dev/null | sed -nE 's/^[0-9]+\.[[:space:]]+([A-Za-z0-9_-]+).*/\1/p')
  [[ ${#names[@]} -gt 0 ]] || { echo "  ${D}No tunnels yet. Make one with Create.${Z}"; return 1; }
  choose "${names[@]}"; [[ ${c:-0} -ge 1 ]] || return 1; pick=${names[c-1]}
}
# Make and manage tunnels from the command line, next to the web panel.
manage_tunnels() {
  local ZLABEL=Back pick
  while :; do
    echo; "$T" list 2>&1 | sed 's/^/  /'
    choose 'Create a tunnel' 'Status and recent logs' 'Ports: list and add' 'Start a tunnel' 'Stop a tunnel' 'Restart a tunnel' 'Delete a tunnel'
    case $c in
      1) make_tunnel;;
      2) pick_tunnel && { show status "$pick"; echo; show logs "$pick"; };;
      3) pick_tunnel && { show port; local pp; ask 'Add a port (Enter to skip), e.g. 8080=443 or 2053' pp; [[ -z $pp ]] || show port add "$pick" "$pp"; };;
      4) pick_tunnel && show start "$pick";;
      5) pick_tunnel && show stop "$pick";;
      6) pick_tunnel && show restart "$pick";;
      7) pick_tunnel && yes "Delete $pick" && show delete "$pick";;
      0) return;;
    esac
    [[ ${c:-0} -ge 1 ]] && pause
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
    choose 'Tunnels: create, start, stop, delete' 'New password' 'Restart the panel (tunnels go on)' Update Uninstall
    case $c in 1) manage_tunnels;; 2) "$T" panel password;; 3) show panel restart;; 4) update;; 5) remove; continue;; 0) exit 0;; esac
  elif [[ -f $CONF/node.toml ]]; then
    dot "$E" 'This server is a node'
    echo "  ${D}Managed from the web panel on your Iran server; you can also make and manage tunnels here by hand.${Z}"
    choose 'Tunnels: create, start, stop, delete' 'Test the connection to the panel' 'Leave the panel (tunnels stay)' Uninstall
    case $c in 1) manage_tunnels;; 2) show node test;; 3) yes 'Leave the panel?' && show node leave;; 4) remove; continue;; 0) exit 0;; esac
  else
    dot "$D" 'No web panel is set up on this server'
    choose 'Tunnels: create, start, stop, delete' 'Set up the web panel here (Iran server)' 'Connect this server to a panel (foreign server)' Uninstall
    case $c in
      1) manage_tunnels;;
      2) "$T" panel setup;;
      3) echo '  In the panel: Nodes, Add node, "TITAN is installed there already".'; ask 'Code' n; [[ -z $n ]] || printf '%s\n' "$n" | "$T" node join - 2>&1 | sed 's/^/  /';;
      4) remove; continue;; 0) exit 0;;
    esac
  fi
  pause
done
