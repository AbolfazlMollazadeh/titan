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
  for x in "$@"; do i=$((i + 1)); printf '  %d. %s\n' $i "$x"; done; printf '  0. Exit\n\n'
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

[[ $EUID -eq 0 ]] || { echo '  Root privileges required.'; exit 1; }
trap 'echo; exit 0' INT
while :; do
  printf '\n%sTITAN TUNNEL%s %sv%s%s\n\n' "$B" "$Z" "$D" "$("$T" version 2>/dev/null | awk '{print $2}')" "$Z"
  "$T" list >/dev/null 2>&1 || dot "$R" 'The engine is not running: systemctl restart titan'
  if [[ -f $CONF/panel.toml ]]; then
    s=$("$T" panel status 2>&1)
    if grep -q '^State.*running' <<<"$s"; then dot "$E" 'The web panel is running'; else dot "$R" 'The web panel is not running'; fi
    printf '  %s%s%s\n' "$B" "$(sed -n 's/^Address *: //p' <<<"$s")" "$Z"
    echo "  ${D}Tunnels, ports and servers: all of it is in the panel.${Z}"
    choose 'New password' 'Restart the panel (tunnels go on)' Update Uninstall
    case $c in 1) "$T" panel password;; 2) show panel restart;; 3) update;; 4) remove; continue;; 0) exit 0;; esac
  elif [[ -f $CONF/node.toml ]]; then
    dot "$E" 'This server is a node'
    echo "  ${D}Everything is done in the web panel on your Iran server.${Z}"
    choose 'Test the connection to the panel' 'Leave the panel (tunnels stay)' Uninstall
    case $c in 1) show node test;; 2) yes 'Leave the panel?' && show node leave;; 3) remove; continue;; 0) exit 0;; esac
  else
    dot "$D" 'No web panel is set up on this server'
    choose 'Set up the web panel here (Iran server)' 'Connect this server to a panel (foreign server)' Uninstall
    case $c in
      1) "$T" panel setup;;
      2) echo '  In the panel: Nodes, Add node, "TITAN is installed there already".'; ask 'Code' n; [[ -z $n ]] || printf '%s\n' "$n" | "$T" node join - 2>&1 | sed 's/^/  /';;
      3) remove; continue;; 0) exit 0;;
    esac
  fi
  pause
done
