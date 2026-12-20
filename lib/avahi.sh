# shellcheck shell=bash
# Avahi (mDNS) limitado a tu red ("slacksec install avahi" y su auditoria):
# avahi-daemon.conf editado sin borrar nada (conf_edit_ini, lib/editconf.sh):
#   - allow-interfaces= la interfaz de tu red (la de la ruta por defecto): sin
#     ella responde y se anuncia tambien en los bridges de Docker y en
#     cualquier interfaz nueva. La que ya tenga el fichero se conserva
#   - check-response-ttl=yes: descarta respuestas mDNS que no vienen de la red
#     local (TTL distinto de 255: suplantacion desde fuera)
#   - publish-hinfo=no y publish-workstation=no: no anuncia el sistema ni el
#     equipo como estacion de trabajo
#   - enable-reflector=no: no repite los anuncios de una red en otra

readonly AVAHI_CONF=/etc/avahi/avahi-daemon.conf
readonly AVAHI_RC=/etc/rc.d/rc.avahidaemon
readonly AVAHI_NOTE='mDNS solo en tu red (slacksec install avahi)'

# usage: avahi_installed -> 0 si esta avahi-daemon
avahi_installed() {
  [[ -x "$(sysroot_path /usr/sbin/avahi-daemon)" ]]
}

# usage: avahi_get SECCION CLAVE [FICHERO] -> valor de la ultima "CLAVE=" activa
# de la seccion (de avahi-daemon.conf si no se da FICHERO)
avahi_get() {
  local file=${3:-$(sysroot_path "$AVAHI_CONF")}
  [[ -r "$file" ]] || return 0
  awk -v sec="$1" -v key="$2" '
    /^[ \t]*\[/ { s = $0; gsub(/[][ \t]/, "", s); next }
    s == sec && index($0, key "=") == 1 { v = substr($0, length(key) + 2) }
    END { gsub(/^[ \t]+|[ \t]+$/, "", v); print v }' "$file"
}

# usage: avahi_lan_interfaces -> interfaces de la ruta por defecto IPv4 que son
# de red local (cable, Wi-Fi o bridge: no tuneles de VPN), separadas por comas
avahi_lan_interfaces() {
  local iface net
  has_runtime && [[ -r "$SLACKSEC_PROC/net/route" ]] || return 0
  while read -r iface; do
    net="$SLACKSEC_SYS/class/net/$iface"
    [[ -r "$net/type" && ! -e "$net/tun_flags" && "$(<"$net/type")" == 1 ]] || continue
    printf '%s\n' "$iface"
  done < <(awk 'NR > 1 && $2 == "00000000" && $8 == "00000000" { print $1 }' "$SLACKSEC_PROC/net/route" | awk '!seen[$0]++') |
    paste -sd,
}

# usage: avahi_settings DESTINO -> "seccion<TAB>clave<TAB>valor" para conf_edit_ini
avahi_settings() {
  local ifaces
  ifaces=$(avahi_get server allow-interfaces "$1")
  [[ -n "$ifaces" ]] || ifaces=$(avahi_lan_interfaces)
  if [[ -n "$ifaces" ]]; then printf 'server\tallow-interfaces\t%s\n' "$ifaces"; fi
  printf '%s\t%s\t%s\n' server check-response-ttl yes publish publish-hinfo no \
    publish publish-workstation no reflector enable-reflector no
}

# usage: avahi_edit_conf DESTINO CONFIGS -> avahi-daemon.conf endurecido
avahi_edit_conf() {
  avahi_settings "$1" | conf_edit_ini "$1" "$AVAHI_NOTE"
}

# usage: avahi_audit -> lo que anuncia avahi-daemon y en que interfaces
avahi_audit() {
  local ifaces detected bad=0
  section "Avahi (mDNS)"
  if ! avahi_installed; then
    report_skip "avahi-daemon no esta instalado"
    return 0
  fi
  if [[ ! -x "$(sysroot_path "$AVAHI_RC")" ]]; then
    report_pass "rc.avahidaemon desactivado: el equipo no responde ni se anuncia por mDNS"
    return 0
  fi
  ifaces=$(avahi_get server allow-interfaces)
  detected=$(avahi_lan_interfaces)
  if [[ -z "$ifaces" ]]; then
    bad=1
    report_info "avahi responde y se anuncia en todas las interfaces (bridges de Docker, VPN tipo tap, cualquier interfaz nueva): slacksec install --apply avahi lo limita a tu red${detected:+ ($detected)}"
  fi
  if [[ "$(avahi_get reflector enable-reflector)" == yes ]]; then
    bad=1
    report_warn "avahi repite los anuncios mDNS de una red en otra (enable-reflector=yes): enable-reflector=no en $AVAHI_CONF"
  fi
  if [[ "$(avahi_get publish publish-hinfo)" == yes || "$(avahi_get publish publish-workstation)" == yes ]]; then
    bad=1
    report_info "avahi anuncia el sistema operativo o el equipo como estacion de trabajo (publish-hinfo, publish-workstation): slacksec install --apply avahi lo quita"
  fi
  if [[ "$(avahi_get server check-response-ttl)" != yes ]]; then
    bad=1
    report_info "avahi acepta respuestas mDNS que no vienen de la red local (check-response-ttl=no): slacksec install --apply avahi lo activa"
  fi
  ((bad)) || report_pass "avahi solo en $ifaces, sin anunciar el sistema y descartando respuestas de fuera de la red local"
}
