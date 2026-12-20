# shellcheck shell=bash
# NetworkManager: quien puede cambiar lo que ejecuta como root (conf.d,
# dispatcher.d), los perfiles guardados (claves Wi-Fi y VPN, redes abiertas que
# se conectan solas, WEP, Wi-Fi empresarial que no valida el servidor) y la
# privacidad en redes ajenas (MAC y direcciones IPv6 que te siguen de red en
# red). Solo lectura: de los perfiles solo se leen los campos que se juzgan,
# nunca las claves. Lo que se puede aplicar: "slacksec install networkmanager".
# Las VPN (WireGuard, OpenVPN) las juzga lib/nmvpn.sh.
# Depende de loose_paths y has_runtime (lib/common.sh).

readonly NM_CONNECTIONS_DIR=/etc/NetworkManager/system-connections
readonly NM_DISPATCHER_DIR=/etc/NetworkManager/dispatcher.d
# "Tipo: nombre" de cada VPN encontrada en los perfiles (nm_vpn_audit_profile)
NM_VPN_FOUND=()

# usage: nm_installed -> 0 si NetworkManager esta instalado
nm_installed() {
  [[ -x "$(sysroot_path /usr/sbin/NetworkManager)" ]]
}

# usage: nm_conf_files -> NetworkManager.conf y los conf.d en el orden en que
# los carga NetworkManager: por nombre, y uno de /etc tapa al de /usr/lib o
# /run que se llame igual
nm_conf_files() {
  local dir file name
  local -A by_name=()
  file=$(sysroot_path /etc/NetworkManager/NetworkManager.conf)
  if [[ -r "$file" ]]; then printf '%s\n' "$file"; fi
  for dir in /usr/lib/NetworkManager/conf.d /run/NetworkManager/conf.d /etc/NetworkManager/conf.d; do
    for file in "$(sysroot_path "$dir")"/*.conf; do
      if [[ -r "$file" ]]; then by_name[${file##*/}]=$file; fi
    done
  done
  ((${#by_name[@]})) || return 0
  while read -r name; do
    printf '%s\n' "${by_name[$name]}"
  done < <(printf '%s\n' "${!by_name[@]}" | LC_ALL=C sort)
}

# usage: nm_conf_get SECCION_ERE CLAVE -> valor efectivo (gana el ultimo) de
# CLAVE en las secciones cuyo nombre casa con SECCION_ERE; vacio si no esta
nm_conf_get() {
  local -a files=()
  mapfile -t files < <(nm_conf_files)
  ((${#files[@]})) || return 0
  awk -v re="$1" -v key="$2" '
    /^[[:space:]]*[#;]/ { next }
    /^[[:space:]]*\[/ { sec = $0; gsub(/[][[:space:]]/, "", sec); next }
    sec ~ re {
      line = $0
      sub(/^[[:space:]]+/, "", line)
      if (index(line, key) != 1) next
      rest = substr(line, length(key) + 1)
      if (rest !~ /^[[:space:]]*=/) next
      sub(/^[[:space:]]*=[[:space:]]*/, "", rest)
      sub(/[[:space:]]+$/, "", rest)
      v = rest
    }
    END { print v }' "${files[@]}"
}

# usage: nm_global_dns_servers -> DNS fijos de NetworkManager ([global-dns-domain-*]
# servers=, separados por comas); vacio si cada conexion pone los suyos
nm_global_dns_servers() {
  nm_conf_get '^global-dns-domain-[*]$' servers
}

# usage: nm_has_wifi -> 0 si hay una tarjeta Wi-Fi (sin /sys que mirar, como
# con --root, se supone que si)
nm_has_wifi() {
  has_runtime || return 0
  compgen -G "$SLACKSEC_SYS/class/net/*/wireless" >/dev/null ||
    compgen -G "$SLACKSEC_SYS/class/net/*/phy80211" >/dev/null
}

# usage: nm_profile_summary FICHERO -> "id<TAB>tipo<TAB>key-mgmt<TAB>wep<TAB>eap
# <TAB>ca<TAB>system-ca-certs<TAB>dominio<TAB>autoconnect". Solo esos campos:
# las claves del perfil no salen de awk.
nm_profile_summary() {
  awk -v name="${1##*/}" '
    /^[[:space:]]*[#;]/ { next }
    /^[[:space:]]*\[/ { sec = $0; gsub(/[][[:space:]]/, "", sec); if (sec ~ /^(wifi-security|802-11-wireless-security)$/) sec_wifi = 1; next }
    {
      k = $0; sub(/[[:space:]]*=.*/, "", k); sub(/^[[:space:]]+/, "", k)
      v = $0; if (!sub(/^[^=]*=[[:space:]]*/, "", v)) next; sub(/[[:space:]]+$/, "", v)
    }
    sec == "connection" && k == "id" { id = v }
    sec == "connection" && k == "type" { type = v }
    sec == "connection" && k == "autoconnect" { auto = v }
    sec ~ /^(wifi-security|802-11-wireless-security)$/ && k == "key-mgmt" { km = v }
    sec ~ /^(wifi-security|802-11-wireless-security)$/ && k ~ /^wep-key[0-3]$/ { wep = 1 }
    sec == "802-1x" && k == "eap" { eap = v }
    sec == "802-1x" && (k == "ca-cert" || k == "ca-path") && v != "" { ca = 1 }
    sec == "802-1x" && k == "system-ca-certs" { sysca = v }
    sec == "802-1x" && k ~ /^(domain-suffix-match|domain-match|subject-match|altsubject-matches)$/ && v != "" { dom = 1 }
    END {
      if (id == "") id = name
      if (type == "802-11-wireless") type = "wifi"
      if (sec_wifi && km == "") km = "none"
      printf "%s\t%s\t%s\t%d\t%s\t%d\t%s\t%d\t%s\n", id, type, (km == "" ? "-" : km), wep, (eap == "" ? "-" : eap), ca, (sysca == "" ? "-" : sysca), dom, (auto == "" ? "true" : auto)
    }' "$1"
}

nm_audit_config_owners() {
  local loose
  local -a files=()
  mapfile -t files < <(nm_conf_files)
  loose=$(loose_paths "$(sysroot_path /etc/NetworkManager)" "$(sysroot_path /etc/NetworkManager/conf.d)" \
    "$(sysroot_path /etc/NetworkManager/dnsmasq.d)" "${files[@]}")
  if [[ -n "$loose" ]]; then
    report_fail "configuracion de NetworkManager modificable por alguien distinto de root (NetworkManager y su dnsmasq la leen como root): chown root:root y chmod go-w"
    indent_lines <<<"${loose//"$SLACKSEC_SYSROOT"/}"
  fi
  loose=$(find "$(sysroot_path "$NM_DISPATCHER_DIR")" -maxdepth 2 \( ! -uid "$SLACKSEC_OWNER_UID" -o \( -perm /022 ! -type l \) \) -print 2>/dev/null) || true
  if [[ -n "$loose" ]]; then
    report_fail "scripts de dispatcher.d modificables por alguien distinto de root: NetworkManager los ejecuta como root en cada cambio de red. chown root:root y chmod go-w"
    indent_lines <<<"${loose//"$SLACKSEC_SYSROOT"/}"
  fi
}

nm_audit_connection_files() {
  local dir bad
  dir=$(sysroot_path "$NM_CONNECTIONS_DIR")
  [[ -d "$dir" ]] || return 0
  if [[ -n $(loose_paths "$dir") ]]; then
    report_fail "$NM_CONNECTIONS_DIR modificable por alguien distinto de root: puede meter perfiles de red. chown root:root y chmod 700"
  fi
  bad=$(find "$dir" -mindepth 1 -maxdepth 1 -type f \( ! -uid "$SLACKSEC_OWNER_UID" -o -perm /077 \) -print 2>/dev/null) || true
  if [[ -n "$bad" ]]; then
    report_fail "perfiles de red legibles o modificables por otros (guardan claves Wi-Fi y VPN; NetworkManager los ignora): chown root:root y chmod 600"
    indent_lines <<<"${bad//"$SLACKSEC_SYSROOT"/}"
  fi
}

# usage: nm_audit_profile ID TIPO KEYMGMT WEP EAP CA SYSCA DOMINIO AUTOCONNECT
nm_audit_profile() {
  local id=$1 type=$2 km=$3 wep=$4 eap=$5 ca=$6 sysca=$7 dom=$8 auto=$9
  [[ "$type" == wifi ]] || return 0
  if ((wep)) || [[ "$km" == none || "$km" == ieee8021x ]]; then
    report_fail "Wi-Fi \"$id\" con WEP: la clave se saca en minutos. Cambia la red a WPA2 o WPA3"
  elif [[ "$km" == - ]] && [[ "$auto" != false && "$auto" != no && "$auto" != 0 ]]; then
    report_warn "Wi-Fi abierta \"$id\" con conexion automatica: un punto de acceso falso con ese nombre te conecta sin que te enteres. nmcli connection modify '$id' connection.autoconnect no"
  elif [[ "$km" == wpa-eap* && "$eap" =~ (^|;)(peap|ttls|tls|fast)(;|$) ]]; then
    if ((ca == 0)) && [[ "$sysca" != true && "$sysca" != yes && "$sysca" != 1 ]]; then
      report_warn "Wi-Fi empresarial \"$id\" sin validar el certificado del servidor: un punto de acceso falso recoge tu usuario y tu contrasena. nmcli connection modify '$id' 802-1x.ca-cert <CA de la red> 802-1x.domain-suffix-match <dominio>"
    elif ((ca == 0 && dom == 0)); then
      report_warn "Wi-Fi empresarial \"$id\" acepta cualquier certificado de una CA publica: nmcli connection modify '$id' 802-1x.domain-suffix-match <dominio del servidor>"
    fi
  fi
}

nm_audit_profiles() {
  local dir file before type
  local -a files=() row=()
  NM_VPN_FOUND=()
  dir=$(sysroot_path "$NM_CONNECTIONS_DIR")
  [[ -d "$dir" ]] || return 0
  if [[ ! -r "$dir" || ! -x "$dir" ]]; then
    report_skip "no se pueden leer los perfiles de $NM_CONNECTIONS_DIR (ejecuta como root)"
    return 0
  fi
  for file in "$dir"/*; do
    if [[ -f "$file" ]]; then files+=("$file"); fi
  done
  ((${#files[@]})) || return 0
  before=$((REPORT_WARN + REPORT_FAIL + REPORT_ACCEPTED))
  for file in "${files[@]}"; do
    if [[ ! -r "$file" ]]; then
      report_skip "no se puede leer ${file#"$SLACKSEC_SYSROOT"} (ejecuta como root)"
      continue
    fi
    IFS=$'\t' read -r -a row < <(nm_profile_summary "$file")
    type=${row[1]}
    nm_vpn_audit_profile "$file" "$type" "${row[0]}" || nm_audit_profile "${row[@]}"
  done
  if ((${#NM_VPN_FOUND[@]})); then
    report_info "VPN en NetworkManager: $(printf '%s; ' "${NM_VPN_FOUND[@]}" | sed 's/; $//')"
  fi
  if ((REPORT_WARN + REPORT_FAIL + REPORT_ACCEPTED == before)); then
    report_pass "perfiles de red guardados: Wi-Fi sin WEP ni redes abiertas automaticas, Wi-Fi empresarial y VPN bien configurados"
  fi
}

nm_audit_privacy() {
  local value tempaddr='' disabled
  if nm_has_wifi; then
    value=$(nm_conf_get '^device' wifi.scan-rand-mac-address)
    if [[ "$value" == no || "$value" == false || "$value" == 0 ]]; then
      report_warn "NetworkManager busca redes Wi-Fi con la MAC real (wifi.scan-rand-mac-address=$value): quitalo de su configuracion"
    fi
    value=$(nm_conf_get '^connection' wifi.cloned-mac-address)
    if [[ "$value" == stable || "$value" == random ]]; then
      report_pass "Wi-Fi con una MAC distinta en cada red (wifi.cloned-mac-address=$value)"
    else
      report_warn "Wi-Fi con la MAC real del equipo en todas las redes: cualquiera sigue al portatil de red en red. slacksec install --apply networkmanager"
    fi
  fi
  if has_runtime; then
    disabled=$(cat "$SLACKSEC_PROC_SYS/net/ipv6/conf/all/disable_ipv6" 2>/dev/null) || true
    [[ "$disabled" != 1 ]] || return 0
    tempaddr=$(cat "$SLACKSEC_PROC_SYS/net/ipv6/conf/default/use_tempaddr" 2>/dev/null) || true
  fi
  value=$(nm_conf_get '^connection' ipv6.ip6-privacy)
  # Sin valor (o -1) NetworkManager usa el use_tempaddr del kernel
  if [[ -z "$value" || "$value" == -1 ]]; then value=${tempaddr:-}; fi
  if [[ "$value" == 2 ]]; then
    report_pass "IPv6 con direcciones temporales de privacidad (RFC 4941)"
  else
    report_warn "IPv6 sin direcciones temporales: las webs ven siempre la misma direccion del equipo en cada red. slacksec install --apply networkmanager"
  fi
}

nm_audit() {
  section "NetworkManager"
  if ! nm_installed; then
    report_skip "NetworkManager no esta instalado"
    return 0
  fi
  nm_audit_config_owners
  nm_audit_connection_files
  nm_audit_profiles
  nm_audit_privacy
}
