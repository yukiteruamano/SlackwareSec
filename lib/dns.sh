# shellcheck shell=bash
# DNS rebinding: una web de Internet apunta su dominio a 127.0.0.1 o a una IP
# de la LAN y, desde el navegador, habla con servicios de desarrollo sin
# contrasena (bases de datos, paneles, la API de un contenedor) o con el
# router. "ip": "127.0.0.1" en daemon.json no lo evita: el navegador esta en
# el propio equipo. Lo evita un resolver local que descarte las respuestas
# externas con IPs privadas. Auditoria de solo lectura y la validacion previa
# de "slacksec install dns" (NetworkManager con su dnsmasq). Tambien lo que
# debilita a cualquier dnsmasq: excepciones al rebinding, quien puede cambiar
# su configuracion (arranca como root y dhcp-script se ejecuta como root) y el
# dnsmasq del sistema respondiendo en todas las interfaces.

readonly DNS_NM_DNSMASQ_DIR=/etc/NetworkManager/dnsmasq.d
# shellcheck disable=SC2034  # lo lee install_targets (lib/install.sh)
readonly DNS_NM_CONF=/etc/NetworkManager/conf.d/50-slacksec-dns.conf
readonly DNS_RC_DNSMASQ=/etc/rc.d/rc.dnsmasq

# usage: dns_nm_missing -> motivo si "install dns" no se puede aplicar aqui
dns_nm_missing() {
  if [[ ! -x "$(sysroot_path /usr/sbin/NetworkManager)" ]]; then
    printf 'NetworkManager no esta instalado\n'
  elif [[ ! -x "$(sysroot_path /usr/sbin/dnsmasq)" ]]; then
    printf 'dnsmasq no esta instalado (lo lanza NetworkManager)\n'
  fi
}

# usage: dns_nm_uses_dnsmasq -> 0 si NetworkManager tiene "dns=dnsmasq" en
# [main] (nm_conf_get, lib/netmgr.sh: gana el ultimo)
dns_nm_uses_dnsmasq() {
  [[ "$(nm_conf_get '^main$' dns)" == dnsmasq ]]
}

# Lineas de configuracion como las lee dnsmasq (read_file en src/option.c):
# las comillas se quitan (lo de dentro no es comentario), un # al principio o
# tras un espacio empieza un comentario y se admiten espacios junto al "="
# shellcheck disable=SC2016  # es un programa awk, no bash
readonly DNS_AWK_CONF_LINES='
{
  out = ""; white = 1; quoted = 0
  for (i = 1; i <= length($0); i++) {
    c = substr($0, i, 1)
    if (quoted) { if (c == "\"") quoted = 0; else out = out c; continue }
    if (c == "\"") { quoted = 1; continue }
    if (c ~ /[[:space:]]/) { out = out " "; white = 1; continue }
    if (white && c == "#") break
    white = 0; out = out c
  }
  sub(/^ +/, "", out); sub(/ +$/, "", out)
  if (out == "") next
  if (p = index(out, "=")) {
    k = substr(out, 1, p - 1); v = substr(out, p + 1)
    sub(/ +$/, "", k); sub(/^ +/, "", v); out = k "=" v
  }
  print out
}'

# usage: dns_conf_lines FICHERO... -> lineas activas de los que se pueden leer,
# sin comentarios y con "clave=valor" sin espacios junto al "="
dns_conf_lines() {
  local file
  for file in "$@"; do
    if [[ -r "$file" ]]; then awk "$DNS_AWK_CONF_LINES" "$file"; fi
  done
}

# usage: dns_has_option PATRON FICHERO... -> 0 si alguno (sin comentarios) tiene
# una linea que empieza por PATRON (ERE)
dns_has_option() {
  local pattern=$1
  shift
  grep -qE "^($pattern)" <<<"$(dns_conf_lines "$@")"
}

# usage: dns_nameservers -> servidores de /etc/resolv.conf, separados por espacios
dns_nameservers() {
  local file
  file=$(sysroot_path /etc/resolv.conf)
  [[ -r "$file" ]] || return 0
  awk '$1 == "nameserver" { printf "%s%s", sep, $2; sep = " " }' "$file"
}

# usage: dns_precheck CONFIGS -> dnsmasq acepta el fichero que se generaria,
# con la opcion con la que lo lanza NetworkManager (en el sistema en marcha)
dns_precheck() {
  local out cand
  is_live_system && command -v dnsmasq >/dev/null 2>&1 || return 0
  cand=$(mktemp)
  tmp_register "$cand"
  dns_nm_dnsmasq_conf "$DNS_NM_DNSMASQ_DIR/50-slacksec.conf" "$1" >"$cand"
  out=$(dnsmasq --test --proxy-dnssec --conf-file="$cand" 2>&1) ||
    die "dnsmasq rechaza la configuracion generada ($(tr '\n' ' ' <<<"$out")): no se instala nada"
  rm -f -- "$cand"
}

# usage: dns_dnsmasq_files system|nm|all -> ficheros de configuracion de
# dnsmasq que existen: los del dnsmasq del sistema, los del de NetworkManager
# (que no lee /etc/dnsmasq.conf) o todos
dns_dnsmasq_files() {
  local file
  local -a candidates=()
  if [[ "$1" != nm ]]; then candidates+=("$(sysroot_path /etc/dnsmasq.conf)" "$(sysroot_path /etc/dnsmasq.d)"/*); fi
  if [[ "$1" != system ]]; then candidates+=("$(sysroot_path "$DNS_NM_DNSMASQ_DIR")"/*); fi
  for file in "${candidates[@]}"; do
    if [[ -f "$file" ]]; then printf '%s\n' "$file"; fi
  done
}

# usage: dns_option_values CLAVE FICHERO... -> valor de cada "CLAVE=valor" activa
dns_option_values() {
  local key=$1
  shift
  dns_conf_lines "$@" | awk -v k="$key" 'index($0, k "=") == 1 { print substr($0, length(k) + 2) }'
}

# usage: dns_audit_dnsmasq_owners FICHERO... -> FAIL si alguien distinto de root
# puede cambiar la configuracion o los scripts que dnsmasq ejecuta como root
dns_audit_dnsmasq_owners() {
  local loose script
  local -a scripts=()
  while read -r script; do
    if [[ "$script" == /* ]]; then scripts+=("$(sysroot_path "$script")"); fi
  done < <(dns_option_values dhcp-script "$@"; dns_option_values dhcp-luascript "$@")
  loose=$(loose_paths "$(sysroot_path /etc/dnsmasq.d)" "$(sysroot_path "$DNS_NM_DNSMASQ_DIR")" "$@")
  if [[ -n "$loose" ]]; then
    report_fail "configuracion de dnsmasq modificable por alguien distinto de root (dnsmasq arranca como root y la lee entera): chown root:root y chmod go-w"
    indent_lines <<<"${loose//"$SLACKSEC_SYSROOT"/}"
  fi
  ((${#scripts[@]})) || return 0
  loose=$(loose_paths "${scripts[@]}")
  if [[ -n "$loose" ]]; then
    report_fail "dhcp-script de dnsmasq modificable por alguien distinto de root: se ejecuta como root con cada cesion DHCP. chown root:root y chmod go-w"
    indent_lines <<<"${loose//"$SLACKSEC_SYSROOT"/}"
  fi
}

# usage: dns_audit_dnsmasq_options FICHERO... -> lo que debilita a dnsmasq
dns_audit_dnsmasq_options() {
  if dns_has_option 'rebind-localhost-ok' "$@"; then
    report_warn "dnsmasq con rebind-localhost-ok: una web puede apuntar su dominio a 127.0.0.1 y hablar con tus servicios locales. Quitalo y usa rebind-domain-ok=/dominio/ para lo que lo necesite"
  fi
  if grep -q '#' <<<"$(dns_option_values rebind-domain-ok "$@")"; then
    report_warn "dnsmasq con rebind-domain-ok=/#/: la proteccion frente a DNS rebinding no se aplica a ningun dominio. Pon solo los dominios de tu red"
  fi
  if grep -qx root <<<"$(dns_option_values user "$@")"; then
    report_warn "dnsmasq con user=root: no suelta los privilegios de root tras arrancar. Quita esa linea (usa nobody)"
  fi
  if dns_has_option 'log-queries' "$@"; then
    report_info "dnsmasq registra cada nombre que se consulta (log-queries): es tu historial de navegacion en los logs"
  fi
}

# usage: dns_audit_dnsmasq_network FICHERO... -> que la configuracion encaje con
# la red: dominios propios fuera de stop-dns-rebind y bogus-priv con DNS en la LAN
dns_audit_dnsmasq_network() {
  local domain ok missing='' server private=''
  if dns_has_option 'stop-dns-rebind' "$@"; then
    ok=" $(dns_rebind_ok_domains "$@" | tr '\n' ' ') "
    while read -r domain; do
      [[ -n "$domain" ]] || continue
      if ! dns_domain_covered "$domain" "$ok"; then missing+=" $domain"; fi
    done < <(dns_local_domains)
    if [[ -n "$missing" ]]; then
      report_warn "stop-dns-rebind bloquea los nombres de tu red que resuelven a IPs privadas (dominios:$missing): slacksec install --apply dns los anade como rebind-domain-ok"
    fi
  fi
  if dns_has_option 'bogus-priv' "$@"; then
    for server in $(dns_upstream_servers); do
      if dns_ip_private "$server"; then private+=" $server"; fi
    done
    if [[ -n "$private" ]]; then
      report_info "bogus-priv con DNS en la LAN ($private ): las busquedas inversas de tu red (IP -> nombre) no le llegan. slacksec install --apply dns lo quita"
    fi
  fi
}

# usage: dns_domain_covered DOMINIO " LISTA " -> 0 si DOMINIO o un padre esta
dns_domain_covered() {
  local domain=$1
  while :; do
    [[ "$2" != *" $domain "* ]] || return 0
    [[ "$domain" == *.* ]] || return 1
    domain=${domain#*.}
  done
}

# usage: dns_audit_dnssec FICHERO... -> si el dnsmasq que resuelve valida DNSSEC
dns_audit_dnssec() {
  if ! dns_has_option 'dnssec$' "$@" && dns_has_option 'proxy-dnssec$' "$@"; then
    report_info "dnsmasq no valida DNSSEC: pasa la marca AD de tu DNS (proxy-dnssec), que es quien valida. Fiable si confias en ese DNS y en tu red hasta el"
  elif ! dns_has_option 'dnssec$' "$@"; then
    report_info "dnsmasq no valida DNSSEC: slacksec install --apply dns lo activa (sin exigirlo) si tu dnsmasq lo trae"
  elif grep -qx 'no' <<<"$(dns_option_values dnssec-check-unsigned "$@")"; then
    report_pass "dnsmasq valida DNSSEC (las respuestas sin firma se aceptan: un DNS sin DNSSEC no deja sin nombres)"
  else
    report_info "dnsmasq exige DNSSEC tambien a las respuestas sin firma: con un router o DNS que no lo soporte fallan todos los nombres. dnssec-check-unsigned=no lo evita"
  fi
}

# usage: dns_audit_dnsmasq_service -> el dnsmasq del sistema (rc.dnsmasq):
# choque con el de NetworkManager y en que interfaces responde
dns_audit_dnsmasq_service() {
  local -a files=()
  [[ -x "$(sysroot_path "$DNS_RC_DNSMASQ")" ]] || return 0
  if dns_nm_uses_dnsmasq; then
    report_warn "rc.dnsmasq activo y NetworkManager con su propio dnsmasq: los dos quieren el puerto 53 y uno se queda sin DNS. chmod -x $DNS_RC_DNSMASQ"
  fi
  mapfile -t files < <(dns_dnsmasq_files system)
  if grep -qx 0 <<<"$(dns_option_values port "${files[@]}")"; then return 0; fi
  # except-interface= no limita: responde en todas las demas
  if ! dns_has_option '(interface|listen-address)=|local-service$' "${files[@]}"; then
    report_warn "el dnsmasq de rc.dnsmasq responde DNS en todas las interfaces (desde cualquier red a la que te conectes): listen-address=127.0.0.1, interface= o local-service en /etc/dnsmasq.conf"
  fi
}

# usage: dns_audit_fixed_servers -> con el dnsmasq de NetworkManager, si los DNS
# estan fijados o los cambia cada conexion (una VPN puede traer los suyos, sin
# el filtrado de los de tu red)
dns_audit_fixed_servers() {
  local fixed lan
  local -a files=()
  dns_nm_uses_dnsmasq || return 0
  fixed=$(nm_global_dns_servers)
  if [[ -n "$fixed" ]]; then
    mapfile -t files < <(dns_dnsmasq_files nm)
    if [[ "$fixed" == *,* ]] && ! dns_has_option 'strict-order' "${files[@]}"; then
      report_info "DNS fijos (${fixed//,/ }) sin strict-order: dnsmasq usa el que antes responde, no siempre el primero. slacksec install --apply dns lo anade"
    fi
    if [[ "$(nm_conf_get '^global-dns$' options)" != *timeout:* ]]; then
      report_info "DNS fijos sin options=timeout: si el principal cae, cada nombre espera 5 s antes de ir al siguiente (y 10-20 s si no responde ninguno). slacksec install --apply dns pone timeout:2,attempts:2"
    fi
    report_pass "DNS fijos en NetworkManager (${fixed//,/ }): ni el DHCP ni las VPN los cambian"
    return 0
  fi
  lan=$(dns_lan_servers | paste -sd' ')
  if [[ -n "$lan" ]]; then
    report_info "los DNS los pone cada conexion: una VPN puede cambiar los de tu red ($lan) por los suyos. slacksec install --apply dns los deja fijos"
  fi
}

dns_audit_dnsmasq() {
  local before=$((REPORT_WARN + REPORT_FAIL + REPORT_ACCEPTED))
  local -a files=()
  mapfile -t files < <(dns_dnsmasq_files all)
  ((${#files[@]})) || return 0
  dns_audit_dnsmasq_owners "${files[@]}"
  dns_audit_dnsmasq_options "${files[@]}"
  dns_audit_dnsmasq_network "${files[@]}"
  dns_audit_dnsmasq_service
  if ((REPORT_WARN + REPORT_FAIL + REPORT_ACCEPTED == before)); then
    report_pass "configuracion de dnsmasq: solo la cambia root y sin excepciones al rebinding"
  fi
  # DNSSEC: del dnsmasq que resuelve de verdad
  if dns_nm_uses_dnsmasq; then
    mapfile -t files < <(dns_dnsmasq_files nm)
  elif [[ -x "$(sysroot_path "$DNS_RC_DNSMASQ")" ]]; then
    mapfile -t files < <(dns_dnsmasq_files system)
  else
    return 0
  fi
  dns_audit_dnssec "${files[@]}"
}

dns_audit() {
  section "DNS"
  dns_audit_rebind
  dns_audit_dnsmasq
  dns_audit_fixed_servers
}

dns_audit_rebind() {
  local servers first
  servers=$(dns_nameservers)
  first=${servers%% *}
  if dns_nm_uses_dnsmasq; then
    if dns_has_option 'stop-dns-rebind' "$(sysroot_path "$DNS_NM_DNSMASQ_DIR")"/*.conf; then
      report_pass "NetworkManager resuelve con su dnsmasq, con proteccion frente a DNS rebinding"
    else
      report_warn "NetworkManager resuelve con dnsmasq, pero sin stop-dns-rebind: slacksec install --apply dns"
    fi
    if is_live_system && [[ -n "$first" && "$first" != 127.* ]]; then
      report_warn "/etc/resolv.conf no apunta al dnsmasq de NetworkManager (nameserver $first): /etc/rc.d/rc.networkmanager restart"
    fi
    return 0
  fi
  case "$first" in
    '')
      report_info "sin servidores en /etc/resolv.conf"
      ;;
    127.* | ::1)
      if dns_has_option 'stop-dns-rebind' "$(sysroot_path /etc/dnsmasq.conf)" "$(sysroot_path /etc/dnsmasq.d)"/*.conf ||
        dns_has_option 'private-address:' "$(sysroot_path /etc/unbound/unbound.conf)" "$(sysroot_path /etc/unbound/unbound.conf.d)"/*.conf; then
        report_pass "resolver local ($first) con proteccion frente a DNS rebinding"
      else
        report_warn "resolver local ($first) sin proteccion frente a DNS rebinding: stop-dns-rebind en dnsmasq, o private-address en unbound"
      fi
      ;;
    *)
      if [[ -z "$(dns_nm_missing)" ]]; then
        report_warn "sin proteccion frente a DNS rebinding (DNS: $servers): una web puede apuntar su dominio a 127.0.0.1 o a tu LAN y hablar, desde tu navegador, con servicios sin contrasena. slacksec install --apply dns"
      else
        report_warn "sin proteccion frente a DNS rebinding (DNS: $servers): una web puede apuntar su dominio a 127.0.0.1 o a tu LAN y hablar, desde tu navegador, con servicios sin contrasena. Sin NetworkManager: un resolver local (dnsmasq con stop-dns-rebind) y nameserver 127.0.0.1"
      fi
      ;;
  esac
}
