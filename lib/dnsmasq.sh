# shellcheck shell=bash
# Configuracion del dnsmasq de NetworkManager hecha a medida del equipo
# ("slacksec install dns"): configs/nm-dnsmasq.conf mas lo que sale de la red
# en la que esta:
#   - rebind-domain-ok para los dominios de tu red (search de resolv.conf,
#     dominio del hostname, dns-search de los perfiles, VPN incluidas): sus
#     nombres resuelven a IPs privadas y stop-dns-rebind los bloquearia
#   - bogus-priv solo si los DNS son publicos: con un DNS en la LAN, las
#     busquedas inversas de la red (IP -> nombre) tienen que llegarle
#   - DNSSEC sin exigirlo, si este dnsmasq lo trae compilado y hay anclas; o
#     proxy-dnssec (valida tu DNS) si ya se eligio a mano
#   - strict-order si hay DNS fijos (lib/dnsfixed.sh): el principal primero
# Depende de nm_conf_get y NM_CONNECTIONS_DIR (lib/netmgr.sh) y de
# dns_dnsmasq_order_conf (lib/dnsfixed.sh).

# Copia de las anclas de confianza de la raiz que trae dnsmasq (se copian
# dentro del fichero generado: la ruta de /usr/doc cambia con cada version)
readonly DNS_TRUST_ANCHOR_FILES=(
  /usr/share/dnsmasq/trust-anchors.conf
  /etc/dnsmasq/trust-anchors.conf
  /usr/share/dnsmasq-base/trust-anchors.conf
)
# Dominios de un solo nivel que se aceptan como de red local; cualquier otro
# (com, net...) seria un dominio de primer nivel de Internet
readonly DNS_LOCAL_TLDS=" lan home local internal intranet localdomain corp private "
# Dominios de ejemplo (el darkstar.example.net de Slackware)
readonly DNS_EXAMPLE_DOMAINS=" example.com example.net example.org "

# usage: dns_resolv_files -> /etc/resolv.conf y, si NetworkManager resuelve con
# dnsmasq, la copia con los DNS reales que deja en /run
dns_resolv_files() {
  local file
  for file in /run/NetworkManager/no-stub-resolv.conf /etc/resolv.conf; do
    file=$(sysroot_path "$file")
    if [[ -r "$file" ]]; then printf '%s\n' "$file"; fi
  done
}

# usage: dns_upstream_servers -> DNS a los que se reenvia (sin los locales):
# los de no-stub-resolv.conf si existe; si no, los de /etc/resolv.conf
dns_upstream_servers() {
  local -a files=()
  mapfile -t files < <(dns_resolv_files)
  ((${#files[@]})) || return 0
  awk '$1 == "nameserver" && $2 !~ /^(127\.|::1$|0\.0\.0\.0$)/ { print $2 }' "${files[0]}"
}

# usage: dns_ip_private IP -> 0 si es de una red privada
dns_ip_private() {
  case "${1,,}" in
    10.* | 192.168.* | 172.1[6-9].* | 172.2[0-9].* | 172.3[01].* | 169.254.* | f[cd]*:* | fe80:*) return 0 ;;
  esac
  return 1
}

# usage: dns_profile_search_domains -> dns-search de los perfiles de
# NetworkManager que se pueden leer ("~dominio" = solo enrutado: tambien vale)
dns_profile_search_domains() {
  local file
  for file in "$(sysroot_path "$NM_CONNECTIONS_DIR")"/*; do
    [[ -f "$file" && -r "$file" ]] || continue
    awk '
      /^[[:space:]]*\[/ { sec = $0; gsub(/[][[:space:]]/, "", sec); next }
      (sec == "ipv4" || sec == "ipv6") && /^dns-search=/ {
        v = substr($0, 12); n = split(v, d, ";")
        for (i = 1; i <= n; i++) { sub(/^~/, "", d[i]); if (d[i] != "" && d[i] != ".") print d[i] }
      }' "$file"
  done
}

# usage: dns_hostname_domains -> dominio del nombre del equipo (/etc/HOSTNAME
# y /etc/hostname)
dns_hostname_domains() {
  local file name
  for file in /etc/HOSTNAME /etc/hostname; do
    file=$(sysroot_path "$file")
    [[ -r "$file" ]] || continue
    read -r name <"$file" || true
    if [[ "$name" == *.* ]]; then printf '%s\n' "${name#*.}"; fi
  done
}

# usage: dns_local_domains_raw -> dominios de la red sin filtrar
dns_local_domains_raw() {
  local -a resolv=()
  mapfile -t resolv < <(dns_resolv_files)
  if ((${#resolv[@]})); then
    awk '$1 == "search" || $1 == "domain" { for (i = 2; i <= NF; i++) print $i }' "${resolv[@]}"
  fi
  dns_hostname_domains
  dns_profile_search_domains
}

# usage: ... | dns_domains_reduce -> validos, en minusculas, sin repetir y sin
# los que ya cubre otro (lain.home.arpa lo cubre home.arpa)
dns_domains_reduce() {
  awk -v tlds="$DNS_LOCAL_TLDS" -v examples="$DNS_EXAMPLE_DOMAINS" '
    {
      d = tolower($0); sub(/\.$/, "", d)
      if (d !~ /^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$/) next
      if (d !~ /\./ && index(tlds, " " d " ") == 0) next
      if (index(examples, " " d " ")) next
      seen[d] = 1
    }
    END {
      for (d in seen) {
        covered = 0
        for (p in seen) if (p != d && substr(d, length(d) - length(p)) == "." p) covered = 1
        if (!covered) print d
      }
    }' | LC_ALL=C sort
}

# usage: dns_local_domains -> dominios de la red que deben poder resolver a IPs
# privadas
dns_local_domains() {
  dns_local_domains_raw | dns_domains_reduce
}

# usage: dns_rebind_ok_domains FICHERO... -> dominios de sus rebind-domain-ok
dns_rebind_ok_domains() {
  dns_option_values rebind-domain-ok "$@" | tr '/' '\n' | grep -v '^$' || true
}

# usage: dns_dnsmasq_has_dnssec -> 0 si el dnsmasq de este equipo trae DNSSEC.
# Solo se sabe en el sistema en marcha (con --root no se ejecuta su dnsmasq).
# La salida se guarda antes de buscar: con "| grep -q" dnsmasq recibiria
# SIGPIPE al seguir escribiendo y, con pipefail, saldria que no.
dns_dnsmasq_has_dnssec() {
  local version
  is_live_system && command -v dnsmasq >/dev/null 2>&1 || return 1
  version=$(dnsmasq --version 2>/dev/null) || return 1
  dns_version_has_dnssec "$version"
}

# usage: dns_version_has_dnssec "SALIDA DE dnsmasq --version" -> 0 si en las
# opciones de compilacion esta DNSSEC (y no no-DNSSEC)
dns_version_has_dnssec() {
  grep -qE '^Compile time options:.*[[:space:]]DNSSEC([[:space:]]|$)' <<<"$1"
}

# usage: dns_trust_anchors -> lineas trust-anchor= de la raiz que trae dnsmasq
# Si no estan en su sitio, las de la documentacion del paquete (Slackware deja
# en /usr/doc/dnsmasq-VERSION lo que trae el codigo fuente), la mas reciente.
dns_trust_anchors() {
  local file
  local -a docs=()
  mapfile -t docs < <(compgen -G "$(sysroot_path /usr/doc)/dnsmasq-*/trust-anchors.conf" | sort -rV)
  for file in "${DNS_TRUST_ANCHOR_FILES[@]}" "${docs[@]#"$SLACKSEC_SYSROOT"}"; do
    file=$(sysroot_path "$file")
    [[ -r "$file" ]] || continue
    grep -E '^trust-anchor=\.,[0-9]+,[0-9]+,[0-9]+,[0-9A-Fa-f]+$' "$file" && return 0
  done
  return 0
}

# usage: dns_nm_dnsmasq_conf DESTINO CONFIGS -> el nm-dnsmasq.conf de este equipo.
# Conserva tal cual los rebind-domain-ok que ya tenga DESTINO (anadidos a mano).
dns_nm_dnsmasq_conf() {
  local dest=$1 configs=$2 domain server private=0
  local -a domains=() servers=() kept=()
  if [[ -r "$dest" ]]; then mapfile -t kept < <(dns_rebind_ok_domains "$dest"); fi
  mapfile -t domains < <({
    { dns_local_domains_raw; printf '%s\n' "${kept[@]}"; } | dns_domains_reduce
    printf '%s\n' "${kept[@]}"
  } | grep -v '^$' | LC_ALL=C sort -u)
  mapfile -t servers < <(dns_upstream_servers)
  for server in "${servers[@]}"; do
    if dns_ip_private "$server"; then private=1; fi
  done
  cat "$configs/nm-dnsmasq.conf"

  printf '\n# Dominios de tu red: sus nombres resuelven a IPs privadas y stop-dns-rebind\n'
  printf '# los bloquearia. Sacados de resolv.conf, el hostname y los perfiles de\n'
  printf '# NetworkManager. No se ven aqui los de una VPN que los empuja el servidor\n'
  printf '# (OpenVPN) ni un dominio publico que tu DNS resuelve a IPs de la LAN\n'
  printf '# (midominio.com para tus servicios): anadelos a mano (se conservan al\n'
  printf '# reinstalar).\n'
  for domain in "${domains[@]}"; do
    printf 'rebind-domain-ok=/%s/\n' "$domain"
  done
  ((${#domains[@]})) || printf '#rebind-domain-ok=/lan/\n'

  printf '\n# Busquedas inversas de IPs privadas (IP -> nombre)\n'
  if ((private)) || { ((${#servers[@]} == 0)) && [[ -r "$dest" ]] && ! dns_has_option 'bogus-priv' "$dest"; }; then
    printf '# Sin bogus-priv: el DNS de la red (%s) sabe los nombres de la LAN.\n' "${servers[*]:-de la LAN}"
  else
    printf '# DNS publicos: no se les preguntan (no saben nada de tu red)\nbogus-priv\n'
  fi

  dns_dnsmasq_order_conf
  dns_dnssec_conf "$dest"
}

# usage: dns_dnssec_conf DESTINO -> lineas de DNSSEC: proxy-dnssec si DESTINO ya
# lo tiene (elegido a mano, se conserva); si no, validar aqui sin exigir firma
dns_dnssec_conf() {
  local -a anchors=()
  if dns_has_option 'proxy-dnssec$' "$1"; then
    printf '\n# DNSSEC: lo valida tu DNS, no este equipo. dnsmasq pasa a las aplicaciones\n'
    printf '# la marca AD (datos autenticados) que ponga ese DNS. Elegido a mano para\n'
    printf '# un dominio firmado en Internet con nombres internos, que validando aqui\n'
    printf '# fallarian. Se conserva al reinstalar; para validar aqui, borra la linea\n'
    printf '# y vuelve a instalar.\nproxy-dnssec\n'
    return 0
  fi
  mapfile -t anchors < <(dns_trust_anchors)
  printf '\n# DNSSEC sin exigirlo: una respuesta firmada con firma falsa da error, pero\n'
  printf '# las que llegan sin firma se aceptan (dnssec-check-unsigned=no), asi un\n'
  printf '# router o DNS que no soporte DNSSEC no deja al equipo sin nombres.\n'
  printf '# Excepcion: un dominio firmado en Internet (su DS existe) no admite\n'
  printf '# respuestas sin firma, ni las de tu DNS local (dnsmasq 2.93, zone_status):\n'
  printf '# sus nombres internos fallan con SERVFAIL. Usa para ellos un dominio sin\n'
  printf '# firmar (home.arpa) o anade aqui proxy-dnssec y vuelve a instalar: validara\n'
  printf '# tu DNS en lugar de este equipo.\n'
  if ! dns_dnsmasq_has_dnssec; then
    printf '# No activado: este dnsmasq no trae DNSSEC (dnsmasq --version) o no se ha\n# podido comprobar (--root).\n'
  elif ((${#anchors[@]} == 0)); then
    printf '# No activado: no se encuentra trust-anchors.conf de dnsmasq (ni en\n# /usr/share/dnsmasq ni en /usr/doc/dnsmasq-*).\n'
  else
    printf 'dnssec\ndnssec-check-unsigned=no\n'
    printf '%s\n' "${anchors[@]}"
  fi
}
