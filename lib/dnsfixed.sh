# shellcheck shell=bash
# DNS fijos ("slacksec install dns", conf.d/50-slacksec-dns.conf): si los DNS
# del equipo estan en tu LAN, NetworkManager los usa como unicos DNS
# ([global-dns]) e ignora los del DHCP y los de las VPN. Con dos o mas, el
# dnsmasq de NetworkManager los pregunta en orden (strict-order) y el cambio al
# siguiente y el fallo cuando no responde ninguno quedan acotados en segundos.
# Con strict-order, dnsmasq pasa al siguiente DNS cuando la aplicacion repite
# la pregunta (forward_query en src/forward.c). Sus propios reintentos
# (fast-dns-retry, activo con dnssec) van al mismo DNS, asi que el tiempo del
# cambio lo marca el timeout de resolv.conf.
# Depende de dns_upstream_servers, dns_ip_private, dns_resolv_files,
# dns_hostname_domains y DNS_EXAMPLE_DOMAINS (lib/dnsmasq.sh) y de
# nm_keyfile_get (lib/nmvpn.sh).

# Resolver de las aplicaciones (glibc, /etc/resolv.conf con 127.0.0.1): espera
# 2 s a dnsmasq y lo intenta 2 veces. Con el principal caido, el secundario
# responde a los ~2 s (la repeticion); sin ningun DNS, un nombre falla a los
# 4 s (8 s si prueba tambien con el primer dominio de searches). Por defecto
# son 5 s x 2 = 10 s (20 s con searches).
readonly DNS_RESOLV_OPTIONS=timeout:2,attempts:2

# usage: dns_search_list -> search de resolv.conf (en su orden) y el dominio del
# hostname: validos, en minusculas y sin repetir
dns_search_list() {
  local -a resolv=()
  mapfile -t resolv < <(dns_resolv_files)
  {
    if ((${#resolv[@]})); then
      awk '$1 == "search" || $1 == "domain" { for (i = 2; i <= NF; i++) print $i }' "${resolv[0]}"
    fi
    dns_hostname_domains
  } | awk -v examples="$DNS_EXAMPLE_DOMAINS" '
    { d = tolower($0); sub(/\.$/, "", d) }
    d ~ /^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$/ && !index(examples, " " d " ") && !seen[d]++ { print d }'
}

# usage: dns_server_via_lan IP -> 0 si se llega a IP sin pasar por un tunel.
# Solo se comprueba en el sistema en marcha (ip route get): con una VPN activa
# al instalar, sus DNS estan en resolv.conf y no son los de tu red.
dns_server_via_lan() {
  local dev='' type i net
  local -a words=()
  is_live_system && command -v ip >/dev/null 2>&1 || return 0
  read -ra words <<<"$(ip -o route get "$1" 2>/dev/null)"
  for ((i = 0; i + 1 < ${#words[@]}; i++)); do
    if [[ "${words[i]}" == dev ]]; then dev=${words[i + 1]}; break; fi
  done
  net="$SLACKSEC_SYS/class/net/$dev"
  [[ -n "$dev" && -r "$net/type" && ! -e "$net/tun_flags" ]] || return 1
  read -r type <"$net/type"
  # 1 = ARPHRD_ETHER (cable, Wi-Fi, bridge); WireGuard y ppp son de otro tipo
  # y tun/tap tienen tun_flags
  [[ "$type" == 1 ]]
}

# usage: dns_lan_servers -> DNS de tu red, en el orden de resolv.conf: los de
# IP privada a los que se llega sin VPN
dns_lan_servers() {
  local server
  while read -r server; do
    [[ "$server" != *%* ]] || continue # fe80::1%eth0: NetworkManager no lo acepta como DNS fijo
    if dns_ip_private "$server" && dns_server_via_lan "$server"; then printf '%s\n' "$server"; fi
  done < <(dns_upstream_servers | awk '!seen[$0]++')
}

# usage: dns_fixed_servers FICHERO -> DNS fijos, separados por comas: los
# servers= que ya tenga FICHERO (50-slacksec-dns.conf) o los de tu LAN
dns_fixed_servers() {
  local servers=''
  if [[ -r "$1" ]]; then servers=$(nm_keyfile_get "$1" 'global-dns-domain-[*]' servers); fi
  if [[ -z "$servers" ]]; then servers=$(dns_lan_servers | paste -sd,); fi
  if [[ -n "$servers" ]]; then printf '%s\n' "$servers"; fi
}

# usage: dns_nm_dns_conf DESTINO CONFIGS -> el 50-slacksec-dns.conf de este
# equipo: dns=dnsmasq y, si los DNS estan en tu LAN, esos como unicos DNS.
# Los servers=, searches= y options= que ya tenga DESTINO se conservan.
dns_nm_dns_conf() {
  local dest=$1 configs=$2 servers searches='' options=''
  servers=$(dns_fixed_servers "$dest")
  if [[ -r "$dest" && -n "$(nm_keyfile_get "$dest" 'global-dns-domain-[*]' servers)" ]]; then
    searches=$(nm_keyfile_get "$dest" global-dns searches)
    options=$(nm_keyfile_get "$dest" global-dns options)
  else
    searches=$(dns_search_list | paste -sd,)
  fi
  cat "$configs/nm-dns.conf"

  printf '\n# DNS fijos: los de tu red, sacados de resolv.conf al instalar (se conservan\n'
  printf '# al reinstalar: cambialos aqui). NetworkManager ignora los DNS y dominios de\n'
  printf '# busqueda que traigan el DHCP o una VPN: todo nombre va a estos, con su\n'
  printf '# filtrado. El primero es el principal: dnsmasq los pregunta en orden\n'
  printf '# (strict-order en dnsmasq.d/50-slacksec.conf). Fuera de tu red no hay nombres.\n'
  printf '# options: cada aplicacion espera 2 s y repite 1 vez. Al repetir, dnsmasq\n'
  printf '# pasa al siguiente DNS: con el principal caido se responde en ~2 s, y sin\n'
  printf '# ningun DNS el nombre falla en 4-8 s (sin options, 10-20 s).\n'
  if [[ -n "$servers" ]]; then
    printf '[global-dns]\nsearches=%s\noptions=%s\n\n[global-dns-domain-*]\nservers=%s\n' \
      "$searches" "${options:-$DNS_RESOLV_OPTIONS}" "$servers"
  else
    printf '# No activado: los DNS de ahora no estan en tu LAN (o se llega a ellos por\n'
    printf '# una VPN). Para fijarlos, quita los "#":\n'
    printf '#[global-dns]\n#searches=lan\n#options=%s\n#\n#[global-dns-domain-*]\n#servers=192.168.1.1\n' "$DNS_RESOLV_OPTIONS"
  fi
}

# usage: dns_dnsmasq_order_conf -> lineas de dnsmasq.d/50-slacksec.conf para el
# orden de los DNS fijos
dns_dnsmasq_order_conf() {
  local -a fixed=()
  IFS=, read -ra fixed <<<"$(dns_fixed_servers "$(sysroot_path "$DNS_NM_CONF")")"
  printf '\n# Orden de los DNS fijos (conf.d/50-slacksec-dns.conf)\n'
  if ((${#fixed[@]} < 2)); then
    printf '# Sin dos o mas DNS fijos: dnsmasq usa el que antes responde.\n'
    return 0
  fi
  printf '# Siempre el primero (%s); si no responde, el siguiente cuando la\n' "${fixed[0]}"
  printf '# aplicacion repite la pregunta (a los 2 s: options= de ese fichero).\nstrict-order\n'
}
