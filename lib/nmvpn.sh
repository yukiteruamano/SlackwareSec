# shellcheck shell=bash
# VPN de NetworkManager: WireGuard (type=wireguard) y OpenVPN (type=vpn con el
# plugin NetworkManager-openvpn). Lo que se juzga es lo que esta en el perfil:
# lo que empuja el servidor de OpenVPN (rutas, DNS) no se ve aqui. Solo se leen
# los campos que se juzgan; las claves privadas no salen de awk.
# Depende de nm_audit_profiles (lib/netmgr.sh) y has_runtime (lib/common.sh).

readonly NM_OPENVPN_SERVICE=org.freedesktop.NetworkManager.openvpn
# Cifrados y HMAC de OpenVPN rotos o sin cifrar (BF-CBC: bloques de 64 bits, Sweet32)
readonly NM_OPENVPN_WEAK_CIPHERS='^(none|bf-|des|rc2|cast5|desx|des-ede)'
readonly NM_OPENVPN_WEAK_AUTH='^(none|md4|md5|rsa-md4|rsa-md5)$'

# usage: nm_keyfile_values FICHERO SECCION_ERE CLAVE -> cada valor de CLAVE en
# las secciones que casan (las de los peers de WireGuard son varias). Como
# GKeyFile, admite espacios junto al "=" (servers = ... escrito a mano)
nm_keyfile_values() {
  awk -v re="$2" -v key="$3" '
    /^[[:space:]]*[#;]/ { next }
    /^[[:space:]]*\[/ { sec = $0; sub(/^[[:space:]]*\[/, "", sec); sub(/\][[:space:]]*$/, "", sec); next }
    sec ~ re && (p = index($0, "=")) {
      k = substr($0, 1, p - 1); gsub(/^[[:space:]]+|[[:space:]]+$/, "", k)
      if (k != key) next
      v = substr($0, p + 1); gsub(/^[[:space:]]+|[[:space:]]+$/, "", v); print v
    }' "$1"
}

# usage: nm_keyfile_get FICHERO SECCION CLAVE -> el ultimo valor (vacio si no esta)
nm_keyfile_get() {
  nm_keyfile_values "$1" "^$2\$" "$3" | tail -n1
}

# usage: nm_ipv6_disabled -> 0 si el kernel en marcha tiene IPv6 desactivado
nm_ipv6_disabled() {
  has_runtime && [[ "$(cat "$SLACKSEC_PROC_SYS/net/ipv6/conf/all/disable_ipv6" 2>/dev/null)" == 1 ]]
}

# usage: nm_vpn_audit_wireguard FICHERO ID
nm_vpn_audit_wireguard() {
  local file=$1 id=$2 ips full4=0 full6=0 ipv6
  ips=$(nm_keyfile_values "$file" '^wireguard-peer\.' allowed-ips | tr ';,' '\n' | tr -d ' ')
  if grep -qx '0\.0\.0\.0/0' <<<"$ips"; then full4=1; fi
  if grep -qx '::/0' <<<"$ips"; then full6=1; fi
  ((full4 || full6)) || return 0
  ipv6=$(nm_keyfile_get "$file" ipv6 method)
  if ((full4 && !full6)) && [[ "$ipv6" != disabled && "$ipv6" != ignore ]] && ! nm_ipv6_disabled; then
    report_warn "WireGuard \"$id\": todo el trafico IPv4 va por la VPN pero el IPv6 sale por fuera. Anade ::/0 a allowed-ips del peer o nmcli connection modify '$id' ipv6.method disabled"
  fi
  # Con DNS fijos ([global-dns]) los de la VPN no se usan: los nombres van a
  # esos y no es una fuga, es lo que se ha elegido
  if [[ -z "$(nm_keyfile_get "$file" ipv4 dns)$(nm_keyfile_get "$file" ipv6 dns)" ]] && [[ -z "$(nm_global_dns_servers)" ]]; then
    report_warn "WireGuard \"$id\": todo el trafico va por la VPN pero los nombres se siguen preguntando al DNS de la red local (fuga de DNS). nmcli connection modify '$id' ipv4.dns <DNS de la VPN> ipv4.dns-priority -50"
  fi
}

# usage: nm_vpn_key_files FICHERO -> rutas de claves privadas y estaticas del
# perfil de OpenVPN (key, tls-auth, tls-crypt, tls-crypt-v2, static-key)
nm_vpn_key_files() {
  local key
  for key in key tls-auth tls-crypt tls-crypt-v2 static-key; do
    nm_keyfile_get "$1" vpn "$key"
  done | grep '^/' || true
}

# usage: nm_vpn_audit_openvpn FICHERO ID
nm_vpn_audit_openvpn() {
  local file=$1 id=$2 type cipher auth value path loose=''
  type=$(nm_keyfile_get "$file" vpn connection-type)
  if [[ "$type" == static-key ]]; then
    report_warn "OpenVPN \"$id\" con clave estatica: sin secreto hacia adelante (quien robe la clave descifra todo lo grabado) y OpenVPN 2.6 la da por obsoleta. Pasa a certificados (connection-type tls)"
  elif [[ -z "$(nm_keyfile_get "$file" vpn remote-cert-tls)$(nm_keyfile_get "$file" vpn verify-x509-name)" ]]; then
    report_warn "OpenVPN \"$id\" no comprueba que el otro extremo sea un servidor: cualquier cliente con certificado de la misma CA puede hacerse pasar por el. nmcli connection modify '$id' +vpn.data remote-cert-tls=server"
  fi
  cipher=$(printf '%s:%s' "$(nm_keyfile_get "$file" vpn cipher)" "$(nm_keyfile_get "$file" vpn data-ciphers)" | tr ':' '\n' | grep -iE "$NM_OPENVPN_WEAK_CIPHERS" | tr '\n' ' ') || true
  if [[ -n "$cipher" ]]; then
    report_warn "OpenVPN \"$id\" admite cifrados rotos o ninguno (${cipher% }): nmcli connection modify '$id' +vpn.data data-ciphers=AES-256-GCM:CHACHA20-POLY1305"
  fi
  auth=$(nm_keyfile_get "$file" vpn auth)
  if grep -qiE "$NM_OPENVPN_WEAK_AUTH" <<<"$auth"; then
    report_warn "OpenVPN \"$id\" con auth=$auth: los paquetes no se autentican bien. nmcli connection modify '$id' +vpn.data auth=SHA256"
  fi
  # "stub"/"stub-v2" y "no" solo encuadran: no comprimen
  value=$(nm_keyfile_get "$file" vpn comp-lzo)
  if [[ "$value" =~ ^(yes|adaptive)$ || "$(nm_keyfile_get "$file" vpn compress)" =~ ^(yes|lzo|lz4|lz4-v2)$ ]]; then
    report_warn "OpenVPN \"$id\" comprime el trafico: la compresion filtra el contenido cifrado (VORACLE). Quita comp-lzo/compress del perfil y del servidor"
  fi
  value=$(nm_keyfile_get "$file" vpn tls-version-min)
  if [[ "$value" == 1.0 || "$value" == 1.1 ]]; then
    report_warn "OpenVPN \"$id\" acepta TLS $value: nmcli connection modify '$id' +vpn.data tls-version-min=1.2"
  fi
  if [[ "$type" != static-key && -z "$(nm_keyfile_get "$file" vpn tls-auth)$(nm_keyfile_get "$file" vpn tls-crypt)$(nm_keyfile_get "$file" vpn tls-crypt-v2)" ]]; then
    report_info "OpenVPN \"$id\" sin tls-crypt ni tls-auth: el canal de control no va firmado (si el servidor lo admite, tls-crypt oculta y protege el saludo TLS)"
  fi
  while read -r path; do
    [[ -n "$path" ]] || continue
    if [[ -n $(find "$(sysroot_path "$path")" -maxdepth 0 -perm /077 2>/dev/null) ]]; then loose+=" $path"; fi
  done < <(nm_vpn_key_files "$file")
  if [[ -n "$loose" ]]; then
    report_warn "OpenVPN \"$id\": claves privadas legibles por otros usuarios:$loose. chmod 600"
  fi
}

# usage: nm_vpn_audit_profile FICHERO TIPO ID -> 0 si era una VPN (y la audita)
nm_vpn_audit_profile() {
  local file=$1 type=$2 id=$3 service
  case "$type" in
    wireguard)
      NM_VPN_FOUND+=("WireGuard: $id")
      nm_vpn_audit_wireguard "$file" "$id"
      ;;
    vpn)
      service=$(nm_keyfile_get "$file" vpn service-type)
      if [[ "$service" == "$NM_OPENVPN_SERVICE" ]]; then
        NM_VPN_FOUND+=("OpenVPN: $id")
        nm_vpn_audit_openvpn "$file" "$id"
      else
        NM_VPN_FOUND+=("${service##*.}: $id")
      fi
      ;;
    *) return 1 ;;
  esac
}
