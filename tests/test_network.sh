# shellcheck shell=bash
# Tests de NetworkManager (lib/netmgr.sh), del endurecimiento de dnsmasq
# (lib/dns.sh) y del componente "networkmanager". Lo carga run.sh.

# usage: fake_nm ROOT -> NetworkManager instalado, sin configuracion
fake_nm() {
  mkdir -p "$1/usr/sbin" "$1/etc/NetworkManager/conf.d" "$1/etc/NetworkManager/dispatcher.d"
  install -d -m 0700 "$1/etc/NetworkManager/system-connections"
  install -m 0755 /dev/null "$1/usr/sbin/NetworkManager"
}

# usage: nm_profile ROOT NOMBRE CONTENIDO -> perfil 0600 en system-connections
nm_profile() {
  printf '%s\n' "$3" >"$1/etc/NetworkManager/system-connections/$2.nmconnection"
  chmod 0600 "$1/etc/NetworkManager/system-connections/$2.nmconnection"
}

test_nm_profiles() {
  local root="$WORK/nmp" me out
  me=$(id -u)
  fake_nm "$root"
  nm_profile "$root" casa $'[connection]\nid=Casa\ntype=wifi\n[wifi-security]\nkey-mgmt=sae\npsk=SECRETO1'
  nm_profile "$root" cafe $'[connection]\nid=Cafe\ntype=wifi\n[wifi]\nssid=Cafe'
  nm_profile "$root" viejo $'[connection]\nid=Viejo\ntype=802-11-wireless\n[802-11-wireless-security]\nkey-mgmt=none\nwep-key0=SECRETO2'
  nm_profile "$root" uni $'[connection]\nid=eduroam\ntype=wifi\n[wifi-security]\nkey-mgmt=wpa-eap\n[802-1x]\neap=peap;\nidentity=yo\npassword=SECRETO3'
  nm_profile "$root" cable $'[connection]\nid=Cable\ntype=ethernet'
  out=$(SLACKSEC_SYSROOT=$root SLACKSEC_OWNER_UID=$me nm_audit_profiles)
  assert_contains "nm: WEP => FAIL" '[FAIL] Wi-Fi "Viejo" con WEP' "$out"
  assert_contains "nm: abierta automatica => WARN con el comando" "nmcli connection modify 'Cafe' connection.autoconnect no" "$out"
  assert_contains "nm: EAP sin CA => WARN" '[WARN] Wi-Fi empresarial "eduroam" sin validar el certificado' "$out"
  assert_eq "nm: WPA3 y cable no avisan" 0 "$(grep -cE 'Casa|Cable' <<<"$out" || true)"
  assert_eq "nm: las claves no salen nunca" 0 "$(grep -c SECRETO <<<"$out" || true)"

  nm_profile "$root" cafe $'[connection]\nid=Cafe\ntype=wifi\nautoconnect=false'
  rm "$root/etc/NetworkManager/system-connections/viejo.nmconnection"
  nm_profile "$root" uni $'[connection]\nid=eduroam\ntype=wifi\n[wifi-security]\nkey-mgmt=wpa-eap\n[802-1x]\neap=ttls;\nsystem-ca-certs=true'
  out=$(SLACKSEC_SYSROOT=$root SLACKSEC_OWNER_UID=$me nm_audit_profiles)
  assert_contains "nm: EAP con CAs publicas sin dominio => WARN" "802-1x.domain-suffix-match" "$out"
  assert_eq "nm: abierta sin autoconnect no avisa" 0 "$(grep -c Cafe <<<"$out" || true)"
  nm_profile "$root" uni $'[connection]\nid=eduroam\ntype=wifi\n[wifi-security]\nkey-mgmt=wpa-eap\n[802-1x]\neap=ttls;\nsystem-ca-certs=true\ndomain-suffix-match=uni.example'
  assert_contains "nm: perfiles correctos => PASS" "[PASS] perfiles de red guardados" \
    "$(SLACKSEC_SYSROOT=$root SLACKSEC_OWNER_UID=$me nm_audit_profiles)"
}

test_nm_permissions() {
  local root="$WORK/nmperm" me out
  me=$(id -u)
  fake_nm "$root"
  nm_profile "$root" casa $'[connection]\nid=Casa\ntype=ethernet'
  out=$(SLACKSEC_SYSROOT=$root SLACKSEC_OWNER_UID=$me nm_audit_config_owners; SLACKSEC_SYSROOT=$root SLACKSEC_OWNER_UID=$me nm_audit_connection_files)
  assert_eq "nm: todo de root => sin avisos" "" "$out"
  chmod 0644 "$root/etc/NetworkManager/system-connections/casa.nmconnection"
  install -m 0757 /dev/null "$root/etc/NetworkManager/dispatcher.d/10-vpn"
  printf '[main]\n' >"$root/etc/NetworkManager/conf.d/90-mio.conf"
  chmod 0666 "$root/etc/NetworkManager/conf.d/90-mio.conf"
  out=$(SLACKSEC_SYSROOT=$root SLACKSEC_OWNER_UID=$me nm_audit_config_owners; SLACKSEC_SYSROOT=$root SLACKSEC_OWNER_UID=$me nm_audit_connection_files)
  assert_contains "nm: perfil legible por otros => FAIL" "/etc/NetworkManager/system-connections/casa.nmconnection" "$out"
  assert_contains "nm: dispatcher modificable => FAIL" "/etc/NetworkManager/dispatcher.d/10-vpn" "$out"
  assert_contains "nm: conf.d modificable => FAIL" "/etc/NetworkManager/conf.d/90-mio.conf" "$out"
}

test_nm_privacy_and_install() {
  local root="$WORK/nmpriv" out
  local -a env=()
  fake_nm "$root"
  mkdir -p "$root/sys/class/net/wlan0/wireless" "$root/proc/sys/net/ipv6/conf/all" "$root/proc/sys/net/ipv6/conf/default"
  echo 0 >"$root/proc/sys/net/ipv6/conf/all/disable_ipv6"
  echo 0 >"$root/proc/sys/net/ipv6/conf/default/use_tempaddr"
  env=(SLACKSEC_SYSROOT="$root" SLACKSEC_SYS="$root/sys" SLACKSEC_PROC_SYS="$root/proc/sys" SLACKSEC_RUNTIME_GIVEN=1)
  out=$(env "${env[@]}" bash -c "source '$PROJECT/lib/common.sh'; source '$PROJECT/lib/netmgr.sh'; nm_audit_privacy")
  assert_contains "nm: MAC real => WARN" "[WARN] Wi-Fi con la MAC real" "$out"
  assert_contains "nm: IPv6 sin temporales => WARN" "[WARN] IPv6 sin direcciones temporales" "$out"

  out=$("$SLACKSEC" --root "$root" install 2>&1)
  assert_eq "networkmanager: no entra en el install de todo" 0 "$(grep -c '== networkmanager ==' <<<"$out" || true)"
  "$SLACKSEC" --root "$root" install --apply networkmanager >/dev/null
  assert_eq "networkmanager: drop-in 0644" 644 "$(stat -c %a "$root/etc/NetworkManager/conf.d/50-slacksec-privacy.conf")"
  out=$(env "${env[@]}" bash -c "source '$PROJECT/lib/common.sh'; source '$PROJECT/lib/netmgr.sh'; nm_audit_privacy")
  assert_contains "nm: instalado => MAC PASS" "[PASS] Wi-Fi con una MAC distinta en cada red (wifi.cloned-mac-address=stable)" "$out"
  assert_contains "nm: instalado => IPv6 PASS" "[PASS] IPv6 con direcciones temporales" "$out"

  # Un conf.d de /usr/lib que se carga despues (por nombre) manda
  mkdir -p "$root/usr/lib/NetworkManager/conf.d"
  printf '[connection]\nwifi.cloned-mac-address=permanent\n' >"$root/usr/lib/NetworkManager/conf.d/90-vendor.conf"
  out=$(env "${env[@]}" bash -c "source '$PROJECT/lib/common.sh'; source '$PROJECT/lib/netmgr.sh'; nm_audit_privacy")
  assert_contains "nm: gana el ultimo conf.d por nombre" "[WARN] Wi-Fi con la MAC real" "$out"
  # ...salvo que /etc tenga uno con el mismo nombre
  printf '[main]\n' >"$root/etc/NetworkManager/conf.d/90-vendor.conf"
  out=$(env "${env[@]}" bash -c "source '$PROJECT/lib/common.sh'; source '$PROJECT/lib/netmgr.sh'; nm_audit_privacy")
  assert_contains "nm: /etc tapa al de /usr/lib con el mismo nombre" "[PASS] Wi-Fi con una MAC distinta" "$out"

  rm -r "$root/sys/class/net/wlan0"
  rm "$root/etc/NetworkManager/conf.d/50-slacksec-privacy.conf"
  echo 2 >"$root/proc/sys/net/ipv6/conf/default/use_tempaddr"
  out=$(env "${env[@]}" bash -c "source '$PROJECT/lib/common.sh'; source '$PROJECT/lib/netmgr.sh'; nm_audit_privacy")
  assert_eq "nm: sin Wi-Fi no se mira la MAC" 0 "$(grep -c MAC <<<"$out" || true)"
  assert_contains "nm: use_tempaddr=2 del kernel vale" "[PASS] IPv6 con direcciones temporales" "$out"

  "$SLACKSEC" --root "$root" install --apply networkmanager >/dev/null
  "$SLACKSEC" --root "$root" restore networkmanager >/dev/null
  assert_eq "networkmanager: restore lo quita" 0 "$([[ -e "$root/etc/NetworkManager/conf.d/50-slacksec-privacy.conf" ]] && echo 1 || echo 0)"
  assert_contains "nm: sin NetworkManager => omitida" "[SKIP] NetworkManager no esta instalado" "$(SLACKSEC_SYSROOT="$WORK/nada" nm_audit)"
}

test_dnsmasq_hardening() {
  local root="$WORK/dnsm" me out
  me=$(id -u)
  mkdir -p "$root/etc/rc.d" "$root/usr/local/bin"
  printf 'rebind-localhost-ok\nrebind-domain-ok=/#/\nuser=root\nlog-queries\ndhcp-script=/usr/local/bin/lease.sh\n' >"$root/etc/dnsmasq.conf"
  install -m 0777 /dev/null "$root/usr/local/bin/lease.sh"
  chmod 0666 "$root/etc/dnsmasq.conf"
  out=$(SLACKSEC_SYSROOT=$root SLACKSEC_OWNER_UID=$me dns_audit_dnsmasq)
  assert_contains "dnsmasq: config modificable => FAIL" "[FAIL] configuracion de dnsmasq modificable" "$out"
  assert_contains "dnsmasq: dhcp-script modificable => FAIL" "/usr/local/bin/lease.sh" "$out"
  assert_contains "dnsmasq: rebind-localhost-ok => WARN" "[WARN] dnsmasq con rebind-localhost-ok" "$out"
  assert_contains "dnsmasq: rebind-domain-ok=/#/ => WARN" "[WARN] dnsmasq con rebind-domain-ok=/#/" "$out"
  assert_contains "dnsmasq: user=root => WARN" "[WARN] dnsmasq con user=root" "$out"
  assert_contains "dnsmasq: log-queries => INFO" "[INFO] dnsmasq registra cada nombre" "$out"

  chmod 0644 "$root/etc/dnsmasq.conf"
  chmod 0755 "$root/usr/local/bin/lease.sh"
  printf '# comentario: local-service\nstop-dns-rebind\n' >"$root/etc/dnsmasq.conf"
  install -m 0755 /dev/null "$root/etc/rc.d/rc.dnsmasq"
  out=$(SLACKSEC_SYSROOT=$root SLACKSEC_OWNER_UID=$me dns_audit_dnsmasq)
  assert_contains "dnsmasq del sistema en todas las interfaces => WARN" "[WARN] el dnsmasq de rc.dnsmasq responde DNS en todas las interfaces" "$out"
  printf 'listen-address=127.0.0.1\nstop-dns-rebind\n' >"$root/etc/dnsmasq.conf"
  out=$(SLACKSEC_SYSROOT=$root SLACKSEC_OWNER_UID=$me dns_audit_dnsmasq)
  assert_contains "dnsmasq: limpio => PASS" "[PASS] configuracion de dnsmasq: solo la cambia root" "$out"
  printf 'port=0\n' >"$root/etc/dnsmasq.conf"
  assert_eq "dnsmasq: solo DHCP (port=0) no avisa de DNS" 0 \
    "$(SLACKSEC_SYSROOT=$root SLACKSEC_OWNER_UID=$me dns_audit_dnsmasq | grep -c 'todas las interfaces' || true)"

  fake_nm "$root"
  printf '[main]\ndns=dnsmasq\n' >"$root/etc/NetworkManager/conf.d/dns.conf"
  out=$(SLACKSEC_SYSROOT=$root SLACKSEC_OWNER_UID=$me dns_audit_dnsmasq)
  assert_contains "dnsmasq: rc.dnsmasq y el de NetworkManager => WARN" "chmod -x /etc/rc.d/rc.dnsmasq" "$out"
}

# usage: fake_lan ROOT -> la red del ejemplo: DNS en la LAN y dominio home.arpa
fake_lan() {
  mkdir -p "$1/etc"
  printf '# Generated by NetworkManager\nsearch home.arpa lain.home.arpa\nnameserver 192.168.10.2\nnameserver 192.168.10.1\n' >"$1/etc/resolv.conf"
  printf 'lain.home.arpa\n' >"$1/etc/hostname"
  printf 'darkstar.example.net\n' >"$1/etc/HOSTNAME"
}

test_dns_generated_for_the_network() {
  local root="$WORK/dnsgen" conf fixed out
  fake_nm "$root"
  fake_lan "$root"
  install -m 0755 /dev/null "$root/usr/sbin/dnsmasq"
  nm_profile "$root" wg $'[connection]\nid=wg-oficina\ntype=wireguard\n[ipv4]\ndns-search=~corp.example;~.;\n'
  conf="$root/etc/NetworkManager/dnsmasq.d/50-slacksec.conf"
  fixed="$root/etc/NetworkManager/conf.d/50-slacksec-dns.conf"
  "$SLACKSEC" --root "$root" install --apply dns >/dev/null
  assert_eq "dns: rebind-domain-ok de la red, sin subdominios repetidos ni example.net" \
    "$(printf 'rebind-domain-ok=/corp.example/\nrebind-domain-ok=/home.arpa/')" "$(grep '^rebind-domain-ok' "$conf")"
  assert_eq "dns: DNS en la LAN => sin bogus-priv" 0 "$(grep -c '^bogus-priv' "$conf" || true)"
  assert_contains "dns: --root no activa DNSSEC" "no se ha" "$(cat "$conf")"
  assert_contains "dns: DNS de la LAN fijos, en su orden, y sus dominios" \
    $'[global-dns]\nsearches=home.arpa,lain.home.arpa\noptions=timeout:2,attempts:2\n\n[global-dns-domain-*]\nservers=192.168.10.2,192.168.10.1' \
    "$(cat "$fixed")"
  assert_contains "dns: sigue con dns=dnsmasq" $'[main]\ndns=dnsmasq' "$(cat "$fixed")"
  assert_contains "dns: el principal primero" $'(192.168.10.2); si no responde, el siguiente cuando la\n# aplicacion repite la pregunta (a los 2 s: options= de ese fichero).\nstrict-order' "$(cat "$conf")"

  # Ya instalado: resolv.conf apunta a 127.0.0.1 y los DNS reales estan en /run
  mkdir -p "$root/run/NetworkManager"
  mv "$root/etc/resolv.conf" "$root/run/NetworkManager/no-stub-resolv.conf"
  printf 'search home.arpa lain.home.arpa\nnameserver 127.0.0.1\n' >"$root/etc/resolv.conf"
  printf 'rebind-domain-ok=/mio.lan/\n' >>"$conf"
  "$SLACKSEC" --root "$root" install --apply dns >/dev/null
  assert_contains "dns: conserva los rebind-domain-ok a mano" "rebind-domain-ok=/mio.lan/" "$(cat "$conf")"
  assert_eq "dns: con el stub sigue sin bogus-priv" 0 "$(grep -c '^bogus-priv' "$conf" || true)"
  assert_contains "dns: reinstalar no cambia nada" "Nada que cambiar" "$("$SLACKSEC" --root "$root" install --apply dns)"
  out=$(SLACKSEC_SYSROOT=$root SLACKSEC_OWNER_UID=$(id -u) dns_audit)
  assert_eq "dns: generado => sin avisos" 0 "$(grep -cE 'WARN|FAIL' <<<"$out" || true)"
  assert_contains "dns: sin DNSSEC => INFO" "[INFO] dnsmasq no valida DNSSEC" "$out"
  assert_contains "dns: DNS fijos => PASS" "[PASS] DNS fijos en NetworkManager (192.168.10.2 192.168.10.1)" "$out"
  assert_eq "dns: con strict-order => sin INFO de orden" 0 "$(grep -c 'sin strict-order' <<<"$out" || true)"
  sed -i 's/^strict-order$/#strict-order/' "$conf"
  assert_contains "dns: DNS fijos sin strict-order => INFO" "[INFO] DNS fijos (192.168.10.2 192.168.10.1) sin strict-order" \
    "$(SLACKSEC_SYSROOT=$root dns_audit_fixed_servers)"
  sed -i 's/^#strict-order$/strict-order/' "$conf"
  sed -i 's/^options=/#options=/' "$fixed"
  assert_contains "dns: DNS fijos sin timeout => INFO" "[INFO] DNS fijos sin options=timeout" "$(SLACKSEC_SYSROOT=$root dns_audit_fixed_servers)"
  "$SLACKSEC" --root "$root" install --apply dns >/dev/null
  assert_contains "dns: reinstalar repone options" "options=timeout:2,attempts:2" "$(cat "$fixed")"
  nm_profile "$root" wg2 $'[connection]\nid=wg-todo\ntype=wireguard\n[wireguard-peer.AbC+/=]\nallowed-ips=0.0.0.0/0;::/0;'
  assert_eq "dns: con DNS fijos, una VPN sin DNS propio no es una fuga" 0 \
    "$(SLACKSEC_SYSROOT=$root SLACKSEC_OWNER_UID=$(id -u) nm_audit_profiles | grep -c 'fuga de DNS' || true)"

  printf 'nameserver 192.0.2.53\n' >"$root/run/NetworkManager/no-stub-resolv.conf"
  mkdir -p "$root/usr/share/dnsmasq"
  printf '# anclas\ntrust-anchor=.,20326,8,2,E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D\ntrust-anchor=.,1,8,2,MAL\n' >"$root/usr/share/dnsmasq/trust-anchors.conf"
  out=$(
    # shellcheck disable=SC2329  # sustituye a la de lib/dnsmasq.sh
    dns_dnsmasq_has_dnssec() { return 0; }
    SLACKSEC_SYSROOT=$root dns_nm_dnsmasq_conf "$conf" "$PROJECT/configs"
  )
  assert_contains "dns: DNS publicos => bogus-priv" $'\nbogus-priv' "$out"
  assert_contains "dns: reinstalar conserva los DNS fijos aunque cambie resolv.conf" "servers=192.168.10.2,192.168.10.1" \
    "$(SLACKSEC_SYSROOT=$root dns_nm_dns_conf "$fixed" "$PROJECT/configs")"
  assert_contains "dns: DNSSEC sin exigir" $'dnssec\ndnssec-check-unsigned=no\ntrust-anchor=.,20326,8,2,E06D' "$out"
  assert_eq "dns: solo anclas con formato valido" 1 "$(grep -c '^trust-anchor' <<<"$out")"
  printf '%s\n' "$out" >"$conf"
  out=$(SLACKSEC_SYSROOT=$root dns_audit)
  assert_contains "dns: DNSSEC activo => PASS" "[PASS] dnsmasq valida DNSSEC" "$out"

  printf 'proxy-dnssec\n' >>"$conf"
  out=$(
    # shellcheck disable=SC2329  # sustituye a la de lib/dnsmasq.sh
    dns_dnsmasq_has_dnssec() { return 0; }
    SLACKSEC_SYSROOT=$root dns_nm_dnsmasq_conf "$conf" "$PROJECT/configs"
  )
  assert_contains "dns: reinstalar conserva proxy-dnssec" $'y vuelve a instalar.\nproxy-dnssec' "$out"
  assert_eq "dns: con proxy-dnssec no valida aqui" 0 "$(grep -cE '^(dnssec|trust-anchor)' <<<"$out" || true)"
  printf '%s\n' "$out" >"$conf"
  assert_contains "dns: proxy-dnssec => INFO" "[INFO] dnsmasq no valida DNSSEC: pasa la marca AD de tu DNS" \
    "$(SLACKSEC_SYSROOT=$root dns_audit)"
}

test_dns_audit_network_mismatch() {
  local root="$WORK/dnsmis" out
  fake_nm "$root"
  fake_lan "$root"
  mkdir -p "$root/etc/NetworkManager/dnsmasq.d"
  printf '[main]\ndns=dnsmasq\n' >"$root/etc/NetworkManager/conf.d/dns.conf"
  printf 'stop-dns-rebind\nbogus-priv\n' >"$root/etc/NetworkManager/dnsmasq.d/50-slacksec.conf"
  out=$(SLACKSEC_SYSROOT=$root dns_audit_dnsmasq)
  assert_contains "dns: dominio de la red bloqueado => WARN" "(dominios: home.arpa)" "$out"
  assert_contains "dns: bogus-priv con DNS en la LAN => INFO" "bogus-priv con DNS en la LAN ( 192.168.10.2 192.168.10.1 )" "$out"
  printf 'rebind-domain-ok=/arpa/\n' >>"$root/etc/NetworkManager/dnsmasq.d/50-slacksec.conf"
  printf 'rebind-domain-ok=/home.arpa/\n' >"$root/etc/NetworkManager/dnsmasq.d/90-mio.conf"
  assert_eq "dns: cubierto por otro fichero => sin WARN" 0 \
    "$(SLACKSEC_SYSROOT=$root dns_audit_dnsmasq | grep -c 'dominios:' || true)"
}

test_nm_vpn_profiles() {
  local root="$WORK/nmvpn" me out
  me=$(id -u)
  fake_nm "$root"
  mkdir -p "$root/home/yo/.cert"
  install -m 0644 /dev/null "$root/home/yo/.cert/cliente.key"
  nm_profile "$root" wg $'[connection]\nid=wg-casa\ntype=wireguard\n[wireguard]\nprivate-key=SECRETO1\n[wireguard-peer.AbC+/=]\nendpoint=vpn.example:51820\nallowed-ips=0.0.0.0/0;\npreshared-key=SECRETO2'
  nm_profile "$root" ovpn $'[connection]\nid=oficina\ntype=vpn\n[vpn]\nservice-type=org.freedesktop.NetworkManager.openvpn\nconnection-type=password-tls\nremote=vpn.example:1194\ncipher=BF-CBC\ncomp-lzo=adaptive\ntls-version-min=1.0\nauth=MD5\nkey=/home/yo/.cert/cliente.key\n[vpn-secrets]\npassword=SECRETO3'
  nm_profile "$root" estatica $'[connection]\nid=vieja\ntype=vpn\n[vpn]\nservice-type=org.freedesktop.NetworkManager.openvpn\nconnection-type=static-key\nstatic-key=/home/yo/.cert/cliente.key'
  out=$(SLACKSEC_SYSROOT=$root SLACKSEC_OWNER_UID=$me nm_audit_profiles)
  assert_contains "vpn: inventario" "[INFO] VPN en NetworkManager: OpenVPN: vieja; OpenVPN: oficina; WireGuard: wg-casa" "$out"
  assert_contains "wireguard: IPv6 por fuera => WARN" 'WireGuard "wg-casa": todo el trafico IPv4 va por la VPN pero el IPv6' "$out"
  assert_contains "wireguard: sin DNS propio => WARN" 'WireGuard "wg-casa": todo el trafico va por la VPN pero los nombres' "$out"
  assert_contains "openvpn: sin remote-cert-tls => WARN" "+vpn.data remote-cert-tls=server" "$out"
  assert_contains "openvpn: BF-CBC => WARN" "cifrados rotos o ninguno (BF-CBC)" "$out"
  assert_contains "openvpn: auth MD5 => WARN" 'OpenVPN "oficina" con auth=MD5' "$out"
  assert_contains "openvpn: compresion => WARN" "VORACLE" "$out"
  assert_contains "openvpn: TLS 1.0 => WARN" "acepta TLS 1.0" "$out"
  assert_contains "openvpn: clave legible => WARN" "legibles por otros usuarios: /home/yo/.cert/cliente.key" "$out"
  assert_contains "openvpn: clave estatica => WARN" 'OpenVPN "vieja" con clave estatica' "$out"
  assert_eq "vpn: las claves no salen nunca" 0 "$(grep -c SECRETO <<<"$out" || true)"

  rm "$root/etc/NetworkManager/system-connections/estatica.nmconnection"
  chmod 0600 "$root/home/yo/.cert/cliente.key"
  nm_profile "$root" wg $'[connection]\nid=wg-casa\ntype=wireguard\n[wireguard-peer.AbC+/=]\nallowed-ips=0.0.0.0/0;::/0;\n[ipv4]\ndns=10.8.0.1;'
  nm_profile "$root" ovpn $'[connection]\nid=oficina\ntype=vpn\n[vpn]\nservice-type=org.freedesktop.NetworkManager.openvpn\nconnection-type=tls\nremote-cert-tls=server\ndata-ciphers=AES-256-GCM:CHACHA20-POLY1305\ncomp-lzo=no-by-default\ntls-crypt=/home/yo/.cert/tc.key\nkey=/home/yo/.cert/cliente.key'
  out=$(SLACKSEC_SYSROOT=$root SLACKSEC_OWNER_UID=$me nm_audit_profiles)
  assert_contains "vpn: bien configuradas => PASS" "[PASS] perfiles de red guardados" "$out"
}

test_dnssec_detection() {
  local root="$WORK/dnssec" slackware_293 out
  slackware_293='Dnsmasq version 2.93  Copyright (c) 2000-2026 Simon Kelley
Compile time options: IPv6 GNU-getopt DBus no-UBus i18n IDN2 DHCP DHCPv6 no-Lua TFTP conntrack ipset no-nftset auth DNSSEC loop-detect inotify dumpfile

This software comes with ABSOLUTELY NO WARRANTY.'
  assert_eq "dnssec: el dnsmasq 2.93 de Slackware lo trae" 0 "$(dns_version_has_dnssec "$slackware_293"; echo $?)"
  assert_eq "dnssec: no-DNSSEC no cuenta" 1 "$(dns_version_has_dnssec "${slackware_293/ DNSSEC/ no-DNSSEC}"; echo $?)"

  mkdir -p "$root/usr/doc/dnsmasq-2.9" "$root/usr/doc/dnsmasq-2.93"
  printf 'trust-anchor=.,1,8,2,AA\n' >"$root/usr/doc/dnsmasq-2.9/trust-anchors.conf"
  printf '# raiz\ntrust-anchor=.,20326,8,2,BB\ntrust-anchor=.,38696,8,2,CC\n' >"$root/usr/doc/dnsmasq-2.93/trust-anchors.conf"
  out=$(SLACKSEC_SYSROOT=$root dns_trust_anchors)
  assert_eq "dnssec: anclas de /usr/doc, de la version mas reciente" \
    "$(printf 'trust-anchor=.,20326,8,2,BB\ntrust-anchor=.,38696,8,2,CC')" "$out"
  mkdir -p "$root/usr/share/dnsmasq"
  printf 'trust-anchor=.,20326,8,2,DD\n' >"$root/usr/share/dnsmasq/trust-anchors.conf"
  assert_eq "dnssec: /usr/share/dnsmasq manda" "trust-anchor=.,20326,8,2,DD" "$(SLACKSEC_SYSROOT=$root dns_trust_anchors)"
}

test_dns_servers_behind_vpn() {
  local sys="$WORK/dnsvpn-sys" dev
  for dev in eth0 wg0 tun0; do mkdir -p "$sys/class/net/$dev"; done
  printf '1\n' >"$sys/class/net/eth0/type"
  printf '65534\n' >"$sys/class/net/wg0/type"
  printf '1\n' >"$sys/class/net/tun0/type"
  printf '0x1002\n' >"$sys/class/net/tun0/tun_flags"
  # shellcheck disable=SC2329  # sustituye a ip(8): la ruta segun la IP
  ip() {
    case "$4" in
      192.168.10.2) printf '%s dev eth0 src 192.168.10.50 uid 1000\n' "$4" ;;
      10.8.0.1) printf '%s dev wg0 src 10.8.0.2 uid 1000\n' "$4" ;;
      10.9.0.1) printf '%s dev tun0 src 10.9.0.2 uid 1000\n' "$4" ;;
    esac
  }
  assert_eq "dns: DNS de la LAN por cable/Wi-Fi" 0 "$(SLACKSEC_SYSROOT='' SLACKSEC_SYS=$sys dns_server_via_lan 192.168.10.2 && echo 0 || echo 1)"
  assert_eq "dns: DNS detras de WireGuard no es de tu red" 1 "$(SLACKSEC_SYSROOT='' SLACKSEC_SYS=$sys dns_server_via_lan 10.8.0.1 && echo 0 || echo 1)"
  assert_eq "dns: DNS detras de OpenVPN (tun) no es de tu red" 1 "$(SLACKSEC_SYSROOT='' SLACKSEC_SYS=$sys dns_server_via_lan 10.9.0.1 && echo 0 || echo 1)"
  assert_eq "dns: DNS sin ruta no es de tu red" 1 "$(SLACKSEC_SYSROOT='' SLACKSEC_SYS=$sys dns_server_via_lan 172.16.0.1 && echo 0 || echo 1)"
  unset -f ip
}
