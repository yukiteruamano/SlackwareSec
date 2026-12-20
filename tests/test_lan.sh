# shellcheck shell=bash
# Tests de NFS (lib/nfs.sh), Avahi (lib/avahi.sh), el editor INI
# (lib/editconf.sh), los reinicios pendientes (lib/needrestart.sh) y la lista
# de SUID con su paquete (lib/system.sh), sobre los ficheros de Slackware de
# tests/fixtures/slackware-lan. Lo carga run.sh (lost_lines: test_postfix.sh).

# usage: fake_nfs_client ROOT -> rpcbind, rpc.statd, rc.rpc activo, ufw y el
# /etc/default/rpc de Slackware
fake_nfs_client() {
  mkdir -p "$1/sbin" "$1/etc/rc.d" "$1/etc/default" "$1/etc/ufw"
  install -m 0755 /dev/null "$1/sbin/rpcbind"
  install -m 0755 /dev/null "$1/sbin/rpc.statd"
  install -m 0755 /dev/null "$1/etc/rc.d/rc.rpc"
  cp "$PROJECT/tests/fixtures/slackware-lan/default-rpc" "$1/etc/default/rpc"
  printf 'ENABLED=yes\n' >"$1/etc/ufw/ufw.conf"
  printf '*filter\n:ufw-user-input - [0:0]\n### RULES ###\n\n### END RULES ###\nCOMMIT\n' >"$1/etc/ufw/user.rules"
}

test_nfs_fixed_ports_and_ufw() {
  local root="$WORK/nfs" fixture="$PROJECT/tests/fixtures/slackware-lan/default-rpc" out rpc
  fake_nfs_client "$root"
  rpc="$root/etc/default/rpc"
  out=$(SLACKSEC_SYSROOT=$root nfs_audit)
  assert_contains "nfs: puertos al azar => INFO" "[INFO] rpc.statd y lockd cogen un puerto al azar en cada arranque" "$out"
  assert_contains "nfs: sin regla de ufw => INFO con el comando" "ufw allow from <IP del servidor NFS> to any app slacksec-nfs-client" "$out"

  out=$("$SLACKSEC" --root "$root" install 2>&1)
  assert_eq "nfs: no entra en el install de todo" 0 "$(grep -c '== nfs ==' <<<"$out" || true)"
  "$SLACKSEC" --root "$root" install --apply nfs >/dev/null
  assert_eq "nfs: /etc/default/rpc no pierde ninguna linea" "" "$(lost_lines "$fixture" "$rpc")"
  assert_contains "nfs: junto a su ejemplo, sin espacios (shell)" \
    $'#RPC_STATD_PORT=32766\n# [slacksec] puertos fijos para NFS (slacksec install nfs)\nRPC_STATD_PORT=32766' "$(cat "$rpc")"
  assert_eq "nfs: /etc/default/rpc sigue siendo shell valido" "32766 32765 32768 32768" \
    "$(sh -c '. "$1"; echo "$RPC_STATD_PORT $RPC_STATD_OUTGOING_PORT $LOCKD_TCP_PORT $LOCKD_UDP_PORT"' _ "$rpc")"
  assert_contains "nfs: lockd como modulo" "options lockd nlm_tcpport=32768 nlm_udpport=32768" \
    "$(cat "$root/etc/modprobe.d/slacksec-nfs-lockd.conf")"
  assert_contains "nfs: perfil de ufw con los puertos fijos" $'[slacksec-nfs-client]\n' "$(cat "$root/etc/ufw/applications.d/slacksec-nfs-client")"
  assert_contains "nfs: perfil de ufw, tcp y udp" "ports=111,32766,32768/tcp|111,32766,32768/udp" \
    "$(cat "$root/etc/ufw/applications.d/slacksec-nfs-client")"
  assert_contains "nfs: reinstalar no cambia nada" "Nada que cambiar" "$("$SLACKSEC" --root "$root" install --apply nfs)"

  printf 'truenas:/mnt/datos  /mnt/datos  nfs  noauto,vers=3  0 0\n192.168.10.2:/fotos  /mnt/fotos  nfs  noauto  0 0\n' >"$root/etc/fstab"
  out=$(SLACKSEC_SYSROOT=$root nfs_audit)
  assert_contains "nfs: puertos fijos => PASS" "[PASS] puertos fijos en /etc/default/rpc: rpc.statd 32766, lockd 32768" "$out"
  assert_contains "nfs: el comando con el servidor de fstab (IP)" "ufw allow from 192.168.10.2 to any app slacksec-nfs-client" "$out"
  rm "$root/etc/fstab"

  sed -i 's/^### END RULES ###$/### tuple ### allow any 111,32766,32768 0.0.0.0\/0 any 192.168.10.2 slacksec-nfs-client - in\n&/' "$root/etc/ufw/user.rules"
  out=$(SLACKSEC_SYSROOT=$root nfs_audit)
  assert_contains "nfs: regla solo para el servidor => PASS" "[PASS] ufw deja llegar los avisos NFS (rpcbind, statd, lockd) solo desde: 192.168.10.2" "$out"
  assert_contains "servicios: rc.rpc con la regla del servidor NFS => INFO" \
    "[INFO] rc.rpc activo: lo usa el cliente NFS (ufw deja llegar a slacksec-nfs-client solo desde 192.168.10.2)" \
    "$(SLACKSEC_SYSROOT=$root services_audit_rc '')"

  sed -i 's/^### END RULES ###$/### tuple ### allow tcp 111 0.0.0.0\/0 any 0.0.0.0\/0 in\n&/' "$root/etc/ufw/user.rules"
  assert_contains "nfs: 111 abierto a todos => WARN" "[WARN] ufw deja llegar a rpcbind (puerto 111) desde cualquier sitio" "$(SLACKSEC_SYSROOT=$root nfs_audit)"

  mkdir -p "$root/proc_sys/fs/nfs"
  printf '40000\n' >"$root/proc_sys/fs/nfs/nlm_tcpport"
  assert_contains "nfs: lockd aun en otro puerto => INFO" "lockd usa ahora el puerto 40000, no 32768" \
    "$(SLACKSEC_SYSROOT=$root SLACKSEC_PROC_SYS="$root/proc_sys" SLACKSEC_RUNTIME_GIVEN=1 nfs_audit_ports)"

  "$SLACKSEC" --root "$root" restore nfs >/dev/null
  assert_eq "nfs: restore devuelve /etc/default/rpc" "" "$(cmp "$fixture" "$rpc" 2>&1)"
  chmod 0644 "$root/etc/rc.d/rc.rpc"
  assert_contains "nfs: rc.rpc apagado => PASS" "[PASS] rc.rpc desactivado" "$(SLACKSEC_SYSROOT=$root nfs_audit)"
}

# usage: fake_avahi ROOT -> avahi-daemon activo con el avahi-daemon.conf de
# Slackware y /proc y /sys con la ruta por defecto por eth0 (y docker0)
fake_avahi() {
  mkdir -p "$1/usr/sbin" "$1/etc/rc.d" "$1/etc/avahi" "$1/proc/net" "$1/sys/class/net/eth0" "$1/sys/class/net/docker0"
  install -m 0755 /dev/null "$1/usr/sbin/avahi-daemon"
  install -m 0755 /dev/null "$1/etc/rc.d/rc.avahidaemon"
  cp "$PROJECT/tests/fixtures/slackware-lan/avahi-daemon.conf" "$1/etc/avahi/avahi-daemon.conf"
  printf 'Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n' >"$1/proc/net/route"
  printf 'eth0\t00000000\t010AA8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n' >>"$1/proc/net/route"
  printf 'docker0\t000011AC\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0\n' >>"$1/proc/net/route"
  printf '1\n' >"$1/sys/class/net/eth0/type"
  printf '1\n' >"$1/sys/class/net/docker0/type"
}

test_avahi_limited_to_lan() {
  local root="$WORK/avahi" fixture="$PROJECT/tests/fixtures/slackware-lan/avahi-daemon.conf" conf out
  local -a run=()
  fake_avahi "$root"
  conf="$root/etc/avahi/avahi-daemon.conf"
  run=(env SLACKSEC_PROC="$root/proc" SLACKSEC_SYS="$root/sys")
  out=$(SLACKSEC_SYSROOT=$root SLACKSEC_PROC="$root/proc" SLACKSEC_SYS="$root/sys" SLACKSEC_RUNTIME_GIVEN=1 avahi_audit)
  assert_contains "avahi: en todas las interfaces => INFO con la detectada" "[INFO] avahi responde y se anuncia en todas las interfaces" "$out"
  assert_contains "avahi: detecta la interfaz de la ruta por defecto" "lo limita a tu red (eth0)" "$out"
  assert_contains "avahi: sin check-response-ttl => INFO" "check-response-ttl=no" "$out"
  assert_contains "servicios: rc.avahidaemon sin limitar => WARN" "[WARN] rc.avahidaemon activo" "$(SLACKSEC_SYSROOT=$root services_audit_rc '')"

  out=$("$SLACKSEC" --root "$root" install 2>&1)
  assert_eq "avahi: no entra en el install de todo" 0 "$(grep -c '== avahi ==' <<<"$out" || true)"
  "${run[@]}" "$SLACKSEC" --root "$root" install --apply avahi >/dev/null
  assert_eq "avahi: no pierde ninguna linea" "" "$(lost_lines "$fixture" "$conf")"
  assert_eq "avahi: solo la interfaz de la ruta por defecto (no docker0)" "eth0" "$(SLACKSEC_SYSROOT=$root avahi_get server allow-interfaces)"
  assert_contains "avahi: junto a su ejemplo de [server]" \
    $'#allow-interfaces=eth0\n# [slacksec] mDNS solo en tu red (slacksec install avahi)\nallow-interfaces=eth0' "$(cat "$conf")"
  assert_eq "avahi: check-response-ttl" yes "$(SLACKSEC_SYSROOT=$root avahi_get server check-response-ttl)"
  assert_contains "avahi: enable-reflector en [reflector]" $'[reflector]\n#enable-reflector=no\n# [slacksec] mDNS solo en tu red (slacksec install avahi)\nenable-reflector=no' "$(cat "$conf")"
  assert_eq "avahi: publish-hinfo=no ya estaba: no se repite" 1 "$(grep -c '^publish-hinfo=no$' "$conf")"
  assert_contains "avahi: reinstalar no cambia nada" "Nada que cambiar" "$("${run[@]}" "$SLACKSEC" --root "$root" install --apply avahi)"
  out=$(SLACKSEC_SYSROOT=$root avahi_audit)
  assert_contains "avahi: endurecido => PASS" "[PASS] avahi solo en eth0, sin anunciar el sistema" "$out"
  assert_contains "servicios: rc.avahidaemon limitado => INFO" "[INFO] rc.avahidaemon activo, limitado a eth0 (allow-interfaces)" \
    "$(SLACKSEC_SYSROOT=$root services_audit_rc '')"

  # La interfaz cambiada a mano se conserva; un valor peor se comenta y vuelve el bueno
  sed -i 's/^allow-interfaces=eth0$/allow-interfaces=br0/; s/^check-response-ttl=yes$/check-response-ttl=no/' "$conf"
  "${run[@]}" "$SLACKSEC" --root "$root" install --apply avahi >/dev/null
  assert_eq "avahi: allow-interfaces puesta a mano se conserva" "br0" "$(SLACKSEC_SYSROOT=$root avahi_get server allow-interfaces)"
  assert_contains "avahi: el valor peor queda comentado" $'antes:\n#check-response-ttl=no\ncheck-response-ttl=yes' "$(cat "$conf")"

  "$SLACKSEC" --root "$root" restore avahi >/dev/null
  assert_eq "avahi: restore devuelve el original" "" "$(cmp "$fixture" "$conf" 2>&1)"
}

test_conf_edit_ini_sections() {
  local file="$WORK/ini.conf" out
  printf '[a]\nx=1\n# fin de a\n\n[b]\ny=2\n' >"$file"
  out=$(printf 'a\tz\t3\nc\tw\t4\nb\ty\t2\n' | conf_edit_ini "$file" nota)
  assert_contains "ini: sin ejemplo => al final de su seccion" $'# fin de a\n# [slacksec] nota\nz=3\n\n[b]' "$out"
  assert_contains "ini: seccion que no estaba => al final" $'\n[c]\n# [slacksec] nota\nw=4' "$out"
  assert_eq "ini: lo que ya esta igual no se toca" 1 "$(grep -c '^y=2$' <<<"$out")"
}

test_needrestart_info() {
  local root="$WORK/nr" out
  mkdir -p "$root/proc/sys/kernel" "$root/proc/1234" "$root/proc/99" "$root/lib/modules/6.12.5" "$root/lib/modules/6.12.10"
  printf '6.12.5\n' >"$root/proc/sys/kernel/osrelease"
  printf 'sshd\n' >"$root/proc/1234/comm"
  printf '%s\n' '7f00-7f01 r-xp 00000000 08:02 1234 /usr/lib64/libcrypto.so.3 (deleted)' \
    '7f01-7f02 r--p 00000000 08:02 1234 /usr/lib64/libcrypto.so.3 (deleted)' \
    '7f02-7f03 r-xp 00000000 08:02 99 /usr/lib64/libc.so.6' \
    '7f03-7f04 rw-s 00000000 00:01 77 /memfd:wayland.so (deleted)' \
    '7f04-7f05 r--p 00000000 08:02 55 /etc/ld.so.cache (deleted)' >"$root/proc/1234/maps"
  printf '%s\n' '7f00-7f01 r--p 00000000 08:02 55 /etc/ld.so.cache (deleted)' >"$root/proc/99/maps"
  out=$(SLACKSEC_SYSROOT=$root SLACKSEC_PROC="$root/proc" SLACKSEC_RUNTIME_GIVEN=1 restart_audit)
  assert_contains "needrestart: kernel nuevo instalado => INFO" "[INFO] kernel en marcha 6.12.5; el mas reciente instalado es 6.12.10" "$out"
  assert_contains "needrestart: bibliotecas sustituidas => INFO" "procesos usan bibliotecas ya actualizadas en disco" "$out"
  assert_contains "needrestart: proceso y biblioteca, sin repetir" "sshd[1234]: libcrypto.so.3" "$out"
  assert_eq "needrestart: memfd no cuenta" 0 "$(grep -c memfd <<<"$out" || true)"
  assert_eq "needrestart: ld.so.cache (lo rehace ldconfig en cada arranque) no cuenta" 0 "$(grep -c 'ld.so.cache' <<<"$out" || true)"
  assert_contains "needrestart: solo el proceso con bibliotecas" "[INFO] 1 procesos usan" "$out"
  assert_eq "needrestart: solo informa" 0 "$(grep -cE 'WARN|FAIL' <<<"$out" || true)"
  rm -r "$root/lib/modules/6.12.10" "$root/proc/1234"
  assert_eq "needrestart: al dia => nada" "" "$(SLACKSEC_SYSROOT=$root SLACKSEC_PROC="$root/proc" SLACKSEC_RUNTIME_GIVEN=1 restart_audit)"
}

test_suid_with_package() {
  local root="$WORK/suid" out
  mkdir -p "$root/usr/bin" "$root/usr/local/bin" "$root/var/lib/pkgtools/packages"
  install -m 4755 /dev/null "$root/usr/bin/passwd"
  install -m 2755 /dev/null "$root/usr/local/bin/raro"
  printf 'PACKAGE NAME:     shadow-4.16.0-x86_64-1\nFILE LIST:\n./\nusr/bin/passwd\n' >"$root/var/lib/pkgtools/packages/shadow-4.16.0-x86_64-1"
  out=$(SLACKSEC_SYSROOT=$root system_audit_deep)
  assert_contains "suid: con su paquete" "/usr/bin/passwd (shadow-4.16.0-x86_64-1)" "$out"
  assert_contains "suid: con permisos" "-rwsr-xr-x" "$out"
  assert_contains "suid: el que no es de ningun paquete" "/usr/local/bin/raro (de ningun paquete)" "$out"
  assert_contains "suid: solo informa" "[INFO] binarios SUID/SGID (2), con su paquete" "$out"
  rm -r "$root/var/lib/pkgtools"
  out=$(SLACKSEC_SYSROOT=$root system_audit_deep)
  assert_contains "suid: sin base de paquetes lo dice" "sin la base de paquetes de Slackware no se sabe de cual es cada uno" "$out"
  assert_eq "suid: sin base de paquetes no dice 'de ningun paquete'" 0 "$(grep -c 'de ningun paquete' <<<"$out" || true)"
}
