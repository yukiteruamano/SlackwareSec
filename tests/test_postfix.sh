# shellcheck shell=bash
# Tests de Postfix solo local (lib/postfix.sh) sobre la configuracion por
# defecto de Slackware (tests/fixtures/postfix-slackware) y de los motivos de
# los servicios de riesgo. Lo carga run.sh.

# usage: fake_postfix ROOT -> Postfix instalado con la configuracion de Slackware
fake_postfix() {
  local fixtures="$PROJECT/tests/fixtures/postfix-slackware"
  mkdir -p "$1/usr/sbin" "$1/etc/postfix" "$1/etc/rc.d"
  install -m 0755 /dev/null "$1/usr/sbin/postfix"
  cp "$fixtures/main.cf" "$fixtures/master.cf" "$1/etc/postfix/"
  printf '%s\n' '# Basic system aliases -- these MUST be present.' 'MAILER-DAEMON:	postmaster' 'postmaster:	root' \
    'bin:		root' '# Person who should get root'"'"'s mail' '#root:		you' >"$1/etc/aliases"
  printf '%s\n' 'root:x:0:0::/root:/bin/bash' 'postfix:x:91:91::/dev/null:/bin/false' \
    'yukiteru:x:1000:100::/home/yukiteru:/bin/zsh' 'nobody:x:65534:98::/:/bin/false' >"$1/etc/passwd"
}

# usage: lost_lines ORIGINAL NUEVO -> lineas de ORIGINAL que no estan en NUEVO
# ni tal cual ni comentadas ("#" delante)
lost_lines() {
  awk 'NR == FNR { have[$0] = 1; next } !($0 in have) && !(("#" $0) in have) { print }' "$2" "$1"
}

test_postfix_local_only() {
  local root="$WORK/pfx" fixtures="$PROJECT/tests/fixtures/postfix-slackware" out
  fake_postfix "$root"
  out=$("$SLACKSEC" --root "$root" install 2>&1)
  assert_eq "postfix: no entra en el install de todo" 0 "$(grep -c '== postfix ==' <<<"$out" || true)"
  "$SLACKSEC" --root "$root" install --apply postfix >/dev/null

  assert_eq "postfix: main.cf no pierde ninguna linea" "" "$(lost_lines "$fixtures/main.cf" "$root/etc/postfix/main.cf")"
  assert_eq "postfix: master.cf no pierde ninguna linea" "" "$(lost_lines "$fixtures/master.cf" "$root/etc/postfix/master.cf")"
  assert_eq "postfix: valores de configs/postfix-local.cf" \
    "loopback-only|error:solo se entrega correo local en este equipo|\$default_database_type:/etc/aliases|ipv4" \
    "$(for p in inet_interfaces default_transport alias_maps inet_protocols; do postfix_get "$root/etc/postfix/main.cf" "$p"; done | paste -sd'|')"
  assert_contains "postfix: va junto a su ejemplo comentado" \
    $'#inet_interfaces = $myhostname, localhost\n# [slacksec] correo solo local (slacksec install postfix)\ninet_interfaces = loopback-only' \
    "$(cat "$root/etc/postfix/main.cf")"
  assert_eq "postfix: master.cf sin servicios inet" "" "$(SLACKSEC_SYSROOT=$root postfix_inet_services)"
  assert_contains "postfix: smtp inet comentado, no borrado" "#smtp      inet  n" "$(cat "$root/etc/postfix/master.cf")"
  assert_contains "postfix: root recibe y reenvia a la persona" $'root:\t\\root, \\yukiteru' "$(cat "$root/etc/aliases")"
  assert_contains "postfix: la persona recibe y reenvia a root" $'yukiteru:\t\\yukiteru, \\root' "$(cat "$root/etc/aliases")"
  assert_eq "postfix: las cuentas de sistema no reciben nada" 0 "$(grep -cE '^(postfix|nobody):' "$root/etc/aliases" || true)"
  assert_contains "postfix: reinstalar no cambia nada" "Nada que cambiar" "$("$SLACKSEC" --root "$root" install --apply postfix)"

  # Un valor cambiado a mano se comenta (no se borra) y vuelve el de slacksec
  sed -i 's/^inet_interfaces = loopback-only$/inet_interfaces = all/' "$root/etc/postfix/main.cf"
  "$SLACKSEC" --root "$root" install --apply postfix >/dev/null
  assert_contains "postfix: el valor a mano queda comentado" \
    $'antes:\n#inet_interfaces = all\ninet_interfaces = loopback-only' "$(cat "$root/etc/postfix/main.cf")"

  "$SLACKSEC" --root "$root" restore postfix >/dev/null
  assert_eq "postfix: restore devuelve main.cf" "" "$(cmp "$fixtures/main.cf" "$root/etc/postfix/main.cf" 2>&1)"
  assert_eq "postfix: restore devuelve master.cf" "" "$(cmp "$fixtures/master.cf" "$root/etc/postfix/master.cf" 2>&1)"
  assert_eq "postfix: restore devuelve /etc/aliases" 0 "$(grep -c '^root:' "$root/etc/aliases" || true)"

  mkdir -p "$WORK/sinpostfix"
  out=$("$SLACKSEC" --root "$WORK/sinpostfix" install --apply postfix 2>&1) || true
  assert_contains "postfix: sin Postfix no se instala" "Postfix no esta instalado" "$out"
}

test_mail_audit() {
  local root="$WORK/pfxa" out
  fake_postfix "$root"
  out=$(SLACKSEC_SYSROOT=$root mail_audit)
  assert_contains "mail: parado => INFO" "[INFO] Postfix instalado pero no arranca" "$out"
  install -m 0755 /dev/null "$root/etc/rc.d/rc.postfix"
  out=$(SLACKSEC_SYSROOT=$root mail_audit)
  assert_contains "mail: por defecto escucha en la red => WARN" "[WARN] Postfix escucha en la red (servicios: smtp; inet_interfaces=all)" "$out"
  assert_contains "servicios: rc.postfix escuchando en la red sigue avisando" "[WARN] rc.postfix activo" \
    "$(SLACKSEC_SYSROOT=$root services_audit_rc '')"
  assert_contains "mail: puede enviar a Internet => INFO" "puede entregar correo directamente a Internet" "$out"
  assert_contains "mail: sin base de alias => WARN" "no esta la base de /etc/aliases: newaliases" "$out"

  "$SLACKSEC" --root "$root" install --apply postfix >/dev/null
  touch -d '2000-01-01' "$root/etc/aliases"
  touch "$root/etc/aliases.db"
  out=$(SLACKSEC_SYSROOT=$root mail_audit)
  assert_eq "mail: solo local => sin avisos" 0 "$(grep -cE 'WARN|FAIL|INFO' <<<"$out" || true)"
  assert_contains "mail: solo local => PASS" "[PASS] Postfix solo local" "$out"
  assert_eq "servicios: rc.postfix solo local no es un riesgo" 0 \
    "$(SLACKSEC_SYSROOT=$root services_audit_rc '' | grep -c 'rc.postfix' || true)"
  touch -d '2000-01-01' "$root/etc/aliases.db"
  touch "$root/etc/aliases"
  assert_contains "mail: alias cambiados sin newaliases => WARN" "ha cambiado despues de su base" "$(SLACKSEC_SYSROOT=$root mail_audit)"
}

test_risky_services_say_why() {
  local root="$WORK/riesgo" out
  mkdir -p "$root/etc/rc.d"
  install -m 0755 /dev/null "$root/etc/rc.d/rc.wsdd2"
  install -m 0755 /dev/null "$root/etc/rc.d/rc.avahidnsconfd"
  out=$(SLACKSEC_SYSROOT=$root services_audit_rc '')
  assert_contains "servicios: wsdd2 con su motivo" "[WARN] rc.wsdd2 activo (anuncia el equipo a redes Windows" "$out"
  assert_contains "servicios: avahi-dnsconfd con su motivo" "cambia los DNS del equipo por los que anuncie cualquiera" "$out"
  assert_contains "servicios: con el comando" "chmod -x /etc/rc.d/rc.wsdd2 si no lo usas" "$out"
}

test_nm_dnsmasq_is_not_rc_dnsmasq() {
  local root="$WORK/nmdnsm" out
  mkdir -p "$root/proc/net" "$root/etc/rc.d"
  printf 'root:x:0:0::/root:/bin/bash\nnobody:x:65534:98::/:/bin/false\n' >"$root/etc/passwd"
  fake_socket "$root/proc/net/udp" 0100007F:0035 07 65534 700 # 127.0.0.1:53
  fake_process "$root" 1712 dnsmasq /usr/sbin/dnsmasq 700
  printf '%s\0' /usr/sbin/dnsmasq --no-resolv --keep-in-foreground --listen-address=127.0.0.1 \
    --pid-file=/run/NetworkManager/dnsmasq.pid --conf-dir=/etc/NetworkManager/dnsmasq.d >"$root/proc/1712/cmdline"
  install -m 0644 /dev/null "$root/etc/rc.d/rc.dnsmasq"
  out=$(SLACKSEC_SYSROOT="$root" SLACKSEC_PROC="$root/proc" SLACKSEC_RUNTIME_GIVEN=1 services_audit_rc '')
  assert_eq "servicios: el dnsmasq de NetworkManager no es de rc.dnsmasq" 0 "$(grep -c 'rc.dnsmasq' <<<"$out" || true)"

  chmod 0755 "$root/etc/rc.d/rc.dnsmasq"
  out=$(SLACKSEC_SYSROOT="$root" SLACKSEC_PROC="$root/proc" SLACKSEC_RUNTIME_GIVEN=1 services_audit_rc '')
  assert_contains "servicios: rc.dnsmasq activo dice de quien es el que corre" "dnsmasq[1712] /usr/sbin/dnsmasq (lo arranca NetworkManager, no rc.dnsmasq)" "$out"

  chmod 0644 "$root/etc/rc.d/rc.dnsmasq"
  fake_process "$root" 1800 dnsmasq /usr/sbin/dnsmasq
  printf '%s\0' /usr/sbin/dnsmasq >"$root/proc/1800/cmdline"
  out=$(SLACKSEC_SYSROOT="$root" SLACKSEC_PROC="$root/proc" SLACKSEC_RUNTIME_GIVEN=1 services_audit_rc '')
  assert_contains "servicios: un dnsmasq propio con rc.dnsmasq apagado => WARN" "[WARN] rc.dnsmasq desactivado pero su daemon sigue en marcha" "$out"
  assert_eq "servicios: solo muestra el que no es de NetworkManager" "1" "$(grep -c 'dnsmasq\[' <<<"$out")"
}

test_rpc_with_nfs_in_fstab() {
  local root="$WORK/rpcnfs" out
  mkdir -p "$root/etc/rc.d"
  install -m 0755 /dev/null "$root/etc/rc.d/rc.rpc"
  printf '/dev/sda2  /  ext4  defaults  1 1\n#nas:/viejo  /mnt/viejo  nfs  defaults  0 0\n' >"$root/etc/fstab"
  out=$(SLACKSEC_SYSROOT=$root services_audit_rc '')
  assert_contains "rpc: sin NFS en fstab => WARN" "[WARN] rc.rpc activo (rpcbind escucha en el puerto 111" "$out"
  printf 'nas:/datos  /mnt/datos  nfs  noauto,vers=3,nosuid,nodev  0 0\nnas:/fotos  /mnt/fotos  nfs4  defaults  0 0\n' >>"$root/etc/fstab"
  out=$(SLACKSEC_SYSROOT=$root services_audit_rc '')
  assert_contains "rpc: con NFS en fstab => INFO" "[INFO] rc.rpc activo: lo usan los montajes NFS de /etc/fstab (/mnt/datos /mnt/fotos)" "$out"
  assert_eq "rpc: con NFS en fstab => sin WARN" 0 "$(grep -c 'WARN' <<<"$out" || true)"
}
