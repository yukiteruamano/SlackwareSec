# shellcheck shell=bash
# Tests de las correcciones de la revision del 2026-12-11, grupo B (dns, ufw, nfs, services, docker, containers).
# Lo carga run.sh. Funciones: test_fx_network_*

# usage: fx_network_container CAPS SECOPT CGROUPNS -> linea de CONTAINERS_FORMAT
fx_network_container() {
  printf '/c|false|bridge||%s|%s|1000||127.0.0.1:8080/80/tcp |private|||%s||536870912|100\n' "$1" "$2" "$3"
}

# usage: fx_network_ufw_rules ROOT TUPLA... -> user.rules con esas tuplas
fx_network_ufw_rules() {
  local root=$1
  shift
  mkdir -p "$root/etc/ufw"
  printf 'ENABLED=yes\n' >"$root/etc/ufw/ufw.conf"
  {
    printf '*filter\n### RULES ###\n'
    printf '### tuple ### %s\n' "$@"
    printf '### END RULES ###\nCOMMIT\n'
  } >"$root/etc/ufw/user.rules"
}

test_fx_network_cap_prefix() {
  local out
  out=$(fx_network_container '["CAP_SYS_ADMIN"]' null private | containers_check)
  assert_contains "contenedores: CAP_SYS_ADMIN (docker run normaliza) => WARN" \
    '[WARN] c anade capacidades peligrosas: ["CAP_SYS_ADMIN"]' "$out"
  out=$(fx_network_container '["CAP_CHOWN"]' null private | containers_check)
  assert_eq "contenedores: CAP_CHOWN no se marca" 0 "$(grep -c 'capacidades peligrosas' <<<"$out" || true)"
}

test_fx_network_cgroupns_v1() {
  local sys="$WORK/fxn-cg" out
  mkdir -p "$sys/v1/fs/cgroup/cpu" "$sys/v2/fs/cgroup"
  : >"$sys/v2/fs/cgroup/cgroup.controllers"
  out=$(fx_network_container null null host | SLACKSEC_SYS="$sys/v1" containers_check)
  assert_eq "contenedores: cgroupns host en cgroup v1 (lo de serie) => sin WARN" 0 "$(grep -c 'cgroupns' <<<"$out" || true)"
  out=$(fx_network_container null null host | SLACKSEC_SYS="$sys/v2" containers_check)
  assert_contains "contenedores: cgroupns host en cgroup v2 => WARN" "[WARN] c usa --cgroupns host" "$out"
}

test_fx_network_rpc_forced_by_fstab() {
  local root="$WORK/fxn-rpc" out
  mkdir -p "$root/etc/rc.d" "$root/sbin" "$root/proc/700"
  install -m 0644 /dev/null "$root/etc/rc.d/rc.rpc"
  install -m 0755 /dev/null "$root/sbin/rpcbind"
  install -m 0755 /dev/null "$root/sbin/rpc.statd"
  printf '192.168.10.2:/datos  /mnt/datos  nfs  noauto,vers=3  0 0\n' >"$root/etc/fstab"
  out=$(SLACKSEC_SYSROOT=$root nfs_audit)
  assert_eq "nfs: rc.rpc sin +x pero con NFS en fstab => no dice desactivado" 0 "$(grep -c 'desactivado' <<<"$out" || true)"
  assert_contains "nfs: rc.rpc sin +x lo arranca rc.inet2 => INFO" "[INFO] rc.rpc sin permiso de ejecucion, pero rc.inet2 lo arranca" "$out"
  fake_process "$root" 700 rpcbind /sbin/rpcbind
  out=$(SLACKSEC_SYSROOT=$root SLACKSEC_PROC="$root/proc" SLACKSEC_RUNTIME_GIVEN=1 services_audit_rc '')
  assert_eq "servicios: rc.rpc por fstab => sin 'rc.rpc stop'" 0 "$(grep -c 'rc.rpc stop' <<<"$out" || true)"
  assert_contains "servicios: rc.rpc por fstab => INFO de uso" "[INFO] rc.rpc activo: lo usan los montajes NFS" "$out"
  printf '#192.168.10.2:/datos  /mnt/datos  nfs  noauto  0 0\n' >"$root/etc/fstab"
  assert_contains "nfs: sin NFS activo en fstab y sin +x => PASS desactivado" "[PASS] rc.rpc desactivado" \
    "$(SLACKSEC_SYSROOT=$root nfs_audit)"
}

test_fx_network_nfs_anywhere_source() {
  local root="$WORK/fxn-nfsany" out
  fx_network_ufw_rules "$root" 'allow tcp 111,32766,32768 0.0.0.0/0 any 0.0.0.0/0 slacksec-nfs-client - in'
  out=$(SLACKSEC_SYSROOT=$root nfs_audit_ufw)
  assert_contains "nfs: app abierta a todos => WARN" "[WARN] ufw deja llegar a rpcbind (puerto 111) desde cualquier sitio" "$out"
  assert_eq "nfs: 0.0.0.0/0 no es una restriccion" 0 "$(grep -c 'solo desde' <<<"$out" || true)"
  assert_eq "nfs: sin fuentes restringidas" "" "$(nfs_ufw_sources "$root/etc/ufw/user.rules")"
}

test_fx_network_unreadable_ufw_rules() {
  local root="$WORK/fxn-ufwro" out
  is_root && return 0
  mkdir -p "$root/etc/ufw" "$root/etc/docker"
  printf 'ENABLED=yes\n' >"$root/etc/ufw/ufw.conf"
  cp "$PROJECT/configs/ufw-docker-after.rules" "$root/etc/ufw/after.rules"
  cp "$PROJECT/configs/docker-daemon.json" "$root/etc/docker/daemon.json"
  chmod 0200 "$root/etc/ufw/after.rules"
  out=$(SLACKSEC_SYSROOT=$root docker_audit_ufw_docker "$PROJECT/configs" "$root/etc/docker/daemon.json")
  assert_eq "ufw-docker: after.rules ilegible => sin FAIL" 0 "$(grep -c 'FAIL' <<<"$out" || true)"
  assert_contains "ufw-docker: after.rules ilegible => SKIP" "[SKIP] sin root no se lee /etc/ufw/after.rules" "$out"
  out=$(SLACKSEC_SYSROOT=$root docker_audit_daemon_json "$root/etc/docker/daemon.json")
  assert_eq "icc: after.rules ilegible => ni PASS ni INFO" 0 "$(grep -cE '(PASS|INFO).*icc' <<<"$out" || true)"
  assert_contains "icc: after.rules ilegible => SKIP" '[SKIP] sin root no se lee /etc/ufw/after.rules: no se sabe si "icc": false' "$out"
  chmod 0600 "$root/etc/ufw/after.rules"
}

test_fx_network_rc_local_executable() {
  local root="$WORK/fxn-rclocal" out
  fake_ufw "$root"
  printf '/etc/rc.d/rc.ufw start\n' >"$root/etc/rc.d/rc.local"
  chmod 0644 "$root/etc/rc.d/rc.local"
  out=$(SLACKSEC_SYSROOT=$root ufw_audit_boot)
  assert_contains "ufw: rc.local sin +x no cuenta => FAIL" "[FAIL] ufw no arranca con el sistema" "$out"
  chmod 0755 "$root/etc/rc.d/rc.local"
  assert_contains "ufw: rc.local ejecutable => PASS" "[PASS] ufw arranca con el sistema (rc.local)" \
    "$(SLACKSEC_SYSROOT=$root ufw_audit_boot)"
}

test_fx_network_ufw_tuples() {
  local root="$WORK/fxn-tuples" out
  fx_network_ufw_rules "$root" 'allow any 111 0.0.0.0/0 any 0.0.0.0/0 out'
  out=$(SLACKSEC_SYSROOT=$root nfs_audit_ufw)
  assert_eq "nfs: regla de salida al 111 no abre rpcbind" 0 "$(grep -c 'WARN' <<<"$out" || true)"
  fx_network_ufw_rules "$root" 'allow_log tcp 111 0.0.0.0/0 any 0.0.0.0/0 in_eth0'
  assert_contains "nfs: allow_log al 111 desde todos => WARN" "[WARN] ufw deja llegar a rpcbind" \
    "$(SLACKSEC_SYSROOT=$root nfs_audit_ufw)"
  fx_network_ufw_rules "$root" 'allow_log tcp 111,32766,32768 0.0.0.0/0 any 192.168.10.2 slacksec-nfs-client - in'
  assert_eq "nfs: allow_log de la app cuenta como fuente" 192.168.10.2 "$(nfs_ufw_sources "$root/etc/ufw/user.rules")"

  mkdir -p "$root/etc/ssh" "$root/etc/rc.d"
  printf 'Port 22\n' >"$root/etc/ssh/sshd_config"
  install -m 0755 /dev/null "$root/etc/rc.d/rc.sshd"
  fx_network_ufw_rules "$root" 'limit any 22 0.0.0.0/0 any 0.0.0.0/0 in'
  out=$(SLACKSEC_SYSROOT=$root ufw_audit_ssh_limit)
  assert_contains "ssh: limit sin protocolo => PASS" "[PASS] ufw limita las conexiones a sshd" "$out"
  fx_network_ufw_rules "$root" 'limit_log tcp 22 0.0.0.0/0 any 0.0.0.0/0 in'
  out=$(SLACKSEC_SYSROOT=$root ufw_audit_ssh_limit)
  assert_contains "ssh: limit_log => PASS" "[PASS] ufw limita las conexiones a sshd" "$out"
  fx_network_ufw_rules "$root" 'allow tcp 22 0.0.0.0/0 any 0.0.0.0/0 out'
  out=$(SLACKSEC_SYSROOT=$root ufw_audit_ssh_limit)
  assert_eq "ssh: regla de salida al 22 no avisa" 0 "$(grep -c 'WARN' <<<"$out" || true)"
}

test_fx_network_dnsmasq_comments() {
  local f="$WORK/fxn-dnsmasq.conf" out
  printf 'rebind-domain-ok=/lan/ # mi red\nuser=root # sin soltar\nport = 0\nserver=/x/1.1.1.1#53\nlocal="/a b/" # c\n' >"$f"
  out=$(dns_audit_dnsmasq_options "$f")
  assert_eq "dnsmasq: # tras espacio es comentario (no /#/)" 0 "$(grep -c 'rebind-domain-ok=/#/' <<<"$out" || true)"
  assert_contains "dnsmasq: user=root con comentario => WARN" "[WARN] dnsmasq con user=root" "$out"
  assert_eq "dnsmasq: espacios junto al = y # pegado no es comentario" \
    "$(printf '0\n/x/1.1.1.1#53\n/a b/')" "$(dns_option_values port "$f"; dns_option_values server "$f"; dns_option_values local "$f")"
}

test_fx_network_except_interface() {
  local root="$WORK/fxn-except" out
  mkdir -p "$root/etc/rc.d"
  install -m 0755 /dev/null "$root/etc/rc.d/rc.dnsmasq"
  printf 'except-interface=docker0\n' >"$root/etc/dnsmasq.conf"
  out=$(SLACKSEC_SYSROOT=$root dns_audit_dnsmasq_service)
  assert_contains "dnsmasq: except-interface no limita => WARN" "responde DNS en todas las interfaces" "$out"
  printf 'interface=lo\n' >"$root/etc/dnsmasq.conf"
  assert_eq "dnsmasq: interface= limita => sin WARN" "" "$(SLACKSEC_SYSROOT=$root dns_audit_dnsmasq_service)"
}

test_fx_network_docker_tcp_tls() {
  local root="$WORK/fxn-dtcp" out
  mkdir -p "$root/etc/docker" "$root/etc/default" "$root/etc/rc.d"
  printf '{ "hosts": ["unix:///var/run/docker.sock", "tcp://0.0.0.0:2376"], "tlsverify": false }\n' >"$root/etc/docker/daemon.json"
  out=$(SLACKSEC_SYSROOT=$root docker_audit_exposure "$root/etc/docker/daemon.json")
  assert_contains "docker: tlsverify false => FAIL sin TLS" "[FAIL] el daemon de Docker escucha por TCP SIN TLS (/etc/docker/daemon.json)" "$out"
  printf '{ "hosts": ["tcp://0.0.0.0:2376"], "tlsverify": true }\n' >"$root/etc/docker/daemon.json"
  out=$(SLACKSEC_SYSROOT=$root docker_audit_exposure "$root/etc/docker/daemon.json")
  assert_contains "docker: tlsverify true => WARN con TLS" "[WARN] el daemon de Docker escucha por TCP con TLS" "$out"
  printf '{ "hosts": ["0.0.0.0:2375"] }\n' >"$root/etc/docker/daemon.json"
  out=$(SLACKSEC_SYSROOT=$root docker_audit_exposure "$root/etc/docker/daemon.json")
  assert_contains "docker: hosts sin esquema => TCP" "[FAIL] el daemon de Docker escucha por TCP SIN TLS" "$out"
  printf '{}\n' >"$root/etc/docker/daemon.json"
  printf 'DOCKER_OPTS="-H 0.0.0.0:2375 --tlsverify=false"\n' >"$root/etc/default/docker"
  out=$(SLACKSEC_SYSROOT=$root docker_audit_exposure "$root/etc/docker/daemon.json")
  assert_contains "docker: -H HOST:PUERTO sin tcp:// => FAIL" "[FAIL] el daemon de Docker escucha por TCP SIN TLS (/etc/default/docker)" "$out"
  printf 'DOCKER_OPTS="--host=127.0.0.1:2376 --tlsverify"\n' >"$root/etc/default/docker"
  out=$(SLACKSEC_SYSROOT=$root docker_audit_exposure "$root/etc/docker/daemon.json")
  assert_contains "docker: --host= y --tlsverify => WARN con TLS" "[WARN] el daemon de Docker escucha por TCP con TLS (/etc/default/docker)" "$out"
  printf 'DOCKER_OPTS="-H unix:///var/run/docker.sock"\n' >"$root/etc/default/docker"
  out=$(SLACKSEC_SYSROOT=$root docker_audit_exposure "$root/etc/docker/daemon.json")
  assert_contains "docker: solo unix:// => sin TCP" "[PASS] el daemon de Docker no escucha por TCP" "$out"
}

test_fx_network_daemon_nnp() {
  local out
  out=$(fx_network_container null null private | containers_check 1)
  assert_eq "contenedores: no-new-privileges en daemon.json cuenta" 0 "$(grep -c 'sin no-new-privileges' <<<"$out" || true)"
  out=$(fx_network_container null '["no-new-privileges=false"]' private | containers_check 1)
  assert_contains "contenedores: no-new-privileges=false anula el del daemon" "[INFO] 1 de 1 contenedores sin no-new-privileges" "$out"
}

test_fx_network_apparmor_message() {
  local out
  out=$(fx_network_container null '["apparmor=unconfined"]' private | containers_check)
  assert_eq "contenedores: apparmor no se describe como seccomp" 0 "$(grep -c 'llamadas al sistema' <<<"$out" || true)"
  assert_contains "contenedores: apparmor=unconfined => WARN propio" "[WARN] c desactiva apparmor" "$out"
  out=$(fx_network_container null '["apparmor=unconfined","seccomp=unconfined"]' private | containers_check)
  assert_contains "contenedores: seccomp tambien con apparmor" "[WARN] c desactiva seccomp" "$out"
}

test_fx_network_reinstall_keeps_edits() {
  local root="$WORK/fxn-keep" conf fixed before
  fake_nm "$root"
  fake_lan "$root"
  install -m 0755 /dev/null "$root/usr/sbin/dnsmasq"
  conf="$root/etc/NetworkManager/dnsmasq.d/50-slacksec.conf"
  fixed="$root/etc/NetworkManager/conf.d/50-slacksec-dns.conf"
  "$SLACKSEC" --root "$root" install --apply dns >/dev/null
  before=$(cat "$conf" "$fixed")
  "$SLACKSEC" --root "$root" install --apply dns >/dev/null
  assert_eq "dns: reinstalar la red del usuario no cambia nada" "$before" "$(cat "$conf" "$fixed")"
  assert_contains "dns: servidores del usuario en su orden" "servers=192.168.10.2,192.168.10.1" "$(cat "$fixed")"

  printf 'rebind-domain-ok=/router/\nrebind-domain-ok=/nas.home.arpa/\n' >>"$conf"
  sed -i 's/^servers=.*/servers = 192.168.10.2,192.168.10.1/; s/^options=.*/options = timeout:3/' "$fixed"
  "$SLACKSEC" --root "$root" install --apply dns >/dev/null
  assert_contains "dns: rebind-domain-ok de un nivel a mano se conserva" "rebind-domain-ok=/router/" "$(cat "$conf")"
  assert_contains "dns: subdominio a mano se conserva" "rebind-domain-ok=/nas.home.arpa/" "$(cat "$conf")"
  assert_contains "dns: servers con espacios se conservan" "servers=192.168.10.2,192.168.10.1" "$(cat "$fixed")"
  assert_contains "dns: options con espacios se conservan" "options=timeout:3" "$(cat "$fixed")"
  assert_eq "nm keyfile: clave con espacios junto al =" "a;b" \
    "$(nm_keyfile_get <(printf '[vpn]\n remote-cert-tls = a;b \n') vpn remote-cert-tls)"
}
