# shellcheck shell=bash
# Tests de las correcciones de la revision del 2026-12-11, grupo A (boot, ssh, postfix, editconf, sysctl, fstab, logging, audit-rules).
# Lo carga run.sh. Funciones: test_fx_host_*

# usage: fx_host_disk ROOT NOMBRE_DM UUID -> dm-N en /sys/class/block falso
fx_host_disk() {
  local dir="$1/sys/class/block/$2"
  mkdir -p "$dir/dm"
  printf '%s\n' "$3" >"$dir/dm/uuid"
  printf '%s\n' "${3##*-}" >"$dir/dm/name"
}

# usage: fx_host_boot_disk ROOT -> salida de boot_audit_disk en ROOT
fx_host_boot_disk() {
  SLACKSEC_SYS="$1/sys" SLACKSEC_PROC="$1/proc" SLACKSEC_RUNTIME_GIVEN=1 boot_audit_disk
}

test_fx_host_boot_disk_checks_root_and_home() {
  local root="$WORK/fxh-disk" out
  mkdir -p "$root/proc"
  # Solo la swap cifrada: la raiz sigue en claro
  fx_host_disk "$root" dm-0 CRYPT-PLAIN-cryptswap
  printf '/dev/sda1 / ext4 rw 0 0\n' >"$root/proc/mounts"
  out=$(fx_host_boot_disk "$root")
  assert_contains "disco: swap cifrada con / en claro => WARN" "[WARN] no se detecta cifrado de disco (LUKS) en: / (/dev/sda1)" "$out"
  assert_eq "disco: swap cifrada no da PASS" 0 "$(grep -c PASS <<<"$out" || true)"

  fx_host_disk "$root" dm-1 CRYPT-LUKS2-0123-cryptroot
  printf '/dev/mapper/cryptroot / ext4 rw 0 0\n/dev/sdb1 /home ext4 rw 0 0\n' >"$root/proc/mounts"
  out=$(fx_host_boot_disk "$root")
  assert_contains "disco: /home aparte en claro => WARN" "[WARN] no se detecta cifrado de disco (LUKS) en: /home (/dev/sdb1)" "$out"

  fx_host_disk "$root" dm-2 CRYPT-LUKS2-4567-crypthome
  printf '/dev/mapper/cryptroot / ext4 rw 0 0\n/dev/mapper/crypthome /home ext4 rw 0 0\n' >"$root/proc/mounts"
  out=$(fx_host_boot_disk "$root")
  assert_contains "disco: / y /home cifrados => PASS" "[PASS] cifrado de disco en uso (dm-crypt/LUKS) en: / /home" "$out"

  printf '/dev/mapper/cryptroot / ext4 rw 0 0\n' >"$root/proc/mounts"
  out=$(fx_host_boot_disk "$root")
  assert_contains "disco: /home dentro de la raiz cifrada => PASS" "[PASS] cifrado de disco en uso (dm-crypt/LUKS) en: /" "$out"
}

# usage: fx_host_sshd_root ROOT -> sshd_config con el Include al principio
fx_host_sshd_root() {
  mkdir -p "$1/etc/ssh/sshd_config.d"
  printf 'Include /etc/ssh/sshd_config.d/*.conf\nPort 2222\n' >"$1/etc/ssh/sshd_config"
}

test_fx_host_ssh_unreadable_dropin_is_skip() {
  local root="$WORK/fxh-sshro" out
  is_root && return 0 # root lee cualquier fichero: no se puede reproducir
  fx_host_sshd_root "$root"
  cp "$PROJECT/configs/sshd-hardening.conf" "$root/etc/ssh/sshd_config.d/50-hardening.conf"
  chmod 000 "$root/etc/ssh/sshd_config.d/50-hardening.conf"
  out=$(SLACKSEC_SYSROOT=$root ssh_audit "$PROJECT/configs/sshd-hardening.conf")
  chmod 600 "$root/etc/ssh/sshd_config.d/50-hardening.conf"
  assert_contains "ssh: drop-in sin permiso de lectura => SKIP" "[SKIP] /etc/ssh/sshd_config.d/50-hardening.conf no se puede leer sin root" "$out"
  assert_contains "ssh: opciones efectivas => un SKIP que dice por que" "[SKIP] no se pueden leer /etc/ssh/sshd_config.d/50-hardening.conf" "$out"
  assert_eq "ssh: sin WARN por un fichero ilegible" 0 "$(grep -c WARN <<<"$out" || true)"
  assert_eq "ssh: sin '<por defecto>' inventados" 0 "$(grep -c 'por defecto' <<<"$out" || true)"
}

test_fx_host_ssh_key_equals_value() {
  local root="$WORK/fxh-ssheq" out
  mkdir -p "$root/etc/ssh/sshd_config.d"
  printf 'Include=/etc/ssh/sshd_config.d/*.conf\nPort=2222\n' >"$root/etc/ssh/sshd_config"
  printf 'PermitRootLogin=no\nMaxAuthTries = 3\nX11Forwarding no # comentario\nAuthorizedKeysFile=.ssh/llaves\n' \
    >"$root/etc/ssh/sshd_config.d/50-hardening.conf"
  out=$(SLACKSEC_SYSROOT=$root ssh_effective)
  assert_contains "ssh: Clave=valor" "permitrootlogin no" "$out"
  assert_contains "ssh: Clave = valor" "maxauthtries 3" "$out"
  assert_contains "ssh: comentario al final de la linea" $'x11forwarding no\n' "$out"$'\n'
  assert_contains "ssh: Include= se expande y Port=" "port 2222" "$out"
  assert_eq "ssh_first_value: Clave=valor" .ssh/llaves \
    "$(SLACKSEC_SYSROOT=$root ssh_first_value "$root/etc/ssh/sshd_config" AuthorizedKeysFile)"
  assert_eq "ssh: Include= al principio cuenta como Include" 0 \
    "$(ssh_include_first "$root/etc/ssh/sshd_config" && echo 0)"
}

test_fx_host_ssh_match_ends_with_included_file() {
  local root="$WORK/fxh-sshmatch" out
  fx_host_sshd_root "$root"
  printf 'PasswordAuthentication yes\nMatch all\nAllowTcpForwarding no\n' >>"$root/etc/ssh/sshd_config"
  printf 'Match Group sftp\n  ForceCommand internal-sftp\n  PermitRootLogin yes\n' >"$root/etc/ssh/sshd_config.d/10-sftp.conf"
  printf 'PermitRootLogin no\nMaxAuthTries 3\n' >"$root/etc/ssh/sshd_config.d/50-hardening.conf"
  out=$(SLACKSEC_SYSROOT=$root ssh_effective)
  assert_contains "ssh: el Match de un drop-in acaba con el (sigue el siguiente)" "permitrootlogin no" "$out"
  assert_contains "ssh: y sigue el sshd_config tras el Include" "port 2222" "$out"
  assert_contains "ssh: opciones globales tras el Include" "passwordauthentication yes" "$out"
  assert_contains "ssh: 'Match all' vuelve a ser global" "allowtcpforwarding no" "$out"
  assert_eq "ssh: lo de dentro del Match no es global" 0 "$(grep -c forcecommand <<<"$out" || true)"
}

test_fx_host_ssh_missing_final_newline() {
  local root="$WORK/fxh-sshnl" out
  mkdir -p "$root/etc/ssh/sshd_config.d" "$root/etc/ssh/ssh_config.d"
  printf 'Include /etc/ssh/sshd_config.d/*.conf\nPort 22' >"$root/etc/ssh/sshd_config"
  printf 'Include /etc/ssh/ssh_config.d/*.conf\nHost *' >"$root/etc/ssh/ssh_config"
  out=$(SLACKSEC_SYSROOT=$root ssh_audit "$PROJECT/configs/sshd-hardening.conf")
  assert_contains "ssh: sin salto de linea final no es un fallo" "[PASS] sshd_config carga sshd_config.d/ antes" "$out"
  out=$(SLACKSEC_SYSROOT=$root ssh_client_audit "$PROJECT/configs/ssh-client-hardening.conf")
  assert_contains "ssh cliente: sin salto de linea final no es un fallo" "[PASS] ssh_config carga ssh_config.d/ antes" "$out"
}

test_fx_host_ssh_root_reason() {
  local root="$WORK/fxh-sshroot" out
  fx_host_sshd_root "$root"
  out=$(SLACKSEC_SYSROOT=$root ssh_audit "$PROJECT/configs/sshd-hardening.conf")
  assert_eq "ssh --root: no propone root para sshd -T" 0 "$(grep -c 'ejecuta como root' <<<"$out" || true)"
  assert_contains "ssh --root: dice por que solo lee ficheros" "[SKIP] --root: se leen solo los ficheros (sshd -T solo se usa en el sistema en marcha)" "$out"
}

# usage: fx_host_postfix ROOT INET -> Postfix en marcha, con alias y su base al dia
fx_host_postfix() {
  mkdir -p "$1/usr/sbin" "$1/etc/postfix" "$1/etc/rc.d"
  install -m 0755 /dev/null "$1/usr/sbin/postfix"
  install -m 0755 /dev/null "$1/etc/rc.d/rc.postfix"
  printf 'inet_interfaces = %s\ndefault_transport = error:local\n' "$2" >"$1/etc/postfix/main.cf"
  printf 'root:\tana\n' >"$1/etc/aliases"
  touch -d '2000-01-01' "$1/etc/aliases"
  touch "$1/etc/aliases.db"
}

test_fx_host_postfix_bound_address() {
  local root="$WORK/fxh-pfx" out value
  fx_host_postfix "$root" loopback-only
  printf '192.168.1.10:smtp inet n - n - - smtpd\npickup unix n - n 60 1 pickup\n' >"$root/etc/postfix/master.cf"
  out=$(SLACKSEC_SYSROOT=$root mail_audit)
  assert_contains "postfix: host:puerto fuera del bucle local => WARN" "[WARN] Postfix escucha en la red (servicios: 192.168.1.10:smtp; inet_interfaces=loopback-only)" "$out"
  assert_eq "postfix: host:puerto expuesto => sin PASS" 0 "$(grep -c PASS <<<"$out" || true)"

  printf '127.0.0.1:smtp inet n - n - - smtpd\n[::1]:smtp inet n - n - - smtpd\n' >"$root/etc/postfix/master.cf"
  out=$(SLACKSEC_SYSROOT=$root mail_audit)
  assert_contains "postfix: host:puerto en el bucle local => PASS" "[PASS] Postfix solo local (escucha solo en loopback)" "$out"

  for value in localhost 127.0.0.1 '127.0.0.1, [::1]' 'loopback-only'; do
    fx_host_postfix "$root" "$value"
    printf 'smtp inet n - n - - smtpd\n' >"$root/etc/postfix/master.cf"
    out=$(SLACKSEC_SYSROOT=$root mail_audit)
    assert_contains "postfix: inet_interfaces = $value => PASS" "[PASS] Postfix solo local (escucha solo en loopback)" "$out"
  done
  fx_host_postfix "$root" '127.0.0.1, 192.168.1.10'
  out=$(SLACKSEC_SYSROOT=$root mail_audit)
  assert_contains "postfix: bucle local mas otra direccion => WARN" "[WARN] Postfix escucha en la red (servicios: smtp" "$out"
}

test_fx_host_postconf_own_diagnostics() {
  local rc=0
  postfix_postconf_failed 'postconf: warning: /tmp/x/main.cf, line 9: overriding earlier entry: default_transport=error:solo local' || rc=$?
  assert_eq "postconf: 'error:' dentro de un valor no es un fallo" 1 "$rc"
  assert_eq "postconf: fatal propio => fallo" 0 \
    "$(postfix_postconf_failed 'postconf: fatal: open /tmp/x/main.cf: No such file or directory' && echo 0)"
  assert_eq "postconf: error propio => fallo" 0 \
    "$(postfix_postconf_failed $'postconf: warning: algo\n/usr/sbin/postconf: error: mal' && echo 0)"
}

test_fx_host_postfix_not_installed_is_info() {
  local root="$WORK/fxh-nopfx" out
  mkdir -p "$root"
  out=$(SLACKSEC_SYSROOT=$root mail_audit)
  assert_contains "postfix ausente => INFO" "[INFO] Postfix no esta instalado" "$out"
  assert_eq "postfix ausente: no es una comprobacion omitida" 0 "$(grep -c SKIP <<<"$out" || true)"
}

test_fx_host_audit_rules_b32() {
  local root="$WORK/fxh-arules" rules kconf="$WORK/fxh-arules.config"
  mkdir -p "$root/etc"
  rules=$(SLACKSEC_SYSROOT=$root logging_audit_rules x "$PROJECT/configs")
  assert_contains "auditd: modulos tambien en 32 bits" "-a always,exit -F arch=b32 -S init_module,finit_module,delete_module -k slacksec-modulos" "$rules"
  assert_contains "auditd: execve como root tambien en 32 bits" "-a always,exit -F arch=b32 -S execve -C uid!=euid -F euid=0 -k slacksec-root" "$rules"
  printf '# CONFIG_COMPAT is not set\nCONFIG_X86_64=y\n' >"$kconf"
  rules=$(SLACKSEC_SYSROOT=$root SLACKSEC_KCONFIG=$kconf logging_audit_rules x "$PROJECT/configs")
  assert_eq "auditd: kernel sin CONFIG_COMPAT => sin reglas b32" 0 "$(grep -c 'arch=b32' <<<"$rules" || true)"
  assert_contains "auditd: kernel sin CONFIG_COMPAT => sigue la b64" "arch=b64 -S execve" "$rules"
  printf 'CONFIG_COMPAT=y\n' >"$kconf"
  rules=$(SLACKSEC_SYSROOT=$root SLACKSEC_KCONFIG=$kconf logging_audit_rules x "$PROJECT/configs")
  assert_eq "auditd: kernel con CONFIG_COMPAT => reglas b32" 2 "$(grep -c 'arch=b32' <<<"$rules" || true)"
}

test_fx_host_sysctl_system_order() {
  local root="$WORK/fxh-sysd" conf="$PROJECT/configs/90-local-sysctl.conf" out
  mkdir -p "$root/etc/sysctl.d" "$root/usr/lib/sysctl.d" "$root/run/sysctl.d"
  cp "$conf" "$root/etc/sysctl.d/90-local-sysctl.conf"
  printf 'kernel.sysrq = 1\n' >"$root/usr/lib/sysctl.d/99-tarde.conf"
  printf 'kernel.dmesg_restrict = 0\n' >"$root/usr/lib/sysctl.d/10-antes.conf"
  printf 'kernel.kptr_restrict = 0\n' >"$root/usr/lib/sysctl.d/95-anulado.conf"
  ln -s /dev/null "$root/etc/sysctl.d/95-anulado.conf"
  printf 'fs.suid_dumpable = 2\n' >"$root/run/sysctl.d/91-run.conf"
  printf 'kernel.sysrq = 0\n' >"$root/usr/lib/sysctl.d/91-run.conf"
  out=$(SLACKSEC_SYSROOT=$root sysctl_audit "$conf")
  assert_contains "sysctl.d: un fichero posterior pisa => WARN" "[WARN] /usr/lib/sysctl.d/99-tarde.conf fija kernel.sysrq = 1" "$out"
  assert_contains "sysctl.d: /run gana a /usr/lib con el mismo nombre" "[WARN] /run/sysctl.d/91-run.conf fija fs.suid_dumpable = 2" "$out"
  assert_eq "sysctl.d: el de /usr/lib tapado por /run no cuenta" 0 "$(grep -c '/usr/lib/sysctl.d/91-run.conf' <<<"$out" || true)"
  assert_eq "sysctl.d: lo aplicado antes no pisa" 0 "$(grep -c '10-antes.conf' <<<"$out" || true)"
  assert_eq "sysctl.d: un enlace a /dev/null anula el del mismo nombre" 0 "$(grep -c '95-anulado' <<<"$out" || true)"
  assert_eq "sysctl.d: orden de aplicacion" \
    "$root/run/sysctl.d/91-run.conf $root/usr/lib/sysctl.d/99-tarde.conf" \
    "$(SLACKSEC_SYSROOT=$root sysctl_files_after 90-local-sysctl.conf | paste -sd' ' -)"
}

test_fx_host_editconf_empty_file() {
  local file="$WORK/fxh-vacio" out
  : >"$file"
  out=$(printf 'root\t\\root, \\ana\n' | conf_edit_settings "$file" : nota)
  assert_eq "conf_edit_settings: fichero vacio => se anade" $'# [slacksec] nota\nroot:\t\\root, \\ana' "$out"
  printf '%s\n' "$out" >"$file"
  assert_eq "conf_edit_settings: fichero vacio => idempotente" "$out" \
    "$(printf 'root\t\\root, \\ana\n' | conf_edit_settings "$file" : nota)"
  : >"$file"
  out=$(printf 'server\tuse-ipv6\tno\n' | conf_edit_ini "$file" nota)
  assert_eq "conf_edit_ini: fichero vacio => se anade la seccion" $'[server]\n# [slacksec] nota\nuse-ipv6=no' "$out"
}

test_fx_host_fstab_user_overrides() {
  local root="$WORK/fxh-fstab" out
  mkdir -p "$root/etc"
  printf '%s\n' '/dev/sdb1 /mnt/usb vfat noauto,user,suid,dev 0 0' '/dev/sdc1 /mnt/cd iso9660 users,exec 0 0' \
    'tmpfs /dev/shm tmpfs user,exec 0 0' '/dev/sdd1 /mnt/otro vfat nosuid,user,dev 0 0' >"$root/etc/fstab"
  out=$(SLACKSEC_SYSROOT=$root fstab_audit)
  assert_contains "fstab: user,suid,dev deshace lo implicito => WARN" "[WARN] fstab: /mnt/usb (vfat) sin nodev,nosuid" "$out"
  assert_contains "fstab: users,exec mantiene nodev,nosuid" "[PASS] fstab: /mnt/cd con nodev,nosuid" "$out"
  assert_contains "fstab: user,exec quita noexec" "[WARN] fstab: /dev/shm (tmpfs) sin noexec" "$out"
  assert_contains "fstab: gana la ultima (dev tras user)" "[WARN] fstab: /mnt/otro (vfat) sin nodev" "$out"
}

test_fx_host_syslog_authpriv_selectors() {
  local root="$WORK/fxh-syslog" line
  mkdir -p "$root/etc"
  for line in 'authpriv.notice -/var/log/secure' '*.* -/var/log/todo' 'auth,authpriv.* /var/log/auth' \
    '*.info;mail.none /var/log/messages'; do
    printf '%s\n' "$line" >"$root/etc/syslog.conf"
    assert_eq "syslog: '$line' guarda authpriv" 0 \
      "$(logging_syslog_keeps_authpriv "$root/etc/syslog.conf" && echo 0)"
  done
  for line in '*.info;authpriv.none /var/log/messages' $'*.info;*.!warn;\\\n\tauthpriv.none;cron.none -/var/log/messages' \
    '#authpriv.* /var/log/secure' 'authpriv.none /var/log/x'; do
    printf '%s\n' "$line" >"$root/etc/syslog.conf"
    assert_eq "syslog: '${line//$'\n'/ }' no guarda authpriv" 1 \
      "$(logging_syslog_keeps_authpriv "$root/etc/syslog.conf" || echo 1)"
  done
}

test_fx_host_core_limits_text() {
  local root="$WORK/fxh-cores" out
  mkdir -p "$root/etc/security"
  printf '*  hard  core  0\n' >"$root/etc/security/limits.conf"
  out=$(SLACKSEC_SYSROOT=$root logging_audit_cores)
  assert_contains "cores: PASS dice que no aplica a root ni a los servicios" "no se aplica a root ni a los servicios" "$out"
  assert_contains "cores: los setuid los corta suid_dumpable" "fs.suid_dumpable = 0" "$out"
}

test_fx_host_cpu_partial_mitigation() {
  local root="$WORK/fxh-cpu" vuln out
  vuln="$root/sys/devices/system/cpu/vulnerabilities"
  mkdir -p "$vuln" "$root/proc"
  printf 'Mitigation: PTI\n' >"$vuln/meltdown"
  printf 'Mitigation: Clear CPU buffers; SMT vulnerable\n' >"$vuln/mds"
  printf 'Mitigation: PTE Inversion; VMX: conditional cache flushes, SMT vulnerable\n' >"$vuln/l1tf"
  out=$(SLACKSEC_SYS="$root/sys" SLACKSEC_PROC="$root/proc" SLACKSEC_RUNTIME_GIVEN=1 boot_audit_cpu)
  assert_contains "cpu: parcial no cuenta como mitigada" "[PASS] 1 vulnerabilidades de CPU mitigadas" "$out"
  assert_contains "cpu: parcial => WARN con su estado" "mds (Mitigation: Clear CPU buffers; SMT vulnerable)" "$out"
  assert_eq "cpu: las parciales van en una sola linea WARN" 1 "$(grep -c WARN <<<"$out" || true)"
  assert_contains "cpu: lista todas las parciales" "l1tf (Mitigation: PTE Inversion" "$out"
}

test_fx_host_cron_needs_executable() {
  local root="$WORK/fxh-cron" out
  mkdir -p "$root/etc/cron.weekly" "$root/var/spool/cron/crontabs"
  printf '#!/bin/sh\n/opt/slacksec/bin/slacksec audit\n' >"$root/etc/cron.weekly/slacksec"
  chmod 644 "$root/etc/cron.weekly/slacksec"
  out=$(SLACKSEC_SYSROOT=$root logging_audit_schedule)
  assert_contains "cron: script sin +x (run-parts lo salta) => INFO" "[INFO] slacksec audit no esta programado" "$out"
  printf '# 0 3 * * 0 /opt/slacksec/bin/slacksec audit\n' >"$root/var/spool/cron/crontabs/root"
  out=$(SLACKSEC_SYSROOT=$root logging_audit_schedule)
  assert_contains "cron: linea comentada en crontab => INFO" "[INFO] slacksec audit no esta programado" "$out"
  printf '0 3 * * 0 /opt/slacksec/bin/slacksec audit\n' >"$root/var/spool/cron/crontabs/root"
  out=$(SLACKSEC_SYSROOT=$root logging_audit_schedule)
  assert_contains "cron: linea activa en crontab => PASS" "[PASS] slacksec audit esta programado" "$out"
}
