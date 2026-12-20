# shellcheck shell=bash
# shellcheck disable=SC2016  # los datos de prueba llevan $ literales (hashes, scripts falsos)
# Tests de las auditorias de equipo: escalada de privilegios, paquetes,
# arranque, swap, hora, registro, contenedores, cliente ssh y montajes. Lo carga run.sh.

test_privesc_audit() {
  local root="$WORK/pe" out me
  me=$(id -u)
  mkdir -p "$root/etc/sudoers.d" "$root/etc/pam.d" "$root/etc/rc.d" "$root/home/ana/.ssh" "$root/opt/app"
  printf 'root ALL=(ALL) ALL\n# ana ALL=(ALL) NOPASSWD: ALL\nana ALL=(ALL) NOPASSWD: ALL\n#includedir /etc/sudoers.d\n' >"$root/etc/sudoers"
  printf '%%wheel ALL=(ALL) ALL\n' >"$root/etc/sudoers.d/wheel"
  chmod 440 "$root/etc/sudoers"
  chmod 664 "$root/etc/sudoers.d/wheel"
  chmod 755 "$root/etc/sudoers.d"
  printf '#auth required pam_wheel.so use_uid\nauth include system-auth\n' >"$root/etc/pam.d/su"
  printf '%s\n' 'root:x:0:0::/root:/bin/bash' 'operator:x:11:0::/root:/bin/bash' 'bin:x:1:1::/bin:/bin/false' \
    'ana:x:1000:100::/home/ana:/bin/bash' 'vacio:x:1001:1001::/home/vacio:/bin/bash' >"$root/etc/passwd"
  printf '%s\n' 'root:$6$abc:1::::::' 'operator:$6$def:1::::::' 'bin:*:1::::::' 'ana:$6$ghi:1::::::' 'vacio::1::::::' >"$root/etc/shadow"
  chmod 755 "$root/home/ana" "$root/home/ana/.ssh"
  printf '#!/bin/sh\n# /no/cuenta/comentado\n/opt/app/start.sh --daemon\n' >"$root/etc/rc.d/rc.local"
  printf '#!/bin/sh\n' >"$root/opt/app/start.sh"
  chmod 755 "$root/etc/rc.d" "$root/etc/rc.d/rc.local" "$root/opt/app"
  chmod 777 "$root/opt/app/start.sh"

  out=$(SLACKSEC_SYSROOT=$root SLACKSEC_OWNER_UID=$me privesc_audit)
  assert_contains "privesc: sudoers.d escribible por el grupo => FAIL" "/etc/sudoers.d/wheel" "$out"
  assert_contains "privesc: NOPASSWD => WARN" "[WARN] reglas de sudo sin contrasena" "$out"
  assert_eq "privesc: la regla comentada no cuenta" 1 "$(grep -c 'ana ALL=(ALL) NOPASSWD' <<<"$out")"
  assert_contains "privesc: su sin pam_wheel => WARN" "[WARN] su abierto a cualquier usuario" "$out"
  assert_contains "privesc: cuenta sin contrasena => FAIL" "[FAIL] cuentas SIN contrasena (entran sin autenticarse): vacio" "$out"
  assert_contains "privesc: cuenta de sistema con shell y contrasena => WARN" "shell de login: operator" "$out"
  assert_contains "privesc: home legible por otros => WARN" "pueden leer (chmod 750): ana (755)" "$out"
  assert_contains "privesc: .ssh abierto => FAIL" "(chmod 700): ~ana/.ssh (755)" "$out"
  assert_contains "privesc: rc.local llama a un script escribible por todos => FAIL" "/opt/app/start.sh" "$out"
  assert_contains "privesc: sin pam_faillock => WARN" "[WARN] sin bloqueo tras intentos fallidos" "$out"
  assert_contains "privesc: Defaults de sudo incompletos => WARN" \
    "a sudo le falta en Defaults: use_pty logfile=/var/log/sudo.log secure_path=..." "$out"

  printf 'Defaults !env_reset, timestamp_timeout=-1\n' >>"$root/etc/sudoers.d/wheel"
  out=$(SLACKSEC_SYSROOT=$root SLACKSEC_OWNER_UID=$me privesc_audit)
  assert_contains "privesc: !env_reset => FAIL" "[FAIL] sudo con !env_reset" "$out"
  assert_contains "privesc: contrasena que no caduca => WARN" "sudo recuerda la contrasena -1 minutos" "$out"
  sed -i '/^Defaults/d' "$root/etc/sudoers.d/wheel"
  cp "$PROJECT/configs/sudoers-hardening" "$root/etc/sudoers.d/50-slacksec"

  printf '#auth required pam_faillock.so comentado\nauth required pam_faillock.so preauth\npassword requisite pam_pwquality.so retry=3\n' \
    >"$root/etc/pam.d/system-auth"
  sed -i '/NOPASSWD/d' "$root/etc/sudoers"
  sed -i 's/^#auth required/auth required/' "$root/etc/pam.d/su"
  sed -i '/^vacio/d; s/^operator:[^:]*/operator:!/' "$root/etc/shadow"
  chmod 440 "$root/etc/sudoers.d/wheel"
  chmod 750 "$root/home/ana"
  chmod 700 "$root/home/ana/.ssh"
  chmod 755 "$root/opt/app/start.sh"
  out=$(SLACKSEC_SYSROOT=$root SLACKSEC_OWNER_UID=$me privesc_audit)
  assert_contains "privesc: sudo con contrasena => PASS" "[PASS] sudo siempre pide contrasena" "$out"
  assert_contains "privesc: drop-in de slacksec => Defaults PASS" "[PASS] sudo con use_pty, registro y secure_path" "$out"
  assert_contains "privesc: pam_wheel => PASS" "[PASS] su limitado al grupo wheel" "$out"
  assert_contains "privesc: sin cuentas vacias => PASS" "[PASS] ninguna cuenta sin contrasena" "$out"
  assert_contains "privesc: homes cerrados => PASS" "[PASS] directorios personales y de claves cerrados" "$out"
  assert_contains "privesc: arranque y cron solo de root => PASS" "[PASS] scripts de arranque y cron del sistema" "$out"
  assert_eq "privesc: corregido, sin WARN ni FAIL" 0 "$(grep -cE 'WARN|FAIL' <<<"$out" || true)"

  mkdir -p "$root/usr/bin" "$root/tmp/abierto"
  chmod 755 "$root/usr" "$root/usr/bin"
  chmod 777 "$root/tmp/abierto"
  out=$(SLACKSEC_SYSROOT=$root SLACKSEC_OWNER_UID=$me privesc_path_problems "/usr/bin:.:/tmp/abierto:")
  assert_contains "PATH: entrada relativa" ". (relativa" "$out"
  assert_contains "PATH: directorio escribible por todos" "/tmp/abierto" "$out"
  assert_eq "PATH: /usr/bin de root no se marca" 0 "$(grep -c '/usr/bin' <<<"$out" || true)"
}

test_packages_audit() {
  local root="$WORK/pk" out db
  db="$root/var/lib/pkgtools/packages"
  mkdir -p "$root/etc/slackpkg" "$db"
  printf '# CHECKGPG=on\nCHECKGPG=off\nCHECKMD5="on"   # comentario\n' >"$root/etc/slackpkg/slackpkg.conf"
  printf '# https://comentado/\nhttp://mirror.example/slackware64-current/\n' >"$root/etc/slackpkg/mirrors"
  : >"$db/docker-29.7.2-x86_64-1_SBo"
  : >"$db/docker-cli-29.7.2-x86_64-1_SBo"
  : >"$db/runc-1.4.2-x86_64-1_SBo"
  touch -d '300 days ago' "$db/runc-1.4.2-x86_64-1_SBo"

  out=$(SLACKSEC_SYSROOT=$root packages_audit)
  assert_contains "slackpkg: CHECKGPG=off => FAIL" "[FAIL] slackpkg: CHECKGPG=off" "$out"
  assert_contains "slackpkg: CHECKMD5 con comillas y comentario => PASS" "[PASS] slackpkg: CHECKMD5=on" "$out"
  assert_contains "slackpkg: mirror http => WARN" "[WARN] slackpkg: mirror sin cifrar (http://mirror.example" "$out"
  assert_contains "SBo: lista versiones" "docker 29.7.2 (0d) docker-cli 29.7.2 (0d) runc 1.4.2 (300d)" "$out"
  assert_contains "SBo: paquete viejo => WARN" "mas de 180 dias: runc 1.4.2." "$out"

  printf 'CHECKGPG=on\nCHECKMD5=on\n' >"$root/etc/slackpkg/slackpkg.conf"
  printf 'https://mirror.example/slackware64-current/\n' >"$root/etc/slackpkg/mirrors"
  out=$(SLACKSEC_SYSROOT=$root packages_audit_slackpkg)
  assert_contains "slackpkg: mirror https => PASS" "[PASS] slackpkg: mirror https://" "$out"
  assert_eq "slackpkg: correcto, sin WARN ni FAIL" 0 "$(grep -cE 'WARN|FAIL' <<<"$out" || true)"
}

test_boot_audit() {
  local root="$WORK/bt" out vuln
  vuln="$root/sys/devices/system/cpu/vulnerabilities"
  mkdir -p "$vuln" "$root/proc" "$root/etc" "$root/home/ana/.config"
  printf '/dev/sda1 / ext4 rw 0 0\n' >"$root/proc/mounts"
  printf 'Mitigation: PTI\n' >"$vuln/meltdown"
  printf 'Not affected\n' >"$vuln/l1tf"
  printf 'Vulnerable: Clear CPU buffers attempted, no microcode\n' >"$vuln/mds"
  printf 'processor\t: 0\nmicrocode\t: 0xf4\n' >"$root/proc/cpuinfo"
  printf 'boot=/dev/sda\nimage=/boot/vmlinuz\n  label=Linux\n' >"$root/etc/lilo.conf"
  printf 'ana:x:1000:100::/home/ana:/bin/bash\n' >"$root/etc/passwd"
  printf '[Daemon]\nAutolock=false\n' >"$root/home/ana/.config/kscreenlockerrc"

  out=$(SLACKSEC_SYSROOT=$root SLACKSEC_SYS="$root/sys" SLACKSEC_PROC="$root/proc" SLACKSEC_RUNTIME_GIVEN=1 boot_audit)
  assert_contains "cpu: vulnerable => WARN" "[WARN] CPU: mds: Vulnerable" "$out"
  assert_contains "cpu: mitigadas => PASS" "[PASS] 2 vulnerabilidades de CPU mitigadas" "$out"
  assert_contains "cpu: microcodigo" "microcodigo de CPU cargado: 0xf4" "$out"
  assert_contains "disco sin cifrar => WARN" "[WARN] no se detecta cifrado de disco" "$out"
  assert_contains "lilo sin contrasena => WARN" "[WARN] lilo sin contrasena" "$out"
  assert_contains "pantalla sin bloqueo => WARN" "desactivado en KDE para: ana" "$out"

  mkdir -p "$root/sys/class/block/dm-0/dm"
  printf 'CRYPT-LUKS2-0123-cryptroot\n' >"$root/sys/class/block/dm-0/dm/uuid"
  printf 'cryptroot\n' >"$root/sys/class/block/dm-0/dm/name"
  printf '/dev/mapper/cryptroot / ext4 rw 0 0\n' >"$root/proc/mounts"
  printf 'password=secreta\nrestricted\n' >>"$root/etc/lilo.conf"
  out=$(SLACKSEC_SYSROOT=$root SLACKSEC_SYS="$root/sys" SLACKSEC_PROC="$root/proc" SLACKSEC_RUNTIME_GIVEN=1 boot_audit)
  assert_contains "LUKS => PASS" "[PASS] cifrado de disco en uso" "$out"
  assert_contains "lilo con contrasena => PASS" "[PASS] lilo con contrasena" "$out"
}

test_logging_audit() {
  local root="$WORK/lg" out
  mkdir -p "$root/etc/rc.d" "$root/etc/cron.daily" "$root/etc/security" "$root/var/log" "$root/proc/sys/kernel"
  printf '*.info;authpriv.none -/var/log/messages\n#authpriv.* -/var/log/secure\n' >"$root/etc/syslog.conf"
  : >"$root/var/log/secure"
  chmod 644 "$root/var/log/secure"
  printf '|/usr/libexec/volcador %%p\n' >"$root/proc/sys/kernel/core_pattern"

  out=$(SLACKSEC_SYSROOT=$root SLACKSEC_PROC_SYS="$root/proc/sys" SLACKSEC_RUNTIME_GIVEN=1 logging_audit)
  assert_contains "syslog: authpriv solo excluido o comentado => WARN" "[WARN] /etc/syslog.conf no guarda authpriv" "$out"
  assert_contains "syslog sin arrancar => FAIL" "[FAIL] syslog no arranca con el sistema" "$out"
  assert_contains "logrotate ausente => WARN" "[WARN] logrotate no se ejecuta" "$out"
  assert_contains "log legible por todos => FAIL" "[FAIL] /var/log/secure modo 644" "$out"
  assert_contains "core_pattern con programa => INFO" "programa que corre como root: /usr/libexec/volcador" "$out"

  printf 'authpriv.* -/var/log/secure\n' >>"$root/etc/syslog.conf"
  install -m 0755 /dev/null "$root/etc/rc.d/rc.syslog"
  install -m 0755 /dev/null "$root/etc/cron.daily/logrotate"
  chmod 640 "$root/var/log/secure"
  printf '*  hard  core  0\n' >"$root/etc/security/limits.conf"
  out=$(SLACKSEC_SYSROOT=$root logging_audit)
  assert_contains "syslog authpriv => PASS" "[PASS] syslog guarda authpriv" "$out"
  assert_contains "cores desactivados => PASS" "[PASS] volcados de memoria desactivados" "$out"
  assert_eq "registro: corregido, sin WARN ni FAIL" 0 "$(grep -cE 'WARN|FAIL' <<<"$out" || true)"
}

test_containers_check() {
  local out fake="$WORK/fake-docker"
  out=$(printf '%s\n' \
    '/web|false|bridge||null|null|1000|/srv/www>/usr/share/nginx/html>false |127.0.0.1:8080/80/tcp ' \
    '/db|false|bridge||null|null||vol_db>/var/lib/postgresql>true |0.0.0.0:5432/5432/tcp :::5432/5432/tcp ' \
    '/peligro|true|host|host|["SYS_ADMIN","CHOWN"]|["seccomp=unconfined"]|root|/var/run/docker.sock>/var/run/docker.sock>true /etc>/host/etc>true |' |
    containers_check)
  assert_eq "contenedores: el correcto no genera avisos" 0 "$(grep -c ' web ' <<<"$out" || true)"
  assert_contains "contenedores: privileged => FAIL" "[FAIL] peligro es --privileged" "$out"
  assert_contains "contenedores: socket montado => FAIL" "[FAIL] peligro monta el socket de Docker (/var/run/docker.sock)" "$out"
  assert_contains "contenedores: red del host => WARN" "[WARN] peligro usa --network host" "$out"
  assert_contains "contenedores: pid del host => WARN" "[WARN] peligro usa --pid host" "$out"
  assert_contains "contenedores: capacidad peligrosa => WARN" '[WARN] peligro anade capacidades peligrosas: ["SYS_ADMIN","CHOWN"]' "$out"
  assert_contains "contenedores: seccomp desactivado => WARN" "[WARN] peligro desactiva seccomp" "$out"
  assert_contains "contenedores: monta /etc => WARN" "[WARN] peligro monta /etc del equipo en /host/etc (rw)" "$out"
  assert_contains "contenedores: puerto en 0.0.0.0 => WARN" "[WARN] db publica el puerto 5432/5432/tcp en todas las interfaces" "$out"
  assert_eq "contenedores: IPv4 e IPv6 abiertos cuentan los dos" 2 "$(grep -c 'db publica el puerto' <<<"$out")"
  assert_contains "contenedores: cuantos corren como root (usuario vacio incluido)" "[INFO] 2 de 3 contenedores corren como root" "$out"

  out=$(printf '%s\n' '/web|false|bridge||null|null|1000||127.0.0.1:8080/80/tcp ' | containers_check)
  assert_contains "contenedores: todo correcto => PASS" "[PASS] 1 contenedores en marcha sin privilegios" "$out"

  printf '#!/bin/sh\ncase "$1" in ps) echo abc123 ;; inspect) echo "/x|true|bridge||null|null|1000||" ;; esac\n' >"$fake"
  chmod +x "$fake"
  out=$(SLACKSEC_DOCKER=$fake containers_audit)
  assert_contains "contenedores: pregunta al daemon y revisa la respuesta" "[FAIL] x es --privileged" "$out"
  printf '#!/bin/sh\nexit 1\n' >"$fake"
  out=$(SLACKSEC_DOCKER=$fake containers_audit)
  assert_contains "contenedores: daemon inaccesible => INFO, sin abortar" "no se puede preguntar al daemon" "$out"
}

test_containers_counters_reach_summary() {
  local fake="$WORK/fake-docker2"
  printf '#!/bin/sh\ncase "$1" in ps) echo abc ;; inspect) echo "/x|true|bridge||null|null|1000||" ;; esac\n' >"$fake"
  chmod +x "$fake"
  REPORT_FAIL=0
  SLACKSEC_DOCKER=$fake containers_audit >/dev/null
  assert_eq "contenedores: el FAIL cuenta para el resumen (sin subshell)" 1 "$REPORT_FAIL"
  REPORT_FAIL=0
}

test_install_ssh_client_keeps_original() {
  local root="$WORK/sshc" conf="$WORK/sshc/etc/ssh/ssh_config" orig="$WORK/sshc.orig" out
  mkdir -p "$root/etc/ssh"
  printf '# ssh_config de serie\n#   ForwardAgent no\n\nHost *\n    SendEnv LANG LC_*\n' >"$orig"
  cp "$orig" "$conf"

  "$SLACKSEC" --root "$root" install --apply ssh-client >/dev/null
  assert_keeps_original "install ssh-client" "$orig" "$conf"
  assert_eq "install ssh-client: Include antes del primer Host" 1 \
    "$(awk '/^Include \/etc\/ssh\/ssh_config\.d\// { i = NR } /^Host \*/ { h = NR } END { print (i && i < h) ? 1 : 0 }' "$conf")"
  assert_eq "install ssh-client: drop-in del proyecto" "" \
    "$(cmp "$PROJECT/configs/ssh-client-hardening.conf" "$root/etc/ssh/ssh_config.d/50-hardening.conf" 2>&1)"
  out=$(SLACKSEC_SYSROOT=$root ssh_client_audit "$PROJECT/configs/ssh-client-hardening.conf")
  assert_contains "audit ssh-client: Include al principio" "[PASS] ssh_config carga ssh_config.d/" "$out"
  assert_eq "audit ssh-client: sin WARN tras instalar" 0 "$(grep -c WARN <<<"$out" || true)"
  out=$("$SLACKSEC" --root "$root" install --apply ssh-client)
  assert_contains "install ssh-client: segunda vez no cambia nada" "Nada que cambiar" "$out"
  "$SLACKSEC" --root "$root" restore ssh-client >/dev/null
  assert_eq "restore ssh-client: original byte a byte" 0 "$(cmp -s "$orig" "$conf" && echo 0)"

  if command -v ssh >/dev/null 2>&1; then
    out=$(ssh -G -F "$PROJECT/configs/ssh-client-hardening.conf" ejemplo.invalid 2>&1) || true
    assert_contains "ssh-client: tu ssh acepta el drop-in" "hashknownhosts yes" "$out"
    assert_eq "ssh-client: sin cifrados CBC" 0 "$(grep -E '^ciphers ' <<<"$out" | grep -c cbc || true)"
  fi
}

test_mounts_home_and_proc() {
  local root="$WORK/mh" out
  mkdir -p "$root"
  printf '%s\n' 'tmpfs /tmp tmpfs rw,nosuid,nodev 0 0' 'proc /proc proc rw,relatime 0 0' \
    '/dev/sda3 /home ext4 rw,relatime 0 0' >"$root/mounts"
  out=$(SLACKSEC_PROC="$root" SLACKSEC_RUNTIME_GIVEN=1 system_audit_mounts)
  assert_contains "montajes: /home sin nodev,nosuid => WARN" "[WARN] /home sin nodev,nosuid" "$out"
  assert_contains "montajes: /proc sin hidepid => INFO" "[INFO] /proc sin hidepid" "$out"
  printf '%s\n' 'proc /proc proc rw,hidepid=2,gid=10 0 0' '/dev/sda3 /home ext4 rw,nosuid,nodev 0 0' >"$root/mounts"
  out=$(SLACKSEC_PROC="$root" SLACKSEC_RUNTIME_GIVEN=1 system_audit_mounts)
  assert_contains "montajes: /home correcto => PASS" "[PASS] /home montado con nodev,nosuid" "$out"
  assert_contains "montajes: hidepid => PASS" "[PASS] /proc con hidepid" "$out"
}

test_tls_no_weak_suites() {
  local conf="$WORK/ossl-weak.cnf" out
  assert_contains "gnutls: sin RSA estatico" "tls-disabled-kx = rsa" "$(<"$PROJECT/configs/gnutls-config")"
  assert_contains "mozilla: suites RSA estatico desactivadas" '"TLS_RSA_WITH_AES_128_GCM_SHA256": true' \
    "$(<"$PROJECT/configs/mozilla-policies.json")"
  command -v openssl >/dev/null 2>&1 || return 0
  { cat "$OPENSSL_ORIG"; printf '\n.include %s\n' "$PROJECT/configs/openssl-hardening.cnf"; } >"$conf"
  out=$(OPENSSL_CONF=$conf openssl ciphers -s -v 2>&1)
  assert_eq "openssl: ninguna suite con intercambio RSA estatico" 0 "$(grep -c 'Kx=RSA' <<<"$out" || true)"
  assert_eq "openssl: ninguna suite con HMAC-SHA1" 0 "$(grep -c 'Mac=SHA1' <<<"$out" || true)"
  assert_contains "openssl: siguen las suites AEAD con forward secrecy" "ECDHE-RSA-AES256-GCM-SHA384" "$out"
}

test_secrets_audit() {
  local root="$WORK/sec" out
  mkdir -p "$root/etc/ssh" "$root/home/ana/.ssh" "$root/home/ana/.docker" "$root/home/ana/.aws"
  printf 'ana:x:1000:100::/home/ana:/bin/bash\n' >"$root/etc/passwd"
  : >"$root/home/ana/.netrc"
  : >"$root/home/ana/.aws/credentials"
  : >"$root/home/ana/.ssh/id_ed25519"
  : >"$root/home/ana/.ssh/id_ed25519.pub"
  : >"$root/etc/ssh/ssh_host_ed25519_key"
  : >"$root/etc/ssh/ssh_host_ed25519_key.pub"
  printf '{ "auths": { "registro.example": { "auth": "dXN1YXJpbzpjbGF2ZQ==" } } }\n' >"$root/home/ana/.docker/config.json"
  chmod 644 "$root/home/ana/.netrc" "$root/home/ana/.ssh/id_ed25519" "$root/home/ana/.ssh/id_ed25519.pub" \
    "$root/etc/ssh/ssh_host_ed25519_key" "$root/etc/ssh/ssh_host_ed25519_key.pub"
  chmod 600 "$root/home/ana/.aws/credentials" "$root/home/ana/.docker/config.json"

  out=$(SLACKSEC_SYSROOT=$root secrets_audit)
  assert_contains "secretos: clave privada abierta => FAIL" "(chmod 600): ~ana/.ssh/id_ed25519 (644)" "$out"
  assert_eq "secretos: la clave publica no cuenta" 0 "$(grep -c 'id_ed25519.pub' <<<"$out" || true)"
  assert_contains "secretos: .netrc abierto => WARN" "(chmod 600): ~ana/.netrc (644)" "$out"
  assert_eq "secretos: el fichero bien cerrado no se nombra" 0 "$(grep -c '.aws/credentials' <<<"$out" || true)"
  assert_contains "secretos: docker login en claro => WARN" "en claro (base64) en ~/.docker/config.json de: ana" "$out"
  assert_contains "secretos: clave de sshd abierta => FAIL" "claves privadas de sshd legibles por otros (chmod 600): ssh_host_ed25519_key (644)" "$out"
  assert_eq "secretos: nunca se muestra el contenido" 0 "$(grep -c 'dXN1YXJpbzpjbGF2ZQ' <<<"$out" || true)"

  chmod 600 "$root/home/ana/.netrc" "$root/home/ana/.ssh/id_ed25519" "$root/etc/ssh/ssh_host_ed25519_key"
  printf '{ "auths": { "registro.example": {} }, "credsStore": "pass" }\n' >"$root/home/ana/.docker/config.json"
  out=$(SLACKSEC_SYSROOT=$root secrets_audit)
  assert_contains "secretos: todo cerrado => PASS" "[PASS] 4 ficheros de credenciales y claves privadas solo legibles" "$out"
  assert_contains "secretos: claves de sshd => PASS" "[PASS] 1 claves privadas de sshd con modo 600" "$out"
  assert_eq "secretos: corregido, sin WARN ni FAIL" 0 "$(grep -cE 'WARN|FAIL' <<<"$out" || true)"
}

test_fstab_audit() {
  local root="$WORK/fst" out
  mkdir -p "$root/etc"
  printf '%s\n' '# comentario' '/dev/sda1 / ext4 defaults 1 1' '/dev/sda3 /home ext4 defaults 1 2' \
    'tmpfs /dev/shm tmpfs defaults,nodev,nosuid,noexec 0 0' 'nas:/datos /mnt/nas nfs rw,nodev 0 0' \
    '/dev/sdb1 /mnt/usb vfat noauto,user 0 0' >"$root/etc/fstab"
  out=$(SLACKSEC_SYSROOT=$root fstab_audit)
  assert_contains "fstab: /home sin opciones => WARN" "[WARN] fstab: /home (ext4) sin nodev,nosuid" "$out"
  assert_contains "fstab: /dev/shm correcto => PASS" "[PASS] fstab: /dev/shm con nodev,nosuid,noexec" "$out"
  assert_contains "fstab: NFS sin nosuid => WARN" "[WARN] fstab: /mnt/nas (nfs) sin nosuid" "$out"
  assert_contains "fstab: 'user' ya implica nosuid,nodev" "[PASS] fstab: /mnt/usb con nodev,nosuid" "$out"
  assert_eq "fstab: la raiz no se juzga" 0 "$(grep -c 'fstab: / ' <<<"$out" || true)"
  assert_contains "fstab: /tmp sin linea => propuesta" "Propuesta: tmpfs /tmp tmpfs defaults,nodev,nosuid,mode=1777" "$out"
}

test_kernel_state_and_docker_exposure() {
  local root="$WORK/ks" out
  mkdir -p "$root/sys/kernel/security" "$root/sys/module/module/parameters" "$root/proc/sys/kernel" \
    "$root/etc/docker" "$root/etc/default" "$root/var/run"
  printf '[none] integrity confidentiality\n' >"$root/sys/kernel/security/lockdown"
  printf 'N\n' >"$root/sys/module/module/parameters/sig_enforce"
  printf '12289\n' >"$root/proc/sys/kernel/tainted"
  out=$(SLACKSEC_SYS="$root/sys" SLACKSEC_PROC_SYS="$root/proc/sys" SLACKSEC_RUNTIME_GIVEN=1 boot_audit_kernel_state)
  assert_contains "kernel: lockdown none => INFO" "[INFO] lockdown del kernel desactivado" "$out"
  assert_contains "kernel: modulos sin firmar cargados => WARN" "[WARN] hay modulos del kernel SIN FIRMAR cargados (tainted=12289)" "$out"
  printf 'none [integrity] confidentiality\n' >"$root/sys/kernel/security/lockdown"
  printf 'Y\n' >"$root/sys/module/module/parameters/sig_enforce"
  printf '0\n' >"$root/proc/sys/kernel/tainted"
  out=$(SLACKSEC_SYS="$root/sys" SLACKSEC_PROC_SYS="$root/proc/sys" SLACKSEC_RUNTIME_GIVEN=1 boot_audit_kernel_state)
  assert_contains "kernel: lockdown integrity => PASS" "[PASS] lockdown del kernel: integrity" "$out"
  assert_contains "kernel: sig_enforce => PASS" "[PASS] solo se cargan modulos firmados" "$out"
  assert_contains "kernel: sin taint => PASS" "[PASS] sin modulos externos ni sin firmar" "$out"

  cp "$PROJECT/configs/docker-daemon.json" "$root/etc/docker/daemon.json"
  printf '# DOCKER_OPTS="-H tcp://0.0.0.0:2375"\nDOCKER_OPTS=""\n' >"$root/etc/default/docker"
  : >"$root/var/run/docker.sock"
  chmod 660 "$root/var/run/docker.sock"
  out=$(SLACKSEC_SYSROOT=$root docker_audit_exposure "$root/etc/docker/daemon.json")
  assert_contains "docker: sin TCP (el comentario no cuenta) => PASS" "[PASS] el daemon de Docker no escucha por TCP" "$out"
  assert_contains "docker: socket 660 => PASS" "[PASS] socket de Docker modo 660" "$out"
  printf 'DOCKER_OPTS="-H unix:///var/run/docker.sock -H tcp://0.0.0.0:2375"\n' >"$root/etc/default/docker"
  chmod 666 "$root/var/run/docker.sock"
  out=$(SLACKSEC_SYSROOT=$root docker_audit_exposure "$root/etc/docker/daemon.json")
  assert_contains "docker: TCP sin TLS => FAIL" "[FAIL] el daemon de Docker escucha por TCP SIN TLS (/etc/default/docker)" "$out"
  assert_contains "docker: socket 666 => FAIL" "[FAIL] el socket de Docker (modo 666)" "$out"
}

test_ufw_logging_and_schedule() {
  local root="$WORK/ufl" out
  fake_ufw "$root"
  printf 'ENABLED=yes\nLOGLEVEL=off\n' >"$root/etc/ufw/ufw.conf"
  out=$(SLACKSEC_SYSROOT=$root ufw_audit_enabled)
  assert_contains "ufw: LOGLEVEL=off => WARN" "[WARN] ufw no registra nada" "$out"
  mkdir -p "$root/etc/cron.weekly"
  out=$(SLACKSEC_SYSROOT=$root logging_audit_schedule)
  assert_contains "cron: audit sin programar => INFO" "[INFO] slacksec audit no esta programado" "$out"
  printf '#!/bin/sh\n/opt/slacksec/bin/slacksec audit\n' >"$root/etc/cron.weekly/slacksec"
  chmod 755 "$root/etc/cron.weekly/slacksec"
  out=$(SLACKSEC_SYSROOT=$root logging_audit_schedule)
  assert_contains "cron: audit programado => PASS" "[PASS] slacksec audit esta programado" "$out"
}

test_boot_swap() {
  local root="$WORK/sw" sys out
  sys="$root/sys/class/block"
  mkdir -p "$root/proc" "$sys/sda3" "$sys/dm-0/dm" "$sys/dm-1/dm" "$sys/dm-1/slaves/dm-0" "$sys/zram0"
  printf 'CRYPT-LUKS2-0123-cryptroot\n' >"$sys/dm-0/dm/uuid"
  printf 'cryptroot\n' >"$sys/dm-0/dm/name"
  printf 'LVM-abc\n' >"$sys/dm-1/dm/uuid"
  printf 'vg-swap\n' >"$sys/dm-1/dm/name"
  printf '/dev/mapper/cryptroot / ext4 rw 0 0\n/dev/sda1 /boot ext4 rw 0 0\n' >"$root/proc/mounts"
  {
    printf 'Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n'
    printf '/dev/sda3                               partition\t8388604\t\t0\t\t-2\n'
    printf '/dev/mapper/vg-swap                     partition\t8388604\t\t0\t\t-3\n'
    printf '/swapfile                               file\t\t1048572\t\t0\t\t-4\n'
    printf '/boot/swapfile                          file\t\t1048572\t\t0\t\t-5\n'
    printf '/dev/zram0                              partition\t4194300\t\t0\t\t100\n'
  } >"$root/proc/swaps"

  out=$(SLACKSEC_SYS="$root/sys" SLACKSEC_PROC="$root/proc" SLACKSEC_RUNTIME_GIVEN=1 boot_audit_swap)
  assert_contains "swap: particion y fichero en claro => INFO" "[INFO] swap sin cifrar: /dev/sda3 /boot/swapfile." "$out"
  assert_contains "swap: LVM sobre LUKS, fichero en raiz cifrada y zram => INFO" \
    "[INFO] swap cifrada o en RAM (zram): /dev/mapper/vg-swap /swapfile /dev/zram0" "$out"
  assert_eq "swap: solo INFO, nunca WARN ni FAIL" 0 "$(grep -cE 'WARN|FAIL' <<<"$out" || true)"
  out=$(SLACKSEC_SYSROOT=$root boot_audit_swap)
  assert_eq "swap: con --root no mira la swap del anfitrion" "" "$out"
}

test_time_sync() {
  local root="$WORK/ts" out
  mkdir -p "$root/etc/rc.d" "$root/proc"
  out=$(SLACKSEC_SYSROOT=$root SLACKSEC_PROC="$root/proc" SLACKSEC_RUNTIME_GIVEN=1 services_audit_time)
  assert_contains "hora: sin daemon => WARN" "[WARN] sin sincronizacion horaria" "$out"

  # ntp de Slackware tal cual: solo el reloj local y sin noquery
  printf 'server 127.127.1.0\nfudge 127.127.1.0 stratum 10\n#server pool.ntp.org iburst\nrestrict default nomodify\n' >"$root/etc/ntp.conf"
  install -m 0755 /dev/null "$root/etc/rc.d/rc.ntpd"
  out=$(SLACKSEC_SYSROOT=$root SLACKSEC_PROC="$root/proc" SLACKSEC_RUNTIME_GIVEN=1 services_audit_time)
  assert_contains "ntp: activo => PASS" "[PASS] la hora se sincroniza con ntp (arranca desde rc.ntpd)" "$out"
  assert_contains "ntp: daemon parado => WARN" "[WARN] ntpd (ntp) no esta en marcha ahora: /etc/rc.d/rc.ntpd start" "$out"
  assert_contains "ntp: solo reloj local => WARN" "[WARN] /etc/ntp.conf no tiene servidores de hora" "$out"
  assert_contains "ntp: restrict sin noquery => WARN" "[WARN] /etc/ntp.conf sin 'restrict default ... nomodify noquery'" "$out"
  assert_contains "ntp: parado y sin logs => lo dice" "no hay ninguna linea de ntpd en /var/log/syslog ni en /var/log/messages" "$out"

  # el error de arranque esta en syslog (warn y mas grave), no en messages
  mkdir -p "$root/var/log"
  printf 'Dec  9 10:00:01 slack ntpd[650]: ntpd 4.2.8p18 starting\nDec  9 10:05:00 slack dhcpcd[90]: renew\n' >"$root/var/log/messages"
  printf 'Dec  9 10:00:02 slack ntpd[650]: unable to bind to wildcard address 0.0.0.0\nDec  9 10:00:03 slack ntpd[650]: exiting\nDec  8 09:00:00 slack ntpdate[10]: no server suitable\n' >"$root/var/log/syslog"
  out=$(SLACKSEC_SYSROOT=$root SLACKSEC_PROC="$root/proc" SLACKSEC_RUNTIME_GIVEN=1 services_audit_time)
  assert_contains "ntp: parado => ultimas lineas de syslog y messages, por fecha" \
    "$(printf '%s\n' '         Dec  9 10:00:01 slack ntpd[650]: ntpd 4.2.8p18 starting' \
      '         Dec  9 10:00:02 slack ntpd[650]: unable to bind to wildcard address 0.0.0.0' \
      '         Dec  9 10:00:03 slack ntpd[650]: exiting')" "$out"
  assert_eq "ntp: no mezcla otros programas (ntpdate, dhcpcd)" 0 "$(grep -cE 'ntpdate|dhcpcd' <<<"$out" || true)"
  if ! is_root; then
    chmod 000 "$root/var/log/syslog" "$root/var/log/messages"
    out=$(SLACKSEC_SYSROOT=$root SLACKSEC_PROC="$root/proc" SLACKSEC_RUNTIME_GIVEN=1 services_audit_time)
    assert_contains "ntp: logs sin permiso => SKIP" "[SKIP] sin root no se leen /var/log/syslog" "$out"
    chmod 640 "$root/var/log/syslog" "$root/var/log/messages"
  fi

  printf 'pool pool.ntp.org iburst\nrestrict default limited kod nomodify notrap nopeer noquery\nrestrict -6 default limited kod nomodify notrap nopeer noquery\nrestrict 127.0.0.1\n' >"$root/etc/ntp.conf"
  fake_process "$root" 700 ntpd /usr/sbin/ntpd
  out=$(SLACKSEC_SYSROOT=$root SLACKSEC_PROC="$root/proc" SLACKSEC_RUNTIME_GIVEN=1 services_audit_time)
  assert_eq "ntp: bien configurado, sin WARN ni FAIL" 0 "$(grep -cE 'WARN|FAIL' <<<"$out" || true)"
  assert_contains "ntp: en marcha => sus ultimos mensajes" "[INFO] ultimos mensajes de ntpd en el log:" "$out"
  rm -f "$root/var/log/syslog" "$root/var/log/messages"

  # chrony ademas de ntp: se pisan; chrony sirve la hora y no usa NTS
  printf 'pool pool.ntp.org iburst\nallow 192.168.0.0/16\n' >"$root/etc/chrony.conf"
  install -m 0755 /dev/null "$root/etc/rc.d/rc.chronyd"
  fake_process "$root" 701 chronyd /usr/sbin/chronyd
  out=$(SLACKSEC_SYSROOT=$root SLACKSEC_PROC="$root/proc" SLACKSEC_RUNTIME_GIVEN=1 services_audit_time)
  assert_contains "hora: dos daemons => WARN" "[WARN] varios daemons de hora arrancan con el sistema (chrony ntp)" "$out"
  assert_contains "chrony: allow => WARN" "[WARN] /etc/chrony.conf tiene 'allow' o 'cmdallow'" "$out"
  assert_contains "chrony: sin NTS => INFO" "[INFO] chrony sin NTS" "$out"
  printf 'server time.cloudflare.com iburst nts\n' >"$root/etc/chrony.conf"
  chmod -x "$root/etc/rc.d/rc.ntpd"
  out=$(SLACKSEC_SYSROOT=$root SLACKSEC_PROC="$root/proc" SLACKSEC_RUNTIME_GIVEN=1 services_audit_time)
  assert_eq "chrony: con NTS y solo, sin WARN ni INFO" 0 "$(grep -cE 'WARN|FAIL|INFO' <<<"$out" || true)"

  # OpenNTPD desde rc.local: el ntpd es suyo, no de ntp
  chmod -x "$root/etc/rc.d/rc.chronyd"
  printf 'servers pool.ntp.org\nlisten on *\n' >"$root/etc/ntpd.conf"
  printf '#!/bin/sh\n/usr/sbin/ntpd -s\n' >"$root/etc/rc.d/rc.local"
  chmod 0755 "$root/etc/rc.d/rc.local"
  out=$(SLACKSEC_SYSROOT=$root SLACKSEC_PROC="$root/proc" SLACKSEC_RUNTIME_GIVEN=1 services_audit_time)
  assert_contains "openntpd: desde rc.local => PASS" "[PASS] la hora se sincroniza con OpenNTPD (arranca desde rc.local)" "$out"
  assert_eq "openntpd: rc.local no cuenta tambien para ntp" 0 "$(grep -c 'con ntp ' <<<"$out" || true)"
  assert_contains "openntpd: listen on => WARN" "[WARN] /etc/ntpd.conf tiene 'listen on' fuera de localhost" "$out"
  assert_contains "openntpd: sin constraints => INFO" "[INFO] OpenNTPD sin 'constraints'" "$out"

  # daemon en marcha sin arrancar con el sistema
  : >"$root/etc/rc.d/rc.local"
  out=$(SLACKSEC_SYSROOT=$root SLACKSEC_PROC="$root/proc" SLACKSEC_RUNTIME_GIVEN=1 services_audit_time)
  assert_contains "hora: en marcha sin rc => WARN" "[WARN] chronyd ntpd en marcha, pero ningun rc.* lo arranca" "$out"
}
