#!/bin/bash
# Tests de slacksec: sin root, contra arboles /proc y / falsos en un tmpdir.
set -euo pipefail

TESTS_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
readonly TESTS_DIR
readonly PROJECT="$TESTS_DIR/.."
readonly SLACKSEC="$PROJECT/bin/slacksec"
export NO_COLOR=1

WORK=$(mktemp -d "${TMPDIR:-/tmp}/slacksec-test.XXXXXX")
readonly WORK
trap 'rm -rf -- "$WORK"' EXIT

PASSED=0
FAILED=0

# usage: assert_eq DESCRIPCION ESPERADO OBTENIDO
assert_eq() {
  if [[ "$2" == "$3" ]]; then
    PASSED=$((PASSED + 1))
  else
    FAILED=$((FAILED + 1))
    printf 'FALLO: %s\n  esperado: %q\n  obtenido: %q\n' "$1" "$2" "$3"
  fi
}

# usage: assert_contains DESCRIPCION AGUJA PAJAR
assert_contains() {
  if [[ "$3" == *"$2"* ]]; then
    PASSED=$((PASSED + 1))
  else
    FAILED=$((FAILED + 1))
    printf 'FALLO: %s\n  no contiene: %s\n' "$1" "$2"
  fi
}

# usage: fake_sysctl KEY VALUE -> crea la entrada en el /proc/sys falso
fake_sysctl() {
  local path="$WORK/proc/sys/${1//./\/}"
  mkdir -p "$(dirname "$path")"
  printf '%s\n' "$2" >"$path"
}

# usage: fake_proc_from_conf CONF -> /proc/sys que cumple todo el fichero
fake_proc_from_conf() {
  local key value
  while read -r _ key value; do
    fake_sysctl "$key" "$value"
  done < <(sysctl_parse_conf "$1")
}

# shellcheck source=SCRIPTDIR/../lib/common.sh
source "$PROJECT/lib/common.sh"
# shellcheck source=SCRIPTDIR/../lib/sysctl.sh
source "$PROJECT/lib/sysctl.sh"
# shellcheck source=SCRIPTDIR/../lib/openssl.sh
source "$PROJECT/lib/openssl.sh"
# shellcheck source=SCRIPTDIR/../lib/tls.sh
source "$PROJECT/lib/tls.sh"
# shellcheck source=SCRIPTDIR/../lib/kconfig.sh
source "$PROJECT/lib/kconfig.sh"
# shellcheck source=SCRIPTDIR/../lib/ssh.sh
source "$PROJECT/lib/ssh.sh"
# shellcheck source=SCRIPTDIR/../lib/services.sh
source "$PROJECT/lib/services.sh"
# shellcheck source=SCRIPTDIR/../lib/needrestart.sh
source "$PROJECT/lib/needrestart.sh"
# shellcheck source=SCRIPTDIR/../lib/nfs.sh
source "$PROJECT/lib/nfs.sh"
# shellcheck source=SCRIPTDIR/../lib/avahi.sh
source "$PROJECT/lib/avahi.sh"
# shellcheck source=SCRIPTDIR/../lib/system.sh
source "$PROJECT/lib/system.sh"
# shellcheck source=SCRIPTDIR/../lib/privesc.sh
source "$PROJECT/lib/privesc.sh"
# shellcheck source=SCRIPTDIR/../lib/packages.sh
source "$PROJECT/lib/packages.sh"
# shellcheck source=SCRIPTDIR/../lib/boot.sh
source "$PROJECT/lib/boot.sh"
# shellcheck source=SCRIPTDIR/../lib/logging.sh
source "$PROJECT/lib/logging.sh"
# shellcheck source=SCRIPTDIR/../lib/secrets.sh
source "$PROJECT/lib/secrets.sh"
# shellcheck source=SCRIPTDIR/../lib/fstab.sh
source "$PROJECT/lib/fstab.sh"
# shellcheck source=SCRIPTDIR/../lib/containers.sh
source "$PROJECT/lib/containers.sh"
# shellcheck source=SCRIPTDIR/../lib/docker.sh
source "$PROJECT/lib/docker.sh"
# shellcheck source=SCRIPTDIR/../lib/ufw.sh
source "$PROJECT/lib/ufw.sh"
# shellcheck source=SCRIPTDIR/../lib/browsers.sh
source "$PROJECT/lib/browsers.sh"
# shellcheck source=SCRIPTDIR/../lib/desktop.sh
source "$PROJECT/lib/desktop.sh"
# shellcheck source=SCRIPTDIR/../lib/flatpakpol.sh
source "$PROJECT/lib/flatpakpol.sh"
# shellcheck source=SCRIPTDIR/../lib/editconf.sh
source "$PROJECT/lib/editconf.sh"
# shellcheck source=SCRIPTDIR/../lib/postfix.sh
source "$PROJECT/lib/postfix.sh"
# shellcheck source=SCRIPTDIR/../lib/netmgr.sh
source "$PROJECT/lib/netmgr.sh"
# shellcheck source=SCRIPTDIR/../lib/nmvpn.sh
source "$PROJECT/lib/nmvpn.sh"
# shellcheck source=SCRIPTDIR/../lib/dnsmasq.sh
source "$PROJECT/lib/dnsmasq.sh"
# shellcheck source=SCRIPTDIR/../lib/dnsfixed.sh
source "$PROJECT/lib/dnsfixed.sh"
# shellcheck source=SCRIPTDIR/../lib/dns.sh
source "$PROJECT/lib/dns.sh"
# shellcheck source=SCRIPTDIR/../lib/state.sh
source "$PROJECT/lib/state.sh"
# shellcheck source=SCRIPTDIR/../lib/backup.sh
source "$PROJECT/lib/backup.sh"
# shellcheck source=SCRIPTDIR/../lib/install.sh
source "$PROJECT/lib/install.sh"

# usage: age_last_backup ROOT NEW_ID -> renombra la copia recien creada a un id
# fijo y antiguo (los ids son por segundo: asi dos operaciones seguidas no chocan)
age_last_backup() {
  local dir="$1/var/lib/slacksec/backups" last
  last=$(find "$dir" -mindepth 1 -maxdepth 1 -type d -name '2[0-9]*' ! -name '2000*' | sort | tail -n1)
  mv "$last" "$dir/$2"
}

test_parse_conf() {
  local conf="$WORK/parse.conf" out
  printf '%s\n' '# comentario' '' 'a.b = 1' '-c.d=2 # tras comentario' \
    'e/f/g =  4096	87380   6291456' '; otro comentario' >"$conf"
  out=$(sysctl_parse_conf "$conf")
  assert_eq "parse: claves, opcionales, '/' y espacios" \
    $'0 a.b 1\n1 c.d 2\n0 e.f.g 4096 87380 6291456' "$out"
}

test_project_conf_is_well_formed() {
  local bad
  bad=$(sysctl_parse_conf "$PROJECT/configs/90-local-sysctl.conf" |
    awk '$2 !~ /^[a-z0-9_.-]+$/ || NF < 3')
  assert_eq "90-local-sysctl.conf: todas las lineas son clave = valor" "" "$bad"
}

test_audit_detects_drift() {
  local out
  rm -rf "$WORK/proc"
  fake_proc_from_conf "$PROJECT/configs/90-local-sysctl.conf"
  fake_sysctl kernel.dmesg_restrict 0
  rm -f "$WORK/proc/sys/kernel/oops_limit"
  rm -f "$WORK/proc/sys/kernel/sysrq"
  fake_sysctl net.ipv4.conf.eth0.accept_redirects 1
  fake_sysctl net.ipv4.conf.eth0.send_redirects 0
  fake_sysctl net.ipv4.conf.eth0.secure_redirects 0

  out=$(SLACKSEC_PROC_SYS="$WORK/proc/sys" sysctl_audit "$PROJECT/configs/90-local-sysctl.conf")
  assert_contains "audit: valor distinto => FAIL" "[FAIL] kernel.dmesg_restrict = 0 (esperado 1)" "$out"
  assert_contains "audit: opcional ausente => INFO" "[INFO] kernel.oops_limit no existe" "$out"
  assert_contains "audit: obligatorio ausente => FAIL" "[FAIL] kernel.sysrq no existe" "$out"
  assert_contains "audit: interfaz con redirects => FAIL" "accept_redirects != 0 en: eth0=1" "$out"
  assert_contains "audit: interfaz correcta => PASS" "net.ipv4.conf.<iface>.send_redirects = 0 en todas" "$out"
}

test_sysctl_conf_override_warning() {
  local out
  mkdir -p "$WORK/root/etc"
  printf 'kernel.sysrq = 1\nkernel.dmesg_restrict = 1\n' >"$WORK/root/etc/sysctl.conf"
  out=$(sysctl_audit_overrides "$PROJECT/configs/90-local-sysctl.conf" "$WORK/root/etc/sysctl.conf" "se lee al final")
  assert_contains "overrides: /etc/sysctl.conf pisa clave" "fija kernel.sysrq = 1" "$out"
  assert_eq "overrides: misma clave y valor no avisa" 1 "$(grep -c WARN <<<"$out")"
}

# Originales del sistema del usuario: instalar NUNCA debe quitarles nada
readonly OPENSSL_ORIG="$PROJECT/configs/openssl-original.cnf"
readonly SSHD_ORIG="$PROJECT/configs/sshd-original_config"
readonly UFW_AFTER_ORIG="$PROJECT/configs/ufw-after-original.rules"
readonly UFW_AFTER6_ORIG="$PROJECT/configs/ufw-after6-original.rules"

# usage: assert_keeps_original DESCRIPCION ORIGINAL NUEVO -> ninguna linea borrada
assert_keeps_original() {
  assert_eq "$1: no se borra ni cambia ninguna linea del original" "" \
    "$(diff "$2" "$3" | grep -E '^[<]' || true)"
}

test_openssl_dropin_effective() {
  local main="$WORK/ossl/openssl.cnf" bad="$WORK/ossl/bad.cnf" out rc=0
  mkdir -p "$WORK/ossl"
  cp "$OPENSSL_ORIG" "$main"
  out=$(openssl_audit_effective "$main")
  assert_contains "openssl original: sin politica TLS => FAIL" "[FAIL] sin politica TLS de sistema" "$out"
  assert_contains "openssl original: CMP de demo => INFO, no WARN" "[INFO] secciones CMP de demo" "$out"

  printf '\n.include %s\n' "$PROJECT/configs/openssl-hardening.cnf" >>"$main"
  out=$(openssl_audit_effective "$main")
  assert_contains "openssl + drop-in: carga y valida" "carga y su politica TLS es valida" "$out"
  assert_contains "openssl + drop-in: MinProtocol" "[PASS] MinProtocol = TLSv1.2" "$out"
  assert_contains "openssl + drop-in: SECLEVEL" "[PASS] CipherString = DEFAULT:!kRSA:!SHA1:@SECLEVEL=2" "$out"
  assert_contains "openssl + drop-in: default_bits pisa el 2048 del original" "[PASS] [req] default_bits = 3072" "$out"
  assert_eq "openssl + drop-in: sin FAIL ni WARN" 0 "$(grep -cE 'FAIL|WARN' <<<"$out" || true)"
  assert_eq "openssl + drop-in: TSA sin sha1" "sha256, sha384, sha512" \
    "$(openssl_flatten "$main" | openssl_conf_get tsa_config1 digests)"

  sed 's/^MinProtocol = TLSv1.2/MinProtocol = TLSvXX/' "$PROJECT/configs/openssl-hardening.cnf" >"$bad"
  sed "s|^\.include .*|.include $bad|" "$main" >"$WORK/ossl/main-bad.cnf"
  out=$(openssl_validate "$WORK/ossl/main-bad.cnf") || rc=$?
  assert_eq "openssl: politica TLS erronea => no valida" 1 "$rc"
  assert_contains "openssl: lo detecta ciphers -s (list -providers no)" "la politica TLS no es valida" "$out"
}

test_install_openssl_keeps_original() {
  local root="$WORK/ossl-root" conf="$WORK/ossl-root/etc/ssl/openssl.cnf" out
  mkdir -p "$root/etc/ssl"
  cp "$OPENSSL_ORIG" "$conf"
  chmod 640 "$conf"

  "$SLACKSEC" --root "$root" install --apply openssl sysctl >/dev/null
  assert_keeps_original "install openssl" "$OPENSSL_ORIG" "$conf"
  assert_eq "install openssl: el original queda intacto al principio" 0 \
    "$(head -n "$(wc -l <"$OPENSSL_ORIG")" "$conf" | cmp -s - "$OPENSSL_ORIG" && echo 0)"
  assert_eq "install openssl: solo anade el .include al final" ".include /etc/ssl/openssl.cnf.d/50-hardening.cnf" "$(tail -n1 "$conf")"
  assert_eq "install openssl: conserva el modo del original" 640 "$(stat -c %a "$conf")"
  assert_eq "install openssl: drop-in instalado" 0 \
    "$(cmp -s "$PROJECT/configs/openssl-hardening.cnf" "$root/etc/ssl/openssl.cnf.d/50-hardening.cnf" && echo 0)"

  out=$("$SLACKSEC" --root "$root" audit 2>&1) || true
  assert_contains "audit --root: ve el include" "[PASS] /etc/ssl/openssl.cnf incluye /etc/ssl/openssl.cnf.d/50-hardening.cnf" "$out"
  assert_contains "audit --root: politica efectiva del drop-in" "[PASS] MinProtocol = TLSv1.2" "$out"
  assert_contains "audit --root: default_bits efectivo" "[PASS] [req] default_bits = 3072" "$out"

  out=$("$SLACKSEC" --root "$root" install --apply openssl)
  assert_contains "install openssl: segunda vez no cambia nada" "Nada que cambiar" "$out"

  "$SLACKSEC" --root "$root" restore openssl >/dev/null
  assert_eq "restore openssl: original byte a byte" 0 "$(cmp -s "$OPENSSL_ORIG" "$conf" && echo 0)"
  assert_eq "restore openssl: quita el drop-in" "" "$(find "$root/etc/ssl/openssl.cnf.d" -type f 2>/dev/null)"
  assert_eq "restore openssl: no toca otros componentes" 0 \
    "$(cmp -s "$PROJECT/configs/90-local-sysctl.conf" "$root/etc/sysctl.d/90-local-sysctl.conf" && echo 0)"
}

test_install_openssl_refuses_unsafe() {
  local root="$WORK/ossl-bad" out rc=0
  mkdir -p "$root/etc/ssl"
  cp "$PROJECT/tests/fixtures/openssl-copia-antigua.cnf" "$root/etc/ssl/openssl.cnf"
  out=$("$SLACKSEC" --root "$root" install --apply openssl 2>&1) || rc=$?
  assert_eq "openssl: copia antigua de slacksec => no instala" 1 "$rc"
  assert_contains "openssl: copia antigua => propone restore" "slacksec restore openssl" "$out"
  assert_eq "openssl: copia antigua => nada escrito" "" "$(find "$root" -newer "$root/etc/ssl/openssl.cnf" -type f)"

  rc=0
  sed 's/^openssl_conf = openssl_init/openssl_conf = mi_init/' "$OPENSSL_ORIG" >"$root/etc/ssl/openssl.cnf"
  out=$("$SLACKSEC" --root "$root" install --apply openssl 2>&1) || rc=$?
  assert_eq "openssl: otro nombre de openssl_conf => no instala" 1 "$rc"
  assert_contains "openssl: dice por que" "openssl_conf = mi_init" "$out"

  rc=0
  rm -f "$root/etc/ssl/openssl.cnf"
  ln -s /etc/ssl/openssl.cnf "$root/etc/ssl/openssl.cnf"
  out=$("$SLACKSEC" --root "$root" install --apply openssl 2>&1) || rc=$?
  assert_eq "--root: enlace simbolico absoluto => no instala" 1 "$rc"
  assert_contains "--root: enlace simbolico => lo dice" "enlace simbolico dentro de --root" "$out"
  assert_eq "--root: enlace simbolico => sin copias ni escrituras" "" "$(find "$root" -type f)"
}

test_openssl_dir_in_root() {
  assert_eq "openssl_dir: --root usa /etc/ssl, no el del anfitrion" /etc/ssl "$(SLACKSEC_SYSROOT=/x openssl_dir)"
  assert_eq "openssl_dir: SLACKSEC_OPENSSLDIR manda" /usr/lib/ssl "$(SLACKSEC_SYSROOT=/x SLACKSEC_OPENSSLDIR=/usr/lib/ssl openssl_dir)"
}

test_install_ssh_keeps_original() {
  local root="$WORK/ssh-root" conf="$WORK/ssh-root/etc/ssh/sshd_config" out
  mkdir -p "$root/etc/ssh"
  cp "$SSHD_ORIG" "$conf"
  chmod 644 "$conf"

  "$SLACKSEC" --root "$root" install --apply ssh >/dev/null
  assert_keeps_original "install ssh" "$SSHD_ORIG" "$conf"
  assert_eq "install ssh: anade solo 4 lineas (2 comentario, Include, vacia)" \
    $((4 + $(wc -l <"$SSHD_ORIG"))) "$(wc -l <"$conf")"
  assert_eq "install ssh: Include antes de la primera opcion (Port)" 1 \
    "$(awk '/^Include \/etc\/ssh\/sshd_config\.d\// { i = NR } /^Port 2222/ { p = NR } END { print (i && i < p) ? 1 : 0 }' "$conf")"
  assert_eq "install ssh: conserva el modo del original" 644 "$(stat -c %a "$conf")"
  assert_eq "install ssh: drop-in 0600" 600 "$(stat -c %a "$root/etc/ssh/sshd_config.d/50-hardening.conf")"

  out=$(SLACKSEC_SYSROOT=$root ssh_effective)
  assert_contains "ssh efectivo: gana el drop-in (MaxAuthTries 6 -> 3)" "maxauthtries 3" "$out"
  assert_contains "ssh efectivo: gana el drop-in (prohibit-password -> no)" "permitrootlogin no" "$out"
  assert_contains "ssh efectivo: se mantiene el Port del original" "port 2222" "$out"
  assert_contains "ssh efectivo: se mantiene el ListenAddress" "listenaddress 192.168.10.9" "$out"
  assert_contains "ssh efectivo: se mantiene el Subsystem sftp" "subsystem sftp" "$out"

  out=$(SLACKSEC_SYSROOT=$root ssh_audit "$PROJECT/configs/sshd-hardening.conf")
  assert_contains "audit ssh: Include al principio" "[PASS] sshd_config carga sshd_config.d/ antes" "$out"
  assert_eq "audit ssh: sin WARN tras instalar" 0 "$(grep -c WARN <<<"$out" || true)"

  out=$("$SLACKSEC" --root "$root" install --apply ssh)
  assert_contains "install ssh: segunda vez no cambia nada" "Nada que cambiar" "$out"
  "$SLACKSEC" --root "$root" restore ssh >/dev/null
  assert_eq "restore ssh: original byte a byte" 0 "$(cmp -s "$SSHD_ORIG" "$conf" && echo 0)"
}

test_ssh_include_late_is_fixed() {
  local root="$WORK/ssh-late" conf="$WORK/ssh-late/etc/ssh/sshd_config" out
  mkdir -p "$root/etc/ssh"
  { cat "$SSHD_ORIG"; printf 'Include /etc/ssh/sshd_config.d/*.conf\n'; } >"$conf"
  cp "$conf" "$WORK/ssh-late.orig"
  out=$(SLACKSEC_SYSROOT=$root ssh_audit "$PROJECT/configs/sshd-hardening.conf")
  assert_contains "audit ssh: Include al final no basta => WARN" "no carga sshd_config.d/ al principio" "$out"
  "$SLACKSEC" --root "$root" install --apply ssh >/dev/null
  assert_keeps_original "install ssh (Include tardio)" "$WORK/ssh-late.orig" "$conf"
  assert_eq "install ssh: Include al principio + el tardio intacto" 2 "$(grep -c '^Include /etc/ssh/sshd_config.d/' "$conf")"
}

test_ssh_include_expands_inside_root() {
  local root="$WORK/ssh-inc" out err
  mkdir -p "$root/etc/ssh"
  # /etc/*.conf existe en el anfitrion: antes bash lo expandia ahi y se perdia
  # el fichero que solo esta en la raiz
  printf 'Include /etc/*.conf\nPort 22\n' >"$root/etc/ssh/sshd_config"
  printf 'PermitRootLogin yes\n' >"$root/etc/zz-solo-en-root.conf"
  out=$(SLACKSEC_SYSROOT=$root ssh_config_lines "$root/etc/ssh/sshd_config")
  assert_contains "ssh Include: se resuelve dentro de --root" "PermitRootLogin yes" "$out"

  printf 'Include /etc/ssh/sshd_config\n' >"$root/etc/ssh/sshd_config"
  err=$(SLACKSEC_SYSROOT=$root ssh_config_lines "$root/etc/ssh/sshd_config" 2>&1 >/dev/null)
  assert_contains "ssh Include: un bucle termina con aviso" "demasiados Include anidados" "$err"
}

test_root_audit_skips_runtime() {
  local root="$WORK/rt" out
  mkdir -p "$root/lib/modules/7.3.7-a" "$root/lib/modules/7.3.10-b" "$root/boot"
  cp "$PROJECT/configs/kernel-config" "$root/boot/config-7.3.10-b"
  assert_eq "kernel_release --root: la mas reciente de lib/modules" 7.3.10-b "$(SLACKSEC_SYSROOT=$root kernel_release)"
  out=$("$SLACKSEC" --root "$root" audit 2>&1) || true
  assert_contains "audit --root: sysctl en vivo omitido" "se omite con --root: /proc/sys" "$out"
  assert_contains "audit --root: cmdline omitida" "se omite con --root: la linea de arranque" "$out"
  assert_contains "audit --root: montajes omitidos" "se omite con --root: /proc/mounts" "$out"
  assert_contains "audit --root: kconfig de <root>/boot" "fuente: $root/boot/config-7.3.10-b" "$out"
  assert_eq "audit --root: no mezcla valores del kernel del anfitrion" 0 "$(grep -c 'kernel.dmesg_restrict' <<<"$out" || true)"
  assert_contains "audit --root: puertos omitidos" "se omite con --root: procesos y puertos" "$out"
}

# usage: fake_process ROOT PID COMM EXE INODE... -> /proc/PID con comm, exe y
# un descriptor socket:[INODE] por cada inode
fake_process() {
  local root=$1 pid=$2 comm=$3 exe=$4 fd=3 inode
  shift 4
  mkdir -p "$root/proc/$pid/fd"
  printf '%s\n' "$comm" >"$root/proc/$pid/comm"
  ln -s "$exe" "$root/proc/$pid/exe"
  for inode in "$@"; do
    ln -s "socket:[$inode]" "$root/proc/$pid/fd/$fd"
    fd=$((fd + 1))
  done
  ln -s /dev/null "$root/proc/$pid/fd/0"
}

# usage: fake_socket FILE LOCAL ESTADO UID INODE -> linea de /proc/net/{tcp,udp}[6]
fake_socket() {
  [[ -s "$1" ]] || printf '  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n' >"$1"
  printf '   0: %s 00000000:0000 %s 00000000:00000000 00:00000000 00000000 %5s        0 %s 1 0000000000000000 100 0 0 10 0\n' \
    "$2" "$3" "$4" "$5" >>"$1"
}

test_services_listeners() {
  local root="$WORK/svc" out sockets v6zero v6one
  v6zero=00000000000000000000000000000000 v6one=00000000000000000000000001000000
  mkdir -p "$root/proc/net" "$root/etc/rc.d"
  printf 'root:x:0:0::/root:/bin/bash\navahi:x:214:214::/dev/null:/bin/false\n' >"$root/etc/passwd"
  fake_socket "$root/proc/net/tcp" 00000000:006F 0A 0 100      # 0.0.0.0:111   rpcbind
  fake_socket "$root/proc/net/tcp" 0100007F:0277 0A 0 300      # 127.0.0.1:631 cupsd
  fake_socket "$root/proc/net/tcp" 090AA8C0:0016 01 0 999      # conexion establecida: no
  fake_socket "$root/proc/net/tcp6" "$v6zero:006F" 0A 0 101    # [::]:111      rpcbind
  fake_socket "$root/proc/net/tcp6" "$v6one:1F90" 0A 0 500     # [::1]:8080    sin proceso
  fake_socket "$root/proc/net/tcp6" 000080FE000000000000000001000000:0016 0A 0 600 # [fe80::1]:22
  fake_socket "$root/proc/net/udp" 00000000:14E9 07 214 200    # 0.0.0.0:5353  avahi
  fake_socket "$root/proc/net/udp" 090AA8C0:0044 07 0 400      # 192.168.10.9:68 sin proceso
  fake_process "$root" 812 rpcbind /sbin/rpcbind 100 101
  fake_process "$root" 900 avahi-daemon /usr/sbin/avahi-daemon 200
  fake_process "$root" 1000 cupsd '/usr/sbin/cupsd (deleted)' 300
  fake_process "$root" 1001 cupsd '/usr/sbin/cupsd (deleted)' 300
  fake_process "$root" 1200 sshd /usr/sbin/sshd 600
  install -m 0755 /dev/null "$root/etc/rc.d/rc.rpc"
  install -m 0644 /dev/null "$root/etc/rc.d/rc.avahidaemon"
  install -m 0755 /dev/null "$root/etc/rc.d/rc.avahidnsconfd"

  sockets=$(SLACKSEC_PROC="$root/proc" services_sockets | cut -f1-3 | tr '\t' ' ')
  assert_eq "sockets: IPv4/IPv6 decodificados, por puerto y sin las conexiones" \
    "$(printf '%s\n' 'tcp [fe80::1] 22' 'udp 192.168.10.9 68' 'tcp 0.0.0.0 111' 'tcp [::] 111' \
      'tcp 127.0.0.1 631' 'udp 0.0.0.0 5353' 'tcp [::1] 8080')" "$sockets"

  out=$(SLACKSEC_SYSROOT="$root" SLACKSEC_PROC="$root/proc" SLACKSEC_RUNTIME_GIVEN=1 services_audit)
  assert_contains "puertos: binario, pid y usuario" "0.0.0.0:111                red     root       rpcbind[812] /sbin/rpcbind" "$out"
  assert_contains "puertos: IPv6 con su proceso" "[::]:111                   red     root       rpcbind[812]" "$out"
  assert_contains "puertos: usuario de <root>/etc/passwd" "avahi      avahi-daemon[900] /usr/sbin/avahi-daemon" "$out"
  assert_contains "puertos: pids del mismo socket agrupados" "cupsd[1000,1001]" "$out"
  assert_contains "puertos: alcance local" "127.0.0.1:631              local" "$out"
  assert_contains "puertos: sin proceso visible" "[::1]:8080                 local   root       ? (proceso no visible" "$out"
  assert_contains "puertos: recuento" "puertos a la escucha: 7 (5 accesibles desde la red" "$out"
  assert_contains "puertos: binario sustituido => WARN" "cupsd[1000] /usr/sbin/cupsd (deleted)" "$out"
  assert_contains "rc activo: daemon y sus puertos" "rpcbind[812] /sbin/rpcbind -> tcp 0.0.0.0:111, tcp [::]:111" "$out"
  assert_contains "rc desactivado con el daemon vivo => WARN" "rc.avahidaemon desactivado pero su daemon sigue en marcha" "$out"
  assert_contains "rc desactivado: muestra el daemon" "avahi-daemon[900] /usr/sbin/avahi-daemon -> udp 0.0.0.0:5353" "$out"
  assert_contains "rc activo sin daemon" "no esta en marcha ahora (avahi-dnsconfd)" "$out"
  assert_eq "conexion establecida no aparece" 0 "$(grep -c '192.168.10.9:22' <<<"$out" || true)"
}

test_slackpkg_age_message() {
  local root="$WORK/spkg" out
  mkdir -p "$root/var/lib/slackpkg"
  printf 'Mon Nov  3 20:15:32 UTC 2026\na/foo.txz: Rebuilt.\n' >"$root/var/lib/slackpkg/ChangeLog.txt"
  touch -d '30 days ago' "$root/var/lib/slackpkg/ChangeLog.txt"
  out=$(SLACKSEC_SYSROOT=$root packages_audit_changelog)
  assert_contains "slackpkg: muestra la ultima entrada" "ultima entrada del ChangeLog local: Mon Nov  3" "$out"
  assert_contains "slackpkg: no afirma que no se haya actualizado" "si 'update' dice 'No changes in ChangeLog.txt', estas al dia" "$out"
}

test_install_dry_run_writes_nothing() {
  local root="$WORK/dry"
  mkdir -p "$root"
  "$SLACKSEC" --root "$root" install sysctl modprobe >/dev/null
  assert_eq "install sin --apply no escribe" "" "$(find "$root" -type f)"
}

test_install_apply_and_rollback() {
  local root="$WORK/live" id out
  mkdir -p "$root/etc/modprobe.d"
  printf 'original\n' >"$root/etc/modprobe.d/hardening.conf"

  "$SLACKSEC" --root "$root" install --apply sysctl modprobe >/dev/null
  assert_eq "install: sysctl instalado" 0 "$(cmp -s "$PROJECT/configs/90-local-sysctl.conf" "$root/etc/sysctl.d/90-local-sysctl.conf" && echo 0)"
  assert_eq "install: rc.sysctl-ifaces ejecutable" 755 "$(stat -c %a "$root/etc/rc.d/rc.sysctl-ifaces")"

  id=$(basename "$(find "$root/var/lib/slacksec/backups" -mindepth 1 -maxdepth 1 -type d)")
  out=$("$SLACKSEC" --root "$root" list-backups)
  assert_contains "list-backups: muestra el id" "$id" "$out"
  assert_contains "list-backups: fichero previo como SAVED" "SAVED /etc/modprobe.d/hardening.conf" "$out"

  "$SLACKSEC" --root "$root" rollback "$id" >/dev/null
  assert_eq "rollback: restaura el original" original "$(<"$root/etc/modprobe.d/hardening.conf")"
  assert_eq "rollback: borra lo que no existia" "" "$(find "$root/etc/sysctl.d" "$root/etc/rc.d" -type f 2>/dev/null)"
}

test_sysctl_docker_profile() {
  local conf="$PROJECT/configs/90-local-sysctl.conf" out
  out=$(sysctl_parse_conf "$conf")
  assert_contains "docker: ip_forward = 1" "0 net.ipv4.ip_forward 1" "$out"
  assert_contains "docker: bridge-nf opcional" "1 net.bridge.bridge-nf-call-iptables 1" "$out"
  assert_contains "docker: max_map_count" "0 vm.max_map_count 262144" "$out"
  assert_contains "workstation: userns no a 0" "0 user.max_user_namespaces 10000" "$out"
  # ip_forward reinicia all.accept_redirects: debe cargarse antes
  assert_eq "docker: ip_forward antes que accept_redirects" 1 \
    "$(awk '$2 == "net.ipv4.ip_forward" { f = NR } $2 == "net.ipv4.conf.all.accept_redirects" { r = NR } END { print (f && f < r) ? 1 : 0 }' <<<"$out")"
}

test_no_own_firewall_rules() {
  local rc=0
  assert_eq "configs: sin reglas de firewall propias (se usa ufw)" "" \
    "$(find "$PROJECT/configs" -name 'nftables*' -o -name 'rc.firewall')"
  "$SLACKSEC" --root "$WORK" install firewall >/dev/null 2>&1 || rc=$?
  assert_eq "install: ya no existe el componente firewall" 1 "$rc"
}

# usage: fake_ufw ROOT -> instalacion de ufw de SBo con los valores de serie
fake_ufw() {
  mkdir -p "$1/etc/ufw" "$1/etc/default" "$1/etc/rc.d"
  printf 'ENABLED=no\nLOGLEVEL=low\n' >"$1/etc/ufw/ufw.conf"
  printf '%s\n' 'IPV6=yes' 'DEFAULT_INPUT_POLICY="DROP"' 'DEFAULT_OUTPUT_POLICY="ACCEPT"' \
    'DEFAULT_FORWARD_POLICY="ACCEPT"' 'IPT_SYSCTL=/etc/ufw/sysctl.conf' >"$1/etc/default/ufw"
  printf '%s\n' 'net/ipv4/conf/all/rp_filter=2' 'net/ipv4/conf/all/log_martians=0' \
    'net/ipv4/tcp_syncookies=0' 'net/ipv4/conf/all/accept_redirects=0' >"$1/etc/ufw/sysctl.conf"
  printf '#!/bin/sh\n' >"$1/etc/rc.d/rc.ufw"
  chmod 755 "$1/etc/rc.d/rc.ufw"
}

test_ufw_audit() {
  local root="$WORK/ufw" out conf="$PROJECT/configs/90-local-sysctl.conf"
  out=$(SLACKSEC_SYSROOT="$WORK/empty-ufw" ufw_audit "$conf")
  assert_contains "ufw: no instalado => FAIL" "[FAIL] ufw no instalado" "$out"

  fake_ufw "$root"
  out=$(SLACKSEC_SYSROOT="$root" ufw_audit "$conf")
  assert_contains "ufw: deshabilitado => FAIL" "[FAIL] ufw deshabilitado" "$out"
  assert_contains "ufw: sin arranque => FAIL" "[FAIL] ufw no arranca con el sistema" "$out"
  assert_contains "ufw: forward ACCEPT => FAIL" "[FAIL] DEFAULT_FORWARD_POLICY=ACCEPT" "$out"
  assert_contains "ufw: entrada DROP => PASS" "[PASS] politica de entrada DROP" "$out"
  assert_contains "ufw: sysctl pisa syncookies" "/etc/ufw/sysctl.conf fija net.ipv4.tcp_syncookies = 0" "$out"
  assert_contains "ufw: sysctl pisa log_martians" "fija net.ipv4.conf.all.log_martians = 0" "$out"
  assert_eq "ufw: valores iguales no avisan" 0 "$(grep -c 'rp_filter\|accept_redirects' <<<"$out" || true)"

  sed -i 's/ENABLED=no/ENABLED=yes/' "$root/etc/ufw/ufw.conf"
  sed -i 's/FORWARD_POLICY="ACCEPT"/FORWARD_POLICY="DROP"/; s|^IPT_SYSCTL=.*|IPT_SYSCTL=|' "$root/etc/default/ufw"
  ln -s /etc/rc.d/rc.ufw "$root/etc/rc.d/rc.firewall"
  out=$(SLACKSEC_SYSROOT="$root" ufw_audit "$conf")
  assert_eq "ufw: bien configurado => sin FAIL ni WARN" 0 "$(grep -cE 'FAIL|WARN' <<<"$out" || true)"
  assert_contains "ufw: arranque via rc.firewall" "rc.firewall -> rc.ufw" "$out"
}

test_modprobe_keeps_docker_modules() {
  local mod hits=''
  for mod in overlay br_netfilter bridge veth nf_nat vxlan ip_vs; do
    if grep -qE "^install[[:space:]]+${mod}[[:space:]]" "$PROJECT/configs/modprobe-hardening.conf"; then hits+="$mod "; fi
  done
  assert_eq "modprobe: no bloquea modulos de Docker" "" "$hits"
}

test_docker_json_get() {
  local f="$WORK/daemon.json"
  printf '{\n  "ip" : "127.0.0.1",\n  "icc": false,\n  "log-opts": { "max-size": "10m" }\n}\n' >"$f"
  assert_eq "json: cadena" 127.0.0.1 "$(docker_json_get "$f" ip)"
  assert_eq "json: booleano" false "$(docker_json_get "$f" icc)"
  assert_eq "json: clave anidada" 10m "$(docker_json_get "$f" max-size)"
  assert_eq "json: ausente" "" "$(docker_json_get "$f" userns-remap)"
}

test_docker_audit() {
  local root="$WORK/dk" out
  mkdir -p "$root/etc/rc.d" "$root/proc"
  : >"$root/proc/mounts"
  : >"$root/etc/rc.d/rc.docker"
  printf 'docker:x:281:ana,luis\n' >"$root/etc/group"
  fake_ufw "$root"
  printf '*filter\nCOMMIT\n' >"$root/etc/ufw/after.rules"

  out=$(SLACKSEC_SYSROOT="$root" SLACKSEC_PROC="$root/proc" docker_audit "$PROJECT/configs")
  assert_contains "docker: sin daemon.json => FAIL" "[FAIL] sin /etc/docker/daemon.json" "$out"
  assert_contains "docker: grupo docker => WARN" "grupo docker: ana, luis" "$out"
  assert_contains "docker: sin ufw-docker => FAIL" "[FAIL] /etc/ufw/after.rules sin el bloque de ufw-docker" "$out"
  assert_contains "docker: after6 sin bloque y sin IPv6 => INFO" "[INFO] /etc/ufw/after6.rules sin el bloque" "$out"

  mkdir -p "$root/etc/docker"
  cp "$PROJECT/configs/docker-daemon.json" "$root/etc/docker/daemon.json"
  printf '# BEGIN UFW AND DOCKER\n*filter\nCOMMIT\n# END UFW AND DOCKER\n' >>"$root/etc/ufw/after.rules"
  out=$(SLACKSEC_SYSROOT="$root" SLACKSEC_PROC="$root/proc" docker_audit "$PROJECT/configs")
  assert_contains "docker: ip localhost => PASS" '[PASS] "ip": "127.0.0.1"' "$out"
  assert_contains "docker: icc => PASS" '[PASS] "icc": false' "$out"
  assert_contains "docker: logs rotados => PASS" "max-size 10m" "$out"
  assert_contains "docker: bloque distinto del de serie => WARN" "[WARN] /etc/ufw/after.rules: el bloque de ufw-docker difiere" "$out"

  sed -i '/^# BEGIN UFW AND DOCKER/,$d' "$root/etc/ufw/after.rules"
  cat "$PROJECT/configs/ufw-docker-after.rules" >>"$root/etc/ufw/after.rules"
  out=$(SLACKSEC_SYSROOT="$root" SLACKSEC_PROC="$root/proc" docker_audit "$PROJECT/configs")
  assert_contains "docker: ufw-docker de serie => PASS" "[PASS] /etc/ufw/after.rules con el bloque de ufw-docker" "$out"
  assert_contains "docker: la regla docker0 de ufw-docker anula icc => INFO" "[INFO] \"icc\": false no tiene efecto" "$out"
}

test_tls_stacks() {
  local root="$WORK/tls" out gconf="$WORK/tls/etc/gnutls/config" pol="$WORK/tls/etc/firefox/policies/policies.json"
  mkdir -p "$root/usr/lib64/firefox" "$root/usr/lib64/thunderbird" "$root/opt/google/chrome"
  : >"$root/usr/lib64/libgnutls.so.30"
  install -m 0755 /dev/null "$root/usr/lib64/firefox/firefox"
  install -m 0755 /dev/null "$root/usr/lib64/thunderbird/thunderbird"
  install -m 0755 /dev/null "$root/opt/google/chrome/chrome"

  out=$(SLACKSEC_SYSROOT=$root tls_audit)
  assert_contains "tls: GnuTLS sin config => WARN" "[WARN] GnuTLS sin /etc/gnutls/config" "$out"
  assert_contains "tls: Firefox sin politica => WARN" "[WARN] firefox (/usr/lib64/firefox) sin /etc/firefox/policies/policies.json" "$out"
  assert_contains "tls: Thunderbird sin politica => WARN" "[WARN] thunderbird (/usr/lib64/thunderbird) sin" "$out"
  assert_contains "tls: Chrome => INFO BoringSSL" "[INFO] BoringSSL (/opt/google/chrome/chrome)" "$out"

  "$SLACKSEC" --root "$root" install --apply gnutls mozilla >/dev/null
  assert_eq "install gnutls: el fichero del proyecto" "" "$(cmp "$PROJECT/configs/gnutls-config" "$gconf" 2>&1)"
  assert_eq "install mozilla: politica de Thunderbird" "" \
    "$(cmp "$PROJECT/configs/mozilla-policies.json" "$root/etc/thunderbird/policies/policies.json" 2>&1)"
  out=$(SLACKSEC_SYSROOT=$root tls_audit)
  assert_contains "tls: GnuTLS configurado => PASS" "[PASS] GnuTLS: TLS >= 1.2, sin firmas SHA-1, perfil minimo medium" "$out"
  assert_contains "tls: Firefox configurado => PASS" "[PASS] firefox: TLS >= 1.2 bloqueado" "$out"
  assert_contains "tls: Thunderbird configurado => PASS" "[PASS] thunderbird: TLS >= 1.2 bloqueado" "$out"
  assert_eq "tls: sin WARN tras instalar" 0 "$(grep -c WARN <<<"$out" || true)"

  printf '[Overrides]\n disabled-version = TLS1.0\n# disabled-version = tls1.1\nmin-verification-profile = legacy\n' >"$gconf"
  out=$(SLACKSEC_SYSROOT=$root tls_audit)
  assert_contains "tls: GnuTLS parcial => WARN con lo que falta" \
    "falta en [overrides]: disabled-version=tls1.1 insecure-hash=sha1 min-verification-profile=medium" "$out"
  out=$("$SLACKSEC" --root "$root" install --apply gnutls)
  assert_contains "install gnutls: no pisa un config existente" "ya existe y no se sobrescribe" "$out"

  printf '{"policies":{"Preferences":{"security.tls.version.enable-deprecated":{"Status":"locked","Value":false}},"SSLVersionMin":"tls1"}}\n' >"$pol"
  out=$(SLACKSEC_SYSROOT=$root tls_audit)
  assert_contains "tls: SSLVersionMin=tls1 => WARN" "policies.json no iguala a OpenSSL; falta: SSLVersionMin=tls1.2" "$out"
  sed -i 's/"tls1"/"tls1.3"/' "$pol"
  out=$(SLACKSEC_SYSROOT=$root tls_audit)
  assert_contains "tls: claves en otro orden y tls1.3 => PASS" "[PASS] firefox: TLS >= 1.2 bloqueado" "$out"

  "$SLACKSEC" --root "$root" restore gnutls mozilla >/dev/null
  assert_eq "restore gnutls/mozilla: borra lo que no existia" "0 0" \
    "$([[ -e "$gconf" ]] && echo 1 || echo 0) $([[ -e "$pol" ]] && echo 1 || echo 0)"
}

test_mozilla_policy_is_valid_json() {
  local f="$PROJECT/configs/mozilla-policies.json"
  if command -v jq >/dev/null 2>&1; then
    assert_eq "mozilla-policies.json: JSON valido (jq)" 0 "$(jq empty "$f" >/dev/null 2>&1; echo $?)"
  elif command -v node >/dev/null 2>&1; then
    assert_eq "mozilla-policies.json: JSON valido (node)" 0 \
      "$(node -e 'JSON.parse(require("fs").readFileSync(process.argv[1], "utf8"))' "$f" >/dev/null 2>&1; echo $?)"
  fi
}

test_install_ufw_docker_keeps_original() {
  local root="$WORK/ufwd" rules="$WORK/ufwd/etc/ufw/after.rules" rules6="$WORK/ufwd/etc/ufw/after6.rules" out
  fake_ufw "$root"
  cp "$UFW_AFTER_ORIG" "$rules"
  cp "$UFW_AFTER6_ORIG" "$rules6"
  chmod 640 "$rules" "$rules6"

  "$SLACKSEC" --root "$root" install --apply ufw-docker >/dev/null
  assert_keeps_original "install ufw-docker (after.rules)" "$UFW_AFTER_ORIG" "$rules"
  assert_keeps_original "install ufw-docker (after6.rules)" "$UFW_AFTER6_ORIG" "$rules6"
  assert_eq "install ufw-docker: original + bloque de serie, como ufw-docker install" "" \
    "$(cat "$UFW_AFTER_ORIG" "$PROJECT/configs/ufw-docker-after.rules" | cmp - "$rules" 2>&1)"
  assert_eq "install ufw-docker: after6 con el bloque IPv6" "" \
    "$(cat "$UFW_AFTER6_ORIG" "$PROJECT/configs/ufw-docker-after6.rules" | cmp - "$rules6" 2>&1)"
  assert_eq "install ufw-docker: conserva el modo 0640 de ufw" "640 640" "$(stat -c %a "$rules" "$rules6" | xargs)"

  out=$("$SLACKSEC" --root "$root" install --apply ufw-docker)
  assert_contains "install ufw-docker: segunda vez no cambia nada" "Nada que cambiar" "$out"

  sed -i 's/192.168.0.0\/16/192.168.207.0\/24/' "$rules"
  "$SLACKSEC" --root "$root" install --apply ufw-docker >/dev/null
  assert_eq "install ufw-docker: sustituye un bloque anterior (no lo duplica)" 1 "$(grep -c '^# BEGIN UFW AND DOCKER' "$rules")"
  assert_eq "install ufw-docker: el bloque vuelve a ser el de serie" 0 "$(grep -c 192.168.207 "$rules" || true)"

  "$SLACKSEC" --root "$root" restore ufw-docker >/dev/null
  assert_eq "restore ufw-docker: after.rules original byte a byte" 0 "$(cmp -s "$UFW_AFTER_ORIG" "$rules" && echo 0)"
  assert_eq "restore ufw-docker: after6.rules original byte a byte" 0 "$(cmp -s "$UFW_AFTER6_ORIG" "$rules6" && echo 0)"
}

test_mounts_workstation_profile() {
  local out
  mkdir -p "$WORK/mnt"
  printf '%s\n' 'tmpfs /tmp tmpfs rw,nosuid,nodev 0 0' 'tmpfs /dev/shm tmpfs rw,nosuid,nodev 0 0' >"$WORK/mnt/mounts"
  out=$(SLACKSEC_PROC="$WORK/mnt" system_audit_mounts)
  assert_contains "mounts: /tmp sin noexec es valido" "[PASS] /tmp montado con nodev,nosuid" "$out"
  assert_contains "mounts: /dev/shm exige noexec" "[WARN] /dev/shm sin noexec" "$out"
}

test_install_docker_keeps_existing_daemon_json() {
  local root="$WORK/keep"
  mkdir -p "$root/etc/docker"
  printf '{ "data-root": "/srv/docker" }\n' >"$root/etc/docker/daemon.json"
  "$SLACKSEC" --root "$root" install --apply docker >/dev/null
  assert_contains "install docker: no pisa daemon.json existente" "/srv/docker" "$(<"$root/etc/docker/daemon.json")"

  root="$WORK/fresh"
  mkdir -p "$root/etc/rc.d"
  : >"$root/etc/rc.d/rc.docker"
  "$SLACKSEC" --root "$root" install --apply docker >/dev/null
  assert_eq "install docker: instala si no existe" 0 \
    "$(cmp -s "$PROJECT/configs/docker-daemon.json" "$root/etc/docker/daemon.json" && echo 0)"
}

# usage: merge_fragment BASE FRAGMENT OUT -> como merge_config.sh, sin dependencias
merge_fragment() {
  awk '
    function key(line) {
      if (match(line, /^CONFIG_[A-Za-z0-9_]+=/)) return substr(line, 1, RLENGTH - 1)
      if (match(line, /^# CONFIG_[A-Za-z0-9_]+ is not set$/)) return $2
      return ""
    }
    FNR == NR { k = key($0); if (k != "") { want[k] = $0; order[++n] = k }; next }
    { k = key($0); if (k in want) { print want[k]; done[k] = 1 } else print }
    END { for (i = 1; i <= n; i++) if (!(order[i] in done)) print want[order[i]] }
  ' "$2" "$1" >"$3"
}

test_kconfig_load_parses() {
  local f="$WORK/k.config"
  printf '%s\n' 'CONFIG_A=y' '# CONFIG_B is not set' 'CONFIG_LSM="x,y"' '# comentario' 'CONFIG_N=98304' >"$f"
  kconfig_load "$f"
  assert_eq "kconfig: =y" y "$(kconfig_get A)"
  assert_eq "kconfig: is not set => n" n "$(kconfig_get B)"
  assert_eq "kconfig: ausente => n" n "$(kconfig_get NOEXISTE)"
  assert_eq "kconfig: cadena con comillas" '"x,y"' "$(kconfig_get LSM)"
  gzip -c "$f" >"$f.gz"
  KCONFIG=()
  kconfig_load "$f.gz"
  assert_eq "kconfig: lee config.gz" 98304 "$(kconfig_get N)"
  KCONFIG=()
}

test_kconfig_user_kernel() {
  local out cfg="$WORK/noyama.config"
  out=$("$SLACKSEC" kconfig "$PROJECT/configs/kernel-config") || true
  assert_eq "kconfig usuario: Docker/ufw completos" 0 "$(grep -c 'no esta activado' <<<"$out" || true)"
  assert_eq "kconfig usuario: sin FAIL" 0 "$(grep -c '\[FAIL\]' <<<"$out" || true)"

  # Regresion simulada: sin Yama y con LSM listados pero no compilados (7.3.7)
  sed -e 's/^CONFIG_SECURITY_YAMA=y$/# CONFIG_SECURITY_YAMA is not set/' \
    -e 's/^CONFIG_LSM=.*/CONFIG_LSM="lockdown,yama,loadpin,landlock"/' \
    "$PROJECT/configs/kernel-config" >"$cfg"
  out=$("$SLACKSEC" kconfig "$cfg") || true
  assert_contains "kconfig: falta YAMA => FAIL" "[FAIL] kernel.yama.ptrace_scope no tiene efecto: falta CONFIG_SECURITY_YAMA" "$out"
  assert_contains "kconfig: LSM fantasma" "no protegen): yama loadpin" "$out"
}

test_kconfig_false_positives() {
  local cfg="$WORK/fp.config" out
  printf '%s\n' 'CONFIG_LSM="yama,landlock,lockdown"' '# CONFIG_X86_VSYSCALL_EMULATION is not set' \
    'CONFIG_LEGACY_VSYSCALL_XONLY=y' '# CONFIG_INTEL_IOMMU is not set' '# CONFIG_CPU_SUP_INTEL is not set' \
    '# CONFIG_X86_KERNEL_IBT is not set' '# CONFIG_SCHED_STACK_END_CHECK is not set' >"$cfg"
  printf '%s\n' 'CONFIG_LSM="landlock,lockdown,yama"' 'CONFIG_LEGACY_VSYSCALL_NONE=y' \
    '# CONFIG_LEGACY_VSYSCALL_XONLY is not set' 'CONFIG_INTEL_IOMMU_DEFAULT_ON=y' \
    'CONFIG_X86_KERNEL_IBT=y' 'CONFIG_SCHED_STACK_END_CHECK=y' 'CONFIG_NOEXISTE_AUN=y' >"$WORK/fp.fragment"
  kconfig_load "$cfg"
  out=$(kconfig_audit_fragment "$WORK/fp.fragment" exact test)
  assert_eq "kconfig: solo avisa de lo que de verdad falta" "[WARN] CONFIG_SCHED_STACK_END_CHECK = n (recomendado y)" \
    "$(grep -F '[WARN]' <<<"$out" | sed 's/^ *//')"
  assert_contains "kconfig: LSM en otro orden => correcto" "[PASS] 1 opciones correctas" "$out"
  assert_contains "kconfig: sin emulacion vsyscall cubre NONE" "LEGACY_VSYSCALL_NONE no aplica" "$out"
  assert_contains "kconfig: IBT no aplica en AMD" "X86_KERNEL_IBT no aplica" "$out"
  assert_contains "kconfig: opcion ausente => INFO" "NOEXISTE_AUN no aparece en esta config" "$out"

  mkdir -p "$WORK/fpcl"
  printf 'ro\n' >"$WORK/fpcl/cmdline"
  out=$(SLACKSEC_PROC="$WORK/fpcl" system_audit_cmdline)
  assert_contains "cmdline: vsyscall=none cubierto sin emulacion" "[PASS] vsyscall=none (cubierto por CONFIG_X86_VSYSCALL_EMULATION=n" "$out"
  KCONFIG=()
}

test_kconfig_hardened_is_clean() {
  local merged="$WORK/merged.config" out
  merge_fragment "$PROJECT/configs/kernel-config" "$PROJECT/configs/kernel-hardening.config" "$merged"
  out=$("$SLACKSEC" kconfig "$merged") || true
  assert_eq "kconfig endurecido: sin WARN ni FAIL" "" "$(grep -E '\[(WARN|FAIL)\]' <<<"$out" || true)"
  assert_contains "kconfig endurecido: TIOCSTI fuera => sysctl sobra" "dev.tty.legacy_tiocsti ya vale lo mismo de serie" "$out"
}

test_kconfig_missing_docker_option() {
  local cfg="$WORK/nodocker.config" out
  sed 's/^CONFIG_OVERLAY_FS=m$/# CONFIG_OVERLAY_FS is not set/' "$PROJECT/configs/kernel-config" >"$cfg"
  out=$("$SLACKSEC" kconfig "$cfg") || true
  assert_contains "kconfig: sin overlay => FAIL" "[FAIL] CONFIG_OVERLAY_FS no esta activado" "$out"
}

test_kconfig_sysctl_values() {
  local cfg="$WORK/mmap.config" out
  printf '%s\n' 'CONFIG_DEFAULT_MMAP_MIN_ADDR=131072' 'CONFIG_ARCH_MMAP_RND_BITS_MAX=28' 'CONFIG_SECURITY_YAMA=y' >"$cfg"
  kconfig_load "$cfg"
  out=$(kconfig_audit_sysctl "$PROJECT/configs/90-local-sysctl.conf")
  assert_contains "kconfig: mmap_min_addr baja el del kernel" "vm.mmap_min_addr = 65536 BAJA" "$out"
  assert_contains "kconfig: mmap_rnd_bits fuera de rango" "vm.mmap_rnd_bits = 32 supera el maximo" "$out"
  KCONFIG=()
}

test_cmdline_uses_kconfig_defaults() {
  local out
  mkdir -p "$WORK/cl"
  printf 'BOOT_IMAGE=/vmlinuz ro\n' >"$WORK/cl/cmdline"
  printf 'vendor_id\t: GenuineIntel\n' >"$WORK/cl/cpuinfo"
  KCONFIG=()
  out=$(SLACKSEC_PROC="$WORK/cl" system_audit_cmdline)
  assert_contains "cmdline: sin kconfig no da PASS falso" "[WARN] falta slab_nomerge" "$out"
  assert_contains "cmdline: intel_iommu en Intel" "falta intel_iommu=on" "$out"

  printf '%s\n' 'CONFIG_INIT_ON_ALLOC_DEFAULT_ON=y' '# CONFIG_SLAB_MERGE_DEFAULT is not set' >"$WORK/cl/k"
  kconfig_load "$WORK/cl/k"
  out=$(SLACKSEC_PROC="$WORK/cl" system_audit_cmdline)
  assert_contains "cmdline: de serie en el kernel" "[PASS] init_on_alloc=1 (de serie en el kernel" "$out"
  assert_contains "cmdline: slab_nomerge de serie" "[PASS] slab_nomerge (de serie" "$out"
  KCONFIG=()
}

test_blocklist_vs_kernel_modules() {
  local root="$WORK/mods" out
  mkdir -p "$root/lib/modules/7.3.7-test"
  printf '%s\n' 'kernel/net/sctp/sctp.ko.zst: kernel/lib/libcrc32c.ko.zst' \
    'kernel/drivers/firewire/firewire-core.ko.zst:' >"$root/lib/modules/7.3.7-test/modules.dep"
  printf 'kernel/fs/cramfs/cramfs.ko\n' >"$root/lib/modules/7.3.7-test/modules.builtin"
  out=$(SLACKSEC_SYSROOT="$root" SLACKSEC_KREL=7.3.7-test system_audit_blocklist "$PROJECT/configs/modprobe-hardening.conf")
  assert_contains "blocklist: modulos cargables (incluye guion)" "[PASS] 2 modulos de la lista" "$out"
  assert_contains "blocklist: compilado dentro => WARN" "no los bloquea: cramfs" "$out"
  assert_contains "blocklist: ausentes => INFO" "[INFO] no existen en 7.3.7-test" "$out"
}

test_blocklist_matches_user_kernel() {
  local name bad=''
  while read -r name; do
    case "$name" in af_802154 | jfs | dccp | decnet | ipx) bad+="$name " ;; esac
  done < <(awk '$1 == "install" { print $2 }' "$PROJECT/configs/modprobe-hardening.conf")
  assert_eq "modprobe: sin nombres invalidos ni modulos =y" "" "$bad"
}

test_kconfig_ubsan_defaults() {
  local cfg="$WORK/ubsan.config" out
  # Lo que deja "make olddefconfig" al activar solo UBSAN + TRAP: BOOL y ENUM
  # se encienden solos
  awk '/^# CONFIG_UBSAN is not set$/ {
         print "CONFIG_UBSAN=y"; print "CONFIG_UBSAN_TRAP=y"; print "CONFIG_UBSAN_BOUNDS=y"
         print "# CONFIG_UBSAN_SHIFT is not set"; print "# CONFIG_UBSAN_DIV_ZERO is not set"
         print "CONFIG_UBSAN_BOOL=y"; print "CONFIG_UBSAN_ENUM=y"; next }
       { print }' "$PROJECT/configs/kernel-config" >"$cfg"
  out=$("$SLACKSEC" kconfig "$cfg") || true
  assert_contains "ubsan: BOOL activado => WARN" "[WARN] CONFIG_UBSAN_BOOL = y (recomendado n)" "$out"
  assert_contains "ubsan: ENUM activado => WARN" "[WARN] CONFIG_UBSAN_ENUM = y (recomendado n)" "$out"
  assert_eq "ubsan: SHIFT/DIV_ZERO desactivados no avisan" 0 "$(grep -cE 'UBSAN_(SHIFT|DIV_ZERO|TRAP|BOUNDS)' <<<"$out" || true)"
}

test_audit_deep_completes() {
  local root="$WORK/deep" out rc=0
  mkdir -p "$root/abierto" "$root/cerrado/dentro"
  chmod 777 "$root/abierto"
  chmod 000 "$root/cerrado"
  out=$("$SLACKSEC" --root "$root" audit --deep 2>&1) || rc=$?
  chmod 755 "$root/cerrado"
  assert_contains "deep: directorio sin sticky => FAIL" "directorios escribibles por todos sin sticky bit:" "$out"
  assert_contains "deep: llega al resumen pese a directorios ilegibles" "Resumen:" "$out"
  assert_eq "deep: sin errores inesperados" 0 "$(grep -c 'fallo inesperado' <<<"$out" || true)"
  assert_eq "deep: sale con 1 por los FAIL, no por un error" 1 "$rc"
}

test_unexpected_error_is_explained() {
  local out rc=0
  out=$(SLACKSEC_PROC="$WORK/no-existe" "$SLACKSEC" --root "$WORK" audit 2>&1) || rc=$?
  assert_contains "error inesperado: se explica" "terminado por un error inesperado" "$out"
  assert_eq "error inesperado: codigo distinto de 0" 1 "$rc"
  out=$("$SLACKSEC" --root "$WORK" install nope 2>&1) || true
  assert_eq "error previsto: sin aviso extra" 0 "$(grep -c inesperado <<<"$out" || true)"
}

test_install_backup_is_exact() {
  local root="$WORK/bk" out dir
  mkdir -p "$root/etc/modprobe.d"
  printf 'original\n' >"$root/etc/modprobe.d/hardening.conf"
  chmod 640 "$root/etc/modprobe.d/hardening.conf"
  out=$("$SLACKSEC" --root "$root" install --apply modprobe sysctl)
  dir=$(find "$root/var/lib/slacksec/backups" -mindepth 1 -maxdepth 1 -type d)
  assert_contains "backup: id anunciado antes de escribir" "Copia de seguridad de lo que cambie: ${dir##*/}" "$(head -n1 <<<"$out")"
  assert_eq "backup: copia identica al original" original "$(<"$dir/files/etc/modprobe.d/hardening.conf")"
  assert_eq "backup: conserva el modo" 640 "$(stat -c %a "$dir/files/etc/modprobe.d/hardening.conf")"
  assert_eq "backup: raiz de copias 0700" 700 "$(stat -c %a "$root/var/lib/slacksec/backups")"
  assert_eq "backup: MANIFEST con cada fichero cambiado" \
    $'SAVED /etc/modprobe.d/hardening.conf\nNEW /etc/sysctl.d/90-local-sysctl.conf\nNEWDIR /etc/sysctl.d\nNEW /etc/rc.d/rc.sysctl-ifaces\nNEWDIR /etc/rc.d' \
    "$(<"$dir/MANIFEST")"

  out=$("$SLACKSEC" --root "$root" install --apply modprobe sysctl 2>&1) || true
  assert_contains "backup: sin cambios no deja copia vacia" "Nada que cambiar" "$out"
  assert_eq "backup: solo la primera copia" 1 "$(find "$root/var/lib/slacksec/backups" -mindepth 1 -maxdepth 1 -type d | wc -l)"
}

test_restore_returns_everything_to_original() {
  local root="$WORK/rst" out conf="$WORK/rst/etc/modprobe.d/hardening.conf"
  mkdir -p "$root/etc/modprobe.d"
  printf 'original\n' >"$conf"

  "$SLACKSEC" --root "$root" install --apply sysctl modprobe >/dev/null
  age_last_backup "$root" 20000101-000001
  printf 'editado a mano\n' >"$conf"
  "$SLACKSEC" --root "$root" install --apply modprobe >/dev/null
  age_last_backup "$root" 20000101-000002

  out=$("$SLACKSEC" --root "$root" restore --dry-run)
  assert_contains "restore --dry-run: anuncia el borrado de lo nuevo" "- /etc/sysctl.d/90-local-sysctl.conf (se eliminaria" "$out"
  assert_contains "restore --dry-run: usa la copia mas antigua" "hardening.conf (se restauraria desde la copia 20000101-000001)" "$out"
  assert_eq "restore --dry-run: no escribe" 0 "$(cmp -s "$PROJECT/configs/modprobe-hardening.conf" "$conf" && echo 0)"

  "$SLACKSEC" --root "$root" --restore >/dev/null
  assert_eq "restore: original anterior al primer install" original "$(<"$conf")"
  assert_eq "restore: borra lo que no existia" "" "$(find "$root/etc/sysctl.d" "$root/etc/rc.d" -type f 2>/dev/null)"
  assert_contains "restore: deja copia del estado previo" "(restore: estado previo a ese restore)" "$("$SLACKSEC" --root "$root" list-backups)"
  age_last_backup "$root" 20000101-000003

  out=$("$SLACKSEC" --root "$root" restore)
  assert_contains "restore: idempotente" "Nada que restaurar" "$out"

  "$SLACKSEC" --root "$root" rollback 20000101-000003 >/dev/null
  assert_eq "rollback del restore: vuelve el hardening" 0 "$(cmp -s "$PROJECT/configs/modprobe-hardening.conf" "$conf" && echo 0)"
  assert_eq "rollback del restore: vuelve el sysctl" 0 "$(cmp -s "$PROJECT/configs/90-local-sysctl.conf" "$root/etc/sysctl.d/90-local-sysctl.conf" && echo 0)"
  "$SLACKSEC" --root "$root" restore >/dev/null
  assert_eq "restore tras rollback: otra vez el original" original "$(<"$conf")"
}

test_install_prechecks_before_writing() {
  local root="$WORK/pre" rc=0
  mkdir -p "$root"
  (
    install_precheck() { [[ $2 != ssh ]] || die "precheck de prueba"; }
    SLACKSEC_SYSROOT=$root install_components "$PROJECT/configs" 1 sysctl ssh
  ) >/dev/null 2>&1 || rc=$?
  assert_eq "precheck: falla => sale con 1" 1 "$rc"
  assert_eq "precheck: fallo en ssh => no escribe ni sysctl ni copias" "" "$(find "$root" -mindepth 1)"
}

test_install_reverts_failed_postcheck() {
  local root="$WORK/post" rc=0 out
  mkdir -p "$root/etc/ssh/sshd_config.d"
  cp "$SSHD_ORIG" "$root/etc/ssh/sshd_config"
  printf 'original\n' >"$root/etc/ssh/sshd_config.d/50-hardening.conf"
  out=$(
    install_verify() { [[ $1 != ssh ]]; }
    SLACKSEC_SYSROOT=$root install_components "$PROJECT/configs" 1 sysctl ssh 2>&1
    ((${#INSTALL_FAILED[@]} == 0))
  ) || rc=$?
  assert_eq "postcheck: sshd -t falla => sale con 1" 1 "$rc"
  assert_eq "postcheck: devuelve el drop-in anterior" original "$(<"$root/etc/ssh/sshd_config.d/50-hardening.conf")"
  assert_eq "postcheck: devuelve el sshd_config original" 0 "$(cmp -s "$SSHD_ORIG" "$root/etc/ssh/sshd_config" && echo 0)"
  assert_eq "postcheck: lo demas se queda instalado" 0 "$(cmp -s "$PROJECT/configs/90-local-sysctl.conf" "$root/etc/sysctl.d/90-local-sysctl.conf" && echo 0)"
  assert_contains "postcheck: dice que se deshace" "ssh: la validacion final falla; se deshacen sus cambios" "$out"
  assert_contains "postcheck: resumen final" "no validan: ssh" "$out"

  rm -rf "$root"
  mkdir -p "$root/etc/ssh"
  cp "$SSHD_ORIG" "$root/etc/ssh/sshd_config"
  (
    install_verify() { [[ $1 != ssh ]]; }
    SLACKSEC_SYSROOT=$root install_components "$PROJECT/configs" 1 ssh
  ) >/dev/null 2>&1 || true
  assert_eq "postcheck: drop-in nuevo que no valida => se borra (y su directorio)" "sshd_config" \
    "$(cd "$root/etc/ssh" && find . -mindepth 1 -printf '%P\n' | sort | xargs)"

  # Ya estaba instalado e igual: si no valida, no es culpa de este install
  rm -rf "$root"
  mkdir -p "$root/etc/ssh"
  cp "$SSHD_ORIG" "$root/etc/ssh/sshd_config"
  "$SLACKSEC" --root "$root" install --apply ssh >/dev/null
  rc=0
  out=$(
    install_verify() { [[ $1 != ssh ]]; }
    SLACKSEC_SYSROOT=$root install_components "$PROJECT/configs" 1 ssh 2>&1
    ((${#INSTALL_FAILED[@]} == 0))
  ) || rc=$?
  assert_contains "postcheck sin cambios: no deshace nada" "no es por este install" "$out"
  assert_eq "postcheck sin cambios: el drop-in sigue" 0 \
    "$(cmp -s "$PROJECT/configs/sshd-hardening.conf" "$root/etc/ssh/sshd_config.d/50-hardening.conf" && echo 0)"
}

test_install_rejects_unknown_component() {
  local rc=0
  "$SLACKSEC" --root "$WORK" install nope >/dev/null 2>&1 || rc=$?
  assert_eq "install: componente desconocido falla" 1 "$rc"
}


test_rollback_saves_current_state() {
  local root="$WORK/rbk" conf="$WORK/rbk/etc/ssh/sshd_config" id out
  mkdir -p "$root/etc/ssh"
  cp "$SSHD_ORIG" "$conf"
  "$SLACKSEC" --root "$root" install --apply ssh >/dev/null
  id=$(basename "$(find "$root/var/lib/slacksec/backups" -mindepth 1 -maxdepth 1 -type d)")
  age_last_backup "$root" 20000101-000001
  printf '# edicion manual\n' >>"$conf"
  out=$("$SLACKSEC" --root "$root" rollback 20000101-000001)
  assert_eq "rollback: devuelve el original" 0 "$(cmp -s "$SSHD_ORIG" "$conf" && echo 0)"
  assert_contains "rollback: anuncia la copia del estado anterior" "Estado anterior en la copia" "$out"
  assert_contains "rollback: la copia aparece como rollback" "(rollback: estado previo a ese rollback)" \
    "$("$SLACKSEC" --root "$root" list-backups)"
  id=$(sed -n 's/.*Estado anterior en la copia \([0-9-]*\).*/\1/p' <<<"$out")
  "$SLACKSEC" --root "$root" rollback "$id" >/dev/null
  assert_eq "rollback del rollback: recupera la edicion manual" 1 "$(grep -c '^# edicion manual' "$conf")"
  assert_eq "rollback del rollback: recupera el drop-in" 0 \
    "$(cmp -s "$PROJECT/configs/sshd-hardening.conf" "$root/etc/ssh/sshd_config.d/50-hardening.conf" && echo 0)"
}

test_install_skips_absent_programs_and_restore_cleans_dirs() {
  local root="$WORK/absent" out
  mkdir -p "$root/etc/keepme"
  out=$("$SLACKSEC" --root "$root" install --apply)
  assert_eq "install sin programas: solo sysctl y modprobe" \
    "etc/modprobe.d/hardening.conf etc/rc.d/rc.sysctl-ifaces etc/sysctl.d/90-local-sysctl.conf" \
    "$(cd "$root" && find etc -type f | sort | xargs)"
  assert_contains "install: explica lo que omite (Docker)" "Docker no esta instalado, no se instala" "$out"
  assert_contains "install: explica lo que omite (Firefox)" "firefox no esta instalado, no se instala" "$out"
  assert_eq "install: sin temporales olvidados" "" "$(find "$root" -name '*.slacksec.*')"
  "$SLACKSEC" --root "$root" restore >/dev/null
  assert_eq "restore: borra los directorios que creo y deja los que habia" "etc etc/keepme" \
    "$(cd "$root" && find etc -type d | sort | xargs)"
}

test_ssh_lockout_guard() {
  local root="$WORK/lock" out rc=0
  mkdir -p "$root/etc/ssh" "$root/etc/rc.d" "$root/home/ana/.ssh" "$root/root/.ssh"
  cp "$SSHD_ORIG" "$root/etc/ssh/sshd_config"
  install -m 0755 /dev/null "$root/etc/rc.d/rc.sshd"
  printf 'root:x:0:0::/root:/bin/bash\nana:x:1000:100::/home/ana:/bin/bash\n' >"$root/etc/passwd"
  printf 'ssh-ed25519 AAAA root@pc\n' >"$root/root/.ssh/authorized_keys"
  printf '# sin claves\n' >"$root/home/ana/.ssh/authorized_keys"

  out=$("$SLACKSEC" --root "$root" install --apply sysctl ssh 2>&1) || rc=$?
  assert_eq "ssh sin claves de usuario: install falla" 1 "$rc"
  assert_contains "ssh sin claves: explica el motivo" "te quedarias sin entrar por SSH" "$out"
  assert_eq "ssh sin claves: no se escribe nada (ni sysctl)" 0 \
    "$([[ -e "$root/etc/sysctl.d" || -e "$root/etc/ssh/sshd_config.d" ]] && echo 1 || echo 0)"

  "$SLACKSEC" --root "$root" install --apply --force ssh >/dev/null
  assert_eq "ssh --force: instala" 0 "$([[ -e "$root/etc/ssh/sshd_config.d/50-hardening.conf" ]] && echo 0)"
  "$SLACKSEC" --root "$root" restore >/dev/null

  printf 'ssh-ed25519 AAAA ana@portatil\n' >>"$root/home/ana/.ssh/authorized_keys"
  assert_eq "ssh: detecta al usuario con clave (root no cuenta)" ana "$(SLACKSEC_SYSROOT=$root ssh_authorized_users)"
  rc=0
  "$SLACKSEC" --root "$root" install --apply ssh >/dev/null 2>&1 || rc=$?
  assert_eq "ssh con clave de usuario: instala" 0 "$rc"
}

test_untrusted_path() {
  local dir="$WORK/trust/app"
  mkdir -p "$dir/lib"
  : >"$dir/lib/x.sh"
  chmod -R go-w "$WORK/trust"
  assert_eq "confianza: carpeta de otro usuario (no root) => no fiable" "$dir" "$(untrusted_path "$dir")"
  chmod g+w "$dir/lib/x.sh"
  assert_eq "confianza: fichero escribible por el grupo" "$dir/lib/x.sh" "$(untrusted_path "$dir" "$(id -u)")"
  chmod g-w "$dir/lib/x.sh"
  chmod o+w "$WORK/trust"
  assert_eq "confianza: directorio padre escribible por otros" "$WORK/trust" "$(untrusted_path "$dir" "$(id -u)")"
  chmod o-w "$WORK/trust"
}

test_concurrent_runs_are_locked() {
  local root="$WORK/flock" out rc=0
  command -v flock >/dev/null 2>&1 || return 0
  mkdir -p "$root/var/lib/slacksec/backups"
  exec {fd}>"$root/var/lib/slacksec/backups/.lock"
  flock -n "$fd"
  out=$("$SLACKSEC" --root "$root" install --apply sysctl 2>&1) || rc=$?
  exec {fd}>&-
  assert_eq "bloqueo: una segunda ejecucion no escribe" "1 0" "$rc $([[ -e "$root/etc" ]] && echo 1 || echo 0)"
  assert_contains "bloqueo: lo explica" "otra ejecucion de slacksec" "$out"
}

test_rollback_rejects_bad_id() {
  local rc=0
  "$SLACKSEC" --root "$WORK" rollback '../../etc' >/dev/null 2>&1 || rc=$?
  assert_eq "rollback: id con ruta rechazado" 1 "$rc"
}

# shellcheck source=SCRIPTDIR/test_host_audits.sh
source "$TESTS_DIR/test_host_audits.sh"
# shellcheck source=SCRIPTDIR/test_extra_audits.sh
source "$TESTS_DIR/test_extra_audits.sh"
# shellcheck source=SCRIPTDIR/test_network.sh
source "$TESTS_DIR/test_network.sh"
# shellcheck source=SCRIPTDIR/test_postfix.sh
source "$TESTS_DIR/test_postfix.sh"
# shellcheck source=SCRIPTDIR/test_lan.sh
source "$TESTS_DIR/test_lan.sh"
# shellcheck source=SCRIPTDIR/test_robustness.sh
source "$TESTS_DIR/test_robustness.sh"
# shellcheck source=SCRIPTDIR/test_install_script.sh
source "$TESTS_DIR/test_install_script.sh"
# shellcheck source=SCRIPTDIR/test_fixes_host.sh
source "$TESTS_DIR/test_fixes_host.sh"
# shellcheck source=SCRIPTDIR/test_fixes_network.sh
source "$TESTS_DIR/test_fixes_network.sh"
# shellcheck source=SCRIPTDIR/test_fixes_desktop.sh
source "$TESTS_DIR/test_fixes_desktop.sh"
# shellcheck source=SCRIPTDIR/test_fixes_core.sh
source "$TESTS_DIR/test_fixes_core.sh"

main() {
  local t
  for t in $(declare -F | awk '$3 ~ /^test_/ { print $3 }'); do
    "$t"
  done
  printf '%d asserts OK, %d fallos\n' "$PASSED" "$FAILED"
  ((FAILED == 0))
}

main "$@"
