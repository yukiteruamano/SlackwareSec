# shellcheck shell=bash
# Comprobaciones de sistema que no son sysctl: arranque, montajes,
# cuentas y permisos. Depende de fstab_entries y fstab_missing_opts
# (lib/fstab.sh). (SSH en lib/ssh.sh, servicios y puertos en
# lib/services.sh, firewall en lib/ufw.sh, actualizaciones en lib/packages.sh). Todas de solo lectura.

# Parametros de arranque de hardening (no configurables por sysctl).
# Tras "|", la opcion del kernel que ya lo deja activo de serie: si la config
# cargada (lib/kconfig.sh) la tiene, el parametro sobra.
readonly SYSTEM_CMDLINE_PARAMS=(
  "init_on_alloc=1|INIT_ON_ALLOC_DEFAULT_ON=y"
  "init_on_free=1|INIT_ON_FREE_DEFAULT_ON=y"
  "slab_nomerge|SLAB_MERGE_DEFAULT=n"
  "page_alloc.shuffle=1|"
  "randomize_kstack_offset=on|RANDOMIZE_KSTACK_OFFSET_DEFAULT=y"
  "vsyscall=none|LEGACY_VSYSCALL_NONE=y"
  "debugfs=off|DEBUG_FS_ALLOW_NONE=y"
  "iommu.strict=1|IOMMU_DEFAULT_DMA_STRICT=y"
)
# Titulo de la seccion del analisis profundo: lib/state.sh lo usa para no
# comparar el analisis profundo entre auditorias con y sin --deep
readonly SYSTEM_DEEP_SECTION='Analisis profundo del sistema de ficheros (/ -xdev)'
# Solo en CPU Intel (en AMD la IOMMU se activa sola si el firmware la expone).
readonly SYSTEM_CMDLINE_INTEL="intel_iommu=on|INTEL_IOMMU_DEFAULT_ON=y"

# usage: system_cmdline_last CMDLINE NOMBRE -> "=valor" de la ultima aparicion
# de NOMBRE ("=" si va sin valor); vacio si no esta. En la linea de arranque
# gana la ultima.
system_cmdline_last() {
  local word found=''
  local -a words=()
  read -r -a words <<<"$1"
  for word in "${words[@]}"; do
    if [[ "$word" == "$2" ]]; then
      found='='
    elif [[ "$word" == "$2="* ]]; then
      found="=${word#*=}"
    fi
  done
  printf '%s\n' "$found"
}

# usage: system_cmdline_bool VALOR -> on, off o vacio, como lo lee el kernel
# (kstrtobool: 1/y/on, 0/n/off). Con opciones separadas por comas
# (intel_iommu=on,sm_on) gana la ultima que sea booleana.
system_cmdline_bool() {
  local item state=''
  local -a items=()
  IFS=, read -r -a items <<<"$1"
  for item in "${items[@]}"; do
    case "${item,,}" in
      1 | y* | on) state=on ;;
      0 | n* | off) state=off ;;
    esac
  done
  printf '%s\n' "$state"
}

# usage: system_cmdline_has CMDLINE "nombre[=valor]" -> 0 si esta en vigor
# (=1 y =on aceptan cualquier forma de "verdadero" del kernel)
system_cmdline_has() {
  local name=${2%%=*} want=${2#*=} value
  value=$(system_cmdline_last "$1" "$name")
  [[ -n "$value" ]] || return 1
  [[ "$2" == *=* ]] || return 0
  value=${value#=}
  case "$want" in
    1 | on) [[ "$(system_cmdline_bool "$value")" == on ]] ;;
    *) [[ "$value" == "$want" ]] ;;
  esac
}

# usage: system_check_cmdline_param CMDLINE "param|OPCION=valor"
system_check_cmdline_param() {
  local cmdline=$1 param=${2%%|*} default=${2#*|} reason
  if system_cmdline_has "$cmdline" "$param"; then
    report_pass "$param"
  elif [[ -n "$default" ]] && kconfig_is "${default%%=*}" "${default#*=}"; then
    report_pass "$param (de serie en el kernel: CONFIG_$default)"
  elif [[ -n "$default" ]] && reason=$(kconfig_equivalent "${default%%=*}"); then
    report_pass "$param (cubierto por $reason)"
  else
    report_warn "falta $param en la linea de arranque del kernel"
  fi
}

system_audit_cmdline() {
  local cmdline entry
  section "Parametros de arranque (lilo.conf append= / elilo / grub)"
  if ! has_runtime; then
    report_skip "se omite con --root: la linea de arranque solo existe en el sistema en marcha"
    return 0
  fi
  cmdline=" $(<"$SLACKSEC_PROC/cmdline") "
  for entry in "${SYSTEM_CMDLINE_PARAMS[@]}"; do
    system_check_cmdline_param "$cmdline" "$entry"
  done
  if grep -qs GenuineIntel "$SLACKSEC_PROC/cpuinfo"; then
    system_check_cmdline_param "$cmdline" "$SYSTEM_CMDLINE_INTEL"
  fi
}

# usage: system_mount_opts MOUNTPOINT -> opciones o vacio si no es un montaje
system_mount_opts() {
  local mnt opts found=''
  while read -r _ mnt _ opts _; do
    if [[ "$mnt" == "$1" ]]; then
      found=$opts
    fi
  done <"$SLACKSEC_PROC/mounts"
  printf '%s\n' "$found"
}

# usage: system_wanted_mount_opts MOUNTPOINT -> opciones exigidas
# Puesto de desarrollo: sin noexec en /tmp ni /var/tmp, porque rompe go test,
# go run, node-gyp, extensiones de IDE, AppImage y SlackBuilds. nodev+nosuid
# ya evitan los abusos clasicos.
system_wanted_mount_opts() {
  case "$1" in
    /dev/shm) printf 'nodev nosuid noexec\n' ;;
    *) printf 'nodev nosuid\n' ;;
  esac
}

# usage: system_mount_hint MOUNTPOINT "nodev nosuid..." -> que hacer para que un
# montaje tenga esas opciones: si /etc/fstab ya las lleva, solo falta volver a
# montar (el fichero se edito y aun no se ha aplicado)
system_mount_hint() {
  local opts
  opts=$(fstab_entries | awk -v m="$1" '$2 == m { o = $4 } END { print o }')
  if [[ -n "$opts" && -z $(fstab_missing_opts "$opts" "$2") ]]; then
    printf "/etc/fstab ya las tiene, pero el montaje actual no: aplica con 'mount -o remount %s' o reinicia\n" "$1"
  else
    printf 'anadelas a su linea de /etc/fstab\n'
  fi
}

system_audit_mounts() {
  local mnt opts opt missing wanted
  local -a wanted_list
  section "Opciones de montaje"
  if ! has_runtime; then
    report_skip "se omite con --root: /proc/mounts es el del anfitrion"
    return 0
  fi
  for mnt in /tmp /var/tmp /dev/shm; do
    wanted=$(system_wanted_mount_opts "$mnt")
    read -r -a wanted_list <<<"$wanted"
    opts=$(system_mount_opts "$mnt")
    if [[ -z "$opts" ]]; then
      report_warn "$mnt no es un montaje propio (usa tmpfs con ${wanted// /,})"
      continue
    fi
    missing=()
    for opt in "${wanted_list[@]}"; do
      [[ ",$opts," == *",$opt,"* ]] || missing+=("$opt")
    done
    if ((${#missing[@]})); then
      report_warn "$mnt sin ${missing[*]}: $(system_mount_hint "$mnt" "$wanted")"
    else
      report_pass "$mnt montado con ${wanted// /,}"
    fi
  done
  system_audit_mounts_extra
}

# usage: system_audit_mounts_extra -> /home sin dispositivos ni SUID, y /proc
# sin los procesos de otros usuarios
system_audit_mounts_extra() {
  local opts
  opts=$(system_mount_opts /home)
  if [[ -z "$opts" ]]; then
    report_info "/home no es un montaje propio: no se le puede poner nodev,nosuid"
  elif [[ ",$opts," == *,nodev,* && ",$opts," == *,nosuid,* ]]; then
    report_pass "/home montado con nodev,nosuid"
  else
    report_warn "/home sin nodev,nosuid (un binario SUID en tu home no debe poder dar root): $(system_mount_hint /home "nodev nosuid")"
  fi
  opts=$(system_mount_opts /proc)
  if [[ ",$opts," == *,hidepid=2,* || ",$opts," == *,hidepid=invisible,* ]]; then
    report_pass "/proc con hidepid: cada usuario ve solo sus procesos"
  else
    report_info "/proc sin hidepid: cualquier usuario ve los procesos y argumentos de los demas. En fstab: 'proc /proc proc defaults,hidepid=2,gid=<grupo-de-polkit> 0 0' (pruebalo: elogind y polkit necesitan el gid)"
  fi
}

# usage: system_login_defs_get KEY
system_login_defs_get() {
  awk -v k="$1" '$1 == k { v = $2 } END { print v }' "$(sysroot_path /etc/login.defs)"
}

system_audit_accounts() {
  local defs value
  section "Cuentas y contrasenas"
  defs=$(sysroot_path /etc/login.defs)
  if [[ -r "$defs" ]]; then
    value=$(system_login_defs_get ENCRYPT_METHOD)
    case "${value^^}" in
      YESCRYPT | SHA512) report_pass "ENCRYPT_METHOD $value" ;;
      *) report_fail "ENCRYPT_METHOD ${value:-<sin definir>} (usa YESCRYPT o SHA512)" ;;
    esac
    value=$(system_login_defs_get UMASK)
    # Octal de 3 o 4 cifras (027, 0027): vale si quita al menos lo que quita 027
    if [[ "$value" =~ ^0?[0-7]{3}$ ]] && (((8#$value & 8#027) == 8#027)); then
      report_pass "UMASK $value"
    else
      report_warn "UMASK ${value:-<sin definir>} (recomendado 027)"
    fi
    value=$(system_login_defs_get PASS_MAX_DAYS)
    if [[ "$value" =~ ^[0-9]+$ ]] && ((value <= 365)); then
      report_pass "PASS_MAX_DAYS $value"
    else
      report_info "PASS_MAX_DAYS ${value:-<sin definir>} (NIST 800-63B no exige caducidad; decide tu politica)"
    fi
  fi

  local passwd
  passwd=$(sysroot_path /etc/passwd)
  if [[ -r "$passwd" ]]; then
    value=$(awk -F: '$3 == 0 && $1 != "root" { printf "%s ", $1 }' "$passwd")
    if [[ -n "$value" ]]; then
      report_fail "cuentas con UID 0 ademas de root: $value"
    else
      report_pass "solo root tiene UID 0"
    fi
  fi
}

# usage: system_check_mode PATH MAX_OCTAL -> falla si tiene bits por encima
system_check_mode() {
  local path=$1 max=$2 mode
  path=$(sysroot_path "$path")
  [[ -e "$path" ]] || return 0
  # -L: el modo de lo que apunta un enlace (el del propio enlace es siempre 777)
  mode=$(stat -L -c '%a' "$path")
  if (((8#$mode & ~8#$max) == 0)); then
    report_pass "$1 modo $mode"
  else
    report_fail "$1 modo $mode (maximo $max): chmod $max $1"
  fi
}

system_audit_permissions() {
  section "Permisos de ficheros sensibles"
  system_check_mode /etc/shadow 640
  system_check_mode /etc/gshadow 640
  system_check_mode /etc/passwd 644
  system_check_mode /etc/group 644
  # 710 es el de serie en Slackware: el grupo root solo puede atravesarlo
  system_check_mode /root 710
  system_check_mode /etc/ssh/sshd_config 644
  system_check_mode /etc/lilo.conf 600
  system_check_mode /etc/crontab 600
  system_audit_boot_files
}

# usage: system_audit_boot_files -> el kernel, su config y System.map legibles
# por cualquiera: System.map da las direcciones de los simbolos del kernel (con
# KASLR solo falta filtrar la base) y la config dice que defensas no tiene
system_audit_boot_files() {
  local found
  [[ -d "$(sysroot_path /boot)" ]] || return 0
  found=$(find "$(sysroot_path /boot)" -maxdepth 1 -type f \( -name 'System.map*' -o -name 'vmlinuz*' -o -name 'config*' \) -perm -0004 2>/dev/null |
    sed "s|^$SLACKSEC_SYSROOT||" | sort | paste -sd' ' -) || true
  if [[ -n "$found" ]]; then
    report_info "kernel legible por cualquier usuario: $found. chmod 600 /boot/System.map* /boot/vmlinuz* /boot/config* (repitelo al actualizar el kernel)"
  else
    report_pass "System.map, vmlinuz y config de /boot solo legibles por root"
  fi
}

# usage: system_kernel_modules KREL -> "builtin|module <nombre>" con - pasado a _
system_kernel_modules() {
  local dir
  dir=$(sysroot_path "/lib/modules/$1")
  [[ -r "$dir/modules.dep" ]] || return 0
  awk '
    FNR == 1 { kind = (FILENAME ~ /modules\.builtin$/) ? "builtin" : "module" }
    {
      name = $1; sub(/:$/, "", name); sub(/.*\//, "", name)
      sub(/\.ko(\.[a-z]+)?$/, "", name); gsub(/-/, "_", name)
      print kind, name
    }' "$dir/modules.dep" "$dir/modules.builtin" 2>/dev/null
}

# usage: system_audit_blocklist CONF -> la lista solo sirve con modulos =m
system_audit_blocklist() {
  local conf=$1 krel kind name ok=0
  local -a builtin=() absent=()
  krel=$(kernel_release)
  if [[ -z "$krel" ]]; then
    report_info "sin /lib/modules en la raiz: no se contrasta la lista con el kernel"
    return 0
  fi
  declare -A kmods=()
  while read -r kind name; do
    kmods[$name]=$kind
  done < <(system_kernel_modules "$krel")
  if ((${#kmods[@]} == 0)); then
    report_info "sin /lib/modules/$krel/modules.dep: no se contrasta la lista con el kernel"
    return 0
  fi
  while read -r name; do
    name=${name//-/_}
    case "${kmods[$name]:-}" in
      module) ok=$((ok + 1)) ;;
      builtin) builtin+=("$name") ;;
      *) absent+=("$name") ;;
    esac
  done < <(awk '$1 == "install" && $3 == "/bin/false" { print $2 }' "$conf")
  report_pass "$ok modulos de la lista existen como modulo cargable en $krel"
  if ((${#builtin[@]})); then
    report_warn "compilados dentro del kernel, 'install' no los bloquea: ${builtin[*]}"
  fi
  if ((${#absent[@]})); then
    report_info "no existen en $krel (lineas inocuas): ${absent[*]}"
  fi
}

# usage: system_audit_modules REPO_CONF
system_audit_modules() {
  local conf
  section "Modulos del kernel"
  conf=$(sysroot_path /etc/modprobe.d/hardening.conf)
  if [[ -r "$conf" ]]; then
    report_pass "/etc/modprobe.d/hardening.conf instalado"
  else
    report_warn "sin lista de modulos bloqueados (slacksec install --apply modprobe)"
    conf=$1
  fi
  system_audit_blocklist "$conf"
  if has_runtime && [[ -r "$SLACKSEC_PROC_SYS/kernel/modules_disabled" ]] &&
    [[ $(<"$SLACKSEC_PROC_SYS/kernel/modules_disabled") == 1 ]]; then
    report_pass "carga de modulos bloqueada (kernel.modules_disabled=1)"
  fi
}

# usage: system_find FIND_EXPR... -> find sobre la raiz (-xdev) que no aborta:
# sin root hay directorios ilegibles (find sale con 1) y "| head" corta la
# tuberia (SIGPIPE); con "set -e -o pipefail" cualquiera de los dos mataba el audit.
system_find() {
  find "$(sysroot_path /)" -xdev "$@" 2>/dev/null || true
}

# usage: system_audit_deep -> busquedas lentas en todo el sistema de ficheros
system_audit_deep() {
  local found
  section "$SYSTEM_DEEP_SECTION"
  is_root || report_skip "sin root la busqueda es parcial: se saltan los directorios que no puedes leer"
  found=$(system_find -type d -perm -0002 ! -perm -1000 | head -n 20)
  if [[ -n "$found" ]]; then
    report_fail "directorios escribibles por todos sin sticky bit:"
    indent_lines <<<"$found"
  else
    report_pass "sin directorios escribibles por todos sin sticky bit"
  fi
  found=$(system_find -type f -perm -0002 | head -n 20)
  if [[ -n "$found" ]]; then
    report_warn "ficheros escribibles por todos (primeros 20):"
    indent_lines <<<"$found"
  fi
  found=$(system_find -type f \( -perm -4000 -o -perm -2000 \) | sort)
  if [[ -z "$found" ]]; then
    report_pass "sin binarios SUID/SGID"
    system_audit_capabilities
    system_audit_unpackaged
    return 0
  fi
  if [[ -n "$(packages_db)" ]]; then
    report_info "binarios SUID/SGID ($(wc -l <<<"$found")), con su paquete; revisa los que no necesites:"
  else
    report_info "binarios SUID/SGID ($(wc -l <<<"$found")); sin la base de paquetes de Slackware no se sabe de cual es cada uno:"
  fi
  system_suid_list "$found" | indent_lines
  system_audit_capabilities
  system_audit_unpackaged
}

# usage: system_owner_packages < RUTAS -> "ruta<TAB>paquete" ("-" si no es
# de ninguno, "?" sin base de paquetes), segun /var/lib/pkgtools/packages
system_owner_packages() {
  local db list
  list=$(cat)
  [[ -n "$list" ]] || return 0
  db=$(packages_db)
  if [[ -z "$db" ]] || ! compgen -G "$db/*" >/dev/null; then
    awk '{ print $0 "\t?" }' <<<"$list"
    return 0
  fi
  awk '
    NR == FNR { want[$0] = 1; order[++n] = $0; next }
    FNR == 1 { list = 0; pkg = FILENAME; sub(/.*\//, "", pkg) }
    list && (("/" $0) in want) && !(("/" $0) in owner) { owner["/" $0] = pkg }
    /^FILE LIST:/ { list = 1 }
    END { for (i = 1; i <= n; i++) print order[i] "\t" ((order[i] in owner) ? owner[order[i]] : "-") }' <(printf '%s\n' "$list") "$db"/*
}

# usage: system_suid_list RUTAS -> "permisos usuario:grupo ruta (paquete)"
# de cada binario SUID/SGID (RUTAS con el prefijo de --root, una por linea)
system_suid_list() {
  local path pkg perms
  while IFS=$'\t' read -r path pkg; do
    perms=$(stat -c '%A %U:%G' -- "$(sysroot_path "$path")" 2>/dev/null) || perms='?'
    case "$pkg" in
      -) pkg=' (de ningun paquete)' ;;
      '?') pkg='' ;;
      *) pkg=" ($pkg)" ;;
    esac
    printf '%s %s%s\n' "$perms" "$path" "$pkg"
  done < <(while IFS= read -r path; do printf '%s\n' "${path#"$SLACKSEC_SYSROOT"}"; done <<<"$1" | system_owner_packages)
}

# usage: system_audit_capabilities -> binarios con capacidades de fichero: dan
# parte de los privilegios de root sin ser SUID
system_audit_capabilities() {
  local found
  command -v getcap >/dev/null 2>&1 || return 0
  found=$(getcap -r "$(sysroot_path /)" 2>/dev/null | sort || true)
  if [[ -n "$found" ]]; then
    report_info "binarios con capacidades ($(wc -l <<<"$found")); cap_sys_admin, cap_dac_override o cap_setuid equivalen a root:"
    indent_lines <<<"$found"
  else
    report_pass "sin binarios con capacidades de fichero"
  fi
}

# usage: system_audit CONFIGS_DIR -> arranque, montajes, cuentas, permisos y
# modulos (SSH, servicios y el analisis profundo son secciones aparte de audit)
system_audit() {
  local configs=$1
  system_audit_cmdline
  system_audit_mounts
  system_audit_accounts
  system_audit_permissions
  system_audit_modules "$configs/modprobe-hardening.conf"
}

# Directorios de programas del sistema que solo deberian tener ficheros de paquetes
readonly SYSTEM_PACKAGED_DIRS=(/bin /sbin /usr/bin /usr/sbin)

# usage: system_package_files -> rutas (con / delante) que instalan los
# paquetes: lo que sigue a "FILE LIST:" en cada fichero de la base, mas lo que
# crean al instalarse y la lista no recoge:
#   - X.new: doinst.sh lo deja como X (sbin/init.new, bin/ksh.new, config())
#   - "mv A.new B" en doinst.sh: bash instala bin/bash5.new y lo mueve a bin/bash
#   - setup.htmlview de pkgtools escribe usr/bin/htmlview
system_package_files() {
  local db scripts
  db=$(packages_db)
  [[ -n "$db" ]] || return 0
  awk 'FNR == 1 { list = 0 }
    list {
      print "/" $0
      if (sub(/\.new$/, "")) print "/" $0
      if ($0 == "var/lib/pkgtools/setup/setup.htmlview") print "/usr/bin/htmlview"
    }
    /^FILE LIST:/ { list = 1 }' "$db"/* 2>/dev/null || true
  scripts="${db%/*}/scripts"
  [[ -d "$scripts" ]] || return 0
  awk '$1 == "mv" && NF == 3 && $2 ~ /\.new$/ { dst = $3; sub(/^\.?\//, "", dst); print "/" dst }' \
    "$scripts"/* 2>/dev/null || true
}

# usage: system_audit_unpackaged -> programas del sistema que no son de ningun
# paquete: instalados a mano (sin actualizaciones) o puestos por un intruso
system_audit_unpackaged() {
  local dir found total
  local -a dirs=()
  [[ -n "$(packages_db)" ]] || return 0
  for dir in "${SYSTEM_PACKAGED_DIRS[@]}"; do
    # /bin -> usr/bin en algunas distribuciones: no se recorre dos veces
    if [[ -d "$(sysroot_path "$dir")" && ! -L "$(sysroot_path "$dir")" ]]; then dirs+=("$(sysroot_path "$dir")"); fi
  done
  ((${#dirs[@]})) || return 0
  found=$(awk 'NR == FNR { pkg[$0] = 1; next } !($0 in pkg)' <(system_package_files) \
    <(find "${dirs[@]}" -maxdepth 1 -type f 2>/dev/null | sed "s|^$SLACKSEC_SYSROOT||" | sort))
  if [[ -z "$found" ]]; then
    report_pass "todos los programas de ${SYSTEM_PACKAGED_DIRS[*]} son de algun paquete"
    return 0
  fi
  total=$(wc -l <<<"$found")
  report_warn "$total programas de ${SYSTEM_PACKAGED_DIRS[*]} que no son de ningun paquete (instalados a mano, sin actualizaciones, o puestos por un intruso); los primeros 30:"
  head -n 30 <<<"$found" | indent_lines
}
