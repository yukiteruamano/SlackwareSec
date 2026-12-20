# shellcheck shell=bash
# Arranque y acceso fisico: vulnerabilidades de CPU, cifrado de disco y swap, gestor
# de arranque, Secure Boot, USB y bloqueo de pantalla. Solo lectura.

boot_audit_cpu() {
  local dir file line ok=0 microcode
  local -a partial=()
  has_runtime || return 0
  dir=$SLACKSEC_SYS/devices/system/cpu/vulnerabilities
  if [[ -d "$dir" ]]; then
    for file in "$dir"/*; do
      [[ -r "$file" ]] || continue
      IFS= read -r line <"$file" || true
      if [[ "$line" == Vulnerable* ]]; then
        report_warn "CPU: ${file##*/}: $line (actualiza el microcodigo y revisa 'mitigations=' en el arranque)"
      elif [[ "${line,,}" == *vulnerable* ]]; then
        # "Mitigation: ...; SMT vulnerable": mitigada solo en parte
        partial+=("${file##*/} ($line)")
      else
        ok=$((ok + 1))
      fi
    done
    if ((ok)); then report_pass "$ok vulnerabilidades de CPU mitigadas o que no afectan"; fi
    if ((${#partial[@]})); then
      line=$(printf '%s; ' "${partial[@]}")
      report_warn "CPU: mitigacion parcial, una parte sigue abierta (con 'SMT vulnerable', otro hilo del mismo nucleo puede explotarla: nosmt la cierra): ${line%; }"
    fi
  fi
  microcode=$(awk -F': *' '/^microcode/ { print $2; exit }' "$SLACKSEC_PROC/cpuinfo" 2>/dev/null || true)
  if [[ -n "$microcode" ]]; then
    report_info "microcodigo de CPU cargado: $microcode (mantenlo al dia: paquetes intel-microcode / amd-microcode)"
  fi
}

# usage: boot_audit_disk -> / y /home (si es otro montaje) sobre dm-crypt. Que
# haya otro volumen cifrado (swap, un USB) no protege los datos del equipo.
boot_audit_disk() {
  local mnt src root_src='' name
  local -a safe=() plain=()
  has_runtime || return 0
  for mnt in / /home; do
    src=$(boot_mount_source "$mnt")
    if [[ -z "$src" ]]; then
      report_skip "no se sabe de que dispositivo se monta $mnt ($SLACKSEC_PROC/mounts)"
      return 0
    fi
    # /home dentro de la raiz ya se juzga con ella
    if [[ "$mnt" == / ]]; then
      root_src=$src
    elif [[ "$src" == "$root_src" ]]; then
      continue
    fi
    name=$(boot_block_name "$src")
    if boot_block_encrypted "$name"; then
      safe+=("$mnt")
    else
      plain+=("$mnt ($src)")
    fi
  done
  if ((${#plain[@]})); then
    report_warn "no se detecta cifrado de disco (LUKS) en: ${plain[*]}: quien se lleve el equipo o arranque desde un USB lee todo, incluidas tus claves y los volumenes de Docker"
  else
    report_pass "cifrado de disco en uso (dm-crypt/LUKS) en: ${safe[*]}"
  fi
}

# usage: boot_block_name DISPOSITIVO -> su nombre en /sys/class/block
# (/dev/sda2 -> sda2, /dev/mapper/cryptswap -> dm-N)
boot_block_name() {
  local dev=$1 file
  if [[ "$dev" != /dev/mapper/* ]]; then
    printf '%s\n' "${dev##*/}"
    return 0
  fi
  for file in "$SLACKSEC_SYS"/class/block/dm-*/dm/name; do
    if [[ -r "$file" && "$(<"$file")" == "${dev#/dev/mapper/}" ]]; then
      file=${file%/dm/name}
      printf '%s\n' "${file##*/}"
      return 0
    fi
  done
}

# usage: boot_block_encrypted NOMBRE -> 0 si es dm-crypt o esta encima de uno
# (LVM sobre LUKS: el volumen logico tiene al dm-crypt en slaves/)
boot_block_encrypted() {
  local dir=$SLACKSEC_SYS/class/block/$1 slave
  [[ -n "$1" && -d "$dir" ]] || return 1
  if [[ -r "$dir/dm/uuid" && "$(<"$dir/dm/uuid")" == CRYPT-* ]]; then return 0; fi
  for slave in "$dir"/slaves/*; do
    [[ -e "$slave" ]] || continue
    boot_block_encrypted "${slave##*/}" && return 0
  done
  return 1
}

# usage: boot_mount_source RUTA -> dispositivo del montaje que contiene RUTA
boot_mount_source() {
  awk -v p="$1" '
    { m = $2; gsub(/\\040/, " ", m) }
    (m == "/" || p == m || index(p, m "/") == 1) && length(m) > best { best = length(m); dev = $1 }
    END { print dev }' "$SLACKSEC_PROC/mounts" 2>/dev/null || true
}

# usage: boot_audit_swap -> solo INFO (decision: la swap no se cifra). Lo que el
# kernel saca de la RAM, y la imagen de hibernacion, quedan en la swap.
boot_audit_swap() {
  local file=$SLACKSEC_PROC/swaps dev type src
  local -a plain=() safe=()
  has_runtime && [[ -r "$file" ]] || return 0
  while read -r dev type _; do
    [[ "$dev" != Filename ]] || continue
    dev=${dev//\\040/ }
    src=$dev
    if [[ "$type" == file ]]; then src=$(boot_mount_source "$dev"); fi
    src=$(boot_block_name "$src")
    if [[ "$src" == zram* ]] || boot_block_encrypted "$src"; then
      safe+=("$dev")
    else
      plain+=("$dev")
    fi
  done <"$file"
  if ((${#plain[@]})); then
    report_info "swap sin cifrar: ${plain[*]}. Lo que el kernel saca de la RAM (claves, tokens) y la imagen de hibernacion quedan en claro en el disco; zram o swap sobre LUKS lo evitarian"
  fi
  if ((${#safe[@]})); then
    report_info "swap cifrada o en RAM (zram): ${safe[*]}"
  fi
}

# usage: boot_audit_loader -> sin contrasena, "init=/bin/sh" en el arranque da root
boot_audit_loader() {
  local lilo grub
  lilo=$(sysroot_path /etc/lilo.conf)
  grub=$(sysroot_path /boot/grub/grub.cfg)
  if [[ -e "$lilo" ]]; then
    if [[ ! -r "$lilo" ]]; then
      report_skip "sin root no se lee /etc/lilo.conf"
    elif grep -qE '^[[:space:]]*password[[:space:]]*=' "$lilo"; then
      report_pass "lilo con contrasena"
    else
      report_warn "lilo sin contrasena: anade 'password=...' y 'restricted' (y chmod 600 /etc/lilo.conf): sin ella, 'init=/bin/sh' en el arranque da root"
    fi
  elif [[ -e "$grub" ]]; then
    if [[ ! -r "$grub" ]]; then
      report_skip "sin root no se lee /boot/grub/grub.cfg"
    elif grep -qE '^[[:space:]]*set[[:space:]]+superusers=' "$grub" && grep -qE '^[[:space:]]*password(_pbkdf2)?[[:space:]]' "$grub"; then
      report_pass "grub con contrasena (superusers)"
    else
      report_warn "grub sin contrasena: cualquiera edita la entrada y arranca con init=/bin/sh (grub-mkpasswd-pbkdf2 + superusers en /etc/grub.d/40_custom)"
    fi
  elif compgen -G "$(sysroot_path /boot/efi/EFI)/*/elilo.conf" >/dev/null; then
    report_info "elilo no admite contrasena: protege el firmware (UEFI) con contrasena y cifra el disco"
  fi
}

boot_audit_secure_boot() {
  local file value
  has_runtime && [[ -d "$SLACKSEC_SYS/firmware/efi" ]] || return 0
  file=$(compgen -G "$SLACKSEC_SYS/firmware/efi/efivars/SecureBoot-*" | head -n1) || true
  [[ -n "$file" && -r "$file" ]] || return 0
  value=$(od -An -tu1 -j4 -N1 "$file" 2>/dev/null | tr -d ' ')
  if [[ "$value" == 1 ]]; then
    report_pass "Secure Boot activo"
  else
    report_info "Secure Boot desactivado (habitual en Slackware, que no firma su kernel): compensalo con contrasena de firmware y disco cifrado"
  fi
}

# usage: boot_audit_physical -> USB y sesion desatendida (el grupo docker da
# root a quien tenga tu sesion abierta)
boot_audit_physical() {
  local passwd name uid home rc
  local -a unlocked=()
  if [[ -x "$(sysroot_path /usr/bin/usbguard)" || -x "$(sysroot_path /usr/sbin/usbguard-daemon)" ]]; then
    if [[ -x "$(sysroot_path /etc/rc.d/rc.usbguard)" ]]; then
      report_pass "USBGuard instalado y activo"
    else
      report_info "USBGuard instalado pero rc.usbguard no esta activo"
    fi
  else
    report_info "sin USBGuard: cualquier dispositivo USB que se conecte se acepta (teclados falsos, almacenamiento)"
  fi
  passwd=$(sysroot_path /etc/passwd)
  [[ -r "$passwd" ]] || return 0
  while IFS=: read -r name _ uid _ _ home _; do
    [[ "$uid" =~ ^[0-9]+$ ]] || continue
    ((uid >= 1000 && uid != 65534)) || continue
    rc=$(sysroot_path "$home/.config/kscreenlockerrc")
    if [[ -r "$rc" ]] && grep -qiE '^[[:space:]]*Autolock[[:space:]]*=[[:space:]]*false' "$rc"; then unlocked+=("$name"); fi
  done <"$passwd"
  if ((${#unlocked[@]})); then
    report_warn "bloqueo automatico de pantalla desactivado en KDE para: ${unlocked[*]}"
  fi
}

# usage: boot_audit_kernel_state -> protecciones del kernel que solo se ven en
# marcha: lockdown, firma de modulos obligatoria y modulos externos cargados
boot_audit_kernel_state() {
  local file value tainted
  has_runtime || return 0
  file=$SLACKSEC_SYS/kernel/security/lockdown
  if [[ -r "$file" ]]; then
    value=$(<"$file")
    value=${value#*[}
    value=${value%%]*}
    if [[ "$value" == none ]]; then
      report_info "lockdown del kernel desactivado: root puede modificar el kernel en marcha (/dev/mem, kexec, modulos sin firmar). Opcional: lockdown=integrity en el arranque"
    else
      report_pass "lockdown del kernel: $value"
    fi
  fi
  file=$SLACKSEC_SYS/module/module/parameters/sig_enforce
  if [[ -r "$file" ]]; then
    if [[ "$(<"$file")" == Y ]]; then
      report_pass "solo se cargan modulos firmados (sig_enforce)"
    else
      report_info "el kernel acepta modulos sin firmar (CONFIG_MODULE_SIG_FORCE o module.sig_enforce=1 lo impiden)"
    fi
  fi
  file=$SLACKSEC_PROC_SYS/kernel/tainted
  [[ -r "$file" ]] || return 0
  tainted=$(<"$file")
  [[ "$tainted" =~ ^[0-9]+$ ]] || return 0
  # bits de /proc/sys/kernel/tainted: 0 propietario, 12 fuera del arbol, 13 sin firmar
  if ((tainted & (1 << 13))); then
    report_warn "hay modulos del kernel SIN FIRMAR cargados (tainted=$tainted): comprueba cuales con 'dmesg | grep -i taint'"
  elif ((tainted & ((1 << 0) | (1 << 12)))); then
    report_info "hay modulos externos o propietarios cargados (tainted=$tainted): nvidia, VirtualBox, ZFS... corren con todos los privilegios del kernel"
  else
    report_pass "sin modulos externos ni sin firmar cargados"
  fi
}

boot_audit() {
  section "Arranque, disco y acceso fisico"
  boot_audit_cpu
  boot_audit_kernel_state
  boot_audit_disk
  boot_audit_swap
  boot_audit_loader
  boot_audit_secure_boot
  boot_audit_physical
}
