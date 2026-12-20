# shellcheck shell=bash
# /etc/fstab: lo que se montara en el proximo arranque. "Opciones de montaje"
# (lib/system.sh) mira lo que hay montado ahora; esto, lo que queda escrito.
# Solo lectura. Depende de system_wanted_mount_opts (lib/system.sh).

# usage: fstab_entries -> "dispositivo punto tipo opciones" de las lineas activas
fstab_entries() {
  local fstab
  fstab=$(sysroot_path /etc/fstab)
  [[ -r "$fstab" ]] || return 0
  awk '!/^[[:space:]]*(#|$)/ && NF >= 4 { print $1, $2, $3, $4 }' "$fstab"
}

# usage: fstab_nfs_mounts -> punto de montaje de cada linea NFS activa (nfs,
# nfs4; tambien las noauto, que se montan a mano con "mount PUNTO")
fstab_nfs_mounts() {
  fstab_entries | awk '$3 == "nfs" || $3 == "nfs4" { print $2 }'
}

# usage: fstab_opt_set OPCIONES OPCION -> 0 si OPCION (nodev, nosuid...) queda
# activa. Como mount(8): gana la ultima; "user" y "users" implican nodev, nosuid
# y noexec, pero un dev, suid o exec posterior lo deshace ("user,exec")
fstab_opt_set() {
  local word state=0
  local -a words=()
  IFS=, read -r -a words <<<"$1"
  for word in "${words[@]}"; do
    case "$word" in
      "$2") state=1 ;;
      "${2#no}") state=0 ;;
      user | users)
        case "$2" in nodev | nosuid | noexec) state=1 ;; esac
        ;;
    esac
  done
  ((state))
}

# usage: fstab_missing_opts OPCIONES "nodev nosuid..." -> las que faltan
fstab_missing_opts() {
  local opt
  local -a wanted=() missing=()
  read -r -a wanted <<<"$2"
  for opt in "${wanted[@]}"; do
    fstab_opt_set "$1" "$opt" || missing+=("$opt")
  done
  printf '%s\n' "${missing[*]}"
}

fstab_audit() {
  local dev mnt fstype opts wanted missing
  local -A seen=()
  [[ -r "$(sysroot_path /etc/fstab)" ]] || return 0
  section "/etc/fstab (proximo arranque)"
  while read -r dev mnt fstype opts; do
    seen[$mnt]=1
    case "$mnt" in
      /tmp | /var/tmp | /dev/shm) wanted=$(system_wanted_mount_opts "$mnt") ;;
      /home) wanted="nodev nosuid" ;;
      *)
        # Lo que viene de otra maquina o de un dispositivo extraible no debe
        # poder traer binarios SUID ni ficheros de dispositivo
        case "$fstype" in
          nfs | nfs4 | cifs | smb3 | sshfs | fuse.sshfs | vfat | exfat | ntfs | ntfs3 | iso9660 | udf) wanted="nodev nosuid" ;;
          *) continue ;;
        esac
        ;;
    esac
    missing=$(fstab_missing_opts "$opts" "$wanted")
    if [[ -n "$missing" ]]; then
      report_warn "fstab: $mnt ($fstype) sin ${missing// /,}: anadelo a sus opciones"
    else
      report_pass "fstab: $mnt con ${wanted// /,}"
    fi
  done < <(fstab_entries)

  [[ -n "${seen[/tmp]:-}" ]] || report_info "fstab: /tmp no tiene linea propia. Propuesta: tmpfs /tmp tmpfs defaults,nodev,nosuid,mode=1777 0 0"
  [[ -n "${seen[/dev/shm]:-}" ]] || report_info "fstab: /dev/shm no tiene linea propia. Propuesta: tmpfs /dev/shm tmpfs defaults,nodev,nosuid,noexec 0 0"
}
