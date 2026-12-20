# shellcheck shell=bash
# Cliente NFSv3 ("slacksec install nfs" y su auditoria). Para montar NFSv3 hacen
# falta rpcbind (puerto 111) y rpc.statd, y el kernel abre lockd. El servidor
# los usa para avisar: de un bloqueo que se libera (lockd) y de que se ha
# reiniciado (statd). statd y lockd cogen un puerto al azar en cada arranque,
# asi que el cortafuegos no puede abrirlos solo al servidor; con puertos fijos
# si: una regla de ufw para el servidor y el resto de la red no llega.
#   - /etc/default/rpc (lo lee rc.rpc): RPC_STATD_PORT, RPC_STATD_OUTGOING_PORT,
#     LOCKD_TCP_PORT y LOCKD_UDP_PORT, con los valores de su propio ejemplo
#   - /etc/modprobe.d: los mismos puertos para lockd si es un modulo (rc.rpc los
#     pone con sysctl, que solo existe con lockd ya cargado)
#   - /etc/ufw/applications.d/slacksec-nfs-client: perfil de ufw con esos
#     puertos, para "ufw allow from SERVIDOR to any app slacksec-nfs-client"
# Depende de conf_edit_settings (lib/editconf.sh), fstab_entries y
# fstab_nfs_mounts (lib/fstab.sh) y ufw_detected (lib/ufw.sh).

readonly NFS_RPC_DEFAULTS=/etc/default/rpc
readonly NFS_RC=/etc/rc.d/rc.rpc
readonly NFS_LOCKD_MODPROBE=/etc/modprobe.d/slacksec-nfs-lockd.conf
readonly NFS_UFW_APP=slacksec-nfs-client
readonly NFS_UFW_APP_FILE=/etc/ufw/applications.d/slacksec-nfs-client
readonly NFS_NOTE='puertos fijos para NFS (slacksec install nfs)'
# Los del ejemplo comentado de /etc/default/rpc de Slackware
readonly NFS_STATD_PORT=32766
readonly NFS_STATD_OUT_PORT=32765
readonly NFS_LOCKD_PORT=32768

# usage: nfs_client_installed -> 0 si estan rpcbind y rpc.statd (nfs-utils)
nfs_client_installed() {
  [[ -x "$(sysroot_path /sbin/rpcbind)" && -x "$(sysroot_path /sbin/rpc.statd)" ]]
}

# usage: nfs_edit_rpc_defaults DESTINO CONFIGS -> /etc/default/rpc con los
# puertos fijos (lo demas queda como estaba)
nfs_edit_rpc_defaults() {
  printf '%s\t%s\n' RPC_STATD_PORT "$NFS_STATD_PORT" RPC_STATD_OUTGOING_PORT "$NFS_STATD_OUT_PORT" \
    LOCKD_TCP_PORT "$NFS_LOCKD_PORT" LOCKD_UDP_PORT "$NFS_LOCKD_PORT" |
    conf_edit_settings "$1" = "$NFS_NOTE"
}

# usage: nfs_lockd_modprobe DESTINO CONFIGS -> opciones del modulo lockd
nfs_lockd_modprobe() {
  printf '# %s - instalado por "slacksec install nfs". Puertos fijos de lockd\n' "$NFS_LOCKD_MODPROBE"
  printf '# cuando es un modulo (rc.rpc los pone con sysctl, pero ese ajuste solo\n'
  printf '# existe con lockd ya cargado). Los mismos que en /etc/default/rpc.\n'
  printf 'options lockd nlm_tcpport=%s nlm_udpport=%s\n' "$NFS_LOCKD_PORT" "$NFS_LOCKD_PORT"
}

# usage: nfs_ufw_app_conf DESTINO CONFIGS -> perfil de ufw con los puertos a
# los que el servidor NFS tiene que llegar
nfs_ufw_app_conf() {
  printf '# %s - instalado por "slacksec install nfs".\n' "$NFS_UFW_APP_FILE"
  printf '# Abrelo solo a tu servidor NFS: ufw allow from IP to any app %s\n' "$NFS_UFW_APP"
  printf '[%s]\n' "$NFS_UFW_APP"
  printf 'title=Cliente NFSv3: avisos del servidor\n'
  printf 'description=rpcbind (111), rpc.statd (%s) y lockd (%s) con los puertos fijos de slacksec install nfs\n' \
    "$NFS_STATD_PORT" "$NFS_LOCKD_PORT"
  printf 'ports=111,%s,%s/tcp|111,%s,%s/udp\n' "$NFS_STATD_PORT" "$NFS_LOCKD_PORT" "$NFS_STATD_PORT" "$NFS_LOCKD_PORT"
}

# usage: nfs_precheck CONFIGS -> /etc/default/rpc sigue siendo shell valido
nfs_precheck() {
  local file cand
  file=$(sysroot_path "$NFS_RPC_DEFAULTS")
  [[ -r "$file" ]] || return 0
  cand=$(mktemp)
  tmp_register "$cand"
  nfs_edit_rpc_defaults "$file" "$1" >"$cand"
  sh -n "$cand" 2>/dev/null || die "el $NFS_RPC_DEFAULTS generado no es shell valido (sh -n): no se instala nada"
  rm -f -- "$cand"
}

# usage: nfs_rpc_get VARIABLE -> valor de la ultima VARIABLE= activa de /etc/default/rpc
nfs_rpc_get() {
  local file
  file=$(sysroot_path "$NFS_RPC_DEFAULTS")
  [[ -r "$file" ]] || return 0
  awk -v k="$1" 'index($0, k "=") == 1 { v = substr($0, length(k) + 2) } END { gsub(/["'"'"']/, "", v); print v }' "$file"
}

# usage: nfs_servers -> IP de los servidores NFS: los montados ahora (addr= de
# /proc/mounts) y los de /etc/fstab (resueltos, en el sistema en marcha)
nfs_servers() {
  local host ip
  {
    if has_runtime && [[ -r "$SLACKSEC_PROC/mounts" ]]; then
      awk '$3 == "nfs" || $3 == "nfs4" { if (match($4, /(^|,)addr=[^,]+/)) { a = substr($4, RSTART, RLENGTH); sub(/.*addr=/, "", a); print a } }' \
        "$SLACKSEC_PROC/mounts"
    fi
    while read -r host _; do
      host=${host%%:*}
      if [[ "$host" =~ ^[0-9.]+$ || "$host" == *:* ]]; then
        printf '%s\n' "$host"
      elif is_live_system && ip=$(getent hosts "$host" 2>/dev/null); then
        printf '%s\n' "${ip%% *}"
      fi
    done < <(fstab_entries | awk '$3 == "nfs" || $3 == "nfs4" { print $1 }')
  } | awk 'NF && !seen[$0]++'
}

# usage: nfs_ufw_rules -> /etc/ufw/user.rules y user6.rules que se pueden leer
nfs_ufw_rules() {
  local file
  for file in /etc/ufw/user.rules /etc/ufw/user6.rules; do
    file=$(sysroot_path "$file")
    if [[ -r "$file" ]]; then printf '%s\n' "$file"; fi
  done
}

# Condicion de awk: linea "### tuple ### accion proto dport dst sport src
# [dapp sapp] dir" de una regla de entrada que deja pasar (allow, allow_log,
# allow_log-all; dir "in" o "in_INTERFAZ")
# shellcheck disable=SC2016  # es una condicion de awk, no de bash
readonly NFS_AWK_ALLOW_IN='$1 == "###" && $2 == "tuple" && $4 ~ /^allow(_log(-all)?)?$/ && $NF ~ /^in(_|$)/'

# usage: nfs_ufw_app_sources FICHERO... -> origen de cada regla de entrada
# "allow ... app slacksec-nfs-client" (0.0.0.0/0 y ::/0 incluidos)
nfs_ufw_app_sources() {
  (($#)) || return 0
  awk -v app="$NFS_UFW_APP" "$NFS_AWK_ALLOW_IN"' {
      for (i = 5; i <= NF; i++) if ($i == app) { print $(i - 1); break }
    }' "$@" | awk '!seen[$0]++'
}

# usage: nfs_ufw_sources FICHERO... -> los origenes de nfs_ufw_app_sources que
# limitan algo (0.0.0.0/0 y ::/0 son cualquier sitio)
nfs_ufw_sources() {
  nfs_ufw_app_sources "$@" | awk '$0 != "0.0.0.0/0" && $0 != "::/0"'
}

# usage: nfs_ufw_open_111 FICHERO... -> 0 si ufw deja llegar al 111 (rpcbind)
# desde cualquier sitio
nfs_ufw_open_111() {
  (($#)) || return 1
  awk "$NFS_AWK_ALLOW_IN"' && ($9 == "0.0.0.0/0" || $9 == "::/0") {
      n = split($6, p, ",")
      for (i = 1; i <= n; i++) if (p[i] == "111") found = 1
    }
    END { exit !found }' "$@"
}

# usage: nfs_in_use_reason -> por que hace falta rc.rpc ("" si no se sabe): los
# montajes NFS de /etc/fstab o la regla de ufw para el servidor NFS
nfs_in_use_reason() {
  local mounts sources
  local -a rules=()
  mounts=$(fstab_nfs_mounts | paste -sd' ')
  if [[ -n "$mounts" ]]; then
    printf 'lo usan los montajes NFS de /etc/fstab (%s)\n' "$mounts"
    return 0
  fi
  mapfile -t rules < <(nfs_ufw_rules)
  sources=$(nfs_ufw_sources "${rules[@]}" | paste -sd' ')
  if [[ -n "$sources" ]]; then
    printf 'lo usa el cliente NFS (ufw deja llegar a %s solo desde %s)\n' "$NFS_UFW_APP" "$sources"
  elif [[ -n "$(nfs_ufw_app_sources "${rules[@]}")" ]]; then
    printf 'lo usa el cliente NFS (ufw deja llegar a %s desde cualquier sitio)\n' "$NFS_UFW_APP"
  fi
}

# usage: nfs_rpc_forced -> 0 si rc.inet2 arranca rc.rpc aunque no sea
# ejecutable: lo hace si se puede leer y /etc/fstab tiene una linea sin
# comentar con la palabra nfs (grep -v '^#' | grep -w nfs; nfs4 no cuenta)
nfs_rpc_forced() {
  local fstab
  fstab=$(sysroot_path /etc/fstab)
  [[ -r "$(sysroot_path "$NFS_RC")" && -r "$fstab" ]] || return 1
  awk '!/^#/ && /(^|[^[:alnum:]_])nfs([^[:alnum:]_]|$)/ { found = 1 } END { exit !found }' "$fstab"
}

# usage: nfs_rpc_starts -> 0 si rc.rpc arranca con el sistema (+x o por fstab)
nfs_rpc_starts() {
  [[ -x "$(sysroot_path "$NFS_RC")" ]] || nfs_rpc_forced
}

# usage: nfs_ufw_hint -> el comando de ufw con los servidores NFS que se ven
nfs_ufw_hint() {
  local servers
  servers=$(nfs_servers)
  awk -v app="$NFS_UFW_APP" '{ printf "%sufw allow from %s to any app %s", sep, $0, app; sep = "; " }' \
    <<<"${servers:-<IP del servidor NFS>}"
}

# usage: nfs_audit_ports -> statd y lockd con puerto fijo (y el que usa lockd ahora)
nfs_audit_ports() {
  local statd lockd now
  statd=$(nfs_rpc_get RPC_STATD_PORT)
  lockd=$(nfs_rpc_get LOCKD_TCP_PORT)
  if [[ -z "$statd" || -z "$lockd" ]]; then
    report_info "rpc.statd y lockd cogen un puerto al azar en cada arranque: el cortafuegos no puede abrirlos solo a tu servidor NFS. slacksec install --apply nfs los fija (statd $NFS_STATD_PORT, lockd $NFS_LOCKD_PORT)"
    return 0
  fi
  report_pass "puertos fijos en $NFS_RPC_DEFAULTS: rpc.statd $statd, lockd $lockd"
  if has_runtime && [[ -r "$SLACKSEC_PROC_SYS/fs/nfs/nlm_tcpport" ]]; then
    read -r now <"$SLACKSEC_PROC_SYS/fs/nfs/nlm_tcpport" || now=''
    if [[ -n "$now" && "$now" != 0 && "$now" != "$lockd" ]]; then
      report_info "lockd usa ahora el puerto $now, no $lockd: se aplica con los NFS desmontados y /etc/rc.d/rc.rpc restart (o al reiniciar)"
    fi
  fi
}

# usage: nfs_audit_ufw -> que ufw solo deje llegar al servidor NFS
nfs_audit_ufw() {
  local sources
  local -a rules=()
  ufw_detected || return 0
  mapfile -t rules < <(nfs_ufw_rules)
  if ((${#rules[@]} == 0)); then
    report_skip "sin root no se lee /etc/ufw/user.rules (reglas para el servidor NFS)"
    return 0
  fi
  if nfs_ufw_open_111 "${rules[@]}"; then
    report_warn "ufw deja llegar a rpcbind (puerto 111) desde cualquier sitio: borra esa regla (ufw status numbered; ufw delete N) y abre solo a tu servidor: $(nfs_ufw_hint)"
    return 0
  fi
  sources=$(nfs_ufw_sources "${rules[@]}" | paste -sd' ')
  if [[ -n "$sources" ]]; then
    report_pass "ufw deja llegar los avisos NFS (rpcbind, statd, lockd) solo desde: $sources"
  else
    report_info "ufw no deja llegar los avisos del servidor NFS: un bloqueo que espera no se entera de que se ha liberado y, si el servidor se reinicia, no se recuperan. Tras slacksec install --apply nfs: $(nfs_ufw_hint)"
  fi
}

nfs_audit() {
  section "NFS (cliente)"
  if ! nfs_client_installed; then
    report_skip "rpcbind y rpc.statd no estan instalados (nfs-utils)"
    return 0
  fi
  if ! nfs_rpc_starts; then
    report_pass "rc.rpc desactivado: rpcbind y rpc.statd no arrancan"
    return 0
  fi
  if [[ ! -x "$(sysroot_path "$NFS_RC")" ]]; then
    report_info "rc.rpc sin permiso de ejecucion, pero rc.inet2 lo arranca igual: /etc/fstab tiene montajes NFS"
  fi
  nfs_audit_ports
  nfs_audit_ufw
}
