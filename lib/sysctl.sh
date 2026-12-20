# shellcheck shell=bash
# Auditoria y aplicacion de parametros sysctl.

# Claves net.ipvX.conf.* que el kernel evalua por interfaz (all OR iface o
# solo iface), asi que fijar "all"/"default" no protege interfaces existentes.
SYSCTL_PER_IFACE_KEYS=(
  ipv4:accept_redirects
  ipv4:secure_redirects
  ipv4:send_redirects
  ipv6:accept_ra
  ipv6:accept_redirects
)

# usage: sysctl_parse_conf FILE
# Imprime "<optional 0|1> <clave.con.puntos> <valor normalizado>" por entrada.
sysctl_parse_conf() {
  local file=$1 line optional key value
  local -a value_words
  [[ -r "$file" ]] || {
    log_error "no se puede leer $file"
    return 1
  }
  while IFS= read -r line || [[ -n "$line" ]]; do
    line="${line%%[#;]*}"
    [[ "$line" == *=* ]] || continue
    key="${line%%=*}"
    value="${line#*=}"
    key="${key//[[:space:]]/}"
    read -r -a value_words <<<"$value"
    value="${value_words[*]}"
    optional=0
    if [[ "$key" == -* ]]; then
      optional=1
      key="${key#-}"
    fi
    [[ -n "$key" ]] || continue
    printf '%s %s %s\n' "$optional" "${key//\//.}" "$value"
  done <"$file"
}

# usage: sysctl_key_path KEY -> ruta en /proc/sys
sysctl_key_path() {
  printf '%s/%s\n' "$SLACKSEC_PROC_SYS" "${1//./\/}"
}

# usage: sysctl_read_value PATH -> valor con espacios normalizados
sysctl_read_value() {
  local -a words
  read -r -a words <"$1" || true
  printf '%s\n' "${words[*]}"
}

# usage: sysctl_audit_file FILE
sysctl_audit_file() {
  local file=$1 optional key want path have
  while read -r optional key want; do
    path=$(sysctl_key_path "$key")
    if [[ ! -e "$path" ]]; then
      if ((optional)); then
        report_info "$key no existe en este kernel (opcional)"
      else
        report_fail "$key no existe en este kernel: marca la clave con '-' o quitala"
      fi
      continue
    fi
    if [[ ! -r "$path" ]]; then
      report_info "$key no legible sin root"
      continue
    fi
    have=$(sysctl_read_value "$path")
    if [[ "$have" == "$want" ]]; then
      report_pass "$key = $want"
    else
      report_fail "$key = $have (esperado $want)"
    fi
  done < <(sysctl_parse_conf "$file")
}

# usage: sysctl_wanted_value FILE FAMILY KEY -> valor de conf.all/default o vacio
sysctl_wanted_value() {
  local file=$1 family=$2 name=$3 optional key value found=''
  while read -r optional key value; do
    case "$key" in
      "net.${family}.conf.all.${name}") found=$value ;;
      "net.${family}.conf.default.${name}") [[ -n "$found" ]] || found=$value ;;
    esac
  done < <(sysctl_parse_conf "$file")
  printf '%s\n' "$found"
}

# usage: sysctl_list_ifaces FAMILY -> interfaces reales (sin all/default)
sysctl_list_ifaces() {
  local dir
  for dir in "$SLACKSEC_PROC_SYS/net/$1/conf"/*; do
    [[ -d "$dir" ]] || continue
    case "${dir##*/}" in all | default) continue ;; esac
    printf '%s\n' "${dir##*/}"
  done
}

# usage: sysctl_audit_ifaces FILE
sysctl_audit_ifaces() {
  local file=$1 entry family name want iface path have
  local -a bad
  for entry in "${SYSCTL_PER_IFACE_KEYS[@]}"; do
    family=${entry%%:*}
    name=${entry#*:}
    want=$(sysctl_wanted_value "$file" "$family" "$name")
    [[ -n "$want" ]] || continue
    bad=()
    while read -r iface; do
      path="$SLACKSEC_PROC_SYS/net/$family/conf/$iface/$name"
      [[ -r "$path" ]] || continue
      # A la interfaz de bucle no le llegan Router Advertisements: su valor no importa
      if [[ "$iface" == lo && "$name" == accept_ra ]]; then continue; fi
      have=$(sysctl_read_value "$path")
      [[ "$have" == "$want" ]] || bad+=("$iface=$have")
    done < <(sysctl_list_ifaces "$family")
    if ((${#bad[@]})); then
      report_fail "net.$family.conf.<iface>.$name != $want en: ${bad[*]}. 'all' y 'default' no cambian las interfaces que ya existen: slacksec install --apply sysctl lo aplica ahora e instala rc.sysctl-ifaces para los arranques"
    else
      report_pass "net.$family.conf.<iface>.$name = $want en todas las interfaces"
    fi
  done
}

# usage: sysctl_audit_overrides FILE OTHER MOTIVO -> avisa de las claves de FILE
# que OTHER fija con otro valor (OTHER se aplica despues y gana)
sysctl_audit_overrides() {
  local file=$1 other=$2 reason=$3 key value
  [[ -r "$other" ]] || return 0
  declare -A ours=()
  while read -r _ key value; do
    ours[$key]=$value
  done < <(sysctl_parse_conf "$file")
  while read -r _ key value; do
    if [[ -n "${ours[$key]+x}" && "${ours[$key]}" != "$value" ]]; then
      report_warn "${other#"$SLACKSEC_SYSROOT"} fija $key = $value y pisa el valor ${ours[$key]} ($reason)"
    fi
  done < <(sysctl_parse_conf "$other")
}

# Directorios de "sysctl --system" (procps-ng, sysctl.c) en orden de prioridad
readonly SYSCTL_SYSTEM_DIRS=(/etc/sysctl.d /run/sysctl.d /usr/local/lib/sysctl.d /usr/lib/sysctl.d /lib/sysctl.d)

# usage: sysctl_files_after NOMBRE -> ficheros que "sysctl --system" aplica
# despues de /etc/sysctl.d/NOMBRE, en orden. Como procps-ng: los *.conf de
# SYSCTL_SYSTEM_DIRS, uno por nombre (gana el del primer directorio, aunque sea
# un enlace a /dev/null que lo anula), ordenados por nombre (strcmp), y
# /etc/sysctl.conf al final
sysctl_files_after() {
  local ours=$1 dir file name conf
  local -A path_of=()
  for dir in "${SYSCTL_SYSTEM_DIRS[@]}"; do
    for file in "$(sysroot_path "$dir")"/*.conf; do
      [[ -e "$file" || -L "$file" ]] || continue
      name=${file##*/}
      [[ -n "${path_of[$name]+x}" ]] || path_of[$name]=$file
    done
  done
  while IFS= read -r name; do
    file=${path_of[$name]}
    if [[ -f "$file" && -r "$file" ]]; then printf '%s\n' "$file"; fi
  done < <(for name in "${!path_of[@]}"; do
    if [[ "$name" != "$ours" ]]; then printf '%s\n' "$name"; fi
  done | LC_ALL=C sort | LC_ALL=C awk -v ours="$ours" '$0 > ours')
  conf=$(sysroot_path /etc/sysctl.conf)
  if [[ -f "$conf" ]]; then printf '%s\n' "$conf"; fi
}

# usage: sysctl_audit FILE
sysctl_audit() {
  local other
  section "sysctl (kernel en marcha vs $(basename "$1"))"
  if has_runtime; then
    sysctl_audit_file "$1"
    sysctl_audit_ifaces "$1"
  else
    report_skip "se omite con --root: /proc/sys es el del kernel del anfitrion (solo se revisan ficheros)"
  fi
  while IFS= read -r other; do
    if [[ "$other" == "$(sysroot_path /etc/sysctl.conf)" ]]; then
      sysctl_audit_overrides "$1" "$other" "se lee al final"
    else
      sysctl_audit_overrides "$1" "$other" "sysctl --system lo aplica despues"
    fi
  done < <(sysctl_files_after "$(basename "$1")")
  sysctl_audit_ifaces_hook
}

# usage: sysctl_ifaces_hooked -> 0 si rc.local llama a rc.sysctl-ifaces
sysctl_ifaces_hooked() {
  grep -qsE '^[^#]*rc\.sysctl-ifaces' "$(sysroot_path /etc/rc.d/rc.local)"
}

# usage: sysctl_audit_ifaces_hook -> instalado no basta: si nada lo llama al
# arrancar, las interfaces que ya existian se quedan con los valores de serie
sysctl_audit_ifaces_hook() {
  local script
  script=$(sysroot_path /etc/rc.d/rc.sysctl-ifaces)
  if [[ ! -e "$script" ]]; then
    report_warn "falta /etc/rc.d/rc.sysctl-ifaces: en cada arranque las interfaces vuelven a aceptar redirects (slacksec install --apply sysctl)"
    return 0
  fi
  if [[ ! -x "$script" ]]; then
    report_warn "/etc/rc.d/rc.sysctl-ifaces no es ejecutable: chmod 755"
  elif sysctl_ifaces_hooked; then
    report_pass "rc.sysctl-ifaces se ejecuta al arrancar (rc.local)"
  else
    report_warn "rc.sysctl-ifaces esta instalado pero nada lo llama al arrancar. Anade a /etc/rc.d/rc.local: [ -x /etc/rc.d/rc.sysctl-ifaces ] && /etc/rc.d/rc.sysctl-ifaces"
  fi
}

# usage: sysctl_live_mismatches FILE -> claves de FILE que el kernel no tiene
# con ese valor ("clave = actual (esperado X)"); vacio si todo coincide
sysctl_live_mismatches() {
  local optional key want path have
  while read -r optional key want; do
    path=$(sysctl_key_path "$key")
    if [[ ! -e "$path" ]]; then
      ((optional)) || printf '%s no existe en este kernel\n' "$key"
      continue
    fi
    [[ -r "$path" ]] || continue
    have=$(sysctl_read_value "$path")
    [[ "$have" == "$want" ]] || printf '%s = %s (esperado %s)\n' "$key" "$have" "$want"
  done < <(sysctl_parse_conf "$1")
}

# usage: sysctl_apply_live FILE -> carga el fichero, propaga por interfaz y
# comprueba que el kernel ha quedado con esos valores (no basta con que
# "sysctl -p" no proteste: -e calla las claves que fallan)
sysctl_apply_live() {
  local file=$1 entry family name want iface bad
  if ! command -v sysctl >/dev/null 2>&1; then
    log_error "no hay comando sysctl (procps): los valores se aplicaran al reiniciar"
    return 0
  fi
  sysctl -e -q -p "$file" || log_error "sysctl -p devolvio error: revisa la salida"
  for entry in "${SYSCTL_PER_IFACE_KEYS[@]}"; do
    family=${entry%%:*}
    name=${entry#*:}
    want=$(sysctl_wanted_value "$file" "$family" "$name")
    [[ -n "$want" ]] || continue
    while read -r iface; do
      sysctl -q -w "net/$family/conf/$iface/$name=$want" ||
        log_error "no se pudo fijar net/$family/conf/$iface/$name"
    done < <(sysctl_list_ifaces "$family")
  done
  bad=$(sysctl_live_mismatches "$file")
  if [[ -n "$bad" ]]; then
    log_error "sysctl: $(grep -c . <<<"$bad") claves no han quedado con el valor del fichero (otro fichero o un programa las fija?):"
    printf '    %s\n' "${bad//$'\n'/$'\n    '}" >&2
  else
    log_info "  sysctl aplicado en caliente y comprobado: el kernel tiene los valores del fichero"
  fi
}
