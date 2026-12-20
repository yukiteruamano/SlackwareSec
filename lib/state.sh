# shellcheck shell=bash
# Datos propios de slacksec en el equipo (no son configuracion del sistema):
#   /etc/slacksec/aceptados           avisos aceptados ("slacksec accept")
#   /var/lib/slacksec/audit/anterior  resultado de la ultima "audit --save"
# Depende de lib/common.sh (REPORT_*, loose_paths).

readonly STATE_ACCEPT_FILE=/etc/slacksec/aceptados
readonly STATE_AUDIT_FILE=/var/lib/slacksec/audit/anterior
# Un texto aceptado mas corto aceptaria avisos que no se querian aceptar
readonly STATE_ACCEPT_MIN=8
# Linea de STATE_AUDIT_FILE que dice que la auditoria guardada incluia --deep
readonly STATE_DEEP_MARK='# deep'

# usage: state_accept_load -> carga en REPORT_ACCEPT_LIST los textos aceptados.
# Se ignora un fichero que alguien distinto de root pueda cambiar: le bastaria
# para esconder avisos.
state_accept_load() {
  local file loose line
  file=$(sysroot_path "$STATE_ACCEPT_FILE")
  [[ -r "$file" ]] || return 0
  loose=$(loose_paths "$file" "$(dirname "$file")")
  if [[ -n "$loose" ]]; then
    log_info "  AVISO: se ignoran los avisos aceptados: ${loose//"$SLACKSEC_SYSROOT"/} no es de root o lo puede modificar otro usuario"
    return 0
  fi
  while IFS= read -r line || [[ -n "$line" ]]; do
    [[ ! "$line" =~ ^[[:space:]]*(#|$) ]] || continue
    REPORT_ACCEPT_LIST+=("$line")
  done <"$file"
  if ((${#REPORT_ACCEPT_LIST[@]})); then
    log_info "  ${#REPORT_ACCEPT_LIST[@]} avisos aceptados en $STATE_ACCEPT_FILE: salen como [ACEPTADO] y no cuentan"
  fi
}

# usage: state_accept_header -> cabecera de un fichero de aceptados nuevo
state_accept_header() {
  cat <<'EOF'
# Avisos aceptados de "slacksec audit". Un WARN o FAIL que contenga una de
# estas lineas (texto literal, distingue mayusculas) sale como [ACEPTADO] y no
# cuenta en el resumen. Se gestiona con:
#   slacksec accept TEXTO | accept --remove TEXTO | accept --list
EOF
}

# usage: state_accept_list -> los textos aceptados, numerados
state_accept_list() {
  local file
  file=$(sysroot_path "$STATE_ACCEPT_FILE")
  if [[ ! -r "$file" ]] || ! grep -qvE '^[[:space:]]*(#|$)' "$file"; then
    log_info "ningun aviso aceptado ($STATE_ACCEPT_FILE)"
    return 0
  fi
  grep -vE '^[[:space:]]*(#|$)' "$file" | awk '{ printf "  %2d. %s\n", NR, $0 }'
}

# usage: state_accept_change add|remove TEXTO -> anade o quita un texto, de
# forma atomica. Solo root (en el sistema en marcha).
state_accept_change() {
  local action=$1 text=$2 file tmp
  require_root_for_live
  [[ -n "${text//[[:space:]]/}" && "$text" != *$'\n'* ]] || die "el texto debe ser una sola linea no vacia"
  # state_accept_load tomaria esa linea por un comentario: no se aplicaria nunca
  [[ ! "$text" =~ ^[[:space:]]*# ]] || die "el texto no puede empezar por #: se leeria como un comentario"
  file=$(sysroot_path "$STATE_ACCEPT_FILE")
  mkdir -p -- "$(dirname "$file")"
  state_lock "$(dirname "$file")"
  tmp=$(mktemp "$file.slacksec.XXXXXX")
  tmp_register "$tmp"
  if [[ -e "$file" ]]; then cat -- "$file" >"$tmp"; else state_accept_header >"$tmp"; fi
  if [[ "$action" == add ]]; then
    ((${#text} >= STATE_ACCEPT_MIN)) ||
      die "texto demasiado corto (minimo $STATE_ACCEPT_MIN caracteres): aceptaria avisos de mas. Copia una parte distintiva del mensaje"
    if grep -qxF -- "$text" "$tmp"; then
      log_info "ya estaba aceptado: $text"
      return 0
    fi
    printf '%s\n' "$text" >>"$tmp"
    log_info "aceptado: $text"
  else
    grep -qxF -- "$text" "$tmp" || die "no esta en la lista (slacksec accept --list): $text"
    # ENVIRON y no -v: -v interpreta las "\" del texto y no lo encontraria
    T="$text" awk '$0 != ENVIRON["T"]' "$file" >"$tmp"
    log_info "ya no se acepta: $text"
  fi
  chmod 0644 -- "$tmp"
  mv -f -- "$tmp" "$file"
}

# usage: state_lock DIR -> espera (10 s como mucho) a que ninguna otra
# ejecucion cambie los ficheros de DIR; el bloqueo dura hasta salir. Sin flock
# no se bloquea.
state_lock() {
  local fd
  command -v flock >/dev/null 2>&1 || return 0
  exec {fd}>"$1/.lock"
  flock -w 10 "$fd" || die "otra ejecucion de slacksec esta cambiando $1 (bloqueo $1/.lock): espera a que termine"
}

# usage: state_findings -> REPORT_FINDINGS, una por linea y sin repetir
state_findings() {
  ((${#REPORT_FINDINGS[@]})) || return 0
  printf '%s\n' "${REPORT_FINDINGS[@]}" | LC_ALL=C sort -u
}

# usage: state_format_findings -> lineas "NIVEL<TAB>seccion<TAB>texto" legibles
state_format_findings() {
  awk -F'\t' '{
    if ($1 == "PUERTO") printf "    [PUERTO] %s\n", $3
    else printf "    [%s] %s: %s\n", $1, $2, $3
  }'
}

# usage: state_without_section TITULO -> la entrada sin los avisos de esa seccion
state_without_section() {
  T="$1" awk -F'\t' '$2 != ENVIRON["T"]'
}

# usage: state_audit_compare DEEP -> que avisos y puertos abiertos a la red son
# nuevos o han desaparecido desde la ultima "audit --save". DEEP: no vacio si
# esta auditoria incluye --deep. Si solo una de las dos lo incluye, el analisis
# profundo no se compara: sus avisos saldrian como nuevos o como corregidos.
state_audit_compare() {
  local deep=$1 file when saved now new gone note='' saved_deep=''
  file=$(sysroot_path "$STATE_AUDIT_FILE")
  [[ -r "$file" ]] || return 0
  when=$(sed -n '1s/^# //p' "$file")
  if grep -qxF -- "$STATE_DEEP_MARK" "$file"; then saved_deep=1; fi
  saved=$(grep -v '^#' "$file" || true)
  now=$(state_findings)
  if [[ "${deep:+1}" != "$saved_deep" ]]; then
    saved=$(state_without_section "$SYSTEM_DEEP_SECTION" <<<"$saved")
    now=$(state_without_section "$SYSTEM_DEEP_SECTION" <<<"$now")
    note=', sin el analisis profundo: solo una de las dos usa --deep'
  fi
  new=$(LC_ALL=C comm -13 <(printf '%s\n' "$saved" | grep . || true) <(printf '%s\n' "$now" | grep . || true))
  gone=$(LC_ALL=C comm -23 <(printf '%s\n' "$saved" | grep . || true) <(printf '%s\n' "$now" | grep . || true))
  printf '\n%sCambios desde la auditoria guardada (%s%s):%s\n' "$C_BOLD" "${when:-?}" "$note" "$C_RESET"
  if [[ -z "$new$gone" ]]; then
    printf '  ninguno\n'
    return 0
  fi
  if [[ -n "$new" ]]; then
    printf '  NUEVOS: %d\n' "$(wc -l <<<"$new")"
    state_format_findings <<<"$new"
  fi
  if [[ -n "$gone" ]]; then
    printf '  Ya no aparecen: %d\n' "$(wc -l <<<"$gone")"
    state_format_findings <<<"$gone"
  fi
}

# usage: state_audit_save DEEP -> guarda los avisos y puertos de esta auditoria
# para compararlos en la siguiente (solo root; directorio 0700). DEEP: no
# vacio si incluye --deep.
state_audit_save() {
  local deep=$1 file tmp
  require_root_for_live
  file=$(sysroot_path "$STATE_AUDIT_FILE")
  mkdir -p -- "$(dirname "$file")"
  chmod 0700 -- "$(dirname "$file")"
  tmp=$(mktemp "$file.XXXXXX")
  tmp_register "$tmp"
  {
    printf '# %s\n' "$(date '+%Y-%m-%d %H:%M')"
    if [[ -n "$deep" ]]; then printf '%s\n' "$STATE_DEEP_MARK"; fi
    state_findings
  } >"$tmp"
  chmod 0600 -- "$tmp"
  mv -f -- "$tmp" "$file"
  printf '\nAuditoria guardada en %s: la proxima mostrara lo que cambie.\n' "$STATE_AUDIT_FILE"
}
