# shellcheck shell=bash
# Reinicios pendientes tras actualizar (como needrestart, solo informativo):
#   - el kernel en marcha no es el mas reciente instalado en /lib/modules
#   - procesos que siguen usando bibliotecas que el paquete ya ha sustituido en
#     disco (/proc/PID/maps con "(deleted)"): siguen con la version vieja,
#     arreglos de seguridad incluidos, hasta que se reinician
# Solo con el sistema en marcha (has_runtime). Sin root solo se ven tus procesos.

# usage: restart_audit_kernel -> INFO si hay un kernel instalado mas nuevo
restart_audit_kernel() {
  local running newest
  has_runtime && [[ -r "$SLACKSEC_PROC/sys/kernel/osrelease" ]] || return 0
  read -r running <"$SLACKSEC_PROC/sys/kernel/osrelease" || return 0
  [[ -d "$(sysroot_path /lib/modules)" ]] || return 0
  # find puede fallar (un directorio ilegible): con pipefail mataria el audit
  newest=$({ find "$(sysroot_path /lib/modules)" -mindepth 1 -maxdepth 1 -type d -printf '%f\n' 2>/dev/null || true; } | sort -V | tail -n1)
  [[ -n "$newest" && "$newest" != "$running" ]] || return 0
  if [[ -d "$(sysroot_path "/lib/modules/$running")" ]]; then
    report_info "kernel en marcha $running; el mas reciente instalado es $newest: reinicia para usarlo"
  else
    report_info "kernel en marcha $running sin sus modulos en /lib/modules (el instalado es $newest): no podra cargar modulos nuevos (USB, sistemas de ficheros...) hasta reiniciar"
  fi
}

# usage: restart_deleted_libs -> "comm[pid]<TAB>bibliotecas" de los procesos que
# usan una biblioteca borrada o sustituida en disco
# Solo nombres de biblioteca (libfoo.so, libfoo.so.1.2): /etc/ld.so.cache tambien
# sale "(deleted)" porque ldconfig lo reescribe en cada arranque (rc.M)
restart_deleted_libs() {
  local maps pid comm libs
  local -a files=()
  for maps in "$SLACKSEC_PROC"/[0-9]*/maps; do
    if [[ -r "$maps" ]]; then files+=("$maps"); fi
  done
  ((${#files[@]})) || return 0
  # Una sola pasada por todos los maps: "pid<TAB>bibliotecas"
  { awk '
    function flush() { if (out != "") print pid "\t" out }
    FNR == 1 { flush(); pid = FILENAME; sub(/\/maps$/, "", pid); sub(/.*\//, "", pid); out = ""; split("", seen) }
    $NF == "(deleted)" && $6 ~ /^\// && $6 ~ /\.so(\.[0-9]+)*$/ && $6 !~ /^\/(memfd:|dev\/)/ {
      n = split($6, p, "/")
      if (!seen[p[n]]++) out = out (out == "" ? "" : " ") p[n]
    }
    END { flush() }' "${files[@]}" 2>/dev/null || true; } |
    while IFS=$'\t' read -r pid libs; do
      comm=$(cat "$SLACKSEC_PROC/$pid/comm" 2>/dev/null) || comm='?'
      printf '%s[%s]\t%s\n' "$comm" "$pid" "$libs"
    done
}

# usage: restart_audit_libs -> INFO con los procesos que conviene reiniciar
restart_audit_libs() {
  local found total note=''
  has_runtime || return 0
  found=$(restart_deleted_libs)
  [[ -n "$found" ]] || return 0
  total=$(wc -l <<<"$found")
  is_root || note=' (sin root, solo tus procesos)'
  report_info "$total procesos usan bibliotecas ya actualizadas en disco$note: siguen con la version vieja hasta que los reinicies (o reinicies el equipo); los primeros 30:"
  head -n 30 <<<"$found" | awk -F'\t' '{ printf "%s: %s\n", $1, $2 }' | indent_lines
}

restart_audit() {
  restart_audit_kernel
  restart_audit_libs
}
