# shellcheck shell=bash
# Edicion de ficheros de configuracion sin borrar nada (Postfix, /etc/default/rpc,
# avahi-daemon.conf): una linea activa con otro valor se comenta ("# [slacksec]
# NOTA, antes:") y debajo va la nueva; un parametro que no estaba se anade
# junto a su ejemplo comentado. Aplicarlo otra vez no cambia lo que ya esta.

# usage: ... | conf_edit_settings FICHERO SEP NOTA [spaced] -> FICHERO con cada
# "clave<TAB>valor" de la entrada aplicado. SEP es "=" (main.cf, ficheros de
# variables de shell) o ":" (aliases). Con "=", "spaced" escribe "clave = valor"
# (main.cf); sin el, "clave=valor" (shell). NOTA va en el comentario "# [slacksec]".
#   - la ultima definicion activa con otro valor se comenta y la nueva va debajo
#   - si no hay ninguna, la nueva va tras su ejemplo comentado (#clave ...) o,
#     si tampoco lo hay, al final
# Los valores llegan por la entrada (con awk -v se perderian sus "\").
conf_edit_settings() {
  local file=$1 sep=$2 note=$3 format=${4:-tight} settings
  settings=$(cat)
  if [[ -z "$settings" ]]; then
    cat -- "$file"
    return 0
  fi
  printf '%s\n' "$settings" | awk -v sep="$sep" -v note="$note" -v format="$format" '
    function norm(s) { gsub(/[ \t]+/, " ", s); sub(/^ /, "", s); sub(/ $/, "", s); return s }
    # clave de una definicion activa ("" si la linea no lo es)
    function keyof(line, k) {
      if (line == "" || line ~ /^[ \t#]/) return ""
      k = line
      if (sep == "=") { if (k !~ /^[A-Za-z0-9_.-]+[ \t]*=/) return ""; sub(/[ \t]*=.*/, "", k) }
      else { if (k !~ /^[^ \t:#]+[ \t]*:/) return ""; sub(/[ \t]*:.*/, "", k) }
      return tolower(k)
    }
    function valof(line, v) {
      v = line
      if (sep == "=") sub(/^[^=]*=/, "", v); else sub(/^[^:]*:/, "", v)
      return v
    }
    function newline(k, eq) {
      if (sep != "=") return name[k] ":\t" want[k]
      eq = format == "spaced" ? " = " : "="
      return want[k] == "" && format == "spaced" ? name[k] " =" : name[k] eq want[k]
    }
    FNR == 1 { fileno++ }
    fileno == 1 {
      k = $0; sub(/\t.*/, "", k); v = $0; sub(/^[^\t]*\t/, "", v)
      name[tolower(k)] = k; want[tolower(k)] = v; order[++n] = tolower(k)
      next
    }
    # Primera pasada: ultima definicion activa de cada clave y su ejemplo comentado
    fileno == 2 {
      k = keyof($0)
      if (k != "") {
        cur = k; start = FNR
        if (k in want) { last[k] = FNR; val[k] = valof($0) }
        ex_cur = ""; next
      }
      if ($0 ~ /^[ \t]+[^ \t]/ && cur != "") {
        if ((cur in want) && last[cur] == start) { val[cur] = val[cur] " " $0; lastend[cur] = FNR }
        next
      }
      cur = ""
      if ($0 ~ /^#/) {
        k = $0; sub(/^#[ \t]*/, "", k); k = keyof(k)
        if (k in want) { ex[k] = FNR; ex_cur = k; next }
        if ($0 ~ /^#\t/ && ex_cur != "") { ex[ex_cur] = FNR; next }
      }
      ex_cur = ""
      next
    }
    # Que cambiar: al empezar la segunda pasada o, con FICHERO vacio (sin
    # pasadas), en END
    function plan(i, k) {
      planned = 1
      for (i = 1; i <= n; i++) {
        k = order[i]
        if (k in last) { if (norm(val[k]) != norm(want[k])) replace[last[k]] = k }
        else if (k in ex) insert[ex[k]] = insert[ex[k]] "# [slacksec] " note "\n" newline(k) "\n"
        else append = append newline(k) "\n"
      }
    }
    fileno == 3 && !planned { plan() }
    # Segunda pasada: la salida
    fileno == 3 {
      cont = ($0 ~ /^[ \t]+[^ \t]/)
      if (pending != "" && !cont) { printf "%s", pending; pending = ""; inrep = 0 }
      if (FNR in replace) {
        print "# [slacksec] " note ", antes:"
        print "#" $0
        inrep = 1; pending = newline(replace[FNR]) "\n"
        next
      }
      if (inrep && cont) { print "#" $0; next }
      print
      if (FNR in insert) printf "%s", insert[FNR]
    }
    END {
      if (!planned) plan()
      printf "%s", pending
      if (append != "") printf "%s# [slacksec] %s\n%s", (fileno == 3 ? "\n" : ""), note, append
    }' - "$file" "$file"
}

# usage: ... | conf_edit_ini FICHERO NOTA -> FICHERO (INI con [secciones], como
# avahi-daemon.conf) con cada "seccion<TAB>clave<TAB>valor" de la entrada:
#   - la ultima "clave=" activa de la seccion con otro valor se comenta y la
#     nueva va debajo
#   - si no hay ninguna, la nueva va tras su ejemplo comentado (#clave=) de la
#     seccion; si tampoco, al final de la seccion; sin la seccion, al final
conf_edit_ini() {
  local file=$1 note=$2 settings
  settings=$(cat)
  if [[ -z "$settings" ]]; then
    cat -- "$file"
    return 0
  fi
  printf '%s\n' "$settings" | awk -v note="$note" '
    function trim(s) { sub(/^[ \t]+/, "", s); sub(/[ \t]+$/, "", s); return s }
    function header(line, s) { s = line; if (s !~ /^[ \t]*\[[^]]+\]/) return ""; sub(/^[ \t]*\[/, "", s); sub(/\].*/, "", s); return trim(s) }
    function keyof(line, k) { if (line !~ /^[A-Za-z0-9_.-]+[ \t]*=/) return ""; k = line; sub(/[ \t]*=.*/, "", k); return k }
    FNR == 1 { fileno++; sec = "" }
    fileno == 1 {
      split($0, f, "\t"); k = f[1] SUBSEP f[2]
      want[k] = f[3]; key[k] = f[2]; secof[k] = f[1]; order[++n] = k
      next
    }
    fileno == 2 {
      h = header($0)
      if (h != "") { sec = h; seen[sec] = 1; endof[sec] = FNR; next }
      if (sec != "" && $0 !~ /^[ \t]*$/) endof[sec] = FNR
      k = keyof($0)
      if (k != "" && ((sec SUBSEP k) in want)) { last[sec SUBSEP k] = FNR; val[sec SUBSEP k] = $0; sub(/^[^=]*=/, "", val[sec SUBSEP k]) }
      if ($0 ~ /^#/) { k = $0; sub(/^#[ \t]*/, "", k); k = keyof(k); if (k != "" && ((sec SUBSEP k) in want)) ex[sec SUBSEP k] = FNR }
      next
    }
    # Que cambiar: al empezar la segunda pasada o, con FICHERO vacio, en END
    function plan(i, k, line) {
      planned = 1
      for (i = 1; i <= n; i++) {
        k = order[i]; line = key[k] "=" want[k]
        if (k in last) { if (trim(val[k]) != want[k]) replace[last[k]] = line }
        else if (k in ex) insert[ex[k]] = insert[ex[k]] "# [slacksec] " note "\n" line "\n"
        else if (secof[k] in seen) insert[endof[secof[k]]] = insert[endof[secof[k]]] "# [slacksec] " note "\n" line "\n"
        else { if (!(secof[k] in added)) append = append "\n[" secof[k] "]\n"; added[secof[k]] = 1; append = append "# [slacksec] " note "\n" line "\n" }
      }
    }
    fileno == 3 && !planned { plan() }
    fileno == 3 {
      if (FNR in replace) { print "# [slacksec] " note ", antes:"; print "#" $0; print replace[FNR] }
      else print
      if (FNR in insert) printf "%s", insert[FNR]
    }
    END {
      if (!planned) { plan(); sub(/^\n/, "", append) }
      printf "%s", append
    }' - "$file" "$file"
}
