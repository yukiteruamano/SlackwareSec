# shellcheck shell=bash
# Copias de seguridad de todo lo que slacksec sobrescribe, rollback y restore.
#
# Cada operacion que escribe (install --apply, restore, rollback) crea antes de
# tocar nada (y con un bloqueo: solo una a la vez)
#   $SYSROOT/var/lib/slacksec/backups/<id>/      (raiz 0700, id = AAAAMMDD-HHMMSS)
#     KIND        install | restore | rollback (las copias sin KIND son install)
#     MANIFEST    lineas "<estado> <ruta>": SAVED (habia fichero, guardado en
#                 files/), NEW (no existia) o NEWDIR (directorio que no existia:
#                 se borra al deshacer si queda vacio)
#     SHA256SUMS  "<sha256>  <ruta>" de cada fichero SAVED: antes de deshacer se
#                 comprueba que la copia no esta danada ni modificada
#     files/      los ficheros SAVED con su ruta original
# Las rutas del MANIFEST son las del sistema destino (sin SLACKSEC_SYSROOT).
#
# El original de una ruta (el que devuelve restore) es su entrada en la copia
# "install" mas antigua que la contiene: las posteriores ya guardan versiones
# de slacksec.
#
# Si la operacion se corta a medias (error, Ctrl-C), backup_abort devuelve lo ya
# cambiado a como estaba: o se aplica todo o no se aplica nada.

BACKUP_DIR=''
BACKUP_LOCK_FD=''
# 1 mientras hay una operacion a medias que backup_abort debe deshacer
BACKUP_ACTIVE=0
# id de la ultima copia que se ha conservado (para los mensajes de bin/slacksec)
BACKUP_LAST_ID=''

backup_root() {
  sysroot_path /var/lib/slacksec/backups
}

# usage: backup_valid_id ID
backup_valid_id() {
  [[ "$1" =~ ^[0-9]{8}-[0-9]{6}$ ]]
}

# usage: backup_valid_path PATH -> ruta absoluta y sin ".." (no sale de la raiz)
backup_valid_path() {
  [[ "$1" == /* && "$1" != *..* ]]
}

# usage: backup_require_readable -> sin root la raiz (0700) no se puede leer
backup_require_readable() {
  local root
  root=$(backup_root)
  if [[ -d "$root" && ! -r "$root" ]]; then
    die "no puedes leer $root: ejecutalo como root"
  fi
}

# usage: backup_create KIND -> crea una copia vacia y la deja en BACKUP_DIR
backup_create() {
  local root try
  root=$(backup_root)
  mkdir -p "$root" || die "no se puede crear $root: sin copia de seguridad no se cambia nada"
  chmod 700 "$root"
  # Dos operaciones a la vez mezclarian sus copias: el bloqueo dura hasta salir.
  if [[ -z "$BACKUP_LOCK_FD" ]] && command -v flock >/dev/null 2>&1; then
    exec {BACKUP_LOCK_FD}>"$root/.lock"
    flock -n "$BACKUP_LOCK_FD" || die "otra ejecucion de slacksec esta cambiando el sistema (bloqueo $root/.lock): espera a que termine"
  fi
  # El id es por segundo: si otra operacion acaba de usarlo, espera al siguiente.
  for try in 1 2 3; do
    BACKUP_DIR="$root/$(date +%Y%m%d-%H%M%S)"
    mkdir "$BACKUP_DIR" 2>/dev/null && break
    ((try < 3)) || die "no se pudo crear la copia ${BACKUP_DIR##*/}"
    sleep 1
  done
  printf '%s\n' "$1" >"$BACKUP_DIR/KIND"
  : >"$BACKUP_DIR/MANIFEST"
  : >"$BACKUP_DIR/SHA256SUMS"
  BACKUP_ACTIVE=1
}

# usage: backup_discard_empty -> borra BACKUP_DIR si no llego a guardar nada
backup_discard_empty() {
  rm -f -- "$BACKUP_DIR/MANIFEST" "$BACKUP_DIR/KIND" "$BACKUP_DIR/SHA256SUMS"
  rmdir -- "$BACKUP_DIR" 2>/dev/null || true
}

# usage: backup_finish -> cierra la operacion: 0 si BACKUP_DIR guardo algo; si
# esta vacia la borra y da 1
backup_finish() {
  BACKUP_ACTIVE=0
  if [[ -s "$BACKUP_DIR/MANIFEST" ]]; then
    BACKUP_LAST_ID=${BACKUP_DIR##*/}
    return 0
  fi
  backup_discard_empty
  return 1
}

# usage: backup_sha256 FILE -> suma (vacio si no hay sha256sum)
backup_sha256() {
  command -v sha256sum >/dev/null 2>&1 || return 0
  sha256sum -- "$1" | cut -d' ' -f1
}

# usage: backup_save DEST -> guarda DEST (ruta real, con SYSROOT) en BACKUP_DIR
# antes de cambiarlo. Si la copia no es identica al original, aborta.
backup_save() {
  local dest=$1 path=${1#"$SLACKSEC_SYSROOT"} dir
  if [[ ! -e "$dest" ]]; then
    printf 'NEW %s\n' "$path" >>"$BACKUP_DIR/MANIFEST"
    dir=$(dirname "$path")
    while [[ "$dir" != / && ! -d "$(sysroot_path "$dir")" ]]; do
      printf 'NEWDIR %s\n' "$dir" >>"$BACKUP_DIR/MANIFEST"
      dir=$(dirname "$dir")
    done
    return 0
  fi
  mkdir -p "$BACKUP_DIR/files$(dirname "$path")" || die "no se pudo preparar la copia de $path: no se cambia nada mas"
  cp -a -- "$dest" "$BACKUP_DIR/files$path" || die "no se pudo copiar $path: no se cambia nada mas"
  cmp -s -- "$dest" "$BACKUP_DIR/files$path" || die "la copia de $path no coincide con el original: no se cambia nada mas"
  printf '%s  %s\n' "$(backup_sha256 "$BACKUP_DIR/files$path")" "$path" >>"$BACKUP_DIR/SHA256SUMS"
  printf 'SAVED %s\n' "$path" >>"$BACKUP_DIR/MANIFEST"
}

# usage: backup_verify BACKUP -> muere, antes de tocar nada, si la copia no
# sirve para deshacer: lineas no validas, ficheros que faltan o que ya no son
# los que se guardaron
backup_verify() {
  local backup=$1 id=${1##*/} state path want have
  while read -r state path; do
    backup_valid_path "$path" || die "copia $id: ruta no valida en el MANIFEST ($path); no se cambia nada"
    case "$state" in
      NEW | NEWDIR) continue ;;
      SAVED) ;;
      *) die "copia $id: linea de MANIFEST no valida ($state $path); no se cambia nada" ;;
    esac
    [[ -f "$backup/files$path" ]] || die "copia $id: falta el fichero guardado de $path; no se cambia nada"
    [[ -r "$backup/SHA256SUMS" ]] || continue
    want=$(awk -v p="$path" '{ sum = $1; sub(/^[^ ]+  /, ""); if ($0 == p) found = sum } END { print found }' "$backup/SHA256SUMS")
    have=$(backup_sha256 "$backup/files$path")
    if [[ -n "$want" && -n "$have" && "$want" != "$have" ]]; then
      die "copia $id: el fichero guardado de $path esta danado o lo han modificado (no coincide con su SHA-256); no se cambia nada"
    fi
  done <"$backup/MANIFEST"
}

# usage: backup_matches BACKUP STATE PATH -> 0 si PATH ya esta como lo guardo BACKUP
backup_matches() {
  local backup=$1 state=$2 dest
  dest=$(sysroot_path "$3")
  case "$state" in
    SAVED) [[ -e "$dest" ]] && cmp -s -- "$backup/files$3" "$dest" ;;
    NEW) [[ ! -e "$dest" ]] ;;
    NEWDIR) [[ ! -d "$dest" ]] ;;
    *) return 1 ;;
  esac
}

# usage: backup_put_back BACKUP STATE PATH -> devuelve PATH al estado guardado.
# El fichero se sustituye de forma atomica (temporal + mv), con el modo y el
# propietario que tenia.
backup_put_back() {
  local backup=$1 state=$2 path=$3 dest tmp
  if ! backup_valid_path "$path"; then
    log_error "ruta no valida en el MANIFEST: $path"
    return 1
  fi
  dest=$(sysroot_path "$path")
  case "$state" in
    SAVED)
      mkdir -p "$(dirname "$dest")" || return 1
      tmp=$(mktemp "$dest.slacksec.XXXXXX") || return 1
      tmp_register "$tmp"
      if ! cp -a -- "$backup/files$path" "$tmp" || ! mv -f -- "$tmp" "$dest"; then
        log_error "no se pudo restaurar $path"
        return 1
      fi
      log_info "  restaurado $path"
      ;;
    NEW)
      rm -f -- "$dest" || {
        log_error "no se pudo eliminar $path"
        return 1
      }
      log_info "  eliminado $path (no existia antes)"
      ;;
    *)
      log_error "linea de MANIFEST no valida: $state $path"
      return 1
      ;;
  esac
}

# usage: ... | backup_remove_dirs -> borra los directorios (rutas sin SYSROOT,
# una por linea) que slacksec creo, del mas profundo al menos, si estan vacios
backup_remove_dirs() {
  local path
  while read -r path; do
    backup_valid_path "$path" || continue
    if rmdir -- "$(sysroot_path "$path")" 2>/dev/null; then log_info "  eliminado $path/ (no existia antes)"; fi
  done < <(awk '{ print length($0), $0 }' | sort -rn | cut -d' ' -f2-)
}

# usage: backup_abort -> si una operacion se ha cortado a medias, devuelve lo
# que ya habia cambiado a como estaba (en orden inverso). Lo llama on_exit
# (bin/slacksec) cuando se sale con error. No falla nunca: informa.
backup_abort() {
  local state path failed=0 i
  local -a lines=() dirs=()
  ((BACKUP_ACTIVE)) || return 0
  BACKUP_ACTIVE=0
  if [[ ! -s "$BACKUP_DIR/MANIFEST" ]]; then
    backup_discard_empty
    return 0
  fi
  log_error "operacion interrumpida: se deshace lo que ya habia cambiado (copia ${BACKUP_DIR##*/})"
  mapfile -t lines <"$BACKUP_DIR/MANIFEST"
  for ((i = ${#lines[@]} - 1; i >= 0; i--)); do
    read -r state path <<<"${lines[i]}"
    if [[ "$state" == NEWDIR ]]; then
      dirs+=("$path")
    elif ! backup_matches "$BACKUP_DIR" "$state" "$path"; then
      backup_put_back "$BACKUP_DIR" "$state" "$path" || failed=1
    fi
  done
  if ((${#dirs[@]})); then printf '%s\n' "${dirs[@]}" | backup_remove_dirs || true; fi
  if ((failed)); then
    log_error "no se pudo deshacer todo: repitelo con 'slacksec rollback ${BACKUP_DIR##*/}'"
  else
    log_error "deshecho: el sistema queda como estaba antes de esta ejecucion"
  fi
}

# usage: backup_ids -> ids con MANIFEST, del mas antiguo al mas reciente
backup_ids() {
  local dir id
  for dir in "$(backup_root)"/*/; do
    id=$(basename "$dir")
    if backup_valid_id "$id" && [[ -f "$dir/MANIFEST" ]]; then printf '%s\n' "$id"; fi
  done
}

# usage: backup_kind ID -> install | restore | rollback
backup_kind() {
  local file
  file="$(backup_root)/$1/KIND"
  if [[ -r "$file" ]]; then cat -- "$file"; else printf 'install\n'; fi
}

# usage: backup_originals -> "<id> <estado> <ruta>" del original de cada ruta
backup_originals() {
  local id state path
  declare -A seen=()
  while read -r id; do
    [[ $(backup_kind "$id") == install ]] || continue
    while read -r state path; do
      [[ -n "$path" && -z "${seen[$path]+x}" ]] || continue
      seen[$path]=1
      printf '%s %s %s\n' "$id" "$state" "$path"
    done <"$(backup_root)/$id/MANIFEST"
  done < <(backup_ids)
}

# usage: ... | backup_filter_paths [RUTA...] -> lineas "<id> <estado> <ruta>"
# cuya ruta esta en la lista, mas los NEWDIR que las contienen (sin RUTAS, todas)
backup_filter_paths() {
  if (($# == 0)); then
    cat
    return 0
  fi
  awk '
    NR == FNR { want[$0] = 1; next }
    ($3 in want) { print; next }
    $2 == "NEWDIR" { for (w in want) if (index(w, $3 "/") == 1) { print; break } }' <(printf '%s\n' "$@") -
}

# usage: backup_later_touching ID -> copias posteriores a ID que tocaron alguno
# de sus ficheros: deshacer ID tambien se lleva esos cambios
backup_later_touching() {
  local id=$1 other
  while read -r other; do
    [[ "$other" > "$id" ]] || continue
    if grep -qxFf <(grep -vE '^NEWDIR ' "$(backup_root)/$id/MANIFEST" | cut -d' ' -f2-) \
      <(cut -d' ' -f2- "$(backup_root)/$other/MANIFEST"); then
      printf '%s\n' "$other"
    fi
  done < <(backup_ids)
}

# usage: backup_list -> cada copia con su tipo, fecha y, por fichero, si
# deshacerla cambiaria algo ahora
backup_list() {
  local id kind state path mark note
  backup_require_readable
  if [[ -z $(backup_ids) ]]; then
    log_info "No hay copias de seguridad."
    return 0
  fi
  log_info "Cada copia guarda como estaban los ficheros ANTES de esa operacion."
  log_info "  ~ rollback lo cambiaria    = ya esta como en la copia"
  while read -r id; do
    kind=$(backup_kind "$id")
    note=''
    if [[ "$kind" != install ]]; then note="  ($kind: estado previo a ese $kind)"; fi
    printf '\n%s  %s-%s-%s %s:%s:%s  %s%s\n' "$id" "${id:0:4}" "${id:4:2}" "${id:6:2}" \
      "${id:9:2}" "${id:11:2}" "${id:13:2}" "$kind" "$note"
    while read -r state path; do
      mark='~'
      if backup_matches "$(backup_root)/$id" "$state" "$path"; then mark='='; fi
      printf '  %s %s %s\n' "$mark" "$state" "$path"
    done <"$(backup_root)/$id/MANIFEST"
  done < <(backup_ids)
}

# usage: backup_rollback ID [DRY(0|1)] -> deshace una copia concreta. Antes
# comprueba que la copia esta integra y guarda el estado actual de lo que
# cambie (otra copia, de tipo rollback): lo editado a mano despues no se pierde.
backup_rollback() {
  local id=$1 dry=${2:-0} backup state path later pending=0
  local -a dirs=()
  backup_valid_id "$id" || die "id de copia no valido: $id (slacksec list-backups)"
  backup_require_readable
  backup="$(backup_root)/$id"
  [[ -f "$backup/MANIFEST" ]] || die "no existe la copia $id (slacksec list-backups)"
  backup_verify "$backup"
  later=$(backup_later_touching "$id" | paste -sd' ' -)
  if [[ -n "$later" ]]; then
    log_info "Aviso: copias posteriores tocaron los mismos ficheros ($later): deshacer $id tambien deshace esos cambios."
  fi
  if ((dry)); then
    log_info "Modo simulacion: no se escribe nada (quita --dry-run para deshacer)."
  else
    require_root_for_live
    backup_create rollback
  fi
  while read -r state path; do
    if [[ "$state" == NEWDIR ]]; then
      dirs+=("$path")
    elif backup_matches "$backup" "$state" "$path"; then
      log_info "  = $path (ya esta asi)"
    elif ((dry)); then
      pending=$((pending + 1))
      if [[ "$state" == NEW ]]; then log_info "  - $path (se eliminaria: no existia)"; else log_info "  ~ $path (se restauraria)"; fi
    else
      backup_save "$(sysroot_path "$path")"
      backup_put_back "$backup" "$state" "$path"
    fi
  done <"$backup/MANIFEST"
  if ((dry)); then
    log_info "$pending fichero(s) cambiarian."
    return 0
  fi
  if ((${#dirs[@]})); then printf '%s\n' "${dirs[@]}" | backup_remove_dirs; fi
  if backup_finish; then
    log_info "Rollback $id completado. Estado anterior en la copia $BACKUP_LAST_ID (deshacer: slacksec rollback $BACKUP_LAST_ID)."
    log_info "Recarga lo afectado (sysctl --system, rc.sshd restart...)."
  else
    log_info "Rollback $id: nada que cambiar, todo esta ya como en esa copia."
  fi
}

# usage: backup_restore_all DRY(0|1) [RUTA...] -> devuelve a su original todo
# lo que slacksec haya cambiado (o solo esas RUTAS). Guarda antes el estado
# actual (deshacer: rollback).
backup_restore_all() {
  local dry=$1 entry id state path pending=0
  local -a originals=() dirs=()
  local -A verified=()
  shift
  backup_require_readable
  mapfile -t originals < <(backup_originals | backup_filter_paths "$@")
  if ((${#originals[@]} == 0)); then
    log_info "No hay cambios de slacksec que restaurar."
    return 0
  fi
  # Todas las copias de las que se va a leer, integras antes de tocar nada
  for entry in "${originals[@]}"; do
    read -r id _ <<<"$entry"
    [[ -z "${verified[$id]+x}" ]] || continue
    verified[$id]=1
    backup_verify "$(backup_root)/$id"
  done
  if ((dry)); then
    log_info "Modo simulacion: no se escribe nada (quita --dry-run para restaurar)."
  else
    require_root_for_live
    backup_create restore
  fi

  for entry in "${originals[@]}"; do
    read -r id state path <<<"$entry"
    if [[ "$state" == NEWDIR ]]; then
      dirs+=("$path")
    elif backup_matches "$(backup_root)/$id" "$state" "$path"; then
      log_info "  = $path (ya esta como el original)"
    elif ((dry)); then
      pending=$((pending + 1))
      if [[ "$state" == NEW ]]; then log_info "  - $path (se eliminaria: no existia)"; else log_info "  ~ $path (se restauraria desde la copia $id)"; fi
    else
      backup_save "$(sysroot_path "$path")"
      backup_put_back "$(backup_root)/$id" "$state" "$path"
    fi
  done
  if ((!dry && ${#dirs[@]})); then printf '%s\n' "${dirs[@]}" | backup_remove_dirs; fi

  if ((dry)); then
    log_info "$pending fichero(s) cambiarian."
  elif backup_finish; then
    printf '\nRestaurado. Estado anterior en la copia %s (deshacer: slacksec rollback %s)\n' "$BACKUP_LAST_ID" "$BACKUP_LAST_ID"
    log_info "Los valores ya cargados en el kernel siguen hasta reiniciar o recargar (sysctl --system, rc.sshd restart...)."
  else
    printf '\nNada que restaurar: todo esta como el original.\n'
  fi
}
