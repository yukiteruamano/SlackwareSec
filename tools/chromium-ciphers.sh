#!/bin/bash
# chromium-ciphers.sh - Quita de Chrome, Chromium y Brave las suites TLS 1.2
# debiles (CBC con SHA-1 y RSA estatico, sin forward secrecy).
#
# Chromium no tiene fichero de configuracion ni directiva para esto: lee la
# lista de suites desactivadas de la preferencia "ssl.cipher_suites.blacklist"
# de su fichero "Local State" (el estado de todo el navegador, no el
# "Preferences" de cada perfil). Este script escribe esa preferencia.
#
# Es por usuario: ejecutalo con TU usuario, no como root, y con los navegadores
# cerrados (al salir reescriben el fichero y pisarian el cambio).
set -euo pipefail

# Codigos IANA: ECDHE-RSA-AES-CBC-SHA (0xc013, 0xc014), RSA-AES-GCM (0x009c,
# 0x009d) y RSA-AES-CBC-SHA (0x002f, 0x0035). Quedan las 9 suites AEAD con
# forward secrecy, las mismas que deja slacksec en Firefox.
readonly SUITES="0xc013 0xc014 0x009c 0x009d 0x002f 0x0035"
readonly BACKUP_SUFFIX=.antes-de-slacksec

# "Nombre|directorio de datos" (relativo a $HOME) de cada navegador conocido
readonly BROWSERS=(
  "Chrome (Flatpak)|.var/app/com.google.Chrome/config/google-chrome"
  "Chrome|.config/google-chrome"
  "Chromium (Flatpak)|.var/app/org.chromium.Chromium/config/chromium"
  "Chromium|.config/chromium"
  "Brave (Flatpak)|.var/app/com.brave.Browser/config/BraveSoftware/Brave-Browser"
  "Brave|.config/BraveSoftware/Brave-Browser"
)

usage() {
  cat <<EOF
uso: chromium-ciphers.sh [--check | --undo]

  (sin opciones)  Desactiva las suites debiles en los navegadores que encuentre.
                  Guarda antes una copia de cada "Local State" ($BACKUP_SUFFIX).
  --check         Solo muestra el estado de cada navegador. No cambia nada.
  --undo          Quita la preferencia: el navegador vuelve a sus suites de serie.

Suites que se desactivan: $SUITES
EOF
}

die() {
  printf 'chromium-ciphers.sh: error: %s\n' "$*" >&2
  exit 1
}

# usage: is_running DIR -> 0 si un navegador tiene abierto ese directorio de
# datos. Chromium deja un enlace SingletonLock -> "equipo-PID" mientras esta en
# marcha, y si se cierra mal el enlace se queda. Fuera de Flatpak se comprueba
# que ese PID sigue vivo; dentro de Flatpak el PID es el del sandbox y no se
# puede comprobar desde fuera, asi que se da por abierto.
is_running() {
  local lock=$1/SingletonLock pid
  [[ -L "$lock" ]] || return 1
  [[ "$1" != */.var/app/* ]] || return 0
  pid=$(readlink -- "$lock")
  pid=${pid##*-}
  [[ "$pid" =~ ^[0-9]+$ ]] || return 0
  [[ -d "/proc/$pid" ]]
}

# usage: edit_state ACCION FICHERO -> ACCION = check | apply | undo
# check imprime "ok", "falta" (no tiene todas las suites) o "nada" (sin lista).
# apply y undo imprimen el JSON nuevo. Sale con 3 si el fichero no es JSON valido.
edit_state() {
  python3 - "$1" "$2" "$SUITES" <<'EOF'
import json
import sys

action, path, wanted = sys.argv[1], sys.argv[2], sys.argv[3].split()
try:
    with open(path, encoding="utf-8") as handle:
        state = json.load(handle)
    if not isinstance(state, dict):
        raise ValueError("no es un objeto JSON")
except (OSError, ValueError) as error:
    sys.stderr.write(f"{path}: {error}\n")
    sys.exit(3)

suites = state.get("ssl", {}).get("cipher_suites", {}) if isinstance(state.get("ssl"), dict) else {}
current = suites.get("blacklist") if isinstance(suites, dict) else None

if action == "check":
    if not isinstance(current, list) or not current:
        print("nada")
    elif {s.lower() for s in wanted} <= {str(s).lower() for s in current}:
        print("ok")
    else:
        print("falta")
    sys.exit(0)

if action == "apply":
    # Se conserva lo que el usuario ya tuviera desactivado
    merged = [str(s) for s in current] if isinstance(current, list) else []
    known = {s.lower() for s in merged}
    merged += [s for s in wanted if s.lower() not in known]
    if not isinstance(state.get("ssl"), dict):
        state["ssl"] = {}
    if not isinstance(state["ssl"].get("cipher_suites"), dict):
        state["ssl"]["cipher_suites"] = {}
    state["ssl"]["cipher_suites"]["blacklist"] = merged
elif action == "undo":
    if isinstance(current, list):
        left = [s for s in current if str(s).lower() not in {w.lower() for w in wanted}]
        if left:
            state["ssl"]["cipher_suites"]["blacklist"] = left
        else:
            del state["ssl"]["cipher_suites"]["blacklist"]
            if not state["ssl"]["cipher_suites"]:
                del state["ssl"]["cipher_suites"]

json.dump(state, sys.stdout, separators=(",", ":"))
EOF
}

# usage: copy_owner ORIGINAL NUEVO -> NUEVO con el dueno y el grupo de ORIGINAL.
# Como root (slacksec --root) el temporal es de root: sin esto el "Local State"
# del usuario quedaria de root y su navegador ya no podria guardarlo.
copy_owner() {
  [[ -O "$1" && -G "$1" ]] && return 0
  chown --reference="$1" -- "$2"
}

# usage: write_state FICHERO -> sustituye FICHERO por lo que llega por la
# entrada estandar, de forma atomica y con el mismo modo, dueno y grupo
write_state() {
  local file=$1 tmp
  tmp=$(mktemp "$file.XXXXXX") || return 1
  if ! cat >"$tmp" || [[ ! -s "$tmp" ]]; then
    rm -f -- "$tmp"
    return 1
  fi
  # Cada paso comprobado: a esta funcion se la llama dentro de un "if", donde
  # "set -e" no actua
  if ! copy_owner "$file" "$tmp" || ! chmod --reference="$file" -- "$tmp" || ! mv -f -- "$tmp" "$file"; then
    rm -f -- "$tmp"
    return 1
  fi
}

# usage: process ACCION NOMBRE DIR -> un navegador; devuelve 1 si quedo pendiente
process() {
  local action=$1 name=$2 dir=$3 file status new
  file=$dir/"Local State"
  [[ -f "$file" ]] || return 0
  FOUND=$((FOUND + 1))
  if ! status=$(edit_state check "$file"); then
    printf '  [ERROR] %s: "Local State" no es JSON valido; no se toca\n' "$name"
    return 1
  fi
  case "$action:$status" in
    check:ok) printf '  [OK]    %s: suites debiles desactivadas\n' "$name" ;;
    check:falta) printf '  [FALTA] %s: tiene una lista, pero no todas las suites\n' "$name" ;;
    check:nada) printf '  [FALTA] %s: acepta las suites debiles (de serie)\n' "$name" ;;
    apply:ok) printf '  [OK]    %s: ya estaba hecho\n' "$name" ;;
    undo:nada) printf '  [OK]    %s: ya esta de serie\n' "$name" ;;
    *)
      if is_running "$dir"; then
        printf '  [ABIERTO] %s esta en marcha: cierralo del todo y repite (al salir pisaria el cambio). Si seguro que esta cerrado, se cerro mal: borra "%s/SingletonLock"\n' "$name" "$dir"
        return 1
      fi
      if ! new=$(edit_state "$action" "$file") || [[ -z "$new" ]]; then
        printf '  [ERROR] %s: no se pudo preparar el cambio\n' "$name"
        return 1
      fi
      # Sin copia previa no se escribe (y aqui "set -e" no actua: se comprueba a mano)
      if [[ ! -e "$file$BACKUP_SUFFIX" ]] && ! cp -a -- "$file" "$file$BACKUP_SUFFIX"; then
        printf '  [ERROR] %s: no se pudo guardar la copia previa; no se cambia\n' "$name"
        return 1
      fi
      if ! write_state "$file" <<<"$new"; then
        printf '  [ERROR] %s: no se pudo escribir "%s"\n' "$name" "$file"
        return 1
      fi
      if [[ "$action" == apply ]]; then
        printf '  [HECHO] %s: suites debiles desactivadas\n' "$name"
      else
        printf '  [HECHO] %s: vuelve a sus suites de serie\n' "$name"
      fi
      ;;
  esac
  [[ "$action" != check || "$status" == ok ]]
}

main() {
  local action=apply entry pending=0 hints=1
  # --no-hints (lo usa "slacksec browsers", que da sus propias indicaciones)
  if [[ "${*: -1}" == --no-hints ]]; then
    hints=0
    set -- "${@:1:$# - 1}"
  fi
  case "${1:-}" in
    '') ;;
    --check) action=check ;;
    --undo) action=undo ;;
    -h | --help)
      usage
      return 0
      ;;
    *)
      usage >&2
      die "opcion desconocida: $1"
      ;;
  esac
  (($# <= 1)) || die "sobran argumentos: ${*:2}"
  command -v python3 >/dev/null 2>&1 || die "hace falta python3 para editar el JSON de \"Local State\""
  # CHROMIUM_CIPHERS_ALLOW_ROOT=1: solo para trabajar sobre otra raiz (slacksec --root)
  if ((EUID == 0)) && [[ "$action" != check && -z "${CHROMIUM_CIPHERS_ALLOW_ROOT:-}" ]]; then
    die "ejecutalo con tu usuario, no como root: cambia el navegador de quien lo ejecuta"
  fi

  FOUND=0
  for entry in "${BROWSERS[@]}"; do
    process "$action" "${entry%%|*}" "$HOME/${entry#*|}" || pending=$((pending + 1))
  done

  if ((FOUND == 0)); then
    printf 'No se ha encontrado ningun Chrome, Chromium ni Brave de este usuario (%s).\n' "$HOME"
    printf 'Si el navegador no se ha abierto nunca, abrelo una vez, cierralo y repite.\n'
    return 0
  fi
  if [[ "$action" == apply ]] && ((pending == 0 && hints)); then
    printf '\nAbre cada navegador y comprueba las suites que ofrece (p. ej. https://clienttest.ssllabs.com:8443/ssltest/viewMyClient.html).\n'
    printf 'Para volver atras: %s --undo\n' "$0"
  fi
  ((pending == 0))
}

main "$@"
