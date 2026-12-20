# shellcheck shell=bash
# Utilidades comunes: salida, contadores del informe y rutas inyectables.
#
# Rutas configurables por entorno (los tests las apuntan a un arbol falso):
#   SLACKSEC_SYSROOT   raiz donde viven /etc, /var... ("" = sistema real)
#   SLACKSEC_PROC_SYS  arbol /proc/sys a auditar
#   SLACKSEC_PROC      arbol /proc (cmdline, mounts)
#   SLACKSEC_SYS       arbol /sys (vulnerabilidades de CPU, dm-crypt, EFI)
#   SLACKSEC_OWNER_UID UID que puede ser dueno de lo que root ejecuta (0)

SLACKSEC_SYSROOT="${SLACKSEC_SYSROOT:-}"
# Si /proc se indica a mano, se audita aunque haya --root (tests, imagenes con /proc)
SLACKSEC_RUNTIME_GIVEN="${SLACKSEC_PROC+1}${SLACKSEC_PROC_SYS+1}${SLACKSEC_SYS+1}"
SLACKSEC_PROC_SYS="${SLACKSEC_PROC_SYS:-/proc/sys}"
SLACKSEC_PROC="${SLACKSEC_PROC:-/proc}"
SLACKSEC_SYS="${SLACKSEC_SYS:-/sys}"
SLACKSEC_OWNER_UID="${SLACKSEC_OWNER_UID:-0}"

REPORT_PASS=0
REPORT_WARN=0
REPORT_FAIL=0
REPORT_SKIP=0
REPORT_ACCEPTED=0
# Para el resumen final: seccion en curso, cada FAIL y cuantos WARN por seccion
REPORT_SECTION='general'
REPORT_FAIL_LIST=()
declare -A REPORT_WARN_BY_SECTION=()
REPORT_WARN_SECTIONS=()
# 1 con "audit --problems": solo se imprimen WARN y FAIL (y su seccion)
REPORT_PROBLEMS_ONLY=0
# Textos aceptados (/etc/slacksec/aceptados): un WARN o FAIL que contiene uno
# de ellos sale como [ACEPTADO] y no cuenta
REPORT_ACCEPT_LIST=()
# "NIVEL<TAB>seccion<TAB>mensaje" de cada WARN/FAIL no aceptado y
# "PUERTO<TAB>-<TAB>proto direccion programa" de cada puerto abierto a la red:
# lo que se compara con la auditoria anterior
REPORT_FINDINGS=()
# Titulo de seccion aun sin imprimir (con --problems, hasta el primer aviso)
REPORT_HEADER_PENDING=''
# 1 si la ultima linea de informe se imprimio: sus detalles (indent_lines) tambien
REPORT_SHOWN=1

if [[ -t 1 && -z "${NO_COLOR:-}" ]]; then
  C_GREEN=$'\e[32m' C_YELLOW=$'\e[33m' C_RED=$'\e[31m' C_BOLD=$'\e[1m' C_RESET=$'\e[0m'
else
  C_GREEN='' C_YELLOW='' C_RED='' C_BOLD='' C_RESET=''
fi

# usage: sysroot_path /etc/foo -> ruta dentro de SLACKSEC_SYSROOT
sysroot_path() {
  printf '%s%s\n' "$SLACKSEC_SYSROOT" "$1"
}

# usage: section "Titulo"
section() {
  REPORT_SECTION=$1
  REPORT_HEADER_PENDING=$1
  ((REPORT_PROBLEMS_ONLY)) || report_header
}

# usage: report_header -> imprime el titulo de la seccion si aun no se ha hecho
report_header() {
  [[ -n "$REPORT_HEADER_PENDING" ]] || return 0
  printf '\n%s== %s ==%s\n' "$C_BOLD" "$REPORT_HEADER_PENDING" "$C_RESET"
  REPORT_HEADER_PENDING=''
}

# usage: report_line PROBLEMA(0|1) ETIQUETA TEXTO -> una linea del informe; con
# --problems solo salen los problemas
report_line() {
  if ((REPORT_PROBLEMS_ONLY && !$1)); then
    REPORT_SHOWN=0
    return 0
  fi
  REPORT_SHOWN=1
  report_header
  printf '  %s %s\n' "$2" "$3"
}

# usage: report_accepted TEXTO -> 0 si TEXTO contiene algun texto aceptado
report_accepted() {
  local text
  for text in "${REPORT_ACCEPT_LIST[@]}"; do
    [[ "$1" != *"$text"* ]] || return 0
  done
  return 1
}

report_pass() {
  REPORT_PASS=$((REPORT_PASS + 1))
  report_line 0 "${C_GREEN}[PASS]${C_RESET}" "$*"
}

report_warn() {
  if report_accepted "$*"; then
    REPORT_ACCEPTED=$((REPORT_ACCEPTED + 1))
    report_line 0 '[ACEPTADO]' "$*"
    return 0
  fi
  REPORT_WARN=$((REPORT_WARN + 1))
  if [[ -z "${REPORT_WARN_BY_SECTION[$REPORT_SECTION]+x}" ]]; then REPORT_WARN_SECTIONS+=("$REPORT_SECTION"); fi
  REPORT_WARN_BY_SECTION[$REPORT_SECTION]=$((${REPORT_WARN_BY_SECTION[$REPORT_SECTION]:-0} + 1))
  REPORT_FINDINGS+=("WARN"$'\t'"$REPORT_SECTION"$'\t'"$*")
  report_line 1 "${C_YELLOW}[WARN]${C_RESET}" "$*"
}

report_fail() {
  if report_accepted "$*"; then
    REPORT_ACCEPTED=$((REPORT_ACCEPTED + 1))
    report_line 0 '[ACEPTADO]' "$*"
    return 0
  fi
  REPORT_FAIL=$((REPORT_FAIL + 1))
  REPORT_FAIL_LIST+=("[$REPORT_SECTION] $*")
  REPORT_FINDINGS+=("FAIL"$'\t'"$REPORT_SECTION"$'\t'"$*")
  report_line 1 "${C_RED}[FAIL]${C_RESET}" "$*"
}

report_info() {
  report_line 0 '[INFO]' "$*"
}

# usage: report_skip MOTIVO -> comprobacion que no se ha podido hacer (sin root,
# o con --root lo que solo existe en el sistema en marcha). Cuenta en el resumen:
# un informe sin FAIL no es un sistema correcto si se omitio la mitad.
report_skip() {
  REPORT_SKIP=$((REPORT_SKIP + 1))
  report_line 0 '[SKIP]' "$*"
}

# usage: report_detail FORMATO ARGS... -> linea de detalle bajo la ultima del
# informe (se oculta con ella)
report_detail() {
  ((REPORT_SHOWN)) || return 0
  # shellcheck disable=SC2059  # el formato lo pasa quien llama
  printf "         $1\n" "${@:2}"
}

# usage: report_summary -> totales, que corregir primero (cada FAIL) y donde
# estan los WARN; retorna 1 si hubo algun FAIL
report_summary() {
  local i name
  printf '\n%sResumen:%s %d PASS, %d WARN, %d FAIL, %d omitidas' \
    "$C_BOLD" "$C_RESET" "$REPORT_PASS" "$REPORT_WARN" "$REPORT_FAIL" "$REPORT_SKIP"
  if ((REPORT_ACCEPTED)); then printf ', %d aceptados (no cuentan)' "$REPORT_ACCEPTED"; fi
  printf '\n'
  if ((REPORT_SKIP)); then
    printf '  %d comprobaciones no se han podido hacer (lineas [SKIP]): el informe es parcial.\n' "$REPORT_SKIP"
  fi
  if ((REPORT_FAIL)); then
    printf '\n%sCorrige primero (FAIL):%s\n' "$C_BOLD" "$C_RESET"
    for i in "${!REPORT_FAIL_LIST[@]}"; do
      printf '  %d. %s\n' "$((i + 1))" "${REPORT_FAIL_LIST[i]}"
    done
  fi
  if ((REPORT_WARN)); then
    printf '\n%sAvisos por seccion (WARN):%s\n' "$C_BOLD" "$C_RESET"
    for name in "${REPORT_WARN_SECTIONS[@]}"; do
      printf '  %2d  %s\n' "${REPORT_WARN_BY_SECTION[$name]}" "$name"
    done
  fi
  ((REPORT_FAIL == 0))
}

# usage: cmd | indent_lines -> sangra la salida bajo una linea del informe
# (nada si esa linea no se imprimio: --problems)
indent_lines() {
  if ((REPORT_SHOWN)); then
    sed 's/^/         /'
  else
    cat >/dev/null
  fi
}

log_info() {
  printf '%s\n' "$*"
}

log_error() {
  printf 'slacksec: error: %s\n' "$*" >&2
}

# 1 cuando el motivo de una salida con error ya se ha impreso (ver bin/slacksec)
SLACKSEC_EXPLAINED=0

# usage: quit CODE -> sale con CODE cuando el motivo ya esta en pantalla
# shellcheck disable=SC2034  # SLACKSEC_EXPLAINED lo lee on_exit (bin/slacksec)
quit() {
  SLACKSEC_EXPLAINED=1
  exit "$1"
}

die() {
  log_error "$*"
  quit 1
}

is_root() {
  [[ "${EUID:-$(id -u)}" -eq 0 ]]
}

# Escribir en el sistema real exige root; en un --root alternativo no.
require_root_for_live() {
  [[ -n "$SLACKSEC_SYSROOT" ]] && return 0
  is_root || die "esta accion modifica el sistema: ejecutala como root (o usa --root DIR)"
}

# usage: is_live_system -> 0 si trabajamos sobre el sistema en marcha
is_live_system() {
  [[ -z "$SLACKSEC_SYSROOT" ]]
}

# usage: has_runtime -> 0 si hay kernel en marcha que auditar (/proc). Con
# --root el /proc es el del anfitrion: no se usa salvo que se indique a mano.
has_runtime() {
  is_live_system || [[ -n "$SLACKSEC_RUNTIME_GIVEN" ]]
}

# usage: kernel_release -> version del kernel a auditar (vacio si no se sabe)
# Con --root: la mas reciente de <root>/lib/modules, no la "uname -r" del anfitrion.
kernel_release() {
  if [[ -n "${SLACKSEC_KREL:-}" ]]; then
    printf '%s\n' "$SLACKSEC_KREL"
  elif is_live_system; then
    uname -r
  else
    { compgen -G "$(sysroot_path /lib/modules)/*/" || true; } | sed 's:/$::; s:.*/::' | sort -V | tail -n1
  fi
}

# Ficheros temporales de esta ejecucion: se borran al salir (on_exit en
# bin/slacksec), tambien si un die corta la operacion a medias.
SLACKSEC_TMPFILES=()

# usage: tmp_register RUTA... -> fichero o directorio temporal que se borrara al salir
tmp_register() {
  SLACKSEC_TMPFILES+=("$@")
}

tmp_cleanup() {
  ((${#SLACKSEC_TMPFILES[@]})) || return 0
  rm -rf -- "${SLACKSEC_TMPFILES[@]}"
  SLACKSEC_TMPFILES=()
}

# usage: untrusted_path DIR [UID] -> primera ruta que alguien distinto de UID
# (por defecto root) puede modificar: DIR, lo que contiene, o un directorio
# padre (quien controla un padre puede cambiar DIR entero). Vacio si ninguna.
# slacksec ejecuta como root el codigo de su propia carpeta: si esa carpeta es
# de un usuario, cualquier proceso suyo puede hacerse root a traves de ella.
untrusted_path() {
  local dir=$1 uid=${2:-0} found parent
  found=$(find "$dir" \( ! -uid "$uid" -o \( -perm /022 ! -type l \) \) -print -quit 2>/dev/null) || true
  if [[ -n "$found" ]]; then
    printf '%s\n' "$found"
    return 0
  fi
  parent=$(dirname "$dir")
  while :; do
    # un padre de root (o de UID) con sticky bit, como /tmp, no deja renombrar lo ajeno
    found=$(find "$parent" -maxdepth 0 ! \( \( -uid 0 -o -uid "$uid" \) \( ! -perm /022 -o -perm -1000 \) \) -print 2>/dev/null) || true
    if [[ -n "$found" ]]; then
      printf '%s\n' "$found"
      return 0
    fi
    [[ "$parent" != / ]] || return 0
    parent=$(dirname "$parent")
  done
}

# usage: shell_conf_get FILE KEY -> valor de "KEY=valor" (el ultimo, sin
# comillas ni comentario); vacio si no esta
shell_conf_get() {
  [[ -r "$1" ]] || return 0
  awk -v k="$2" '
    { line = $0; sub(/^[[:space:]]+/, "", line) }
    index(line, k "=") == 1 { v = substr(line, length(k) + 2) }
    END { sub(/[[:space:]]*#.*/, "", v); gsub(/["\047]/, "", v); print v }' "$1"
}

# usage: loose_paths RUTA... -> las que existen y no son de root
# (SLACKSEC_OWNER_UID) o puede escribir el grupo u otros: quien las cambie
# cambia lo que root lee o ejecuta
loose_paths() {
  local path
  local -a existing=()
  for path in "$@"; do
    if [[ -e "$path" ]]; then existing+=("$path"); fi
  done
  ((${#existing[@]})) || return 0
  find "${existing[@]}" -maxdepth 0 \( ! -uid "$SLACKSEC_OWNER_UID" -o \( -perm /022 ! -type l \) \) -print 2>/dev/null || true
}
