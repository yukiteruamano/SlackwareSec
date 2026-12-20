#!/bin/bash
# install.sh - Instala slacksec en /opt/slacksec, propiedad de root.
#
# Todo lo de slacksec vive bajo el prefijo (programa, librerias, configs,
# completados y documentacion): no se escribe nada en /usr ni en /etc. Las
# copias de seguridad de lo que slacksec cambie en el sistema siguen en
# /var/lib/slacksec/backups (son datos del sistema auditado, no del programa).
#
# La instalacion es atomica: se prepara en un directorio aparte, se verifica y
# solo entonces sustituye a la anterior. Si algo falla, la anterior se queda.
set -Eeuo pipefail

SRC=$(cd "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")" && pwd)
readonly SRC
readonly DEFAULT_PREFIX=/opt/slacksec
# Ficheros de configs/ sin los que slacksec no funciona
readonly REQUIRED_CONFIGS=(
  90-local-sysctl.conf rc.sysctl-ifaces openssl-hardening.cnf gnutls-config
  mozilla-policies.json modprobe-hardening.conf sshd-hardening.conf
  ssh-client-hardening.conf docker-daemon.json ufw-docker-after.rules
  ufw-docker-after6.rules kernel-docker.config kernel-hardening.config
  firefox-policies.json chromium-policies.json sudoers-hardening audit-rules
  slacksec-cron nm-dns.conf nm-dnsmasq.conf nm-privacy.conf postfix-local.cf
)
# SLACKSEC_INSTALL_TEST=1 (solo para los tests): permite instalar sin root y
# fuera de /opt. El resultado NO es de root y por tanto no es de confianza.
readonly TEST_MODE=${SLACKSEC_INSTALL_TEST:-0}

STAGE=''
OLD=''
PREFIX=$DEFAULT_PREFIX

log() {
  printf '%s\n' "$*"
}

die() {
  printf 'install.sh: error: %s\n' "$*" >&2
  exit 1
}

usage() {
  cat <<EOF
uso: ./install.sh [--prefix DIR] [--check | --uninstall]

  (sin opciones)   Instala o actualiza slacksec en $DEFAULT_PREFIX. Como root.
  --prefix DIR     Otro directorio, siempre bajo /opt (por ejemplo /opt/slacksec-pruebas).
  --check          Comprueba una instalacion: ficheros intactos (SHA-256) y que
                   solo root puede modificarla. No cambia nada.
  --uninstall      Borra el directorio de instalacion. No toca lo que slacksec
                   haya cambiado en el sistema ni sus copias de seguridad.
EOF
}

# usage: cleanup -> si la instalacion no termino, deja la anterior en su sitio
cleanup() {
  local rc=$?
  trap - ERR
  set +e
  if [[ -n "$OLD" && -d "$OLD" ]]; then
    if [[ ! -e "$PREFIX" ]]; then
      mv -- "$OLD" "$PREFIX"
      printf 'install.sh: la instalacion anterior se ha dejado como estaba\n' >&2
    else
      rm -rf -- "$OLD"
    fi
  fi
  if [[ -n "$STAGE" && -d "$STAGE" ]]; then rm -rf -- "$STAGE"; fi
  exit "$rc"
}
trap cleanup EXIT
trap 'printf "install.sh: error inesperado en la linea %s: %s\n" "$LINENO" "$BASH_COMMAND" >&2' ERR
trap 'printf "install.sh: interrumpido\n" >&2; exit 130' INT TERM HUP

# usage: owner_uid -> UID que debe ser dueno de la instalacion
owner_uid() {
  if ((TEST_MODE)); then id -u; else printf '0\n'; fi
}

require_root() {
  ((EUID == 0 || TEST_MODE)) || die "hay que ejecutarlo como root (instala en $PREFIX, que debe ser de root)"
}

# usage: check_prefix -> el prefijo es un directorio propio bajo /opt
check_prefix() {
  [[ "$PREFIX" == /* && "$PREFIX" != *..* && "$PREFIX" != */ ]] || die "prefijo no valido: $PREFIX"
  if ! ((TEST_MODE)); then
    [[ "$PREFIX" =~ ^/opt/[A-Za-z0-9._-]+$ ]] || die "el prefijo debe ser un directorio dentro de /opt (por ejemplo $DEFAULT_PREFIX): $PREFIX"
  fi
  if [[ -e "$PREFIX" ]]; then
    [[ -d "$PREFIX" && ! -L "$PREFIX" ]] || die "$PREFIX existe y no es un directorio"
    # No se borra ni se pisa nada que no sea una instalacion de slacksec
    if [[ -n "$(ls -A -- "$PREFIX")" && ! -f "$PREFIX/bin/slacksec" ]]; then
      die "$PREFIX existe y no es una instalacion de slacksec (no tiene bin/slacksec): no se toca"
    fi
  fi
}

# usage: check_source -> el origen esta completo y sus scripts son validos
check_source() {
  local file
  [[ -f "$SRC/bin/slacksec" ]] || die "falta $SRC/bin/slacksec: ejecuta install.sh desde la carpeta de slacksec"
  compgen -G "$SRC/lib/*.sh" >/dev/null || die "falta $SRC/lib/*.sh"
  for file in "${REQUIRED_CONFIGS[@]}"; do
    [[ -f "$SRC/configs/$file" ]] || die "falta $SRC/configs/$file: el origen esta incompleto, no se instala nada"
  done
  for file in slacksec.bash _slacksec; do
    [[ -f "$SRC/completions/$file" ]] || die "falta $SRC/completions/$file: el origen esta incompleto, no se instala nada"
  done
  [[ -f "$SRC/tools/chromium-ciphers.sh" ]] || die "falta $SRC/tools/chromium-ciphers.sh: el origen esta incompleto, no se instala nada"
  for file in "$SRC/bin/slacksec" "$SRC"/lib/*.sh "$SRC/configs/rc.sysctl-ifaces" "$SRC/completions/slacksec.bash" "$SRC/install.sh" "$SRC"/tools/*.sh; do
    bash -n "$file" || die "$file tiene errores de sintaxis: no se instala nada"
  done
}

# usage: stage_files -> copia el origen a STAGE con modos fijos (no los del origen)
stage_files() {
  local file
  install -d -m 0755 "$STAGE/bin" "$STAGE/lib" "$STAGE/configs" "$STAGE/completions" "$STAGE/tools"
  install -m 0755 "$SRC"/tools/*.sh "$STAGE/tools/"
  install -m 0755 "$SRC/bin/slacksec" "$STAGE/bin/slacksec"
  install -m 0644 "$SRC"/lib/*.sh "$STAGE/lib/"
  install -m 0644 "$SRC"/configs/* "$STAGE/configs/"
  chmod 0755 "$STAGE/configs/rc.sysctl-ifaces"
  install -m 0644 "$SRC"/completions/* "$STAGE/completions/"
  # El propio instalador, para poder comprobar o desinstalar desde el prefijo
  install -m 0755 "$SRC/install.sh" "$STAGE/install.sh"
  for file in README.md PLAN.md; do
    if [[ -f "$SRC/$file" ]]; then install -m 0644 "$SRC/$file" "$STAGE/$file"; fi
  done
  # shellcheck disable=SC2094  # MANIFEST se excluye de la lista que se suma
  (cd "$STAGE" && find . -type f ! -name MANIFEST -print0 | sort -z | xargs -0 sha256sum >MANIFEST)
  chmod 0644 "$STAGE/MANIFEST"
  chmod 0755 "$STAGE"
  if ((EUID == 0)); then chown -R 0:0 "$STAGE"; fi
}

# usage: verify_tree DIR -> muere si DIR no es una instalacion sana: ficheros
# que no coinciden con su MANIFEST, de mas, o que no son solo de root
verify_tree() {
  local dir=$1 extra bad
  [[ -f "$dir/MANIFEST" ]] || die "$dir no tiene MANIFEST: no es una instalacion de slacksec (o es anterior a install.sh)"
  (cd "$dir" && sha256sum --quiet -c MANIFEST >/dev/null 2>&1) ||
    die "$dir: hay ficheros que faltan o que no coinciden con los instalados (cd $dir && sha256sum -c MANIFEST)"
  extra=$(cd "$dir" && comm -13 <(sed 's/^[^ ]*  //' MANIFEST | sort) <(find . -type f ! -name MANIFEST | sort))
  [[ -z "$extra" ]] || die "$dir: hay ficheros que no instalo slacksec: $(tr '\n' ' ' <<<"$extra")"
  bad=$(find "$dir" \( ! -uid "$(owner_uid)" -o \( -perm /022 ! -type l \) \) -print -quit)
  [[ -z "$bad" ]] || die "$bad no es de root o lo puede modificar otro usuario"
  "$dir/bin/slacksec" help >/dev/null || die "$dir/bin/slacksec no arranca"
}

# usage: verify_parents DIR -> los directorios por encima tambien deciden quien
# puede cambiar la instalacion
verify_parents() {
  local parent
  parent=$(dirname "$1")
  ((TEST_MODE)) && return 0
  while :; do
    [[ -z "$(find "$parent" -maxdepth 0 \( ! -uid 0 -o \( -perm /022 ! -perm -1000 \) \) -print)" ]] ||
      die "$parent no es de root o lo puede modificar otro usuario: quien lo controle puede sustituir $1 (chown root:root $parent && chmod go-w $parent)"
    [[ "$parent" != / ]] || return 0
    parent=$(dirname "$parent")
  done
}

do_install() {
  local parent
  check_prefix
  require_root
  check_source
  parent=$(dirname "$PREFIX")
  mkdir -p -- "$parent"
  verify_parents "$PREFIX"
  STAGE=$(mktemp -d "$PREFIX.nuevo.XXXXXX")
  stage_files
  verify_tree "$STAGE"
  if [[ -e "$PREFIX" ]]; then
    OLD=$(mktemp -d "$PREFIX.anterior.XXXXXX")
    rmdir -- "$OLD"
    mv -- "$PREFIX" "$OLD"
  fi
  mv -- "$STAGE" "$PREFIX"
  STAGE=''
  if [[ -n "$OLD" ]]; then
    rm -rf -- "$OLD"
    OLD=''
    log "slacksec actualizado en $PREFIX"
  else
    log "slacksec instalado en $PREFIX"
  fi
  cat <<EOF

Uso (como root):
  $PREFIX/bin/slacksec audit
  $PREFIX/bin/slacksec help

Para escribir solo "slacksec" y tener completado con el tabulador:
  bash  (~/.bashrc):  export PATH="\$PATH:$PREFIX/bin"
                      source $PREFIX/completions/slacksec.bash
  zsh   (~/.zshrc):   path+=($PREFIX/bin)
                      fpath=($PREFIX/completions \$fpath)   # antes de compinit

Chrome, Chromium y Brave (cada usuario, con SU usuario y el navegador cerrado):
  $PREFIX/tools/chromium-ciphers.sh

Comprobar la instalacion mas adelante:  $PREFIX/install.sh --check
Desinstalar:                           $PREFIX/install.sh --uninstall
EOF
}

do_check() {
  [[ -d "$PREFIX" ]] || die "no hay ninguna instalacion en $PREFIX"
  verify_tree "$PREFIX"
  verify_parents "$PREFIX"
  log "$PREFIX: instalacion correcta ($(wc -l <"$PREFIX/MANIFEST") ficheros intactos, solo modificables por root)"
}

do_uninstall() {
  check_prefix
  require_root
  [[ -f "$PREFIX/bin/slacksec" ]] || die "no hay ninguna instalacion de slacksec en $PREFIX"
  if compgen -G "/var/lib/slacksec/backups/*/MANIFEST" >/dev/null; then
    log "Aviso: slacksec ha cambiado ficheros de este sistema y sus copias siguen en /var/lib/slacksec/backups."
    log "       Desinstalar NO los devuelve a su original. Si quieres deshacerlos, antes: $PREFIX/bin/slacksec restore"
  fi
  rm -rf -- "$PREFIX"
  log "slacksec desinstalado de $PREFIX (las copias de seguridad de /var/lib/slacksec no se tocan)"
}

main() {
  local action=install
  while (($#)); do
    case "$1" in
      --prefix)
        [[ -n "${2:-}" ]] || die "--prefix necesita un directorio"
        PREFIX=$2
        shift
        ;;
      --check) action=check ;;
      --uninstall) action=uninstall ;;
      -h | --help)
        usage
        return 0
        ;;
      *)
        usage >&2
        die "opcion desconocida: $1"
        ;;
    esac
    shift
  done
  case "$action" in
    install) do_install ;;
    check) do_check ;;
    uninstall) do_uninstall ;;
  esac
}

main "$@"
