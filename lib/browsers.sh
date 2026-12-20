# shellcheck shell=bash
# Navegadores Chromium (Chrome, Chromium, Brave; del sistema o de Flatpak):
# quitar las suites TLS 1.2 debiles a TODOS los usuarios del equipo.
#
# Chromium no tiene fichero de sistema ni directiva de empresa para las suites:
# solo la preferencia "ssl.cipher_suites.blacklist" del "Local State" de cada
# usuario. tools/chromium-ciphers.sh la escribe para un usuario; esto lo
# recorre para todos y lo comprueba en el audit.
#
# No pasa por "install" ni por las copias de seguridad a proposito: "restore"
# devolveria el "Local State" a una copia antigua y con ella meses de estado
# del navegador. Se deshace con "browsers --undo", que solo quita la preferencia.

readonly BROWSERS_FIRST_UID=1000
readonly BROWSERS_NOBODY_UID=65534

# usage: browsers_users [NOMBRE...] -> "nombre<TAB>home" de las cuentas de
# persona (o solo de las nombradas); muere si un nombre no existe
browsers_users() {
  local passwd name uid home wanted=" $* " found=''
  passwd=$(sysroot_path /etc/passwd)
  [[ -r "$passwd" ]] || die "no se puede leer /etc/passwd"
  while IFS=: read -r name _ uid _ _ home _; do
    [[ "$uid" =~ ^[0-9]+$ && "$home" == /* ]] || continue
    if (($#)); then
      [[ "$wanted" == *" $name "* ]] || continue
    else
      ((uid >= BROWSERS_FIRST_UID && uid != BROWSERS_NOBODY_UID)) || continue
    fi
    [[ -d "$(sysroot_path "$home")" ]] || continue
    found+=" $name "
    printf '%s\t%s\n' "$name" "$home"
  done <"$passwd"
  for name in "$@"; do
    [[ "$found" == *" $name "* ]] || die "el usuario $name no existe o no tiene directorio personal"
  done
}

# usage: browsers_run TOOL OPCION NOMBRE HOME -> ejecuta la herramienta para un
# usuario. Para escribir, como root se baja a ese usuario: su directorio lo
# controla el, y escribir en el como root se presta a enlaces simbolicos trampa.
browsers_run() {
  local tool=$1 flag=$2 name=$3 home=$4
  local -a argv=("$tool")
  if [[ -n "$flag" ]]; then argv+=("$flag"); fi
  if [[ "$flag" != --check ]]; then argv+=(--no-hints); fi
  # Solo leer, o trabajar sobre otra raiz (--root): directamente
  if [[ "$flag" == --check ]] || ! is_live_system; then
    HOME=$(sysroot_path "$home") CHROMIUM_CIPHERS_ALLOW_ROOT=1 "${argv[@]}"
  elif is_root && [[ "$name" != root ]]; then
    su -s /bin/bash - "$name" -c "$(printf '%q ' "${argv[@]}")"
  elif [[ "$name" == "$(id -un)" ]]; then
    "${argv[@]}"
  else
    printf '  [SIN ROOT] hace falta root para cambiar el navegador de otro usuario\n'
    return 1
  fi
}

# Navegadores que han quedado pendientes en el ultimo browsers_cmd
BROWSERS_PENDING=0

# usage: browsers_cmd TOOL ACCION(check|apply|undo) [USUARIO...] -> deja en
# BROWSERS_PENDING cuantos usuarios tienen algun navegador pendiente (no lo
# devuelve como codigo de salida: ver install_components)
browsers_cmd() {
  local tool=$1 action=$2 name home flag list pending=0
  BROWSERS_PENDING=0
  local -a users=()
  shift 2
  [[ -x "$tool" ]] || die "falta $tool: la copia de slacksec esta incompleta"
  command -v python3 >/dev/null 2>&1 || die "hace falta python3 para leer el \"Local State\" de los navegadores"
  case "$action" in
    check) flag=--check ;;
    apply) flag='' ;;
    undo) flag=--undo ;;
  esac
  if ! is_root && is_live_system && (($# == 0)); then set -- "$(id -un)"; fi
  # Sustitucion de comandos y no "< <(...)": el die de browsers_users (usuario
  # que no existe, /etc/passwd ilegible) debe parar todo antes de tocar nada
  list=$(browsers_users "$@") || quit 1
  if [[ -z "$list" ]]; then
    log_info "No hay cuentas de usuario con directorio personal."
    return 0
  fi
  mapfile -t users <<<"$list"
  for name in "${users[@]}"; do
    home=${name#*$'\t'}
    name=${name%%$'\t'*}
    log_info "$name:"
    browsers_run "$tool" "$flag" "$name" "$home" </dev/null || pending=$((pending + 1))
  done
  if [[ "$action" == check ]] && ((pending)); then
    log_info ""
    log_info "Para quitar las suites debiles: slacksec browsers --apply (con los navegadores cerrados)"
  fi
  if [[ "$action" == apply ]] && ((pending == 0)); then
    log_info ""
    log_info "Hecho. Abre cada navegador y comprueba las suites que ofrece. Para volver atras: slacksec browsers --undo"
  fi
  # shellcheck disable=SC2034  # lo lee cmd_browsers (bin/slacksec)
  BROWSERS_PENDING=$pending
}

# usage: browsers_audit TOOL -> estado por usuario y navegador
browsers_audit() {
  local tool=$1 name home line text found=0
  [[ -x "$tool" ]] && command -v python3 >/dev/null 2>&1 || return 0
  section "Navegadores Chromium (suites TLS, por usuario)"
  is_root || report_skip "sin root solo se ven los navegadores de tu usuario"
  while IFS=$'\t' read -r name home; do
    [[ -r "$(sysroot_path "$home")" ]] || continue
    while IFS= read -r line; do
      # "  [OK]    Brave: ..." -> "Brave: ..."
      text=${line#*]}
      text=${text#"${text%%[![:space:]]*}"}
      case "$line" in
        *'[OK]'*) report_pass "$name: $text" ;;
        *'[FALTA]'*) report_warn "$name: $text: slacksec browsers --apply" ;;
        *'[ERROR]'*) report_warn "$name: $text" ;;
        *) continue ;;
      esac
      found=1
    done < <(HOME=$(sysroot_path "$home") "$tool" --check 2>/dev/null || true)
  done < <(browsers_users)
  ((found)) || report_info "ningun Chrome, Chromium ni Brave con perfil creado (del sistema o de Flatpak)"
}
