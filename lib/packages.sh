# shellcheck shell=bash
# Paquetes y actualizaciones: verificacion de slackpkg (GPG, MD5, mirror),
# antiguedad de la lista de cambios y de los paquetes de Docker, que vienen de
# SlackBuilds y slackpkg no actualiza. Solo lectura.

# Paquetes de SlackBuilds con historial de fallos graves (escapes de contenedor)
readonly PACKAGES_SBO_WATCH=(docker docker-cli containerd runc docker-buildx docker-compose)
# Dias sin actualizar un paquete de SlackBuilds a partir de los que se avisa
readonly PACKAGES_SBO_MAX_AGE=180

packages_audit_slackpkg() {
  local conf key value mirrors active count
  conf=$(sysroot_path /etc/slackpkg/slackpkg.conf)
  if [[ ! -r "$conf" ]]; then
    report_info "sin /etc/slackpkg/slackpkg.conf (slackpkg no instalado)"
    return 0
  fi
  for key in CHECKGPG CHECKMD5; do
    value=$(shell_conf_get "$conf" "$key")
    if [[ "${value,,}" == on ]]; then
      report_pass "slackpkg: $key=on"
    else
      report_fail "slackpkg: $key=${value:-<sin definir>}: un mirror o una red hostil puede instalarte paquetes modificados como root ($key=on en /etc/slackpkg/slackpkg.conf)"
    fi
  done

  mirrors=$(sysroot_path /etc/slackpkg/mirrors)
  [[ -r "$mirrors" ]] || return 0
  active=$(grep -vE '^[[:space:]]*(#|$)' "$mirrors" || true)
  count=$(grep -c . <<<"$active" || true)
  case "$count:$active" in
    0:*) report_warn "slackpkg: ningun mirror activo en /etc/slackpkg/mirrors" ;;
    1:https://* | 1:file://* | 1:cdrom://* | 1:/*) report_pass "slackpkg: mirror $active" ;;
    1:*) report_warn "slackpkg: mirror sin cifrar ($active): con CHECKGPG no pueden cambiarte paquetes, pero si ocultarte actualizaciones; usa uno https" ;;
    *) report_warn "slackpkg: $count mirrors activos; slackpkg solo admite uno" ;;
  esac
}

# usage: packages_audit_gpg -> la clave con la que slackpkg verifica (solo en vivo y root)
packages_audit_gpg() {
  is_live_system && is_root && command -v gpg >/dev/null 2>&1 || return 0
  [[ -r "$(sysroot_path /etc/slackpkg/slackpkg.conf)" ]] || return 0
  if gpg --list-keys security@slackware.com >/dev/null 2>&1; then
    report_pass "clave GPG de Slackware importada"
  else
    report_fail "falta la clave GPG de Slackware: slackpkg update gpg"
  fi
}

# OJO: la fecha de ChangeLog.txt NO es la del ultimo "slackpkg update". slackpkg
# (core-functions.sh, updatefilelists) solo lo copia cuando el del mirror ha
# cambiado; si no hay cambios sale antes (respuesta N por defecto). Es la fecha
# en que slackpkg descargo cambios por ultima vez.
packages_audit_changelog() {
  local changelog age_days newest
  changelog=$(sysroot_path /var/lib/slackpkg/ChangeLog.txt)
  if [[ ! -s "$changelog" ]]; then
    report_warn "slackpkg nunca ha descargado la lista de cambios (slackpkg update)"
    return 0
  fi
  age_days=$((($(date +%s) - $(stat -c %Y "$changelog")) / 86400))
  IFS= read -r newest <"$changelog" || true
  report_info "ultima entrada del ChangeLog local: ${newest:-<vacia>}"
  if ((age_days > 14)); then
    report_warn "slackpkg no descarga cambios desde hace $age_days dias: slackpkg update && slackpkg upgrade-all (si 'update' dice 'No changes in ChangeLog.txt', estas al dia: slackpkg no reescribe el fichero cuando no hay parches)"
  else
    report_pass "slackpkg descargo cambios hace $age_days dias"
  fi
}

# usage: packages_db -> directorio de la base de paquetes (vacio si no hay)
packages_db() {
  local dir
  for dir in /var/lib/pkgtools/packages /var/log/packages; do
    if [[ -d "$(sysroot_path "$dir")" ]]; then
      sysroot_path "$dir"
      return 0
    fi
  done
}

# usage: packages_audit_sbo -> version y antiguedad de Docker y compania
packages_audit_sbo() {
  local db name file version age now
  local -a seen=() old=()
  db=$(packages_db)
  [[ -n "$db" ]] || return 0
  now=$(date +%s)
  for name in "${PACKAGES_SBO_WATCH[@]}"; do
    while IFS= read -r file; do
      version=${file##*/}
      version=${version#"$name"-}
      version=${version%-*-*}
      age=$(((now - $(stat -c %Y "$file")) / 86400))
      seen+=("$name $version (${age}d)")
      if ((age > PACKAGES_SBO_MAX_AGE)); then old+=("$name $version"); fi
    done < <(compgen -G "$db/$name-[0-9]*" || true)
  done
  ((${#seen[@]})) || return 0
  report_info "de SlackBuilds, slackpkg NO los actualiza: ${seen[*]}"
  if ((${#old[@]})); then
    report_warn "sin actualizar desde hace mas de $PACKAGES_SBO_MAX_AGE dias: ${old[*]}. runc y containerd han tenido escapes de contenedor: compara con la version de slackbuilds.org"
  fi
}

packages_audit() {
  section "Paquetes y actualizaciones"
  packages_audit_slackpkg
  packages_audit_gpg
  packages_audit_changelog
  packages_audit_sbo
}
