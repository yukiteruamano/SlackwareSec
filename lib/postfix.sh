# shellcheck shell=bash
# Postfix solo local ("slacksec install postfix") y su auditoria. Las tres
# ediciones conservan el fichero original entero: lo que cambia se comenta con
# "# [slacksec]" y la linea nueva va debajo, o junto a su ejemplo comentado.
#   main.cf      los valores de configs/postfix-local.cf
#   master.cf    sin servicios inet (nada escucha en la red)
#   /etc/aliases root y cada persona del equipo reciben el mismo correo
# Depende de lib/common.sh.

readonly POSTFIX_MAIN=/etc/postfix/main.cf
readonly POSTFIX_MASTER=/etc/postfix/master.cf
readonly POSTFIX_ALIASES=/etc/aliases
readonly POSTFIX_RC=/etc/rc.d/rc.postfix
readonly POSTFIX_NOTE='correo solo local (slacksec install postfix)'

# usage: postfix_installed -> 0 si Postfix esta instalado
postfix_installed() {
  [[ -x "$(sysroot_path /usr/sbin/postfix)" ]]
}

# usage: postfix_settings FICHERO -> "clave<TAB>valor" de sus lineas "clave = valor"
postfix_settings() {
  awk '
    /^[[:space:]]*(#|$)/ { next }
    {
      k = $0; sub(/[[:space:]]*=.*/, "", k)
      v = $0; sub(/^[^=]*=[[:space:]]*/, "", v); sub(/[[:space:]]+$/, "", v)
      print k "\t" v
    }' "$1"
}

# usage: postfix_people -> cuentas de persona del equipo (UID 1000-59999 con
# shell de entrada)
postfix_people() {
  local passwd
  passwd=$(sysroot_path /etc/passwd)
  [[ -r "$passwd" ]] || return 0
  awk -F: '$3 >= 1000 && $3 < 60000 && $7 != "" && $7 !~ /(nologin|false)$/ { print $1 }' "$passwd"
}

# usage: postfix_alias_settings -> "nombre<TAB>destinos" para /etc/aliases: root
# y cada persona reciben lo mismo ("\" entrega en el buzon sin volver a expandir)
postfix_alias_settings() {
  local person
  local -a people=()
  mapfile -t people < <(postfix_people)
  ((${#people[@]})) || return 0
  printf 'root\t\\root%s\n' "$(printf ', \\%s' "${people[@]}")"
  for person in "${people[@]}"; do
    printf '%s\t\\%s, \\root\n' "$person" "$person"
  done
}

# El editor (conf_edit_settings) esta en lib/editconf.sh.

# usage: postfix_edit_main DESTINO CONFIGS -> main.cf con configs/postfix-local.cf
postfix_edit_main() {
  postfix_settings "$2/postfix-local.cf" | conf_edit_settings "$1" = "$POSTFIX_NOTE" spaced
}

# usage: postfix_edit_aliases DESTINO CONFIGS -> /etc/aliases con root y las
# personas del equipo recibiendo lo mismo
postfix_edit_aliases() {
  postfix_alias_settings | conf_edit_settings "$1" : "$POSTFIX_NOTE"
}

# usage: postfix_edit_master DESTINO CONFIGS -> master.cf con los servicios
# inet (smtp, submission, smtps...) comentados: el correo local entra por
# sendmail/postdrop y no hace falta escuchar en ningun puerto
postfix_edit_master() {
  # Una entrada sigue en las lineas que empiezan con espacio (los comentarios de
  # en medio no la cortan): termina donde empieza el siguiente servicio
  awk -v note="$POSTFIX_NOTE" '
    /^[^ \t#]/ {
      inet = ($2 == "inet")
      if (inet) { print "# [slacksec] " note ": sin servicios que escuchen en la red"; print "#" $0; next }
    }
    /^[ \t]+[^ \t]/ && inet { print "#" $0; next }
    { print }' "$1"
}

# usage: postfix_get FICHERO PARAMETRO -> valor de la ultima definicion activa
postfix_get() {
  [[ -r "$1" ]] || return 0
  awk -v key="$2" '
    /^[A-Za-z0-9_.-]+[ \t]*=/ {
      k = $0; sub(/[ \t]*=.*/, "", k); on = (k == key)
      if (on) { v = $0; sub(/^[^=]*=[ \t]*/, "", v) }
      next
    }
    /^[ \t]+[^ \t]/ && on { line = $0; sub(/^[ \t]+/, " ", line); v = v line; next }
    { on = 0 }
    END { sub(/[ \t]+$/, "", v); print v }' "$1"
}

# usage: postfix_inet_services -> servicios inet activos de master.cf
postfix_inet_services() {
  local master
  master=$(sysroot_path "$POSTFIX_MASTER")
  [[ -r "$master" ]] || return 0
  awk '/^[^ \t#]/ && $2 == "inet" { print $1 }' "$master"
}

# usage: postfix_is_loopback VALOR -> 0 si inet_interfaces (o la direccion de
# un servicio "host:puerto" de master.cf) solo abarca el bucle local
postfix_is_loopback() {
  local addr
  local -a addrs=()
  read -r -a addrs <<<"${1//,/ }"
  ((${#addrs[@]})) || return 1
  for addr in "${addrs[@]}"; do
    case "$addr" in
      loopback-only | localhost | 127.* | ::1 | '[::1]') ;;
      *) return 1 ;;
    esac
  done
}

# usage: postfix_exposed_services MAIN -> "servicio" de master.cf que escucha
# fuera del bucle local: un "host:puerto" escucha en ese host aunque
# inet_interfaces diga otra cosa; sin host, en inet_interfaces (todas por defecto)
postfix_exposed_services() {
  local inet name
  inet=$(postfix_get "$1" inet_interfaces)
  while IFS= read -r name; do
    if [[ "$name" == *:* ]]; then
      postfix_is_loopback "${name%:*}" || printf '%s\n' "$name"
    else
      postfix_is_loopback "${inet:-all}" || printf '%s\n' "$name"
    fi
  done < <(postfix_inet_services)
}

# usage: postfix_aliases_stale -> motivo si la base de /etc/aliases falta o es
# mas vieja que el fichero (falta "newaliases")
postfix_aliases_stale() {
  local aliases db
  aliases=$(sysroot_path "$POSTFIX_ALIASES")
  [[ -e "$aliases" ]] || return 0
  for db in "$aliases.db" "$aliases.lmdb" "$aliases.cdb"; do
    [[ -e "$db" ]] || continue
    if [[ "$aliases" -nt "$db" ]]; then printf '/etc/aliases ha cambiado despues de su base: newaliases\n'; fi
    return 0
  done
  printf 'no esta la base de /etc/aliases: newaliases\n'
}

mail_audit() {
  local main inet services exposed transport stale root_alias
  section "Correo local (Postfix)"
  if ! postfix_installed; then
    report_info "Postfix no esta instalado"
    return 0
  fi
  main=$(sysroot_path "$POSTFIX_MAIN")
  if [[ ! -x "$(sysroot_path "$POSTFIX_RC")" ]]; then
    report_info "Postfix instalado pero no arranca (rc.postfix sin +x): no escucha, pero el correo del sistema (cron, slacksec) se queda en su cola. Correo solo local: slacksec install --apply postfix y chmod +x $POSTFIX_RC"
    return 0
  fi
  local before=$((REPORT_WARN + REPORT_FAIL + REPORT_ACCEPTED))
  inet=$(postfix_get "$main" inet_interfaces)
  services=$(postfix_inet_services | tr '\n' ' ')
  exposed=$(postfix_exposed_services "$main" | tr '\n' ' ')
  if [[ -n "$exposed" ]]; then
    report_warn "Postfix escucha en la red (servicios: ${exposed% }; inet_interfaces=${inet:-all}): slacksec install --apply postfix lo deja solo local"
  fi
  transport=$(postfix_get "$main" default_transport)
  if [[ "$transport" != error:* && -z "$(postfix_get "$main" relayhost)" ]]; then
    report_info "Postfix puede entregar correo directamente a Internet (default_transport=${transport:-smtp}): slacksec install --apply postfix lo limita a este equipo"
  fi
  if stale=$(postfix_aliases_stale) && [[ -n "$stale" ]]; then
    report_warn "Postfix: $stale"
  fi
  root_alias=$(awk -F: 'tolower($1) == "root" { v = $2 } END { print v }' "$(sysroot_path "$POSTFIX_ALIASES")" 2>/dev/null) || true
  if [[ -z "$root_alias" ]]; then
    report_info "el correo de root se queda en /var/spool/mail/root: si no lo lees como root, que llegue tambien a tu usuario (slacksec install --apply postfix)"
  fi
  if ((REPORT_WARN + REPORT_FAIL + REPORT_ACCEPTED == before)) && [[ -z "$exposed" ]]; then
    report_pass "Postfix solo local${services:+ (escucha solo en loopback)}"
  fi
}

# usage: postfix_apply -> regenera la base de /etc/aliases y dice como arrancar
# o recargar Postfix (en el sistema en marcha)
postfix_apply() {
  if command -v newaliases >/dev/null 2>&1; then
    if newaliases; then
      log_info "  base de /etc/aliases regenerada (newaliases)"
    else
      log_error "newaliases ha fallado: el correo a root y a los alias no se entregara hasta corregirlo"
    fi
  fi
  if [[ -x "$POSTFIX_RC" ]]; then
    log_info "  aplica con: postfix reload (o $POSTFIX_RC restart)"
  else
    log_info "  arrancalo con: chmod +x $POSTFIX_RC && $POSTFIX_RC start. Prueba: echo prueba | mail -s prueba root (llega a /var/spool/mail/ de root y de cada persona del equipo)"
  fi
}

# usage: postfix_precheck CONFIGS -> postconf acepta el main.cf que quedaria
postfix_precheck() {
  local tmp out
  is_live_system && command -v postconf >/dev/null 2>&1 && [[ -r "$POSTFIX_MAIN" ]] || return 0
  tmp=$(mktemp -d)
  tmp_register "$tmp"
  cp -- "$POSTFIX_MASTER" "$tmp/master.cf"
  postfix_edit_main "$POSTFIX_MAIN" "$1" >"$tmp/main.cf"
  if ! out=$(postconf -c "$tmp" -n 2>&1 >/dev/null) || postfix_postconf_failed "$out"; then
    die "postconf rechaza el main.cf que quedaria ($(tr '\n' ' ' <<<"$out")): no se instala nada"
  fi
  rm -rf -- "$tmp"
}

# usage: postfix_postconf_failed SALIDA -> 0 si postconf da un diagnostico
# propio de error ("postconf: fatal: ..."), no si "error" va dentro de un
# valor que cita un aviso (default_transport = error:...)
postfix_postconf_failed() {
  grep -qE '^([^[:space:]]*/)?postconf: (fatal|error|panic): ' <<<"$1"
}
