# shellcheck shell=bash
# Firewall: ufw (SlackBuilds) con ufw-docker. Auditoria de solo lectura y la
# edicion de /etc/ufw/after{,6}.rules que hace "slacksec install ufw-docker".
# Depende de sysctl_audit_overrides (lib/sysctl.sh).

# usage: ufw_detected -> 0 si ufw esta instalado
ufw_detected() {
  [[ -r $(sysroot_path /etc/ufw/ufw.conf) ]]
}

# usage: ufw_conf_get FILE KEY -> valor sin comillas (KEY=valor estilo shell)
ufw_conf_get() {
  [[ -r "$1" ]] || return 0
  awk -F= -v k="$2" '$1 == k { v = $2 } END { gsub(/"/, "", v); print v }' "$1"
}

ufw_audit_enabled() {
  local enabled status
  enabled=$(ufw_conf_get "$(sysroot_path /etc/ufw/ufw.conf)" ENABLED)
  if [[ "${enabled,,}" == yes ]]; then
    report_pass "ufw habilitado (ENABLED=yes)"
  else
    report_fail "ufw deshabilitado (ENABLED=${enabled:-<sin definir>}): ufw enable"
  fi
  status=$(ufw_conf_get "$(sysroot_path /etc/ufw/ufw.conf)" LOGLEVEL)
  if [[ "${status,,}" == off ]]; then
    report_warn "ufw no registra nada (LOGLEVEL=off): no veras intentos bloqueados (ufw logging low)"
  else
    report_pass "ufw registra lo que bloquea (LOGLEVEL=${status:-low})"
  fi
  if is_live_system && is_root && command -v ufw >/dev/null 2>&1; then
    status=$(ufw status 2>/dev/null | head -n1)
    if [[ "$status" == *": active" ]]; then
      report_pass "ufw activo ahora mismo"
    else
      report_fail "ufw no esta activo ahora mismo (${status:-sin respuesta})"
    fi
  fi
}

# usage: ufw_audit_boot -> rc.inet2 solo ejecuta rc.firewall; el README de SBo
# indica enlazar rc.firewall -> rc.ufw
ufw_audit_boot() {
  local rc_ufw rc_fw rc_local target
  rc_ufw=$(sysroot_path /etc/rc.d/rc.ufw)
  rc_fw=$(sysroot_path /etc/rc.d/rc.firewall)
  rc_local=$(sysroot_path /etc/rc.d/rc.local)
  if [[ ! -x "$rc_ufw" ]]; then
    report_fail "/etc/rc.d/rc.ufw no existe o no es ejecutable: chmod 755 /etc/rc.d/rc.ufw"
    return 0
  fi
  target=$(readlink "$rc_fw" 2>/dev/null) || true
  if [[ "${target##*/}" == rc.ufw ]]; then
    report_pass "ufw arranca con el sistema (rc.firewall -> rc.ufw)"
  elif [[ -x "$rc_local" && -r "$rc_local" ]] && grep -qE '^[^#]*rc\.ufw' "$rc_local"; then
    # rc.M solo ejecuta rc.local si tiene permiso de ejecucion
    report_pass "ufw arranca con el sistema (rc.local)"
  else
    report_fail "ufw no arranca con el sistema: ln -s /etc/rc.d/rc.ufw /etc/rc.d/rc.firewall"
  fi
}

ufw_audit_policies() {
  local defaults value
  defaults=$(sysroot_path /etc/default/ufw)
  [[ -r "$defaults" ]] || {
    report_warn "sin /etc/default/ufw: no se pueden revisar las politicas"
    return 0
  }
  value=$(ufw_conf_get "$defaults" DEFAULT_INPUT_POLICY)
  case "$value" in
    DROP | REJECT) report_pass "politica de entrada $value" ;;
    *) report_fail "DEFAULT_INPUT_POLICY=${value:-<sin definir>}: ufw default deny incoming" ;;
  esac
  value=$(ufw_conf_get "$defaults" DEFAULT_FORWARD_POLICY)
  case "$value" in
    DROP | REJECT) report_pass "politica de forward $value (con ip_forward=1 evita enrutar LAN/wifi/VPN)" ;;
    *) report_fail "DEFAULT_FORWARD_POLICY=${value:-<sin definir>}: con ip_forward=1 el equipo enruta entre redes (ufw default deny routed)" ;;
  esac
  value=$(ufw_conf_get "$defaults" IPV6)
  if [[ "${value,,}" == yes ]]; then
    report_pass "ufw filtra tambien IPv6"
  else
    report_warn "IPV6=${value:-<sin definir>}: el trafico IPv6 no pasa por ufw"
  fi
}

# usage: ufw_audit_sysctl OUR_CONF -> el sysctl.conf de ufw se aplica despues
# del nuestro; el de serie fija tcp_syncookies=0 y log_martians=0
ufw_audit_sysctl() {
  local ours=$1 ipt_sysctl
  ipt_sysctl=$(ufw_conf_get "$(sysroot_path /etc/default/ufw)" IPT_SYSCTL)
  if [[ -z "$ipt_sysctl" ]]; then
    report_pass "ufw no aplica sysctl propios (IPT_SYSCTL vacio)"
    return 0
  fi
  sysctl_audit_overrides "$ours" "$(sysroot_path "$ipt_sysctl")" \
    "ufw lo aplica al arrancar, despues de /etc/sysctl.d: corrigelo en $ipt_sysctl"
}

# usage: ufw_audit_other_firewall -> sin ufw puede haber otro cortafuegos: no
# es lo mismo "no filtra nada" que "filtra con algo que slacksec no audita"
ufw_audit_other_firewall() {
  local rc_fw rules=0
  rc_fw=$(sysroot_path /etc/rc.d/rc.firewall)
  if [[ -x "$rc_fw" ]]; then
    report_warn "ufw no instalado, pero hay un cortafuegos propio en /etc/rc.d/rc.firewall: slacksec no audita sus reglas (comprueba que deniega por defecto la entrada y el reenvio)"
    return 0
  fi
  if is_live_system && is_root && command -v iptables >/dev/null 2>&1; then
    rules=$(iptables -S INPUT 2>/dev/null | grep -c '^-A' || true)
  fi
  if ((rules > 0)); then
    report_warn "ufw no instalado; hay $rules reglas de entrada de iptables cargadas a mano: no se auditan y no sobreviven a un reinicio si nada las carga al arrancar"
  else
    report_fail "ufw no instalado (/etc/ufw/ufw.conf) ni otro cortafuegos (rc.firewall): el equipo no filtra trafico entrante"
  fi
}

# usage: ufw_tuple_re ACCION PUERTO -> ERE de las lineas "### tuple ###" de
# user.rules con ACCION (tambien ACCION_log y ACCION_log-all), TCP o cualquier
# protocolo, ese puerto de destino y de entrada ("in" o "in_INTERFAZ")
ufw_tuple_re() {
  printf '^### tuple ### %s(_log(-all)?)? (tcp|any) %s .* in(_[^ ]+)?$\n' "$1" "$2"
}

# usage: ufw_audit_ssh_limit -> si sshd esta en uso y ufw le abre el puerto,
# que sea con "limit" (corta a quien abre 6 conexiones en 30 s)
ufw_audit_ssh_limit() {
  local rules port
  ssh_server_in_use || return 0
  rules=$(sysroot_path /etc/ufw/user.rules)
  [[ -e "$rules" ]] || return 0
  if [[ ! -r "$rules" ]]; then
    report_skip "sin root no se lee /etc/ufw/user.rules (limite de conexiones a sshd)"
    return 0
  fi
  port=$(ssh_first_value "$(sysroot_path /etc/ssh/sshd_config)" Port 2>/dev/null || true)
  port=${port:-22}
  if grep -qE "$(ufw_tuple_re limit "$port")" "$rules"; then
    report_pass "ufw limita las conexiones a sshd (limit $port/tcp)"
  elif grep -qE "$(ufw_tuple_re allow "$port")" "$rules"; then
    report_warn "ufw abre el puerto $port de sshd sin limite de conexiones: ufw delete allow $port/tcp && ufw limit $port/tcp"
  fi
}

# usage: ufw_audit OUR_SYSCTL_CONF
ufw_audit() {
  section "Firewall (ufw)"
  if ! ufw_detected; then
    ufw_audit_other_firewall
    return 0
  fi
  ufw_audit_enabled
  ufw_audit_boot
  ufw_audit_policies
  ufw_audit_sysctl "$1"
  ufw_audit_ssh_limit
}

# --- ufw-docker --------------------------------------------------------------
# El bloque "# BEGIN UFW AND DOCKER ... # END UFW AND DOCKER" que "ufw-docker
# install" anade al final de after.rules y after6.rules, copiado literal en
# configs/ufw-docker-after{,6}.rules: asi "ufw-docker check" no ve diferencias
# y "ufw-docker allow" sigue funcionando. No hace falta el script ufw-docker:
# basta "ufw route allow ..." para abrir un puerto de un contenedor.

# usage: ufw_docker_block_src RULES_FILE CONFIGS -> bloque de serie para ese fichero
ufw_docker_block_src() {
  case "${1##*/}" in
    after6.rules) printf '%s\n' "$2/ufw-docker-after6.rules" ;;
    *) printf '%s\n' "$2/ufw-docker-after.rules" ;;
  esac
}

# usage: ufw_docker_unreadable RULES_FILE -> 0 si existe pero no se puede leer
# (ufw instala sus *.rules con modo 0640: sin root no se sabe que bloque tienen)
ufw_docker_unreadable() {
  [[ -e "$1" && ! -r "$1" ]]
}

# usage: ufw_docker_block RULES_FILE -> el bloque que tiene instalado (o nada)
ufw_docker_block() {
  [[ -r "$1" ]] || return 0
  sed -n '/^# BEGIN UFW AND DOCKER/,/^# END UFW AND DOCKER/p' "$1"
}

# usage: ufw_docker_edit_rules RULES_FILE CONFIGS -> imprime RULES_FILE sin el
# bloque de ufw-docker que tuviera y con el de serie al final (lo mismo que
# "ufw-docker install"); el resto del original se conserva entero
ufw_docker_edit_rules() {
  local file=$1 configs=$2
  sed '/^# BEGIN UFW AND DOCKER/,/^# END UFW AND DOCKER/d' "$file"
  if [[ -s "$file" && -n "$(tail -c1 "$file")" ]]; then printf '\n'; fi
  cat -- "$(ufw_docker_block_src "$file" "$configs")"
}

# usage: ufw_docker_precheck CONFIGS -> comprueba que el kernel carga los
# bloques (conntrack, limit, LOG): si after.rules no carga, ufw no arranca y el
# equipo se queda sin firewall. "--test" no aplica nada. Solo en vivo y con root.
ufw_docker_precheck() {
  local configs=$1 tool block
  is_live_system && is_root || return 0
  for tool in iptables-restore ip6tables-restore; do
    command -v "$tool" >/dev/null 2>&1 || continue
    block=$configs/ufw-docker-after.rules
    if [[ "$tool" == ip6* ]]; then
      # con IPV6=no ufw no carga after6.rules
      [[ "$(ufw_conf_get /etc/default/ufw IPV6)" == [Yy][Ee][Ss] ]] || continue
      block=$configs/ufw-docker-after6.rules
    fi
    "$tool" --test --noflush <"$block" ||
      die "${block##*/} no carga en este kernel ($tool --test): ufw no arrancaria; no se instala nada"
  done
}

# usage: ufw_docker_accepts_docker0 -> 0 si after.rules acepta en DOCKER-USER
# el trafico docker0 -> docker0. DOCKER-USER va antes que las cadenas de Docker,
# asi que esa regla anula "icc": false.
ufw_docker_accepts_docker0() {
  grep -q -- '^-A DOCKER-USER -i docker0 -o docker0 -j ACCEPT' <<<"$(ufw_docker_block "$(sysroot_path /etc/ufw/after.rules)")"
}
