# shellcheck shell=bash
# Registro, integridad y volcados de memoria. Solo lectura.
# Depende de system_check_mode (lib/system.sh), loose_paths (lib/common.sh) y
# kconfig_load (lib/kconfig.sh).

# usage: logging_syslog_keeps_authpriv FICHERO -> 0 si alguna regla guarda
# authpriv: un selector con authpriv o "*" (authpriv.*, authpriv.notice,
# auth,authpriv.*, *.*) que un ".none" posterior de la misma regla no anule
# ("*.info;authpriv.none" lo excluye). Une las lineas que acaban en "\".
logging_syslog_keeps_authpriv() {
  awk '
    /^[[:space:]]*#/ { next }
    {
      line = $0
      if (rule != "") sub(/^[[:space:]]+/, "", line)
      rule = rule line
    }
    /\\$/ { sub(/\\$/, "", rule); next }
    {
      sel = rule; rule = ""
      sub(/^[[:space:]]+/, "", sel); sub(/[[:space:]].*/, "", sel)
      n = split(sel, parts, ";"); keeps = 0
      for (i = 1; i <= n; i++) {
        dot = index(parts[i], ".")
        if (!dot) continue
        fac = "," substr(parts[i], 1, dot - 1) ","
        prio = substr(parts[i], dot + 1)
        if (fac !~ /,(authpriv|\*),/ || prio ~ /^!/) continue
        keeps = (prio != "none")
      }
      if (keeps) found = 1
    }
    END { exit !found }' "$1"
}

logging_audit_syslog() {
  local conf found='' rc
  for conf in /etc/syslog.conf /etc/rsyslog.conf; do
    if [[ -r "$(sysroot_path "$conf")" ]]; then
      found=$conf
      break
    fi
  done
  if [[ -z "$found" ]]; then
    report_warn "sin /etc/syslog.conf ni /etc/rsyslog.conf: no queda registro de accesos"
    return 0
  fi
  if logging_syslog_keeps_authpriv "$(sysroot_path "$found")"; then
    report_pass "syslog guarda authpriv (accesos, su, sudo) segun $found"
  else
    report_warn "$found no guarda authpriv: los accesos y los cambios de usuario no quedan registrados"
  fi
  for rc in /etc/rc.d/rc.syslog /etc/rc.d/rc.rsyslogd; do
    if [[ -x "$(sysroot_path "$rc")" ]]; then
      report_pass "syslog arranca con el sistema (${rc##*/})"
      return 0
    fi
  done
  report_fail "syslog no arranca con el sistema: chmod +x /etc/rc.d/rc.syslog"
}

logging_audit_files() {
  if [[ -x "$(sysroot_path /etc/cron.daily/logrotate)" ]]; then
    report_pass "logrotate activo (cron.daily)"
  else
    report_warn "logrotate no se ejecuta a diario: los logs crecen sin limite y pueden llenar /var"
  fi
  system_check_mode /var/log/secure 640
  system_check_mode /var/log/messages 640
  system_check_mode /var/log/syslog 640
}

logging_audit_integrity() {
  if [[ -x "$(sysroot_path /usr/bin/aide)" || -x "$(sysroot_path /usr/sbin/aide)" ]]; then
    if compgen -G "$(sysroot_path /var/lib/aide)/aide.db*" >/dev/null; then
      report_pass "AIDE instalado y con base de datos"
    else
      report_warn "AIDE instalado pero sin base de datos: aide --init"
    fi
  else
    report_info "sin vigilancia de integridad: nada avisa si alguien cambia un binario del sistema (AIDE, en SlackBuilds)"
  fi
}

# usage: logging_audit_cores -> un volcado de un proceso de root contiene sus
# secretos; core_pattern con "|" ejecuta un programa como root
logging_audit_cores() {
  local file pattern dir limits
  file=$SLACKSEC_PROC_SYS/kernel/core_pattern
  if has_runtime && [[ -r "$file" ]]; then
    IFS= read -r pattern <"$file" || true
    if [[ "$pattern" == \|* ]]; then
      report_info "los volcados de memoria se pasan a un programa que corre como root: ${pattern#|}"
    elif [[ "$pattern" == /* ]] && dir=$(dirname "$pattern") && [[ -n $(loose_paths "$(sysroot_path "$dir")") ]]; then
      report_warn "core_pattern escribe en $dir, que otros usuarios pueden modificar"
    fi
  fi
  limits=$(sysroot_path /etc/security/limits.conf)
  if grep -qsE '^[[:space:]]*\*[[:space:]]+hard[[:space:]]+core[[:space:]]+0' "$limits" "$(sysroot_path /etc/security/limits.d)"/*.conf; then
    report_pass "volcados de memoria desactivados en las sesiones de usuario (hard core 0). limits.conf no se aplica a root ni a los servicios que arrancan los rc.d (pam_limits solo actua al abrir sesion); los volcados de programas setuid los corta fs.suid_dumpable = 0 (90-local-sysctl.conf)"
  else
    report_info "volcados de memoria sin limite: si no depuras con cores, '* hard core 0' en /etc/security/limits.conf"
  fi
}

# usage: logging_cron_runs_slacksec -> 0 si cron ejecuta slacksec: una linea
# activa de cron.d o de un crontab, o un script EJECUTABLE de /etc/cron.*
# (run-parts se salta los que no lo son)
logging_cron_runs_slacksec() {
  local dir file
  for dir in /etc/cron.d /var/spool/cron/crontabs; do
    dir=$(sysroot_path "$dir")
    if [[ -r "$dir" ]] && grep -rqsE '^[^#]*slacksec' "$dir"; then return 0; fi
  done
  for dir in /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly; do
    for file in "$(sysroot_path "$dir")"/*; do
      if [[ -f "$file" && -x "$file" ]] && grep -qsE '^[^#]*slacksec' "$file"; then return 0; fi
    done
  done
  return 1
}

# usage: logging_audit_schedule -> una auditoria que nadie repite no detecta cambios
logging_audit_schedule() {
  if logging_cron_runs_slacksec; then
    report_pass "slacksec audit esta programado en cron"
    logging_audit_cron_mail
  else
    report_info "slacksec audit no esta programado: un cambio pasaria desapercibido (slacksec install --apply cron)"
  fi
}

# usage: logging_pid_alive PIDFILE -> 0 si ese proceso sigue en marcha
logging_pid_alive() {
  local pid
  [[ -r "$1" ]] && read -r pid <"$1" && [[ "$pid" =~ ^[0-9]+$ ]] || return 1
  [[ -d "$SLACKSEC_PROC/$pid" ]]
}

# usage: logging_mail_problem -> por que un correo a root no se entregaria
# ahora (vacio si se entregaria). Lo mismo que mail_ready en configs/slacksec-cron.
logging_mail_problem() {
  if [[ ! -x "$(sysroot_path /usr/bin/mail)" && ! -x "$(sysroot_path /bin/mail)" ]]; then
    printf 'no esta el programa mail\n'
  elif [[ -x "$(sysroot_path /usr/sbin/postdrop)" ]]; then
    logging_pid_alive "$(sysroot_path /var/spool/postfix/pid/master.pid)" ||
      printf 'Postfix esta instalado pero parado: el correo se queda en su cola\n'
  elif [[ -e "$(sysroot_path /etc/mail/sendmail.cf)" ]]; then
    logging_pid_alive "$(sysroot_path /var/run/sendmail.pid)" ||
      printf 'Sendmail esta instalado pero parado: el correo se queda en su cola\n'
  fi
}

# usage: logging_audit_cron_mail -> si el cron semanal de slacksec puede avisar
# por correo; si no, donde quedan sus avisos
logging_audit_cron_mail() {
  local problem
  [[ -e "$(sysroot_path /etc/cron.weekly/slacksec)" ]] && has_runtime || return 0
  problem=$(logging_mail_problem)
  [[ -n "$problem" ]] || return 0
  report_info "el cron semanal de slacksec no puede enviar correo ($problem): sus avisos quedan en /var/log/syslog y el informe en /var/log/slacksec.log. Para recibirlo, Postfix solo local: slacksec install --apply postfix"
}

# Reglas de auditd que instala "slacksec install auditd"
readonly LOGGING_AUDIT_RULES=/etc/audit/rules.d/50-slacksec.rules

# usage: logging_auditd_installed -> 0 si esta auditd (paquete audit)
logging_auditd_installed() {
  [[ -x "$(sysroot_path /sbin/auditd)" || -x "$(sysroot_path /usr/sbin/auditd)" ]]
}

# usage: logging_kernel_without_compat -> 0 solo si la config del kernel
# auditado se encuentra y no tiene CONFIG_COMPAT (sin llamadas de 32 bits)
logging_kernel_without_compat() {
  kconfig_load && ! kconfig_is COMPAT y
}

# usage: logging_audit_rules DESTINO CONFIGS -> generador de lib/install.sh:
# configs/audit-rules sin las vigilancias (-w) cuyo directorio padre no existe
# aqui (auditctl pararia en ellas), ni las reglas b32 si el kernel no admite
# llamadas de 32 bits. El socket de Docker se vigila donde este /var/run si no
# es un enlace a /run.
logging_audit_rules() {
  local configs=$2 line path parent compat=1
  logging_kernel_without_compat && compat=0
  while IFS= read -r line || [[ -n "$line" ]]; do
    if ((!compat)) && [[ "$line" == *arch=b32* ]]; then continue; fi
    if [[ "$line" =~ ^-w[[:space:]]+([^[:space:]]+) ]]; then
      path=${BASH_REMATCH[1]}
      if [[ "$path" == /run/docker.sock && -d "$(sysroot_path /var/run)" && ! -L "$(sysroot_path /var/run)" ]]; then
        line=${line/\/run\/docker.sock//var/run/docker.sock}
        path=/var/run/docker.sock
      fi
      parent=$(dirname "$path")
      [[ -d "$(sysroot_path "$parent")" ]] || continue
    fi
    printf '%s\n' "$line"
  done <"$configs/audit-rules"
}

# usage: logging_audit_auditd -> auditd en marcha con las reglas de slacksec:
# deja rastro de quien usa el socket de Docker, cambia cuentas o carga modulos
logging_audit_auditd() {
  local rc rules loaded
  if ! logging_auditd_installed; then
    report_info "sin auditd: no queda rastro de quien usa el socket de Docker (root), cambia cuentas o carga modulos (paquete audit de SlackBuilds; despues slacksec install --apply auditd)"
    return 0
  fi
  rc=$(sysroot_path /etc/rc.d/rc.auditd)
  if [[ -x "$rc" ]]; then
    report_pass "auditd arranca con el sistema (rc.auditd)"
  else
    report_warn "auditd instalado pero no arranca con el sistema: chmod +x /etc/rc.d/rc.auditd"
  fi
  rules=$(sysroot_path "$LOGGING_AUDIT_RULES")
  if [[ ! -e "$rules" ]]; then
    report_warn "auditd sin las reglas de slacksec (Docker, sudo, cuentas, ssh, modulos): slacksec install --apply auditd"
    return 0
  fi
  report_pass "reglas de slacksec para auditd instaladas ($LOGGING_AUDIT_RULES)"
  if [[ -r "$(sysroot_path /etc/audit/audit.rules)" ]] && ! grep -q 'slacksec-' "$(sysroot_path /etc/audit/audit.rules)"; then
    report_warn "/etc/audit/audit.rules no incluye las reglas de rules.d/: augenrules --load"
  fi
  is_live_system && is_root && command -v auditctl >/dev/null 2>&1 || return 0
  loaded=$(auditctl -l 2>/dev/null | grep -c 'slacksec-' || true)
  if ((loaded)); then
    report_pass "$loaded reglas de slacksec cargadas en el kernel (auditctl -l)"
  else
    report_warn "las reglas de slacksec no estan cargadas en el kernel: augenrules --load (o /etc/rc.d/rc.auditd restart)"
  fi
}

logging_audit() {
  section "Registro, integridad y volcados"
  logging_audit_syslog
  logging_audit_files
  logging_audit_integrity
  logging_audit_auditd
  logging_audit_cores
  logging_audit_schedule
}
