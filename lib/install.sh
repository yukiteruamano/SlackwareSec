# shellcheck shell=bash
# Instalacion de configs: validacion previa de todo antes de escribir, copia de
# seguridad de cada fichero cambiado (lib/backup.sh) y vuelta atras automatica
# del componente cuya validacion final falla.
#
# Dos tipos de destino:
#   fichero  se copia configs/<fuente> (drop-ins y ficheros propios)
#   edicion  "@funcion DESTINO CONFIGS": imprime el ORIGINAL con el minimo cambio
#            (una linea Include/.include, el bloque de ufw-docker); todo lo
#            demas se conserva

readonly INSTALL_COMPONENTS=(sysctl openssl gnutls mozilla chromium modprobe ssh ssh-client sudoers docker ufw-docker auditd cron)
# Solo si se nombran: cambian como resuelve nombres el equipo (dns) o con que
# MAC y direcciones IPv6 sale a la red (networkmanager), o a quien llega el
# correo del sistema (postfix), los puertos de NFS (nfs) o en que interfaces
# responde mDNS (avahi)
readonly INSTALL_OPTIONAL=(dns networkmanager postfix nfs avahi)
# Lo que ejecuta el cron semanal (configs/slacksec-cron): la copia de ./install.sh
readonly INSTALL_CRON_SLACKSEC=/opt/slacksec/bin/slacksec
# 1 con "install --force": instala ssh aunque nadie tenga claves autorizadas
# shellcheck disable=SC2034  # lo lee ssh_lockout_guard (lib/ssh.sh)
INSTALL_FORCE=0
# 1 si install_entry ha escrito algo del componente en curso
INSTALL_CHANGED=0
# Componentes que no validaron en el ultimo install_components
INSTALL_FAILED=()

# usage: install_was_ours FLAG DESTINO CONFIGS -> 0 si DESTINO es identico a
# alguno de los ficheros de "keep=A,B..." (lo que instalaban versiones
# anteriores de slacksec): entonces se puede sustituir
install_was_ours() {
  local old
  local -a olds=()
  [[ "$1" == keep=* ]] || return 1
  IFS=, read -ra olds <<<"${1#keep=}"
  for old in "${olds[@]}"; do
    if cmp -s "$3/$old" "$2"; then return 0; fi
  done
  return 1
}

# usage: install_targets COMPONENT -> lineas "<fuente> <destino> <modo> [flag]"
#   modo "-"      conserva modo y propietario del original (ediciones)
#   flag keep     si el destino existe y difiere no se pisa: se muestra el diff
#   flag keep=ANT[,ANT2...] lo mismo, salvo que el destino sea identico a uno de configs/ANT
#                 (lo que instalaba una version anterior de slacksec): se pisa
#   flag existing la edicion solo se hace si el original existe
# El orden importa: el drop-in antes que la linea que lo carga.
install_targets() {
  case "$1" in
    sysctl)
      printf '%s %s %s\n' 90-local-sysctl.conf /etc/sysctl.d/90-local-sysctl.conf 0644 \
        rc.sysctl-ifaces /etc/rc.d/rc.sysctl-ifaces 0755
      ;;
    openssl)
      printf '%s %s %s\n' openssl-hardening.cnf "$(openssl_dropin)" 0644
      printf '%s %s %s %s\n' @openssl_edit_main "$(openssl_main_conf)" - existing
      ;;
    gnutls) printf '%s %s %s %s\n' gnutls-config /etc/gnutls/config 0644 keep ;;
    mozilla)
      printf '%s %s %s %s\n' firefox-policies.json /etc/firefox/policies/policies.json 0644 keep=mozilla-policies.json,firefox-policies-v1.json,firefox-policies-v2.json \
        mozilla-policies.json /etc/thunderbird/policies/policies.json 0644 keep
      flatpak_policy_targets mozilla
      ;;
    chromium)
      printf '%s %s %s\n' chromium-policies.json /etc/chromium/policies/managed/slacksec.json 0644 \
        chromium-policies.json /etc/opt/chrome/policies/managed/slacksec.json 0644 \
        chromium-policies.json /etc/brave/policies/managed/slacksec.json 0644 \
        brave-policies.json /etc/brave/policies/managed/slacksec-brave.json 0644
      flatpak_policy_targets chromium
      ;;
    sudoers)
      printf '%s %s %s\n' sudoers-hardening /etc/sudoers.d/50-slacksec 0440
      printf '%s %s %s %s\n' @privesc_sudoers_edit_main /etc/sudoers - existing
      ;;
    auditd) printf '%s %s %s\n' @logging_audit_rules "$LOGGING_AUDIT_RULES" 0640 ;;
    cron) printf '%s %s %s\n' slacksec-cron /etc/cron.weekly/slacksec 0755 ;;
    dns)
      printf '%s %s %s\n' @dns_nm_dns_conf "$DNS_NM_CONF" 0644 \
        @dns_nm_dnsmasq_conf "$DNS_NM_DNSMASQ_DIR/50-slacksec.conf" 0644
      ;;
    postfix)
      printf '%s %s %s %s\n' @postfix_edit_main "$POSTFIX_MAIN" - existing \
        @postfix_edit_master "$POSTFIX_MASTER" - existing \
        @postfix_edit_aliases "$POSTFIX_ALIASES" - existing
      ;;
    networkmanager) printf '%s %s %s\n' nm-privacy.conf /etc/NetworkManager/conf.d/50-slacksec-privacy.conf 0644 ;;
    nfs)
      printf '%s %s %s %s\n' @nfs_edit_rpc_defaults "$NFS_RPC_DEFAULTS" - existing
      printf '%s %s %s\n' @nfs_lockd_modprobe "$NFS_LOCKD_MODPROBE" 0644 \
        @nfs_ufw_app_conf "$NFS_UFW_APP_FILE" 0644
      ;;
    avahi) printf '%s %s %s %s\n' @avahi_edit_conf "$AVAHI_CONF" - existing ;;
    modprobe) printf '%s %s %s\n' modprobe-hardening.conf /etc/modprobe.d/hardening.conf 0644 ;;
    ssh)
      printf '%s %s %s\n' sshd-hardening.conf /etc/ssh/sshd_config.d/50-hardening.conf 0600
      printf '%s %s %s %s\n' @ssh_edit_main /etc/ssh/sshd_config - existing
      ;;
    ssh-client)
      printf '%s %s %s\n' ssh-client-hardening.conf /etc/ssh/ssh_config.d/50-hardening.conf 0644
      printf '%s %s %s %s\n' @ssh_client_edit_main /etc/ssh/ssh_config - existing
      ;;
    docker) printf '%s %s %s %s\n' docker-daemon.json /etc/docker/daemon.json 0644 keep ;;
    ufw-docker)
      printf '%s %s %s %s\n' @ufw_docker_edit_rules /etc/ufw/after.rules - existing \
        @ufw_docker_edit_rules /etc/ufw/after6.rules - existing
      ;;
    *) return 1 ;;
  esac
}

# usage: install_target_missing COMPONENT DEST -> motivo (y 0) si DEST no debe
# instalarse porque el programa al que configura no esta en el sistema
install_target_missing() {
  local app
  case "$1" in
    openssl) [[ -e $(sysroot_path "$(openssl_main_conf)") ]] || printf 'no existe %s\n' "$(openssl_main_conf)" ;;
    gnutls) tls_gnutls_installed || printf 'GnuTLS no esta instalado\n' ;;
    mozilla)
      [[ "$2" != "$FLATPAK_EXT_DIR"/* ]] || return 0 # Firefox de Flatpak: solo se lista si esta
      app=${2#/etc/}
      app=${app%%/*}
      [[ -n $(tls_mozilla_dir "$app") ]] || printf '%s no esta instalado\n' "$app"
      ;;
    ssh) [[ -e $(sysroot_path /etc/ssh/sshd_config) ]] || printf 'no existe /etc/ssh/sshd_config (sshd no instalado)\n' ;;
    ssh-client) [[ -e $(sysroot_path /etc/ssh/ssh_config) ]] || printf 'no existe /etc/ssh/ssh_config (OpenSSH no instalado)\n' ;;
    docker) docker_detected || printf 'Docker no esta instalado\n' ;;
    ufw-docker) ufw_detected || printf 'ufw no esta instalado\n' ;;
    chromium) desktop_chromium_missing "$2" ;;
    sudoers) [[ -e $(sysroot_path /etc/sudoers) ]] || printf 'sudo no esta instalado (sin /etc/sudoers)\n' ;;
    auditd) logging_auditd_installed || printf 'auditd no esta instalado (paquete audit de SlackBuilds)\n' ;;
    cron)
      if [[ ! -d $(sysroot_path /etc/cron.weekly) ]]; then
        printf 'no existe /etc/cron.weekly (cron no instalado)\n'
      elif [[ ! -x $(sysroot_path "$INSTALL_CRON_SLACKSEC") ]]; then
        printf 'slacksec no esta instalado en %s (./install.sh): el cron no tendria que ejecutar\n' "${INSTALL_CRON_SLACKSEC%/bin/*}"
      fi
      ;;
    dns) dns_nm_missing ;;
    networkmanager) nm_installed || printf 'NetworkManager no esta instalado\n' ;;
    postfix) postfix_installed || printf 'Postfix no esta instalado\n' ;;
    nfs)
      if [[ "$2" == "$NFS_UFW_APP_FILE" ]]; then
        ufw_detected || printf 'ufw no esta instalado\n'
      else
        nfs_client_installed || printf 'rpcbind y rpc.statd no estan instalados (nfs-utils)\n'
      fi
      ;;
    avahi) avahi_installed || printf 'avahi-daemon no esta instalado\n' ;;
  esac | grep .
}

# usage: install_validate_components NAME... -> falla con nombres desconocidos
install_validate_components() {
  local name
  for name in "$@"; do
    install_targets "$name" >/dev/null || die "componente desconocido: $name (validos: ${INSTALL_COMPONENTS[*]} ${INSTALL_OPTIONAL[*]})"
  done
}

# usage: install_require_sources CONFIGS COMPONENT... -> muere si falta en
# configs/ algun fichero que se va a instalar (copia incompleta de slacksec)
install_require_sources() {
  local configs=$1 component src
  shift
  for component in "$@"; do
    while read -r src _; do
      [[ "$src" == @* || -r "$configs/$src" ]] ||
        die "falta $configs/$src (componente $component): la copia de slacksec esta incompleta; no se instala nada"
    done < <(install_targets "$component")
  done
  [[ " $* " != *" ufw-docker "* ]] || [[ -r "$configs/ufw-docker-after.rules" && -r "$configs/ufw-docker-after6.rules" ]] ||
    die "faltan $configs/ufw-docker-after{,6}.rules: la copia de slacksec esta incompleta; no se instala nada"
  [[ " $* " != *" auditd "* || -r "$configs/audit-rules" ]] ||
    die "falta $configs/audit-rules: la copia de slacksec esta incompleta; no se instala nada"
  [[ " $* " != *" dns "* || ( -r "$configs/nm-dnsmasq.conf" && -r "$configs/nm-dns.conf" ) ]] ||
    die "falta $configs/nm-dnsmasq.conf o nm-dns.conf: la copia de slacksec esta incompleta; no se instala nada"
  [[ " $* " != *" postfix "* || -r "$configs/postfix-local.cf" ]] ||
    die "falta $configs/postfix-local.cf: la copia de slacksec esta incompleta; no se instala nada"
  [[ " $* " != *" mozilla "* || -r "$configs/mozilla-policies.json" ]] ||
    die "falta $configs/mozilla-policies.json: la copia de slacksec esta incompleta; no se instala nada"
}

# usage: install_component_paths COMPONENT... -> rutas reales (sin SYSROOT) que
# instala cada componente; las usa "restore COMPONENTE" y la vuelta atras
install_component_paths() {
  local component dest
  for component in "$@"; do
    while read -r _ dest _; do
      dest=$(sysroot_path "$dest")
      if [[ -L "$dest" ]] && is_live_system; then dest=$(readlink -f -- "$dest"); fi
      printf '%s\n' "${dest#"$SLACKSEC_SYSROOT"}"
    done < <(install_targets "$component")
  done
}

# usage: install_precheck CONFIGS COMPONENT -> valida con las herramientas
# reales. Se llama para todos los componentes ANTES de escribir nada.
install_precheck() {
  local configs=$1 component=$2 dest
  while read -r _ dest _; do
    dest=$(sysroot_path "$dest")
    [[ ! -e "$dest" || -r "$dest" ]] ||
      die "no se puede leer ${dest#"$SLACKSEC_SYSROOT"} (sin permiso): no se instala nada"
  done < <(install_targets "$component")
  if ! is_live_system; then
    while read -r _ dest _; do
      [[ ! -L $(sysroot_path "$dest") ]] ||
        die "$dest es un enlace simbolico dentro de --root (apuntaria al anfitrion): no se instala nada"
    done < <(install_targets "$component")
  fi
  case "$component" in
    openssl) openssl_precheck "$configs/openssl-hardening.cnf" ;;
    gnutls) tls_gnutls_precheck "$configs" ;;
    ssh) ssh_precheck "$configs/sshd-hardening.conf" ;;
    ssh-client) ssh_client_precheck "$configs/ssh-client-hardening.conf" ;;
    ufw-docker) ufw_docker_precheck "$configs" ;;
    sudoers) privesc_sudoers_precheck "$configs/sudoers-hardening" ;;
    dns) dns_precheck "$configs" ;;
    postfix) postfix_precheck "$configs" ;;
    nfs) nfs_precheck "$configs" ;;
    docker)
      if is_live_system && command -v dockerd >/dev/null 2>&1; then
        dockerd --validate --config-file "$configs/docker-daemon.json" >/dev/null ||
          die "docker-daemon.json no valida (dockerd --validate): no se instala nada"
      fi
      ;;
  esac
}

# usage: install_verify COMPONENT -> 1 (con el motivo en pantalla) si lo que
# hay instalado de COMPONENT no valida con su programa. No cambia nada: lo usan
# install (si falla, deshace el componente), rollback y restore.
install_verify() {
  local reason rc=0
  is_live_system || return 0
  case "$1" in
    openssl)
      command -v openssl >/dev/null 2>&1 && [[ -e "$(openssl_main_conf)" ]] || return 0
      if ! reason=$(openssl_validate "$(openssl_main_conf)"); then
        log_error "openssl.cnf: $reason"
        return 1
      fi
      ;;
    gnutls)
      [[ -e /etc/gnutls/config ]] || return 0
      if ! tls_gnutls_validate /etc/gnutls/config; then
        log_error "/etc/gnutls/config no valida (GNUTLS_SYSTEM_PRIORITY_FAIL_ON_INVALID=1 gnutls-cli --list)"
        return 1
      fi
      ;;
    ssh)
      command -v sshd >/dev/null 2>&1 && [[ -e /etc/ssh/sshd_config ]] || return 0
      reason=$(ssh_sshd_test /etc/ssh/sshd_config) || rc=$?
      # 2 = sin claves de host: sshd no ha arrancado nunca y no se puede validar
      if ((rc == 1)); then
        log_error "sshd no acepta la configuracion actual ($reason): NO reinicies sshd hasta corregirlo"
        return 1
      fi
      ;;
    ssh-client)
      command -v ssh >/dev/null 2>&1 && [[ -e /etc/ssh/ssh_config ]] || return 0
      if ! ssh -G -F /etc/ssh/ssh_config localhost >/dev/null; then
        log_error "ssh no acepta /etc/ssh/ssh_config (ssh -G -F /etc/ssh/ssh_config localhost)"
        return 1
      fi
      ;;
    dns | networkmanager)
      command -v NetworkManager >/dev/null 2>&1 || return 0
      if ! reason=$(NetworkManager --print-config 2>&1 >/dev/null); then
        log_error "NetworkManager no acepta su configuracion (NetworkManager --print-config: $(tr '\n' ' ' <<<"$reason")): no lo reinicies hasta corregirlo"
        return 1
      fi
      ;;
    postfix)
      command -v postfix >/dev/null 2>&1 && [[ -e "$POSTFIX_MAIN" ]] || return 0
      if ! reason=$(postfix check 2>&1); then
        log_error "postfix check no acepta la configuracion ($(tr '\n' ' ' <<<"$reason")): no arranques ni recargues Postfix hasta corregirlo"
        return 1
      fi
      ;;
    sudoers)
      command -v visudo >/dev/null 2>&1 && [[ -e /etc/sudoers ]] || return 0
      if ! reason=$(visudo -c 2>&1); then
        log_error "visudo -c no acepta /etc/sudoers con sus drop-in ($(tr '\n' ' ' <<<"$reason")): no cierres la sesion de root hasta corregirlo"
        return 1
      fi
      ;;
  esac
}

# usage: install_verify_all -> valida todos los componentes; lista los que fallan
# y devuelve 1. Para despues de un rollback o un restore.
install_verify_all() {
  local component
  local -a bad=()
  for component in "${INSTALL_COMPONENTS[@]}" "${INSTALL_OPTIONAL[@]}"; do
    install_verify "$component" || bad+=("$component")
  done
  ((${#bad[@]} == 0)) && return 0
  log_error "la configuracion que ha quedado no valida: ${bad[*]}"
  return 1
}

# usage: install_apply CONFIGS COMPONENT CHANGED(0|1) -> lo que se puede aplicar
# en caliente, y como aplicar el resto. Las instrucciones solo si algo cambio.
install_apply() {
  local configs=$1 component=$2 changed=$3
  is_live_system || return 0
  if [[ "$component" == sysctl ]]; then
    # Tambien sin cambios en los ficheros: el kernel puede tener otros valores
    sysctl_apply_live "$configs/90-local-sysctl.conf"
    sysctl_ifaces_hooked || log_info "  FALTA: rc.sysctl-ifaces no se llama al arrancar. Anade a /etc/rc.d/rc.local: [ -x /etc/rc.d/rc.sysctl-ifaces ] && /etc/rc.d/rc.sysctl-ifaces"
    return 0
  fi
  ((changed)) || return 0
  case "$component" in
    openssl) log_info "  OpenSSL validado (carga y politica TLS); aplica a los programas que arranquen a partir de ahora" ;;
    gnutls) log_info "  validado; aplica a los programas que arranquen a partir de ahora" ;;
    mozilla) log_info "  aplica al reiniciar Firefox/Thunderbird; compruebalo en about:policies" ;;
    chromium) log_info "  aplica al reiniciar el navegador; compruebalo en chrome://policy (brave://policy en Brave)" ;;
    sudoers) log_info "  validado con visudo -c; aplica a los sudo que se ejecuten a partir de ahora (registro en /var/log/sudo.log)" ;;
    auditd) log_info "  aplica con: augenrules --load (regenera /etc/audit/audit.rules con rules.d/ y las carga); comprueba con auditctl -l; consulta con ausearch -i -k slacksec-docker" ;;
    cron) log_info "  cada semana: informe en /var/log/slacksec.log; si hay FAIL o avisos nuevos, aviso en /var/log/syslog y correo a root (si hay un servidor de correo en marcha). Pruebalo ya con: /etc/cron.weekly/slacksec" ;;
    dns) log_info "  aplica con: /etc/rc.d/rc.networkmanager restart; /etc/resolv.conf debe quedar con nameserver 127.0.0.1. Revisa los DNS fijos (servers=) en $DNS_NM_CONF. Revisa los dominios de tu red (rebind-domain-ok) y DNSSEC en $DNS_NM_DNSMASQ_DIR/50-slacksec.conf; los de una VPN que los empuje el servidor o un dominio publico que tu DNS resuelva a IPs de la LAN, anadelos a mano. rc.dnsmasq tiene que quedar sin +x (chocaria en el puerto 53)" ;;
    postfix) postfix_apply ;;
    nfs) log_info "  aplica con los NFS desmontados: /etc/rc.d/rc.rpc restart (o al reiniciar). Para que el servidor pueda avisar de bloqueos y reinicios, abrele solo a el los puertos: $(nfs_ufw_hint) (si ya tenias la regla: ufw app update $NFS_UFW_APP)" ;;
    avahi) log_info "  aplica con /etc/rc.d/rc.avahidaemon restart. Revisa allow-interfaces en $AVAHI_CONF: si cambias de tarjeta de red (o de nombre de interfaz), ponla ahi" ;;
    networkmanager) log_info "  aplica al reconectar cada red (nmcli connection up RED) o con /etc/rc.d/rc.networkmanager restart. La MAC Wi-Fi cambia: rehaz las reservas DHCP o filtros por MAC del router" ;;
    ssh) log_info "  sshd validado; aplica con: /etc/rc.d/rc.sshd restart (con otra sesion abierta)" ;;
    ssh-client) log_info "  cliente ssh validado; aplica a las conexiones nuevas (tu ~/.ssh/config sigue mandando)" ;;
    docker) log_info "  aplica con: /etc/rc.d/rc.docker restart (para los contenedores). Los ya creados conservan su -p: recrealos (docker compose up -d --force-recreate)" ;;
    modprobe) log_info "  los bloqueos aplican a cargas futuras; lsmod para ver lo ya cargado" ;;
    ufw-docker) log_info "  aplica con: ufw reload (o /etc/rc.d/rc.ufw restart); comprueba con: iptables -S DOCKER-USER" ;;
  esac
}

# usage: install_revert_component COMPONENT -> deshace lo que este install
# cambio en COMPONENT (entradas de BACKUP_DIR), en orden inverso
install_revert_component() {
  local path state entry
  local -a entries=() dirs=()
  mapfile -t entries < <(install_component_paths "$1")
  for ((entry = ${#entries[@]} - 1; entry >= 0; entry--)); do
    while read -r state path; do
      if [[ "$state" == NEWDIR ]]; then
        if [[ "${entries[entry]}" == "$path"/* ]]; then dirs+=("$path"); fi
      elif [[ "$path" == "${entries[entry]}" ]]; then
        backup_put_back "$BACKUP_DIR" "$state" "$path"
      fi
    done <"$BACKUP_DIR/MANIFEST"
  done
  if ((${#dirs[@]})); then printf '%s\n' "${dirs[@]}" | sort -u | backup_remove_dirs; fi
}

# usage: install_show_diff SRC DEST
install_show_diff() {
  local src=$1 dest=$2
  if [[ ! -e "$dest" ]]; then
    log_info "  + $dest (nuevo)"
  elif cmp -s "$src" "$dest"; then
    log_info "  = $dest (sin cambios)"
  else
    log_info "  ~ $dest"
    diff -u --label "$dest" --label "$dest (con slacksec)" "$dest" "$src" | sed 's/^/      /' || true
  fi
}

# usage: install_write SRC DEST MODE -> escribe SRC en DEST de forma atomica
# (temporal en el mismo directorio + mv): un corte a medias no deja un fichero
# truncado. MODE "-": conserva modo y propietario del original.
install_write() {
  local src=$1 dest=$2 mode=$3 tmp
  mkdir -p -- "$(dirname "$dest")"
  tmp=$(mktemp "$dest.slacksec.XXXXXX")
  tmp_register "$tmp"
  cat -- "$src" >"$tmp"
  if [[ "$mode" == - && -e "$dest" ]]; then
    chmod --reference="$dest" -- "$tmp"
    chown --reference="$dest" -- "$tmp" 2>/dev/null || true
  else
    chmod "${mode/#-/0644}" -- "$tmp"
  fi
  mv -f -- "$tmp" "$dest"
}

# usage: install_entry CONFIGS APPLY COMPONENT SRC DEST MODE FLAG -> un destino
install_entry() {
  local configs=$1 apply=$2 component=$3 src=$4 dest=$5 mode=$6 flag=$7 cand reason
  if reason=$(install_target_missing "$component" "$dest"); then
    log_info "  . $dest: $reason, no se instala"
    return 0
  fi
  dest=$(sysroot_path "$dest")
  # Enlace simbolico: en vivo se escribe en su destino (Debian:
  # /usr/lib/ssl/openssl.cnf -> /etc/ssl/openssl.cnf) para no convertirlo en
  # fichero. Con --root un enlace absoluto apuntaria al anfitrion: se rechaza.
  if [[ -L "$dest" ]]; then
    is_live_system || die "${dest#"$SLACKSEC_SYSROOT"} es un enlace simbolico dentro de --root (apuntaria al anfitrion): no se toca"
    dest=$(readlink -f -- "$dest")
  fi
  # Sin root no se leen /etc/sudoers (0440) ni el drop-in de sshd (0600): no
  # se puede comparar. Con --apply no llega aqui (install_precheck).
  if [[ -e "$dest" && ! -r "$dest" ]]; then
    log_info "  ? $dest: sin permiso de lectura, no se puede comparar (ejecutalo como root)"
    return 0
  fi
  if [[ "$src" == @* ]]; then
    if [[ "$flag" == existing && ! -e "$dest" ]]; then
      log_info "  . $dest no existe: no se crea (solo se edita el original)"
      return 0
    fi
    cand=$(mktemp)
    tmp_register "$cand"
    "${src#@}" "$dest" "$configs" >"$cand"
  else
    cand="$configs/$src"
  fi

  if [[ "$flag" == keep* && -e "$dest" ]] && ! cmp -s "$cand" "$dest" &&
    ! install_was_ours "$flag" "$dest" "$configs"; then
    install_show_diff "$cand" "$dest"
    log_info "    ya existe y no se sobrescribe: fusiona a mano los cambios de configs/$src"
  elif ! ((apply)); then
    install_show_diff "$cand" "$dest"
  elif [[ -e "$dest" ]] && cmp -s "$cand" "$dest"; then
    log_info "  = $dest (sin cambios)"
  else
    backup_save "$dest"
    install_write "$cand" "$dest" "$mode"
    INSTALL_CHANGED=1
    log_info "  -> $dest"
  fi
  if [[ "$src" == @* ]]; then rm -f -- "$cand"; fi
}

# usage: install_components CONFIGS_DIR APPLY(0|1) COMPONENT...
# Deja en INSTALL_FAILED los componentes que no validaron. NO devuelve su
# resultado como codigo de salida a proposito: quien la llamara con "|| ..." o
# en un "if" desactivaria "set -e" dentro de ella y de todo lo que llama, y un
# fallo de escritura pasaria por exito. Hay que llamarla sola y mirar
# INSTALL_FAILED despues.
install_components() {
  local configs=$1 apply=$2 component src dest mode flag id
  INSTALL_FAILED=()
  shift 2
  (($#)) || set -- "${INSTALL_COMPONENTS[@]}"
  install_validate_components "$@"
  install_require_sources "$configs" "$@"

  if ((apply)); then
    require_root_for_live
    for component in "$@"; do
      install_precheck "$configs" "$component"
    done
    backup_create install
    log_info "Copia de seguridad de lo que cambie: ${BACKUP_DIR##*/}"
  else
    log_info "Modo simulacion: no se escribe nada (anade --apply para instalar)."
  fi

  for component in "$@"; do
    section "$component"
    INSTALL_CHANGED=0
    while read -r src dest mode flag; do
      install_entry "$configs" "$apply" "$component" "$src" "$dest" "$mode" "$flag"
    done < <(install_targets "$component")
    ((apply)) || continue
    if ! install_verify "$component"; then
      if ((INSTALL_CHANGED)); then
        log_error "$component: la validacion final falla; se deshacen sus cambios"
        install_revert_component "$component"
      else
        log_error "$component: no valida, y no es por este install (no ha cambiado nada): corrigelo a mano"
      fi
      INSTALL_FAILED+=("$component")
      continue
    fi
    install_apply "$configs" "$component" "$INSTALL_CHANGED"
  done

  ((apply)) || return 0
  id=${BACKUP_DIR##*/}
  if backup_finish; then
    printf '\nCopia de seguridad: %s  (deshacer: slacksec rollback %s; todo: slacksec restore)\n' "$id" "$id"
  else
    printf '\nNada que cambiar.\n'
  fi
  if ((${#INSTALL_FAILED[@]})); then
    log_error "no validan: ${INSTALL_FAILED[*]} (lo que cambio este install en ellos se ha deshecho)"
  fi
}
