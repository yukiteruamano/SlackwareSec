# shellcheck shell=bash
# OpenSSH (sshd): el sshd_config original no se sustituye. El hardening va en
# un drop-in de sshd_config.d/ y basta con que el original lo incluya ANTES de
# su primera opcion (sshd se queda con el primer valor de cada una).

readonly SSH_INCLUDE_LINE='Include /etc/ssh/sshd_config.d/*.conf'
readonly SSH_CLIENT_INCLUDE_LINE='Include /etc/ssh/ssh_config.d/*.conf'
# Opciones del cliente que fija configs/ssh-client-hardening.conf
readonly SSH_CLIENT_WANTED=(hashknownhosts:yes forwardagent:no forwardx11:no)
# Opciones que el drop-in fija y el audit comprueba (clave en minusculas:valor)
readonly SSH_WANTED=(
  permitrootlogin:no passwordauthentication:no kbdinteractiveauthentication:no
  permitemptypasswords:no maxauthtries:3 x11forwarding:no allowtcpforwarding:no
  allowstreamlocalforwarding:no allowagentforwarding:no
)

# usage: ssh_edit_include FILE LINEA_INCLUDE DIR PROGRAMA -> FILE intacto con el
# Include de DIR (sshd_config.d o ssh_config.d) delante de la primera opcion.
# Si ya hay un Include de DIR en esa posicion, FILE sale tal cual (con salto
# de linea final). Acepta "Include ruta" e "Include=ruta", como OpenSSH.
ssh_edit_include() {
  awk -v inc="$2" -v dir="$3" -v who="$4" '
    function add() {
      print "# Anadido por slacksec: los drop-in de " dir "/ se leen antes que el"
      print "# resto (" who " se queda con el primer valor de cada opcion)."
      print inc
      print ""
      done = 1
    }
    done || /^[[:space:]]*(#|$)/ { print; next }
    {
      line = $0; sub(/^[[:space:]]+/, "", line)
      kw = line; sub(/[[:space:]=].*/, "", kw)
      arg = substr(line, length(kw) + 1); sub(/^[[:space:]]*=?[[:space:]]*/, "", arg)
      if (tolower(kw) == "include" && arg ~ ("^(/etc/ssh/)?" dir "/")) done = 1
      else add()
      print
    }
    END { if (!done) add() }' "$1"
}

# usage: ssh_include_first_in FILE GENERADOR -> 0 si GENERADOR no cambiaria
# FILE (sin contar el salto de linea final que falte: awk siempre lo pone)
ssh_include_first_in() {
  cmp -s <(
    cat -- "$1"
    [[ -z $(tail -c1 -- "$1") ]] || printf '\n'
  ) <("$2" "$1")
}

# usage: ssh_edit_main FILE [CONFIGS] -> generador de lib/install.sh para sshd_config
ssh_edit_main() {
  ssh_edit_include "$1" "$SSH_INCLUDE_LINE" sshd_config.d sshd
}

# usage: ssh_client_edit_main FILE [CONFIGS] -> lo mismo para /etc/ssh/ssh_config
ssh_client_edit_main() {
  ssh_edit_include "$1" "$SSH_CLIENT_INCLUDE_LINE" ssh_config.d ssh
}

# usage: ssh_include_first FILE -> 0 si FILE ya carga sshd_config.d/ al principio
ssh_include_first() {
  ssh_include_first_in "$1" ssh_edit_main
}

# usage: ssh_split_option LINEA -> deja en SSH_OPT_KEY y SSH_OPT_VALUE la clave
# y el valor ("Clave valor", "Clave=valor" o "Clave = valor", sin comentario);
# 1 si la linea es un comentario o esta vacia
ssh_split_option() {
  local line=$1 rest
  line=${line#"${line%%[![:space:]]*}"}
  [[ -n "$line" && "$line" != \#* ]] || return 1
  SSH_OPT_KEY=${line%%[[:space:]=]*}
  rest=${line:${#SSH_OPT_KEY}}
  rest=${rest#"${rest%%[![:space:]]*}"}
  rest=${rest#=}
  rest=${rest#"${rest%%[![:space:]]*}"}
  # un "#" al principio de una palabra empieza un comentario
  [[ "$rest" != \#* ]] || rest=''
  rest=${rest%%[[:space:]]#*}
  SSH_OPT_VALUE=${rest%"${rest##*[![:space:]]}"}
}

# usage: ssh_config_lines FILE [PROFUNDIDAD] [EN_MATCH] -> "AMBITO Clave valor"
# por opcion, en el orden en que las ve sshd, con los Include expandidos dentro
# de SLACKSEC_SYSROOT. AMBITO:
#   G  opcion global
#   M  dentro de un bloque Match (solo para algunas conexiones). Un Match de un
#      fichero incluido acaba con ese fichero: sshd guarda y restaura el estado
#      de Match alrededor de cada Include (servconf.c)
#   U  "U - RUTA": fichero incluido que no se puede leer (sin root)
ssh_config_lines() {
  local file=$1 depth=${2:-0} in_match=${3:-0} line pattern inc scope
  local SSH_OPT_KEY SSH_OPT_VALUE
  local -a patterns
  if ((depth > 16)); then
    log_error "demasiados Include anidados (bucle?) en ${file#"$SLACKSEC_SYSROOT"}"
    return 0
  fi
  while IFS= read -r line || [[ -n "$line" ]]; do
    ssh_split_option "$line" || continue
    case "${SSH_OPT_KEY,,}" in
      include)
        # read -a no expande comodines: los resuelve compgen dentro de la raiz,
        # no en el sistema del anfitrion
        read -r -a patterns <<<"$SSH_OPT_VALUE"
        for pattern in "${patterns[@]}"; do
          [[ "$pattern" == /* ]] || pattern="/etc/ssh/$pattern"
          while IFS= read -r inc; do
            if [[ -r "$inc" ]]; then
              ssh_config_lines "$inc" $((depth + 1)) "$in_match"
            else
              printf 'U - %s\n' "${inc#"$SLACKSEC_SYSROOT"}"
            fi
          done < <(compgen -G "$(sysroot_path "$pattern")" | sort)
        done
        ;;
      match)
        # "Match all" vuelve a aplicar a todas las conexiones
        in_match=1
        [[ "${SSH_OPT_VALUE,,}" != all ]] || in_match=0
        ;;
      *)
        scope=G
        ((in_match == 0)) || scope=M
        printf '%s %s %s\n' "$scope" "$SSH_OPT_KEY" "$SSH_OPT_VALUE"
        ;;
    esac
  done <"$file"
}

# usage: ssh_config_unreadable FILE -> ficheros incluidos que no se pueden leer
ssh_config_unreadable() {
  ssh_config_lines "$1" | awk '$1 == "U" { print $3 }'
}

# usage: ssh_files_only_reason -> por que ssh_effective lee los ficheros en vez
# de usar "sshd -T"; vacio y 1 si usa sshd -T
ssh_files_only_reason() {
  if ! is_live_system; then
    printf -- '--root: se leen solo los ficheros (sshd -T solo se usa en el sistema en marcha)\n'
  elif ! is_root; then
    printf 'sin root se leen solo los ficheros (ejecuta como root para usar sshd -T)\n'
  elif ! command -v sshd >/dev/null 2>&1; then
    printf 'sin el programa sshd se leen solo los ficheros\n'
  else
    return 1
  fi
}

# usage: ssh_effective -> "clave valor" en minusculas (sshd -T o ficheros)
ssh_effective() {
  local conf
  conf=$(sysroot_path /etc/ssh/sshd_config)
  if ! ssh_files_only_reason >/dev/null; then
    sshd -T 2>/dev/null && return 0
  fi
  # Aproximacion: sshd se queda con el primer valor de cada clave y los
  # bloques Match solo aplican a conexiones concretas.
  ssh_config_lines "$conf" | awk '
    $1 != "G" || NF < 3 { next }
    {
      k = tolower($2)
      if (k in seen) next
      seen[k] = 1
      $1 = ""; $2 = ""; sub(/^ +/, "")
      print k, $0
    }'
}

# usage: ssh_first_value CONF CLAVE -> primer valor global de CLAVE (el que usa
# sshd), en una linea; vacio si no esta
ssh_first_value() {
  ssh_config_lines "$1" | awk -v k="${2,,}" '
    $1 == "G" && tolower($2) == k { $1 = ""; $2 = ""; sub(/^ +/, ""); print; exit }' || true
}

# usage: ssh_authorized_users [FICHERO...] -> usuarios (sin root: el drop-in
# pone PermitRootLogin no) con alguna clave en esos ficheros de su directorio
# personal (por defecto, los de sshd: .ssh/authorized_keys y authorized_keys2)
ssh_authorized_users() {
  local name uid home file passwd
  local -a files=("$@")
  ((${#files[@]})) || files=(.ssh/authorized_keys .ssh/authorized_keys2)
  passwd=$(sysroot_path /etc/passwd)
  [[ -r "$passwd" ]] || return 0
  while IFS=: read -r name _ uid _ _ home _; do
    [[ "$uid" != 0 && "$home" == /* ]] || continue
    for file in "${files[@]}"; do
      file=$(sysroot_path "$home/$file")
      if [[ -r "$file" ]] && grep -qEv '^[[:space:]]*(#|$)' "$file"; then
        printf '%s\n' "$name"
        break
      fi
    done
  done <"$passwd"
}

# usage: ssh_server_in_use -> 0 si sshd arranca con el sistema o esta en marcha
# ahora (lanzado a mano o por inetd, sin rc.sshd activo)
ssh_server_in_use() {
  [[ -x $(sysroot_path /etc/rc.d/rc.sshd) ]] && return 0
  is_live_system && command -v pgrep >/dev/null 2>&1 && pgrep -x sshd >/dev/null 2>&1
}

# usage: ssh_lockout_guard -> el drop-in solo deja entrar con clave publica y
# sin root. Si sshd esta en uso y nadie tiene claves autorizadas, instalarlo
# deja el equipo sin acceso por SSH al reiniciar sshd: se niega (--force lo salta).
ssh_lockout_guard() {
  local conf value file
  local -a files=()
  conf=$(sysroot_path /etc/ssh/sshd_config)
  [[ -r "$conf" ]] || return 0
  ssh_server_in_use || return 0
  ((INSTALL_FORCE)) && return 0
  # Con claves que no salen de un fichero (comando, CA) no se puede juzgar
  for value in AuthorizedKeysCommand TrustedUserCAKeys; do
    value=$(ssh_first_value "$conf" "$value")
    [[ -z "$value" || "${value,,}" == none ]] || return 0
  done
  # AuthorizedKeysFile: rutas relativas al directorio personal (o con %h/). El
  # sshd_config de serie trae ".ssh/authorized_keys". Con una ruta absoluta
  # (/etc/ssh/keys/%u) tampoco se puede juzgar.
  read -r -a files <<<"$(ssh_first_value "$conf" AuthorizedKeysFile)"
  for file in "${!files[@]}"; do
    files[file]=${files[file]#%h/}
    [[ "${files[file]}" != /* && "${files[file]}" != *%* ]] || return 0
  done
  [[ -z $(ssh_authorized_users "${files[@]}") ]] || return 0
  die "sshd esta activo y ningun usuario (sin contar root) tiene claves autorizadas (${files[*]:-.ssh/authorized_keys}): el drop-in desactiva las contrasenas y el acceso de root, y te quedarias sin entrar por SSH. Copia antes tu clave (ssh-copy-id), apaga sshd (chmod -x /etc/rc.d/rc.sshd), instala sin el componente ssh, o usa --force. No se instala nada"
}

# usage: ssh_host_key_files CONF -> claves privadas de host que usara sshd y
# que existen: las "HostKey" de CONF o, si no define ninguna, las de serie
ssh_host_key_files() {
  local key
  local -a keys=()
  mapfile -t keys < <(ssh_config_lines "$1" | awk '$1 == "G" && tolower($2) == "hostkey" { print $3 }')
  if ((${#keys[@]} == 0)); then
    keys=(/etc/ssh/ssh_host_rsa_key /etc/ssh/ssh_host_ecdsa_key /etc/ssh/ssh_host_ed25519_key)
  fi
  for key in "${keys[@]}"; do
    if [[ -f "$(sysroot_path "$key")" ]]; then printf '%s\n' "$key"; fi
  done
}

# usage: ssh_sshd_test CONF [CONF_CON_LOS_HOSTKEY] -> prueba CONF con "sshd -t":
#   0  sshd la acepta
#   1  sshd la rechaza (el motivo, en una linea, por la salida estandar)
#   2  no se puede validar: sshd no tiene claves de host (no ha arrancado nunca;
#      en Slackware las crea rc.sshd). "sshd -t" falla asi con CUALQUIER config.
ssh_sshd_test() {
  local conf=$1 keys_conf=${2:-$1} out keys
  out=$(sshd -t -f "$conf" 2>&1) && return 0
  if [[ "$out" != *"no hostkeys available"* ]]; then
    printf '%s\n' "$(tr '\n' ' ' <<<"$out")"
    return 1
  fi
  keys=$(ssh_host_key_files "$keys_conf" | paste -sd' ' -)
  [[ -n "$keys" ]] || return 2
  printf 'las claves de host que hay (%s) usan algoritmos que la configuracion no permite (HostKeyAlgorithms): crea una ed25519 con "ssh-keygen -A"\n' "$keys"
  return 1
}

# usage: ssh_candidate_config REPO_DROPIN DIR -> deja en DIR/sshd_config una
# copia del sshd_config REAL tal como quedaria instalado (con el Include y el drop-in del proyecto, mas
# los otros drop-in que ya haya). Validar el drop-in suelto no vale: no veria
# los HostKey, Port... del original, ni los choques entre ambos. DIR lo crea y
# lo registra para borrar quien llama (aqui dentro de un $(...) se perderia).
ssh_candidate_config() {
  local repo=$1 dir=$2 conf other
  conf=$(sysroot_path /etc/ssh/sshd_config)
  for other in "$(sysroot_path /etc/ssh/sshd_config.d)"/*.conf; do
    if [[ -f "$other" && "${other##*/}" != 50-hardening.conf ]]; then cp -- "$other" "$dir/"; fi
  done
  cp -- "$repo" "$dir/50-hardening.conf"
  ssh_edit_main "$conf" |
    sed -E "s|^([[:space:]]*[Ii][Nn][Cc][Ll][Uu][Dd][Ee][[:space:]=]+)(/etc/ssh/)?sshd_config\.d/.*|\1$dir/*.conf|" >"$dir/sshd_config"
}

# usage: ssh_precheck REPO_DROPIN -> muere si instalar dejaria sin acceso o
# si sshd no acepta la configuracion que resultaria
ssh_precheck() {
  local dir reason rc=0
  ssh_lockout_guard
  is_live_system && command -v sshd >/dev/null 2>&1 || return 0
  [[ -r /etc/ssh/sshd_config ]] || return 0
  dir=$(mktemp -d)
  tmp_register "$dir"
  ssh_candidate_config "$1" "$dir"
  reason=$(ssh_sshd_test "$dir/sshd_config" /etc/ssh/sshd_config) || rc=$?
  case "$rc" in
    0) ;;
    2) log_info "Aviso: sshd no tiene claves de host (no ha arrancado nunca; rc.sshd las crea al arrancar): 'sshd -t' no puede validar la configuracion. Se instala sin esa comprobacion; antes de usar sshd: ssh-keygen -A && sshd -t" ;;
    *) die "sshd rechaza la configuracion que resultaria (tu sshd_config + sshd-hardening.conf): $reason. No se instala nada" ;;
  esac
}

# usage: ssh_audit REPO_DROPIN
ssh_audit() {
  local repo=$1 conf dropin
  section "OpenSSH (sshd)"
  conf=$(sysroot_path /etc/ssh/sshd_config)
  if [[ ! -r "$conf" ]]; then
    report_info "sin /etc/ssh/sshd_config legible (sshd no instalado o sin permisos)"
    return 0
  fi
  if ssh_include_first "$conf"; then
    report_pass "sshd_config carga sshd_config.d/ antes de sus opciones"
  else
    report_warn "sshd_config no carga sshd_config.d/ al principio: el drop-in no gana (slacksec install --apply ssh)"
  fi
  dropin=$(sysroot_path /etc/ssh/sshd_config.d/50-hardening.conf)
  if [[ ! -e "$dropin" ]]; then
    report_warn "sin drop-in de hardening (slacksec install --apply ssh)"
  elif [[ ! -r "$dropin" ]]; then
    report_skip "/etc/ssh/sshd_config.d/50-hardening.conf no se puede leer sin root: no se compara con el del proyecto"
  elif ! cmp -s "$repo" "$dropin"; then
    report_warn "/etc/ssh/sshd_config.d/50-hardening.conf difiere del proyecto (slacksec diff ssh)"
  fi
  ssh_server_in_use || report_info "sshd no arranca con el sistema ni esta en marcha: esta configuracion no se esta usando"
  ssh_audit_effective "$conf"
}

# usage: ssh_audit_effective CONF -> las opciones de SSH_WANTED que aplica sshd
ssh_audit_effective() {
  local conf=$1 reason key want have
  local -a unreadable=()
  if reason=$(ssh_files_only_reason); then
    mapfile -t unreadable < <(ssh_config_unreadable "$conf")
    if ((${#unreadable[@]})); then
      report_skip "no se pueden leer ${unreadable[*]}: sin ellos no se sabe que opciones aplica sshd (ejecuta como root)"
      return 0
    fi
    report_skip "$reason"
  fi
  declare -A effective=()
  while read -r key have; do
    effective[$key]=$have
  done < <(ssh_effective)

  for key in "${SSH_WANTED[@]}"; do
    want=${key#*:}
    key=${key%%:*}
    have=${effective[$key]:-}
    if [[ "${have,,}" == "$want" ]]; then
      report_pass "$key $want"
    else
      report_warn "$key = ${have:-<por defecto>} (recomendado $want)"
    fi
  done
}

# --- Cliente ssh (conexiones salientes) ---------------------------------------

# usage: ssh_client_precheck REPO_DROPIN -> muere si tu ssh no acepta el drop-in
ssh_client_precheck() {
  is_live_system && command -v ssh >/dev/null 2>&1 || return 0
  ssh -G -F "$1" localhost >/dev/null ||
    die "ssh rechaza $(basename "$1") (opcion o algoritmo que tu OpenSSH no conoce?): no se instala nada"
}

# usage: ssh_client_audit REPO_DROPIN
ssh_client_audit() {
  local repo=$1 conf dropin key want have effective
  conf=$(sysroot_path /etc/ssh/ssh_config)
  [[ -r "$conf" ]] || return 0
  section "OpenSSH (cliente)"
  if ssh_include_first_in "$conf" ssh_client_edit_main; then
    report_pass "ssh_config carga ssh_config.d/ antes de sus opciones"
  else
    report_warn "ssh_config no carga ssh_config.d/ al principio: el drop-in no gana (slacksec install --apply ssh-client)"
  fi
  dropin=$(sysroot_path /etc/ssh/ssh_config.d/50-hardening.conf)
  if [[ ! -r "$dropin" ]]; then
    report_warn "sin drop-in de hardening del cliente (slacksec install --apply ssh-client)"
  elif ! cmp -s "$repo" "$dropin"; then
    report_warn "/etc/ssh/ssh_config.d/50-hardening.conf difiere del proyecto (slacksec diff ssh-client)"
  fi
  is_live_system && command -v ssh >/dev/null 2>&1 || return 0
  if ! effective=$(ssh -G -F "$conf" localhost 2>/dev/null); then
    report_fail "ssh no acepta /etc/ssh/ssh_config (ssh -G -F /etc/ssh/ssh_config localhost)"
    return 0
  fi
  for key in "${SSH_CLIENT_WANTED[@]}"; do
    want=${key#*:}
    key=${key%%:*}
    have=$(awk -v k="$key" '$1 == k { print $2; exit }' <<<"$effective")
    if [[ "$have" == "$want" ]]; then
      report_pass "cliente: $key $want"
    else
      report_warn "cliente: $key = ${have:-<por defecto>} (recomendado $want)"
    fi
  done
}
