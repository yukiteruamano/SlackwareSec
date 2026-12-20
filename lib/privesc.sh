# shellcheck shell=bash
# Vias locales para hacerse root: sudo, su, PATH de root, cuentas, directorios
# personales, y lo que root ejecuta solo (rc.d, rc.local, cron). Solo lectura.
# Depende de loose_paths (lib/common.sh) y system_login_defs_get (lib/system.sh).

# Primer UID de usuario normal (cuentas de persona) y el de "nobody"
readonly PRIVESC_FIRST_USER_UID=1000
readonly PRIVESC_NOBODY_UID=65534

# Hasta donde se siguen los include dentro de include (sudo corta los bucles)
readonly PRIVESC_SUDOERS_MAX_DEPTH=8

# usage: privesc_sudoers_logical FICHERO -> sus lineas como las lee sudo: una
# "\" al final la une con la siguiente; sin blancos delante ni comentarios
# (#include, #includedir y "#UID" no son comentarios)
privesc_sudoers_logical() {
  awk '
    { line = line $0 }
    /\\$/ { sub(/\\$/, "", line); next }
    {
      sub(/^[[:space:]]+/, "", line)
      if (line != "" && (line !~ /^#/ || line ~ /^#([0-9]|include(dir)?[[:space:]])/)) print line
      line = ""
    }' "$1" 2>/dev/null
}

# usage: privesc_sudoers_target FICHERO RUTA -> la RUTA de un include de
# FICHERO, con SYSROOT (si es relativa, desde el directorio de FICHERO)
privesc_sudoers_target() {
  local path=${2%\"}
  path=${path#\"}
  if [[ "$path" == /* ]]; then
    sysroot_path "$path"
  else
    printf '%s/%s\n' "${1%/*}" "$path"
  fi
}

# usage: privesc_sudoers_walk FICHERO [NIVEL] -> "fichero<TAB>linea" de cada
# linea de FICHERO y de lo que incluye (#include/@include,
# #includedir/@includedir), en el orden en que las lee sudo. Cada fichero
# leido empieza con una linea "fichero<TAB>".
privesc_sudoers_walk() {
  local file=$1 level=${2:-0} line is_dir target entry
  [[ -f "$file" && -r "$file" ]] || return 0
  ((level < PRIVESC_SUDOERS_MAX_DEPTH)) || return 0
  printf '%s\t\n' "$file"
  while IFS= read -r line; do
    if [[ ! "$line" =~ ^[#@]include(dir)?[[:space:]]+(.*[^[:space:]]) ]]; then
      printf '%s\t%s\n' "$file" "$line"
      continue
    fi
    is_dir=${BASH_REMATCH[1]}
    target=$(privesc_sudoers_target "$file" "${BASH_REMATCH[2]}")
    if [[ -z "$is_dir" ]]; then
      privesc_sudoers_walk "$target" $((level + 1))
      continue
    fi
    # sudo se salta los nombres con "." o acabados en "~" (copias, .rpmsave...)
    for entry in "$target"/*; do
      [[ "${entry##*/}" != *.* && "$entry" != *'~' ]] || continue
      privesc_sudoers_walk "$entry" $((level + 1))
    done
  done < <(privesc_sudoers_logical "$file")
}

# usage: privesc_sudoers_files -> los ficheros de sudo que existen: los que lee
# (/etc/sudoers y lo que incluye) y todo /etc/sudoers.d
privesc_sudoers_files() {
  local main file
  main=$(sysroot_path /etc/sudoers)
  {
    if [[ -f "$main" ]]; then printf '%s\n' "$main"; fi
    privesc_sudoers_walk "$main" | cut -f1
    for file in "$(sysroot_path /etc/sudoers.d)"/*; do
      if [[ -f "$file" ]]; then printf '%s\n' "$file"; fi
    done
  } | awk '!seen[$0]++'
}

privesc_audit_sudo() {
  local main loose lines rules
  local -a files=()
  main=$(sysroot_path /etc/sudoers)
  if [[ ! -f "$main" ]]; then
    report_info "sudo no instalado (sin /etc/sudoers)"
    return 0
  fi
  mapfile -t files < <(privesc_sudoers_files)
  loose=$(loose_paths "$(sysroot_path /etc/sudoers.d)" "${files[@]}")
  if [[ -n "$loose" ]]; then
    report_fail "sudoers que puede modificar quien no es root (se haria root):"
    indent_lines <<<"${loose//"$SLACKSEC_SYSROOT"/}"
  fi
  if [[ ! -r "$main" ]]; then
    report_skip "sin root no se lee /etc/sudoers"
    return 0
  fi
  lines=$(privesc_sudoers_walk "$main" | cut -f2-)
  rules=$(grep -E 'NOPASSWD|!authenticate' <<<"$lines" || true)
  if [[ -n "$rules" ]]; then
    report_warn "reglas de sudo sin contrasena (quien tenga tu sesion abierta es root):"
    indent_lines <<<"$rules"
  else
    report_pass "sudo siempre pide contrasena"
  fi
  privesc_audit_sudo_defaults "$lines"
}

# La linea que "slacksec install sudoers" anade para cargar sudoers.d/ (el "#"
# es parte de la directiva; "@includedir" solo lo entiende sudo >= 1.9.1)
readonly PRIVESC_SUDOERS_INCLUDE='#includedir /etc/sudoers.d'

# usage: privesc_sudo_defaults < LINEAS -> cada opcion de las lineas "Defaults"
# (sin las de un usuario o comando: "Defaults:ana", "Defaults!cmd"), una por
# linea, en orden y sin espacios junto al "=" ("logfile = x" -> "logfile=x")
privesc_sudo_defaults() {
  awk '
    /^Defaults[[:space:]]/ {
      line = $0
      sub(/^Defaults[[:space:]]+/, "", line)
      n = split(line, opts, /,[[:space:]]*/)
      for (i = 1; i <= n; i++) {
        o = opts[i]
        gsub(/^[[:space:]]+|[[:space:]]+$/, "", o)
        if (match(o, /[[:space:]]*[+-]?=[[:space:]]*/)) {
          op = substr(o, RSTART, RLENGTH)
          gsub(/[[:space:]]/, "", op)
          o = substr(o, 1, RSTART - 1) op substr(o, RSTART + RLENGTH)
        }
        if (o != "") print o
      }
    }'
}

# usage: privesc_sudo_settings < OPCIONES -> "opcion<TAB>valor" de cada opcion
# con el valor que queda (en sudo gana el ultimo): "on", "!" (desactivada) o lo
# que sigue al "="
privesc_sudo_settings() {
  awk '{
      k = $0
      v = "on"
      if (k ~ /^!/) {
        k = substr(k, 2)
        v = "!"
      } else if ((i = index(k, "=")) > 0) {
        v = substr(k, i + 1)
        k = substr(k, 1, i - 1)
        sub(/[+-]$/, "", k)
      }
      val[k] = v
    }
    END { for (k in val) print k "\t" val[k] }'
}

# usage: privesc_sudo_setting AJUSTES OPCION -> su valor en AJUSTES (de
# privesc_sudo_settings); vacio si no se pone
privesc_sudo_setting() {
  awk -F'\t' -v k="$2" '$1 == k { print $2 }' <<<"$1"
}

# usage: privesc_sudo_set AJUSTES OPCION -> 0 si OPCION queda activada o con valor
privesc_sudo_set() {
  local value
  value=$(privesc_sudo_setting "$1" "$2")
  [[ -n "$value" && "$value" != '!' ]]
}

# usage: privesc_timeout_long MINUTOS -> 0 si la contrasena de sudo vale mas de
# 15 minutos o no caduca (negativo); lo que no es un numero no se juzga
privesc_timeout_long() {
  [[ "$1" =~ ^(-?)([0-9]+)(\.[0-9]+)?$ ]] || return 1
  [[ -z "${BASH_REMATCH[1]}" ]] || return 0
  ((10#${BASH_REMATCH[2]} > 15))
}

# usage: privesc_audit_sudo_defaults LINEAS -> opciones de sudo (de las lineas
# que lee, de privesc_sudoers_walk) que limitan el dano de un comando o una
# sesion comprometidos
privesc_audit_sudo_defaults() {
  local settings missing='' timeout
  settings=$(privesc_sudo_defaults <<<"$1" | privesc_sudo_settings)
  [[ "$(privesc_sudo_setting "$settings" use_pty)" == on ]] || missing+=' use_pty'
  privesc_sudo_set "$settings" logfile || privesc_sudo_set "$settings" log_output ||
    privesc_sudo_set "$settings" log_input || missing+=' logfile=/var/log/sudo.log'
  privesc_sudo_set "$settings" secure_path || missing+=' secure_path=...'
  if [[ "$(privesc_sudo_setting "$settings" env_reset)" == '!' ]]; then
    report_fail "sudo con !env_reset: tus variables de entorno (LD_PRELOAD, PYTHONPATH...) llegan a los comandos de root"
  fi
  timeout=$(privesc_sudo_setting "$settings" timestamp_timeout)
  timeout=${timeout//\"/}
  if privesc_timeout_long "$timeout"; then
    report_warn "sudo recuerda la contrasena $timeout minutos (timestamp_timeout; negativo = siempre): cualquier programa tuyo puede usar sudo sin pedirla en ese tiempo"
  fi
  if [[ -n "$missing" ]]; then
    report_warn "a sudo le falta en Defaults:$missing (use_pty: un comando no escribe en tu terminal; logfile: registro de cada uso; secure_path: PATH fijo para root). slacksec install --apply sudoers"
  else
    report_pass "sudo con use_pty, registro y secure_path"
  fi
}

# usage: privesc_sudoers_includes FICHERO -> 0 si ya carga /etc/sudoers.d
privesc_sudoers_includes() {
  grep -qE '^[[:space:]]*[#@]includedir[[:space:]]+/etc/sudoers\.d/?[[:space:]]*$' "$1"
}

# usage: privesc_sudoers_edit_main FICHERO [CONFIGS] -> generador de
# lib/install.sh: /etc/sudoers intacto, con el includedir al final si falta.
# Al final porque en sudo gana el ultimo Defaults.
privesc_sudoers_edit_main() {
  cat -- "$1"
  privesc_sudoers_includes "$1" && return 0
  [[ -z $(tail -c1 -- "$1") ]] || printf '\n'
  printf '\n## Anadido por slacksec: carga los drop-in de /etc/sudoers.d (el "#" es\n'
  printf '## parte de la directiva, no un comentario).\n'
  printf '%s\n' "$PRIVESC_SUDOERS_INCLUDE"
}

# usage: privesc_sudoers_precheck REPO_DROPIN -> visudo acepta el drop-in y el
# sudoers resultante. Un sudoers roto deja sin sudo: no se instala nada.
privesc_sudoers_precheck() {
  local dir out
  is_live_system && command -v visudo >/dev/null 2>&1 || return 0
  [[ -r /etc/sudoers ]] || return 0
  dir=$(mktemp -d)
  tmp_register "$dir"
  install -m 0440 -- "$1" "$dir/dropin"
  privesc_sudoers_edit_main /etc/sudoers >"$dir/sudoers"
  chmod 0440 -- "$dir/sudoers"
  out=$(visudo -c -f "$dir/dropin" 2>&1) ||
    die "visudo rechaza sudoers-hardening ($(tr '\n' ' ' <<<"$out")): no se instala nada"
  out=$(visudo -c -f "$dir/sudoers" 2>&1) ||
    die "visudo rechaza el /etc/sudoers que resultaria ($(tr '\n' ' ' <<<"$out")): no se instala nada"
}

# usage: privesc_audit_su -> su solo para el grupo wheel (PAM o login.defs)
privesc_audit_su() {
  local pam
  pam=$(sysroot_path /etc/pam.d/su)
  if [[ -r "$pam" ]]; then
    # required o requisite limitan; sufficient u optional no
    if grep -qE '^[[:space:]]*auth[[:space:]]+(required|requisite)[[:space:]]+pam_wheel\.so' "$pam"; then
      report_pass "su limitado al grupo wheel (pam_wheel)"
    else
      report_warn "su abierto a cualquier usuario: descomenta 'auth required pam_wheel.so use_uid' en /etc/pam.d/su"
    fi
  elif [[ -r "$(sysroot_path /etc/login.defs)" ]]; then
    if [[ "$(system_login_defs_get SU_WHEEL_ONLY)" == yes ]]; then
      report_pass "su limitado al grupo wheel (SU_WHEEL_ONLY)"
    else
      report_warn "su abierto a cualquier usuario: SU_WHEEL_ONLY yes en /etc/login.defs"
    fi
  fi
}

# usage: privesc_path_problems PATH -> entradas del PATH que permiten colar un
# programa: relativas (".", vacias) o directorios que otro usuario puede cambiar
privesc_path_problems() {
  # Con ":" al final, una entrada vacia al final tambien cuenta ("read -a" la perdia)
  local dir rest=$1:
  while [[ -n "$rest" ]]; do
    dir=${rest%%:*}
    rest=${rest#*:}
    if [[ "$dir" != /* ]]; then
      printf '%s (relativa: ejecuta lo que haya en el directorio actual)\n' "${dir:-<vacia>}"
    else
      loose_paths "$(sysroot_path "$dir")"
    fi
  done
}

privesc_audit_root_path() {
  local problems
  is_live_system && is_root || return 0
  problems=$(privesc_path_problems "$PATH")
  if [[ -n "$problems" ]]; then
    report_fail "PATH de root con entradas que otro usuario controla:"
    indent_lines <<<"$problems"
  else
    report_pass "PATH de root: solo directorios de root"
  fi
}

# usage: privesc_audit_shadow -> cuentas sin contrasena y cuentas de sistema
# con contrasena y shell de login
privesc_audit_shadow() {
  local shadow passwd names
  shadow=$(sysroot_path /etc/shadow)
  passwd=$(sysroot_path /etc/passwd)
  if [[ ! -r "$shadow" || ! -r "$passwd" ]]; then
    report_skip "sin root no se lee /etc/shadow (cuentas sin contrasena)"
    return 0
  fi
  names=$(awk -F: '$2 == "" { printf "%s ", $1 }' "$shadow")
  if [[ -n "$names" ]]; then
    report_fail "cuentas SIN contrasena (entran sin autenticarse): $names"
  else
    report_pass "ninguna cuenta sin contrasena"
  fi
  names=$(awk -F: -v first="$PRIVESC_FIRST_USER_UID" '
    NR == FNR { if ($2 != "" && $2 !~ /^[!*]/) usable[$1] = 1; next }
    $3 > 0 && $3 < first && ($1 in usable) && $7 !~ /(nologin|false)$/ { printf "%s ", $1 }' "$shadow" "$passwd")
  if [[ -n "$names" ]]; then
    report_warn "cuentas de sistema con contrasena y shell de login: $names(bloquealas: passwd -l, o shell /bin/false)"
  fi
}

# usage: privesc_audit_homes -> directorios personales y claves a la vista
privesc_audit_homes() {
  local passwd name uid home info mode gid dir
  local -a open=() shared=() keys=()
  passwd=$(sysroot_path /etc/passwd)
  [[ -r "$passwd" ]] || return 0
  while IFS=: read -r name _ uid _ _ home _; do
    [[ "$uid" =~ ^[0-9]+$ ]] || continue
    ((uid >= PRIVESC_FIRST_USER_UID && uid != PRIVESC_NOBODY_UID)) || continue
    home=$(sysroot_path "$home")
    [[ -d "$home" ]] || continue
    # -L: el modo de lo que apunta un enlace (el del propio enlace es siempre 777)
    info=$(stat -L -c '%a %g' "$home")
    mode=${info% *}
    gid=${info#* }
    if ((8#$mode & 8#006)); then
      open+=("$name ($mode)")
    elif ((8#$mode & 8#060)) && privesc_group_shared "$gid" "$name"; then
      shared+=("$name ($mode, GID $gid)")
    fi
    for dir in .ssh .gnupg; do
      [[ -d "$home/$dir" ]] || continue
      mode=$(stat -L -c %a "$home/$dir")
      if ((8#$mode & 8#077)); then keys+=("~$name/$dir ($mode)"); fi
    done
  done <"$passwd"
  if ((${#open[@]})); then
    report_warn "directorios personales que otros usuarios pueden leer (chmod 750): ${open[*]}"
  fi
  if ((${#shared[@]})); then
    report_warn "directorios personales abiertos a un grupo que comparten otras cuentas, como 'users' en Slackware (chmod 700): ${shared[*]}"
  fi
  if ((${#keys[@]})); then
    report_fail "directorios de claves accesibles por otros (chmod 700): ${keys[*]}"
  fi
  ((${#open[@]} + ${#shared[@]} + ${#keys[@]})) || report_pass "directorios personales y de claves cerrados a otros usuarios"
}

# usage: privesc_group_shared GID DUENO -> 0 si otra cuenta de persona (no
# DUENO) tiene GID como grupo principal o es miembro de el en /etc/group
privesc_group_shared() {
  local file
  local -a files=()
  for file in /etc/passwd /etc/group; do
    file=$(sysroot_path "$file")
    if [[ -r "$file" ]]; then files+=("$file"); fi
  done
  ((${#files[@]})) || return 1
  awk -F: -v gid="$1" -v owner="$2" -v first="$PRIVESC_FIRST_USER_UID" -v nobody="$PRIVESC_NOBODY_UID" '
    FILENAME ~ /passwd$/ {
      if ($3 >= first && $3 != nobody && $1 != owner) {
        person[$1] = 1
        if ($4 == gid) found = 1
      }
      next
    }
    $3 == gid {
      n = split($4, members, ",")
      for (i = 1; i <= n; i++) if (members[i] in person) found = 1
    }
    END { exit !found }' "${files[@]}"
}

# usage: privesc_rc_local_targets -> ficheros con ruta absoluta que nombran
# rc.local y rc.local_shutdown (se ejecutan como root al arrancar o apagar)
privesc_rc_local_targets() {
  local file
  for file in /etc/rc.d/rc.local /etc/rc.d/rc.local_shutdown; do
    file=$(sysroot_path "$file")
    [[ -r "$file" ]] || continue
    grep -vE '^[[:space:]]*#' "$file" | grep -oE '(^|[[:space:]=(])/[A-Za-z0-9_./+-]+' | sed -E 's/^[[:space:]=(]+//' || true
  done | sort -u
}

# usage: privesc_audit_root_runs -> lo que root ejecuta sin que nadie lo pida
privesc_audit_root_runs() {
  local loose target path users
  local -a paths=()
  for path in /etc/rc.d /etc/crontab /etc/cron.d /etc/cron.hourly /etc/cron.daily \
    /etc/cron.weekly /etc/cron.monthly; do
    path=$(sysroot_path "$path")
    paths+=("$path")
    if [[ -d "$path" ]]; then paths+=("$path"/*); fi
  done
  while read -r target; do
    path=$(sysroot_path "$target")
    if [[ -f "$path" ]]; then paths+=("$path" "$(dirname "$path")"); fi
  done < <(privesc_rc_local_targets)
  loose=$(loose_paths "${paths[@]}" | sort -u)
  if [[ -n "$loose" ]]; then
    report_fail "root ejecuta al arrancar o por cron ficheros que otro usuario puede cambiar:"
    indent_lines <<<"${loose//"$SLACKSEC_SYSROOT"/}"
  else
    report_pass "scripts de arranque y cron del sistema: solo los cambia root"
  fi
  path=$(sysroot_path /var/spool/cron/crontabs)
  if [[ -r "$path" ]]; then
    users=$(find "$path" -maxdepth 1 -type f ! -name root -printf '%f ' 2>/dev/null || true)
    if [[ -n "$users" ]]; then report_info "usuarios con tareas de cron propias (revisalas: crontab -l -u USUARIO): $users"; fi
  fi
}

# usage: privesc_audit_login -> defensas de PAM contra adivinar contrasenas
privesc_audit_login() {
  local dir
  dir=$(sysroot_path /etc/pam.d)
  [[ -d "$dir" ]] || return 0
  if grep -rqsE '^[[:space:]]*auth[[:space:]].*pam_faillock\.so' "$dir"; then
    report_pass "bloqueo tras intentos fallidos (pam_faillock)"
  else
    report_warn "sin bloqueo tras intentos fallidos: la contrasena local admite fuerza bruta (pam_faillock en /etc/pam.d/system-auth)"
  fi
  if grep -rqsE '^[[:space:]]*password[[:space:]].*pam_(pwquality|cracklib|passwdqc)\.so' "$dir"; then
    report_pass "se exige calidad a las contrasenas nuevas (PAM)"
  else
    report_info "no se exige calidad a las contrasenas nuevas (pam_pwquality en /etc/pam.d/system-auth)"
  fi
}

privesc_audit() {
  section "Escalada de privilegios (sudo, su, PATH, cuentas, arranque)"
  privesc_audit_sudo
  privesc_audit_su
  privesc_audit_login
  privesc_audit_root_path
  privesc_audit_shadow
  privesc_audit_homes
  privesc_audit_root_runs
}
