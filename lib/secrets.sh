# shellcheck shell=bash
# Credenciales en disco: ficheros de tokens de las herramientas de desarrollo,
# claves privadas de SSH y claves del servidor sshd. Solo se miran permisos y
# si existen; el contenido no se lee ni se muestra (salvo saber si
# ~/.docker/config.json usa un almacen de credenciales).

# Ficheros con credenciales en claro, relativos al directorio personal
readonly SECRETS_USER_FILES=(
  .netrc .git-credentials .docker/config.json .aws/credentials .kube/config
  .npmrc .pypirc .pgpass .my.cnf .config/gh/hosts.yml .config/gcloud/credentials.db
  .terraform.d/credentials.tfrc.json .cargo/credentials.toml
)

# usage: secrets_users -> "nombre<TAB>home" (con SYSROOT) de las cuentas de persona
secrets_users() {
  local passwd name uid home
  passwd=$(sysroot_path /etc/passwd)
  [[ -r "$passwd" ]] || return 0
  while IFS=: read -r name _ uid _ _ home _; do
    [[ "$uid" =~ ^[0-9]+$ ]] || continue
    ((uid >= 1000 && uid != 65534)) || continue
    home=$(sysroot_path "$home")
    if [[ -d "$home" ]]; then printf '%s\t%s\n' "$name" "$home"; fi
  done <"$passwd"
}

# usage: secrets_open_mode FILE -> modo si grupo u otros tienen algun permiso
# (de lo que apunta un enlace: el del propio enlace es siempre 777)
secrets_open_mode() {
  local mode
  mode=$(stat -L -c %a "$1" 2>/dev/null) || return 0
  if ((8#$mode & 8#077)); then printf '%s\n' "$mode"; fi
}

secrets_audit_user_files() {
  local name home file path mode ok=0
  local -a open=() keys=() plain=()
  while IFS=$'\t' read -r name home; do
    for file in "${SECRETS_USER_FILES[@]}"; do
      path=$home/$file
      [[ -f "$path" ]] || continue
      mode=$(secrets_open_mode "$path")
      if [[ -n "$mode" ]]; then open+=("~$name/$file ($mode)"); else ok=$((ok + 1)); fi
    done
    for path in "$home"/.ssh/id_*; do
      [[ -f "$path" && "$path" != *.pub ]] || continue
      mode=$(secrets_open_mode "$path")
      if [[ -n "$mode" ]]; then keys+=("~$name/.ssh/${path##*/} ($mode)"); else ok=$((ok + 1)); fi
    done
    path=$home/.docker/config.json
    if [[ -r "$path" ]] && grep -q '"auth"[[:space:]]*:' "$path" && ! grep -qE '"(credsStore|credHelpers)"' "$path"; then
      plain+=("$name")
    fi
  done < <(secrets_users)

  if ((${#keys[@]})); then
    report_fail "claves privadas de SSH legibles por otros usuarios (chmod 600): ${keys[*]}"
  fi
  if ((${#open[@]})); then
    report_warn "ficheros con credenciales legibles por otros usuarios (chmod 600): ${open[*]}"
  fi
  if ((${#keys[@]} + ${#open[@]} == 0 && ok)); then
    report_pass "$ok ficheros de credenciales y claves privadas solo legibles por su dueno"
  fi
  if ((${#plain[@]})); then
    report_warn "docker login guarda las contrasenas de los registros en claro (base64) en ~/.docker/config.json de: ${plain[*]}. Usa un credsStore (pass, secretservice)"
  fi
}

# usage: secrets_audit_host_keys -> las claves privadas de sshd identifican al
# equipo: quien las lea puede suplantarlo
secrets_audit_host_keys() {
  local key mode ok=0
  local -a open=()
  for key in "$(sysroot_path /etc/ssh)"/ssh_host_*_key; do
    [[ -f "$key" ]] || continue
    mode=$(secrets_open_mode "$key")
    if [[ -n "$mode" ]]; then open+=("${key##*/} ($mode)"); else ok=$((ok + 1)); fi
  done
  if ((${#open[@]})); then
    report_fail "claves privadas de sshd legibles por otros (chmod 600): ${open[*]}"
  elif ((ok)); then
    report_pass "$ok claves privadas de sshd con modo 600"
  fi
}

secrets_audit() {
  section "Credenciales en disco"
  is_root || report_skip "sin root solo se ven tus propios ficheros"
  secrets_audit_user_files
  secrets_audit_host_keys
}
