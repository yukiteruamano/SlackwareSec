# shellcheck shell=bash
# Escritorio: sesion grafica (X11 o Wayland), permisos de las apps de Flatpak,
# politicas de los navegadores (HTTPS obligatorio, origen de las extensiones)
# y caducidad de las claves del agente SSH. Solo lectura; las politicas las
# instalan "slacksec install mozilla" y "slacksec install chromium".
# Depende de services_proc_comms y services_user (lib/services.sh),
# secrets_users (lib/secrets.sh), tls_mozilla_dir (lib/tls.sh) y, para los
# navegadores de Flatpak, de lib/flatpakpol.sh.

# Navegadores Chromium del sistema: "nombre|binarios|directorio de politicas"
readonly DESKTOP_CHROMIUM=(
  "Chromium|/usr/lib64/chromium/chromium /usr/lib/chromium/chromium /usr/bin/chromium|/etc/chromium/policies/managed"
  "Chrome|/opt/google/chrome/chrome|/etc/opt/chrome/policies/managed"
  "Brave|/opt/brave.com/brave/brave /usr/bin/brave-browser|/etc/brave/policies/managed"
)
# Compositores Wayland (nombre en /proc/<pid>/comm)
readonly DESKTOP_WAYLAND=" Xwayland kwin_wayland sway weston labwc Hyprland wayfire river "

# usage: desktop_chromium_entry DESTINO -> la linea de DESKTOP_CHROMIUM cuyas
# politicas van en DESTINO (vacio si ninguna)
desktop_chromium_entry() {
  local entry
  for entry in "${DESKTOP_CHROMIUM[@]}"; do
    if [[ "$1" == "${entry##*|}"/* ]]; then
      printf '%s\n' "$entry"
      return 0
    fi
  done
}

# usage: desktop_chromium_installed LINEA -> 0 si alguno de sus binarios esta
desktop_chromium_installed() {
  local bins bin
  bins=${1#*|}
  bins=${bins%|*}
  for bin in $bins; do
    [[ ! -x "$(sysroot_path "$bin")" ]] || return 0
  done
  return 1
}

# usage: desktop_chromium_missing DESTINO -> motivo si el navegador de DESTINO
# no esta instalado (para lib/install.sh); vacio si lo esta
desktop_chromium_missing() {
  local entry
  [[ "$1" != "$FLATPAK_EXT_DIR"/* ]] || return 0 # solo se listan si la app esta
  entry=$(desktop_chromium_entry "$1")
  if [[ -n "$entry" ]] && desktop_chromium_installed "$entry"; then return 0; fi
  flatpak_reads_host_dir "$1" && return 0
  printf '%s no esta instalado (ni del sistema ni de Flatpak)\n' "${entry%%|*}"
}

# usage: desktop_audit_session -> en X11 cualquier aplicacion lee el teclado y
# la pantalla de las demas; Wayland las aisla
desktop_audit_session() {
  local comms names name
  has_runtime || return 0
  comms=$(services_proc_comms)
  names=" $(cut -f2 <<<"$comms" | sort -u | paste -sd' ' -) "
  for name in $DESKTOP_WAYLAND; do
    if [[ "$names" == *" $name "* ]]; then
      report_pass "sesion grafica Wayland ($name): las aplicaciones no ven el teclado ni la pantalla de las demas"
      return 0
    fi
  done
  if [[ "$names" == *" Xorg "* || "$names" == *" X "* ]]; then
    report_info "sesion grafica X11: cualquier aplicacion (o extension de un IDE) puede leer lo que tecleas en otra y capturar la pantalla. La sesion Wayland de Plasma lo evita"
  fi
}

# usage: desktop_flatpak_tokens CLAVE FICHERO... -> valores finales de CLAVE en
# [Context]: metadata y overrides en orden; "!valor" quita uno anterior
desktop_flatpak_tokens() {
  local key=$1
  shift
  (($#)) || return 0
  awk -v key="$key" '
    FNR == 1 { sec = "" }
    /^\[/ { sec = $0; next }
    sec == "[Context]" && index($0, key "=") == 1 {
      n = split(substr($0, length(key) + 2), t, ";")
      for (i = 1; i <= n; i++) {
        v = t[i]
        if (v == "") continue
        neg = substr(v, 1, 1) == "!"
        if (neg) v = substr(v, 2)
        sub(/:(ro|rw|create)$/, "", v)
        if (neg) delete have[v]; else have[v] = 1
      }
    }
    END { for (v in have) print v }' "$@"
}

# usage: desktop_flatpak_apps -> "ambito<TAB>id<TAB>metadata<TAB>overrides..."
# de cada app instalada (ambito: "sistema" o el usuario). Los overrides de un
# usuario valen tambien para las apps del sistema que el ejecuta: por cada
# usuario que tiene alguno, otra linea con ambito "sistema, para USUARIO".
desktop_flatpak_apps() {
  local meta id name home scope overrides
  local -a dirs=() users=()
  dirs=("sistema"$'\t'"$(sysroot_path /var/lib/flatpak)")
  while IFS=$'\t' read -r name home; do
    dirs+=("$name"$'\t'"$home/.local/share/flatpak")
    users+=("$name"$'\t'"$home/.local/share/flatpak/overrides")
  done < <(secrets_users)
  local entry dir sysover user userover
  sysover=$(sysroot_path /var/lib/flatpak/overrides)
  for entry in "${dirs[@]}"; do
    scope=${entry%%$'\t'*}
    dir=${entry#*$'\t'}
    for meta in "$dir"/app/*/current/active/metadata; do
      [[ -r "$meta" ]] || continue
      id=${meta#"$dir"/app/}
      id=${id%%/*}
      overrides="$sysover/global"$'\t'"$sysover/$id"
      if [[ "$scope" != sistema ]]; then
        printf '%s\t%s\t%s\t%s\n' "$scope" "$id" "$meta" "$overrides"$'\t'"$dir/overrides/global"$'\t'"$dir/overrides/$id"
        continue
      fi
      printf '%s\t%s\t%s\t%s\n' "$scope" "$id" "$meta" "$overrides"
      for user in "${users[@]}"; do
        userover=${user#*$'\t'}
        [[ -r "$userover/global" || -r "$userover/$id" ]] || continue
        printf '%s\t%s\t%s\t%s\n' "sistema, para ${user%%$'\t'*}" "$id" "$meta" "$overrides"$'\t'"$userover/global"$'\t'"$userover/$id"
      done
    done
  done
}

# usage: desktop_audit_flatpak -> apps de Flatpak que ven todo el disco, tu
# directorio personal (claves SSH, tokens) o todos los dispositivos
desktop_audit_flatpak() {
  local scope id meta overrides file fs devs socks flag total=0 bad=0
  local -a files=() x11=()
  while IFS=$'\t' read -r scope id meta overrides; do
    # "sistema, para USUARIO" es la misma app con los overrides de ese usuario
    [[ "$scope" == "sistema, para "* ]] || total=$((total + 1))
    files=("$meta")
    while IFS= read -r file; do
      if [[ -r "$file" ]]; then files+=("$file"); fi
    done < <(tr '\t' '\n' <<<"$overrides")
    fs=" $(desktop_flatpak_tokens filesystems "${files[@]}" | paste -sd' ' -) "
    devs=" $(desktop_flatpak_tokens devices "${files[@]}" | paste -sd' ' -) "
    socks=" $(desktop_flatpak_tokens sockets "${files[@]}" | paste -sd' ' -) "
    flag=--system
    [[ "$scope" == sistema ]] || flag=--user
    if [[ "$fs" == *" host "* ]]; then
      report_warn "Flatpak $id ($scope) ve todo el disco (filesystems=host): flatpak override $flag --nofilesystem=host $id"
      bad=1
    elif [[ "$fs" == *" home "* ]]; then
      report_warn "Flatpak $id ($scope) ve todo tu directorio personal, claves SSH y tokens incluidos (filesystems=home): flatpak override $flag --nofilesystem=home $id"
      bad=1
    fi
    if [[ "$devs" == *" all "* ]]; then
      report_warn "Flatpak $id ($scope) tiene acceso a todos los dispositivos (webcam, USB, discos): flatpak override $flag --nodevice=all $id"
      bad=1
    fi
    if [[ "$socks" == *" x11 "* && " ${x11[*]} " != *" $id "* ]]; then x11+=("$id"); fi
  done < <(desktop_flatpak_apps)
  ((total)) || return 0
  ((bad)) || report_pass "$total apps de Flatpak sin acceso a todo el disco, al directorio personal ni a todos los dispositivos"
  if ((${#x11[@]})); then
    report_info "apps de Flatpak con acceso a X11 (en una sesion X11 ven el teclado y la pantalla de las demas): ${x11[*]}"
  fi
}

# usage: desktop_json_flat FICHERO -> el JSON sin espacios (comparacion textual)
desktop_json_flat() {
  tr -d ' \t\r\n' <"$1"
}

# usage: desktop_firefox_missing_policies FICHERO -> lo que le falta a ese
# policies.json (" HttpsOnlyMode=force_enabled ..."); vacio si nada
desktop_firefox_missing_policies() {
  local json missing=''
  # "Default" directamente dentro de AIControls, detras de cualquier otra clave
  # suya ({...} sin anidar mas: "Translations":{"Value":...})
  local ai_default='"AIControls":\{([^{}]*\{[^{}]*\})*[^{}]*"Default":\{[^}]*"Value":"blocked"'
  json=$(desktop_json_flat "$1")
  [[ "$json" =~ \"HttpsOnlyMode\":\"(force_enabled|enabled)\" ]] || missing+=' HttpsOnlyMode=force_enabled'
  [[ "$json" == *'"install_sources":'* ]] || missing+=' ExtensionSettings.install_sources'
  # Sin DoH propio: los nombres van al DNS del sistema (el de tu red, con su filtrado)
  [[ "$json" =~ \"DNSOverHTTPS\":\{[^}]*\"Enabled\":false ]] || missing+=' DNSOverHTTPS.Enabled=false'
  # Sin trafico que no se ha pedido, sin telemetria y sin funciones de IA
  [[ "$json" == *'"NetworkPrediction":false'* ]] || missing+=' NetworkPrediction=false'
  [[ "$json" == *'"DisableTelemetry":true'* ]] || missing+=' DisableTelemetry=true'
  [[ "$json" == *'"DisableFirefoxStudies":true'* ]] || missing+=' DisableFirefoxStudies=true'
  [[ "$json" =~ $ai_default ]] || missing+=' AIControls.Default=blocked'
  printf '%s\n' "$missing"
}

# Lo que slacksec pone a Chrome, Chromium y Brave: "politica|valor en JSON"
readonly DESKTOP_CHROMIUM_POLICIES=(
  'HttpsOnlyMode|"force_enabled"'
  'DnsOverHttpsMode|"off"'
  'NetworkPredictionOptions|2'
  'MetricsReportingEnabled|false'
  'GenAILocalFoundationalModelSettings|1'
)
# Y ademas a Brave (configs/brave-policies.json)
readonly DESKTOP_BRAVE_POLICIES=(
  'BraveAIChatEnabled|false'
  'BraveP3AEnabled|false'
)

# usage: desktop_chromium_policy_missing NOMBRE DIRECTORIO... -> " politica=valor"
# de las politicas de slacksec para ese navegador que ningun *.json de esos
# directorios pone
desktop_chromium_policy_missing() {
  local name=$1 dir file entry json='' missing=''
  local -a wanted=("${DESKTOP_CHROMIUM_POLICIES[@]}")
  shift
  if [[ "$name" == Brave* ]]; then wanted+=("${DESKTOP_BRAVE_POLICIES[@]}"); fi
  for dir in "$@"; do
    for file in "$dir"/*.json; do
      if [[ -r "$file" ]]; then json+=$(desktop_json_flat "$file"); fi
    done
  done
  for entry in "${wanted[@]}"; do
    [[ "$json" == *"\"${entry%%|*}\":${entry#*|}"* ]] || missing+=" ${entry%%|*}=${entry#*|}"
  done
  printf '%s\n' "${missing//\"/}"
}

# usage: desktop_chromium_policy_report NOMBRE DONDE DIRECTORIO... -> PASS o
# WARN segun las politicas de slacksec que ponen esos directorios
desktop_chromium_policy_report() {
  local name=$1 where=$2 missing why=''
  shift 2
  missing=$(desktop_chromium_policy_missing "$name" "$@")
  if [[ "$missing" == *HttpsOnlyMode* ]]; then
    report_warn "$name sin politicas de slacksec (HTTPS obligatorio, DNS del sistema, sin telemetria ni IA, sin extensiones instaladas fuera de la tienda; $where): slacksec install --apply chromium"
  elif [[ -n "$missing" ]]; then
    if [[ "$missing" == *DnsOverHttpsMode* ]]; then why=' (sin DnsOverHttpsMode usa su propio DNS cifrado y se salta el de tu red)'; fi
    report_warn "$name: a sus politicas ($where) les falta:$missing$why: slacksec install --apply chromium"
  else
    report_pass "$name: HTTPS obligatorio, DNS del sistema y sin telemetria ni IA por politica ($where)"
  fi
}

# usage: desktop_audit_firefox -> politicas de slacksec en el Firefox del sistema
desktop_audit_firefox() {
  local file missing
  [[ -n "$(tls_mozilla_dir firefox)" ]] || return 0
  file=$(sysroot_path /etc/firefox/policies/policies.json)
  if [[ ! -r "$file" ]]; then
    report_warn "Firefox sin politicas: ni HTTPS obligatorio ni extensiones limitadas a addons.mozilla.org (slacksec install --apply mozilla)"
    return 0
  fi
  missing=$(desktop_firefox_missing_policies "$file")
  if [[ -n "$missing" ]]; then
    report_warn "Firefox: a /etc/firefox/policies/policies.json le falta:$missing (slacksec diff mozilla)"
  else
    report_pass "Firefox: HTTPS obligatorio, DNS del sistema, sin telemetria ni IA y extensiones solo de addons.mozilla.org"
  fi
}

# usage: desktop_audit_chromium -> politicas de Chrome, Chromium y Brave del
# sistema (los de Flatpak: flatpak_audit_chromium)
desktop_audit_chromium() {
  local entry name
  for entry in "${DESKTOP_CHROMIUM[@]}"; do
    desktop_chromium_installed "$entry" || continue
    name=${entry%%|*}
    desktop_chromium_policy_report "$name" "${entry##*|}" "$(sysroot_path "${entry##*|}")"
  done
}

# usage: desktop_audit_agent -> un ssh-agent sin -t guarda las claves hasta
# cerrar la sesion; cualquier proceso tuyo puede pedirle firmas
desktop_audit_agent() {
  local pid comm args uid
  local -a forever=() timed=()
  has_runtime || return 0
  while IFS=$'\t' read -r pid comm; do
    [[ "$comm" == ssh-agent ]] || continue
    args=$(tr '\0' ' ' <"$SLACKSEC_PROC/$pid/cmdline" 2>/dev/null) || continue
    uid=$(awk '/^Uid:/ { print $2; exit }' "$SLACKSEC_PROC/$pid/status" 2>/dev/null) || true
    if [[ " $args" =~ [[:space:]]-t[[:space:]]?[0-9] ]]; then
      timed+=("$(services_user "${uid:-?}")")
    else
      forever+=("$(services_user "${uid:-?}")")
    fi
  done < <(services_proc_comms)
  if ((${#forever[@]})); then
    report_info "ssh-agent sin caducidad de claves (de: $(printf '%s\n' "${forever[@]}" | sort -u | paste -sd' ' -)): las claves cargadas quedan a disposicion de cualquier programa tuyo hasta cerrar la sesion. Usa ssh-add -t 1h (o ssh-agent -t 3600); ssh-add -c pide confirmacion en cada uso (con ksshaskpass)"
  elif ((${#timed[@]})); then
    report_pass "ssh-agent con caducidad de claves (-t)"
  fi
}

desktop_audit() {
  section "Escritorio (sesion, Flatpak, navegadores, agente SSH)"
  desktop_audit_session
  desktop_audit_flatpak
  desktop_audit_firefox
  desktop_audit_chromium
  flatpak_audit_firefox
  flatpak_audit_chromium
  desktop_audit_agent
}
