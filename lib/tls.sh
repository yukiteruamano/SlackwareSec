# shellcheck shell=bash
# TLS fuera de OpenSSL: la misma politica (TLS >= 1.2, sin firmas SHA-1, claves
# de >= 112 bits) para las otras pilas de un escritorio Linux:
#   GnuTLS     /etc/gnutls/config, seccion [overrides] (configs/gnutls-config)
#   NSS        Firefox y Thunderbird: /etc/<app>/policies/policies.json
#              (configs/mozilla-policies.json)
#   BoringSSL  Chrome/Chromium y apps Electron: no lee ficheros y ya exige TLS
#              1.2, pero sigue ofreciendo suites CBC-SHA1 y RSA estatico. Solo
#              se quitan con --cipher-suite-blacklist, por usuario y sin bloqueo
# Auditoria de solo lectura y validacion previa de "install gnutls".

# Aplicaciones Mozilla: nombre y donde puede estar instalada
readonly TLS_MOZILLA_APPS=(firefox thunderbird)
readonly TLS_CHROME_PATHS=(/opt/google/chrome/chrome /usr/lib64/chromium/chromium
  /usr/lib/chromium/chromium /usr/bin/chromium /usr/bin/google-chrome)
# Perfiles de GnuTLS de al menos 112 bits (el "medium" de configs/gnutls-config)
readonly TLS_GNUTLS_STRONG_PROFILES=" medium high ultra future suiteb128 suiteb192 "

# usage: tls_gnutls_installed -> 0 si hay libgnutls en la raiz auditada (en
# cualquiera de los directorios de librerias habituales, o como paquete)
tls_gnutls_installed() {
  local dir db
  for dir in /usr/lib64 /usr/lib /lib64 /lib /usr/lib/x86_64-linux-gnu /usr/lib/aarch64-linux-gnu; do
    if compgen -G "$(sysroot_path "$dir")/libgnutls.so.*" >/dev/null; then return 0; fi
  done
  db=$(packages_db)
  [[ -n "$db" ]] && compgen -G "$db/gnutls-[0-9]*" >/dev/null
}

# usage: tls_gnutls_values FILE KEY -> valores de KEY en [overrides], uno por
# linea y en minusculas (las opciones pueden repetirse)
tls_gnutls_values() {
  awk -v key="$2" '
    /^[[:space:]]*#/ { next }
    /^[[:space:]]*\[/ { section = tolower($0); gsub(/[][[:space:]]/, "", section); next }
    section == "overrides" && index($0, "=") {
      k = substr($0, 1, index($0, "=") - 1); v = substr($0, index($0, "=") + 1)
      gsub(/[[:space:]]/, "", k); gsub(/^[[:space:]]+|[[:space:]]+$/, "", v)
      if (tolower(k) == key) print tolower(v)
    }' "$1"
}

# usage: tls_gnutls_validate FILE -> 0 si GnuTLS acepta el fichero. Sin
# gnutls-cli (o fuera del sistema en marcha) no se puede comprobar: 0.
tls_gnutls_validate() {
  is_live_system && command -v gnutls-cli >/dev/null 2>&1 || return 0
  GNUTLS_SYSTEM_PRIORITY_FAIL_ON_INVALID=1 GNUTLS_SYSTEM_PRIORITY_FILE=$1 \
    gnutls-cli --list >/dev/null 2>&1
}

# usage: tls_gnutls_precheck CONFIGS -> el instalador no escribe un fichero
# que GnuTLS rechace (con FAIL_ON_INVALID, cada programa saldria al arrancar)
tls_gnutls_precheck() {
  tls_gnutls_validate "$1/gnutls-config" ||
    die "gnutls-config no valida (GNUTLS_SYSTEM_PRIORITY_FAIL_ON_INVALID=1 gnutls-cli --list): no se instala nada"
}

tls_audit_gnutls() {
  local file missing='' version profile
  file=$(sysroot_path /etc/gnutls/config)
  if [[ ! -r "$file" ]]; then
    report_warn "GnuTLS sin /etc/gnutls/config: cada programa decide si acepta TLS 1.0/1.1 y SHA-1 (slacksec install --apply gnutls)"
    return 0
  fi
  for version in tls1.0 tls1.1; do
    grep -qx "$version" <<<"$(tls_gnutls_values "$file" disabled-version)" || missing+=" disabled-version=$version"
  done
  grep -qx sha1 <<<"$(tls_gnutls_values "$file" insecure-hash)" || missing+=" insecure-hash=sha1"
  profile=$(tls_gnutls_values "$file" min-verification-profile | tail -n1)
  [[ -n "$profile" && "$TLS_GNUTLS_STRONG_PROFILES" == *" $profile "* ]] ||
    missing+=" min-verification-profile=medium"
  if [[ -n "$missing" ]]; then
    report_warn "/etc/gnutls/config no iguala a OpenSSL; falta en [overrides]:$missing"
  else
    report_pass "GnuTLS: TLS >= 1.2, sin firmas SHA-1, perfil minimo $profile (/etc/gnutls/config)"
  fi
  if ! tls_gnutls_validate "$file"; then
    report_fail "/etc/gnutls/config tiene opciones que GnuTLS no reconoce: compruebalo con GNUTLS_SYSTEM_PRIORITY_FAIL_ON_INVALID=1 gnutls-cli --list"
  fi
}

# usage: tls_mozilla_dir APP -> directorio de instalacion (vacio si no esta).
# Primero las rutas de Slackware; en el sistema en marcha, tambien donde
# apunte el comando (instalaciones en /opt o /usr/local, tarball de Mozilla).
tls_mozilla_dir() {
  local dir bin
  for dir in /usr/lib64/"$1" /usr/lib/"$1" /opt/"$1" /usr/local/"$1"; do
    if [[ -x "$(sysroot_path "$dir/$1")" ]]; then
      printf '%s\n' "$dir"
      return 0
    fi
  done
  is_live_system || return 0
  bin=$(command -v "$1" 2>/dev/null) || return 0
  bin=$(readlink -f -- "$bin")
  # un script lanzador en /usr/bin no dice donde esta instalado
  if [[ -d "$(dirname "$bin")/browser" || -e "$(dirname "$bin")/application.ini" ]]; then
    dirname "$bin"
  fi
}

# usage: tls_mozilla_policy_problems FILE -> que le falta a un policies.json
# para igualar a OpenSSL (vacio si nada). Comparacion textual: basta para el
# fichero que instala slacksec y para uno escrito a mano con esas claves.
tls_mozilla_policy_problems() {
  local json
  json=$(tr -d ' \t\r\n' <"$1")
  [[ "$json" =~ \"SSLVersionMin\":\"tls1\.[23]\" ]] || printf ' SSLVersionMin=tls1.2'
  if [[ "$json" =~ \"security\.tls\.version\.enable-deprecated\":\{([^}]*)\} &&
    "${BASH_REMATCH[1]}" == *'"Value":false'* && "${BASH_REMATCH[1]}" == *'"Status":"locked"'* ]]; then
    return 0
  fi
  printf ' security.tls.version.enable-deprecated=false(locked)'
}

tls_audit_mozilla() {
  local app dir file problems found=0
  for app in "${TLS_MOZILLA_APPS[@]}"; do
    dir=$(tls_mozilla_dir "$app")
    [[ -n "$dir" ]] || continue
    found=1
    file=/etc/$app/policies/policies.json
    if [[ ! -r "$(sysroot_path "$file")" ]]; then
      report_warn "$app ($dir) sin $file: cualquiera puede reactivar TLS 1.0/1.1 desde la pagina de error o about:config (slacksec install --apply mozilla)"
    elif problems=$(tls_mozilla_policy_problems "$(sysroot_path "$file")") && [[ -n "$problems" ]]; then
      report_warn "$file no iguala a OpenSSL; falta:$problems"
    else
      report_pass "$app: TLS >= 1.2 bloqueado por politica ($file)"
    fi
    if [[ -r "$(sysroot_path "$dir/distribution/policies.json")" ]]; then
      report_info "$app tiene ademas $dir/distribution/policies.json: comprueba en about:policies cual se aplica"
    fi
  done
  ((found)) || report_info "ni Firefox ni Thunderbird detectados (NSS)"
}

tls_audit_boringssl() {
  local path name
  for path in "${TLS_CHROME_PATHS[@]}"; do
    if [[ -x "$(sysroot_path "$path")" ]]; then
      report_info "BoringSSL ($path): TLS >= 1.2 y sin certificados SHA-1 de serie, pero sigue ofreciendo suites CBC-SHA1 y RSA estatico: no hay fichero de sistema ni directiva para quitarlas; se hace por usuario (seccion siguiente y 'slacksec browsers --apply'). Mantenlo actualizado, y las apps Electron, que traen su propia copia"
      return 0
    fi
  done
  # Fuera de las rutas conocidas (Brave, Vivaldi, Chrome en otra carpeta)
  is_live_system || return 0
  for name in google-chrome google-chrome-stable chromium chromium-browser brave brave-browser vivaldi; do
    if path=$(command -v "$name" 2>/dev/null); then
      report_info "BoringSSL ($path): TLS >= 1.2 y sin certificados SHA-1 de serie, pero sigue ofreciendo suites CBC-SHA1 y RSA estatico: no hay fichero de sistema ni directiva para quitarlas; se hace por usuario (seccion siguiente y 'slacksec browsers --apply'). Mantenlo actualizado, y las apps Electron, que traen su propia copia"
      return 0
    fi
  done
}

# usage: tls_consumers -> binarios que enlazan directamente GnuTLS o NSS
# (lento: lee todos los ejecutables; solo con --deep)
tls_consumers() {
  local dir file
  local -a dirs=()
  command -v readelf >/dev/null 2>&1 || return 0
  for dir in /usr/bin /usr/sbin /usr/libexec /usr/lib64/gio/modules /usr/lib/gio/modules; do
    if [[ -d "$(sysroot_path "$dir")" ]]; then dirs+=("$(sysroot_path "$dir")"); fi
  done
  ((${#dirs[@]})) || return 0
  # grep descarta en un solo proceso los que ni mencionan las librerias;
  # readelf confirma que es una dependencia directa (NEEDED)
  { grep -rlsE --binary-files=binary 'libgnutls\.so|libnss3\.so|libssl3\.so' "${dirs[@]}" || true; } |
    while read -r file; do
      readelf -d "$file" 2>/dev/null | awk -v f="${file#"$SLACKSEC_SYSROOT"}" '
        /NEEDED/ && /libgnutls\.so/ { lib = lib " GnuTLS" }
        /NEEDED/ && /libnss3\.so|libssl3\.so/ { lib = lib " NSS" }
        END { if (lib != "") print f ":" lib }'
    done | sort -u
}

# usage: tls_audit [--deep]
tls_audit() {
  local consumers
  section "TLS fuera de OpenSSL (GnuTLS, NSS, BoringSSL)"
  if tls_gnutls_installed; then
    tls_audit_gnutls
  else
    report_info "GnuTLS no instalado"
  fi
  tls_audit_mozilla
  tls_audit_boringssl
  [[ "${1:-}" == --deep ]] || return 0
  consumers=$(tls_consumers)
  if [[ -n "$consumers" ]]; then
    report_info "programas que enlazan GnuTLS o NSS ($(wc -l <<<"$consumers")):"
    indent_lines <<<"$consumers"
  fi
}
