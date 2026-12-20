# shellcheck shell=bash
# OpenSSL: el openssl.cnf original no se sustituye. La politica va en un
# drop-in que se carga con una linea ".include" al final del original.

readonly OPENSSL_DROPIN_REL=openssl.cnf.d/50-hardening.cnf
# Marca de la copia completa que instalaban versiones anteriores de slacksec
readonly OPENSSL_OLD_COPY_MARK='# Las secciones CMP de demo ([insta], [pbm], [signature], [ir]...) se han'

# usage: openssl_dir -> OPENSSLDIR del sistema destino (/etc/ssl en Slackware)
# Con --root no vale el del binario del anfitrion: SLACKSEC_OPENSSLDIR o /etc/ssl.
openssl_dir() {
  local line
  if [[ -n "${SLACKSEC_OPENSSLDIR:-}" ]] || ! is_live_system; then
    printf '%s\n' "${SLACKSEC_OPENSSLDIR:-/etc/ssl}"
    return 0
  fi
  line=$(openssl version -d 2>/dev/null) || {
    printf '/etc/ssl\n'
    return 0
  }
  line=${line#*\"}
  printf '%s\n' "${line%\"*}"
}

# usage: openssl_main_conf -> ruta del openssl.cnf (sin SYSROOT)
openssl_main_conf() {
  printf '%s/openssl.cnf\n' "$(openssl_dir)"
}

# usage: openssl_dropin -> ruta del drop-in de slacksec (sin SYSROOT)
openssl_dropin() {
  printf '%s/%s\n' "$(openssl_dir)" "$OPENSSL_DROPIN_REL"
}

# usage: openssl_major -> version mayor (1, 3...) o vacio
openssl_major() {
  local version
  version=$(openssl version 2>/dev/null) || return 0
  version=${version#* }
  printf '%s\n' "${version%%.*}"
}

# usage: openssl_include_re PATH -> regex de una linea ".include PATH"
openssl_include_re() {
  printf '^[[:space:]]*\\.include[[:space:]]*=?[[:space:]]*%s[[:space:]]*$' "${1//./\\.}"
}

# usage: openssl_has_include FILE -> 0 si FILE ya incluye el drop-in
openssl_has_include() {
  grep -qE "$(openssl_include_re "$(openssl_dropin)")" "$1"
}

# usage: openssl_edit_main FILE -> FILE intacto + la linea .include al final
# (generador de lib/install.sh: imprime el contenido que se instalaria)
openssl_edit_main() {
  cat -- "$1"
  openssl_has_include "$1" && return 0
  [[ -z $(tail -c1 -- "$1") ]] || printf '\n'
  printf '\n# Anadido por slacksec: politica de hardening (se carga al final y pisa\n'
  printf '# solo sus claves; el resto de este fichero no cambia).\n'
  printf '.include %s\n' "$(openssl_dropin)"
}

# usage: openssl_flatten FILE [PROFUNDIDAD] -> FILE con sus .include absolutos
# expandidos en su sitio (asi lee OpenSSL: tras un include se sigue en la
# ultima seccion del fichero incluido)
openssl_flatten() {
  local file=$1 depth=${2:-0} line target inc
  if ((depth > 8)); then
    log_error "demasiados .include anidados en $file"
    return 0
  fi
  while IFS= read -r line || [[ -n "$line" ]]; do
    if [[ "$line" =~ ^[[:space:]]*\.include[[:space:]]*=?[[:space:]]*([^[:space:]#]+) ]]; then
      target=${BASH_REMATCH[1]}
      [[ "$target" == /* ]] || continue
      target=$(sysroot_path "$target")
      if [[ -d "$target" ]]; then
        while IFS= read -r inc; do
          openssl_flatten "$inc" $((depth + 1))
        done < <(compgen -G "$target/*.cnf"; compgen -G "$target/*.conf")
      elif [[ -r "$target" ]]; then
        openssl_flatten "$target" $((depth + 1))
      fi
      continue
    fi
    printf '%s\n' "$line"
  done <"$file"
}

# usage: openssl_conf_get SECTION KEY [FILE...] -> valor efectivo: el ULTIMO,
# como OpenSSL. SECTION "default" incluye lo anterior a la primera seccion.
openssl_conf_get() {
  local section=$1 key=$2
  shift 2
  awk -v sect="$section" -v key="$key" '
    FNR == 1 { in_s = (sect == "default") }
    /^[[:space:]]*\[/ { s = $0; sub(/\].*/, "", s); gsub(/[[[:space:]]/, "", s); in_s = (s == sect); next }
    in_s {
      line = $0; sub(/#.*/, "", line)
      if (index(line, "=") == 0) next
      k = substr(line, 1, index(line, "=") - 1); gsub(/[[:space:]]/, "", k)
      if (k != key) next
      v = substr(line, index(line, "=") + 1); gsub(/^[[:space:]]+|[[:space:]]+$/, "", v)
      found = 1; value = v
    }
    END { if (found) print value }' "$@"
}

# usage: openssl_conf_conflict FILE -> motivo (y 0) si el original usa otros
# nombres de seccion que el drop-in pisaria
openssl_conf_conflict() {
  local flat value
  flat=$(openssl_flatten "$1")
  value=$(openssl_conf_get default openssl_conf <<<"$flat")
  if [[ -n "$value" && "$value" != openssl_init ]]; then
    printf 'openssl_conf = %s (el drop-in usa openssl_init)\n' "$value"
    return 0
  fi
  value=$(openssl_conf_get openssl_init ssl_conf <<<"$flat")
  if [[ -n "$value" && "$value" != ssl_sect ]]; then
    printf 'ssl_conf = %s (el drop-in usa ssl_sect)\n' "$value"
    return 0
  fi
  value=$(openssl_conf_get ssl_sect system_default <<<"$flat")
  if [[ -n "$value" && "$value" != system_default_sect ]]; then
    printf 'system_default = %s (el drop-in usa system_default_sect)\n' "$value"
    return 0
  fi
  return 1
}

# usage: openssl_is_old_copy FILE -> 0 si es la copia completa de slacksec antiguo
openssl_is_old_copy() {
  grep -qF -- "$OPENSSL_OLD_COPY_MARK" "$1"
}

# usage: openssl_validate CONF -> motivo (y 1) si OpenSSL no carga CONF
# "list -providers" no mira la politica TLS: solo SSL_CTX_new (ciphers -s) la aplica.
openssl_validate() {
  local conf=$1 major
  major=$(openssl_major)
  if [[ "$major" =~ ^[0-9]+$ ]] && ((major >= 3)); then
    if ! OPENSSL_CONF="$conf" openssl list -providers >/dev/null 2>&1; then
      printf 'no carga (OPENSSL_CONF=%s openssl list -providers)\n' "$conf"
      return 1
    fi
  fi
  if ! OPENSSL_CONF="$conf" openssl ciphers -s >/dev/null 2>&1; then
    printf 'la politica TLS no es valida: SSL_CTX_new falla y romperia curl, wget, slackpkg... (OPENSSL_CONF=%s openssl ciphers -s)\n' "$conf"
    return 1
  fi
}

# usage: openssl_precheck REPO_DROPIN -> muere si instalar romperia algo
openssl_precheck() {
  local dropin=$1 main reason candidate
  main=$(sysroot_path "$(openssl_main_conf)")
  [[ -e "$main" ]] || return 0
  if openssl_is_old_copy "$main"; then
    die "$(openssl_main_conf) es la copia completa de una version anterior de slacksec (le faltan partes del original): recuperalo con 'slacksec restore openssl' y repite"
  fi
  if reason=$(openssl_conf_conflict "$main"); then
    die "$(openssl_main_conf) usa $reason: no se instala nada para no anular su configuracion"
  fi
  is_live_system && command -v openssl >/dev/null 2>&1 || return 0
  candidate=$(mktemp)
  tmp_register "$candidate"
  { cat -- "$main"; printf '\n.include %s\n' "$dropin"; } >"$candidate"
  if ! reason=$(openssl_validate "$candidate"); then
    rm -f -- "$candidate"
    die "openssl.cnf + drop-in: $reason. No se instala nada"
  fi
  rm -f -- "$candidate"
}

# usage: openssl_audit_effective MAIN -> politica efectiva (original + includes)
openssl_audit_effective() {
  local main=$1 flat value init ssl sysdef reason
  if is_live_system && command -v openssl >/dev/null 2>&1; then
    if reason=$(openssl_validate "$main"); then
      report_pass "${main#"$SLACKSEC_SYSROOT"} carga y su politica TLS es valida"
    else
      report_fail "$reason"
    fi
    # sin tuberia: con pipefail, "cmd | grep -q" falla si grep sale antes (SIGPIPE)
    if grep -qi legacy <<<"$(OPENSSL_CONF="$main" openssl list -providers 2>/dev/null)"; then
      report_warn "provider legacy activo (MD4, DES, RC4...): desactivalo si no lo necesitas"
    fi
  fi

  flat=$(openssl_flatten "$main")
  init=$(openssl_conf_get default openssl_conf <<<"$flat")
  ssl=${init:+$(openssl_conf_get "$init" ssl_conf <<<"$flat")}
  sysdef=${ssl:+$(openssl_conf_get "$ssl" system_default <<<"$flat")}
  if [[ -z "$sysdef" ]]; then
    report_fail "sin politica TLS de sistema (openssl_conf -> ssl_conf -> system_default): slacksec install --apply openssl"
  else
    value=$(openssl_conf_get "$sysdef" MinProtocol <<<"$flat")
    case "$value" in
      TLSv1.2 | TLSv1.3) report_pass "MinProtocol = $value" ;;
      '') report_fail "sin MinProtocol en [$sysdef]" ;;
      *) report_fail "MinProtocol = $value (usa TLSv1.2 o superior)" ;;
    esac
    value=$(openssl_conf_get "$sysdef" CipherString <<<"$flat")
    if [[ "$value" =~ @SECLEVEL=([0-9]) ]] && ((BASH_REMATCH[1] >= 2)); then
      report_pass "CipherString = $value"
    else
      report_fail "CipherString sin @SECLEVEL>=2 (actual: ${value:-sin definir})"
    fi
  fi

  value=$(openssl_conf_get req default_bits <<<"$flat")
  if [[ "$value" =~ ^[0-9]+$ ]] && ((value >= 3072)); then
    report_pass "[req] default_bits = $value"
  else
    report_warn "[req] default_bits = ${value:-2048 (por defecto)}: usa 3072+ o claves EC"
  fi

  if grep -qE '^[[:space:]]*secret[[:space:]]*=[[:space:]]*pass:' <<<"$flat"; then
    report_info "secciones CMP de demo del original (secret = pass:insta): es la clave publica de la CA de demo de Insta y solo se usa con 'openssl cmp -section insta'"
  fi
}

# usage: openssl_audit_include MAIN DROPIN REPO_DROPIN -> instalacion del drop-in
openssl_audit_include() {
  local main=$1 dropin=$2 repo=$3 after
  if ! openssl_has_include "$main"; then
    report_warn "${main#"$SLACKSEC_SYSROOT"} no carga el drop-in de slacksec (slacksec install --apply openssl)"
    return 0
  fi
  report_pass "${main#"$SLACKSEC_SYSROOT"} incluye $(openssl_dropin)"
  # La regex va por el entorno: con -v, gawk interpreta sus "\." y avisa
  after=$(INCLUDE_RE="$(openssl_include_re "$(openssl_dropin)")" awk '
    BEGIN { re = ENVIRON["INCLUDE_RE"] }
    $0 ~ re { seen = 1; next }
    seen && $0 !~ /^[[:space:]]*(#|$)/ { n++ }
    END { print n + 0 }' "$main")
  if ((after > 0)); then
    report_warn "$after linea(s) despues del .include: caen en la ultima seccion del drop-in; muevelas antes"
  fi
  if [[ ! -r "$dropin" ]]; then
    report_fail "falta $(openssl_dropin): con config_diagnostics=1 OpenSSL no carga (slacksec install --apply openssl)"
  elif cmp -s "$repo" "$dropin"; then
    report_pass "$(openssl_dropin) coincide con el del proyecto"
  else
    report_warn "$(openssl_dropin) difiere del proyecto (slacksec diff openssl)"
  fi
}

# usage: openssl_audit REPO_DROPIN
openssl_audit() {
  local repo=$1 main major
  section "OpenSSL"
  if is_live_system; then
    if ! command -v openssl >/dev/null 2>&1; then
      report_warn "openssl no instalado"
      return 0
    fi
    major=$(openssl_major)
    if [[ "$major" =~ ^[0-9]+$ ]] && ((major < 3)); then
      report_warn "OpenSSL $(openssl version): sin 'openssl list -providers' (OpenSSL 3) solo se valida la politica TLS"
    fi
  else
    report_skip "--root: se revisan los ficheros; la carga con el binario openssl solo se prueba en el sistema en marcha"
  fi

  main=$(sysroot_path "$(openssl_main_conf)")
  if [[ ! -r "$main" ]]; then
    report_fail "no existe $main"
    return 0
  fi
  if openssl_is_old_copy "$main"; then
    report_warn "$(openssl_main_conf) es la copia completa de una version anterior de slacksec: le faltan partes del original (slacksec restore openssl && slacksec install --apply openssl)"
  fi
  openssl_audit_include "$main" "$(sysroot_path "$(openssl_dropin)")" "$repo"
  openssl_audit_effective "$main"
}
