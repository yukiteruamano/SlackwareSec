# shellcheck shell=bash
# Politicas de los navegadores de Flatpak ("slacksec install mozilla chromium"
# y su auditoria). Cada uno las lee de un sitio (segun sus paquetes de Flathub):
#   - Firefox (org.mozilla.firefox): extension sin gestionar
#     org.mozilla.firefox.systemconfig, que el sandbox ve en /app/etc/firefox:
#     /var/lib/flatpak/extension/org.mozilla.firefox.systemconfig/ARCH/RAMA/policies/policies.json
#   - Chromium (org.chromium.Chromium): extension org.chromium.Chromium.Extension.<nombre>,
#     version 1: .../ARCH/1/policies/managed/*.json (el fichero, no un enlace)
#   - Chrome (com.google.Chrome) y Brave (com.brave.Browser): no tienen
#     extension; con --filesystem=host-etc su lanzador enlaza las de
#     /etc/opt/chrome y /etc/brave del equipo, las mismas que las del sistema
# Depende de secrets_users (lib/secrets.sh), desktop_flatpak_apps,
# desktop_flatpak_tokens, desktop_firefox_missing_policies y
# desktop_chromium_policy_missing y desktop_chromium_policy_report (lib/desktop.sh).

readonly FLATPAK_EXT_DIR=/var/lib/flatpak/extension
readonly FLATPAK_FIREFOX=org.mozilla.firefox
readonly FLATPAK_CHROMIUM=org.chromium.Chromium
# Version del punto de extension org.chromium.Chromium.Extension
readonly FLATPAK_CHROMIUM_EXT_VERSION=1
# Los que leen las politicas de /etc del equipo: "id|nombre|directorio"
readonly FLATPAK_HOST_ETC_BROWSERS=(
  "com.google.Chrome|Chrome|/etc/opt/chrome/policies/managed"
  "com.brave.Browser|Brave|/etc/brave/policies/managed"
)

# usage: flatpak_app_branches ID -> "arch rama" de cada instalacion de la app
# ID, del sistema o de un usuario (app/ID/ARCH/RAMA), sin repetir
flatpak_app_branches() {
  local dir home arch branch
  local -a dirs=()
  dirs=("$(sysroot_path /var/lib/flatpak)")
  while IFS=$'\t' read -r _ home; do
    dirs+=("$home/.local/share/flatpak")
  done < <(secrets_users)
  for dir in "${dirs[@]}"; do
    for arch in "$dir/app/$1"/*; do
      [[ -d "$arch" && ! -L "$arch" && "${arch##*/}" != current ]] || continue
      for branch in "$arch"/*; do
        if [[ -d "$branch" ]]; then printf '%s %s\n' "${arch##*/}" "${branch##*/}"; fi
      done
    done
  done | awk '!seen[$0]++'
}

# usage: flatpak_installed ID -> 0 si la app ID esta instalada
flatpak_installed() {
  [[ -n "$(flatpak_app_branches "$1")" ]]
}

# usage: flatpak_firefox_policy ARCH RAMA -> donde lee Firefox de Flatpak su policies.json
flatpak_firefox_policy() {
  printf '%s/%s.systemconfig/%s/%s/policies/policies.json\n' "$FLATPAK_EXT_DIR" "$FLATPAK_FIREFOX" "$1" "$2"
}

# usage: flatpak_chromium_policy_dir ARCH -> directorio de politicas de la
# extension de slacksec para Chromium de Flatpak
flatpak_chromium_policy_dir() {
  printf '%s/%s.Extension.slacksec/%s/%s/policies/managed\n' "$FLATPAK_EXT_DIR" "$FLATPAK_CHROMIUM" "$1" "$FLATPAK_CHROMIUM_EXT_VERSION"
}

# usage: flatpak_policy_targets mozilla|chromium -> lineas de install_targets
# (lib/install.sh) para los navegadores de Flatpak instalados. Una extension
# en /var/lib/flatpak/extension vale tambien para una app instalada con --user.
flatpak_policy_targets() {
  local arch branch
  case "$1" in
    mozilla)
      while read -r arch branch; do
        printf '%s %s %s %s\n' firefox-policies.json "$(flatpak_firefox_policy "$arch" "$branch")" 0644 keep=firefox-policies-v1.json,firefox-policies-v2.json
      done < <(flatpak_app_branches "$FLATPAK_FIREFOX")
      ;;
    chromium)
      while read -r arch; do
        printf '%s %s %s\n' chromium-policies.json "$(flatpak_chromium_policy_dir "$arch")/slacksec.json" 0644
      done < <(flatpak_app_branches "$FLATPAK_CHROMIUM" | cut -d' ' -f1 | sort -u)
      ;;
  esac
}

# usage: flatpak_reads_host_dir DESTINO -> 0 si un navegador de Flatpak
# instalado lee las politicas de DESTINO en /etc del equipo (Chrome, Brave)
flatpak_reads_host_dir() {
  local entry id dir
  for entry in "${FLATPAK_HOST_ETC_BROWSERS[@]}"; do
    id=${entry%%|*} dir=${entry##*|}
    if [[ "$1" == "$dir"/* ]] && flatpak_installed "$id"; then return 0; fi
  done
  return 1
}

# usage: flatpak_has_host_etc ID -> 0 si todas las instalaciones de ID ven el
# /etc del equipo (host-etc, salvo que un override lo quite)
flatpak_has_host_etc() {
  local id meta overrides file
  local -a files=()
  while IFS=$'\t' read -r _ id meta overrides; do
    [[ "$id" == "$1" ]] || continue
    files=("$meta")
    while IFS= read -r file; do
      if [[ -r "$file" ]]; then files+=("$file"); fi
    done < <(tr '\t' '\n' <<<"$overrides")
    grep -qx 'host-etc' <<<"$(desktop_flatpak_tokens filesystems "${files[@]}")" || return 1
  done < <(desktop_flatpak_apps)
  return 0
}

# usage: flatpak_audit_firefox -> politicas de Firefox de Flatpak
flatpak_audit_firefox() {
  local arch branch file missing
  while read -r arch branch; do
    file=$(flatpak_firefox_policy "$arch" "$branch")
    if [[ ! -r "$(sysroot_path "$file")" ]]; then
      report_warn "Firefox de Flatpak ($branch) sin politicas: no lee /etc/firefox, sino $file (slacksec install --apply mozilla)"
      continue
    fi
    missing=$(desktop_firefox_missing_policies "$(sysroot_path "$file")")
    if [[ -n "$missing" ]]; then
      report_warn "Firefox de Flatpak ($branch): a $file le falta:$missing"
    else
      report_pass "Firefox de Flatpak ($branch): HTTPS obligatorio, DNS del sistema, sin telemetria ni IA y extensiones solo de addons.mozilla.org"
    fi
  done < <(flatpak_app_branches "$FLATPAK_FIREFOX")
}

# usage: flatpak_audit_chromium -> politicas de Chromium, Chrome y Brave de Flatpak
flatpak_audit_chromium() {
  local arch entry id name dir
  while read -r arch; do
    # Cualquier extension org.chromium.Chromium.Extension.* vale (la de slacksec u otra)
    desktop_chromium_policy_report "Chromium de Flatpak" "extension $FLATPAK_CHROMIUM.Extension, no /etc/chromium: $(flatpak_chromium_policy_dir "$arch")" \
      "$(sysroot_path "$FLATPAK_EXT_DIR")/$FLATPAK_CHROMIUM.Extension."*"/$arch/$FLATPAK_CHROMIUM_EXT_VERSION/policies/managed"
  done < <(flatpak_app_branches "$FLATPAK_CHROMIUM" | cut -d' ' -f1 | sort -u)
  for entry in "${FLATPAK_HOST_ETC_BROWSERS[@]}"; do
    IFS='|' read -r id name dir <<<"$entry"
    flatpak_installed "$id" || continue
    if ! flatpak_has_host_etc "$id"; then
      report_warn "$name de Flatpak no ve /etc del equipo (le han quitado host-etc) y no lee las politicas de $dir: flatpak override --filesystem=host-etc:ro $id"
    else
      desktop_chromium_policy_report "$name de Flatpak" "$dir, que su lanzador enlaza con host-etc" "$(sysroot_path "$dir")"
    fi
  done
}
