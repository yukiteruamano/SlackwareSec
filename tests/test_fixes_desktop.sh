# shellcheck shell=bash
# Tests de las correcciones de la revision del 2026-12-11, grupo C (privesc, secrets, system, desktop, browsers, chromium-ciphers).
# Lo carga run.sh. Funciones: test_fx_desktop_*

# usage: fx_desktop_passwd ROOT LINEA... -> /etc/passwd falso con esas cuentas
fx_desktop_passwd() {
  local root=$1
  shift
  mkdir -p "$root/etc"
  printf '%s\n' 'root:x:0:0::/root:/bin/bash' "$@" >"$root/etc/passwd"
}

test_fx_desktop_browsers_bad_user_aborts() {
  local root="$WORK/fxd-brusr" state out rc=0
  fx_desktop_passwd "$root" 'ana:x:1000:100::/home/ana:/bin/bash'
  state="$root/home/ana/.config/chromium/Local State"
  mkdir -p "${state%/*}"
  printf '{}' >"$state"
  out=$("$SLACKSEC" --root "$root" browsers --apply ana nadie 2>&1) || rc=$?
  assert_eq "browsers: usuario que no existe => sale con error" 1 "$rc"
  assert_contains "browsers: dice que usuario falta" "el usuario nadie no existe" "$out"
  assert_eq "browsers: usuario que no existe => no se cambia a nadie" '{}' "$(cat "$state")"

  rc=0
  chmod 000 "$root/etc/passwd"
  "$SLACKSEC" --root "$root" browsers --apply >/dev/null 2>&1 || rc=$?
  chmod 644 "$root/etc/passwd"
  assert_eq "browsers: /etc/passwd ilegible => sale con error" 1 "$rc"
  assert_eq "browsers: /etc/passwd ilegible => no se cambia nada" '{}' "$(cat "$state")"
}

test_fx_desktop_ciphers_keep_owner() {
  local home="$WORK/fxd-grp" state gid other
  gid=$(id -g)
  other=$(id -G | tr ' ' '\n' | grep -vx "$gid" | head -n1 || true)
  # Hace falta un grupo secundario para ver que el grupo del original se conserva
  [[ -n "$other" ]] || return 0
  state="$home/.config/chromium/Local State"
  mkdir -p "${state%/*}"
  printf '{}' >"$state"
  chgrp "$other" "$state"
  HOME=$home "$PROJECT/tools/chromium-ciphers.sh" --no-hints >/dev/null
  assert_contains "chromium-ciphers: se escribe la lista" "blacklist" "$(cat "$state")"
  assert_eq "chromium-ciphers: Local State conserva su grupo" "$other" "$(stat -c %g "$state")"
}

test_fx_desktop_symlinks_use_target_mode() {
  local root="$WORK/fxd-link" out
  fx_desktop_passwd "$root" "ana:x:1000:4242::/home/ana:/bin/bash"
  mkdir -p "$root/home/ana/dotfiles/ssh" "$root/etc/ssh" "$root/root"
  chmod 700 "$root/home/ana" "$root/home/ana/dotfiles/ssh"
  printf 'x\n' >"$root/home/ana/dotfiles/pypirc"
  printf 'x\n' >"$root/home/ana/dotfiles/ssh/id_ed25519"
  chmod 600 "$root/home/ana/dotfiles/pypirc" "$root/home/ana/dotfiles/ssh/id_ed25519"
  ln -s dotfiles/pypirc "$root/home/ana/.pypirc"
  ln -s dotfiles/ssh "$root/home/ana/.ssh"
  printf 'x\n' >"$root/etc/lilo.real"
  chmod 600 "$root/etc/lilo.real"
  ln -s lilo.real "$root/etc/lilo.conf"

  out=$(SLACKSEC_SYSROOT=$root secrets_audit_user_files)
  assert_contains "secrets: enlace a un fichero 600 => PASS" "[PASS] 2 ficheros de credenciales" "$out"
  assert_eq "secrets: enlace sin modo 777 falso" 0 "$(grep -c '777' <<<"$out" || true)"
  out=$(SLACKSEC_SYSROOT=$root privesc_audit_homes)
  assert_contains "homes: .ssh enlazado a un directorio 700 => PASS" "[PASS] directorios personales y de claves cerrados" "$out"
  out=$(SLACKSEC_SYSROOT=$root system_check_mode /etc/lilo.conf 600)
  assert_contains "permisos: enlace a un fichero 600 => PASS" "[PASS] /etc/lilo.conf modo 600" "$out"
}

test_fx_desktop_path_empty_entries() {
  local root="$WORK/fxd-path" path
  mkdir -p "$root/usr/bin" "$root/bin"
  chmod 755 "$root" "$root/usr" "$root/usr/bin" "$root/bin"
  for path in "/usr/bin:/bin:" ":/usr/bin" "/usr/bin::/bin"; do
    assert_contains "PATH: entrada vacia en '$path'" "<vacia>" \
      "$(SLACKSEC_SYSROOT=$root SLACKSEC_OWNER_UID=$(id -u) privesc_path_problems "$path")"
  done
  assert_eq "PATH: sin entradas vacias no se marca nada" "" \
    "$(SLACKSEC_SYSROOT=$root SLACKSEC_OWNER_UID=$(id -u) privesc_path_problems "/usr/bin:/bin")"
}

test_fx_desktop_home_shared_group() {
  local root="$WORK/fxd-home" gid out
  gid=$(id -g)
  mkdir -p "$root/home/ana"
  chmod 750 "$root/home/ana"
  fx_desktop_passwd "$root" "ana:x:1000:$gid::/home/ana:/bin/bash" "bea:x:1001:$gid::/home/bea:/bin/bash"
  out=$(SLACKSEC_SYSROOT=$root privesc_audit_homes)
  assert_contains "homes: grupo primario compartido => WARN chmod 700" "(chmod 700): ana (750, GID $gid)" "$out"
  chmod 711 "$root/home/ana"
  out=$(SLACKSEC_SYSROOT=$root privesc_audit_homes)
  assert_contains "homes: 711 (solo pasar, como en Slackware) con grupo compartido => PASS" "[PASS] directorios personales y de claves cerrados" "$out"
  chmod 750 "$root/home/ana"

  fx_desktop_passwd "$root" "ana:x:1000:$gid::/home/ana:/bin/bash" "bea:x:1001:5001::/home/bea:/bin/bash"
  printf 'compartido:x:%s:bea\n' "$gid" >"$root/etc/group"
  out=$(SLACKSEC_SYSROOT=$root privesc_audit_homes)
  assert_contains "homes: otro usuario miembro del grupo => WARN" "(chmod 700): ana (750, GID $gid)" "$out"

  printf 'compartido:x:%s:ana\n' "$gid" >"$root/etc/group"
  out=$(SLACKSEC_SYSROOT=$root privesc_audit_homes)
  assert_contains "homes: grupo propio => 750 basta" "[PASS] directorios personales y de claves cerrados" "$out"
}

# usage: fx_desktop_sudo ROOT -> auditoria de sudo de esa raiz (stdout y stderr)
fx_desktop_sudo() {
  SLACKSEC_SYSROOT=$1 SLACKSEC_OWNER_UID=$(id -u) privesc_audit_sudo 2>&1
}

test_fx_desktop_sudoers_includes() {
  local root="$WORK/fxd-sudo" out
  mkdir -p "$root/etc/sudoers.d"
  printf 'root ALL=(ALL) ALL\n' >"$root/etc/sudoers"
  cp "$PROJECT/configs/sudoers-hardening" "$root/etc/sudoers.d/50-slacksec"
  out=$(fx_desktop_sudo "$root")
  assert_contains "sudoers: sin includedir el drop-in no cuenta" "a sudo le falta en Defaults: use_pty" "$out"

  printf '@includedir /etc/sudoers.d\n' >>"$root/etc/sudoers"
  printf 'ana ALL=(ALL) NOPASSWD: ALL\n' >"$root/etc/sudoers.d/viejo.bak"
  printf 'ana ALL=(ALL) NOPASSWD: ALL\n' >"$root/etc/sudoers.d/copia~"
  out=$(fx_desktop_sudo "$root")
  assert_contains "sudoers: con includedir el drop-in cuenta" "[PASS] sudo con use_pty, registro y secure_path" "$out"
  assert_contains "sudoers: ficheros con '.' o '~' no los lee sudo" "[PASS] sudo siempre pide contrasena" "$out"

  printf 'Defaults !use_pty\n' >"$root/etc/sudoers.d/99-local"
  out=$(fx_desktop_sudo "$root")
  assert_contains "sudoers: el ultimo Defaults gana (!use_pty)" "a sudo le falta en Defaults: use_pty" "$out"
  rm "$root/etc/sudoers.d/99-local"

  printf 'root ALL=(ALL) ALL\nDefaults !env_reset\n@includedir /etc/sudoers.d\n' >"$root/etc/sudoers"
  out=$(fx_desktop_sudo "$root")
  assert_eq "sudoers: env_reset del drop-in anula un !env_reset anterior" 0 "$(grep -c 'env_reset' <<<"$out" || true)"

  rm "$root/etc/sudoers.d/50-slacksec"
  printf '%s\n' 'root ALL=(ALL) ALL' '#include /etc/sudoers.local' >"$root/etc/sudoers"
  printf '%s\n' "Defaults env_reset,\\" '    use_pty' 'Defaults logfile = /var/log/sudo.log' \
    'Defaults secure_path = "/usr/bin:/bin"' 'Defaults timestamp_timeout = 60' >"$root/etc/sudoers.local"
  out=$(fx_desktop_sudo "$root")
  assert_contains "sudoers: #include, lineas con '\\' y espacios junto a '='" "[PASS] sudo con use_pty, registro y secure_path" "$out"
  assert_contains "sudoers: timestamp_timeout con espacios" "sudo recuerda la contrasena 60 minutos" "$out"
}

test_fx_desktop_sudo_timeout_values() {
  local root="$WORK/fxd-tto" value out
  mkdir -p "$root/etc"
  for value in 017 '"30"' -1; do
    printf 'Defaults timestamp_timeout=%s\n' "$value" >"$root/etc/sudoers"
    out=$(fx_desktop_sudo "$root")
    assert_contains "timestamp_timeout=$value => WARN" "sudo recuerda la contrasena" "$out"
  done
  for value in 09 '"5"' abc; do
    printf 'Defaults timestamp_timeout=%s\n' "$value" >"$root/etc/sudoers"
    out=$(fx_desktop_sudo "$root")
    assert_eq "timestamp_timeout=$value => sin aviso ni error" 0 "$(grep -cE 'recuerda|base|error' <<<"$out" || true)"
  done
}

test_fx_desktop_flatpak_user_override() {
  local root="$WORK/fxd-fpo" app out
  fx_desktop_passwd "$root" "ana:x:1000:100::/home/ana:/bin/bash"
  app="$root/var/lib/flatpak/app/org.example.App/current/active"
  mkdir -p "$app" "$root/home/ana/.local/share/flatpak/overrides"
  printf '[Application]\nname=org.example.App\n\n[Context]\nfilesystems=xdg-download;\n' >"$app/metadata"
  printf '[Context]\nfilesystems=home;\n' >"$root/home/ana/.local/share/flatpak/overrides/org.example.App"
  out=$(SLACKSEC_SYSROOT=$root desktop_audit_flatpak)
  assert_contains "flatpak: override de usuario sobre una app del sistema => WARN" \
    "Flatpak org.example.App (sistema, para ana) ve todo tu directorio personal" "$out"
  assert_contains "flatpak: se quita con --user" "flatpak override --user --nofilesystem=home org.example.App" "$out"
}

test_fx_desktop_umask_forms() {
  local root="$WORK/fxd-umask" value
  mkdir -p "$root/etc"
  for value in 027 0027 0077 077; do
    printf 'ENCRYPT_METHOD SHA512\nUMASK %s\n' "$value" >"$root/etc/login.defs"
    assert_contains "UMASK $value => PASS" "[PASS] UMASK $value" "$(SLACKSEC_SYSROOT=$root system_audit_accounts)"
  done
  for value in 022 0022 abc; do
    printf 'ENCRYPT_METHOD SHA512\nUMASK %s\n' "$value" >"$root/etc/login.defs"
    assert_contains "UMASK $value => WARN" "[WARN] UMASK $value" "$(SLACKSEC_SYSROOT=$root system_audit_accounts)"
  done
}

test_fx_desktop_cmdline_equivalents() {
  local dir="$WORK/fxd-cmdline" out
  mkdir -p "$dir"
  printf 'vendor_id\t: GenuineIntel\n' >"$dir/cpuinfo"
  printf '%s\n' 'ro init_on_alloc=on init_on_free=1 randomize_kstack_offset=1 intel_iommu=on,sm_on iommu.strict=0 iommu.strict=1 page_alloc.shuffle=1 page_alloc.shuffle=0' >"$dir/cmdline"
  # shellcheck disable=SC2034  # sin config de kernel: nada se da por "de serie"
  KCONFIG=()
  out=$(SLACKSEC_PROC=$dir system_audit_cmdline)
  assert_contains "cmdline: init_on_alloc=on equivale a =1" "[PASS] init_on_alloc=1" "$out"
  assert_contains "cmdline: randomize_kstack_offset=1 equivale a =on" "[PASS] randomize_kstack_offset=on" "$out"
  assert_contains "cmdline: intel_iommu=on con mas opciones" "[PASS] intel_iommu=on" "$out"
  assert_contains "cmdline: gana la ultima (iommu.strict=1)" "[PASS] iommu.strict=1" "$out"
  assert_contains "cmdline: gana la ultima (page_alloc.shuffle=0)" "[WARN] falta page_alloc.shuffle=1" "$out"
}

test_fx_desktop_pam_wheel_requisite() {
  local root="$WORK/fxd-pam"
  mkdir -p "$root/etc/pam.d"
  printf 'auth requisite pam_wheel.so use_uid\n' >"$root/etc/pam.d/su"
  assert_contains "su: pam_wheel requisite => PASS" "[PASS] su limitado al grupo wheel" "$(SLACKSEC_SYSROOT=$root privesc_audit_su)"
  printf 'auth sufficient pam_wheel.so trust use_uid\n' >"$root/etc/pam.d/su"
  assert_contains "su: pam_wheel sufficient => WARN" "[WARN] su abierto" "$(SLACKSEC_SYSROOT=$root privesc_audit_su)"
}

test_fx_desktop_aicontrols_key_order() {
  local file="$WORK/fxd-ai.json"
  printf '{"policies":{"AIControls":{"Translations":{"Value":"available","Locked":false},"Default":{"Locked":true,"Value":"blocked"}}}}' >"$file"
  assert_eq "firefox: AIControls con Default detras de otra clave" 0 \
    "$(grep -c AIControls <<<"$(desktop_firefox_missing_policies "$file")" || true)"
  printf '{"policies":{"AIControls":{"Translations":{"Value":"blocked"},"Default":{"Value":"available"}}}}' >"$file"
  assert_contains "firefox: AIControls con Default disponible => falta" "AIControls.Default=blocked" \
    "$(desktop_firefox_missing_policies "$file")"
}

test_fx_desktop_root_home_0710() {
  local root="$WORK/fxd-root"
  mkdir -p "$root/root"
  chmod 710 "$root/root"
  assert_contains "/root 0710 => PASS" "[PASS] /root modo 710" "$(SLACKSEC_SYSROOT=$root system_audit_permissions)"
  chmod 750 "$root/root"
  assert_contains "/root 0750 => FAIL" "[FAIL] /root modo 750" "$(SLACKSEC_SYSROOT=$root system_audit_permissions)"
}
