# shellcheck shell=bash
# Tests de las correcciones de la revision del 2026-12-11, grupo nucleo (install.sh, state.sh).
# Lo carga run.sh. Funciones: test_fx_core_*

test_fx_core_diff_unreadable_dest() {
  local root="$WORK/fx-core-diff" out rc=0
  mkdir -p "$root/etc/ssh/sshd_config.d"
  printf 'root ALL=(ALL) ALL\n' >"$root/etc/sudoers"
  cp "$PROJECT/configs/sshd-hardening.conf" "$root/etc/ssh/sshd_config.d/50-hardening.conf"
  printf 'Include /etc/ssh/sshd_config.d/*.conf\nPort 22\n' >"$root/etc/ssh/sshd_config"
  chmod 000 "$root/etc/sudoers" "$root/etc/ssh/sshd_config.d/50-hardening.conf"
  out=$("$SLACKSEC" --root "$root" diff sudoers ssh 2>&1) || rc=$?
  assert_eq "diff: un fichero sin permiso de lectura no aborta" 0 "$rc"
  assert_contains "diff: sudoers sin permiso se dice" "/etc/sudoers: sin permiso de lectura, no se puede comparar" "$out"
  assert_contains "diff: drop-in sin permiso se dice" "50-hardening.conf: sin permiso de lectura" "$out"
  assert_eq "diff: sin permiso no se da por cambiado" 0 "$(grep -c '^  ~ .*50-hardening.conf' <<<"$out" || true)"
  rc=0
  out=$("$SLACKSEC" --root "$root" install --apply sudoers 2>&1) || rc=$?
  assert_eq "install --apply: sin permiso de lectura no instala" 1 "$rc"
  assert_contains "install --apply: dice por que" "no se puede leer /etc/sudoers (sin permiso): no se instala nada" "$out"
  assert_eq "install --apply: no crea el drop-in" "" "$(find "$root/etc/sudoers.d" -type f 2>/dev/null)"
  chmod 600 "$root/etc/sudoers" "$root/etc/ssh/sshd_config.d/50-hardening.conf"
}

test_fx_core_accept_edge_texts() {
  local root="$WORK/fx-core-accept" me out rc=0
  me=$(id -u)
  mkdir -p "$root/etc"
  SLACKSEC_OWNER_UID=$me "$SLACKSEC" --root "$root" accept 'ruta C:\temp\nada' >/dev/null
  SLACKSEC_OWNER_UID=$me "$SLACKSEC" --root "$root" accept --remove 'ruta C:\temp\nada' >/dev/null
  assert_contains "accept --remove: texto con barras invertidas" "ningun aviso aceptado" "$("$SLACKSEC" --root "$root" accept --list)"
  out=$(SLACKSEC_OWNER_UID=$me "$SLACKSEC" --root "$root" accept '# empieza por almohadilla' 2>&1) || rc=$?
  assert_eq "accept: texto que empieza por # => error" 1 "$rc"
  assert_contains "accept: dice por que" "no puede empezar por #" "$out"
}

test_fx_core_compare_deep_mismatch() {
  local root="$WORK/fx-core-deep" file out
  file="$root/var/lib/slacksec/audit/anterior"
  mkdir -p "$root/etc" "$(dirname "$file")"
  printf 'nameserver 192.0.2.1\n' >"$root/etc/resolv.conf"
  # Una auditoria guardada con --deep, con un aviso del analisis profundo
  "$SLACKSEC" --root "$root" audit --save >/dev/null 2>&1 || true
  {
    sed -n 1p "$file"
    printf '# deep\n'
    { sed 1d "$file"; printf 'FAIL\t%s\tdirectorios escribibles por todos sin sticky bit:\n' "$SYSTEM_DEEP_SECTION"; } | LC_ALL=C sort
  } >"$file.new"
  mv "$file.new" "$file"
  out=$("$SLACKSEC" --root "$root" audit 2>&1) || true
  assert_contains "comparacion: avisa de que no compara el analisis profundo" "sin el analisis profundo: solo una de las dos usa --deep" "$out"
  assert_eq "comparacion: lo profundo no sale como corregido" 0 "$(grep -c 'sin sticky bit' <<<"$out" || true)"
  assert_contains "comparacion: el resto sigue igual" "  ninguno" "$out"
  "$SLACKSEC" --root "$root" audit --deep --save >/dev/null 2>&1 || true
  assert_eq "--deep --save: queda marcada" 1 "$(grep -cxF '# deep' "$file")"
}
