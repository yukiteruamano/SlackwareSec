# shellcheck shell=bash
# Tests del instalador (install.sh) y de los completados. Lo carga run.sh.
# SLACKSEC_INSTALL_TEST=1 permite instalar sin root y fuera de /opt.

test_install_script() {
  local prefix="$WORK/opt/slacksec" out rc=0
  out=$("$PROJECT/install.sh" 2>&1) || rc=$?
  if ((EUID != 0)); then
    assert_eq "install.sh sin root: se niega" 1 "$rc"
    assert_contains "install.sh sin root: lo explica" "hay que ejecutarlo como root" "$out"
  fi
  rc=0
  out=$(SLACKSEC_INSTALL_TEST=0 "$PROJECT/install.sh" --prefix /usr/local/slacksec 2>&1) || rc=$?
  assert_eq "install.sh: fuera de /opt se niega" 1 "$rc"
  assert_contains "install.sh: fuera de /opt, dice por que" "el prefijo debe ser un directorio dentro de /opt" "$out"

  out=$(SLACKSEC_INSTALL_TEST=1 "$PROJECT/install.sh" --prefix "$prefix")
  assert_contains "install.sh: instala" "slacksec instalado en $prefix" "$out"
  assert_contains "install.sh: explica como activar el completado" "source $prefix/completions/slacksec.bash" "$out"
  assert_eq "install.sh: contenido del prefijo" "MANIFEST PLAN.md README.md bin completions configs install.sh lib tools" \
    "$(cd "$prefix" && find . -mindepth 1 -maxdepth 1 -printf '%P\n' | sort | xargs)"
  assert_eq "install.sh: no instala los tests" 0 "$([[ -e "$prefix/tests" ]] && echo 1 || echo 0)"
  assert_eq "install.sh: modos fijos" "755 644 755 644 644" \
    "$(stat -c %a "$prefix/bin/slacksec" "$prefix/lib/common.sh" "$prefix/configs/rc.sysctl-ifaces" \
      "$prefix/configs/ufw-after-original.rules" "$prefix/completions/_slacksec" | xargs)"
  assert_eq "install.sh: nada escribible por grupo u otros" "" "$(find "$prefix" -perm /022 ! -type l)"
  assert_eq "install.sh: todas las librerias" "$(cd "$PROJECT/lib" && find . -name '*.sh' | sort | xargs)" \
    "$(cd "$prefix/lib" && find . -name '*.sh' | sort | xargs)"
  assert_contains "instalado: slacksec arranca desde el prefijo" "uso: slacksec" "$("$prefix/bin/slacksec" help)"
  out=$("$prefix/bin/slacksec" --root "$WORK/opt" install sysctl)
  assert_contains "instalado: usa las configs del prefijo" "90-local-sysctl.conf (nuevo)" "$out"
  out=$(SLACKSEC_INSTALL_TEST=1 "$prefix/install.sh" --prefix "$prefix" --check)
  assert_contains "install.sh --check: instalacion correcta" "instalacion correcta" "$out"

  # Actualizar: lo que ya no existe en el origen desaparece
  : >"$prefix/lib/modulo-viejo.sh"
  rc=0
  out=$(SLACKSEC_INSTALL_TEST=1 "$prefix/install.sh" --prefix "$prefix" --check 2>&1) || rc=$?
  assert_contains "--check: detecta ficheros de mas" "ficheros que no instalo slacksec" "$out"
  out=$(SLACKSEC_INSTALL_TEST=1 "$PROJECT/install.sh" --prefix "$prefix")
  assert_contains "install.sh: segunda vez actualiza" "slacksec actualizado en $prefix" "$out"
  assert_eq "actualizar: no quedan ficheros de la version anterior" 0 "$([[ -e "$prefix/lib/modulo-viejo.sh" ]] && echo 1 || echo 0)"
  assert_eq "actualizar: no quedan directorios temporales" "slacksec" "$(cd "$WORK/opt" && find . -mindepth 1 -maxdepth 1 -type d -printf '%P\n' | xargs)"

  printf '# manipulado\n' >>"$prefix/lib/common.sh"
  rc=0
  out=$(SLACKSEC_INSTALL_TEST=1 "$prefix/install.sh" --prefix "$prefix" --check 2>&1) || rc=$?
  assert_eq "--check: fichero modificado => falla" 1 "$rc"
  assert_contains "--check: lo explica" "no coinciden con los instalados" "$out"
  chmod 666 "$prefix/lib/ssh.sh"
  SLACKSEC_INSTALL_TEST=1 "$PROJECT/install.sh" --prefix "$prefix" >/dev/null
  assert_eq "reinstalar: repara lo modificado y los permisos" "644 0" \
    "$(stat -c %a "$prefix/lib/ssh.sh") $(grep -c manipulado "$prefix/lib/common.sh" || true)"
}

test_install_script_is_safe() {
  local prefix="$WORK/opt2/otra-cosa" src="$WORK/src-roto" out rc=0
  mkdir -p "$prefix"
  printf 'datos de otro programa\n' >"$prefix/importante.txt"
  out=$(SLACKSEC_INSTALL_TEST=1 "$PROJECT/install.sh" --prefix "$prefix" 2>&1) || rc=$?
  assert_eq "install.sh: no pisa un directorio que no es de slacksec" 1 "$rc"
  assert_contains "install.sh: lo explica" "no es una instalacion de slacksec" "$out"
  assert_eq "install.sh: el directorio ajeno queda intacto" "datos de otro programa" "$(<"$prefix/importante.txt")"
  rc=0
  out=$(SLACKSEC_INSTALL_TEST=1 "$PROJECT/install.sh" --prefix "$prefix" --uninstall 2>&1) || rc=$?
  assert_eq "--uninstall: tampoco borra un directorio ajeno" "1 datos de otro programa" "$rc $(<"$prefix/importante.txt")"

  # Origen incompleto: la instalacion anterior no se toca
  prefix="$WORK/opt2/slacksec"
  SLACKSEC_INSTALL_TEST=1 "$PROJECT/install.sh" --prefix "$prefix" >/dev/null
  mkdir -p "$src"
  cp -r "$PROJECT/bin" "$PROJECT/lib" "$PROJECT/configs" "$PROJECT/completions" "$PROJECT/tools" "$PROJECT/install.sh" "$src/"
  rm "$src/configs/gnutls-config"
  rc=0
  out=$(SLACKSEC_INSTALL_TEST=1 "$src/install.sh" --prefix "$prefix" 2>&1) || rc=$?
  assert_eq "origen incompleto: no instala" 1 "$rc"
  assert_contains "origen incompleto: dice que falta" "configs/gnutls-config: el origen esta incompleto" "$out"
  cp "$PROJECT/configs/gnutls-config" "$src/configs/"
  printf 'if then\n' >>"$src/lib/tls.sh"
  rc=0
  out=$(SLACKSEC_INSTALL_TEST=1 "$src/install.sh" --prefix "$prefix" 2>&1) || rc=$?
  assert_contains "origen con error de sintaxis: no instala" "tiene errores de sintaxis: no se instala nada" "$out"
  out=$(SLACKSEC_INSTALL_TEST=1 "$prefix/install.sh" --prefix "$prefix" --check)
  assert_contains "tras los intentos fallidos, la instalacion anterior sigue intacta" "instalacion correcta" "$out"
  assert_eq "tras los intentos fallidos, sin restos" "otra-cosa slacksec" "$(cd "$WORK/opt2" && find . -mindepth 1 -maxdepth 1 -printf '%P\n' | sort | xargs)"

  out=$(SLACKSEC_INSTALL_TEST=1 "$prefix/install.sh" --prefix "$prefix" --uninstall)
  assert_contains "--uninstall: lo dice" "slacksec desinstalado de $prefix" "$out"
  assert_eq "--uninstall: borra el prefijo" 0 "$([[ -e "$prefix" ]] && echo 1 || echo 0)"
}

# usage: complete_for PALABRA... -> lo que ofrece el completado de bash
complete_for() {
  (
    # shellcheck source=SCRIPTDIR/../completions/slacksec.bash
    source "$PROJECT/completions/slacksec.bash"
    COMP_WORDS=("$@")
    COMP_CWORD=$((${#COMP_WORDS[@]} - 1))
    _slacksec
    printf '%s\n' "${COMPREPLY[*]}"
  )
}

test_completions() {
  local root="$WORK/comp" zsh_list
  local -a AUDIT_KEYS_TEST=()
  # AUDIT_KEYS de bin/slacksec (el programa no se carga en los tests)
  read -r -a AUDIT_KEYS_TEST <<<"$(sed -n '/^readonly AUDIT_KEYS=(/,/)$/p' "$SLACKSEC" | tr -d '\n' | sed 's/.*(\(.*\)).*/\1/' | xargs)"
  mkdir -p "$root/var/lib/slacksec/backups/20260101-101010" "$root/var/lib/slacksec/backups/no-es-un-id"
  assert_eq "bash: comandos" "audit kconfig diff install list-backups rollback restore browsers accept help --root" "$(complete_for slacksec '')"
  assert_eq "bash: prefijo de comando" "install" "$(complete_for slacksec in)"
  assert_eq "bash: opciones de audit" "--deep --problems --only --save" "$(complete_for slacksec audit '')"
  assert_eq "bash: audit --only ofrece las secciones" "--deep --problems ${AUDIT_KEYS_TEST[*]}" "$(complete_for slacksec audit --only '')"
  assert_eq "bash: accept" "--list --remove" "$(complete_for slacksec accept '')"
  assert_eq "bash: install ofrece opciones y todos los componentes" "--apply --force ${INSTALL_COMPONENTS[*]} ${INSTALL_OPTIONAL[*]}" "$(complete_for slacksec install '')"
  assert_eq "bash: no repite lo ya escrito" "sysctl ssh-client" "$(complete_for slacksec install --apply ssh sudoers s)"
  assert_eq "bash: restore" "--dry-run ${INSTALL_COMPONENTS[*]} ${INSTALL_OPTIONAL[*]}" "$(complete_for slacksec restore '')"
  assert_eq "bash: tras --root DIR, el comando (sin repetir --root)" "rollback restore" "$(complete_for slacksec --root "$root" r)"
  assert_eq "bash: rollback ofrece los ids de esa raiz" "--dry-run 20260101-101010" "$(complete_for slacksec --root "$root" rollback '')"
  assert_eq "bash: list-backups no ofrece nada" "" "$(complete_for slacksec list-backups '')"
  assert_eq "bash: todos los comandos del CLI estan en el completado" "" \
    "$(for c in audit kconfig diff install list-backups rollback restore browsers accept help; do grep -q "^  $c " <("$SLACKSEC" help) || echo "$c"; done)"

  zsh_list=$(sed -n 's/^  components=(\(.*\))$/\1/p' "$PROJECT/completions/_slacksec")
  assert_eq "zsh: la misma lista de componentes que el instalador" "${INSTALL_COMPONENTS[*]} ${INSTALL_OPTIONAL[*]}" "$zsh_list"
  assert_eq "zsh: las mismas secciones de audit" "${AUDIT_KEYS_TEST[*]}" \
    "$(sed -n 's/^  sections=(\(.*\))$/\1/p' "$PROJECT/completions/_slacksec")"
  assert_eq "zsh: los mismos comandos" "audit kconfig diff install list-backups rollback restore browsers accept help" \
    "$(sed -n "s/^    '\([a-z-]*\):.*/\1/p" "$PROJECT/completions/_slacksec" | xargs)"
  if command -v zsh >/dev/null 2>&1; then
    assert_eq "zsh: sintaxis valida" 0 "$(zsh -n "$PROJECT/completions/_slacksec" >/dev/null 2>&1; echo $?)"
  fi
}

test_chromium_ciphers_tool() {
  local home="$WORK/nav" tool="$PROJECT/tools/chromium-ciphers.sh" out rc=0 chrome brave
  command -v python3 >/dev/null 2>&1 || return 0
  chrome="$home/.var/app/com.google.Chrome/config/google-chrome"
  brave="$home/.config/BraveSoftware/Brave-Browser"
  mkdir -p "$chrome" "$brave" "$home/.config/chromium"
  printf '{"browser":{"x":1},"ssl":{"rev_checking":{"enabled":false}}}' >"$chrome/Local State"
  printf '{"ssl":{"cipher_suites":{"blacklist":["0x000a"]}}}' >"$brave/Local State"
  printf '{"a":1}' >"$home/.config/chromium/Local State"
  chmod 600 "$brave/Local State"
  ln -s "equipo-$$" "$home/.config/chromium/SingletonLock"

  out=$(HOME=$home "$tool" --check) || rc=$?
  assert_eq "navegadores --check: pendiente => 1" 1 "$rc"
  assert_contains "navegadores --check: detecta Chrome de Flatpak" "[FALTA] Chrome (Flatpak)" "$out"
  rc=0
  out=$(HOME=$home "$tool") || rc=$?
  assert_contains "navegadores: no toca el que esta abierto" "[ABIERTO] Chromium esta en marcha" "$out"
  assert_eq "navegadores: abierto => sale con 1 y su fichero intacto" '1 {"a":1}' "$rc $(<"$home/.config/chromium/Local State")"
  assert_eq "navegadores: escribe la lista y conserva el resto" \
    '{"browser":{"x":1},"ssl":{"rev_checking":{"enabled":false},"cipher_suites":{"blacklist":["0xc013","0xc014","0x009c","0x009d","0x002f","0x0035"]}}}' \
    "$(<"$chrome/Local State")"
  assert_contains "navegadores: conserva lo que el usuario ya tenia desactivado" '["0x000a","0xc013"' "$(<"$brave/Local State")"
  assert_eq "navegadores: conserva el modo y deja copia" "600 1" \
    "$(stat -c %a "$brave/Local State") $([[ -f "$brave/Local State.antes-de-slacksec" ]] && echo 1)"
  rm "$home/.config/chromium/SingletonLock"
  # Bloqueo huerfano (el navegador se cerro mal): fuera de Flatpak se ve que el PID no existe
  ln -s equipo-999999999 "$home/.config/chromium/SingletonLock"
  rc=0
  out=$(HOME=$home "$tool") || rc=$?
  assert_eq "navegadores: segunda vez, todo hecho" 0 "$rc"
  assert_contains "navegadores: no repite lo ya hecho" "[OK]    Brave: ya estaba hecho" "$out"
  assert_eq "navegadores --check: correcto => 0" 0 "$(HOME=$home "$tool" --check >/dev/null; echo $?)"

  HOME=$home "$tool" --undo >/dev/null
  assert_eq "navegadores --undo: vuelve a lo que el usuario tenia" '{"ssl":{"cipher_suites":{"blacklist":["0x000a"]}}}' "$(<"$brave/Local State")"
  printf 'roto\n' >"$chrome/Local State"
  rc=0
  out=$(HOME=$home "$tool" 2>&1) || rc=$?
  assert_contains "navegadores: JSON no valido => no se toca" '[ERROR] Chrome (Flatpak): "Local State" no es JSON valido' "$out"
  assert_eq "navegadores: el fichero roto queda como estaba" roto "$(<"$chrome/Local State")"
}

test_browsers_command_all_users() {
  local root="$WORK/brw" out rc=0 ana luis
  command -v python3 >/dev/null 2>&1 || return 0
  ana="$root/home/ana/.var/app/com.google.Chrome/config/google-chrome"
  luis="$root/home/luis/.config/BraveSoftware/Brave-Browser"
  mkdir -p "$root/etc" "$ana" "$luis" "$root/home/sinnavegador" "$root/home/ana/.config/chromium"
  printf '%s\n' 'root:x:0:0::/root:/bin/bash' 'ana:x:1000:100::/home/ana:/bin/bash' \
    'luis:x:1001:100::/home/luis:/bin/bash' 'sinnavegador:x:1002:100::/home/sinnavegador:/bin/bash' \
    'nobody:x:65534:65534::/nonexistent:/bin/false' >"$root/etc/passwd"
  printf '{"a":1}' >"$ana/Local State"
  printf '{"b":2}' >"$root/home/ana/.config/chromium/Local State"
  printf '{"c":3}' >"$luis/Local State"

  out=$("$SLACKSEC" --root "$root" browsers 2>&1) || rc=$?
  assert_eq "browsers: con pendientes sale con 1" 1 "$rc"
  assert_contains "browsers: detecta el de Flatpak de un usuario" "[FALTA] Chrome (Flatpak)" "$out"
  assert_contains "browsers: y el del sistema de otro" "[FALTA] Brave:" "$out"
  assert_eq "browsers: sin opcion no cambia nada" '{"a":1}' "$(<"$ana/Local State")"

  rc=0
  out=$("$SLACKSEC" --root "$root" browsers --apply 2>&1) || rc=$?
  assert_eq "browsers --apply: todos los usuarios, sale con 0" 0 "$rc"
  assert_eq "browsers --apply: tres navegadores de dos usuarios" 3 "$(grep -c '\[HECHO\]' <<<"$out")"
  assert_contains "browsers --apply: escribe la lista" '"blacklist":["0xc013"' "$(<"$luis/Local State")"
  assert_contains "browsers --apply: conserva el resto" '"c":3' "$(<"$luis/Local State")"
  assert_eq "browsers: despues, todo correcto" 0 "$("$SLACKSEC" --root "$root" browsers >/dev/null 2>&1; echo $?)"

  out=$(SLACKSEC_SYSROOT=$root browsers_audit "$PROJECT/tools/chromium-ciphers.sh")
  assert_contains "audit: navegadores corregidos => PASS con el usuario" "[PASS] luis: Brave: suites debiles desactivadas" "$out"
  "$SLACKSEC" --root "$root" browsers --undo luis >/dev/null
  assert_eq "browsers --undo USUARIO: solo ese usuario" '1 0' \
    "$(grep -c blacklist "$ana/Local State") $(grep -c blacklist "$luis/Local State" || true)"
  out=$(SLACKSEC_SYSROOT=$root browsers_audit "$PROJECT/tools/chromium-ciphers.sh")
  assert_contains "audit: navegador con suites debiles => WARN con el usuario" "[WARN] luis: Brave: acepta las suites debiles" "$out"
  assert_contains "audit: los demas siguen bien" "[PASS] ana: Chromium" "$out"

  rc=0
  out=$("$SLACKSEC" --root "$root" browsers --apply noexiste 2>&1) || rc=$?
  assert_contains "browsers: usuario desconocido" "el usuario noexiste no existe" "$out"
}

test_completion_edge_cases() {
  local root="$WORK/compu"
  mkdir -p "$root/etc"
  printf '%s\n' 'root:x:0:0::/root:/bin/bash' 'daemon:x:2:2::/sbin:/bin/false' 'ana:x:1000:100::/home/ana:/bin/bash' \
    'luis:x:1001:100::/home/luis:/bin/bash' 'nobody:x:65534:65534::/:/bin/false' >"$root/etc/passwd"
  assert_eq "bash: --root se completa a si mismo" "--root" "$(complete_for slacksec --root)"
  assert_eq "bash: browsers ofrece solo cuentas de persona de esa raiz" "--check --apply --undo ana luis" \
    "$(complete_for slacksec --root "$root" browsers '')"
  assert_eq "bash: --apply y --undo se excluyen; no repite usuarios" "luis" \
    "$(complete_for slacksec --root "$root" browsers --apply ana '')"
  assert_eq "bash: kconfig admite un solo fichero" "" "$(complete_for slacksec kconfig /etc/hosts '')"
  assert_eq "bash: funciona con set -u en el shell del usuario" "install" \
    "$(bash -uc 'source "$1"; COMP_WORDS=(slacksec in); COMP_CWORD=1; _slacksec; echo "${COMPREPLY[*]}"' _ "$PROJECT/completions/slacksec.bash" 2>&1)"
  assert_eq "zsh: tambien lleva browsers" 1 "$(grep -c "^    browsers)" "$PROJECT/completions/_slacksec")"
}

test_completion_matches_cli() {
  local root="$WORK/compcli" zsh="$PROJECT/completions/_slacksec" word rc out
  mkdir -p "$root/var/lib/slacksec/backups/20260101-101010" "$root/var/lib/slacksec/backups/20260202-202020"
  assert_eq "bash: rollback ofrece opcion e ids" "--dry-run 20260101-101010 20260202-202020" \
    "$(complete_for slacksec --root "$root" rollback '')"
  assert_eq "bash: rollback filtra por lo escrito" "20260202-202020" "$(complete_for slacksec --root "$root" rollback 202602)"
  assert_eq "bash: rollback admite un solo id (no ofrece mas)" "--dry-run" \
    "$(complete_for slacksec --root "$root" rollback 20260101-101010 '')"
  assert_eq "bash: rollback con id y --dry-run ya no ofrece nada" "" \
    "$(complete_for slacksec --root "$root" rollback --dry-run 20260101-101010 '')"
  assert_eq "bash: audit no repite --deep" "--problems --only --save" "$(complete_for slacksec audit --deep '')"
  assert_eq "bash: diff no ofrece opciones (no las admite)" "${INSTALL_COMPONENTS[*]} ${INSTALL_OPTIONAL[*]}" "$(complete_for slacksec diff '')"
  assert_eq "bash: comando desconocido no ofrece nada" "" "$(complete_for slacksec noexiste '')"

  # Todo lo que el completado ofrece como opcion, el programa lo acepta
  for word in "audit --deep" "install --apply" "install --force" "restore --dry-run" "rollback --dry-run 20000101-000000" \
    "browsers --check" "browsers --apply" "browsers --undo"; do
    # shellcheck disable=SC2086  # varias palabras a proposito: comando y opcion
    out=$("$SLACKSEC" --root "$root" $word 2>&1) || true
    assert_eq "el programa conoce la opcion que se completa: $word" 0 "$(grep -c 'opcion desconocida' <<<"$out" || true)"
  done

  # zsh no se puede ejecutar aqui: al menos, que ofrezca lo mismo que el de bash
  for word in --deep --problems --only --save --list --remove --apply --force --dry-run --undo --root; do
    assert_eq "zsh: ofrece $word" 1 "$( (grep -c -- "$word" "$zsh" || true) | awk '{ print ($1 > 0) }')"
  done
  assert_eq "zsh: cada rama de comando existe" "audit accept kconfig diff install restore browsers rollback" \
    "$(sed -n 's/^    \([a-z-]*\)\( | --restore\)\{0,1\})$/\1/p' "$zsh" | xargs)"
  assert_eq "zsh: case y esac emparejados, funcion cerrada y llamada" "1 1 1" \
    "$(grep -c '^  case ' "$zsh") $(grep -c '^  esac$' "$zsh") $(grep -c '^_slacksec "\$@"$' "$zsh")"
}

# usage: cli_commands -> cada comando que acepta bin/slacksec (alias incluidos),
# sacado del case de main()
cli_commands() {
  sed -n '/^main() {/,/^}/p' "$SLACKSEC" | sed -n 's/^    \([a-z|-][a-z |-]*\))\( .*\)\{0,1\}$/\1/p' | tr '|' '\n' | tr -d ' '
}

# usage: cli_options COMANDO -> las opciones (--algo) que acepta cmd_COMANDO
cli_options() {
  sed -n "/^cmd_$1() {/,/^}/p" "$SLACKSEC" | grep -oE '^ +--[a-z-]+\)' | tr -d ' )' || true
}

# usage: zsh_branch COMANDO -> la rama de COMANDO en el completado de zsh
zsh_branch() {
  awk -v c="$1" '
    $0 ~ "^    " c "( [|] [^)]*)?[)]$" { on = 1 }
    on { print }
    on && /^      ;;$/ { exit }' "$PROJECT/completions/_slacksec"
}

test_completion_covers_every_command_and_option() {
  local zsh="$PROJECT/completions/_slacksec" cmd opt offered missing_bash='' missing_zsh='' n
  local -a commands=()
  mapfile -t commands < <(cli_commands)
  n=${#commands[@]}
  assert_eq "cli: se leen los comandos de main()" 1 "$((n >= 13))"
  offered=" $(complete_for slacksec '') $(complete_for slacksec '-') "
  for cmd in "${commands[@]}"; do
    [[ "$offered" == *" $cmd "* ]] || missing_bash+=" $cmd"
    grep -qE -- "^    '$cmd:|compadd -- (.*[[:space:]])?$cmd( |$)" "$zsh" || missing_zsh+=" $cmd"
  done
  assert_eq "bash: completa todos los comandos y alias del CLI" "" "$missing_bash"
  assert_eq "zsh: completa todos los comandos y alias del CLI" "" "$missing_zsh"

  missing_bash='' missing_zsh=''
  for cmd in audit accept kconfig install restore rollback browsers; do
    offered=" $(complete_for slacksec "$cmd" '') "
    for opt in $(cli_options "$cmd"); do
      [[ "$offered" == *" $opt "* ]] || missing_bash+=" $cmd:$opt"
      # en lo que se ofrece (compadd, options=), no en un comentario o un test
      grep -E '^[[:space:]]*(compadd|options=)' <<<"$(zsh_branch "$cmd")" | grep -qE -- "[[ (]$opt( |\)|$)" ||
        missing_zsh+=" $cmd:$opt"
    done
  done
  assert_eq "cli: se leen las opciones de los comandos" 1 "$(($(cli_options browsers | wc -l) == 3))"
  assert_eq "bash: completa todas las opciones de cada comando" "" "$missing_bash"
  assert_eq "zsh: completa todas las opciones de cada comando" "" "$missing_zsh"
}

test_completion_accept_and_browsers() {
  local root="$WORK/compacc"
  mkdir -p "$root/etc/slacksec"
  printf '# comentario\nrc.cups activo\nWi-Fi abierta "Cafe"\n\nrc.cups-browsed\n' >"$root/etc/slacksec/aceptados"
  assert_eq "bash: accept --remove ofrece los aceptados, entrecomillados" \
    'rc.cups\ activo Wi-Fi\ abierta\ \"Cafe\" rc.cups-browsed' "$(complete_for slacksec --root "$root" accept --remove '')"
  assert_eq "bash: accept --remove filtra, con comilla abierta" 'rc.cups\ activo rc.cups-browsed' \
    "$(complete_for slacksec --root "$root" accept --remove "'rc.cu")"
  assert_eq "bash: accept --remove filtra, con espacio escapado" 'rc.cups\ activo' \
    "$(complete_for slacksec --root "$root" accept --remove 'rc.cups\ a')"
  assert_eq "bash: accept TEXTO no ofrece nada mas" "" "$(complete_for slacksec --root "$root" accept algo '')"
  assert_eq "bash: alias del comando solo con -" "--root --restore -h --help" "$(complete_for slacksec -)"
  assert_eq "bash: browsers --check excluye --apply y --undo" "" "$(complete_for slacksec --root "$root" browsers --check '')"
  assert_contains "zsh: accept --remove lee los aceptados" "etc/slacksec/aceptados" "$(zsh_branch accept)"
}
