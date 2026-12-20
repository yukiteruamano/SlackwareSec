# shellcheck shell=bash
# Auditoria de la configuracion del kernel (.config / /proc/config.gz) contra
# los fragmentos del proyecto y contra lo que asumen los sysctl.
#
# SLACKSEC_KCONFIG: fichero a usar en vez de autodetectar el del kernel en marcha.

SLACKSEC_KCONFIG="${SLACKSEC_KCONFIG:-}"
declare -gA KCONFIG=()
KCONFIG_SOURCE=''

# Clave sysctl -> opcion del kernel que la crea -> que significa que falte:
#   protect = la proteccion no existe (malo)
#   feature = la funcion entera no esta compilada (mejor que el sysctl)
#   default = la clave existe igual; la opcion solo fija su valor de arranque
readonly KCONFIG_SYSCTL_DEPS=(
  "kernel.yama.ptrace_scope SECURITY_YAMA protect"
  "net.core.bpf_jit_harden BPF_JIT feature"
  "kernel.unprivileged_bpf_disabled BPF_SYSCALL feature"
  "kernel.kexec_load_disabled KEXEC_CORE feature"
  "kernel.io_uring_disabled IO_URING feature"
  "dev.tty.legacy_tiocsti LEGACY_TIOCSTI default"
  "vm.unprivileged_userfaultfd USERFAULTFD feature"
  "kernel.sysrq MAGIC_SYSRQ feature"
  "net.bridge.bridge-nf-call-iptables BRIDGE_NETFILTER protect"
)

# Nombre en CONFIG_LSM -> opcion que lo compila
readonly KCONFIG_LSM_OPTS=(
  lockdown:SECURITY_LOCKDOWN_LSM yama:SECURITY_YAMA loadpin:SECURITY_LOADPIN
  safesetid:SECURITY_SAFESETID integrity:INTEGRITY landlock:SECURITY_LANDLOCK
  bpf:BPF_LSM apparmor:SECURITY_APPARMOR selinux:SECURITY_SELINUX
  smack:SECURITY_SMACK tomoyo:SECURITY_TOMOYO ipe:SECURITY_IPE
)

# Una recomendacion "OPT=valor" tambien se cumple (o no aplica) si otra opcion
# tiene cierto valor: "OPT OTRA=valor motivo".
readonly KCONFIG_EQUIVALENTS=(
  "LEGACY_VSYSCALL_NONE X86_VSYSCALL_EMULATION=n sin emulacion de vsyscall (mas estricto que NONE)"
  "LEGACY_VSYSCALL_XONLY X86_VSYSCALL_EMULATION=n sin emulacion de vsyscall (mas estricto que NONE)"
  "DEBUG_FS_ALLOW_NONE DEBUG_FS=n debugfs no compilado"
  "DEBUG_FS_ALLOW_ALL DEBUG_FS=n debugfs no compilado"
  "INTEL_IOMMU_DEFAULT_ON INTEL_IOMMU=n sin IOMMU de Intel (CPU AMD): AMD_IOMMU se activa sola"
  "X86_KERNEL_IBT CPU_SUP_INTEL=n kernel solo para AMD: IBT es la parte de Intel CET"
)

# usage: kconfig_entries FILE -> "CONFIG_X=valor" (los "is not set" como =n)
kconfig_entries() {
  local reader=cat
  [[ "$1" == *.gz ]] && reader="gzip -dc"
  $reader -- "$1" | awk '
    /^CONFIG_[A-Za-z0-9_]+=/ { print; next }
    /^# CONFIG_[A-Za-z0-9_]+ is not set$/ { print $2 "=n" }'
}

# usage: kconfig_find -> ruta de la config del kernel en marcha (o, con --root,
# la de <root>/boot) o vacio
kconfig_find() {
  local candidate krel proc_config=''
  krel=$(kernel_release)
  has_runtime && proc_config="$SLACKSEC_PROC/config.gz"
  for candidate in "$SLACKSEC_KCONFIG" "$proc_config" \
    "${krel:+$(sysroot_path "/boot/config-$krel")}" "$(sysroot_path /boot/config)"; do
    if [[ -n "$candidate" && -r "$candidate" ]]; then
      printf '%s\n' "$candidate"
      return 0
    fi
  done
}

# usage: kconfig_load [FILE] -> carga KCONFIG; 1 si no hay config disponible
kconfig_load() {
  local file=${1:-} key value
  [[ -n "$file" ]] || file=$(kconfig_find)
  [[ -n "$file" && -r "$file" ]] || return 1
  KCONFIG=()
  while IFS='=' read -r key value; do
    KCONFIG[$key]=$value
  done < <(kconfig_entries "$file")
  KCONFIG_SOURCE=$file
}

kconfig_loaded() {
  ((${#KCONFIG[@]}))
}

# usage: kconfig_get OPT -> valor (sin el prefijo CONFIG_), "n" si no esta
kconfig_get() {
  printf '%s\n' "${KCONFIG[CONFIG_$1]:-n}"
}

# usage: kconfig_has OPT -> 0 si la opcion aparece en la config (aunque sea =n)
kconfig_has() {
  [[ -n "${KCONFIG[CONFIG_$1]+x}" ]]
}

# usage: kconfig_is OPT VALOR -> 0 solo si hay config cargada y coincide
kconfig_is() {
  kconfig_loaded && [[ $(kconfig_get "$1") == "$2" ]]
}

# usage: kconfig_equivalent OPT -> motivo si otra opcion la cumple o la anula
kconfig_equivalent() {
  local entry opt cond reason
  for entry in "${KCONFIG_EQUIVALENTS[@]}"; do
    read -r opt cond reason <<<"$entry"
    if [[ "$opt" == "$1" ]] && kconfig_is "${cond%%=*}" "${cond#*=}"; then
      printf 'CONFIG_%s: %s\n' "$cond" "$reason"
      return 0
    fi
  done
  return 1
}

# usage: kconfig_lsm_set VALOR -> nombres de CONFIG_LSM ordenados (el orden no
# cambia nada entre LSM no exclusivos: todos deben permitir la operacion)
kconfig_lsm_set() {
  local list=${1//\"/}
  tr ',' '\n' <<<"$list" | sort | paste -sd, -
}

# usage: kconfig_audit_fragment FILE exact|enabled ETIQUETA
#   exact   = el valor debe coincidir (recomendacion: WARN)
#   enabled = basta con =y o =m (requisito: FAIL)
kconfig_audit_fragment() {
  local fragment=$1 mode=$2 label=$3 key opt want have reason ok=0
  while IFS='=' read -r key want; do
    opt=${key#CONFIG_}
    have=$(kconfig_get "$opt")
    if [[ "$mode" == enabled ]]; then
      if [[ "$have" != n ]]; then ok=$((ok + 1)); else report_fail "$key no esta activado ($label)"; fi
    elif [[ "$have" == "$want" ]] ||
      { [[ "$opt" == LSM ]] && [[ $(kconfig_lsm_set "$have") == $(kconfig_lsm_set "$want") ]]; }; then
      ok=$((ok + 1))
    elif reason=$(kconfig_equivalent "$opt"); then
      report_info "$key no aplica: $reason"
    elif [[ "$want" != n ]] && ! kconfig_has "$opt"; then
      report_info "$key no aparece en esta config (sus dependencias no estan activas)"
    else
      report_warn "$key = $have (recomendado $want)"
    fi
  done < <(kconfig_entries "$fragment")
  if ((ok)); then report_pass "$ok opciones correctas segun ${fragment##*/}"; fi
}

# usage: kconfig_audit_lsm -> CONFIG_LSM puede nombrar LSM que no estan compilados
kconfig_audit_lsm() {
  local list entry name opt
  local -a active=() missing=()
  list=$(kconfig_get LSM)
  list=${list//\"/}
  for name in ${list//,/ }; do
    opt=''
    for entry in "${KCONFIG_LSM_OPTS[@]}"; do
      if [[ "${entry%%:*}" == "$name" ]]; then opt=${entry#*:}; fi
    done
    if [[ -n "$opt" && $(kconfig_get "$opt") == y ]]; then
      active+=("$name")
    else
      missing+=("$name")
    fi
  done
  report_info "LSM activos: ${active[*]:-ninguno}"
  if ((${#missing[@]})); then
    report_warn "CONFIG_LSM nombra LSM no compilados (no protegen): ${missing[*]}"
  fi
}

# usage: kconfig_audit_sysctl OUR_SYSCTL_CONF -> claves que el kernel no respalda
kconfig_audit_sysctl() {
  local conf=$1 dep key opt kind value kernel_value
  declare -A ours=()
  while read -r _ key value; do
    ours[$key]=$value
  done < <(sysctl_parse_conf "$conf")

  for dep in "${KCONFIG_SYSCTL_DEPS[@]}"; do
    read -r key opt kind <<<"$dep"
    [[ -n "${ours[$key]+x}" ]] || continue
    if [[ $(kconfig_get "$opt") != n ]]; then continue; fi
    case "$kind" in
      protect) report_fail "$key no tiene efecto: falta CONFIG_$opt (la proteccion no existe en este kernel)" ;;
      default) report_pass "$key ya vale lo mismo de serie (CONFIG_$opt=n); el sysctl lo mantiene" ;;
      *) report_pass "$key sobra: CONFIG_$opt no esta compilado (aun mejor)" ;;
    esac
  done

  kernel_value=$(kconfig_get DEFAULT_MMAP_MIN_ADDR)
  value=${ours[vm.mmap_min_addr]:-}
  if [[ "$kernel_value" =~ ^[0-9]+$ && "$value" =~ ^[0-9]+$ ]] && ((value < kernel_value)); then
    report_warn "vm.mmap_min_addr = $value BAJA el valor del kernel ($kernel_value)"
  fi
  kernel_value=$(kconfig_get ARCH_MMAP_RND_BITS_MAX)
  value=${ours[vm.mmap_rnd_bits]:-}
  if [[ "$kernel_value" =~ ^[0-9]+$ && "$value" =~ ^[0-9]+$ ]] && ((value > kernel_value)); then
    report_fail "vm.mmap_rnd_bits = $value supera el maximo del kernel ($kernel_value): sysctl lo rechaza"
  fi
}

# usage: kconfig_audit CONFIGS_DIR [FILE] -> auditoria completa de una config
kconfig_audit() {
  local configs=$1 file=${2:-}
  section "Configuracion del kernel"
  if ! kconfig_load "$file"; then
    report_warn "no se encuentra la config del kernel (/proc/config.gz o /boot/config-$(kernel_release)); pasala con: slacksec kconfig FICHERO"
    return 0
  fi
  report_info "fuente: $KCONFIG_SOURCE"
  kconfig_audit_fragment "$configs/kernel-docker.config" enabled "lo necesitan Docker/ufw"
  kconfig_audit_lsm
  kconfig_audit_sysctl "$configs/90-local-sysctl.conf"
  kconfig_audit_fragment "$configs/kernel-hardening.config" exact "hardening"
}
