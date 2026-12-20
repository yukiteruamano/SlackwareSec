# shellcheck shell=bash
# Servicios: scripts de /etc/rc.d que conviene apagar y sockets a la escucha,
# cada uno con el proceso que lo tiene abierto (binario, pid, usuario).
# Todo sale de /proc (net/tcp*, net/udp*, <pid>/fd, comm, exe): no depende de
# ss/netstat y los tests usan un /proc falso. Solo lectura.
# Depende de postfix_installed y postfix_inet_services (lib/postfix.sh),
# nfs_in_use_reason (lib/nfs.sh), avahi_get (lib/avahi.sh) y restart_audit
# (lib/needrestart.sh).

# Servicios de rc.d que conviene tener apagados salvo que se usen, con los
# daemons (nombre en /proc/<pid>/comm, 15 caracteres como mucho) que arrancan.
# En un puesto de trabajo cups y bluetooth son normales (cups solo escucha en
# localhost). Bases de datos y servidores web: mejor en contenedores.
readonly SERVICES_RISKY=(
  "rc.inetd|inetd|arranca servicios de red bajo demanda (telnet, ftp...)"
  "rc.rpc|rpcbind rpc.statd|rpcbind escucha en el puerto 111 de todas las interfaces y solo hace falta para NFS"
  "rc.nfsd|rpc.mountd rpc.nfsd|comparte carpetas por NFS (sin cifrar; se fia de la IP del cliente)"
  "rc.samba|smbd nmbd samba|comparte carpetas e impresoras con la red"
  "rc.sendmail|sendmail|servidor de correo escuchando en el puerto 25 (para correo solo local: slacksec install postfix)"
  "rc.bind|named|servidor DNS para la red"
  "rc.httpd|httpd|servidor web en el equipo (mejor en un contenedor)"
  "rc.yp|ypserv ypbind rpc.yppasswdd|NIS: cuentas y contrasenas por la red sin cifrar"
  "rc.dnsmasq|dnsmasq|DNS y DHCP propios (con NetworkManager, su dnsmasq ya lo hace: slacksec install dns)"
  "rc.snmpd|snmpd|SNMP deja leer (y a veces cambiar) el estado del equipo por la red"
  "rc.atalk|afpd netatalk cnid_metad|comparte carpetas con Mac (AFP)"
  "rc.saslauthd|saslauthd|comprueba contrasenas para otros servicios de red"
  "rc.mysqld|mariadbd mysqld|base de datos en el equipo (mejor en un contenedor)"
  "rc.postfix|master qmgr|servidor de correo: para correo solo local, slacksec install --apply postfix"
  "rc.dovecot|dovecot|servidor IMAP/POP3"
  "rc.avahidaemon|avahi-daemon|mDNS: anuncia el equipo y sus servicios a cualquier red a la que te conectes (puerto 5353); solo hace falta para descubrir impresoras o nombres .local"
  "rc.avahidnsconfd|avahi-dnsconfd|cambia los DNS del equipo por los que anuncie cualquiera de la red local por mDNS"
  "rc.cups-browsed|cups-browsed|anade impresoras que anuncia la red (fallos con ejecucion remota en 2024)"
  "rc.proftpd|proftpd|servidor FTP"
  "rc.vsftpd|vsftpd|servidor FTP"
  "rc.rsyncd|rsync|servidor rsync"
  "rc.openldap|slapd|servidor LDAP"
  "rc.wsdd2|wsdd2|anuncia el equipo a redes Windows (WS-Discovery, LLMNR, NetBIOS) para Samba; con LLMNR otro equipo de la red puede suplantar nombres"
)

# Daemons que tambien arranca otro programa, no su script de rc.d, reconocidos
# por un texto de su linea de ordenes: "comm|texto|quien". Con rc.dnsmasq
# desactivado, el dnsmasq de NetworkManager (dns=dnsmasq, --conf-dir=
# /etc/NetworkManager/dnsmasq.d) y el de libvirt siguen en marcha, y es lo normal.
readonly SERVICES_FOREIGN=(
  "dnsmasq|/NetworkManager/|NetworkManager"
  "dnsmasq|/libvirt/|libvirt"
)

# Sincronizacion horaria: "nombre|scripts de rc.d|daemon|ficheros de config".
# ntp (el de Slackware) y OpenNTPD llaman igual a su daemon: ntpd. OpenNTPD va
# antes: un "ntpd" en rc.local con /etc/ntpd.conf instalado es el suyo (el
# /etc/ntp.conf de ntp existe siempre).
readonly SERVICES_TIME=(
  "chrony|rc.chronyd rc.chrony|chronyd|/etc/chrony.conf /etc/chrony/chrony.conf"
  "OpenNTPD|rc.openntpd|ntpd|/etc/ntpd.conf"
  "ntp|rc.ntpd|ntpd|/etc/ntp.conf"
)

# /proc/net/{tcp,udp}[6] -> "proto<TAB>direccion<TAB>puerto<TAB>uid<TAB>inode"
# Escucha: TCP en LISTEN (0A) y UDP sin conectar (07), como "ss -ltun".
# Las direcciones van en palabras de 32 bits en orden del host (little-endian
# en x86/ARM). Sin strtonum: Slackware trae gawk, pero mawk tambien vale.
# shellcheck disable=SC2016  # es un programa awk, no bash
readonly SERVICES_AWK_SOCKETS='
function hex(s,   i, n) {
  n = 0; s = tolower(s)
  for (i = 1; i <= length(s); i++) n = n * 16 + index("0123456789abcdef", substr(s, i, 1)) - 1
  return n
}
function word(w) { return substr(w, 7, 2) substr(w, 5, 2) substr(w, 3, 2) substr(w, 1, 2) }
function v4(h) { h = word(h); return hex(substr(h, 1, 2)) "." hex(substr(h, 3, 2)) "." hex(substr(h, 5, 2)) "." hex(substr(h, 7, 2)) }
function v6(h,   s, g, i, best, bl, cs, cl, out) {
  s = ""
  for (i = 0; i < 4; i++) s = s word(substr(h, i * 8 + 1, 8))
  for (i = 0; i < 8; i++) { g[i] = substr(s, i * 4 + 1, 4); sub(/^0+/, "", g[i]); if (g[i] == "") g[i] = "0" }
  best = -1; bl = 0; cs = -1; cl = 0
  for (i = 0; i < 8; i++) {
    if (g[i] != "0") { cs = -1; cl = 0; continue }
    if (cs < 0) cs = i
    cl++
    if (cl > bl) { bl = cl; best = cs }
  }
  if (bl < 2) best = -1
  out = ""
  for (i = 0; i < 8; i++) {
    if (i == best) { out = out "::"; i += bl - 1; continue }
    if (out != "" && out !~ /::$/) out = out ":"
    out = out g[i]
  }
  return "[" tolower(out) "]"
}
FNR == 1 { proto = FILENAME; sub(/.*\//, "", proto); proto = substr(proto, 1, 3); next }
proto == "tcp" && $4 != "0A" { next }
proto == "udp" && $4 != "07" { next }
{
  split($2, local, ":")
  addr = length(local[1]) == 8 ? v4(local[1]) : v6(local[1])
  print proto, addr, hex(local[2]), $8, $10
}'

# usage: services_sockets -> sockets a la escucha (formato de SERVICES_AWK_SOCKETS),
# ordenados por puerto
services_sockets() {
  local name
  local -a files=()
  for name in tcp tcp6 udp udp6; do
    if [[ -r "$SLACKSEC_PROC/net/$name" ]]; then files+=("$SLACKSEC_PROC/net/$name"); fi
  done
  ((${#files[@]})) || return 0
  awk -v OFS='\t' "$SERVICES_AWK_SOCKETS" "${files[@]}" | sort -t $'\t' -k3,3n -k1,1 -k2,2 -u
}

# usage: services_socket_owners -> "inode<TAB>pid" de cada socket abierto.
# Sin root solo se ven los descriptores de los procesos propios.
services_socket_owners() {
  local dir
  local -a fd_dirs=()
  for dir in "$SLACKSEC_PROC"/[0-9]*/fd; do
    if [[ -d "$dir" ]]; then fd_dirs+=("$dir"); fi
  done
  ((${#fd_dirs[@]})) || return 0
  { find "${fd_dirs[@]}" -mindepth 1 -maxdepth 1 -lname 'socket:\[*' -printf '%h\t%l\n' 2>/dev/null || true; } |
    sed -nE 's|^.*/([0-9]+)/fd\tsocket:\[([0-9]+)\]$|\2\t\1|p'
}

# usage: services_proc_comms -> "pid<TAB>comm" de todos los procesos
# (comm es legible por cualquier usuario)
services_proc_comms() {
  { grep -H '' "$SLACKSEC_PROC"/[0-9]*/comm 2>/dev/null || true; } |
    sed -nE 's|^.*/([0-9]+)/comm:(.*)$|\1\t\2|p'
}

# usage: services_exe PID -> binario del proceso ("" si no es visible sin root).
# Acaba en " (deleted)" si el fichero se ha sustituido (paquete actualizado).
services_exe() {
  readlink -- "$SLACKSEC_PROC/$1/exe" 2>/dev/null || true
}

# usage: services_user UID -> nombre en <root>/etc/passwd (o el numero)
services_user() {
  local name
  name=$(awk -F: -v uid="$1" '$3 == uid { print $1; exit }' "$(sysroot_path /etc/passwd)" 2>/dev/null) || true
  printf '%s\n' "${name:-$1}"
}

# usage: services_listeners -> una linea por socket y proceso:
#   "proto<TAB>direccion:puerto<TAB>alcance<TAB>usuario<TAB>pid<TAB>comm<TAB>exe"
# alcance: "local" (127.0.0.0/8, ::1) o "red". pid/comm/exe vacios si no se ve.
services_listeners() {
  local sockets proto addr port uid inode scope pid name row
  local -a pids
  local -A owners=() comm=() exe=() users=()
  sockets=$(services_sockets)
  [[ -n "$sockets" ]] || return 0
  while IFS=$'\t' read -r inode pid; do
    owners[$inode]+="${owners[$inode]:+ }$pid"
  done < <(awk -F'\t' 'NR == FNR { want[$5] = 1; next } want[$1]' <(printf '%s\n' "$sockets") <(services_socket_owners))
  while IFS=$'\t' read -r pid name; do comm[$pid]=$name; done < <(services_proc_comms)

  while IFS=$'\t' read -r proto addr port uid inode; do
    case "$addr" in 127.* | '[::1]') scope=local ;; *) scope=red ;; esac
    [[ -n "${users[$uid]:-}" ]] || users[$uid]=$(services_user "$uid")
    printf -v row '%s\t%s:%s\t%s\t%s' "$proto" "$addr" "$port" "$scope" "${users[$uid]}"
    read -ra pids <<<"${owners[$inode]:-}"
    if ((${#pids[@]} == 0)); then
      printf '%s\t\t\t\n' "$row"
      continue
    fi
    for pid in "${pids[@]}"; do
      if [[ -z "${exe[$pid]+set}" ]]; then exe[$pid]=$(services_exe "$pid"); fi
      printf '%s\t%s\t%s\t%s\n' "$row" "$pid" "${comm[$pid]:-}" "${exe[$pid]}"
    done
  done <<<"$sockets"
}

# usage: services_describe -> lee services_listeners y agrupa los pids de un
# mismo socket y binario: "tcp  0.0.0.0:111  red  root  rpcbind[812] /sbin/rpcbind"
services_describe() {
  local unknown='? (proceso no visible: ejecuta como root)'
  if is_root; then unknown='? (socket del kernel: nfsd, lockd, wireguard...)'; fi
  awk -F'\t' -v unknown="$unknown" '
    BEGIN { fmt = "%-5s %-26s %-7s %-10s %s\n"; printf fmt, "PROTO", "DIRECCION", "ALCANCE", "USUARIO", "PROCESO" }
    {
      key = $1 FS $2 FS $3 FS $4 FS $6 FS $7
      if (!(key in pids)) { order[++n] = key; pids[key] = $5 } else pids[key] = pids[key] "," $5
    }
    END {
      for (i = 1; i <= n; i++) {
        split(order[i], f, FS)
        who = f[5] == "" && pids[order[i]] == "" ? unknown : f[5] "[" pids[order[i]] "]" (f[6] == "" ? "" : " " f[6])
        printf fmt, f[1], f[2], f[3], f[4], who
      }
    }'
}

# usage: services_pids_of "COMM..." COMMS -> lineas de COMMS ("pid<TAB>comm",
# de services_proc_comms) de los procesos con esos nombres
services_pids_of() {
  local names=" $1 " pid comm
  [[ -n "$2" ]] || return 0
  while IFS=$'\t' read -r pid comm; do
    if [[ "$names" == *" $comm "* ]]; then printf '%s\t%s\n' "$pid" "$comm"; fi
  done <<<"$2"
}

# usage: services_risky_exempt SCRIPT -> 0 si ese servicio esta configurado de
# forma que no expone nada (Postfix solo local: sin servicios inet)
services_risky_exempt() {
  [[ "$1" == rc.postfix ]] && postfix_installed && [[ -z "$(postfix_inet_services)" ]]
}

# usage: services_report_active SCRIPT MOTIVO -> WARN por tenerlo activo, o
# INFO si se usa para lo que esta configurado: rc.rpc con montajes NFS en
# /etc/fstab o la regla de ufw del servidor NFS, rc.avahidaemon limitado a
# tu red (allow-interfaces)
services_report_active() {
  local why ifaces
  case "$1" in
    rc.rpc)
      why=$(nfs_in_use_reason)
      if [[ -n "$why" ]]; then
        report_info "$1 activo: $why. Que ufw no deje llegar al puerto 111 desde el resto de la red (slacksec audit --only nfs)"
        return 0
      fi
      ;;
    rc.avahidaemon)
      ifaces=$(avahi_get server allow-interfaces)
      if [[ -n "$ifaces" ]]; then
        report_info "$1 activo, limitado a $ifaces (allow-interfaces): mDNS no llega a las demas interfaces (slacksec audit --only avahi)"
        return 0
      fi
      ;;
  esac
  report_warn "$1 activo ($2): chmod -x /etc/rc.d/$1 si no lo usas"
}

# usage: services_foreign_owner PID COMM -> programa que arranco ese daemon en
# lugar de su script de rc.d (SERVICES_FOREIGN); vacio si no es de otro o si
# su linea de ordenes no se puede leer
services_foreign_owner() {
  local file="$SLACKSEC_PROC/$1/cmdline" cmdline entry comm text owner
  [[ -r "$file" ]] || return 0
  cmdline=$(tr '\0' ' ' <"$file")
  for entry in "${SERVICES_FOREIGN[@]}"; do
    IFS='|' read -r comm text owner <<<"$entry"
    if [[ "$2" == "$comm" && "$cmdline" == *"$text"* ]]; then
      printf '%s\n' "$owner"
      return 0
    fi
  done
}

# usage: services_own_pids RUNNING -> las lineas "pid<TAB>comm" de RUNNING que
# no arranca otro programa (las que si son de su script de rc.d)
services_own_pids() {
  local pid comm
  [[ -n "$1" ]] || return 0
  while IFS=$'\t' read -r pid comm; do
    if [[ -z "$(services_foreign_owner "$pid" "$comm")" ]]; then printf '%s\t%s\n' "$pid" "$comm"; fi
  done <<<"$1"
}

# usage: services_rc_starts SCRIPT -> 0 si arranca con el sistema: ejecutable, o
# rc.rpc, que rc.inet2 arranca sin +x si /etc/fstab tiene NFS (nfs_rpc_starts)
services_rc_starts() {
  if [[ "$1" == rc.rpc ]]; then
    nfs_rpc_starts
  else
    [[ -x "$(sysroot_path "/etc/rc.d/$1")" ]]
  fi
}

# usage: services_audit_rc LISTENERS -> scripts de rc.d arriesgados: si estan
# activos, que daemons tienen en marcha y donde escuchan; si estan apagados
# pero el daemon sigue vivo, avisa (chmod -x no lo para), salvo que lo haya
# arrancado otro programa (el dnsmasq de NetworkManager)
services_audit_rc() {
  local listeners=$1 entry svc daemons reason pid comm exe ports owner running own comms=''
  if has_runtime; then comms=$(services_proc_comms); fi
  for entry in "${SERVICES_RISKY[@]}"; do
    svc=${entry%%|*} daemons=${entry#*|}
    reason=${daemons#*|} daemons=${daemons%%|*}
    running='' own=''
    if has_runtime; then
      running=$(services_pids_of "$daemons" "$comms")
      own=$(services_own_pids "$running")
    fi
    if services_risky_exempt "$svc"; then
      continue
    elif services_rc_starts "$svc"; then
      services_report_active "$svc" "$reason"
    elif [[ -n "$own" ]]; then
      running=$own
      report_warn "$svc desactivado pero su daemon sigue en marcha: /etc/rc.d/$svc stop (o reinicia)"
    else
      continue
    fi
    has_runtime || continue
    if [[ -z "$running" ]]; then
      report_detail 'no esta en marcha ahora (%s); arrancara en el proximo inicio' "$daemons"
      continue
    fi
    while IFS=$'\t' read -r pid comm; do
      exe=$(services_exe "$pid")
      owner=$(services_foreign_owner "$pid" "$comm")
      ports=$(awk -F'\t' -v p="$pid" '$5 == p { printf "%s%s %s", sep, $1, $2; sep = ", " }' <<<"$listeners")
      report_detail '%s[%s]%s%s -> %s' "$comm" "$pid" "${exe:+ $exe}" "${owner:+ (lo arranca $owner, no $svc)}" \
        "${ports:-sin puertos a la escucha}"
    done <<<"$running"
  done
}

# usage: services_record_ports LISTENERS -> anota cada puerto abierto a la red
# en REPORT_FINDINGS (para comparar con la auditoria guardada)
services_record_ports() {
  local proto addr scope comm
  while IFS=$'\t' read -r proto addr scope _ _ comm _; do
    [[ "$scope" == red ]] || continue
    REPORT_FINDINGS+=("PUERTO"$'\t'"-"$'\t'"$proto $addr ${comm:-?}")
  done <<<"$1"
}

# usage: services_audit_ports LISTENERS -> tabla de puertos con su proceso
services_audit_ports() {
  local listeners=$1 total exposed deleted
  if [[ -z "$listeners" ]]; then
    report_pass "ningun puerto a la escucha"
    return 0
  fi
  services_record_ports "$listeners"
  total=$(cut -f1,2 <<<"$listeners" | sort -u | wc -l)
  exposed=$(awk -F'\t' '$3 == "red" { print $1, $2 }' <<<"$listeners" | sort -u | wc -l)
  report_info "puertos a la escucha: $total ($exposed accesibles desde la red; revisalos):"
  services_describe <<<"$listeners" | indent_lines
  exposed=$(awk -F'\t' '$3 == "red" && $6 != "" { print $6 }' <<<"$listeners" | sort -u | paste -sd' ' -)
  if [[ -n "$exposed" ]]; then
    report_info "programas alcanzables desde la red (cada uno es superficie de ataque; cierra o limita con ufw los que no uses): $exposed"
  fi
  if ! is_root && awk -F'\t' '$5 == "" { found = 1 } END { exit !found }' <<<"$listeners"; then
    report_skip "sin root no se ve el proceso de los sockets de otros usuarios: ejecuta como root"
  fi
  deleted=$(awk -F'\t' '$7 ~ / \(deleted\)$/ { print $6 "[" $5 "] " $7 }' <<<"$listeners" | sort -u)
  if [[ -n "$deleted" ]]; then
    report_info "procesos que usan un binario ya sustituido en disco (actualizado): siguen con la version vieja hasta que los reinicies"
    indent_lines <<<"$deleted"
  fi
}

# usage: services_time_conf "FICHERO..." -> el primero que existe (con SYSROOT)
services_time_conf() {
  local conf
  for conf in $1; do
    conf=$(sysroot_path "$conf")
    if [[ -e "$conf" ]]; then
      printf '%s\n' "$conf"
      return 0
    fi
  done
}

# usage: services_time_boot "SCRIPT..." DAEMON CONF -> desde donde arranca con el
# sistema ("rc.ntpd", "rc.local") o vacio. rc.local solo cuenta si lanza el
# daemon y su config esta instalada (ntp y OpenNTPD comparten el nombre ntpd).
services_time_boot() {
  local daemon=$2 conf=$3 rc rclocal
  for rc in $1; do
    if [[ -x "$(sysroot_path "/etc/rc.d/$rc")" ]]; then
      printf '%s\n' "$rc"
      return 0
    fi
  done
  rclocal=$(sysroot_path /etc/rc.d/rc.local)
  if [[ -n "$conf" && -x "$rclocal" ]] && grep -qE "^[^#]*\\<$daemon\\>" "$rclocal"; then
    printf 'rc.local\n'
  fi
}

# usage: services_conf_has FICHERO PROGRAMA_AWK -> 0 si alguna linea (sin
# comentarios) cumple la condicion
services_conf_has() {
  awk "{ sub(/#.*/, \"\") } $2 { found = 1 } END { exit !found }" "$1"
}

# usage: services_time_check NOMBRE CONF -> la config tiene servidores y no
# sirve la hora (ni acepta ordenes) a otros equipos
# shellcheck disable=SC2016  # las condiciones son de awk, no de bash
services_time_check() {
  local name=$1 conf=$2 shown
  [[ -n "$conf" ]] || return 0
  shown=${conf#"$SLACKSEC_SYSROOT"}
  if [[ ! -r "$conf" ]]; then
    report_skip "sin root no se lee $shown"
    return 0
  fi
  if ! services_conf_has "$conf" '$1 ~ /^(server|servers|pool|peer)$/ && $2 !~ /^127\.127\./'; then
    report_warn "$shown no tiene servidores de hora (server/pool, sin contar el reloj local 127.127.x.x): $name no sincroniza con nada"
  fi
  case "$name" in
    ntp)
      # cada "restrict default" (y "restrict -6 default") debe llevar nomodify y noquery
      if ! awk '{ sub(/#.*/, "") }
        $1 == "restrict" && ($2 == "default" || ($2 ~ /^-[46]$/ && $3 == "default")) { n++; if (!/nomodify/ || !/noquery/) bad = 1 }
        END { exit !(n && !bad) }' "$conf"; then
        report_warn "$shown sin 'restrict default ... nomodify noquery': ntpd escucha en el puerto 123 de todas las interfaces aunque solo sea cliente y responde a consultas de control. Usa 'restrict default limited kod nomodify notrap nopeer noquery' (y lo mismo con 'restrict -6 default')"
      fi
      ;;
    chrony)
      if services_conf_has "$conf" '$1 == "allow" || $1 == "cmdallow"'; then
        report_warn "$shown tiene 'allow' o 'cmdallow': chronyd sirve la hora (u ordenes) a otros equipos. Quitalo si este equipo solo es cliente"
      fi
      if ! services_conf_has "$conf" '($1 == "server" || $1 == "pool") && /[[:space:]]nts([[:space:]]|$)/'; then
        report_info "chrony sin NTS: la hora llega sin autenticar y alguien en tu red puede moverte el reloj (un certificado caducado volveria a parecer valido). Opcional: 'server time.cloudflare.com iburst nts'"
      fi
      ;;
    OpenNTPD)
      if services_conf_has "$conf" '$1 == "listen" && $2 == "on" && $3 !~ /^(127\.0\.0\.1|::1|localhost)$/'; then
        report_warn "$shown tiene 'listen on' fuera de localhost: OpenNTPD sirve la hora a otros equipos. Quitalo si este equipo solo es cliente"
      fi
      if ! services_conf_has "$conf" '$1 == "constraint" || $1 == "constraints"'; then
        report_info "OpenNTPD sin 'constraints': la hora NTP llega sin autenticar y alguien en tu red puede moverte el reloj. Opcional: 'constraints from \"www.google.com\"' (contrasta con la hora de servidores HTTPS)"
      fi
      ;;
  esac
}

# Donde deja el syslog de serie de Slackware los mensajes de los daemons: lo de
# warn para arriba (los errores de arranque) en syslog; info y notice en messages
readonly SERVICES_DAEMON_LOGS=(/var/log/syslog /var/log/messages)

# usage: services_daemon_log DAEMON -> sus 3 ultimas lineas en los logs, por
# fecha. Retorna 2 si los logs existen pero no se pueden leer (sin root).
services_daemon_log() {
  local file denied=0
  local -a files=()
  for file in "${SERVICES_DAEMON_LOGS[@]}"; do
    file=$(sysroot_path "$file")
    if [[ -r "$file" ]]; then
      files+=("$file")
    elif [[ -e "$file" ]]; then
      denied=1
    fi
  done
  if ((${#files[@]} == 0)); then return $((denied ? 2 : 0)); fi
  { grep -hE "(^|[[:space:]])$1(\\[[0-9]+\\])?:" "${files[@]}" || true; } |
    LC_ALL=C sort -s -k1,1M -k2,2n -k3,3 | tail -n 3
}

# usage: services_time_runtime NOMBRE DAEMON ARRANQUE COMMS -> si el daemon esta
# en marcha y sus ultimos mensajes (ahi dice si sincroniza o por que se paro)
services_time_runtime() {
  local name=$1 daemon=$2 boot=$3 lines hint rc=0
  lines=$(services_daemon_log "$daemon") || rc=$?
  if [[ -n "$(services_pids_of "$daemon" "$4")" ]]; then
    if [[ -n "$lines" ]]; then
      report_info "ultimos mensajes de $daemon en el log:"
      indent_lines <<<"$lines"
    fi
  else
    hint="/etc/rc.d/$boot start"
    [[ "$boot" != rc.local ]] || hint="revisa como lo lanza rc.local"
    report_warn "$daemon ($name) no esta en marcha ahora: $hint"
    if [[ -n "$lines" ]]; then
      report_detail 'sus ultimas lineas en el log (los errores van a /var/log/syslog, no a messages):'
      indent_lines <<<"$lines"
    elif ((rc == 0)); then
      report_detail 'no hay ninguna linea de %s en /var/log/syslog ni en /var/log/messages: no ha arrancado desde que se activo' "$daemon"
    fi
  fi
  if ((rc == 2)); then
    report_skip "sin root no se leen /var/log/syslog ni /var/log/messages: ejecuta como root para ver los mensajes de $daemon"
  fi
}

# usage: services_audit_time -> un unico daemon de hora (ntp, chrony u OpenNTPD)
# que arranca con el sistema, esta en marcha, tiene servidores y no sirve la
# hora a la red. Con el reloj desfasado fallan los certificados y los TOTP.
services_audit_time() {
  local entry name scripts daemon confs conf boot running comms=''
  local -a enabled=()
  local -A claimed=()
  section "Sincronizacion horaria"
  if has_runtime; then comms=$(services_proc_comms); fi
  for entry in "${SERVICES_TIME[@]}"; do
    IFS='|' read -r name scripts daemon confs <<<"$entry"
    conf=$(services_time_conf "$confs")
    boot=$(services_time_boot "$scripts" "$daemon" "$conf")
    [[ -n "$boot" ]] || continue
    # un "ntpd" en rc.local es de OpenNTPD o de ntp, no de los dos
    if [[ "$boot" == rc.local ]]; then
      [[ -z "${claimed[$daemon]:-}" ]] || continue
      claimed[$daemon]=1
    fi
    enabled+=("$name")
    report_pass "la hora se sincroniza con $name (arranca desde $boot)"
    if has_runtime; then services_time_runtime "$name" "$daemon" "$boot" "$comms"; fi
    services_time_check "$name" "$conf"
  done

  if ((${#enabled[@]} > 1)); then
    report_warn "varios daemons de hora arrancan con el sistema (${enabled[*]}): se pisan el reloj; deja solo uno"
  elif ((${#enabled[@]} == 0)); then
    running=$(services_pids_of "chronyd ntpd" "$comms" | cut -f2 | sort -u | paste -sd' ' -)
    if [[ -n "$running" ]]; then
      report_warn "$running en marcha, pero ningun rc.* lo arranca con el sistema: tras reiniciar la hora no se sincroniza"
    else
      report_warn "sin sincronizacion horaria: con el reloj desfasado fallan los certificados TLS y los codigos TOTP, y los logs no cuadran. Activa ntp (viene con Slackware: un 'pool' en /etc/ntp.conf y chmod +x /etc/rc.d/rc.ntpd), chrony u OpenNTPD"
    fi
  fi
}

services_audit() {
  local listeners=''
  section "Servicios y puertos a la escucha"
  if has_runtime; then listeners=$(services_listeners); fi
  services_audit_rc "$listeners"
  if has_runtime; then
    services_audit_ports "$listeners"
    restart_audit
  else
    report_skip "se omite con --root: procesos y puertos a la escucha (son los del anfitrion)"
  fi
}
