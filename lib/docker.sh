# shellcheck shell=bash
# Auditoria de Docker en un puesto de trabajo. Solo lee ficheros: no habla con
# el daemon (docker info exigiria acceso al socket, que equivale a root).
# Depende de system_mount_opts (lib/system.sh) y de ufw_docker_* (lib/ufw.sh).

# usage: docker_detected -> 0 si hay rastro de Docker en el sistema: su
# configuracion, su script de arranque, el paquete o (en vivo) el binario
docker_detected() {
  local db
  [[ -e $(sysroot_path /etc/docker/daemon.json) || -e $(sysroot_path /etc/rc.d/rc.docker) ]] && return 0
  db=$(packages_db)
  if [[ -n "$db" ]] && compgen -G "$db/docker-[0-9]*" >/dev/null; then return 0; fi
  is_live_system && command -v dockerd >/dev/null 2>&1
}

# usage: docker_json_get FILE KEY -> valor escalar (sin comillas) o vacio
# Basta para las claves planas de daemon.json; no es un parser JSON general.
docker_json_get() {
  local match
  match=$(grep -oE "\"$2\"[[:space:]]*:[[:space:]]*(\"[^\"]*\"|true|false|[0-9]+)" "$1" | head -n1) || true
  match=${match#*:}
  match=${match#"${match%%[![:space:]]*}"}
  match=${match#\"}
  printf '%s\n' "${match%\"}"
}

# usage: docker_json_list FILE KEY -> cadenas de una lista ("clave": [...]),
# una por linea. Como docker_json_get, solo para daemon.json.
docker_json_list() {
  tr -d '\n' <"$1" | grep -oE "\"$2\"[[:space:]]*:[[:space:]]*\\[[^]]*\\]" | head -n1 |
    sed 's/^[^[]*\[//; s/\]$//' | grep -oE '"[^"]*"' | tr -d '"' || true
}

# usage: docker_audit_registries FILE -> imagenes descargadas sin TLS: quien
# este en medio puede cambiarlas, y eso es ejecutar su codigo
docker_audit_registries() {
  local file=$1 entry
  local -a remote=() plain=()
  while IFS= read -r entry; do
    [[ -n "$entry" ]] || continue
    case "$entry" in
      localhost | localhost:* | 127.* | '[::1]'* | ::1*) ;;
      *) remote+=("$entry") ;;
    esac
  done < <(docker_json_list "$file" insecure-registries)
  if ((${#remote[@]})); then
    report_warn "\"insecure-registries\" con registros remotos (${remote[*]}): sus imagenes se descargan sin TLS o sin verificar el certificado, y alguien en la red puede cambiarlas. Pon TLS en el registro y quitalos"
  fi
  while IFS= read -r entry; do
    if [[ "$entry" == http://* ]]; then plain+=("$entry"); fi
  done < <(docker_json_list "$file" registry-mirrors)
  if ((${#plain[@]})); then
    report_warn "\"registry-mirrors\" por http:// (${plain[*]}): las imagenes llegan sin cifrar; usa https://"
  fi
  if [[ "$(docker_json_get "$file" seccomp-profile)" == unconfined ]]; then
    report_fail "\"seccomp-profile\": \"unconfined\" quita el filtro de llamadas al sistema a TODOS los contenedores: borra esa clave"
  fi
}

# usage: docker_audit_daemon_json FILE
docker_audit_daemon_json() {
  local file=$1 value
  value=$(docker_json_get "$file" ip)
  if [[ "$value" == 127.0.0.1 || "$value" == ::1 ]]; then
    report_pass "\"ip\": \"$value\" (los -p publican solo en localhost; ni la LAN los alcanza)"
  else
    report_fail "\"ip\" = ${value:-0.0.0.0 (por defecto)}: los -p escuchan en todas las interfaces; ufw no los filtra y ufw-docker deja pasar 10/8, 172.16/12 y 192.168/16 (tu LAN o wifi)"
  fi

  value=$(docker_json_get "$file" icc)
  if [[ "$value" != false ]]; then
    report_warn "\"icc\" = ${value:-true (por defecto)}: los contenedores del bridge docker0 se ven entre si"
  elif ufw_docker_unreadable "$(sysroot_path /etc/ufw/after.rules)"; then
    report_skip "sin root no se lee /etc/ufw/after.rules: no se sabe si \"icc\": false tiene efecto (el bloque de ufw-docker puede aceptar antes docker0 -> docker0)"
  elif ufw_docker_accepts_docker0; then
    report_info "\"icc\": false no tiene efecto en docker0: el bloque de ufw-docker lo acepta antes en DOCKER-USER (aceptado: Compose usa redes propias; ver PLAN.md, D2)"
  else
    report_pass "\"icc\": false (sin trafico libre en el bridge por defecto)"
  fi

  value=$(docker_json_get "$file" userland-proxy)
  if [[ "$value" == false ]]; then
    report_warn "\"userland-proxy\": false activa route_localnet en docker0 (alcance a 127.0.0.1 desde la LAN en versiones antiguas)"
  fi

  value=$(docker_json_get "$file" max-size)
  if [[ -n "$value" ]]; then
    report_pass "logs de contenedores rotados (max-size $value)"
  else
    report_warn "sin log-opts max-size: los logs json-file crecen sin limite"
  fi

  value=$(docker_json_get "$file" userns-remap)
  if [[ -n "$value" ]]; then
    report_pass "\"userns-remap\": \"$value\" (root del contenedor != root del host)"
  else
    report_info "sin userns-remap: root en un contenedor es root en el host si escapa"
  fi
  docker_audit_registries "$file"
}

# usage: docker_audit_group -> los miembros de "docker" equivalen a root
docker_audit_group() {
  local group members
  group=$(sysroot_path /etc/group)
  [[ -r "$group" ]] || return 0
  members=$(awk -F: '$1 == "docker" { print $4 }' "$group")
  if [[ -n "$members" ]]; then
    report_warn "grupo docker: ${members//,/, } (equivale a root sin contrasena: solo quien lo necesite)"
  else
    report_pass "grupo docker vacio"
  fi
}

# usage: docker_audit_ufw_docker CONFIGS DAEMON_JSON -> sin el bloque de
# ufw-docker, Docker salta ufw (sus reglas DNAT/FORWARD van antes que las de ufw)
docker_audit_ufw_docker() {
  local configs=$1 daemon_json=$2 rules block ipv6=''
  [[ -r $(sysroot_path /etc/ufw/ufw.conf) ]] || return 0
  if [[ -r "$daemon_json" ]]; then ipv6=$(docker_json_get "$daemon_json" ipv6); fi
  for rules in /etc/ufw/after.rules /etc/ufw/after6.rules; do
    if ufw_docker_unreadable "$(sysroot_path "$rules")"; then
      report_skip "sin root no se lee $rules (bloque de ufw-docker): ejecuta como root"
      continue
    fi
    block=$(ufw_docker_block "$(sysroot_path "$rules")")
    if [[ -z "$block" ]]; then
      if [[ "$rules" == */after.rules || "$ipv6" == true ]]; then
        report_fail "$rules sin el bloque de ufw-docker: los puertos publicados saltan ufw (slacksec install --apply ufw-docker && ufw reload)"
      else
        report_info "$rules sin el bloque de ufw-docker (hace falta si Docker usa IPv6: slacksec install --apply ufw-docker)"
      fi
    elif [[ "$block" == "$(cat -- "$(ufw_docker_block_src "$rules" "$configs")")" ]]; then
      report_pass "$rules con el bloque de ufw-docker (identico al de ufw-docker install)"
    else
      report_warn "$rules: el bloque de ufw-docker difiere del de serie (--docker-subnets o editado a mano): revisalo con slacksec diff ufw-docker"
    fi
  done
}

# usage: docker_audit_storage -> /var/lib/docker puede llenar la raiz
docker_audit_storage() {
  has_runtime || return 0
  if [[ -n $(system_mount_opts /var/lib/docker) ]]; then
    report_pass "/var/lib/docker en su propio sistema de ficheros"
  else
    report_info "/var/lib/docker comparte particion con /: imagenes y logs pueden llenar la raiz"
  fi
}

# usage: docker_audit CONFIGS_DIR
docker_audit() {
  local configs=$1 daemon_json
  section "Docker"
  if ! docker_detected; then
    report_info "Docker no detectado"
    return 0
  fi
  daemon_json=$(sysroot_path /etc/docker/daemon.json)
  if [[ -r "$daemon_json" ]]; then
    docker_audit_daemon_json "$daemon_json"
  else
    report_fail "sin /etc/docker/daemon.json: los -p publican en 0.0.0.0 y ufw-docker deja pasar a la LAN (slacksec install --apply docker)"
  fi
  docker_audit_group
  docker_audit_exposure "$daemon_json"
  docker_audit_ufw_docker "$configs" "$daemon_json"
  docker_audit_storage
}

# usage: docker_json_tcp DAEMON_JSON -> 0 si sus "hosts" tienen una direccion
# TCP: tcp://... o HOST:PUERTO sin esquema (dockerd lo toma como TCP)
docker_json_tcp() {
  awk 'NF && !/^(unix|fd|npipe):\/\// { found = 1 } END { exit !found }' <<<"$(docker_json_list "$1" hosts)"
}

# usage: docker_flags_tcp FICHERO -> 0 si una linea sin comentar da al daemon
# una direccion TCP: tcp://... o -H/--host HOST:PUERTO sin esquema
docker_flags_tcp() {
  awk '!/^[[:space:]]*#/ && (/tcp:\/\// || /(-H|--host)[=[:space:]]+[^"[:space:]\/]*:[0-9]+/) { found = 1 }
    END { exit !found }' "$1"
}

# usage: docker_flags_tls FICHERO -> 0 si una linea sin comentar pasa
# --tlsverify (o --tlsverify=true); --tlsverify=false no cuenta
docker_flags_tls() {
  awk '!/^[[:space:]]*#/ && /--tlsverify(=(1|t|T|true|TRUE|True))?([^=[:alnum:]_-]|$)/ { found = 1 }
    END { exit !found }' "$1"
}

# usage: docker_audit_exposure DAEMON_JSON -> quien puede hablar con el daemon
# es root en el equipo: ni por TCP ni con el socket abierto a todos
docker_audit_exposure() {
  local daemon_json=$1 file sock mode tcp='' tls=''
  if [[ -r "$daemon_json" ]]; then
    if docker_json_tcp "$daemon_json"; then tcp=${daemon_json#"$SLACKSEC_SYSROOT"}; fi
    if [[ "$(docker_json_get "$daemon_json" tlsverify)" == true ]]; then tls=1; fi
  fi
  for file in "$(sysroot_path /etc/default/docker)" "$(sysroot_path /etc/rc.d/rc.docker)"; do
    [[ -r "$file" ]] || continue
    if docker_flags_tcp "$file"; then tcp=${file#"$SLACKSEC_SYSROOT"}; fi
    if docker_flags_tls "$file"; then tls=1; fi
  done
  if [[ -z "$tcp" ]]; then
    report_pass "el daemon de Docker no escucha por TCP"
  elif [[ -n "$tls" ]]; then
    report_warn "el daemon de Docker escucha por TCP con TLS ($tcp): quien tenga un certificado de cliente es root en el equipo"
  else
    report_fail "el daemon de Docker escucha por TCP SIN TLS ($tcp): cualquiera que llegue al puerto es root en el equipo; usa DOCKER_HOST=ssh://"
  fi

  for sock in /var/run/docker.sock /run/docker.sock; do
    sock=$(sysroot_path "$sock")
    [[ -e "$sock" ]] || continue
    mode=$(stat -c %a "$sock")
    if ((8#$mode & 8#007)); then
      report_fail "el socket de Docker (modo $mode) es accesible por cualquier usuario: chmod 660"
    else
      report_pass "socket de Docker modo $mode (root y grupo docker)"
    fi
    break
  done

  if [[ -r "$daemon_json" && $(docker_json_get "$daemon_json" no-new-privileges) == true ]]; then
    report_pass "\"no-new-privileges\": true (los binarios SUID no elevan dentro de los contenedores)"
  else
    report_info "sin \"no-new-privileges\": true en daemon.json: un proceso del contenedor puede ganar privilegios con binarios SUID (activarlo rompe sudo/su dentro de los contenedores)"
  fi
}
