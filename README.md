# SlackwareSec

Hardening básico y auditoría para un **puesto de trabajo Slackware con Docker**,
en bash, solo con herramientas que Slackware ya trae: `bash`, `coreutils`,
`findutils`, `grep`, `sed`, `awk`, `diffutils`, `util-linux` (`flock`), `procps`
(`sysctl`) y `openssl`. Opcionales, para validar o detallar más: `sshd`,
`gnutls-cli`, `iptables-restore`, `dockerd` y `readelf`.

Lo que se hará, por qué y en qué orden está en **[PLAN.md](PLAN.md)**.

El firewall es **ufw + [ufw-docker](https://github.com/chaifeng/ufw-docker)**.
El proyecto no trae reglas de firewall propias. Audita que ufw esté activo,
arranque con el sistema, tenga `deny routed` y no pise los sysctl.
`install ufw-docker` añade a `after.rules` y `after6.rules` el bloque de ufw-docker,
literal: es lo mismo que hace `ufw-docker install`, sin necesitar el script.

## Estructura

```
install.sh                instala, actualiza, comprueba o desinstala slacksec en /opt/slacksec
completions/              completado para bash (slacksec.bash) y zsh (_slacksec)
tools/chromium-ciphers.sh quita las suites TLS débiles de Chrome, Chromium y Brave (por usuario)
bin/slacksec              CLI: audit | kconfig | diff | install | list-backups | rollback | restore | browsers
lib/common.sh             salida, contadores, rutas inyectables (--root, tests)
lib/sysctl.sh             auditoría/aplicación de sysctl, incluido por interfaz
lib/openssl.sh            OpenSSL: drop-in, .include en el original, política efectiva
lib/tls.sh                GnuTLS, NSS (Firefox/Thunderbird) y BoringSSL: la misma política TLS
lib/kconfig.sh            config del kernel: requisitos Docker/ufw, LSM, hardening
lib/ssh.sh                sshd y cliente ssh: drop-in, Include al principio del original, valores efectivos
lib/services.sh           servicios de rc.d y puertos a la escucha con su binario, pid y usuario
lib/system.sh             parámetros de arranque, montajes, cuentas, permisos, SUID y capacidades
lib/privesc.sh            escalada local: sudoers, su, PAM, PATH de root, cuentas, homes, rc.d y cron
lib/boot.sh               CPU, estado del kernel, cifrado de disco, gestor de arranque, Secure Boot, USB
lib/secrets.sh            permisos de credenciales de desarrollo, claves SSH y claves de sshd
lib/fstab.sh              opciones de /etc/fstab para el próximo arranque
lib/logging.sh            syslog, logrotate, AIDE y volcados de memoria
lib/postfix.sh            Postfix solo local: ediciones de main.cf, master.cf y aliases, y su auditoría
lib/editconf.sh           edición sin borrar nada (comenta lo anterior): clave=valor e INI con secciones
lib/nfs.sh                cliente NFSv3: puertos fijos de statd/lockd, perfil de ufw y su auditoría
lib/avahi.sh              Avahi limitado a tu red (allow-interfaces, check-response-ttl) y su auditoría
lib/needrestart.sh        reinicios pendientes: kernel nuevo instalado y bibliotecas sustituidas (INFO)
lib/packages.sh           slackpkg (GPG, MD5, mirror), ChangeLog y paquetes de SlackBuilds
lib/ufw.sh                firewall: ufw habilitado, arranque, políticas, sysctl de ufw
lib/browsers.sh           suites TLS de Chrome, Chromium y Brave para todos los usuarios
lib/docker.sh             daemon.json, grupo docker, daemon por TCP y socket, ufw-docker, almacenamiento
lib/containers.sh         contenedores en marcha: privilegiados, socket, montajes, puertos,
                          dispositivos, namespaces del equipo y límites
lib/desktop.sh            escritorio: X11/Wayland, permisos de Flatpak, políticas de
                          navegadores y caducidad del agente SSH
lib/flatpakpol.sh         políticas de Firefox, Chromium, Chrome y Brave de Flatpak (dónde las lee cada uno)
lib/dns.sh                DNS rebinding y endurecimiento de dnsmasq (permisos, excepciones,
                          dnsmasq del sistema en todas las interfaces)
lib/dnsmasq.sh            nm-dnsmasq.conf a medida de la red: dominios propios, bogus-priv, DNSSEC
lib/dnsfixed.sh           DNS fijos de la LAN en NetworkManager, su orden y tiempos de fallo
lib/netmgr.sh             NetworkManager: permisos, perfiles Wi-Fi guardados, MAC e IPv6
lib/nmvpn.sh              VPN de NetworkManager: WireGuard y OpenVPN
lib/state.sh              avisos aceptados y comparación con la auditoría guardada
lib/backup.sh             copias de seguridad, rollback y restore
lib/install.sh            instalación: validación previa, copia y vuelta atrás si falla
configs/                  configuraciones que se instalan (y los *-original de referencia)
tests/run.sh              tests sin root (carga tests/test_*.sh)
tests/fixtures/           datos de test (copia completa antigua de openssl.cnf y la
                          configuración de Postfix que trae Slackware)
```

| Config del proyecto           | Destino                                   | Componente |
|-------------------------------|-------------------------------------------|------------|
| `90-local-sysctl.conf`        | `/etc/sysctl.d/90-local-sysctl.conf`      | `sysctl`   |
| `rc.sysctl-ifaces`            | `/etc/rc.d/rc.sysctl-ifaces` (0755)       | `sysctl`   |
| `openssl-hardening.cnf`       | `/etc/ssl/openssl.cnf.d/50-hardening.cnf` | `openssl`  |
| —  (edición)                  | `/etc/ssl/openssl.cnf`: **solo** añade al final `.include …/50-hardening.cnf` | `openssl` |
| `gnutls-config`               | `/etc/gnutls/config` (no pisa uno existente) | `gnutls` |
| `firefox-policies.json`       | `/etc/firefox/policies/policies.json`: TLS, HTTPS obligatorio, sin DNS-over-HTTPS propio (`DNSOverHTTPS` desactivado y bloqueado: usa el DNS del sistema), extensiones solo de addons.mozilla.org y una selección de arkenfox: sin telemetría ni estudios, sin tráfico anticipado, WebRTC sin la IP de la LAN, rastreo estricto, todas las funciones de IA bloqueadas (`AIControls`) y más (PLAN.md, sección 2c) (no pisa uno existente, salvo el que instaló una versión anterior de slacksec); también en la extensión `org.mozilla.firefox.systemconfig` de Firefox de Flatpak | `mozilla` |
| `mozilla-policies.json`       | `/etc/thunderbird/policies/policies.json` (no pisa uno existente) | `mozilla` |
| `chromium-policies.json`      | HTTPS obligatorio, `DnsOverHttpsMode: off` (el DNS del sistema), sin extensiones de fuera de la tienda, sin telemetría ni tráfico anticipado, sin gestor de contraseñas ni autorrelleno, sin IA (Gemini, modo IA, Lens, traducción…), errores de certificado solo saltables en `home.arpa` y `volfread.xyz`, y lo aplicable de la Microsoft Security Baseline de Edge (PLAN.md, sección 2d), en `/etc/chromium/policies/managed/`, `/etc/opt/chrome/policies/managed/` y `/etc/brave/policies/managed/` (`slacksec.json`), solo de los navegadores instalados (Chrome y Brave de Flatpak leen esas mismas de `/etc`); Chromium de Flatpak, en su extensión `org.chromium.Chromium.Extension.slacksec` | `chromium` |
| `brave-policies.json`         | Solo Brave (`/etc/brave/policies/managed/slacksec-brave.json`, también el de Flatpak): sin Tor ni VPN de Brave (resuelven fuera de tu DNS), HTTPS estricto con su ajuste propio, sin P3A, ping de estadísticas ni Web Discovery, sin Leo ni IA local, sin Web3 (Wallet, Rewards, IPFS) y sin News, Talk, alias de correo ni Wayback Machine | `chromium` |
| `modprobe-hardening.conf`     | `/etc/modprobe.d/hardening.conf`          | `modprobe` |
| `sshd-hardening.conf`         | `/etc/ssh/sshd_config.d/50-hardening.conf` (0600) | `ssh` |
| —  (edición)                  | `/etc/ssh/sshd_config`: **solo** añade `Include /etc/ssh/sshd_config.d/*.conf` antes de la primera opción | `ssh` |
| `ssh-client-hardening.conf`   | `/etc/ssh/ssh_config.d/50-hardening.conf` | `ssh-client` |
| —  (edición)                  | `/etc/ssh/ssh_config`: **solo** añade `Include /etc/ssh/ssh_config.d/*.conf` antes de la primera opción | `ssh-client` |
| `docker-daemon.json`          | `/etc/docker/daemon.json` (no pisa uno existente) | `docker` |
| `ufw-docker-after.rules`      | `/etc/ufw/after.rules`: **solo** añade al final el bloque `# BEGIN UFW AND DOCKER` | `ufw-docker` |
| `ufw-docker-after6.rules`     | `/etc/ufw/after6.rules`: ídem para IPv6 (`fd00::/8`) | `ufw-docker` |
| `sudoers-hardening`           | `/etc/sudoers.d/50-slacksec` (0440): `use_pty`, registro en `/var/log/sudo.log`, `secure_path` | `sudoers` |
| —  (edición)                  | `/etc/sudoers`: **solo** añade al final `#includedir /etc/sudoers.d` si no lo carga ya | `sudoers` |
| `audit-rules`                 | `/etc/audit/rules.d/50-slacksec.rules` (0640), sin las rutas que no existen en el equipo | `auditd` |
| `slacksec-cron`               | `/etc/cron.weekly/slacksec` (0755) | `cron` |
| `nm-dns.conf`                 | `/etc/NetworkManager/conf.d/50-slacksec-dns.conf`: NetworkManager resuelve con su dnsmasq, más los DNS de tu LAN como únicos DNS (ver abajo) | `dns` (solo si se nombra) |
| `nm-dnsmasq.conf`             | `/etc/NetworkManager/dnsmasq.d/50-slacksec.conf`: `stop-dns-rebind`, más lo que se genera a partir de tu red (ver abajo) | `dns` (solo si se nombra) |
| `postfix-local.cf`            | `/etc/postfix/main.cf`: **solo** cambia esos parámetros (lo anterior queda comentado) | `postfix` (solo si se nombra) |
| —  (edición)                  | `/etc/default/rpc`: **solo** los puertos fijos de `rpc.statd` y `lockd`; más `/etc/modprobe.d/slacksec-nfs-lockd.conf` y el perfil de ufw `slacksec-nfs-client` | `nfs` (solo si se nombra) |
| —  (edición)                  | `/etc/avahi/avahi-daemon.conf`: **solo** `allow-interfaces`, `check-response-ttl`, `publish-hinfo`, `publish-workstation` y `enable-reflector` | `avahi` (solo si se nombra) |
| —  (edición)                  | `/etc/postfix/master.cf`: comenta los servicios `inet` (`smtp`) | `postfix` (solo si se nombra) |
| —  (edición)                  | `/etc/aliases`: `root` y cada persona del equipo reciben el mismo correo | `postfix` (solo si se nombra) |
| `nm-privacy.conf`             | `/etc/NetworkManager/conf.d/50-slacksec-privacy.conf`: MAC Wi-Fi distinta en cada red, IPv6 sin la MAC y con direcciones temporales | `networkmanager` (solo si se nombra) |

`install` sin componentes instala todos menos `dns`, `networkmanager` y
`postfix`, que solo se aplican si los nombras. `dns` cambia cómo resuelve nombres todo el equipo (y
los contenedores del bridge por defecto, ver PLAN.md, sección 7).
`networkmanager` cambia la MAC Wi-Fi con la que sales a cada red, así que deja de
servir una reserva DHCP o un filtro por MAC hechos con la MAC real.

`install postfix` deja Postfix para correo **solo local**: el del sistema (cron,
slacksec, smartd) llega a `/var/spool/mail/` de root y de cada persona del equipo
(cuentas con UID ≥ 1000 y shell), y nada más.

- `main.cf`: los valores de `configs/postfix-local.cf`, con el motivo de cada
  uno: solo loopback, sin reenvío, nada sale hacia Internet
  (`default_transport = error:…`), alias solo de `/etc/aliases` (sin NIS), sin
  `VRFY` ni `biff`.
- `master.cf`: los servicios `inet` (`smtp`) comentados: el correo local entra
  por `sendmail`/`postdrop` y no hace falta escuchar en ningún puerto.
- `/etc/aliases`: `root: \root, \tu-usuario` y `tu-usuario: \tu-usuario, \root`.
  La `\` entrega en ese buzón sin volver a expandir el alias.

Ningún fichero se reescribe entero. Un parámetro activo con otro valor se comenta
(`# [slacksec] … antes:`) y el nuevo va debajo; uno que no estaba va junto a su
ejemplo comentado. Así, cuando Slackware actualice Postfix, puedes comparar el
`main.cf` nuevo con el tuyo y volver a ejecutar `install postfix`: lo que ya está
igual no cambia. Antes de escribir se valida con `postconf`, después con
`postfix check`, y se ejecuta `newaliases`. Para arrancarlo:
`chmod +x /etc/rc.d/rc.postfix && /etc/rc.d/rc.postfix start`.

`install nfs` prepara el cliente NFSv3 para que el cortafuegos solo deje pasar al
servidor. `rpc.statd` y `lockd` cogen un puerto al azar en cada arranque; el
servidor los usa para avisar de que un bloqueo se ha liberado o de que se ha
reiniciado.

- `/etc/default/rpc`: `RPC_STATD_PORT=32766`, `RPC_STATD_OUTGOING_PORT=32765`,
  `LOCKD_TCP_PORT=32768` y `LOCKD_UDP_PORT=32768` (los de su propio ejemplo), con
  la misma edición sin borrar nada que Postfix; se valida con `sh -n`.
- `/etc/modprobe.d/slacksec-nfs-lockd.conf`: los mismos puertos para `lockd` si es
  un módulo (el `sysctl` de `rc.rpc` solo existe con `lockd` ya cargado).
- `/etc/ufw/applications.d/slacksec-nfs-client`: perfil de ufw con 111, 32766 y
  32768 (tcp y udp). Ábrelo solo a tu servidor:
  `ufw allow from IP-DEL-SERVIDOR to any app slacksec-nfs-client`.

Se aplica con los NFS desmontados (`/etc/rc.d/rc.rpc restart`). Monta con
`nosuid,nodev` (y `noexec` si solo son datos); con una línea `noauto` en
`/etc/fstab` lo sigues montando a mano con `mount /mnt/punto`.

`install avahi` limita mDNS a tu red editando `/etc/avahi/avahi-daemon.conf` sin
borrar nada: `allow-interfaces=` la interfaz de la ruta por defecto (sin ella
responde también en los bridges de Docker y en cualquier interfaz nueva; la que ya
tenga el fichero se conserva), `check-response-ttl=yes` (descarta respuestas mDNS
que no vienen de la red local), `publish-hinfo=no`, `publish-workstation=no` y
`enable-reflector=no`. Se aplica con `/etc/rc.d/rc.avahidaemon restart`.

`install dns` activa el dnsmasq que trae Slackware a través de NetworkManager
(`dns=dnsmasq`; `rc.dnsmasq` tiene que quedar sin `+x`). La configuración se
genera a partir del equipo, así que vuelve a ejecutarlo si cambia tu red:

- **DNS fijos** (`[global-dns]` en `conf.d/50-slacksec-dns.conf`): si los DNS
  de `resolv.conf` están en tu LAN (IP privada a la que se llega sin VPN),
  quedan como los únicos DNS, con los `search` de `resolv.conf` y el dominio
  del hostname. NetworkManager deja de usar los que traen el DHCP o una VPN
  (DNS sin tu filtrado), y también sus dominios. Fuera de tu red no hay nombres.
  El primero es el principal: dnsmasq siempre le pregunta antes (`strict-order`)
  y pasa al siguiente cuando la aplicación repite la pregunta. Con
  `options=timeout:2,attempts:2` eso ocurre a los 2 s. Con el principal caído,
  cada nombre tarda unos 2 s; sin ningún DNS, falla en 4-8 s (por defecto
  serían 10-20 s). Los reintentos propios de dnsmasq (`fast-dns-retry`) no
  sirven para esto: repiten al mismo DNS.
  Al reinstalar se conservan los `servers=` y `searches=` del fichero, así que
  puedes editarlos. Con DNS públicos no se fija nada.
- **Dominios de tu red** (`rebind-domain-ok`): los `search` de `resolv.conf`, el
  dominio del hostname y los `dns-search` de los perfiles de NetworkManager,
  incluidas las VPN. Sus nombres resuelven a IPs privadas y `stop-dns-rebind` los
  bloquearía. Los que hayas añadido a mano se conservan. Los dominios que empuja
  un servidor de OpenVPN no se ven, ni un dominio público que tu DNS resuelve a
  IPs de la LAN: añádelos tú.
- **`bogus-priv`** solo si los DNS son públicos. Con un DNS en la LAN, las
  búsquedas inversas de la red (IP → nombre) tienen que llegarle. Con dnsmasq ya
  activo, los DNS reales se leen de `/run/NetworkManager/no-stub-resolv.conf`.
- **DNSSEC sin exigirlo** (`dnssec`, `dnssec-check-unsigned=no`): una respuesta
  firmada con firma falsa da error, pero las que llegan sin firma se aceptan, así
  que un router o DNS sin DNSSEC no deja el equipo sin nombres. Solo se activa si
  `dnsmasq --version` incluye DNSSEC y está su `trust-anchors.conf`; las anclas
  se copian dentro del fichero. Con `--root` no se activa (no se puede comprobar).
  Excepción: en un dominio firmado en Internet (con DS) dnsmasq no acepta
  respuestas sin firma, ni las de tu DNS local, así que sus nombres internos dan
  SERVFAIL. Para ese caso, añade `proxy-dnssec` al fichero y reinstala: queda
  `proxy-dnssec` en lugar de `dnssec` (valida tu DNS y dnsmasq pasa su marca AD)
  y se conserva en cada reinstalación. La auditoría lo muestra como INFO.
- Antes de escribir, `dnsmasq --test --proxy-dnssec` sobre el fichero generado
  (`--proxy-dnssec` es la opción con la que lo lanza NetworkManager).

**Los ficheros originales del sistema se conservan enteros.** `openssl.cnf` y
`sshd_config` no se sustituyen: el endurecimiento va en un drop-in y al original
solo se le añade la línea que lo carga (y que no existía). Todo lo demás —puertos,
`ListenAddress`, `Subsystem`, secciones de CA, TSA, CMP, providers— queda igual.
OpenSSL fusiona las secciones repetidas y se queda con el último valor (por eso
el `.include` va al final); sshd se queda con el primero (por eso el `Include` va
al principio). En `after.rules`/`after6.rules` solo se toca el bloque de
ufw-docker: si ya existía, se sustituye por el de serie, como hace
`ufw-docker install`. `configs/openssl-original.cnf`, `configs/sshd-original_config`
y `configs/ufw-after{,6}-original.rules` son los originales de referencia: no se
instalan, los tests comprueban que instalar encima de ellos no borra ni una línea.

## Instalación

Todo slacksec se instala en `/opt/slacksec`: programa, librerías, configs,
completados y documentación. No escribe nada en `/usr` ni en `/etc`.

```bash
./install.sh                          # como root (o: make install)
/opt/slacksec/bin/slacksec audit
/opt/slacksec/install.sh --check      # instalación intacta y solo modificable por root
/opt/slacksec/install.sh --uninstall  # la borra; no toca el sistema ni las copias
```

- La instalación es atómica: se prepara aparte, se verifica (sintaxis, SHA-256 de
  cada fichero, permisos, que arranca) y solo entonces sustituye a la anterior. Si
  algo falla, la anterior se queda como estaba.
- Actualizar es volver a ejecutar `./install.sh`: no quedan ficheros de la versión
  anterior.
- Solo instala bajo `/opt` y no pisa ni borra un directorio que no sea una
  instalación de slacksec.
- Las copias de seguridad de lo que slacksec cambie en el sistema siguen en
  `/var/lib/slacksec/backups`: son datos del equipo, no del programa, y sobreviven
  a una desinstalación.

Para escribir solo `slacksec` y completar con el tabulador (comandos y sus
alias, opciones de cada comando, componentes, secciones de `audit --only`, ids de
copias, usuarios de `browsers` y los textos aceptados en `accept --remove`). Un
test compara los comandos y opciones de `bin/slacksec` con los dos completados:

```bash
# bash: en ~/.bashrc (también en el de root)
export PATH="$PATH:/opt/slacksec/bin"
source /opt/slacksec/completions/slacksec.bash

# zsh: en ~/.zshrc, antes de compinit
path+=(/opt/slacksec/bin)
fpath=(/opt/slacksec/completions $fpath)
```

slacksec ejecuta el código de su propia carpeta. Si la lanzas como root desde una
carpeta de tu usuario (el clon del repositorio), cualquier proceso tuyo que
modifique esos ficheros acaba ejecutando código como root. Por eso, como root,
`audit` avisa y `install --apply`, `rollback` y `restore` se niegan si la carpeta
(o un directorio padre) no es de root o la puede modificar otro usuario.

## Uso

```bash
bin/slacksec audit                 # solo lectura; como root ve más (sshd -T, /proc/sys)
bin/slacksec audit --deep          # + world-writable y SUID/SGID (lento)
bin/slacksec diff sysctl openssl   # qué cambiaría, en formato diff
bin/slacksec kconfig                       # config del kernel en marcha (/proc/config.gz)
bin/slacksec kconfig configs/kernel-config # o cualquier .config antes de compilar
bin/slacksec install sysctl        # simulación (no escribe nada)
bin/slacksec install --apply sysctl openssl modprobe   # como root
bin/slacksec list-backups            # cada copia y qué cambiaría deshacerla
bin/slacksec rollback --dry-run 20261207-101500   # qué haría, sin tocar nada
bin/slacksec rollback 20261207-101500   # deshace una copia; guarda antes el estado actual
bin/slacksec restore --dry-run     # qué devolvería a su original
bin/slacksec restore openssl       # solo lo de ese componente
bin/slacksec restore               # (o --restore) todo como antes del primer install
bin/slacksec --root /mnt/slack install --apply   # sobre otra raíz (chroot, imagen)
bin/slacksec browsers              # Chrome/Chromium/Brave de cada usuario: suites TLS débiles
bin/slacksec browsers --apply      # las quita (root: todos los usuarios; navegadores cerrados)
bin/slacksec browsers --undo ana   # las devuelve, solo a ese usuario
```

Además de las configuraciones que instala, `audit` revisa (solo lectura):

- **Escalada de privilegios:** reglas de sudo sin contraseña y `sudoers` modificables,
  `su` sin limitar a `wheel`, `PATH` de root, cuentas sin contraseña, directorios
  personales y de claves abiertos, y todo lo que root ejecuta solo (`rc.d`, lo que
  llama `rc.local`, cron) que otro usuario pueda cambiar.
  También si PAM bloquea tras intentos fallidos (`pam_faillock`) y los `Defaults`
  de sudo: `use_pty`, registro (`logfile`), `secure_path`, sin `!env_reset` y sin
  un `timestamp_timeout` largo o infinito (`install sudoers`).
- **Credenciales en disco:** permisos de `.netrc`, `.git-credentials`,
  `.docker/config.json`, `.aws/credentials`, `.kube/config`…, de las claves
  privadas de `~/.ssh` y de las de sshd; y si `docker login` guarda contraseñas en
  claro. Solo mira permisos: no lee ni muestra el contenido.
- **Daemon de Docker:** que no escuche por TCP (sin TLS es root remoto), permisos
  del socket, y en `daemon.json`: `insecure-registries` remotos, `registry-mirrors`
  por `http://` y `seccomp-profile` en `unconfined`.
- **Contenedores en marcha** (como root o en el grupo `docker`): `--privileged`,
  socket de Docker montado, `--network host`, `--pid host`, `--ipc`, `--uts`,
  `--userns` o `--cgroupns host`, capacidades peligrosas, seccomp desactivado,
  `/dev/mem` o discos del equipo (`--device`), montajes de directorios del equipo y
  puertos publicados en todas las interfaces. Como INFO: cuántos van sin
  `no-new-privileges` y cuáles no tienen límite de memoria o de procesos.
- **Escritorio:** sesión X11 o Wayland; apps de Flatpak (del sistema y de cada
  usuario, con sus overrides) que ven todo el disco o todo el directorio personal o
  todos los dispositivos, con el `flatpak override` que lo quita; políticas de
  Firefox (HTTPS obligatorio, DNS del sistema, sin telemetría ni IA, extensiones
  solo de addons.mozilla.org) y de Chrome,
  Chromium y Brave, del sistema y de Flatpak (`install mozilla chromium`): Firefox
  y Chromium de Flatpak las leen de una extensión en `/var/lib/flatpak/extension`,
  y Chrome y Brave de Flatpak, de `/etc` del equipo si conservan `host-etc`;
  `ssh-agent` sin
  caducidad de claves (`-t`).
- **DNS:** protección frente a DNS rebinding (un resolver local que descarte
  respuestas externas con IPs privadas: `install dns` con NetworkManager).
  Configuración de dnsmasq (la del sistema y la de NetworkManager):
  - que solo la cambie root, igual que su `dhcp-script` (se ejecuta como root);
  - `rebind-localhost-ok`, `rebind-domain-ok=/#/` y `user=root`;
  - `log-queries`, como INFO;
  - `rc.dnsmasq` activo a la vez que el dnsmasq de NetworkManager;
  - el dnsmasq del sistema respondiendo DNS en todas las interfaces;
  - dominios de tu red bloqueados por `stop-dns-rebind` (WARN), `bogus-priv` con
    el DNS en la LAN (INFO) y si valida DNSSEC sin exigirlo;
  - con NetworkManager, si los DNS están fijos o cada conexión pone los suyos
    (INFO si hay DNS en la LAN que una VPN podría sustituir, o si están fijos
    pero sin `strict-order` o sin `options=timeout`).
- **NetworkManager:**
  - que solo root pueda cambiar su configuración (`conf.d`) y los scripts de
    `dispatcher.d`, que ejecuta como root;
  - perfiles de `system-connections` legibles por otros (guardan las claves Wi-Fi
    y VPN);
  - en los perfiles Wi-Fi guardados: WEP, redes abiertas con conexión automática
    y Wi-Fi empresarial (PEAP, TTLS, TLS) que no valida el certificado del
    servidor o acepta el de cualquier CA pública. El aviso trae el `nmcli` que lo
    corrige; de los perfiles solo se leen esos campos, nunca las claves;
  - MAC Wi-Fi real en todas las redes e IPv6 sin direcciones temporales
    (`install networkmanager`);
  - VPN: lista las de WireGuard y OpenVPN (INFO).
    - WireGuard de túnel completo: IPv6 fuera de la VPN, o DNS que se sigue
      preguntando a la red local.
    - OpenVPN: clave estática, sin `remote-cert-tls`/`verify-x509-name`, cifrados
      rotos (BF-CBC, DES), `auth` MD5, compresión (VORACLE), TLS 1.0/1.1 y claves
      privadas legibles por otros. Sin `tls-crypt`/`tls-auth`, como INFO.
      Lo que empuja el servidor (rutas, DNS) no se ve en el perfil.
- **Firewall:** con sshd activo, que ufw le abra el puerto con `limit`.
- **Correo (Postfix):** si escucha en la red, si puede enviar a Internet, si
  falta `newaliases` y si el correo de root llega a alguien (`install postfix`).
- **auditd:** instalado, arrancando con el sistema, con las reglas de slacksec
  instaladas y (como root) cargadas en el kernel (`install auditd`).
- **Paquetes:** `CHECKGPG`/`CHECKMD5` y mirror de slackpkg, clave GPG de Slackware,
  y la antigüedad de Docker, containerd y runc, que vienen de SlackBuilds y slackpkg
  no actualiza.
- **Arranque y acceso físico:** vulnerabilidades de CPU sin mitigar, lockdown del
  kernel, módulos sin firmar cargados, cifrado de disco, swap sin cifrar (solo INFO), contraseña del gestor de arranque, Secure Boot, USBGuard y bloqueo de
  pantalla. En «Permisos», `System.map`, `vmlinuz` y la config de `/boot` legibles
  por cualquiera.
- **Registro:** syslog con `authpriv`, logrotate, permisos de los logs, AIDE,
  volcados de memoria, registro de ufw y si el propio `audit` está en cron.
- **Hora:** un solo daemon de sincronización (ntp, chrony u OpenNTPD) que arranque
  con el sistema y esté en marcha, con servidores configurados y sin servir la
  hora a la red. NTS (chrony) y `constraints` (OpenNTPD) salen como INFO.
- **Montajes:** `/tmp`, `/var/tmp`, `/dev/shm`, `/home` (`nodev,nosuid`) y `/proc`
  (`hidepid`). Con `--deep`, también la lista de binarios SUID/SGID con sus
  permisos y el paquete al que pertenece cada uno (o «de ningún paquete»),
  binarios con capacidades de fichero y
  programas de `/bin`, `/sbin`, `/usr/bin` y `/usr/sbin` que no son de ningún
  paquete (instalados a mano o puestos por un intruso). Además,
  `/etc/fstab`: lo que quedará montado en el próximo arranque, incluidos NFS, CIFS
  y discos extraíbles sin `nodev,nosuid`.

La sección **Servicios y puertos a la escucha** dice qué binario tiene abierto
cada puerto (desde `/proc`, sin depender de `ss`) y, por cada `rc.*` arriesgado,
por qué conviene apagarlo (por ejemplo, `rc.avahidnsconfd` cambia tus DNS por
los que anuncie cualquiera de la red local), qué daemons tiene en marcha y dónde
escuchan. `rc.rpc` con montajes NFS en `/etc/fstab` (también los `noauto`) o con
la regla de ufw del servidor NFS, y `rc.avahidaemon` limitado con
`allow-interfaces`, quedan como INFO: es para lo que se necesitan. También avisa de un `rc.*` ya
desactivado (`chmod -x`) cuyo daemon sigue vivo, salvo que lo haya arrancado otro
programa: el `dnsmasq` de NetworkManager (`install dns`) o el de libvirt se
reconocen por su línea de órdenes y no cuentan como de `rc.dnsmasq`. También
informa (INFO, como `needrestart`) de lo que sigue con la versión vieja tras
actualizar: procesos con el binario o alguna biblioteca sustituidos en disco
(`/proc/PID/maps`) y un kernel instalado más nuevo que el que está en marcha. Como
root se ven todos los procesos; sin root, solo los tuyos.

Las secciones **NFS (cliente)** y **Avahi (mDNS)** revisan lo que fijan
`install nfs` e `install avahi`: puertos fijos de `statd`/`lockd`, el puerto que usa
`lockd` ahora, que ufw solo deje llegar al servidor NFS (WARN si el 111 está
abierto a todos), y en qué interfaces responde Avahi y qué anuncia.

```
  [WARN] rc.rpc activo: chmod -x si no lo usas
         rpcbind[812] /sbin/rpcbind -> tcp 0.0.0.0:111, tcp [::]:111, udp 0.0.0.0:111
         rpc.statd[830] /sbin/rpc.statd -> tcp 0.0.0.0:36931, udp 0.0.0.0:49471
  [INFO] puertos a la escucha: 18 (16 accesibles desde la red; revisalos):
         PROTO DIRECCION                  ALCANCE USUARIO    PROCESO
         tcp   0.0.0.0:111                red     root       rpcbind[812] /sbin/rpcbind
         udp   0.0.0.0:5353               red     avahi      avahi-daemon[900] /usr/sbin/avahi-daemon
```

La política TLS de `openssl.cnf` solo vale para lo que enlaza OpenSSL. `install
gnutls mozilla` aplica la misma (TLS ≥ 1.2, sin firmas SHA-1, claves de ≥ 112 bits)
a GnuTLS y a Firefox/Thunderbird (NSS). En las tres, TLS 1.2 queda además sin
intercambio RSA estático ni suites con HMAC-SHA1 (solo forward secrecy). Chrome, Chromium y las apps Electron
(BoringSSL) cumplen la versión mínima de serie, pero siguen ofreciendo suites
CBC-SHA1 y RSA estático: solo se quitan con el parámetro `--cipher-suite-blacklist`,
por usuario, o de forma permanente con `slacksec browsers --apply`, que recorre a
todos los usuarios y detecta solo si el navegador es del sistema o de Flatpak
(PLAN.md, sección 2b). `audit` dice, por usuario y navegador, cuáles las aceptan. `audit --deep` lista qué programas enlazan GnuTLS o NSS. Detalle en
PLAN.md, sección 2b.

El informe empieza diciendo qué se audita y con qué permisos, y termina con un
resumen: totales, la lista numerada de cada `FAIL` con su sección y cuántos `WARN`
hay en cada una. Lo que no se ha podido comprobar (sin root, o con `--root` lo que
solo existe en el sistema en marcha) sale como `[SKIP]` y se cuenta aparte: un
informe sin `FAIL` pero con omitidas es parcial.

`audit` sale con código 1 si hay algún `FAIL`. Opciones:

```bash
slacksec audit --problems             # solo WARN y FAIL, con su sección
slacksec audit --only docker containers time   # solo esas secciones (lista: slacksec help)
slacksec audit --save                 # (root) guarda el resultado para compararlo
slacksec accept 'rc.cups activo'      # acepta un aviso: sale como [ACEPTADO] y no cuenta
slacksec accept --list                # los aceptados (/etc/slacksec/aceptados)
slacksec accept --remove 'rc.cups activo'
```

- **Cambios desde la última vez.** Si hay una auditoría guardada con `--save`,
  la siguiente auditoría completa termina con «Cambios desde la auditoría
  guardada»: los `WARN`/`FAIL` y los puertos abiertos a la red que son nuevos
  (`NUEVOS: N`) y los que ya no aparecen. Con `--only` no se compara (todo lo de
  las secciones que faltan parecería corregido).
- **Avisos aceptados.** Lo que ya has decidido no corregir. Cada línea de
  `/etc/slacksec/aceptados` es un texto literal: un aviso que lo contiene sale como
  `[ACEPTADO]`, no cuenta en el resumen ni en el código de salida. Si ese fichero
  (o `/etc/slacksec`) no es de root o lo puede cambiar otro usuario, se ignora:
  bastaría para esconder problemas.

Para la auditoría semanal, `slacksec install --apply cron` instala
`/etc/cron.weekly/slacksec`, que deja el informe (`--problems`) en
`/var/log/slacksec.log` (solo root) y guarda el resultado. Si hay algún `FAIL` o
algo nuevo desde la semana anterior, deja un aviso en `/var/log/syslog` y manda
un correo a root, pero solo si hay quien lo entregue. Con Postfix o Sendmail
instalados y parados (lo normal en un puesto de trabajo) no lo intenta: el
mensaje se quedaría en su cola. `audit` lo indica, con cómo activar Postfix solo
para correo local.

## Garantías de seguridad del instalador

- Sin `--apply` no escribe nada.
- **Todo o nada.** Si `install`, `rollback` o `restore` se cortan a medias (un
  fichero que no se puede escribir, disco lleno, Ctrl-C, `kill`), lo que ya habían
  cambiado se devuelve solo a como estaba, y se dice.
- No instala la configuración de un programa que no está (Docker, Firefox,
  Thunderbird, GnuTLS, sshd, ufw): lo indica y sigue.
- **No te deja sin SSH.** El drop-in de sshd desactiva las contraseñas y el acceso de
  root. Si `rc.sshd` está activo y ningún usuario (sin contar root) tiene claves en
  `~/.ssh/authorized_keys`, `install` se niega antes de escribir nada. `--force` lo
  salta.
- Solo una operación de escritura a la vez (bloqueo con `flock`).
- Valida **todos** los componentes antes de escribir el primero: `openssl.cnf` +
  drop-in con `openssl list -providers` **y** `openssl ciphers -s` (solo este último
  aplica la política TLS: un valor erróneo rompería curl, wget y slackpkg),
  `sshd -t -f` sobre el drop-in, `dockerd --validate` para `daemon.json` e
  `iptables-restore --test` (y `ip6tables-restore` si ufw tiene `IPV6=yes`) para el
  bloque de ufw-docker: si el kernel no lo cargara, ufw no arrancaría y el equipo
  se quedaría sin firewall. Para `/etc/gnutls/config`, `gnutls-cli --list` con
  `GNUTLS_SYSTEM_PRIORITY_FAIL_ON_INVALID=1`: con una opción desconocida GnuTLS la
  ignoraría y la política quedaría a medias. Para `sudoers`, `visudo -c` sobre el
  drop-in y sobre el `/etc/sudoers` que resultaría (un sudoers roto deja sin sudo),
  y para `dns`, `dnsmasq --test`. Tras instalar `dns` o `networkmanager`,
  `NetworkManager --print-config` tiene que aceptar la configuración que queda.
  También rechaza un `openssl.cnf` que use otros nombres de sección para
  `openssl_conf`/`ssl_conf`, la copia completa que instalaban versiones anteriores
  (propone `slacksec restore openssl`) y, con `--root`, los destinos que sean
  enlaces simbólicos. Si algo falla, no se toca nada.
- Todos los ficheros se escriben de forma atómica (temporal + `mv`): un corte a
  medias no deja un fichero truncado. Las ediciones de originales conservan modo y
  propietario; si el original no existe, no se crea. Los temporales se borran al
  salir, también si la operación se interrumpe.
- `--apply` siempre crea una copia en `/var/lib/slacksec/backups/<id>/` (raíz 0700),
  anuncia su id antes de escribir y guarda cada fichero que va a cambiar (comprobado
  con `cmp`; si la copia no es idéntica, aborta). El `MANIFEST` anota también los
  ficheros y directorios que no existían, para borrarlos al deshacer.
- Después de instalar valida otra vez lo instalado (`sshd -t`, `ssh -G`, carga y
  política de OpenSSL, GnuTLS). Si falla, deshace ese componente (drop-in y línea
  añadida) y `install` sale con código 1. Si ya estaba instalado y no ha cambiado
  nada, lo dice y no deshace nada.
- Los sysctl se aplican en caliente y después se comprueba que el kernel tiene los
  valores del fichero; si alguna clave no ha quedado, se lista. También avisa si
  `rc.local` no llama a `rc.sysctl-ifaces`.
- Las instrucciones para aplicar (reiniciar sshd, Docker, ufw…) solo salen para lo
  que este `install` ha cambiado.
- Cada copia guarda el SHA-256 de sus ficheros. Antes de deshacer se comprueba que
  la copia está entera y sin modificar; si no, no se toca nada.
- Después de un `rollback` o un `restore` se valida lo que ha quedado. Si no es
  válido, se dice cómo volver atrás.
- `rollback <id>` deshace una copia (`--dry-run` lo muestra sin hacerlo) y avisa si
  copias posteriores tocaron los mismos ficheros. `restore` devuelve cada fichero tocado a su
  original (la copia `install` más antigua que lo contiene). Los dos guardan antes
  el estado actual en otra copia, así que se deshacen con `rollback <id>` y lo que
  hayas editado a mano después no se pierde.
- `rollback` y `restore` cambian ficheros: lo ya cargado (sysctl, sshd) sigue hasta
  recargar o reiniciar.
- `daemon.json` existente no se sobrescribe: se muestra el diff para fusionarlo a mano.

## Desarrollo

```bash
make check     # bash -n + shellcheck + tests
make help
tests/run.sh   # solo los tests (no necesita make)
```

## Kernel

`configs/kernel-config` es la config del kernel actual (Linux 7.3.8): sirve de
referencia y para los tests, no se instala. Los cambios propuestos están en
`configs/kernel-hardening.config`, que se aplica al recompilar con
`scripts/kconfig/merge_config.sh` (ver PLAN.md, Fase 4b). `configs/kernel-docker.config`
lista lo que Docker, ufw y ufw-docker necesitan del kernel.
