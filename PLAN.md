# Plan de hardening — SlackwareSec

Fecha de revisión: 2026-12-08.

**Perfil objetivo: puesto de trabajo (workstation) de desarrollo con Docker.**
No es un servidor. Hay sesión gráfica, navegador, IDE y contenedores en uso
constante, así que se descartan los ajustes que romperían ese flujo. Esos
descartes están explicados en la [sección 5](#5-ajustes-para-un-puesto-de-trabajo-con-docker).

Sistema: Slackware **-current / 15.1** (las configs usan claves de kernel ≥ 6.6
y la sintaxis de OpenSSL 3). En Slackware 15.0 (OpenSSL 1.1.1, kernel 5.15)
sirven igual: las claves que no existen están marcadas como opcionales y
`slacksec audit` avisa de la versión de OpenSSL. Docker procede de SlackBuilds
(`rc.docker`).

Leyenda de severidad: **Alta** = deja una protección sin efecto o expone algo.
**Media** = falta una defensa razonable. **Baja** = coherencia o documentación.

---

## 1. Revisión de `configs/90-local-sysctl.conf`

La base estaba bien: kptr/dmesg restringidos, BPF sin privilegios desactivado,
`fs.protected_*`, sin redirects ni source routing. Hallazgos:

| # | Sev. | Hallazgo | Estado |
|---|------|----------|--------|
| S1 | **Alta** | `net.ipv4.conf.all.{secure,send}_redirects = 0` **no protege** las interfaces que ya existían al cargar el fichero: el kernel evalúa `all OR <iface>`. Con `ip_forward = 1` (Docker) el equipo **enviaría** redirects por las interfaces con `send_redirects = 1`. Con IPv6, `accept_ra`/`accept_redirects` son por interfaz y `all` no se propaga. `default.*` solo afecta a las interfaces creadas **después** (docker0, br-\*, veth\*: esas sí heredan 0). | ✅ `rc.sysctl-ifaces` (desde `rc.local`) e `install` propagan los valores; `audit` comprueba cada interfaz. |
| S2 | Media | El comentario explica el prefijo `-` (clave opcional) pero **ninguna clave lo usaba**. Con `sysctl -p` sin `-e`, las claves que el kernel no tiene dan error. | ✅ Puesto en las claves que dependen de versión, `CONFIG_` o módulo: `legacy_tiocsti`, `io_uring_disabled`, `oops/warn_limit`, `bpf_jit_harden`, `kexec_load_disabled`, `yama.*`, `mmap_rnd_*`, `unprivileged_userfaultfd`, `net.bridge.*`. |
| S3 | Media | Se menciona `kernel.yama.ptrace_scope` pero **no estaba**. Sin ella, cualquier proceso del usuario puede leer la memoria de otro del mismo usuario (robo de claves de ssh-agent, del navegador…). | ✅ Añadida `= 1`; efectiva desde 7.3.8 (K1). |
| S4 | Media | Faltaban `kernel.randomize_va_space = 2`, `vm.mmap_min_addr = 65536` (el valor de tu kernel: ver K15), `vm.mmap_rnd_bits = 32`/`mmap_rnd_compat_bits = 16`, `vm.unprivileged_userfaultfd = 0` y `net.ipv4.tcp_rfc1337 = 1`. | ✅ Añadidas. |
| S5 | Baja | La cabecera decía `/etc/sysctl.conf`, pero el fichero va a `/etc/sysctl.d/`. `sysctl --system` lee `/etc/sysctl.conf` **el último**, así que pisa cualquier clave repetida. | ✅ Cabecera corregida; `audit` avisa de las claves pisadas. |
| S6 | Baja | `vm.swappiness = 60` tenía el comentario "Reduce swappiness", pero 60 es el default del kernel. | ✅ Comentario corregido. |
| S7 | **Alta** (Docker) | `net.ipv4.ip_forward = 0` contradice a Docker. dockerd lo pone a 1 al arrancar, pero cualquier `sysctl --system` posterior lo devuelve a 0 y **corta la red de todos los contenedores**. | ✅ `= 1`, compensado con `DEFAULT_FORWARD_POLICY="DROP"` de ufw (ver D2). |

**No añadido a propósito**: `kernel.modules_disabled = 1` (dockerd carga
módulos al crear redes: `br_netfilter`, `xt_*`, `ip_vs`, `vxlan`),
`net.ipv4.tcp_timestamps = 0` (mejora poco y empeora PAWS),
`kernel.panic_on_oops = 1` (un oops de un driver gráfico tumbaría el equipo)
y `kernel.core_pattern = |/bin/false` (impide depurar los cuelgues propios).

## 2. Revisión de `openssl.cnf`

Era el `openssl.cnf` de ejemplo de OpenSSL 3 casi sin tocar
(`configs/openssl-original.cnf`). Los cambios van en `configs/openssl-hardening.cnf`,
un drop-in que se carga con un `.include` al final del original: el original se
conserva entero.

| # | Sev. | Hallazgo | Estado |
|---|------|----------|--------|
| O1 | Media | Sin política TLS de sistema (`ssl_conf`/`system_default`). Cada aplicación queda con sus propios mínimos. | ✅ `MinProtocol = TLSv1.2`, `CipherString = DEFAULT:!kRSA:!SHA1:@SECLEVEL=2` (TLS 1.2 solo con forward secrecy y sin HMAC-SHA1). |
| O2 | Info | Secciones CMP de demo (`[insta]`, `[pbm]`, `[signature]`…) con `secret = pass:insta`: es la contraseña pública de la CA de demo de Insta y solo se usa con `openssl cmp -section insta`. | ✅ Se conservan (el original no se recorta); `audit` lo indica como INFO. |
| O3 | Baja | `[req] default_bits = 2048`, sin `default_md`. | ✅ `3072` + `sha256`. |
| O4 | Baja | El TSA aceptaba `sha1` como digest. | ✅ Quitado. |
| O5 | Info | `countryName_default = AU`, `Internet Widgits Pty Ltd`: valores de ejemplo. | ☐ Pon los tuyos si usas `openssl req`. |
| O6 | Info | `[CA_default] default_days = 365`. Desde marzo de 2026 la CA/B Forum limita los certificados TLS públicos a 200 días. Para una CA local de desarrollo (mkcert, certificados de contenedores) 365 es aceptable. | ☐ Si emites TLS público, baja a ≤ 200. |
| O7 | Info | Solo afecta a lo que enlaza con el OpenSSL **del host**. Las imágenes Docker traen su propio OpenSSL y su propio `openssl.cnf`. | — |

## 2b. TLS fuera de OpenSSL: GnuTLS, NSS y BoringSSL

La política de `openssl.cnf` solo vale para lo que enlaza OpenSSL. Las otras
pilas de un escritorio se igualan así (TLS ≥ 1.2, sin firmas SHA-1, claves de
≥ 112 bits):

| Pila | Quién la usa | Cómo se iguala | Estado |
|------|--------------|----------------|--------|
| GnuTLS | cups, emacs, glib-networking (GIO), openconnect, dirmngr… (`audit --deep` lista los de tu sistema) | `/etc/gnutls/config`, sección `[overrides]`: se aplica a **todos** los programas y ninguno puede deshacerlo (GnuTLS ≥ 3.6.9). | ✅ `install gnutls`. Validación previa con `GNUTLS_SYSTEM_PRIORITY_FAIL_ON_INVALID=1 gnutls-cli --list`. |
| NSS | Firefox, Thunderbird | Ya exigen TLS 1.2, pero la página de error permite reactivar 1.0/1.1 (`security.tls.version.enable-deprecated`). `policies.json` con `SSLVersionMin = tls1.2` y esa preferencia bloqueada a `false`. | ✅ `install mozilla`. Compruébalo en `about:policies`. |
| BoringSSL | Chrome, Chromium, Brave, apps Electron | No lee ficheros. La versión mínima no hace falta tocarla: exige TLS ≥ 1.2 y la directiva `SSLVersionMin` desapareció tras Chrome 97. **Las suites sí difieren**: sigue ofreciendo CBC-SHA1 y RSA estático, y no hay directiva para quitarlas; solo el parámetro `--cipher-suite-blacklist` (ver abajo). | ☐ Parámetro por usuario, sin bloqueo. Mantenerlos actualizados (cada app Electron trae su copia). |

Go (Docker), Java y rustls ya exigen TLS 1.2 de serie.

Más allá de igualar, en TLS 1.2 se han quitado el intercambio de claves RSA
estático (sin forward secrecy) y las suites con HMAC-SHA1 (las CBC antiguas):
`!kRSA:!SHA1` en OpenSSL, `tls-disabled-kx = rsa` y `tls-disabled-mac = sha1` en
GnuTLS, y `DisabledCiphers` en Firefox y Thunderbird. OpenSSL queda con 18 suites
de 30.

Chrome, Chromium y Brave son la excepción: siguen aceptando
`TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA` y las demás. No tienen fichero ni directiva de
empresa para las suites; solo un parámetro de arranque con sus códigos IANA:

```
--cipher-suite-blacklist=0xc013,0xc014,0xc009,0xc00a,0x009c,0x009d,0x002f,0x0035,0x000a
```

(`0xc013`/`0xc014` ECDHE-RSA-AES-CBC-SHA, `0xc009`/`0xc00a` ECDHE-ECDSA-AES-CBC-SHA,
`0x009c`/`0x009d` RSA-AES-GCM, `0x002f`/`0x0035` RSA-AES-CBC-SHA, `0x000a` 3DES.)
Comprobado en este equipo (Chrome de Flatpak; Chromium y Brave del sistema):
ofrecen seis de esas suites (`0xc013`, `0xc014`, `0x009c`, `0x009d`, `0x002f`,
`0x0035`) y el parámetro en la línea de comandos las quita. Ni Chrome ni Chromium
leen un fichero `*-flags.conf`.

Para hacerlo permanente, el parámetro corresponde a una preferencia que Chromium
lee al arrancar de su fichero `Local State` (no de `Preferences`):
`ssl.cipher_suites.blacklist`, una lista de cadenas `"0xc013"`…. Se edita con el
navegador cerrado. Rutas: Chrome de Flatpak,
`~/.var/app/com.google.Chrome/config/google-chrome/Local State`; Chromium,
`~/.config/chromium/Local State`; Brave,
`~/.config/BraveSoftware/Brave-Browser/Local State`. **Pendiente de confirmar** en
un navegador real que el valor se aplica y se conserva al cerrar. La alternativa es
añadir el parámetro a las líneas `Exec=` de una copia del lanzador `.desktop` en
`~/.local/share/applications/`.

`slacksec browsers --apply` hace ese cambio para todos los usuarios del equipo
(como root; sin root, solo el tuyo) y detecta solo los navegadores del sistema y los
de Flatpak. Como root baja a cada usuario para escribir en su directorio. Sin
opción muestra el estado, y `--undo` quita la preferencia. Por debajo usa
`tools/chromium-ciphers.sh`, que cada usuario puede ejecutar por su cuenta. No pasa
por `install` ni por `restore` a propósito: restaurar un `Local State` antiguo
borraría el estado del navegador. `audit` lista por usuario y navegador cuáles
siguen aceptando las suites débiles; un usuario nuevo, o un perfil recién creado,
vuelve a salir como pendiente.

En los dos casos es por usuario y no se puede bloquear.

## 2c. Firefox: privacidad y seguridad (base: arkenfox)

Selección de [arkenfox](https://github.com/arkenfox/user.js) v144 (abril de 2026):
lo que mejora la seguridad o la privacidad sin romper webs. No se instala un
`user.js` por perfil: todo va en el mismo `firefox-policies.json`, que leen el
Firefox del sistema (`/etc/firefox/policies/`) y el de Flatpak (extensión
`org.mozilla.firefox.systemconfig`). Vale para todos los usuarios y ninguno lo puede
pisar. Las preferencias van en `locked` si afectan al DNS, al TLS o a datos que
salen del equipo, y en `default` si pueden molestar en alguna web (el usuario las
cambia en `about:config`). Exige Firefox 149.0.2 o ESR 153 (`AIControls`); Slackware
trae 153.9.0esr.

| Bloque | Qué se pone | Por qué |
|--------|-------------|---------|
| DNS | `DNSOverHTTPS` desactivado y bloqueado (ya estaba) | Los nombres van al DNS del sistema, el de tu red, con su filtrado. Lo que arkenfox propone para DoH (`network.trr.*`) **no se aplica** |
| Tráfico que no se ha pedido | `NetworkPrediction: false`, `CaptivePortal: false`; `network.prefetch-next`, `network.http.speculative-parallel-limit`, `*.speculativeConnect.enabled`, `network.connectivity-service.enabled` | Sin resolver ni conectar con dominios que no has visitado; sin consultas periódicas a `detectportal.firefox.com` |
| WebRTC | `media.peerconnection.ice.default_address_only` y `proxy_only_if_behind_proxy` | Las webs no ven la IP de la LAN; las videollamadas siguen funcionando |
| Telemetría y mensajes | `DisableTelemetry`, `DisableFirefoxStudies`, `UserMessaging`, `FirefoxHome` sin patrocinados, `FirefoxSuggest` apagado; informes de fallo, recomendaciones de extensiones, `browser.discovery`, `browser.uitour` | Nada sale hacia Mozilla sin pedirlo |
| Búsqueda | `SearchSuggestEnabled: false` | Lo que escribes en la barra no se envía al buscador letra a letra |
| TLS | `security.ssl.require_safe_negotiation`, `security.tls.enable_0rtt_data: false`, `dom.security.https_only_mode_send_http_background_request: false`, `browser.xul.error_pages.expert_bad_cert` | Sin renegociación insegura ni datos 0-RTT (reenviables); con HTTPS obligatorio no hay petición HTTP en paralelo |
| Rastreo | `EnableTrackingProtection` en `strict` con `BaselineExceptions` y `ConvenienceExceptions`; `network.http.referer.XOriginTrimmingPolicy: 2`; `security.csp.reporting.enabled: false` | Bloqueo estricto con las excepciones que evitan roturas; a otros dominios solo va el origen como referer |
| Seguridad general | `network.IDN_show_punycode`, `pdfjs.enableScripting: false`, `extensions.enabledScopes: 5`, `browser.safebrowsing.downloads.remote.enabled: false`, `network.auth.subresource-http-auth-allow: 1`, `geo.provider.use_geoclue: false`, clic central sin buscar el portapapeles, contraseñas sin autorrelleno ni captura sin formulario, preguntar antes de abrir tipos nuevos | Dominios que imitan a otros en punycode, PDF sin JavaScript, sin extensiones que dejen otros programas en el sistema, sin enviar a Google datos de lo que descargas |
| Sesión y contenedores | `browser.sessionstore.privacy_level: 2`; `privacy.userContext.*` | La sesión no guarda formularios ni cookies de webs HTTPS; pestañas de contenedor para separar cuentas |
| IA | `AIControls` con `Default: blocked` (bloqueado), y además `browser.ml.*`, `browser.smartwindow.enabled`, `browser.tabs.groups.smart.*`, `browser.translations.enable`, `extensions.ml.enabled`, `pdfjs.enable*AltText*` | Sin chatbot, ventanas «inteligentes», resúmenes de enlaces, grupos de pestañas sugeridos, texto alternativo generado, reconocimiento de voz, traducciones ni la API de IA para extensiones. Los modelos ya descargados se borran |

**De arkenfox no se aplica:** DoH (0700), borrar cookies al cerrar (2800),
`resistFingerprinting` (4500), el endurecimiento opcional (5000/5500: sin WASM, sin
JIT…), sin caché en disco (1000) ni páginas en blanco al arrancar (0100). Tampoco
lo que la política `Preferences` no admite (`security.cert_pinning.*`,
`security.pki.crlite_mode`, `permissions.manager.defaultsUrl`, `devtools.*`), que
de todos modos ya viene activo de serie, ni lo que Firefox ya ha retirado
(`network.predictor.*`, `network.gio.supported-protocols`).

Una instalación anterior de slacksec (`firefox-policies-v1.json` o `-v2.json`) se
sustituye sola. `audit` avisa si al `policies.json` le falta `NetworkPrediction`,
`DisableTelemetry`, `DisableFirefoxStudies` o `AIControls` bloqueado.

## 2d. Chrome, Chromium y Brave: privacidad y seguridad

Base: la Microsoft Security Baseline de Edge (107 y 139, listas de HardeningKitty)
donde aplica a Chromium, comprobada contra las plantillas de políticas de Chrome 159
(solo las que existen en Linux) y las definiciones de brave-core. Todas son
obligatorias: el usuario no las cambia. `configs/chromium-policies.json` va a los
tres navegadores (`slacksec.json`; Chromium de Flatpak, en su extensión) y
`configs/brave-policies.json` solo a `/etc/brave/policies/managed/slacksec-brave.json`
(Brave de Flatpak la lee igual con `host-etc`), para que Chrome y Chromium no
muestren políticas desconocidas.

| Bloque | Qué se pone |
|--------|-------------|
| DNS y tráfico | `DnsOverHttpsMode: off` (ya estaba), `NetworkPredictionOptions: 2`, `WebRtcIPHandling: default_public_interface_only` (las webs no ven la IP de la LAN), `AlternateErrorPagesEnabled`, `SpellCheckServiceEnabled` y `SearchSuggestEnabled` a `false` (lo que escribes en la barra no va al buscador letra a letra; las sugerencias del historial y los marcadores siguen). Brave: `TorDisabled` y `BraveVPNDisabled` (resuelven fuera de tu DNS) |
| Telemetría | `MetricsReportingEnabled`, `UrlKeyedAnonymizedDataCollectionEnabled`, encuestas y comentarios, registros de WebRTC para Google, promociones, lista de la compra, Labs y Privacy Sandbox (temas, anuncios sugeridos y medición), todo a `false`. Brave: `BraveP3AEnabled`, `BraveStatsPingEnabled`, `BraveWebDiscoveryEnabled` a `false` |
| HTTPS | `HttpsOnlyMode` (ya estaba), `SSLErrorOverrideAllowed: false` salvo en `[*.]home.arpa` y `[*.]volfread.xyz` (`SSLErrorOverrideAllowedForOrigins`). Brave: `DefaultBraveHttpsUpgradeSetting: 2` (su ajuste propio, estricto) |
| Seguridad (baseline de Edge) | `SitePerProcess`, `SharedArrayBufferUnrestrictedAccessAllowed: false`, `SafeBrowsingProtectionLevel: 1` (estándar, sin poder quitarlo), `ExtensionUnpublishedAvailability: 1` (fuera las extensiones retiradas de la tienda), `BackgroundModeEnabled: false`, `PaymentMethodQueryEnabled: false` |
| Aceleración gráfica | `HardwareAccelerationModeEnabled: true` (el usuario no puede quitar «Usar aceleración gráfica») y `Disable3DAPIs: false` (WebGL siempre disponible). Composición, rasterización en GPU con varios hilos, decodificación de vídeo por VA-API y WebGPU no tienen política: las activa el navegador según su lista de GPU bloqueadas, y con la AMD Renoir y Mesa ya salen todas aceleradas en Chrome y Brave (`chrome://gpu`) |
| Contraseñas y autorrelleno | `PasswordManagerEnabled: false`, `AutofillSettings` con `"all"` en `*` (direcciones, tarjetas, documentos, viajes, compras) y, para versiones anteriores a 154, `AutofillAddressEnabled` y `AutofillCreditCardEnabled` a `false`; sin importar contraseñas ni formularios de otro navegador. Se usa un gestor de contraseñas aparte |
| IA | `AIModeSettings`, `SearchContentSharingSettings`, `LensOverlaySettings`, las tres de Gemini y `GenAILocalFoundationalModelSettings` a 1; `HelpMeWriteSettings`, `TabCompareSettings`, `CreateThemesSettings`, `DevToolsGenAiSettings`, `AutofillGenAiSettings` a 2; `BuiltInAIAPIsEnabled`, `TranslateEnabled` (en Chrome traduce en servidores de Google), `LiveTranslateEnabled` y `LiveCaptionEnabled` a `false`. Brave: `BraveAIChatEnabled` (Leo) y `BraveLocalAIEnabled` a `false` |
| Extras de Brave | `BraveRewardsDisabled`, `BraveWalletDisabled`, `BraveNewsDisabled` y `BraveTalkDisabled`; `IPFSEnabled`, `EmailAliasesEnabled` y `BraveWaybackMachineEnabled` a `false` (Wayback consulta archive.org con la URL de cada error 404) |
| Web3 | Cartera (`BraveWalletDisabled`), Rewards (BAT) e IPFS desactivados. Los dominios Web3 (`.eth`, `.sol`, Unstoppable Domains) no tienen política: Brave los deja en «preguntar» y no resuelve nada sin aceptarlo en la página de aviso; se fijan por usuario en `brave://settings/web3` |

**De la baseline de Edge no se aplica:** `DownloadRestrictions` y
`DisableSafeBrowsingProceedAnyway` (falsos positivos sin salida),
`NativeMessagingUserLevelHosts` (lo usa Endpoint Verification de Google y otras
extensiones con programa auxiliar por usuario), `ExtensionInstallBlocklist: *`
(obliga a mantener una lista de permitidas), `AuthSchemes: ntlm,negotiate` (es para
dominios de Windows; rompe la autenticación Basic sobre HTTPS de routers y NAS),
`BasicAuthOverHttpEnabled: false` (también afecta a la autenticación de un proxy
HTTP: con FoxyProxy y un proxy con usuario y contraseña, Chrome da
`ERR_PROXY_AUTH_UNSUPPORTED`).
No aplican a Chromium en Linux: modo IE, SmartScreen, `Typosquatting`,
`EnhanceImages`, `ApplicationBoundEncryption`, `DynamicCodeSettings` y
`BrowserLegacyExtensionPoints`. Ya no existen: 3DES, `SSLVersionMin`, WebSQL, U2F,
`InsecurePrivateNetworkRequestsAllowed` y `DisplayCapturePermissionsPolicyEnabled`
(`EnableUnsafeSwiftShader` está obsoleta).

`audit` avisa si a las políticas de un navegador les falta `HttpsOnlyMode`,
`DnsOverHttpsMode`, `NetworkPredictionOptions`, `MetricsReportingEnabled` o
`GenAILocalFoundationalModelSettings`, y en Brave además `BraveAIChatEnabled` o
`BraveP3AEnabled`. Compruébalo en `chrome://policy` (`brave://policy`): no debe
haber errores.

## 3. Configuraciones que faltaban (añadidas)

| Fichero | Qué cubre |
|---------|-----------|
| `configs/docker-daemon.json` | Puertos publicados solo en `127.0.0.1`, `icc` desactivado en docker0, rotación de logs (detalle en D1). |
| `configs/modprobe-hardening.conf` | Bloquea con `install … /bin/false` protocolos que se autocargan desde `socket()` sin privilegios (sctp, rds, tipc, CAN…), disciplinas de TTY, clasificadores de `tc` con LPE, sistemas de ficheros raros y FireWire. Ajustada a tu kernel (K11); no toca ningún módulo que use Docker. |
| `configs/kernel-hardening.config` | Fragmento de hardening para recompilar el kernel (sección 4). No se instala. |
| `configs/kernel-docker.config` | Opciones que necesitan Docker, ufw y ufw-docker; `slacksec kconfig` exige que estén activadas. No se instala. |
| `configs/sshd-hardening.conf` | Drop-in para el caso de que entres por SSH a este equipo (si no, lo mejor es apagar `rc.sshd`). Algoritmos como listas de quitar (`-…`): válido en cualquier OpenSSH. |
| `configs/rc.sysctl-ifaces` | Corrige S1 en cada arranque. |
| `configs/gnutls-config` | `/etc/gnutls/config`: la política de OpenSSL para todo lo que enlaza GnuTLS (TLS ≥ 1.2, sin firmas SHA-1/MD5, perfil mínimo `medium` = 112 bits). Sección 2b. |
| `configs/mozilla-policies.json` | `/etc/{firefox,thunderbird}/policies/policies.json`: TLS ≥ 1.2 bloqueado en Firefox y Thunderbird (NSS). Sección 2b. |

## 4. Revisión de `configs/kernel-config` (Linux 7.3.8-volfread)

Es tu config actual y **no se modifica**. `bin/slacksec kconfig <fichero>` la
compara con `configs/kernel-hardening.config` (recomendaciones) y con
`configs/kernel-docker.config` (requisitos). Sin fichero, usa la del kernel en
marcha (`/proc/config.gz`).

**Resultado con tu última 7.3.8 (con UBSAN y shadow stack): 0 FAIL, 2 WARN**
(`UBSAN_BOOL` y `UBSAN_ENUM`, K16). Las 57 opciones de Docker, ufw y ufw-docker
están presentes. Nota: `configs/kernel-config` del repo sigue siendo la versión
anterior; sustitúyela con `zcat /proc/config.gz > configs/kernel-config` al
arrancar el kernel nuevo.

### Estado de los hallazgos de la revisión anterior (7.3.7)

| # | Hallazgo en 7.3.7 | Estado en 7.3.8 |
|---|-------------------|-----------------|
| K1 | Sin `SECURITY_YAMA`: `ptrace_scope` no tenía efecto | ✅ Yama compilado; `kernel.yama.ptrace_scope = 1` ya protege. |
| K2 | `CONFIG_LSM` nombraba 5 LSM no compilados | ✅ `"landlock,lockdown,yama"`, los tres compilados. |
| K3 | Sin firma de módulos | ✅ Firma SHA-512 **forzada** (`MODULE_SIG_FORCE`, más estricto que lo propuesto, ver K14). |
| K4 | IOMMU no forzada | ✅ `IOMMU_DEFAULT_DMA_STRICT`; la CPU es AMD y `AMD_IOMMU` se activa sola. |
| K5 | Sin lockdown | ✅ Compilado e inactivo (`FORCE_NONE`); se activa con `lockdown=integrity`. |
| K6 | Faltaban defensas de bajo coste | ✅ Casi todas. Queda `SCHED_STACK_END_CHECK` (K12). `X86_KERNEL_IBT` no aplica: IBT es de Intel y el kernel es solo AMD. |
| K7 | Defensas que exigían parámetros de arranque | ✅ Todas de serie salvo `page_alloc.shuffle=1`, que no tiene opción de Kconfig. |
| K8 | Superficie innecesaria | ✅ Sin `LEGACY_TIOCSTI`, `LEGACY_PTYS`, `PROC_KCORE`, kexec, `KPROBES` ni `DEVPORT`. `X86_VSYSCALL_EMULATION=n`: ni siquiera hay página vsyscall, más estricto que `vsyscall=none`. |
| K11 | Lista de módulos desajustada | ✅ Casi todo lo bloqueado ya no está compilado (mejor que bloquearlo): solo quedan `cls_fw` y `cls_u32` como módulo. |

Además has ido más allá del fragmento: `INIT_ON_FREE_DEFAULT_ON`,
`EFI_DISABLE_PCI_DMA`, `MAGIC_SYSRQ_DEFAULT_ENABLE=0x0` y sin USB4, Thunderbolt
ni FireWire (desaparece el riesgo de DMA por esos puertos).

### Hallazgos nuevos en 7.3.8

| # | Sev. | Hallazgo | Estado |
|---|------|----------|--------|
| K12 | Media | **Regresión:** `X86_USER_SHADOW_STACK` estaba activado en 7.3.7 y se perdió en la primera 7.3.8. Es la protección de la pila de retorno de los procesos de usuario (CET), que AMD soporta desde Zen 3. | ✅ Reactivado. Solo protege a los procesos cuyos binarios y glibc están compilados con CET: compruébalo con `grep x86_Thread_features /proc/<pid>/status` (debe aparecer `shstk`). |
| K13 | Baja | `SCHED_STACK_END_CHECK` sin activar (detecta desbordes de pila del kernel; coste mínimo). | ✅ Activado. |
| K16 | Media | **UBSAN** activado con `TRAP` y `BOUNDS` (más `BOUNDS_STRICT`, que elige Kconfig con GCC), y `SHIFT`/`DIV_ZERO` desactivados: correcto. Pero `UBSAN_BOOL` y `UBSAN_ENUM` quedaron **activados**: se encienden solos al activar UBSAN. No protegen contra ataques y, con `TRAP`, un bool o enum fuera de rango en un driver (bug benigno) mata el proceso o cuelga el equipo. | ☐ Desactívalos (`# CONFIG_UBSAN_BOOL is not set`, ídem `ENUM`). El fragmento lo exige. |
| K17 | Info | `RANDSTRUCT_NONE`: la disposición de las estructuras del kernel no se aleatoriza. En un kernel compilado por ti tendría valor (la semilla no es pública), pero cuesta rendimiento (`FULL`), obliga a compilar los módulos externos con la misma semilla y, con GCC, requiere plugins. | Opcional; no lo incluyo en el fragmento. |
| K14 | Info | `MODULE_SIG_FORCE=y`: solo cargan módulos firmados con **la clave de esta compilación**. Los módulos externos (VirtualBox, ZFS, nvidia; amdgpu va dentro del árbol, no le afecta) hay que firmarlos con `scripts/sign-file` cada vez que se recompilan. La clave de firma se genera en `/tmp` al compilar y se pierde al reiniciar: cada kernel tiene la suya y no se usan módulos externos, así que no se guarda ni se audita (sin la clave nadie puede firmar módulos para ese kernel). | ✅ Decisión tomada, coherente con el perfil. |
| K15 | Info | `DEFAULT_MMAP_MIN_ADDR` vuelve a 65536 y `MAGIC_SYSRQ_DEFAULT_ENABLE` es ahora 0x0. | ✅ `vm.mmap_min_addr` vuelve a 65536. `kernel.sysrq = 176` ahora **amplía** el valor de serie (permite S-U-B de REISUB a propósito; R, E e I siguen apagadas, el REISUB completo es 244); ponlo a 0 si prefieres el del kernel. |

**Falsos positivos corregidos en `slacksec kconfig`.** El orden de `CONFIG_LSM`
ya no cuenta. Las opciones que no aparecen en la config por dependencias se
marcan INFO. Hay equivalencias: sin emulación de vsyscall cumple
`LEGACY_VSYSCALL_NONE`, y sin `INTEL_IOMMU`/`CPU_SUP_INTEL` no aplican
`INTEL_IOMMU_DEFAULT_ON` ni `X86_KERNEL_IBT`.

**Opcional, sin incluir en el fragmento:**
- `X86_IOPL_IOPERM=n`: ningún escritorio moderno lo necesita.
- `X86_MSR=n`: rompe herramientas como ryzenadj o turbostat.
- `IA32_EMULATION_DEFAULT_DISABLED=y`: rompe Steam y Wine de 32 bits salvo con `ia32_emulation=1`.
- `AMD_MEM_ENCRYPT` + `mem_encrypt=on`: cifrado de memoria SME. Depende de la BIOS y de la placa; pruébalo con el kernel de respaldo a mano.

## 5. Ajustes para un puesto de trabajo con Docker

### D1 — `daemon.json`: los puertos publicados saltan el firewall (**Alta**)
Con `docker run -p 8080:80`, Docker escucha en `0.0.0.0` y mete reglas DNAT en
`PREROUTING`. Ese tráfico va por `FORWARD`, **no por `INPUT`**, así que las
reglas normales de ufw no lo filtran. ufw-docker lo filtra, pero deja pasar las
redes privadas (D2): cualquier equipo de la wifi o de la LAN llega a la base de
datos o al panel de desarrollo del contenedor.

`configs/docker-daemon.json`:

| Clave | Valor | Por qué |
|-------|-------|---------|
| `ip` | `127.0.0.1` | `-p 8080:80` publica solo en localhost. Para exponer algo a propósito: `-p 0.0.0.0:8080:80`. |
| `icc` | `false` | Los contenedores del bridge por defecto (`docker0`) no se hablan entre sí. **No afecta a Compose**, que usa redes propias (`br-*`) donde los servicios sí se ven. |
| `userland-proxy` | `true` | Es el valor por defecto. Ponerlo a `false` activa `route_localnet` en docker0. |
| `log-opts` | `10m` × 3 | Los logs `json-file` no llenan el disco. |

Lo que **no** se activa, porque rompería el flujo de desarrollo:
`no-new-privileges` (rompe los devcontainers y las imágenes que usan
escalada de privilegios dentro del contenedor) y `userns-remap` (cambia los
UID de los bind mounts: los ficheros del proyecto aparecen como de otro
usuario). Docker rootless evitaría esos problemas, pero está **descartado** en este
proyecto: en Slackware no hay paquete, exige montarlo a mano sin systemd y pierde
los límites de recursos.

Si ya tienes `/etc/docker/daemon.json` (`data-root`, mirrors, `insecure-registries`),
`install` **no lo sobrescribe**: muestra el diff para que lo fusiones a mano.

### D2 — Firewall: ufw + ufw-docker (**Alta**)
El firewall es **ufw** (SlackBuilds) con
[**ufw-docker**](https://github.com/chaifeng/ufw-docker). El proyecto no trae
reglas propias (las de nftables se eliminaron): audita ufw e instala el bloque de
ufw-docker tal cual lo escribe `ufw-docker install`.

- **Sin ufw-docker, Docker salta ufw.** Las reglas DNAT/FORWARD de Docker se
  evalúan antes que las cadenas de ufw: un `ufw deny 8080` no protege un
  `-p 8080:80`. `slacksec install ufw-docker` (o `ufw-docker install`) añade al
  final de `/etc/ufw/after.rules` el bloque `# BEGIN UFW AND DOCKER … # END UFW
  AND DOCKER`, que filtra en la cadena `DOCKER-USER`, y el equivalente IPv6
  (`fd00::/8`) a `after6.rules`. El resto del fichero no se toca. Los bloques
  están en `configs/ufw-docker-after{,6}.rules`, idénticos a los del script, así
  que `ufw-docker check` no ve diferencias. No hace falta instalar el script:
  `ufw route allow proto tcp from any to any port 80` abre el puerto 80 **del
  contenedor** (no el del host). `audit` comprueba que el bloque está y es el de
  serie (FAIL en `after6.rules` solo si Docker tiene IPv6).
- **ufw-docker deja pasar a las redes privadas por defecto.** Su bloque tiene
  `-j RETURN -s 10.0.0.0/8`, `172.16.0.0/12` y `192.168.0.0/16` antes de los
  drops. En casa o en la oficina, tu LAN y tu wifi **son** esas redes: llegan
  a cualquier puerto publicado sin `ufw-docker allow`. Por eso
  `"ip": "127.0.0.1"` (D1) sigue siendo necesario.
- **ufw-docker anula `"icc": false` en `docker0`.** Su regla
  `-A DOCKER-USER -i docker0 -o docker0 -j ACCEPT` se evalúa antes que las cadenas
  de Docker, donde está el DROP de `icc`. **Decisión: se acepta** y el bloque se
  deja idéntico al de ufw-docker (`ufw-docker check` sin diferencias), porque `icc`
  solo afecta al bridge por defecto y Compose usa redes propias. `audit` lo indica
  como INFO. Para que `icc` vuelva a aplicar habría que quitar esa línea del bloque.
- **`DEFAULT_FORWARD_POLICY="DROP"`** en `/etc/default/ufw` (`ufw default deny
  routed`). Con `ip_forward = 1` es lo que impide que el equipo enrute entre
  LAN, wifi y VPN. Docker y ufw-docker aceptan su propio tráfico antes de llegar
  a esa política.
- **ufw aplica su propio sysctl.** `IPT_SYSCTL=/etc/ufw/sysctl.conf` se carga al
  arrancar ufw, **después** de `/etc/sysctl.d`. El de serie fija
  `net/ipv4/tcp_syncookies=0` y `log_martians=0`, que desactivan dos ajustes de
  `90-local-sysctl.conf`. El `rp_filter=2` del paquete de SBo sí coincide.
  `audit` lista cada clave pisada.
- **Arranque en Slackware:** `rc.inet2` solo ejecuta `rc.firewall`; el README de
  SBo indica `ln -s /etc/rc.d/rc.ufw /etc/rc.d/rc.firewall` y
  `chmod 755 /etc/rc.d/rc.ufw`. `audit` lo comprueba.

### D3 — Grupo `docker` = root
Estar en el grupo `docker` equivale a ser root sin contraseña: basta
`docker run -v /:/host`. `audit` avisa de quién está en el grupo.
Medidas: limitar el grupo a tu usuario, bloquear la pantalla siempre y no dejar
reglas de sudo sin contraseña. `audit` revisa las tres cosas, y además los
contenedores en marcha (privilegiados, con el socket de Docker montado o con
directorios del equipo), que son la otra forma de regalar root.

### D4 — Ajustes de "workstation" que cambian respecto a un servidor

| Ajuste | Servidor | Aquí | Motivo |
|--------|----------|------|--------|
| `net.ipv4.ip_forward` | 0 | **1** | Docker (S7). |
| `net.bridge.bridge-nf-call-ip{,6}tables` | — | **1** (opcional) | Docker filtra entre contenedores del mismo bridge; solo existe con `br_netfilter` cargado. |
| `kernel.sysrq` | 0 | **176** | Sync, remount ro y reboot ante un cuelgue gráfico; sin kill ni volcados de memoria. |
| `user.max_user_namespaces` | 0 | **10000** | Sandbox de Chrome/Firefox/Electron y flatpak. |
| `fs.inotify.max_user_instances` / `max_user_watches` | 256 / 245512 | **1024 / 524288** | Todos los contenedores rootful cuentan contra el UID 0; IDE y `watch` de node/webpack. |
| `vm.max_map_count` | 65530 | **262144** | Elasticsearch/OpenSearch y SonarQube en contenedor no arrancan sin él. |
| `/tmp`, `/var/tmp` | `noexec` | **`nodev,nosuid`** | `noexec` rompe `go test`/`go run`, node-gyp, extensiones de IDE, AppImage y SlackBuilds. `/dev/shm` sí mantiene `noexec`. |
| `kernel.modules_disabled` | 1 tras el arranque | **no** | dockerd carga módulos al crear redes. |
| Servicios `rc.cups`, `rc.bluetooth` | apagar | **no se avisa** | Normales en un escritorio; cups solo escucha en localhost. |

---

## 6. Plan de acción por fases

Cada fase se puede revertir con `slacksec rollback <id>`, y todo de una vez
con `slacksec restore` (devuelve cada fichero a como estaba antes del primer
`install`; `restore --dry-run` muestra antes qué haría).

### Fase 0 — Preparación
- [ ] `./install.sh` como root (o `make install`): instala slacksec en `/opt/slacksec`,
      propiedad de root, con completado para bash y zsh (ver README).
      Como root úsalo desde ahí (`/opt/slacksec/bin/slacksec`), no desde el clon de
      tu usuario: `install --apply`, `rollback` y `restore` se niegan si la carpeta
      la puede modificar otro usuario.
- [ ] Copia de `/etc`: `tar czf /root/etc-$(date +%F).tgz /etc`.
- [ ] Línea base: `bin/slacksec audit > /root/slacksec-antes.txt` (como root).
- [ ] Anota qué usas además de Docker: libvirt/QEMU, podman, VPN, kind/k3d.
      Con libvirt o podman, `ufw default deny routed` también afecta a sus
      redes: necesitarás reglas `ufw route allow` para ellas.

### Fase 1 — Kernel y criptografía (riesgo bajo)
- [ ] `bin/slacksec diff sysctl openssl gnutls mozilla modprobe` y revisa los cambios.
- [ ] `bin/slacksec install --apply sysctl openssl gnutls mozilla modprobe`
- [ ] Reinicia Firefox y Thunderbird y mira `about:policies`. `audit --deep` lista
      los programas que enlazan GnuTLS o NSS.
- [ ] Añade a `/etc/rc.d/rc.local`:
      `[ -x /etc/rc.d/rc.sysctl-ifaces ] && /etc/rc.d/rc.sysctl-ifaces`
- [ ] Comprueba que `/etc/sysctl.conf` no repite claves (`audit` lo avisa).
- [ ] Reinicia, arranca Docker y comprueba `docker run --rm alpine ping -c1 1.1.1.1`.

### Fase 2 — Docker y firewall (hacer juntas)
- [ ] `bin/slacksec diff docker`. Si ya tenías `daemon.json`, fusiona a mano
      `ip`, `icc` y `log-opts`.
- [ ] `bin/slacksec install --apply docker` y `/etc/rc.d/rc.docker restart`.
      Los contenedores ya creados conservan su `-p` antiguo: recréalos
      (`docker compose up -d --force-recreate`).
- [ ] ufw: `ufw default deny incoming`, `ufw default allow outgoing`,
      `ufw default deny routed`; `IPV6=yes` en `/etc/default/ufw`.
- [ ] Corrige `/etc/ufw/sysctl.conf`: `net/ipv4/tcp_syncookies=1`,
      `net/ipv4/conf/all/log_martians=1` y `net/ipv4/conf/default/log_martians=1`
      (o lo que indique `audit`).
- [ ] ufw-docker: `bin/slacksec install --apply ufw-docker` y `ufw reload` (o
      `/etc/rc.d/rc.ufw restart`; el README de ufw-docker usa `systemctl`).
      Comprueba con `iptables -S DOCKER-USER`. Si las reglas no se aplican, el
      propio README de ufw-docker recomienda reiniciar.
- [ ] Contenedores que **sí** deban verse fuera de la LAN:
      `ufw route allow proto tcp from any to <ip-contenedor> port <puerto>` o
      `ufw-docker allow <contenedor> <puerto>` (puerto del **contenedor**, no el
      del host) y publicarlos con `-p 0.0.0.0:…`.
- [ ] El daemon de Docker no debe escuchar por TCP (`-H tcp://` en
      `/etc/default/docker` o `"hosts"` en `daemon.json`): `audit` lo marca como
      FAIL si es sin TLS. Para acceso remoto, `DOCKER_HOST=ssh://`.
- [ ] Arranque: `chmod 755 /etc/rc.d/rc.ufw` y
      `ln -s /etc/rc.d/rc.ufw /etc/rc.d/rc.firewall`. Después, `ufw enable`.
- [ ] Comprueba que los contenedores tienen red y que `curl localhost:<puerto>`
      responde. Desde **otro equipo** de la LAN, los puertos publicados **no**
      deben responder (`nc -zv <ip-del-puesto> <puerto>`).
- [ ] `audit` como root, seccion "Servicios y puertos a la escucha": dice que
      binario escucha en cada puerto. Apaga lo que no uses con
      `/etc/rc.d/rc.<servicio> stop` **y** `chmod -x /etc/rc.d/rc.<servicio>`
      (`chmod -x` solo evita el proximo arranque): `rc.inetd`, `rc.rpc`,
      `rc.sendmail`, `rc.httpd`, `rc.mysqld`, `rc.avahidaemon`. Las bases de datos
      de desarrollo mejor en contenedores.
- [ ] Hora: un solo daemon de sincronización que arranque con el sistema. ntp viene
      con Slackware; si su `/etc/ntp.conf` solo tiene el reloj local (127.127.1.0),
      añade un `pool` y `chmod +x /etc/rc.d/rc.ntpd`. Sección "Sincronizacion
      horaria" de `audit`: comprueba ntp, chrony y OpenNTPD (también lanzados desde
      `rc.local`), que tengan servidores y que no sirvan la hora a la red
      (`restrict default … nomodify noquery` en ntp, sin `allow` en chrony, sin
      `listen on` en OpenNTPD). NTS en chrony y `constraints` en OpenNTPD salen
      como INFO opcional.
      Como root muestra las 3 últimas líneas del daemon en `/var/log/syslog` y
      `/var/log/messages`. El syslog de serie manda los errores (warn y más
      graves) a `syslog`, no a `messages`.

### Fase 3 — Acceso y cuentas
- [ ] Revisa el grupo `docker` (`audit` lo lista): solo tu usuario.
- [ ] `audit` como root, sección "Escalada de privilegios": corrige las reglas de
      sudo sin contraseña, los `sudoers` que no sean solo de root, las cuentas sin
      contraseña y los `~/.ssh` o `~/.gnupg` abiertos.
- [ ] `audit` como root, sección "Credenciales en disco": `chmod 600` a los ficheros
      de tokens y claves que indique, y un `credsStore` para `docker login`.
- [ ] PAM: activa `pam_faillock` en `/etc/pam.d/system-auth` (bloqueo tras intentos
      fallidos). Prueba el acceso en otra consola antes de cerrar la sesión.
- [ ] `audit` como root, sección "Contenedores en marcha": quita `--privileged`, el
      socket de Docker montado y los montajes de `/`, `/etc` o `/home` que no sean
      imprescindibles; publica los puertos en `127.0.0.1`.
- [ ] Cliente ssh: `bin/slacksec install --apply ssh-client` (conexiones salientes:
      `known_hosts` con hash, sin reenvío de agente ni X11 por defecto, sin
      algoritmos SHA-1 ni CBC).
- [ ] SSH: si nadie entra a este equipo, `chmod -x /etc/rc.d/rc.sshd`. Si sí,
      **copia antes tu clave** (`ssh-copy-id`): el drop-in desactiva las contraseñas
      y `install` se niega si ningún usuario tiene `authorized_keys`. Después:
      `bin/slacksec install --apply ssh` (añade `Include /etc/ssh/sshd_config.d/*.conf`
      antes de la primera opción de `sshd_config` sin quitarle nada y valida con `sshd -t`).
      Para VS Code Remote-SSH o `ssh -L`, pon `AllowTcpForwarding local`.
- [ ] `/etc/login.defs`: `ENCRYPT_METHOD YESCRYPT` (o `SHA512`) y `UMASK 027`;
      cambia tu contraseña para que se rehashee.
- [ ] Bloqueo de pantalla automático (el grupo `docker` da root a quien
      tenga tu sesión abierta).
- [ ] Limita `su` al grupo `wheel` (`pam_wheel` en `/etc/pam.d/su`).
- [ ] sudo: `bin/slacksec install --apply sudoers` (drop-in con `use_pty`, registro
      en `/var/log/sudo.log` y `secure_path`; añade `#includedir /etc/sudoers.d` al
      final de `/etc/sudoers` si no lo carga ya). Se valida con `visudo -c` antes y
      después; aun así, deja una sesión de root abierta hasta comprobar `sudo -v`.
- [ ] Contenedores: además de lo anterior, `audit` marca `--device` con discos o
      `/dev/mem`, `--ipc`/`--uts`/`--userns`/`--cgroupns host` y los que no tienen
      límite de memoria o procesos (`mem_limit` y `pids_limit` en compose).
- [ ] `daemon.json`: sin `insecure-registries` remotos, sin `registry-mirrors` por
      `http://` y sin `"seccomp-profile": "unconfined"` (`audit` lo indica).
- [ ] ufw: si sshd está activo, `ufw limit 22/tcp` (o su puerto) en vez de `allow`.
- [ ] Agente SSH: `ssh-add -t 1h` (o `ssh-agent -t 3600`), y `ssh-add -c` si tienes
      `ksshaskpass`, para que las claves no queden disponibles toda la sesión.

### Fase 3b — Escritorio y navegadores
- [ ] `bin/slacksec install --apply mozilla chromium`: Firefox con HTTPS
      obligatorio, extensiones solo de addons.mozilla.org y lo de la sección 2c
      (sin telemetría, sin IA, sin tráfico anticipado, rastreo estricto). En
      `about:networking#dns` la columna TRR debe salir `false`. Chrome, Chromium y
      Brave del sistema con HTTPS obligatorio, sin extensiones instaladas fuera de
      la tienda y lo de la sección 2d (sin telemetría, IA, gestor de contraseñas
      ni autorrelleno; Brave sin Tor, VPN, Rewards, Wallet, News ni Talk), también
      los de Flatpak (Firefox y Chromium en su extensión de
      `/var/lib/flatpak/extension`; Chrome y Brave leen las de `/etc`). Comprueba
      `about:policies` y `chrome://policy`.
- [ ] Flatpak: `audit`, sección "Escritorio", lista las apps que ven todo el disco,
      todo tu directorio personal o todos los dispositivos, con el
      `flatpak override` que lo quita. Las que de verdad lo necesiten (un IDE),
      acéptalas con `slacksec accept`.
- [ ] Sesión Wayland en vez de X11 si tu escritorio lo permite (Plasma sí).
- [ ] DNS rebinding: `bin/slacksec install --apply dns` (NetworkManager pasa a
      resolver con su propio dnsmasq y `stop-dns-rebind`). No entra en el
      `install` de todo: revisa antes la sección 7 (VPN con DNS interno, router).
- [ ] dnsmasq y NetworkManager: `audit --only networkmanager dns`. `install dns`
      genera la configuración a partir de tu red (dominios, DNS de la LAN, DNSSEC
      sin exigirlo): revisa `/etc/NetworkManager/dnsmasq.d/50-slacksec.conf` y
      los DNS fijos de `conf.d/50-slacksec-dns.conf` (solo los de tu LAN: los
      del DHCP y de las VPN se ignoran). Corrige
      permisos, WEP, redes abiertas automáticas y Wi-Fi empresarial sin validar el
      servidor con el comando de cada aviso. MAC e IPv6:
      `bin/slacksec install --apply networkmanager` (no entra en el `install` de
      todo: revisa antes la sección 7).
- [ ] NFSv3 y Avahi: `bin/slacksec install --apply nfs avahi` (no entran en el
      `install` de todo). NFS: puertos fijos de `statd` y `lockd` y el perfil de
      ufw; luego `ufw allow from IP-DEL-SERVIDOR to any app slacksec-nfs-client`
      y, con los NFS desmontados, `/etc/rc.d/rc.rpc restart`. Avahi: solo en la
      interfaz de tu red. Compruébalo con `audit --only nfs avahi services`.

### Fase 4 — Kernel (requiere reiniciar)
**4a. Parámetros de arranque:**
- [ ] Con 7.3.8 solo falta `page_alloc.shuffle=1` (el resto ya es de serie).
      Si arrancas el kernel de respaldo, `audit` te pedirá los demás:
      `slab_nomerge init_on_alloc=1 randomize_kstack_offset=on vsyscall=none debugfs=off iommu.strict=1`.

**4b. Próxima compilación (K16):**
- [ ] `zcat /proc/config.gz > .config`, después
      `scripts/kconfig/merge_config.sh -m .config /ruta/SlackwareSec/configs/kernel-hardening.config`
      y `make olddefconfig`.
- [ ] `bin/slacksec kconfig .config`: debe quedar sin WARN ni FAIL.
- [ ] Compila, firma los módulos externos si usas alguno (K14), genera el initrd
      y conserva la entrada del kernel anterior en el gestor de arranque.
- [ ] Opcional: `lockdown=integrity` en el arranque si no hibernas.

**4c. Arranque y disco:**
- [ ] Contraseña del gestor de arranque y cifrado de disco (LUKS). `audit` avisa si
      faltan (sección "Arranque, disco y acceso físico").
- [ ] Microcódigo de la CPU actualizado (`amd-microcode`). `audit` lista las
      vulnerabilidades de CPU que el kernel declara sin mitigar.
- [ ] Opcional: USBGuard (SlackBuilds) y bloqueo automático de pantalla.
- [ ] Swap: **no se cifra** (decisión). `audit` lo indica como INFO, porque lo que el
      kernel saca de la RAM y la imagen de hibernación quedan en claro en el disco.
      zram, o swap sobre LUKS, lo evitarían.

### Fase 5 — Sistemas de ficheros
- [ ] `/etc/fstab`:
      `tmpfs /tmp tmpfs defaults,nodev,nosuid,mode=1777 0 0` y
      `tmpfs /dev/shm tmpfs defaults,nodev,nosuid,noexec 0 0`.
- [ ] `/var/lib/docker` en su propia partición o LV: imágenes, volúmenes y logs
      no podrán llenar la raíz (`audit` lo indica).
- [ ] `/home` con `nodev,nosuid` (`audit` lo comprueba si es un montaje propio).
- [ ] Sección "/etc/fstab" de `audit`: `nodev,nosuid` en `/home`, en los montajes de
      red (NFS, CIFS) y en los discos extraíbles.
- [ ] Opcional: `/proc` con `hidepid=2,gid=<grupo>` para que un usuario no vea los
      procesos de otro. Pruébalo antes: elogind y polkit necesitan el `gid`.
- [ ] `bin/slacksec audit --deep`: directorios escribibles por todos sin sticky
      bit, SUID/SGID y binarios con capacidades de fichero.

### Fase 6 — Actualizaciones
- [ ] `/etc/slackpkg/slackpkg.conf`: `CHECKGPG=on`, `CHECKMD5=on`, mirror **https**
      (`audit` lo comprueba, junto con la clave GPG de Slackware).
- [ ] `slackpkg update gpg && slackpkg update && slackpkg upgrade-all`.
- [ ] Docker, containerd, runc y buildx vienen de SlackBuilds: slackpkg **no**
      los actualiza. Sigue los avisos de seguridad de runc y containerd, que
      han tenido escapes de contenedor. `audit` muestra su versión y avisa si
      llevan más de 180 días sin actualizarse.
- [ ] Imágenes: `docker pull` periódico de las bases y escaneo
      (`docker scout cves` o `trivy image`).
- [ ] Suscríbete a `slackware-security`.

### Fase 7 — Registro y detección
- [ ] Sección "Registro, integridad y volcados" de `audit`: syslog con `authpriv`,
      logrotate, permisos de los logs y volcados de memoria.
- [ ] Integridad: AIDE (SBo) excluyendo `/var/lib/docker` y `/home` (cambian
      constantemente y harían inútil el informe).
- [ ] `lynis audit system` (SBo) como contraste de `slacksec audit`.
- [ ] auditd (paquete `audit` de SBo): `chmod +x /etc/rc.d/rc.auditd`,
      `bin/slacksec install --apply auditd` y `augenrules --load`. Deja rastro de
      quién usa el socket de Docker, cambia cuentas, sudoers, sshd, ufw o rc.d,
      carga módulos o ejecuta algo como root: `ausearch -i -k slacksec-docker`.
- [ ] Con `--deep`, `audit` lista los programas del sistema que no son de ningún
      paquete.

### Fase 8 — Mantenimiento
- [ ] `bin/slacksec install --apply cron`: auditoría semanal que guarda el
      resultado y, si hay FAIL o algo nuevo, avisa en `/var/log/syslog` y por
      correo a root (solo si Postfix está en marcha: si no, el correo se quedaría
      en su cola).
- [ ] Correo solo local: `bin/slacksec install --apply postfix`, después
      `chmod +x /etc/rc.d/rc.postfix && /etc/rc.d/rc.postfix start`. Prueba:
      `echo prueba | mail -s prueba root` llega a root y a tu usuario.
- [ ] Servicios: `audit --only services` dice por qué apagar cada `rc.*` de
      riesgo (`rc.rpc`, `rc.avahidaemon`, `rc.avahidnsconfd`, `rc.wsdd2`...).
- [ ] Lo que decidas no corregir, `slacksec accept 'texto del aviso'`: deja de
      contar y el informe muestra solo lo pendiente.
- [ ] Repite `audit` después de actualizar el kernel o Docker.
- [ ] Antes de un `rollback`, `slacksec rollback --dry-run <id>` y `list-backups`:
      muestran qué cambiaría. Si una operación se corta a medias, se deshace sola.
- [ ] Versiona este repositorio (`git init`).

---

## 7. Riesgos y compatibilidad

| Ajuste | Qué puede romper | Escape |
|--------|------------------|--------|
| `"ip": "127.0.0.1"` | Enseñar un servicio a otro equipo o móvil de la LAN | `-p 0.0.0.0:8080:80` solo en ese contenedor y mientras lo necesites + `ufw route allow proto tcp from any to <ip-contenedor> port <puerto>` si es fuera de la LAN. |
| `"icc": false` | Nada mientras esté el bloque de ufw-docker, que lo deja sin efecto en `docker0` (D2). Sin ese bloque: contenedores del bridge por defecto que se llaman por IP | Usa una red propia (`docker network create`), como hace Compose. |
| Bloque de ufw-docker en `after.rules` | Acceso desde Internet a puertos publicados (la LAN sigue entrando) | `ufw route allow proto tcp from any to any port <puerto-del-contenedor>`. |
| `/etc/gnutls/config` | Programas con GnuTLS frente a servidores que solo ofrecen TLS 1.0/1.1, firmas SHA-1 o claves RSA/DH < 2048 (impresoras y equipos de red antiguos, VPN corporativas viejas) | Comenta la línea que toque en `[overrides]`; aplica al siguiente arranque del programa. |
| `policies.json` de Firefox/Thunderbird | Webs o servidores de correo que solo hablan TLS 1.0/1.1: ya no aparece el botón para permitirlo | Quita `SSLVersionMin` del fichero mientras lo necesites. |
| `ufw default deny routed` | libvirt y podman con NAT; compartir la conexión | `ufw route allow in on virbr0` (o el bridge que toque). |
| `/etc/ufw/sysctl.conf` corregido | Nada: solo alinea ufw con `90-local-sysctl.conf` | — |
| `kernel.io_uring_disabled = 1` | io_uring fuera de Docker sin `CAP_SYS_ADMIN` (Docker ya lo bloquea con su seccomp) | `kernel.io_uring_group = <gid>`. |
| `kernel.yama.ptrace_scope = 1` | "Attach to process" del IDE, `gdb -p`, `py-spy dump` sobre procesos que no son hijos | Ejecútalo como root o baja a 0 temporalmente. |
| `kernel.perf_event_paranoid = 3` | `perf` sin root (en el kernel oficial, 3 equivale a 2) | `1` mientras perfilas. |
| `kernel.kexec_load_disabled = 1` | kdump y los reinicios por kexec | Quita la línea y reinicia. |
| `modprobe-hardening.conf` | `-p …/sctp`, discos HFS+ de Mac, FireWire, scripts de QoS con `tc` u32/hfsc, CAN (automoción) | Comenta la línea y `modprobe <mod>`. |
| `iommu.strict=1` / `intel_iommu=on` | Algo de rendimiento en E/S muy intensiva; algún dispositivo antiguo con DMA defectuoso | `iommu.strict=0`; en último caso `intel_iommu=off`. |
| `CONFIG_X86_KERNEL_IBT` | Drivers nvidia propietarios antiguos | Parámetro `ibt=off`. |
| `CONFIG_MODULE_SIG_FORCE` (tu 7.3.8) | Módulos externos sin firmar (VirtualBox, ZFS, nvidia) no cargan | Firmarlos con `scripts/sign-file` y la clave de la compilación (K14). |
| `lockdown=integrity` (opcional) | Hibernación, módulos sin firmar, `/dev/mem`, parte de bpftrace/perf | Quitar el parámetro. |
| `PROC_KCORE=n`, `KEXEC=n` | Depurar el kernel en vivo (crash/drgn) y kdump | Volver a activarlos en la config. |
| `sshd-hardening.conf` | Remote-SSH/túneles (`AllowTcpForwarding no`), contraseñas, acceso de root | `AllowTcpForwarding local`. `install` se niega si nadie tiene `authorized_keys` (`--force` lo salta). |
| `vsyscall=none` | Contenedores con glibc < 2.15 | Quita el parámetro. |
| `CipherString … !kRSA:!SHA1` (y lo equivalente en GnuTLS y Firefox/Thunderbird) | Servidores y equipos antiguos que solo ofrecen suites RSA estático o CBC-SHA1 | Vuelve a `DEFAULT:@SECLEVEL=2`, comenta `tls-disabled-kx`/`tls-disabled-mac` o quita `DisabledCiphers`. |
| `ssh-client-hardening.conf` | Conexión a equipos antiguos (switches, NAS) que solo hablan SHA-1 o CBC; flujos que dependían del reenvío de agente | Bloque `Host` en `~/.ssh/config` con `KexAlgorithms +…`, `Ciphers +…` o `ForwardAgent yes` para ese equipo. |
| `HttpsOnlyMode` (Firefox, Chrome, Chromium, Brave) | Webs que solo existen por `http://` (equipos de red, intranets): aparece un aviso antes de entrar. `localhost` y las IPs locales normalmente quedan fuera; compruébalo con tus servicios de desarrollo | Seguir desde el aviso para ese sitio, o quitar la clave de la política. |
| `ExtensionSettings` / `BlockExternalExtensions` | Extensiones instaladas desde un fichero o una web que no es la tienda oficial | Quitar la clave del fichero de políticas mientras la instalas. |
| `sudoers-hardening` | Scripts que dependían de tu `PATH` con sudo (`secure_path`); `timestamp_type=tty` pide la contraseña en cada terminal | `sudo env "PATH=$PATH" cmd`, o comentar la línea en `/etc/sudoers.d/50-slacksec` (con `visudo -f`). |
| `nm-dnsmasq.conf` (`stop-dns-rebind`) | Nombres que resuelven a IPs privadas y no salen de `resolv.conf`, el hostname ni los perfiles (esos se añaden solos): dominios que empuja un servidor de OpenVPN, `localtest.me`/`nip.io` | `rebind-domain-ok=/dominio/` en `/etc/NetworkManager/dnsmasq.d/50-slacksec.conf` y reiniciar NetworkManager. |
| `nm-dnsmasq.conf` (`stop-dns-rebind`) con AdGuard Home o Pi-hole delante | No rompe nada, pero llena el syslog de `possible DNS-rebind attack detected` con cada rastreador bloqueado: el filtro responde `0.0.0.0` y dnsmasq lo cuenta como dirección privada. No es un ataque | En AdGuard Home: Ajustes → Configuración DNS → Modo de bloqueo «NXDOMAIN» o «REFUSED» (en Pi-hole, `BLOCKINGMODE=NXDOMAIN`). No quitar `stop-dns-rebind`. |
| `nm-dns.conf` (`dns=dnsmasq`) | Contenedores del bridge por defecto: con `nameserver 127.0.0.1` en el equipo, Docker les da otros servidores DNS (públicos) | `"dns": ["<ip-de-docker0>"]` en `daemon.json` con dnsmasq escuchando ahí, o redes de Compose; `slacksec restore dns` lo deshace. |
| `nm-dnsmasq.conf` (DNSSEC) | Dominios firmados mal configurados por su dueño: dan error en vez de resolver (las respuestas sin firma no se ven afectadas) | Comentar `dnssec` en `/etc/NetworkManager/dnsmasq.d/50-slacksec.conf` y `/etc/rc.d/rc.networkmanager restart`. |
| `nm-dns.conf` (DNS fijos, `[global-dns]`, `strict-order`) | Fuera de tu red (portátil) o con los DNS de la LAN caídos no hay nombres; los dominios internos de una VPN no resuelven (sus DNS se ignoran). Con el principal caído, cada nombre tarda ~2 s (`timeout:2`) | Comentar `[global-dns]` y `[global-dns-domain-*]` en `/etc/NetworkManager/conf.d/50-slacksec-dns.conf` y `/etc/rc.d/rc.networkmanager restart`: cada conexión vuelve a poner sus DNS. |
| `nm-dnsmasq.conf` (sin `bogus-priv` con DNS en la LAN) | Las búsquedas inversas de IPs privadas van al DNS de la red | Es lo que se busca: ese DNS es el que conoce los nombres de tu LAN. |
| `nm-privacy.conf` (`wifi.cloned-mac-address=stable`) | Reservas DHCP, filtros por MAC o portales cautivos que identifican el equipo por su MAC real: la ven cambiar una vez por red | Rehacer la reserva con la MAC nueva (`ip link`), o `nmcli connection modify RED wifi.cloned-mac-address permanent` en esa red. |
| `postfix-local.cf` (`default_transport = error:…`) | Programas que envían correo a direcciones externas (avisos a tu correo personal): se devuelve a quien lo envió | Un `relayhost` con autenticación (otro componente) o `slacksec restore postfix`. |
| `postfix-local.cf` (sin servicios `inet` en `master.cf`) | Programas o contenedores que envían por SMTP a `localhost:25` | Descomentar la línea `smtp inet` en `master.cf` (con `inet_interfaces = loopback-only` solo escucha en el propio equipo) y `postfix reload`. |
| `firefox-policies.json` y `chromium-policies.json` (sin DoH propio) | Fuera de tu red, con un DNS que filtra o espía, el navegador ya no se protege por su cuenta con DNS-over-HTTPS | Quitar `DNSOverHTTPS` (Firefox) o `DnsOverHttpsMode` (Chrome, Chromium, Brave) del JSON y reiniciar el navegador. |
| `chromium-policies.json` (`SSLErrorOverrideAllowed: false`) | Webs con un certificado caducado, autofirmado o de otro nombre fuera de `home.arpa` y `volfread.xyz` (un equipo de la LAN por IP, como `https://192.168.10.1`): no hay botón para seguir | Añadir su origen a `SSLErrorOverrideAllowedForOrigins` (por ejemplo `https://192.168.10.1`) o entrar por su nombre en `home.arpa` |
| `chromium-policies.json` (sin gestor de contraseñas ni autorrelleno) | Lo guardado en el navegador deja de rellenarse; no se guardan contraseñas, direcciones ni tarjetas nuevas | Usar el gestor aparte; exportar antes lo que hubiera guardado (`chrome://password-manager`) |
| `chromium-policies.json` (`WebRtcIPHandling`) | Llamadas WebRTC entre dos equipos de la misma LAN: el tráfico sale por la interfaz pública y puede ir por un servidor intermedio | Quitar la clave mientras lo necesites |
| `brave-policies.json` (Wallet, Tor) | La cartera de Brave y las ventanas privadas con Tor desaparecen | Quitar `BraveWalletDisabled` o `TorDisabled` de `/etc/brave/policies/managed/slacksec-brave.json` y reiniciar Brave |
| `firefox-policies.json` (rastreo `strict`) | Alguna web con inicios de sesión de terceros, comentarios o vídeos incrustados que no cargan | El escudo de la barra de direcciones desactiva la protección solo en esa web |
| `firefox-policies.json` (`CaptivePortal: false`) | Wi-Fi de hotel o aeropuerto: Firefox no abre solo la página de acceso | Abrir a mano una web `http://` (p. ej. `http://neverssl.com`) |
| `firefox-policies.json` (IA bloqueada, traducciones incluidas) | Traducir páginas (Firefox lo hace en el propio equipo, sin enviar nada) y el resto de funciones de IA | `"Translations": {"Value": "available"}` dentro de `AIControls` y quitar `browser.translations.enable` de `Preferences` |
| `firefox-policies.json` (`browser.sessionstore.privacy_level: 2`) | Al restaurar la sesión se pierden formularios a medio rellenar | `about:config` (está en `default`) |
| `nfs` (puertos fijos de `statd` y `lockd`) | Otro servicio que use 32765, 32766 o 32768; montajes NFS activos al aplicarlo (`rc.rpc restart` con NFS montado deja bloqueos colgados) | Desmontar antes de `rc.rpc restart`; otros puertos en `/etc/default/rpc` y en el perfil de ufw (`ufw app update slacksec-nfs-client`), o `slacksec restore nfs`. |
| `avahi` (`allow-interfaces`) | Cambiar de tarjeta de red o de nombre de interfaz, o usar a la vez cable y Wi-Fi: mDNS deja de responder en la nueva (impresoras y nombres `.local`) | Poner las interfaces (separadas por comas) en `allow-interfaces` de `/etc/avahi/avahi-daemon.conf` y `/etc/rc.d/rc.avahidaemon restart`. |
| `nm-privacy.conf` (`ipv6.ip6-privacy=2`) | Reglas de firewall o accesos por IPv6 que esperan una dirección fija del equipo para salir | `nmcli connection modify RED ipv6.ip6-privacy 0` en esa red. |
| Reglas de auditd | Algo más de E/S en equipos con muchísimos `execve` como root (compilaciones con sudo) | Comentar la regla `slacksec-root` en `/etc/audit/rules.d/50-slacksec.rules` y `augenrules --load`. |

## 8. Mejoras pendientes del propio proyecto

- [ ] Componente `fstab` que edite el fichero. Hoy `audit` indica qué opción falta
      en cada línea y propone las de `/tmp` y `/dev/shm`.
- [ ] Detectar claves privadas de SSH sin frase de paso (exige leer la cabecera
      de la clave; hoy solo se miran permisos).
- [ ] Consultar una fuente de CVE para Docker, containerd y runc (hoy solo se mira
      la antigüedad del paquete).
- [ ] Bloqueo de pantalla fuera de KDE (xscreensaver, XFCE).
- [ ] Empaquetar como `.txz` con un SlackBuild (hoy: `./install.sh` a `/opt/slacksec`).
- [ ] Probar el completado de zsh en un equipo con zsh. Aquí no hay zsh: está
      revisado a mano y un test comprueba que ofrece lo mismo que el de bash, pero
      no se ha ejecutado nunca.
- [ ] CI (`make check`) al versionar el repositorio.
- [ ] Validar en un Slackware real lo que el contenedor de desarrollo no tiene:
      `sshd -t` con el drop-in, `/etc/gnutls/config` con `gnutls-cli`, las políticas
      en `about:policies` e `iptables-restore --test` con el bloque de ufw-docker.

**Descartado a propósito** (para mantener slacksec sencillo de instalar y usar):

- Auditar la clave de firma de módulos del kernel: se genera en `/tmp` y se pierde
  al reiniciar (K14).
- Cifrar la swap: solo se informa (INFO, Fase 4c).
- Detectar persistencia (`/etc/ld.so.preload`, `LD_PRELOAD`, `/etc/profile.d`).
- Cadena de suministro de desarrollo (scripts de instalación de npm, pip, cargo).
- AppArmor (ni en el kernel ni el perfil `docker-default` de Docker).
- De arkenfox: DoH, borrar cookies al cerrar, `resistFingerprinting` y el
  endurecimiento opcional (sección 2c).
- En Chrome, Chromium y Brave: `DownloadRestrictions`,
  `DisableSafeBrowsingProceedAnyway`, `NativeMessagingUserLevelHosts` y
  `BasicAuthOverHttpEnabled` (rompe proxies HTTP con contraseña; sección 2d).
