# 🛰️ ScriptNewsCTI

![CTI Update](https://github.com/BlueShield-Ch4rl13/ScriptNewsCTI/actions/workflows/cti-update.yml/badge.svg)

Plataforma ligera de **Cyber Threat Intelligence** que se actualiza sola cada 3 horas mediante GitHub Actions. Responde a cuatro preguntas:

- **¿Qué fallos de seguridad están saliendo?** Los avisos de los últimos 7 días de **26 fuentes**: fabricantes (Microsoft, Cisco, Fortinet, Palo Alto, Ivanti, Chrome, Siemens…), CERT y gobiernos (**INCIBE-CERT**, CISA, CERT-EU, CERT-FR, CERT/CC), exploits e investigación (Zero Day Initiative, Exploit-DB, Project Zero, Wordfence) y noticias de vulnerabilidades (Una al Día, Segu-Info, The Hacker News…). Cada aviso se cruza con CISA KEV y EPSS y se marca si ya se explota, si es de día cero o si sale sin parche.
- **¿Qué CVE nuevos importan?** Los de la última semana (NVD), ordenados por **explotación real** y no solo por CVSS: primero lo que ya se explota (CISA KEV, SSVC de CISA), después lo que más probablemente se explotará (FIRST EPSS, o un exploit publicado en Exploit-DB) y por último la gravedad. Cada CVE dice si tiene exploit público, si lo usa el ransomware, si se explotó desde el primer día y qué avisos lo citan.
- **¿Está en riesgo mi sistema?** Por tipo de sistema (Windows, Linux, Apple, Android, navegadores, red y VPN, routers e IoT, virtualización y nube, IA y agentes, industrial…): CVE nuevos, críticos y explotación activa en los últimos 30 días.
- **¿Está comprometido mi lenguaje?** Por lenguaje (JavaScript, Python, Java, .NET, PHP, Go, Rust, Ruby…): si **el propio lenguaje** (intérprete o runtime) tiene CVE explotados, y cuántos **paquetes maliciosos** y avisos graves han aparecido en su registro (npm, PyPI, Maven…).

Además recolecta IOCs de feeds públicos, los **fusiona entre fuentes**, los enriquece (GeoIP, VirusTotal, AbuseIPDB) y calcula un **score de confianza** y una **gravedad** por indicador. Todo se publica en un dashboard estático, en este README y en `data/` (JSON + CSV), y sale también hacia otras herramientas: **feed Atom** de los avisos importantes, **feed de MISP** con los IOCs, **alertas** a un webhook (n8n → Telegram) y un **histórico diario** con gráficas de tendencia. En el panel, un **buscador** mira a la vez en avisos, CVE e IOCs (con veredicto «sí aparece / no aparece» para un CVE, IP, dominio o hash concreto), cuatro **gráficas** resumen la semana, y cada visitante puede guardar su **lista de vigilancia** (productos y fabricantes) y ver qué avisos y CVE de la semana la citan.

🌐 **Dashboard en vivo:** https://cti.carlosvillalbalagos.com

> ⚠️ Uso exclusivamente defensivo (TLP:CLEAR). Los IOCs se muestran defangueados.

## Fuentes

| Feed | Datos | API key |
|---|---|---|
| ThreatFox (abuse.ch) | IOCs de malware (IP, dominios, URLs, hashes) | Gratuita, obligatoria |
| URLhaus (abuse.ch) | URLs de distribución de malware | Gratuita, obligatoria |
| AlienVault OTX | Indicadores de pulses suscritos | Gratuita, opcional |
| CISA KEV | CVEs explotados activamente (catálogo completo) | No requiere |
| NVD API 2.0 | CVE publicados en los últimos 7 días: CVSS, CWE, CPE y SSVC de CISA | Gratuita, opcional (`NVD_API_KEY`: 50 peticiones/30 s en vez de 5) |
| FIRST EPSS | Probabilidad de explotación en los próximos 30 días de cada CVE | No requiere |
| GitHub Advisory Database | Paquetes maliciosos y avisos revisados por ecosistema (npm, PyPI, Maven, NuGet, Packagist, Go, crates.io, RubyGems, Hex, pub.dev, SwiftPM, Actions) | El `GITHUB_TOKEN` de solo lectura del propio workflow |
| Exploit-DB | Exploits públicos por CVE (`files_exploits.csv` completo, desde GitLab) | No requiere |
| PoC-in-GitHub (nomi-sec) | CVE con prueba de concepto en GitHub (sin verificar) | El mismo `GITHUB_TOKEN` |
| 26 feeds RSS/Atom de avisos | Fabricantes, CERT, exploits y noticias: ver [Avisos](#avisos-qué-fallos-van-saliendo) | No requiere |
| VirusTotal | Reputación de hashes, dominios, URLs e IPs | Gratuita, opcional |
| AbuseIPDB | Reputación, país e ISP de IPs | Gratuita, opcional |
| DB-IP Country Lite | GeoIP offline para todas las IPs | No requiere |

## Arquitectura

```
feeds públicos ──> collectors.py ──> fusión multi-fuente (enrich.py)
                                             │
              estado histórico (data/ioc_state.json, en la caché de Actions)
                                             │
              enriquecimiento: GeoIP · VirusTotal · AbuseIPDB (caché + presupuesto)
                                             │
                              score de confianza + gravedad
                                             │
GitHub Actions (cron 3h) <── main.py ──> data/*.json|csv + README + dashboard
                              │
     vulnerabilidades.py: NVD + EPSS + KEV + GitHub Advisory + Exploit-DB + PoC-in-GitHub
                              │
     avisos.py: 26 feeds de avisos, cruzados con lo anterior y con la ejecución previa
```

El frontend no realiza ninguna llamada externa: todo el enriquecimiento ocurre en el backend del pipeline y el dashboard solo lee `data/iocs_latest.json`, `data/vulns_latest.json` y `data/avisos_latest.json`.

## Vulnerabilidades: cómo se prioriza

`vulnerabilidades.py` genera `data/vulns_latest.json`. Cada CVE de la semana recibe una prioridad:

| Prioridad | Criterio |
|---|---|
| **explotada** | Está en CISA KEV o CISA lo marca con SSVC *exploitation: active* |
| **urgente** | EPSS ≥ 10 %, o CVSS ≥ 9 con EPSS ≥ 1 % o con prueba de concepto pública (SSVC *poc* o exploit en Exploit-DB) |
| **alta** | CVSS ≥ 7, percentil EPSS ≥ 90 o prueba de concepto |
| **media / baja** | CVSS ≥ 4 / el resto |

Dentro de cada prioridad se ordena por EPSS y después por CVSS: un 7.5 que ya se explota va antes que un 9.8 que nadie ataca. Se usa la puntuación de NVD si la hay y, si el CVE aún espera análisis, la del CNA que lo publica.

**El fabricante** sale del catálogo KEV, del CPE de NVD o del CNA (Oracle, Google Chrome, Apple, Microsoft…), y la **categoría de sistema** de patrones sobre fabricante y producto o, si no hay, sobre la descripción. Muchos CVE nuevos aún no tienen CPE en NVD, así que una parte cae en «Otros».

**El propio lenguaje** solo se reconoce por fabricante y producto exactos (p. ej. *PHP Group / PHP*, *python / python*, *Oracle / Java SE*), nunca por la descripción: «PHP» o «Python» aparecen en miles de CVE que no son del lenguaje. Si CISA da por explotado el intérprete en los últimos 30 días, el lenguaje sale como **«El lenguaje se explota»**, por encima de los paquetes maliciosos.

**Señales de cada CVE:** *EXPLOIT* (hay exploit en Exploit-DB, enlazado), *PoC* (hay una prueba de concepto en GitHub según PoC-in-GitHub: sin verificar, puede ser falsa o llevar malware, así que no cambia la prioridad ni se enlaza), *RANSOMWARE* (CISA KEV: usada en campañas de ransomware) y *DÍA 0* (CISA la metió en KEV antes, el mismo día o al día siguiente de publicarse). Debajo de la descripción, los avisos de la semana que lo citan.

La tabla del panel muestra los 600 CVE más prioritarios; las cifras cuentan todos. Si una fuente no responde, se anota en `fuentes` y se publica el resto.

## Avisos: qué fallos van saliendo

`avisos.py` genera `data/avisos_latest.json` con los avisos de los últimos 7 días de estas fuentes:

| Tipo | Fuentes |
|---|---|
| CERT y gobiernos | INCIBE-CERT (general e industrial), CISA (incluye los de ICS), CERT-EU, CERT-FR (alertas y avisos), CERT/CC |
| Fabricantes | Microsoft (MSRC), Cisco, Fortinet, Palo Alto Networks, Ivanti, Google Chrome, Siemens ProductCERT, GitLab, Ubuntu, Debian |
| Exploits e investigación | Zero Day Initiative, Exploit-DB, Google Project Zero, Wordfence |
| Noticias | Una al Día (Hispasec), Segu-Info, The Hacker News, BleepingComputer, SecurityWeek (solo titulares que hablan de una vulnerabilidad) |

De cada aviso se publica **solo el titular, el enlace, la fecha y los CVE que cita**; el texto es de su autor y solo se lee para sacar los CVE y las señales. Las señales:

| Señal | Cuándo |
|---|---|
| **Ya se explota** | Alguno de sus CVE está en CISA KEV, o el texto lo dice (*exploited in the wild*, *actively exploited*, *explotada activamente*, *activement exploitée*…) |
| **Día cero** | El texto habla de *zero-day* / *día cero*, o Chrome avisa de que el exploit *exists in the wild* |
| **Sin parche** | ZDI lo publica como *(0Day)* (el fabricante no lo corrigió a tiempo) o el texto dice que no hay parche |
| **Crítica** | El titular lo dice, o alguno de sus CVE tiene CVSS ≥ 9 |

«De qué se habla» lista los CVE que citan a la vez **varias fuentes distintas** (tres avisos de Siemens cuentan como una). Como algunos feeds solo traen sus últimas 10 entradas (INCIBE, Ubuntu…), cada ejecución conserva los avisos de la anterior que siguen dentro de la semana (hasta 60 por fuente), y una fuente que hoy no responde mantiene los suyos. Cada feed se descarga con un tope de 8 MB, se rechaza si declara entidades XML y solo se aceptan enlaces `http(s)`.

CCN-CERT no está porque su web rechaza las descargas automáticas (HTTP 403 desde GitHub Actions).

## Feeds, alertas y lista de vigilancia

`exportar.py` se ejecuta al final de cada actualización; si falla, lo demás se publica igual.

| Salida | Dónde | Para qué |
|---|---|---|
| Feed Atom | `https://cti.carlosvillalbalagos.com/data/avisos.xml` | Los avisos que ya se explotan, de día cero o críticos (60 como máximo), para un lector de feeds, Outlook, Teams o n8n |
| Feed de MISP | `https://cti.carlosvillalbalagos.com/data/misp` | Los IOCs en formato «MISP Feed»: `manifest.json`, un evento por día y `hashes.csv`. El evento del día suma los IOCs de cada ejecución sin repetir; los de más de 7 días se retiran. `ip:port` → `ip-dst\|port`; los hashes → `md5`/`sha1`/`sha256`; `to_ids` si el score es ≥ 50 |
| Histórico | `data/historico.json` | Una fila por día (la última ejecución del día) con IOCs, KEV, CVE y avisos: las gráficas de «Tendencia». Arranca con 109 días sacados del historial de git |
| Alertas | El webhook de `N8N_WEBHOOK_URL` | Los avisos **nuevos en esta ejecución** que ya se explotan, son de día cero o citan algo de `CTI_VIGILAR`. La primera ejecución no avisa de nada (mandaría la semana entera) |

**Añadir el feed a MISP:** *Sync Actions → Feeds → Add Feed*, con URL `https://cti.carlosvillalbalagos.com/data/misp`, *Source Format* «MISP Feed» e *Input Source* «Network». Después, *Fetch and store all feed data*.

**Alertas a Telegram con n8n:**
1. En n8n, un flujo con un nodo **Webhook** (POST, autenticación por cabecera `Authorization: Bearer <token>`) y un nodo **Telegram** que envía `{{$json.body.texto}}` a tu chat. El cuerpo trae también `novedades` (título, enlace, fuente, CVE, KEV, señales, EPSS) por si quieres darle otro formato.
2. En el repo, *Settings → Secrets and variables → Actions*: los secretos `N8N_WEBHOOK_URL` (la URL de producción del webhook, `https://…`) y `N8N_WEBHOOK_TOKEN`; y, en la pestaña *Variables*, `CTI_VIGILAR` con lo que quieras vigilar separado por comas (`Fortinet, Splunk, Wazuh`).
3. Sin `N8N_WEBHOOK_URL` no se envía nada. La URL nunca se escribe en el log.

**Buscador del panel:** escribe un CVE, un producto, un fabricante, una IP, un dominio o un hash (también defangueado: `evil[.]com`, `hxxp://…`) y busca a la vez en avisos, CVE de la semana, IOCs, sistemas y lenguajes, sin tildes ni mayúsculas y con todas las palabras en cualquier orden. Con un identificador concreto da un veredicto: si es un IOC, de qué amenaza, qué fuente y con qué confianza. `/` o `Ctrl+K` lo abren desde cualquier sitio, las flechas y `Enter` llevan a la fila en su tabla y la búsqueda queda en la URL (`#q=fortinet`) para compartirla. Usa los datos que la página ya ha descargado: no pide nada más.

**Lista de vigilancia en el panel:** cada visitante añade sus productos o fabricantes y el panel marca, cuenta y filtra los avisos y CVE de la semana que los citan (por palabra completa: «SAP» no casa con «sapphire»). Se guarda solo en su navegador (`localStorage`); no sale de ahí.

## Score de confianza

Cada IOC recibe un score de 0 a 100 combinando señales del propio feed y validación externa, con decaimiento por antigüedad:

| Señal | Aporte |
|---|---|
| Fuente base | ThreatFox / URLhaus 40 · OTX 25 (se toma el máximo) |
| Multi-fuente | +10 por cada fuente adicional (máx. +20) |
| Confianza del feed | `confidence` × 0,15 (hasta +15) |
| AbuseIPDB | `abuseConfidenceScore` × 0,20 (hasta +20) |
| VirusTotal | ratio de detecciones × 25 (hasta +25) |
| Frescura | ×1,0 ≤7 días · ×0,85 ≤30 · ×0,6 ≤90 · ×0,3 resto, contando desde el `first_seen` del feed |

Sin claves de VirusTotal ni AbuseIPDB, el score refleja sobre todo la fuente y la confianza que da el propio feed, así que la mayoría de los IOCs quedan en la franja 40-59: la diferencia real la ponen las validaciones externas.

Antes de fusionar, cada indicador se normaliza: `1.2.3.4` y `1.2.3.4:443` cuentan como el mismo (y suman la bonificación multi-fuente), los tipos se unifican (`sha256_hash` y `FileHash-SHA256` → `filehash-sha256`), los CVE salen de la lista de IOCs (van en la lista KEV), los dominios de grandes proveedores (google.com, microsoft.com…) se descartan y los PTR de máquinas de Google Cloud se convierten en su IP.

Niveles: **alta** ≥70 · **media** 40–69 · **baja** <40.

## Gravedad

Dimensión independiente del score: el score mide *cuánto fiarse del indicador*; la gravedad, *el impacto de la amenaza si es real*. Un IOC puede ser score bajo + gravedad crítica (mención única y antigua de LockBit) o score alto + gravedad media (URL de payload confirmadísima).

| Gravedad | Criterio |
|---|---|
| **crítica** | ransomware (LockBit, Akira, RansomHub…) y frameworks C2 (Cobalt Strike, Sliver, Havoc, AdaptixC2…) |
| **alta** | RATs, stealers, loaders y botnets — familias conocidas o categoría genérica como palabra completa en el nombre («X Stealer», «Unknown RAT»…; «Operation» ya no cuenta como «rat») |
| **media** | resto de amenazas identificadas, o desconocidas con ratio de detecciones VT ≥ 0,3 |
| **baja** | sin familia identificada ni señal externa |

Las listas viven en `SEV_CRITICA` / `SEV_ALTA` / `SEV_ALTA_GENERICAS` de `enrich.py` y se amplían según aparecen familias nuevas en los feeds.

En OTX la amenaza sale de las familias de malware del pulse. Si el pulse no tiene ninguna y solo queda su título, la gravedad se limita a **media**: el título describe la campaña, no cada uno de sus indicadores.

## Enriquecimiento externo y límites

- **GeoIP**: base [DB-IP Country Lite](https://db-ip.com) (CC BY 4.0), sin registro ni clave. Se descarga bajo demanda (~10 MB) al directorio temporal del runner y los lookups son offline: sin límites, cubre todas las IPs.
- **VirusTotal** (4 req/min · 500/día en plan gratuito): 40 lookups por ejecución con pausa de 15,5 s.
- **AbuseIPDB** (1.000 checks/día): 120 IPs por ejecución (8 ejecuciones al día = 960).
- Los resultados se **cachean 7 días** en `data/ioc_state.json`, que vive en la caché de GitHub Actions y no en el repositorio (subirlo en cada ejecución hacía crecer el repo ~100 MB al año). Siempre se prioriza lo nuevo. Sin claves, el pipeline sigue funcionando con fusión + confianza del feed + frescura + gravedad + GeoIP.

Ajustable vía variables de entorno en el workflow: `VT_BUDGET`, `ABUSEIPDB_BUDGET`, `CTI_RECHECK_DAYS`, `CTI_RETENTION_DAYS`, `CTI_MAX_STATE`. `CTI_MAX_STATE` (6.000) es el tope del **estado** interno; lo que se publica en cada ejecución son los IOCs de las últimas 24 h de los feeds, normalmente unos 2.000.

### Seguridad del workflow

- Dos jobs: `generar` ejecuta el pipeline con permisos de solo lectura y sin el token de GitHub en el runner (`persist-credentials: false`); `publicar` solo copia los ficheros generados y hace commit.
- Acciones fijadas por SHA y dependencias instaladas con `--require-hashes` (`requirements.txt` sale de `requirements.in` con `pip-compile --generate-hashes`).

### Licencias de los datos

El código es MIT (`LICENSE`). Los datos republicados tienen sus propias condiciones: abuse.ch (ThreatFox, URLhaus) y CISA KEV permiten la redistribución; DB-IP Country Lite exige atribución (CC BY 4.0); **AlienVault OTX, VirusTotal y AbuseIPDB tienen términos de uso propios que hay que revisar antes de republicar sus resultados** (en particular, el plan gratuito de VirusTotal no permite uso comercial).

## Puesta en marcha

1. Crea un repo en GitHub y sube este contenido.
2. Consigue las claves gratuitas:
   - **abuse.ch**: regístrate en https://auth.abuse.ch y genera tu *Auth-Key* (sirve para ThreatFox y URLhaus).
   - **OTX** (opcional): crea cuenta en https://otx.alienvault.com y copia tu API key del perfil.
   - **VirusTotal** (opcional): cuenta en https://virustotal.com → tu perfil → *API key*.
   - **AbuseIPDB** (opcional): cuenta en https://abuseipdb.com → *Account → API*.
3. En el repo: *Settings → Secrets and variables → Actions → New repository secret*:
   - `ABUSECH_API_KEY`
   - `OTX_API_KEY` (opcional)
   - `VT_API_KEY` (opcional)
   - `ABUSEIPDB_API_KEY` (opcional)
   - `NVD_API_KEY` (opcional, gratis en nvd.nist.gov: NVD tarda segundos en vez de minutos)
   - `N8N_WEBHOOK_URL` y `N8N_WEBHOOK_TOKEN` (opcionales: alertas, ver arriba)
4. Pestaña **Actions** → workflow *CTI Update* → **Run workflow** para la primera ejecución manual.
5. Listo: el cron lo ejecutará cada 3 h (hora UTC) y el bot hará commit de los cambios.

### Ejecución local

```bash
pip install --require-hashes -r requirements.txt
export ABUSECH_API_KEY="tu_clave"
export OTX_API_KEY="tu_clave"          # opcional
export VT_API_KEY="tu_clave"           # opcional
export ABUSEIPDB_API_KEY="tu_clave"    # opcional
python main.py
```

## Estructura

```
├── .github/workflows/cti-update.yml   # cron: generar (solo lectura) + publicar (commit)
├── .github/workflows/pruebas.yml      # ruff + pytest en cada PR y push de código
├── .github/workflows/codeql.yml       # análisis de seguridad (Python, JS, Actions), semanal y en cada PR
├── main.py                            # orquestador
├── collectors.py                      # un colector por feed
├── enrich.py                          # fusión, estado histórico, GeoIP, reputación, score y gravedad
├── vulnerabilidades.py                # CVE de la semana: NVD, EPSS, KEV, GitHub Advisory, Exploit-DB, PoC-in-GitHub
├── avisos.py                          # avisos de fabricantes, CERT, exploits y noticias (26 feeds)
├── exportar.py                        # feed Atom, feed de MISP, histórico diario y alertas al webhook
├── utils.py                           # defang, export JSON/CSV, README autogenerado
├── index.html + assets/               # dashboard estático (Cloudflare Pages)
├── tests/                             # fusión, gravedad, prioridad de CVE, feeds, señales, MISP y alertas
└── data/                              # iocs, vulns y avisos (_latest.json), CSV, avisos.xml, historico.json y misp/
```
---

## 📊 Datos en vivo

<!-- CTI:START -->
**Última actualización:** 2026-12-18 12:04 UTC · **IOCs recolectados:** 3946 · **CVEs KEV recientes:** 42

### Últimos IOCs (defangueados, máx. 25)

| Score | Gravedad | IOC | Tipo | Amenaza | Fuente | Visto |
|---|---|---|---|---|---|---|
| 79 (alta) | alta | `176[.]65[.]132[.]66:38419` | ip:port | Mirai | ThreatFox | 2026-12-17 16:59:03 UTC |
| 75 (alta) | media | `102[.]220[.]160[.]173:10213` | ip:port | CECbot | ThreatFox | 2026-12-17 16:36:30 UTC |
| 75 (alta) | alta | `169[.]40[.]142[.]144:80` | ip:port | Unknown Stealer | ThreatFox | 2026-12-17 14:12:47 UTC |
| 74 (alta) | alta | `209[.]99[.]185[.]133:8443` | ip:port | Unknown Loader | ThreatFox | 2026-12-18 06:25:50 UTC |
| 74 (alta) | media | `45[.]148[.]10[.]183:8899` | ip:port | XMRIG | ThreatFox | 2026-12-18 06:25:46 UTC |
| 74 (alta) | alta | `102[.]135[.]110[.]21:8080` | ip:port | Mirai | ThreatFox | 2026-12-18 06:25:46 UTC |
| 71 (alta) | media | `130[.]12[.]183[.]238:443` | ip:port | Unknown malware | ThreatFox | 2026-12-18 08:23:19 UTC |
| 71 (alta) | media | `165[.]154[.]199[.]128:8787` | ip:port | Unknown malware | ThreatFox | 2026-12-18 08:22:44 UTC |
| 71 (alta) | media | `45[.]153[.]34[.]43:8082` | ip:port | Evilginx | ThreatFox | 2026-12-17 19:45:49 UTC |
| 68 (media) | alta | `77[.]239[.]124[.]172:19554` | ip:port | Mirai | ThreatFox | 2026-12-18 08:47:14 UTC |
| 68 (media) | alta | `77[.]239[.]124[.]175:9111` | ip:port | Mirai | ThreatFox | 2026-12-18 08:47:08 UTC |
| 68 (media) | media | `128[.]14[.]230[.]99:8787` | ip:port | Unknown malware | ThreatFox | 2026-12-18 00:28:54 UTC |
| 64 (media) | alta | `82[.]22[.]62[.]147:8080` | ip:port | Mirai | ThreatFox | 2026-12-18 06:25:48 UTC |
| 64 (media) | alta | `172[.]93[.]215[.]118` | ipv4 | Unknown Loader | ThreatFox, OTX | 2026-12-18 06:25:42 UTC |
| 63 (media) | media | `82[.]180[.]155[.]124:8787` | ip:port | Unknown malware | ThreatFox | 2026-12-17 16:20:20 UTC |
| 62 (media) | alta | `13be24b348c396da264a09ba371efb4dcaf862b443e13bb8ce94d54a589c4590` | filehash-sha256 | Mirai | ThreatFox | 2026-12-18 11:17:39 UTC |
| 62 (media) | alta | `20f708a02adb1a2f7a21e1d34f12444efabfefdc2e46dab8476ffad8b84689f8` | filehash-sha256 | Mirai | ThreatFox | 2026-12-18 11:17:37 UTC |
| 62 (media) | media | `34[.]74[.]249[.]208` | ipv4 | php.shin\_webshell | ThreatFox | 2026-12-18 11:02:18 UTC |
| 60 (media) | alta | `hxxp://31[.]220[.]40[.]22/~lahtipre/dwise/fre[.]php` | url | Loki Password Stealer (PWS) | ThreatFox | 2026-12-18 11:30:05 UTC |
| 58 (media) | alta | `hxxp://31[.]76[.]240[.]150:9099/qv3-bot-mips` | url | Mirai | ThreatFox | 2026-12-18 11:17:40 UTC |
| 58 (media) | alta | `hxxp://31[.]76[.]240[.]150:9099/qv3-bot-i686` | url | Mirai | ThreatFox | 2026-12-18 11:17:37 UTC |
| 58 (media) | alta | `170[.]84[.]133[.]235:41270` | ip:port | Mirai | ThreatFox | 2026-12-18 08:47:10 UTC |
| 58 (media) | media | `unan-zone[.]ink` | domain | SnappyClient | ThreatFox | 2026-12-18 06:26:31 UTC |
| 57 (media) | alta | `103[.]215[.]218[.]5:18676` | ip:port | NjRAT | ThreatFox | 2026-12-18 11:50:10 UTC |
| 57 (media) | media | `hxxp://snipca[.]usa[.]cc/mkv/panelnew/gate[.]php` | url | Pony | ThreatFox | 2026-12-18 11:50:05 UTC |

### CVEs explotados activamente (CISA KEV, últimos 14 días)

| CVE | Producto | Añadido | Ransomware |
|---|---|---|---|
| CVE-2026-151754 | Barracuda Networks Email Security Gateway (ESG) | 2026-12-17 | Unknown |
| CVE-2026-154269 | Drupal Core | 2026-12-17 | Unknown |
| CVE-2026-133146 | Ping Identity PingAM | 2026-12-17 | Unknown |
| CVE-2022-32793 | Apple Multiple Products | 2026-12-16 | Unknown |
| CVE-2022-26771 | Apple Multiple Products | 2026-12-16 | Unknown |
| CVE-2024-3157 | Google Chromium | 2026-12-16 | Unknown |
| CVE-2026-120017 | SAP NetWeaver AS ABAP and ABAP Platform | 2026-12-16 | Unknown |
| CVE-2025-29927 | Vercel Next.js | 2026-12-16 | Unknown |
| CVE-2026-86934 | Claris FileMaker Server | 2026-12-16 | Unknown |
| CVE-2026-58072 | Veeam Service Provider Console | 2026-12-16 | Unknown |
| CVE-2026-58073 | Veeam Service Provider Console | 2026-12-16 | Unknown |
| CVE-2026-41225 | F5 BIG-IP | 2026-12-16 | Unknown |
| CVE-2025-54249 | Adobe Experience Manager | 2026-12-16 | Unknown |
| CVE-2025-4576 | Liferay Portal and DXP | 2026-12-16 | Unknown |
| CVE-2025-4123 | Grafana Grafana | 2026-12-16 | Unknown |
| CVE-2025-4388 | Liferay Portal and DXP | 2026-12-16 | Unknown |
| CVE-2025-46337 | ADOdb ADOdb | 2026-12-16 | Unknown |
| CVE-2024-38474 | Apache HTTP Server | 2026-12-16 | Unknown |
| CVE-2024-25608 | Liferay Portal and DXP | 2026-12-16 | Unknown |
| CVE-2024-37152 | Argo Project Argo CD | 2026-12-16 | Unknown |
| CVE-2023-45648 | Apache Tomcat | 2026-12-16 | Unknown |
| CVE-2022-0342 | Zyxel Multiple Firewalls | 2026-12-16 | Unknown |
| CVE-2026-142383 | Fortinet FortiWeb | 2026-12-16 | Unknown |
| CVE-2026-131524 | Cisco Secure Firewall Adaptive Security Appliance (ASA) Software and Secure Firewall Threat Defense (FTD) Software | 2026-12-16 | Unknown |
| CVE-2026-145705 | Microsoft Windows | 2026-12-16 | Unknown |

### Avisos de seguridad de los últimos 7 días

**335** avisos de 26/26 fuentes (fabricantes, CERT, exploits y noticias) · **64** de algo que ya se explota · **9** de día cero · **23** sin parche

**Lo más citado:** CVE-2026-142748 (6 fuentes, KEV) · CVE-2026-145705 (6 fuentes, KEV) · CVE-2026-131524 (6 fuentes, KEV) · CVE-2026-105519 (5 fuentes, KEV) · CVE-2026-114938 (4 fuentes) · CVE-2026-127507 (3 fuentes) · CVE-2026-154269 (3 fuentes, KEV) · CVE-2026-111497 (2 fuentes, KEV)

| Fecha | Fuente | Aviso | Señales |
|---|---|---|---|
| 2026-12-18 | SecurityWeek | [Critical Ping Identity Vulnerability Exploited in Attacks](https://www.securityweek.com/critical-ping-identity-vulnerability-exploited-in-attacks/) | explotada, crítica |
| 2026-12-18 | BleepingComputer | [New Barracuda ESG vulnerability exploited in zero-day attacks](https://www.bleepingcomputer.com/news/security/barracuda-patches-security-gateway-zero-day-exploited-in-attacks/) | explotada, día cero |
| 2026-12-18 | SecurityWeek | [Second Anthropic-Found Drupal Flaw Comes Under Attack](https://www.securityweek.com/second-anthropic-found-drupal-flaw-comes-under-attack/) | explotada |
| 2026-12-18 | INCIBE-CERT | [Omisión de autenticación en Keycloak y Red Hat Single Sign-On](https://www.incibe.es/incibe-cert/alerta-temprana/avisos/omision-de-autenticacion-en-keycloak-y-red-hat-single-sign) | crítica |
| 2026-12-18 | INCIBE-CERT · industrial | [Múltiples vulnerabilidades en productos de Siemens](https://www.incibe.es/incibe-cert/alerta-temprana/avisos-sci/multiples-vulnerabilidades-en-productos-de-siemens-3) | explotada |
| 2026-12-18 | BleepingComputer | [SonicWall warns of critical SMA1000 flaw targeted in attacks](https://www.bleepingcomputer.com/news/security/sonicwall-warns-of-critical-sma1000-flaw-targeted-in-attacks/) | crítica |
| 2026-12-18 | SecurityWeek | [Barracuda Warns of Third Exploited ESG Vulnerability Since November](https://www.securityweek.com/barracuda-warns-of-third-exploited-esg-vulnerability-since-november/) | explotada, crítica |
| 2026-12-18 | INCIBE-CERT | [Desbordamiento de búfer en CI Server de Yokogawa](https://www.incibe.es/incibe-cert/alerta-temprana/avisos/desbordamiento-de-bufer-en-ci-server-de-yokogawa) | explotada |
| 2026-12-18 | INCIBE-CERT | [Múltiples vulnerabilidades en productos de Mitel](https://www.incibe.es/incibe-cert/alerta-temprana/avisos/multiples-vulnerabilidades-en-productos-de-mitel-1) | explotada |
| 2026-12-18 | The Hacker News | [CISA Flags 21 Flaws Under Active Attack, Including PingAM, Barracuda ESG, and Drupal](https://thehackernews.com/2026/12/cisa-flags-21-flaws-under-active-attack.html) | explotada, crítica |
| 2026-12-18 | The Hacker News | [Hackers Exploit Two More Acronis Backup Flaws in cPanel Privilege Escalation Attacks](https://thehackernews.com/2026/12/hackers-exploit-two-more-acronis-backup.html) | explotada |
| 2026-12-18 | The Hacker News | [Critical ServiceNow AI Platform Bug Exploited in Attacks Allows Unauthenticated Code Execution](https://thehackernews.com/2026/12/critical-servicenow-ai-platform-bug.html) | explotada, crítica |
| 2026-12-18 | The Hacker News | [SonicWall Warns of Suspected Exploitation Attempts Targeting Critical SMA 1000 Vulnerability](https://thehackernews.com/2026/12/sonicwall-warns-of-suspected.html) | crítica |
| 2026-12-18 | The Hacker News | [Critical VMware Flaws Could Enable VM Escape and Arbitrary Code Execution on Hosts](https://thehackernews.com/2026/12/four-critical-vmware-flaws-could-enable.html) | crítica |
| 2026-12-18 | Ubuntu | [USN-9884-1: Perl vulnerabilities](https://ubuntu.com/security/notices/USN-9884-1) | crítica |
| 2026-12-17 | The Hacker News | [Critical Node.js 26 JSON.parse Flaw Could Allow Unauthenticated Remote Code Execution](https://thehackernews.com/2026/12/critical-nodejs-26-jsonparse-flaw-could.html) | crítica |
| 2026-12-17 | Google Chrome | [Extended Stable Update for Desktop](http://chromereleases.googleblog.com/2026/12/extended-stable-update-for-desktop_01884818848.html) | crítica |
| 2026-12-17 | Google Chrome | [Long Term Support Channel Update for ChromeOS](http://chromereleases.googleblog.com/2026/12/long-term-support-channel-update-for.html) | crítica |
| 2026-12-17 | The Hacker News | [ThreatsDay: 18-Second Account Hijack, AI-Powered Bank Hacks, 100+ Critical Flaws and 17 More Stories](https://thehackernews.com/2026/12/threatsday-18-second-account-hijack-ai.html) | crítica |
| 2026-12-17 | SecurityWeek | [PHP Security Updates Resolve Critical Code Execution Vulnerabilities](https://www.securityweek.com/php-security-updates-resolve-critical-code-execution-vulnerabilities/) | crítica |
| 2026-12-17 | BleepingComputer | [PHP fixes two critical RCE flaws in Apache mod\_php](https://www.bleepingcomputer.com/news/security/php-fixes-two-critical-rce-flaws-in-apache-mod-php/) | crítica |
| 2026-12-17 | The Hacker News | [PHP Patches 5 Critical Flaws, Including Decades-Old Command Execution Bugs in Its Apache Module](https://thehackernews.com/2026/12/php-patches-four-potential-rce-flaws.html) | crítica |
| 2026-12-17 | BleepingComputer | [Hackers now exploit max-severity SAP NetWeaver flaw in attacks](https://www.bleepingcomputer.com/news/security/hackers-now-exploit-max-severity-sap-netweaver-flaw-in-attacks/) | explotada |
| 2026-12-17 | Segu-Info | [Vulnerabilidad crítica en VPN Cisco ASA y FTD (CVE-2026-131524 - CVSS 10 de 10)](http://blog.segu-info.com.ar/2026/12/vulnerabilidad-critica-de-vpn-cisco-asa.html) | explotada, día cero, sin parche, crítica |
| 2026-12-17 | CISA | [CISA Adds Three Known Exploited Vulnerabilities to Catalog](https://www.cisa.gov/news-events/alerts/2026/12/17/cisa-adds-three-known-exploited-vulnerabilities-catalog) | explotada, crítica |

### Vulnerabilidades de los últimos 7 días

**4696** CVE publicados · **4** ya explotados · **95** urgentes · **448** con CVSS ≥ 9 · **318** paquetes maliciosos en los registros · **0** con exploit en Exploit-DB · **4** explotados desde el primer día

Prioridad: *explotada* (CISA KEV o SSVC «active») > *urgente* (EPSS ≥ 10 %, o CVSS ≥ 9 con EPSS ≥ 1 % o prueba de concepto) > *alta* (CVSS ≥ 7, percentil EPSS ≥ 90 o PoC). Un exploit de Exploit-DB cuenta como prueba de concepto.

| Prioridad | CVE | Fabricante | CVSS | EPSS | Publicado |
|---|---|---|---|---|---|
| explotada | CVE-2026-131524 | Cisco | 10.0 | 9.4 % | 2026-12-16 |
| explotada | CVE-2026-151754 | Barracuda Networks | 9.8 | 1.1 % | 2026-12-16 |
| explotada | CVE-2026-133146 | Ping Identity | 9.5 | — | 2026-12-17 |
| explotada | CVE-2026-154269 | Drupal | 5.3 | — | 2026-12-17 |
| urgente | CVE-2026-151073 | D-Link | 9.3 | 5.2 % | 2026-12-13 |
| urgente | CVE-2026-151154 | — | 9.3 | 4.7 % | 2026-12-14 |
| urgente | CVE-2026-91031 | — | 9.3 | 3.7 % | 2026-12-11 |
| urgente | CVE-2026-151105 | — | 9.3 | 3.7 % | 2026-12-14 |
| urgente | CVE-2026-83529 | WordPress (plugins) | 9.8 | 3.3 % | 2026-12-15 |
| urgente | CVE-2026-150428 | — | 9.4 | 3.3 % | 2026-12-12 |
| urgente | CVE-2026-152163 | D-Link | 10.0 | 3.0 % | 2026-12-15 |
| urgente | CVE-2026-151118 | Trendnet | 9.3 | 2.9 % | 2026-12-14 |
| urgente | CVE-2026-151302 | Tenda | 10.0 | 2.8 % | 2026-12-14 |
| urgente | CVE-2026-153349 | Tenda | 10.0 | 2.7 % | 2026-12-16 |
| urgente | CVE-2026-153405 | Tenda | 10.0 | 2.7 % | 2026-12-16 |
| urgente | CVE-2026-132226 | — | 9.2 | 2.6 % | 2026-12-11 |
| urgente | CVE-2026-152164 | D-Link | 10.0 | 2.5 % | 2026-12-15 |
| urgente | CVE-2026-151104 | — | 9.3 | 2.3 % | 2026-12-14 |
| urgente | CVE-2026-152161 | — | 9.3 | 2.3 % | 2026-12-15 |
| urgente | CVE-2026-152160 | — | 10.0 | 2.3 % | 2026-12-15 |
| urgente | CVE-2026-152162 | Trendnet | 9.4 | 2.1 % | 2026-12-15 |
| urgente | CVE-2026-121566 | WordPress (plugins) | 9.8 | 2.1 % | 2026-12-16 |
| urgente | CVE-2026-112349 | — | 9.3 | 2.0 % | 2026-12-15 |
| urgente | CVE-2026-135912 | Apache | 9.8 | 1.9 % | 2026-12-14 |
| urgente | CVE-2026-154160 | D-Link | 9.3 | 1.9 % | 2026-12-16 |

### Lenguajes (registros de paquetes, últimos 7 días)

| Lenguaje | Estado | Paquetes maliciosos | Avisos críticos / altos |
|---|---|---|---|
| JavaScript / TypeScript (npm) | 🔴 paquetes maliciosos | 276 | 5 / 20 |
| Python (PyPI) | 🔴 paquetes maliciosos | 26 | 1 / 5 |
| Java / Kotlin (Maven) | 🟡 avisos altos | 0 | 0 / 3 |
| .NET (C#) (NuGet) | 🔴 el lenguaje se explota | 0 | 2 / 6 |
| PHP (Packagist) | 🟠 avisos críticos | 0 | 1 / 2 |
| Go (Go modules) | 🔴 paquetes maliciosos | 4 | 2 / 5 |
| Rust (crates.io) | 🟡 avisos altos | 0 | 0 / 2 |
| Ruby (RubyGems) | 🔴 paquetes maliciosos | 12 | 0 / 0 |
| Erlang / Elixir (Hex) | 🟡 avisos altos | 0 | 0 / 3 |
| Dart / Flutter (pub.dev) | 🟢 sin alertas | 0 | 0 / 0 |
| Swift (SwiftPM) | 🟢 sin alertas | 0 | 0 / 0 |
| GitHub Actions (Marketplace) | 🟢 sin alertas | 0 | 0 / 0 |

### Sistemas

| Sistema | Estado | CVE nuevos | CVSS ≥ 9 | En KEV (30 días) |
|---|---|---|---|---|
| Aplicaciones web y CMS | 🔴 explotación activa | 1115 | 57 | 11 |
| Linux | 🔴 explotación activa | 542 | 31 | 2 |
| Software empresarial | 🔴 explotación activa | 485 | 61 | 9 |
| Apple (macOS · iOS) | 🔴 explotación activa | 344 | 39 | 2 |
| Red, VPN y firewalls | 🔴 explotación activa | 27 | 7 | 12 |
| Virtualización y nube | 🔴 explotación activa | 67 | 6 | 3 |
| Navegadores | 🔴 explotación activa | 258 | 60 | 1 |
| Windows y Microsoft | 🔴 explotación activa | 42 | 2 | 4 |
| Lenguajes y entornos de ejecución | 🔴 explotación activa | 0 | 0 | 1 |
| Otros | 🔴 explotación activa | 1497 | 134 | 26 |
| Routers domésticos, IoT y cámaras | 🟠 riesgo alto | 80 | 29 | 0 |
| Librerías de código abierto | 🟠 riesgo alto | 105 | 13 | 0 |
| IA y agentes (LLM · MCP) | 🟠 riesgo alto | 54 | 5 | 0 |
| Industrial (OT · ICS) | 🟠 riesgo alto | 7 | 3 | 0 |
| Android | 🟠 riesgo alto | 5 | 1 | 0 |
| Servidores y servicios | 🟢 vigilar | 68 | 0 | 0 |
<!-- CTI:END -->
