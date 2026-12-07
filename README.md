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
**Última actualización:** 2026-12-07 18:20 UTC · **IOCs recolectados:** 3124 · **CVEs KEV recientes:** 24

### Últimos IOCs (defangueados, máx. 25)

| Score | Gravedad | IOC | Tipo | Amenaza | Fuente | Visto |
|---|---|---|---|---|---|---|
| 72 (alta) | media | `176[.]65[.]132[.]248:443` | ip:port | Poseidon | ThreatFox | 2026-12-07 07:00:37 UTC |
| 71 (alta) | media | `151[.]245[.]112[.]24:80` | ip:port | Unknown malware | ThreatFox | 2026-12-06 18:41:36 UTC |
| 69 (media) | alta | `hxxps://microsofttelemetryservices[.]st/api/payload/exe` | url | Unknown Stealer | ThreatFox, URLhaus | 2026-12-07 17:50:58 UTC |
| 68 (media) | media | `hxxp://182[.]16[.]98[.]93:2333/?a=m64&h=182[.]16[.]98[.]93&t=tcp_&p=2333` | url | VShell | ThreatFox, URLhaus | 2026-12-07 17:50:46 UTC |
| 68 (media) | media | `hxxp://182[.]16[.]98[.]93:2333/?a=d64&h=182[.]16[.]98[.]93&t=tcp_&p=2333` | url | VShell | ThreatFox, URLhaus | 2026-12-07 17:50:46 UTC |
| 68 (media) | media | `hxxp://182[.]16[.]98[.]93:2333/?a=a64&h=182[.]16[.]98[.]93&t=tcp_&p=2333` | url | VShell | ThreatFox, URLhaus | 2026-12-07 17:50:44 UTC |
| 68 (media) | media | `hxxp://182[.]16[.]98[.]93:2333/?a=l32&h=182[.]16[.]98[.]93&t=tcp_&p=2333` | url | VShell | ThreatFox, URLhaus | 2026-12-07 17:50:44 UTC |
| 68 (media) | media | `35[.]187[.]123[.]7` | ipv4 | php.shin\_webshell | ThreatFox | 2026-12-06 18:32:09 UTC |
| 68 (media) | media | `207[.]175[.]162[.]185` | ipv4 | php.shin\_webshell | ThreatFox | 2026-12-06 18:32:05 UTC |
| 68 (media) | media | `35[.]194[.]255[.]144` | ipv4 | php.shin\_webshell | ThreatFox | 2026-12-06 18:31:55 UTC |
| 68 (media) | media | `34[.]13[.]146[.]200` | ipv4 | php.shin\_webshell | ThreatFox | 2026-12-06 18:31:46 UTC |
| 68 (media) | media | `34[.]173[.]169[.]228` | ipv4 | php.shin\_webshell | ThreatFox | 2026-12-06 18:31:36 UTC |
| 68 (media) | media | `34[.]154[.]96[.]235` | ipv4 | php.shin\_webshell | ThreatFox | 2026-12-06 18:31:27 UTC |
| 68 (media) | media | `34[.]163[.]218[.]27` | ipv4 | php.shin\_webshell | ThreatFox | 2026-12-06 18:31:17 UTC |
| 68 (media) | media | `34[.]163[.]22[.]28` | ipv4 | php.shin\_webshell | ThreatFox | 2026-12-06 18:31:13 UTC |
| 68 (media) | media | `34[.]62[.]178[.]133` | ipv4 | php.shin\_webshell | ThreatFox | 2026-12-06 18:31:03 UTC |
| 68 (media) | media | `34[.]14[.]117[.]108` | ipv4 | php.shin\_webshell | ThreatFox | 2026-12-06 18:30:59 UTC |
| 68 (media) | media | `34[.]78[.]241[.]220` | ipv4 | php.shin\_webshell | ThreatFox | 2026-12-06 18:30:30 UTC |
| 68 (media) | media | `34[.]62[.]28[.]78` | ipv4 | php.shin\_webshell | ThreatFox | 2026-12-06 18:30:26 UTC |
| 68 (media) | media | `104[.]154[.]244[.]42` | ipv4 | php.shin\_webshell | ThreatFox | 2026-12-06 18:29:52 UTC |
| 67 (media) | alta | `hxxps://setorderta[.]rest/d/f1haw25` | url | Unknown Stealer | ThreatFox, URLhaus | 2026-12-07 17:50:56 UTC |
| 67 (media) | alta | `hxxps://setorderta[.]rest/d/g1ebjwp` | url | Unknown Stealer | ThreatFox, URLhaus | 2026-12-07 17:50:55 UTC |
| 67 (media) | media | `hxxp://199[.]187[.]25[.]100:52660/?a=l32&h=199[.]187[.]25[.]100&t=ws_&p=52660` | url | VShell | ThreatFox, URLhaus | 2026-12-07 17:50:49 UTC |
| 66 (media) | alta | `25cba5208843789ce663a086457d968b2563e6d882e5e2ca853c002a6323ed9b` | filehash-sha256 | Unknown Loader | ThreatFox | 2026-12-07 18:02:49 UTC |
| 66 (media) | media | `hxxp://121[.]196[.]227[.]84:8084/?a=m64&h=121[.]196[.]227[.]84&t=ws_&p=8084` | url | VShell | ThreatFox, URLhaus | 2026-12-07 17:50:54 UTC |

### CVEs explotados activamente (CISA KEV, últimos 14 días)

| CVE | Producto | Añadido | Ransomware |
|---|---|---|---|
| CVE-2026-139934 | Microsoft Azure API Management (APIM) | 2026-12-04 | Unknown |
| CVE-2026-80325 | Ping Identity PingIDM | 2026-12-04 | Unknown |
| CVE-2026-80326 | Ping Identity PingIDM | 2026-12-04 | Unknown |
| CVE-2026-87887 | Acronis Acronis Backup | 2026-12-03 | Unknown |
| CVE-2026-125160 | TYPO3 TYPO3 CMS | 2026-11-30 | Unknown |
| CVE-2026-61500 | Rejetto HTTP File Server (HFS) | 2026-11-30 | Unknown |
| CVE-2026-120705 | OSGeo GeoServer | 2026-11-27 | Unknown |
| CVE-2026-129243 | OSGeo GeoServer | 2026-11-27 | Unknown |
| CVE-2026-136716 | Drupal Core | 2026-11-27 | Unknown |
| CVE-2026-103406 | Hewlett Packard Enterprise (HPE) Juniper Session Smart Conductor and Session Smart Router | 2026-11-25 | Unknown |
| CVE-2026-133469 | Vates Xen Orchestra | 2026-11-25 | Unknown |
| CVE-2025-41450 | Danfoss AK-SM 800A Series | 2026-11-25 | Unknown |
| CVE-2023-25914 | Danfoss AK-SM 800A Series | 2026-11-25 | Unknown |
| CVE-2023-25915 | Danfoss AK-SM 800A Series | 2026-11-25 | Unknown |
| CVE-2026-133324 | Mitel MiCollab | 2026-11-25 | Unknown |
| CVE-2026-133275 | Mitel MiCollab | 2026-11-25 | Unknown |
| CVE-2026-133311 | Mitel MiCollab | 2026-11-25 | Unknown |
| CVE-2026-133303 | Mitel MiCollab | 2026-11-25 | Unknown |
| CVE-2026-133323 | Mitel MiCollab | 2026-11-25 | Unknown |
| CVE-2026-132224 | Optimizely Web Experimentation | 2026-11-24 | Unknown |
| CVE-2026-131914 | Idunno AntiCsrf | 2026-11-24 | Unknown |
| CVE-2026-132165 | Drupal Core | 2026-11-24 | Unknown |
| CVE-2026-133968 | Project MONAI MONAI Label | 2026-11-23 | Unknown |
| CVE-2026-134624 | N-able MailAssure | 2026-11-23 | Unknown |

### Avisos de seguridad de los últimos 7 días

**251** avisos de 26/26 fuentes (fabricantes, CERT, exploits y noticias) · **36** de algo que ya se explota · **6** de día cero · **12** sin parche

**Lo más citado:** CVE-2026-139934 (5 fuentes, KEV) · CVE-2026-145693 (5 fuentes) · CVE-2026-111497 (3 fuentes, KEV) · CVE-2026-114938 (3 fuentes) · CVE-2026-136858 (3 fuentes) · CVE-2026-125130 (2 fuentes) · CVE-2026-125812 (2 fuentes) · CVE-2026-128050 (2 fuentes)

| Fecha | Fuente | Aviso | Señales |
|---|---|---|---|
| 2026-12-07 | CERT-EU | [2026-023: Critical Zero-Day Vulnerability in Microsoft Exchange Server](https://cert.europa.eu/publications/security-advisories/2026-023/) | día cero, crítica |
| 2026-12-07 | Segu-Info | [Vulnerabilidad Zero-Day en Microsoft Exchange (CVE-2026-145693), bajo ataque activo y sin parche disponible](http://blog.segu-info.com.ar/2026/12/vulnerabilidad-zero-day-en-microsoft.html) | explotada, día cero, sin parche |
| 2026-12-07 | The Hacker News | [The Detection Gap AI-driven Attackers Are Exploiting—And How to Close It](https://thehackernews.com/2026/12/the-detection-gap-ai-driven-attackers.html) | explotada |
| 2026-12-07 | The Hacker News | [TeamViewer Warns of Critical CVSS 10.0 Flaw That Could Allow Remote Code Execution](https://thehackernews.com/2026/12/teamviewer-warns-of-critical-cvss-100.html) | crítica |
| 2026-12-07 | SecurityWeek | [CISA Adds Exploited Azure API Management Vulnerability to KEV](https://www.securityweek.com/cisa-adds-exploited-azure-api-management-vulnerability-to-kev/) | explotada, crítica |
| 2026-12-07 | SecurityWeek | [Critical PingIDM Vulnerabilities Exploited in Attacks](https://www.securityweek.com/critical-pingidm-vulnerabilities-exploited-in-attacks/) | explotada, crítica |
| 2026-12-07 | BleepingComputer | [CISA warns of actively exploited Microsoft Azure vulnerability](https://www.bleepingcomputer.com/news/security/cisa-warns-of-actively-exploited-microsoft-azure-vulnerability/) | explotada, crítica |
| 2026-12-07 | Microsoft | [CVE-2023-44487 MITRE: CVE-2023-44487 HTTP/2 Rapid Reset Attack](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2023-44487) | explotada |
| 2026-12-07 | BleepingComputer | [Microsoft warns of Exchange Server zero-day exploited in attacks](https://www.bleepingcomputer.com/news/security/microsoft-warns-of-exchange-server-zero-day-exploited-in-attacks/) | explotada, día cero |
| 2026-12-07 | The Hacker News | [Patchwork Hackers Target 123 Organizations in Espionage Campaigns Using BADNEWS Backdoor](https://thehackernews.com/2026/12/patchwork-hackers-target-123.html) | explotada |
| 2026-12-07 | SecurityWeek | [Microsoft Warns of Exploited Exchange Zero-Day](https://www.securityweek.com/microsoft-warns-of-exploited-exchange-zero-day/) | explotada, día cero |
| 2026-12-07 | The Hacker News | [New Microsoft Exchange Zero-Day CVE-2026-145693 Under Active Attack with No Patch Available](https://thehackernews.com/2026/12/new-microsoft-exchange-zero-day-cve.html) | día cero, sin parche |
| 2026-12-07 | The Hacker News | [Apache Warns of Critical 9.8-Rated Submarine Vulnerability With No Patch Planned](https://thehackernews.com/2026/12/apache-warns-of-critical-98-rated.html) | sin parche, crítica |
| 2026-12-06 | Microsoft | [Chromium: CVE-2025-6558 Incorrect validation of untrusted input in ANGLE and GPU](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2025-6558) | explotada |
| 2026-12-06 | Microsoft | [CVE-2026-111497 Google: CVE-2026-111497 Buffer overflow vulnerability in the Brotli decoder](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-111497) | explotada |
| 2026-12-05 | The Hacker News | [Hackers Exploit 10 Veeam and OpenEMR Vulnerabilities in Active Cyberattacks](https://thehackernews.com/2026/12/hackers-exploit-10-veeam-and-openemr.html) | explotada |
| 2026-12-05 | The Hacker News | [CISA Warns of 3 Critical PingIDM and Azure API Management Flaws Under Active Exploitation](https://thehackernews.com/2026/12/cisa-warns-of-3-critical-pingidm-and.html) | explotada, crítica |
| 2026-12-04 | BleepingComputer | [Critical JetBrains TeamCity flaw exploited to hijack build agents](https://www.bleepingcomputer.com/news/security/critical-jetbrains-teamcity-flaw-exploited-to-hijack-build-agents/) | crítica |
| 2026-12-04 | The Hacker News | [Hackers Target Russia and Belarus With EAGERBEE Backdoor Featuring 52-Command Spy Plugin](https://thehackernews.com/2026/12/hackers-target-russia-and-belarus-with.html) | explotada |
| 2026-12-04 | CISA | [CISA Adds Three Known Exploited Vulnerabilities to Catalog](https://www.cisa.gov/news-events/alerts/2026/12/04/cisa-adds-three-known-exploited-vulnerabilities-catalog) | explotada, crítica |
| 2026-12-04 | SecurityWeek | [JetBrains TeamCity Vulnerability Exploited One Day After Disclosure](https://www.securityweek.com/jetbrains-teamcity-vulnerability-exploited-one-day-after-disclosure/) | crítica |
| 2026-12-04 | BleepingComputer | [Hackers now exploiting critical Veeam flaws patched in August](https://www.bleepingcomputer.com/news/security/hackers-now-exploiting-critical-veeam-flaws-patched-in-august/) | explotada, crítica |
| 2026-12-04 | INCIBE-CERT | [Múltiples vulnerabilidades en productos de Mitel](https://www.incibe.es/incibe-cert/alerta-temprana/avisos/multiples-vulnerabilidades-en-productos-de-mitel-0) | explotada |
| 2026-12-04 | INCIBE-CERT | [Múltiples vulnerabilidades en Central Management System de Synology](https://www.incibe.es/incibe-cert/alerta-temprana/avisos/multiples-vulnerabilidades-en-central-management-system-de-synology) | crítica |
| 2026-12-04 | INCIBE-CERT · industrial | [Desbordamiento de búfer en productos de B&amp;R](https://www.incibe.es/incibe-cert/alerta-temprana/avisos-sci/desbordamiento-de-bufer-en-productos-de-br) | explotada |

### Vulnerabilidades de los últimos 7 días

**4819** CVE publicados · **4** ya explotados · **83** urgentes · **261** con CVSS ≥ 9 · **761** paquetes maliciosos en los registros · **0** con exploit en Exploit-DB · **2** explotados desde el primer día

Prioridad: *explotada* (CISA KEV o SSVC «active») > *urgente* (EPSS ≥ 10 %, o CVSS ≥ 9 con EPSS ≥ 1 % o prueba de concepto) > *alta* (CVSS ≥ 7, percentil EPSS ≥ 90 o PoC). Un exploit de Exploit-DB cuenta como prueba de concepto.

| Prioridad | CVE | Fabricante | CVSS | EPSS | Publicado |
|---|---|---|---|---|---|
| explotada | CVE-2026-80325 | Ping Identity | 9.9 | 3.1 % | 2026-12-02 |
| explotada | CVE-2026-139934 | Microsoft | 9.8 | 2.8 % | 2026-12-04 |
| explotada | CVE-2026-80326 | Ping Identity | 8.8 | 2.5 % | 2026-12-02 |
| explotada | CVE-2026-87887 | Acronis | 7.5 | 1.8 % | 2026-12-03 |
| urgente | CVE-2026-125682 | — | 8.8 | 23.5 % | 2026-12-02 |
| urgente | CVE-2026-121827 | — | 9.8 | 9.4 % | 2026-12-04 |
| urgente | CVE-2026-125615 | — | 9.3 | 5.3 % | 2026-12-01 |
| urgente | CVE-2026-143935 | Edimax | 9.1 | 3.8 % | 2026-12-03 |
| urgente | CVE-2026-143883 | Edimax | 9.1 | 3.3 % | 2026-12-03 |
| urgente | CVE-2026-118323 | — | 9.3 | 3.3 % | 2026-12-04 |
| urgente | CVE-2026-142709 | Trendnet | 9.1 | 3.3 % | 2026-12-03 |
| urgente | CVE-2026-144993 | TOTOLINK | 9.9 | 2.7 % | 2026-12-05 |
| urgente | CVE-2026-145771 | Edimax | 10.0 | 2.6 % | 2026-12-07 |
| urgente | CVE-2026-145770 | Edimax | 9.3 | 2.6 % | 2026-12-07 |
| urgente | CVE-2026-144990 | TOTOLINK | 10.0 | 2.6 % | 2026-12-05 |
| urgente | CVE-2026-144994 | TOTOLINK | 10.0 | 2.6 % | 2026-12-05 |
| urgente | CVE-2026-145769 | Edimax | 10.0 | 2.6 % | 2026-12-07 |
| urgente | CVE-2026-145768 | Edimax | 9.3 | 2.1 % | 2026-12-07 |
| urgente | CVE-2026-145767 | Edimax | 10.0 | 2.1 % | 2026-12-07 |
| urgente | CVE-2026-145858 | Edimax | 10.0 | 2.1 % | 2026-12-07 |
| urgente | CVE-2026-121835 | IBM | 9.8 | 2.1 % | 2026-12-03 |
| urgente | CVE-2026-93646 | — | 9.8 | 2.1 % | 2026-12-03 |
| urgente | CVE-2026-137330 | — | 9.3 | 1.9 % | 2026-12-02 |
| urgente | CVE-2026-140097 | Código abierto (GitHub) | 9.1 | 1.8 % | 2026-11-30 |
| urgente | CVE-2026-77526 | Código abierto (GitHub) | 9.9 | 1.8 % | 2026-12-04 |

### Lenguajes (registros de paquetes, últimos 7 días)

| Lenguaje | Estado | Paquetes maliciosos | Avisos críticos / altos |
|---|---|---|---|
| JavaScript / TypeScript (npm) | 🔴 paquetes maliciosos | 701 | 2 / 58 |
| Python (PyPI) | 🔴 paquetes maliciosos | 43 | 2 / 13 |
| Java / Kotlin (Maven) | 🟡 avisos altos | 0 | 0 / 4 |
| .NET (C#) (NuGet) | 🔴 paquetes maliciosos | 4 | 0 / 0 |
| PHP (Packagist) | 🟠 avisos críticos | 0 | 2 / 17 |
| Go (Go modules) | 🔴 paquetes maliciosos | 1 | 5 / 19 |
| Rust (crates.io) | 🟡 avisos altos | 0 | 0 / 2 |
| Ruby (RubyGems) | 🔴 paquetes maliciosos | 12 | 1 / 5 |
| Erlang / Elixir (Hex) | 🟢 sin alertas | 0 | 0 / 0 |
| Dart / Flutter (pub.dev) | 🟢 sin alertas | 0 | 0 / 0 |
| Swift (SwiftPM) | 🟡 avisos altos | 0 | 0 / 2 |
| GitHub Actions (Marketplace) | 🟡 avisos altos | 0 | 0 / 1 |

### Sistemas

| Sistema | Estado | CVE nuevos | CVSS ≥ 9 | En KEV (30 días) |
|---|---|---|---|---|
| Aplicaciones web y CMS | 🔴 explotación activa | 1137 | 57 | 5 |
| Software empresarial | 🔴 explotación activa | 230 | 19 | 4 |
| Red, VPN y firewalls | 🔴 explotación activa | 48 | 11 | 6 |
| Windows y Microsoft | 🔴 explotación activa | 40 | 6 | 2 |
| Servidores y servicios | 🔴 explotación activa | 10 | 1 | 1 |
| Virtualización y nube | 🔴 explotación activa | 140 | 4 | 2 |
| Navegadores | 🔴 explotación activa | 5 | 1 | 1 |
| Otros | 🔴 explotación activa | 1572 | 90 | 24 |
| Routers domésticos, IoT y cámaras | 🟠 riesgo alto | 58 | 23 | 0 |
| Librerías de código abierto | 🟠 riesgo alto | 282 | 19 | 0 |
| Linux | 🟠 riesgo alto | 1149 | 14 | 0 |
| IA y agentes (LLM · MCP) | 🟠 riesgo alto | 44 | 6 | 0 |
| Android | 🟠 riesgo alto | 90 | 8 | 0 |
| Industrial (OT · ICS) | 🟠 riesgo alto | 6 | 2 | 0 |
| Apple (macOS · iOS) | 🟢 vigilar | 8 | 0 | 0 |
<!-- CTI:END -->
