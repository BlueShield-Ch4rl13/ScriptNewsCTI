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
| **alta** | CVSS ≥ 9; CVSS ≥ 7 con percentil EPSS ≥ 75 o *automatizable* según SSVC (explotable a escala); percentil EPSS ≥ 90; o prueba de concepto. Un CVSS de 7 a 8,9 sin ninguna de esas señales queda en *media* |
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
| Feed de MISP | `https://cti.carlosvillalbalagos.com/data/misp` | Los IOCs en formato «MISP Feed»: `manifest.json`, un evento por día y `hashes.csv`. El evento del día suma los IOCs de cada ejecución sin repetir; los de más de 7 días se retiran. `ip:port` → `ip-dst\|port`; los hashes → `md5`/`sha1`/`sha256`; `to_ids` en los hashes con score ≥ 50 y en IP, dominios y URL con score ≥ 60: con una sola fuente y sin AbuseIPDB ni VirusTotal no pasan de 55, así que solo van a un IDS los que alguien más ha confirmado |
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

## Cómo está hecho

El código de este proyecto está escrito con ayuda de IA (Claude); desde octubre de 2026 los commits lo indican con `Co-Authored-By`. Las decisiones de diseño y su validación son responsabilidad mía.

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
**Última actualización:** 2026-12-13 07:29 UTC · **IOCs recolectados:** 1934 · **CVEs KEV recientes:** 18

### Últimos IOCs (defangueados, máx. 25)

| Score | Gravedad | IOC | Tipo | Amenaza | Fuente | Visto |
|---|---|---|---|---|---|---|
| 75 (alta) | media | `77[.]239[.]124[.]16:29527` | ip:port | Unknown malware | ThreatFox | 2026-12-12 15:14:50 UTC |
| 75 (alta) | media | `77[.]239[.]124[.]19:9111` | ip:port | Unknown malware | ThreatFox | 2026-12-12 14:13:00 UTC |
| 74 (alta) | media | `74[.]148[.]56[.]37:4444` | ip:port | Unknown malware | ThreatFox | 2026-12-12 15:14:50 UTC |
| 73 (alta) | media | `8524fbc0d73e711e69d60c64f1f1b7bef35c986705880643dd4d5e17779e586d` | filehash-sha256 | Unknown malware | ThreatFox | 2026-12-13 07:14:48 UTC |
| 71 (alta) | media | `77[.]239[.]124[.]166:29527` | ip:port | Unknown malware | ThreatFox | 2026-12-12 15:16:31 UTC |
| 71 (alta) | media | `45[.]156[.]87[.]102:6621` | ip:port | Unknown malware | ThreatFox | 2026-12-12 15:16:31 UTC |
| 68 (media) | media | `94[.]183[.]156[.]61:3000` | ip:port | Unknown malware | ThreatFox | 2026-12-13 07:11:28 UTC |
| 65 (media) | media | `5291c6505d50e3d5797084929f250adddcc36f926bbe1bcf56af46c3bdae513c` | filehash-sha256 | Unknown malware | ThreatFox | 2026-12-13 07:14:50 UTC |
| 65 (media) | media | `45[.]195[.]192[.]39:8443` | ip:port | Unknown malware | ThreatFox | 2026-12-12 16:21:06 UTC |
| 64 (media) | media | `139[.]59[.]69[.]197:50488` | ip:port | Potassium | ThreatFox | 2026-12-12 10:04:57 UTC |
| 62 (media) | media | `32265dba6092b3a07215cf747b4b74b5102c71121dbc517b536d1c8a2dc6e067` | filehash-sha256 | Unknown malware | ThreatFox | 2026-12-13 07:14:50 UTC |
| 62 (media) | alta | `112[.]226[.]15[.]183:43553` | ip:port | Mirai | ThreatFox | 2026-12-13 07:10:23 UTC |
| 61 (media) | media | `168[.]144[.]121[.]91:50488` | ip:port | Potassium | ThreatFox | 2026-12-12 10:04:58 UTC |
| 60 (media) | alta | `36[.]50[.]177[.]178:8848` | ip:port | DCRat | ThreatFox | 2026-12-12 14:13:15 UTC |
| 60 (media) | media | `8[.]216[.]57[.]61:8787` | ip:port | Unknown malware | ThreatFox | 2026-12-12 14:13:02 UTC |
| 59 (media) | alta | `178[.]236[.]240[.]142:1312` | ip:port | Mirai | ThreatFox | 2026-12-13 07:10:00 UTC |
| 58 (media) | media | `206[.]71[.]148[.]17:8080` | ip:port | Unknown malware | ThreatFox | 2026-12-13 07:11:30 UTC |
| 58 (media) | alta | `85[.]155[.]182[.]44:9375` | ip:port | Mirai | ThreatFox | 2026-12-13 07:10:12 UTC |
| 58 (media) | media | `68[.]183[.]11[.]109:50341` | ip:port | Potassium | ThreatFox | 2026-12-12 10:04:58 UTC |
| 57 (media) | media | `198[.]211[.]100[.]122:80` | ip:port | Unknown malware | ThreatFox | 2026-12-13 07:14:53 UTC |
| 56 (media) | alta | `themiamicarwash[.]com` | domain | Unknown Stealer | ThreatFox | 2026-12-13 07:14:57 UTC |
| 56 (media) | media | `hxxp://198[.]211[.]100[.]122/d[.]exe` | url | Unknown malware | ThreatFox | 2026-12-13 07:14:51 UTC |
| 56 (media) | media | `hxxp://198[.]211[.]100[.]122/mrsx[.]exe` | url | Unknown malware | ThreatFox | 2026-12-13 07:14:49 UTC |
| 56 (media) | media | `159[.]223[.]87[.]220:8443` | ip:port | Unknown malware | ThreatFox | 2026-12-13 07:14:31 UTC |
| 56 (media) | media | `77[.]239[.]124[.]183:8080` | ip:port | Unknown malware | ThreatFox | 2026-12-13 07:10:05 UTC |

### CVEs explotados activamente (CISA KEV, últimos 14 días)

| CVE | Producto | Añadido | Ransomware |
|---|---|---|---|
| CVE-2026-140097 | Vite Vite | 2026-12-11 | Unknown |
| CVE-2026-136858 | JetBrains TeamCity | 2026-12-10 | Unknown |
| CVE-2026-147577 | Fortinet FortiAnalyzer and FortiManager | 2026-12-10 | Unknown |
| CVE-2026-0342 | Palo Alto Networks PAN-OS | 2026-12-10 | Unknown |
| CVE-2026-105519 | Microsoft Windows | 2026-12-10 | Unknown |
| CVE-2026-23871 | Meta Platforms WhatsApp | 2026-12-09 | Unknown |
| CVE-2026-52910 | Linux Kernel | 2026-12-09 | Unknown |
| CVE-2026-142748 | Microsoft .NET Framework | 2026-12-09 | Known |
| CVE-2026-145717 | F5 BIG-IP APM | 2026-12-09 | Unknown |
| CVE-2026-144435 | F5 AI Guardrails and Red Team | 2026-12-09 | Unknown |
| CVE-2026-131530 | Cisco Secure Email Gateway | 2026-12-09 | Unknown |
| CVE-2026-145693 | Microsoft Exchange Server | 2026-12-07 | Unknown |
| CVE-2026-139934 | Microsoft Azure API Management (APIM) | 2026-12-04 | Unknown |
| CVE-2026-80325 | Ping Identity PingIDM | 2026-12-04 | Unknown |
| CVE-2026-80326 | Ping Identity PingIDM | 2026-12-04 | Unknown |
| CVE-2026-87887 | Acronis Acronis Backup | 2026-12-03 | Unknown |
| CVE-2026-125160 | TYPO3 TYPO3 CMS | 2026-11-30 | Unknown |
| CVE-2026-61500 | Rejetto HTTP File Server (HFS) | 2026-11-30 | Unknown |

### Avisos de seguridad de los últimos 7 días

**465** avisos de 24/26 fuentes (fabricantes, CERT, exploits y noticias) · **80** de algo que ya se explota · **13** de día cero · **28** sin parche

**Lo más citado:** CVE-2026-142748 (9 fuentes, KEV) · CVE-2026-105519 (8 fuentes, KEV) · CVE-2026-145693 (8 fuentes, KEV) · CVE-2026-131530 (7 fuentes, KEV) · CVE-2026-147577 (6 fuentes, KEV) · CVE-2026-145705 (5 fuentes) · CVE-2026-139934 (4 fuentes, KEV) · CVE-2026-0342 (4 fuentes, KEV)

| Fecha | Fuente | Aviso | Señales |
|---|---|---|---|
| 2026-12-12 | Microsoft | [CVE-2026-105519 Microsoft Internet Information Services Remote Code Execution Vulnerability](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-105519) | explotada |
| 2026-12-11 | Palo Alto Networks | [CVE-2026-0342 PAN-OS: Improper Signature Validation Vulnerability (Severity: HIGH)](https://security.paloaltonetworks.com/CVE-2026-0342) | explotada |
| 2026-12-11 | Segu-Info | [NemesIIS es terrible, parchea YA\!](http://blog.segu-info.com.ar/2026/12/nemesiis-es-terrible-parchea-ya.html) | explotada, día cero, crítica |
| 2026-12-11 | BleepingComputer | [Unpatched critical orjson Python library flaws allow code execution](https://www.bleepingcomputer.com/news/security/unpatched-critical-orjson-python-library-flaws-allow-code-execution/) | sin parche, crítica |
| 2026-12-11 | The Hacker News | [Hackers Exploit Critical Vite Flaw to Deploy Havoc via Shellcode Hidden in Battery Chemistry Data](https://thehackernews.com/2026/12/hackers-exploit-critical-vite-flaw-to.html) | explotada, crítica |
| 2026-12-11 | CISA | [CISA Adds One Known Exploited Vulnerability to Catalog](https://www.cisa.gov/news-events/alerts/2026/12/11/cisa-adds-one-known-exploited-vulnerability-catalog) | explotada |
| 2026-12-11 | SecurityWeek | [Palo Alto Firewalls Targeted via Newly Patched SAML Vulnerability](https://www.securityweek.com/palo-alto-firewalls-targeted-via-newly-patched-saml-vulnerability/) | explotada |
| 2026-12-11 | Segu-Info | [Parche de emergencia para OTRA vulnerabilidad de ejecución remota de código (RCE) en IIS, explotada activament](http://blog.segu-info.com.ar/2026/12/parche-de-emergencia-para-otra.html) | explotada, crítica |
| 2026-12-11 | BleepingComputer | [F5 warns of BIG-IP APM, AI security zero-days exploited in attacks](https://www.bleepingcomputer.com/news/security/f5-patches-big-ip-apm-ai-security-flaws-exploited-as-zero-days/) | explotada, día cero |
| 2026-12-11 | INCIBE-CERT · industrial | [Múltiples vulnerabilidades en PowerPanel Business Edition de CyberPower](https://www.incibe.es/incibe-cert/alerta-temprana/avisos-sci/multiples-vulnerabilidades-en-powerpanel-business-edition-de-cyberpower) | crítica |
| 2026-12-11 | The Hacker News | [SharePoint 0-Day Exploited 2 Months Pre-Patch, NetScaler Hit With Firmware-Resistant Bootkit](https://thehackernews.com/2026/12/sharepoint-0-day-exploited-2-months-pre.html) | día cero, sin parche |
| 2026-12-11 | INCIBE-CERT · industrial | [Múltiples vulnerabilidades en SureLine de Sunhillo](https://www.incibe.es/incibe-cert/alerta-temprana/avisos-sci/multiples-vulnerabilidades-en-sureline-de-sunhillo) | crítica |
| 2026-12-11 | INCIBE-CERT | [Múltiples vulnerabilidades en Web Help Desk de SolarWinds](https://www.incibe.es/incibe-cert/alerta-temprana/avisos/multiples-vulnerabilidades-en-web-help-desk-de-solarwinds-0) | crítica |
| 2026-12-11 | INCIBE-CERT | [Resolución incorrecta de rutas equivalentes en Internet Information Services de Microsoft](https://www.incibe.es/incibe-cert/alerta-temprana/avisos/resolucion-incorrecta-de-rutas-equivalentes-en-internet-information-services-de) | explotada |
| 2026-12-11 | The Hacker News | [Citrix Patches Six Critical NetScaler Flaws That Could Allow RCE and Authentication Bypass](https://thehackernews.com/2026/12/citrix-patches-six-critical-netscaler.html) | crítica |
| 2026-12-11 | The Hacker News | [Microsoft Issues Emergency Patch for Another Actively Exploited IIS RCE Vulnerability](https://thehackernews.com/2026/12/microsoft-releases-emergency-patch-for.html) | explotada |
| 2026-12-11 | CERT-FR · avisos | [Vulnérabilité dans Microsoft Windows (11 décembre 2026)](https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1722/) | explotada |
| 2026-12-10 | CERT-EU | [2026-027: Critical Vulnerabilities in Citrix NetScaler Products](https://cert.europa.eu/publications/security-advisories/2026-027/) | crítica |
| 2026-12-10 | CERT-EU | [2026-024: Critical Vulnerabilities in Microsoft IIS, .NET Framework and HTTP.sys](https://cert.europa.eu/publications/security-advisories/2026-024/) | explotada, crítica |
| 2026-12-10 | BleepingComputer | [Microsoft releases emergency patch for new IIS zero-day exploited in attacks](https://www.bleepingcomputer.com/news/security/microsoft-releases-emergency-patch-for-new-iis-zero-day-exploited-in-attacks/) | explotada, día cero |
| 2026-12-10 | The Hacker News | [Critical Fortinet Flaw Allowing Unauthenticated Code Execution Under Active Exploitation](https://thehackernews.com/2026/12/critical-fortinet-flaw-allowing.html) | explotada, crítica |
| 2026-12-10 | Ubuntu | [USN-9784-1: Apache HTTP Server vulnerabilities](https://ubuntu.com/security/notices/USN-9784-1) | crítica |
| 2026-12-10 | The Hacker News | [Palo Alto Networks Warns of Exploited PAN-OS SAML Flaw That Can Disrupt Firewalls](https://thehackernews.com/2026/12/palo-alto-networks-warns-of-exploited.html) | explotada |
| 2026-12-10 | BleepingComputer | [Fortinet warns of critical FortiManager flaw exploited in attacks](https://www.bleepingcomputer.com/news/security/fortinet-warns-of-critical-fortimanager-flaw-exploited-in-attacks/) | explotada, crítica |
| 2026-12-10 | Ubuntu | [USN-9762-1: ImageMagick vulnerabilities](https://ubuntu.com/security/notices/USN-9762-1) | explotada |

### Vulnerabilidades de los últimos 7 días

**6290** CVE publicados · **8** ya explotados · **175** urgentes · **493** con CVSS ≥ 9 · **700** paquetes maliciosos en los registros · **0** con exploit en Exploit-DB · **8** explotados desde el primer día

Prioridad: *explotada* (CISA KEV o SSVC «active») > *urgente* (EPSS ≥ 10 %, o CVSS ≥ 9 con EPSS ≥ 1 % o prueba de concepto) > *alta* (CVSS ≥ 7, percentil EPSS ≥ 90 o PoC). Un exploit de Exploit-DB cuenta como prueba de concepto.

| Prioridad | CVE | Fabricante | CVSS | EPSS | Publicado |
|---|---|---|---|---|---|
| explotada | CVE-2026-142748 | Microsoft | 9.8 | 100.0 % | 2026-12-08 |
| explotada | CVE-2026-105519 | Microsoft | 8.1 | 55.5 % | 2026-12-10 |
| explotada | CVE-2026-145693 | Microsoft | 9.3 | 23.8 % | 2026-12-07 |
| explotada | CVE-2026-145717 | F5 | 9.3 | 12.5 % | 2026-12-09 |
| explotada | CVE-2026-131530 | Cisco | 6.5 | 10.0 % | 2026-12-09 |
| explotada | CVE-2026-147577 | Fortinet | 9.8 | 4.0 % | 2026-12-09 |
| explotada | CVE-2026-144435 | F5 | 8.5 | 2.5 % | 2026-12-09 |
| explotada | CVE-2026-0342 | Palo Alto Networks | 7.5 | 1.6 % | 2026-12-09 |
| urgente | CVE-2026-129245 | Código abierto (GitHub) | 9.2 | 21.6 % | 2026-12-08 |
| urgente | CVE-2026-145705 | Microsoft | 7.5 | 12.9 % | 2026-12-08 |
| urgente | CVE-2026-130196 | Microsoft | 9.8 | 10.8 % | 2026-12-08 |
| urgente | CVE-2026-125690 | — | 10.0 | 7.4 % | 2026-12-07 |
| urgente | CVE-2026-135353 | Microsoft | 9.8 | 5.6 % | 2026-12-08 |
| urgente | CVE-2026-118158 | Microsoft | 9.8 | 5.5 % | 2026-12-08 |
| urgente | CVE-2026-132575 | Microsoft | 9.8 | 5.5 % | 2026-12-08 |
| urgente | CVE-2026-136562 | Microsoft | 9.8 | 5.4 % | 2026-12-08 |
| urgente | CVE-2026-141165 | Adobe | 9.6 | 5.2 % | 2026-12-08 |
| urgente | CVE-2026-141275 | Ivanti | 9.8 | 5.1 % | 2026-12-08 |
| urgente | CVE-2026-100284 | — | 9.3 | 5.0 % | 2026-12-10 |
| urgente | CVE-2026-128173 | Microsoft | 9.8 | 4.7 % | 2026-12-08 |
| urgente | CVE-2026-57591 | — | 9.1 | 4.3 % | 2026-12-11 |
| urgente | CVE-2026-126124 | Ivanti | 10.0 | 3.9 % | 2026-12-08 |
| urgente | CVE-2026-91031 | — | 9.3 | 3.7 % | 2026-12-11 |
| urgente | CVE-2026-149307 | D-Link | 10.0 | 3.3 % | 2026-12-10 |
| urgente | CVE-2026-52881 | Código abierto (GitHub) | 9.2 | 3.2 % | 2026-12-09 |

### Lenguajes (registros de paquetes, últimos 7 días)

| Lenguaje | Estado | Paquetes maliciosos | Avisos críticos / altos |
|---|---|---|---|
| JavaScript / TypeScript (npm) | 🔴 paquetes maliciosos | 666 | 9 / 28 |
| Python (PyPI) | 🔴 paquetes maliciosos | 16 | 0 / 14 |
| Java / Kotlin (Maven) | 🟠 avisos críticos | 0 | 2 / 14 |
| .NET (C#) (NuGet) | 🔴 el lenguaje se explota | 0 | 3 / 30 |
| PHP (Packagist) | 🟠 avisos críticos | 0 | 1 / 2 |
| Go (Go modules) | 🟠 avisos críticos | 0 | 7 / 11 |
| Rust (crates.io) | 🟡 avisos altos | 0 | 0 / 3 |
| Ruby (RubyGems) | 🔴 paquetes maliciosos | 18 | 0 / 0 |
| Erlang / Elixir (Hex) | 🟢 sin alertas | 0 | 0 / 0 |
| Dart / Flutter (pub.dev) | 🟢 sin alertas | 0 | 0 / 0 |
| Swift (SwiftPM) | 🟢 sin alertas | 0 | 0 / 0 |
| GitHub Actions (Marketplace) | 🟢 sin alertas | 0 | 0 / 0 |

### Sistemas

| Sistema | Estado | CVE nuevos | CVSS ≥ 9 | En KEV (30 días) |
|---|---|---|---|---|
| Aplicaciones web y CMS | 🔴 explotación activa | 1117 | 60 | 5 |
| Windows y Microsoft | 🔴 explotación activa | 1362 | 31 | 3 |
| Software empresarial | 🔴 explotación activa | 250 | 20 | 3 |
| Red, VPN y firewalls | 🔴 explotación activa | 82 | 19 | 8 |
| Linux | 🔴 explotación activa | 508 | 10 | 1 |
| Virtualización y nube | 🔴 explotación activa | 26 | 2 | 2 |
| Lenguajes y entornos de ejecución | 🔴 explotación activa | 1 | 1 | 1 |
| Otros | 🔴 explotación activa | 1673 | 165 | 24 |
| Librerías de código abierto | 🟠 riesgo alto | 404 | 54 | 0 |
| Routers domésticos, IoT y cámaras | 🟠 riesgo alto | 75 | 20 | 0 |
| Servidores y servicios | 🟠 riesgo alto | 50 | 3 | 0 |
| IA y agentes (LLM · MCP) | 🟠 riesgo alto | 40 | 1 | 0 |
| Industrial (OT · ICS) | 🟠 riesgo alto | 20 | 1 | 0 |
| Navegadores | 🟠 riesgo alto | 628 | 104 | 0 |
| Android | 🟠 riesgo alto | 49 | 1 | 0 |
| Apple (macOS · iOS) | 🟠 riesgo alto | 5 | 1 | 0 |
<!-- CTI:END -->
