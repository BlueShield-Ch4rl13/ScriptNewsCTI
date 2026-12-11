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
**Última actualización:** 2026-12-11 07:39 UTC · **IOCs recolectados:** 1996 · **CVEs KEV recientes:** 20

### Últimos IOCs (defangueados, máx. 25)

| Score | Gravedad | IOC | Tipo | Amenaza | Fuente | Visto |
|---|---|---|---|---|---|---|
| 78 (alta) | alta | `77[.]239[.]124[.]174:18129` | ip:port | Mirai | ThreatFox | 2026-12-11 07:12:02 UTC |
| 74 (alta) | media | `54[.]86[.]87[.]30:8080` | ip:port | Unknown malware | ThreatFox | 2026-12-10 09:42:41 UTC |
| 66 (media) | media | `185[.]199[.]108[.]153:80` | ip:port | Unknown malware | ThreatFox | 2026-12-11 06:27:54 UTC |
| 65 (media) | media | `888317[.]xyz` | domain | Unknown malware | ThreatFox, OTX | 2026-12-10 10:47:07 UTC |
| 65 (media) | alta | `179[.]43[.]175[.]22:443` | ip:port | Unknown RAT | ThreatFox | 2026-12-10 09:41:29 UTC |
| 64 (media) | media | `hxxps://github[.]com/yungdsacms-ux/Surf/releases/download/Yourinfo/NextGen_mParivahan[.]apk` | url | Unknown malware | ThreatFox, URLhaus | 2026-12-11 06:17:57 UTC |
| 64 (media) | media | `cb5c071469ff79b2cc17e9599b17471a` | filehash-md5 | stealler | ThreatFox, OTX | 2026-12-11 00:31:17 UTC |
| 64 (media) | media | `f004643fe2538eae4051661e0a567498d46c81c934bf0e0a8ea2ed454e39cc41` | filehash-sha256 | stealler | ThreatFox, OTX | 2026-12-11 00:31:17 UTC |
| 61 (media) | alta | `hxxp://115[.]209[.]201[.]16:57428/bin[.]sh` | url | Mirai | ThreatFox, URLhaus | 2026-12-10 18:20:24 UTC |
| 61 (media) | alta | `f3cb93d169103a6a25f7767bb267d36db48b52930f313eb887cdd71682bd02be` | filehash-sha256 | Mirai | ThreatFox | 2026-12-10 13:03:14 UTC |
| 60 (media) | alta | `2[.]58[.]153[.]113:1995` | ip:port | Mirai | ThreatFox | 2026-12-11 07:12:01 UTC |
| 60 (media) | alta | `216[.]126[.]86[.]110:48023` | ip:port | Mirai | ThreatFox | 2026-12-10 09:42:47 UTC |
| 59 (media) | alta | `7b60cd9f3fb1bc44c4b1a4a38305d6090e4552cc0d92f251b9b4a2c310489cd0` | filehash-sha256 | Mirai | ThreatFox | 2026-12-10 13:03:15 UTC |
| 58 (media) | alta | `9b9a5496c447fd38d4daf2dcdb2ea4e9434e4f4f04ea1f736be3f61dd49d0654` | filehash-sha256 | Mirai | ThreatFox | 2026-12-10 13:03:13 UTC |
| 57 (media) | alta | `e[.]met29[.]org` | domain | Vidar | ThreatFox | 2026-12-11 07:05:34 UTC |
| 57 (media) | alta | `202[.]61[.]86[.]41:8001` | ip:port | DCRat | ThreatFox | 2026-12-11 07:05:06 UTC |
| 57 (media) | media | `142[.]86[.]4[.]248:443` | ip:port | Unknown malware | ThreatFox | 2026-12-11 06:21:58 UTC |
| 56 (media) | alta | `f4[.]bengawanjp88[.]org` | domain | Vidar | ThreatFox | 2026-12-11 07:05:35 UTC |
| 56 (media) | media | `39[.]109[.]61[.]141:80` | ip:port | Unknown malware | ThreatFox | 2026-12-11 06:25:39 UTC |
| 56 (media) | media | `43[.]160[.]225[.]40:39005` | ip:port | VShell | ThreatFox | 2026-12-10 13:05:07 UTC |
| 56 (media) | media | `120[.]53[.]12[.]207:8787` | ip:port | Unknown malware | ThreatFox | 2026-12-10 12:41:12 UTC |
| 55 (media) | alta | `belati188[.]org` | domain | Vidar | ThreatFox | 2026-12-11 07:05:34 UTC |
| 55 (media) | alta | `q5[.]belati188[.]org` | domain | Vidar | ThreatFox | 2026-12-11 07:05:34 UTC |
| 55 (media) | media | `103[.]217[.]252[.]45:7443` | ip:port | Unknown malware | ThreatFox | 2026-12-11 07:05:06 UTC |
| 55 (media) | alta | `147[.]50[.]253[.]135:7007` | ip:port | XWorm | ThreatFox | 2026-12-11 06:18:45 UTC |

### CVEs explotados activamente (CISA KEV, últimos 14 días)

| CVE | Producto | Añadido | Ransomware |
|---|---|---|---|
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
| CVE-2026-120705 | OSGeo GeoServer | 2026-11-27 | Unknown |
| CVE-2026-129243 | OSGeo GeoServer | 2026-11-27 | Unknown |
| CVE-2026-136716 | Drupal Core | 2026-11-27 | Unknown |

### Avisos de seguridad de los últimos 7 días

**445** avisos de 24/26 fuentes (fabricantes, CERT, exploits y noticias) · **82** de algo que ya se explota · **11** de día cero · **26** sin parche

**Lo más citado:** CVE-2026-142748 (10 fuentes, KEV) · CVE-2026-145693 (8 fuentes, KEV) · CVE-2026-131530 (7 fuentes, KEV) · CVE-2026-147577 (6 fuentes, KEV) · CVE-2026-139934 (5 fuentes, KEV) · CVE-2026-145705 (4 fuentes) · CVE-2026-105519 (4 fuentes, KEV) · CVE-2026-136858 (4 fuentes, KEV)

| Fecha | Fuente | Aviso | Señales |
|---|---|---|---|
| 2026-12-11 | The Hacker News | [Microsoft Releases Emergency Patch for Another Actively Exploited IIS Remote Code Execution Flaw](https://thehackernews.com/2026/12/microsoft-releases-emergency-patch-for.html) | explotada |
| 2026-12-10 | CERT-EU | [2026-027: Critical Vulnerabilities in Citrix NetScaler Products](https://cert.europa.eu/publications/security-advisories/2026-027/) | crítica |
| 2026-12-10 | CERT-EU | [2026-024: Critical Vulnerabilities in Microsoft IIS, .NET Framework and HTTP.sys](https://cert.europa.eu/publications/security-advisories/2026-024/) | explotada, crítica |
| 2026-12-10 | Wordfence (WordPress) | [Wordfence Intelligence Weekly WordPress Vulnerability Report (November 30, 2026 to December 6, 2026)](https://www.wordfence.com/blog/2026/12/wordfence-intelligence-weekly-wordpress-vulnerability-report-november-30-2026-to-december-6-2026/) | sin parche, crítica |
| 2026-12-10 | Palo Alto Networks | [CVE-2026-0342 PAN-OS: Improper Signature Validation Vulnerability (Severity: HIGH)](https://security.paloaltonetworks.com/CVE-2026-0342) | explotada |
| 2026-12-10 | BleepingComputer | [Microsoft releases emergency patch for new IIS zero-day exploited in attacks](https://www.bleepingcomputer.com/news/security/microsoft-releases-emergency-patch-for-new-iis-zero-day-exploited-in-attacks/) | explotada, día cero |
| 2026-12-10 | The Hacker News | [Critical Fortinet Flaw Allowing Unauthenticated Code Execution Under Active Exploitation](https://thehackernews.com/2026/12/critical-fortinet-flaw-allowing.html) | explotada, crítica |
| 2026-12-10 | The Hacker News | [Palo Alto Networks Warns of Exploited PAN-OS SAML Flaw That Can Disrupt Firewalls](https://thehackernews.com/2026/12/palo-alto-networks-warns-of-exploited.html) | explotada |
| 2026-12-10 | BleepingComputer | [Fortinet warns of critical FortiManager flaw exploited in attacks](https://www.bleepingcomputer.com/news/security/fortinet-warns-of-critical-fortimanager-flaw-exploited-in-attacks/) | explotada, crítica |
| 2026-12-10 | Ubuntu | [USN-9762-1: ImageMagick vulnerabilities](https://ubuntu.com/security/notices/USN-9762-1) | explotada |
| 2026-12-10 | Microsoft | [CVE-2026-105519 Microsoft Internet Information Services Remote Code Execution Vulnerability](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-105519) | explotada |
| 2026-12-10 | Microsoft | [CVE-2026-145693 Microsoft Exchange Server Spoofing Vulnerability](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-145693) | explotada, crítica |
| 2026-12-10 | Microsoft | [CVE-2026-118158 Microsoft Exchange Server Remote Code Execution Vulnerability](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-118158) | crítica |
| 2026-12-10 | Microsoft | [CVE-2026-132573 Microsoft Exchange Server Spoofing Vulnerability](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-132573) | crítica |
| 2026-12-10 | Microsoft | [CVE-2026-132575 Microsoft Exchange Server Remote Code Execution Vulnerability](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-132575) | crítica |
| 2026-12-10 | CERT-EU | [2026-026: Critical Code Injection Vulnerability in Cisco Secure Email Gateway](https://cert.europa.eu/publications/security-advisories/2026-026/) | explotada, crítica |
| 2026-12-10 | CERT-EU | [2026-025: Critical Vulnerability in F5 BIG-IP Access Policy Manager](https://cert.europa.eu/publications/security-advisories/2026-025/) | explotada, crítica |
| 2026-12-10 | SecurityWeek | [Linux Kernel Flaw Targeted in LLM-Assisted Attacks Added to CISA KEV](https://www.securityweek.com/linux-kernel-flaw-targeted-in-llm-assisted-attacks-added-to-cisa-kev/) | explotada |
| 2026-12-10 | The Hacker News | [Critical ASP.NET NemesIIS Flaw Under Mass Exploitation, Impacting Over 2,200 Hosts](https://thehackernews.com/2026/12/critical-aspnet-nemesiis-flaw-under.html) | explotada, crítica |
| 2026-12-10 | Segu-Info | [Actualizaciones de seguridad de DICIEMBRE para todas las empresas](http://blog.segu-info.com.ar/2026/12/microsoft-corrige-una-cifra-record-de.html) | explotada, día cero, crítica |
| 2026-12-10 | CISA | [CISA Adds Four Known Exploited Vulnerabilities to Catalog](https://www.cisa.gov/news-events/alerts/2026/12/10/cisa-adds-four-known-exploited-vulnerabilities-catalog) | explotada, crítica |
| 2026-12-10 | CISA | [Sunhillo Sureline](https://www.cisa.gov/news-events/ics-advisories/icsa-26-344-05) | explotada |
| 2026-12-10 | CISA | [Critical Vulnerability Impacting ASP.NET and .NET Framework Requires Immediate Patching](https://www.cisa.gov/news-events/alerts/2026/12/10/critical-vulnerability-impacting-aspnet-and-net-framework-requires-immediate-patching) | explotada, crítica |
| 2026-12-10 | SecurityWeek | [Fortinet Warns of Exploited FortiManager Vulnerability](https://www.securityweek.com/fortinet-warns-of-exploited-fortimanager-vulnerability/) | explotada, crítica |
| 2026-12-10 | BleepingComputer | [Cisco warns of new Secure Email Gateway zero-day exploited in attacks](https://www.bleepingcomputer.com/news/security/cisco-warns-of-new-secure-email-gateway-zero-day-exploited-in-attacks/) | explotada, día cero |

### Vulnerabilidades de los últimos 7 días

**6864** CVE publicados · **8** ya explotados · **147** urgentes · **503** con CVSS ≥ 9 · **698** paquetes maliciosos en los registros · **0** con exploit en Exploit-DB · **8** explotados desde el primer día

Prioridad: *explotada* (CISA KEV o SSVC «active») > *urgente* (EPSS ≥ 10 %, o CVSS ≥ 9 con EPSS ≥ 1 % o prueba de concepto) > *alta* (CVSS ≥ 7, percentil EPSS ≥ 90 o PoC). Un exploit de Exploit-DB cuenta como prueba de concepto.

| Prioridad | CVE | Fabricante | CVSS | EPSS | Publicado |
|---|---|---|---|---|---|
| explotada | CVE-2026-142748 | Microsoft | 9.8 | 99.1 % | 2026-12-08 |
| explotada | CVE-2026-145717 | F5 | 9.3 | 4.4 % | 2026-12-09 |
| explotada | CVE-2026-145693 | Microsoft | 9.3 | 3.1 % | 2026-12-07 |
| explotada | CVE-2026-144435 | F5 | 8.5 | 2.5 % | 2026-12-09 |
| explotada | CVE-2026-131530 | Cisco | 6.5 | 2.4 % | 2026-12-09 |
| explotada | CVE-2026-147577 | Fortinet | 9.8 | 1.0 % | 2026-12-09 |
| explotada | CVE-2026-0342 | Palo Alto Networks | 7.5 | 0.4 % | 2026-12-09 |
| explotada | CVE-2026-105519 | Microsoft | 8.1 | — | 2026-12-10 |
| urgente | CVE-2026-129245 | Código abierto (GitHub) | 9.2 | 21.6 % | 2026-12-08 |
| urgente | CVE-2026-121827 | — | 9.8 | 13.0 % | 2026-12-04 |
| urgente | CVE-2026-145705 | Microsoft | 7.5 | 10.9 % | 2026-12-08 |
| urgente | CVE-2026-130196 | Microsoft | 9.8 | 10.8 % | 2026-12-08 |
| urgente | CVE-2026-125690 | — | 10.0 | 7.4 % | 2026-12-07 |
| urgente | CVE-2026-135353 | Microsoft | 9.8 | 5.6 % | 2026-12-08 |
| urgente | CVE-2026-118158 | Microsoft | 9.8 | 5.5 % | 2026-12-08 |
| urgente | CVE-2026-132575 | Microsoft | 9.8 | 5.5 % | 2026-12-08 |
| urgente | CVE-2026-136562 | Microsoft | 9.8 | 5.4 % | 2026-12-08 |
| urgente | CVE-2026-141165 | Adobe | 9.6 | 5.2 % | 2026-12-08 |
| urgente | CVE-2026-141275 | Ivanti | 9.8 | 5.1 % | 2026-12-08 |
| urgente | CVE-2026-128173 | Microsoft | 9.8 | 4.7 % | 2026-12-08 |
| urgente | CVE-2026-126124 | Ivanti | 10.0 | 3.9 % | 2026-12-08 |
| urgente | CVE-2026-118323 | — | 9.3 | 3.3 % | 2026-12-04 |
| urgente | CVE-2026-52881 | Código abierto (GitHub) | 9.2 | 3.2 % | 2026-12-09 |
| urgente | CVE-2026-145770 | Edimax | 9.3 | 3.1 % | 2026-12-07 |
| urgente | CVE-2026-146731 | D-Link | 9.3 | 3.0 % | 2026-12-08 |

### Lenguajes (registros de paquetes, últimos 7 días)

| Lenguaje | Estado | Paquetes maliciosos | Avisos críticos / altos |
|---|---|---|---|
| JavaScript / TypeScript (npm) | 🔴 paquetes maliciosos | 660 | 7 / 28 |
| Python (PyPI) | 🔴 paquetes maliciosos | 25 | 0 / 15 |
| Java / Kotlin (Maven) | 🟠 avisos críticos | 0 | 2 / 14 |
| .NET (C#) (NuGet) | 🔴 el lenguaje se explota | 0 | 0 / 26 |
| PHP (Packagist) | 🟠 avisos críticos | 0 | 1 / 2 |
| Go (Go modules) | 🔴 paquetes maliciosos | 1 | 8 / 17 |
| Rust (crates.io) | 🟡 avisos altos | 0 | 0 / 4 |
| Ruby (RubyGems) | 🔴 paquetes maliciosos | 12 | 0 / 2 |
| Erlang / Elixir (Hex) | 🟢 sin alertas | 0 | 0 / 0 |
| Dart / Flutter (pub.dev) | 🟢 sin alertas | 0 | 0 / 0 |
| Swift (SwiftPM) | 🟢 sin alertas | 0 | 0 / 0 |
| GitHub Actions (Marketplace) | 🟢 sin alertas | 0 | 0 / 0 |

### Sistemas

| Sistema | Estado | CVE nuevos | CVSS ≥ 9 | En KEV (30 días) |
|---|---|---|---|---|
| Windows y Microsoft | 🔴 explotación activa | 1367 | 31 | 3 |
| Aplicaciones web y CMS | 🔴 explotación activa | 1547 | 76 | 5 |
| Software empresarial | 🔴 explotación activa | 257 | 20 | 3 |
| Red, VPN y firewalls | 🔴 explotación activa | 93 | 20 | 8 |
| Linux | 🔴 explotación activa | 561 | 8 | 1 |
| Virtualización y nube | 🔴 explotación activa | 34 | 2 | 2 |
| Lenguajes y entornos de ejecución | 🔴 explotación activa | 1 | 1 | 1 |
| Otros | 🔴 explotación activa | 1789 | 158 | 23 |
| Librerías de código abierto | 🟠 riesgo alto | 368 | 48 | 0 |
| Routers domésticos, IoT y cámaras | 🟠 riesgo alto | 76 | 25 | 0 |
| IA y agentes (LLM · MCP) | 🟠 riesgo alto | 48 | 4 | 0 |
| Industrial (OT · ICS) | 🟠 riesgo alto | 20 | 1 | 0 |
| Servidores y servicios | 🟠 riesgo alto | 20 | 3 | 0 |
| Navegadores | 🟠 riesgo alto | 629 | 104 | 0 |
| Android | 🟠 riesgo alto | 49 | 1 | 0 |
| Apple (macOS · iOS) | 🟠 riesgo alto | 5 | 1 | 0 |
<!-- CTI:END -->
