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
**Última actualización:** 2027-01-01 19:32 UTC · **IOCs recolectados:** 2322 · **CVEs KEV recientes:** 32

### Últimos IOCs (defangueados, máx. 25)

| Score | Gravedad | IOC | Tipo | Amenaza | Fuente | Visto |
|---|---|---|---|---|---|---|
| 75 (alta) | alta | `87[.]76[.]153[.]38:1312` | ip:port | Mirai | ThreatFox | 2027-01-01 07:35:50 UTC |
| 74 (alta) | media | `91[.]92[.]47[.]16:80` | ip:port | Unknown malware | ThreatFox | 2027-01-01 07:52:13 UTC |
| 71 (alta) | media | `146[.]0[.]36[.]50:8192` | ip:port | Unknown malware | ThreatFox | 2027-01-01 16:08:41 UTC |
| 71 (alta) | media | `176[.]65[.]148[.]173:8787` | ip:port | Unknown malware | ThreatFox | 2027-01-01 16:06:41 UTC |
| 71 (alta) | critica | `45[.]227[.]253[.]132:28658` | ip:port | Cobalt Strike | ThreatFox | 2027-01-01 13:46:56 UTC |
| 71 (alta) | media | `193[.]47[.]62[.]120:8788` | ip:port | Unknown malware | ThreatFox | 2027-01-01 07:52:30 UTC |
| 71 (alta) | media | `193[.]47[.]62[.]31:8787` | ip:port | Unknown malware | ThreatFox | 2027-01-01 07:52:28 UTC |
| 71 (alta) | media | `20[.]242[.]76[.]127:8081` | ip:port | Unknown malware | ThreatFox | 2027-01-01 06:26:27 UTC |
| 68 (media) | alta | `143[.]20[.]185[.]225:80` | ip:port | Mirai | ThreatFox | 2027-01-01 16:09:51 UTC |
| 66 (media) | media | `47[.]236[.]186[.]31:60000` | ip:port | Unknown malware | ThreatFox | 2027-01-01 16:20:57 UTC |
| 64 (media) | media | `hxxp://109[.]236[.]46[.]199:50713/Mozi[.]6` | url | Mozi | ThreatFox, URLhaus | 2027-01-01 18:55:13 UTC |
| 62 (media) | alta | `d35fbd669d6ee0fc06b85d0415821cbbecd03a84d12496cbba02691e2009b1f1` | filehash-sha256 | Mirai | ThreatFox | 2027-01-01 01:31:39 UTC |
| 61 (media) | alta | `hxxp://143[.]20[.]185[.]225/0x83911d24Fx[.]sh` | url | Mirai | ThreatFox, URLhaus | 2027-01-01 18:25:13 UTC |
| 61 (media) | alta | `legsotier[.]us` | domain | Unknown Loader | ThreatFox, OTX | 2027-01-01 07:51:57 UTC |
| 61 (media) | alta | `5940488a6bb3e84c10bba73857e61bdfd0bdcc5a9d8d0b3faf49cf81c784c63f` | filehash-sha256 | Mirai | ThreatFox | 2027-01-01 01:35:47 UTC |
| 61 (media) | alta | `93fa59cf8ca40d666467d8a5bc35525df0f93ea4cd9896e7d26eb4ec282df8eb` | filehash-sha256 | Mirai | ThreatFox | 2027-01-01 01:35:40 UTC |
| 61 (media) | alta | `557542c5ba48e281b8629fb3e854f19392cbf44e1fdfb2296ba2a506fa8103ac` | filehash-sha256 | Mirai | ThreatFox | 2027-01-01 01:35:39 UTC |
| 60 (media) | media | `13[.]60[.]199[.]39:443` | ip:port | Unknown malware | ThreatFox | 2027-01-01 16:23:59 UTC |
| 60 (media) | media | `1a9b108c91cb804bb6a7d48231b37c1c8ad4444313568064c17d6765be0fd277` | filehash-sha256 | Unknown malware | ThreatFox | 2027-01-01 10:30:53 UTC |
| 60 (media) | alta | `f4125dfbd4d9916f4ab3be90153cb64f7ff89629f29e275b58ac81e52fe421d1` | filehash-sha256 | Mirai | ThreatFox | 2027-01-01 01:35:45 UTC |
| 60 (media) | alta | `dd89c97a6c011480db857bb65bf157a02b23a9ef0eaae11dd8b1d893ec6f6469` | filehash-sha256 | Mirai | ThreatFox | 2027-01-01 01:35:43 UTC |
| 60 (media) | media | `96e9db3153b2cd94c2a0de1278242e5f9e80b153b2b7178f88cb9bf81827afa1` | filehash-sha256 | AMOS | ThreatFox | 2027-01-01 01:35:04 UTC |
| 59 (media) | media | `698fb6952558dbad1556ed86ac4aaa43d383055ad6881c36c224ffb4ec3264b7` | filehash-sha256 | Unknown malware | ThreatFox | 2027-01-01 19:00:50 UTC |
| 59 (media) | alta | `02d9be7bcb6eeee62225387b99cf78ec1f70fb0ccd7004ae1fa33799cd0a6e52` | filehash-sha256 | Mirai | ThreatFox | 2027-01-01 01:35:51 UTC |
| 59 (media) | alta | `ec85da8321c67a220c9b36b5af0522af872ce7eb0c845386ed1a17c46e21fe2d` | filehash-sha256 | Mirai | ThreatFox | 2027-01-01 01:35:49 UTC |

### CVEs explotados activamente (CISA KEV, últimos 14 días)

| CVE | Producto | Añadido | Ransomware |
|---|---|---|---|
| CVE-2026-160777 | Halo Service Solutions HaloPSA | 2026-12-31 | Unknown |
| CVE-2026-107105 | Trellix Trellix HX Console | 2026-12-30 | Unknown |
| CVE-2026-149566 | Broadcom VMware vCenter | 2026-12-30 | Unknown |
| CVE-2026-13403 | Trellix Trellix HX Console | 2026-12-30 | Unknown |
| CVE-2026-107101 | Trellix Trellix HX Console | 2026-12-30 | Unknown |
| CVE-2026-94182 | PaperCut PaperCut NG/MF | 2026-12-30 | Unknown |
| CVE-2026-160616 | PaperCut PaperCut NG/MF | 2026-12-30 | Unknown |
| CVE-2026-160618 | PaperCut NG/MF | 2026-12-30 | Unknown |
| CVE-2026-160619 | PaperCut MF | 2026-12-30 | Unknown |
| CVE-2026-161211 | Validator Nu.Validator | 2026-12-29 | Unknown |
| CVE-2026-52728 | pluginsGLPI GenericObject | 2026-12-29 | Unknown |
| CVE-2020-15175 | GLPI Project / Teclib GLPI | 2026-12-29 | Unknown |
| CVE-2026-149358 | CAREL boss Supervisors | 2026-12-29 | Unknown |
| CVE-2026-152654 | SonicWall SMA1000 Appliances | 2026-12-28 | Unknown |
| CVE-2026-139968 | Six Apart Movable Type | 2026-12-28 | Unknown |
| CVE-2026-155261 | Rocket Software Rocket Terminal Emulator | 2026-12-28 | Unknown |
| CVE-2026-156442 | Quantum CatDV | 2026-12-23 | Unknown |
| CVE-2026-156441 | Quantum CatDV | 2026-12-23 | Unknown |
| CVE-2026-125615 | Six Apart Movable Type | 2026-12-23 | Unknown |
| CVE-2026-144980 | Six Apart Movable Type | 2026-12-23 | Unknown |
| CVE-2026-138442 | ServiceNow ServiceNow AI Platform | 2026-12-22 | Unknown |
| CVE-2026-145459 | Apple iOS and iPadOS | 2026-12-22 | Unknown |
| CVE-2026-152070 | Acronis Acronis Backup | 2026-12-18 | Unknown |
| CVE-2026-152079 | Acronis Acronis Backup | 2026-12-18 | Unknown |
| CVE-2026-146888 | Mitel MiCollab | 2026-12-18 | Unknown |

### Avisos de seguridad de los últimos 7 días

**146** avisos de 26/26 fuentes (fabricantes, CERT, exploits y noticias) · **21** de algo que ya se explota · **8** de día cero · **7** sin parche

**Lo más citado:** CVE-2020-15175 (2 fuentes, KEV) · CVE-2026-107101 (2 fuentes, KEV) · CVE-2026-149566 (2 fuentes, KEV) · CVE-2026-157642 (2 fuentes) · CVE-2026-160619 (2 fuentes, KEV) · CVE-2026-160777 (2 fuentes, KEV) · CVE-2026-81735 (2 fuentes)

| Fecha | Fuente | Aviso | Señales |
|---|---|---|---|
| 2027-01-01 | The Hacker News | [CISA Orders Federal Agencies to Patch HaloPSA by January 3 Amid Active Exploitation](https://thehackernews.com/2027/01/cisa-orders-federal-agencies-to-patch.html) | explotada, crítica |
| 2026-12-31 | The Hacker News | [ZeroTier Discloses Breach Linked to Suspected Zero-Day, Urges Users to Recreate Networks](https://thehackernews.com/2026/12/zerotier-discloses-breach-linked-to.html) | día cero |
| 2026-12-31 | CISA | [CISA Adds One Known Exploited Vulnerability to Catalog](https://www.cisa.gov/news-events/alerts/2026/12/31/cisa-adds-one-known-exploited-vulnerability-catalog) | explotada, crítica |
| 2026-12-31 | SecurityWeek | [In Other News: Anthropic Foils Cyberattacks, $100K Starlink Hack, Linux Backdoor](https://www.securityweek.com/in-other-news-anthropic-foils-cyberattacks-100k-starlink-hack-linux-backdoor/) | día cero |
| 2026-12-31 | SecurityWeek | [Third VMware vCenter Flaw Flagged as Exploited in Two Months](https://www.securityweek.com/third-vmware-vcenter-flaw-flagged-as-exploited-in-two-months/) | explotada |
| 2026-12-31 | The Hacker News | [CISA Flags 8 Actively Exploited Flaws in Trellix HX, VMware vCenter, and PaperCut](https://thehackernews.com/2026/12/cisa-flags-8-actively-exploited-flaws.html) | explotada |
| 2026-12-30 | The Hacker News | [Hacker Exploits Critical Citrix NetScaler Flaw to Obtain 94 Unauthorized Sessions in 8 Seconds](https://thehackernews.com/2026/12/hacker-exploits-critical-citrix.html) | explotada, crítica |
| 2026-12-30 | The Hacker News | [Ubiquiti Patches Critical Authentication Bypass Flaw in UniFi Routers, Gateways, and Firewalls](https://thehackernews.com/2026/12/ubiquiti-patches-critical.html) | crítica |
| 2026-12-30 | CISA | [CISA Adds Eight Known Exploited Vulnerabilities to Catalog](https://www.cisa.gov/news-events/alerts/2026/12/30/cisa-adds-eight-known-exploited-vulnerabilities-catalog) | explotada, crítica |
| 2026-12-30 | INCIBE-CERT | [Múltiples vulnerabilidades en productos de PaperCut](https://www.incibe.es/incibe-cert/alerta-temprana/avisos/multiples-vulnerabilidades-en-productos-de-papercut) | explotada, sin parche, crítica |
| 2026-12-30 | SecurityWeek | [Critical ByteDance AI Agent Vulnerability Exploited in Attacks](https://www.securityweek.com/critical-bytedance-ai-agent-vulnerability-exploited-in-attacks/) | explotada, crítica |
| 2026-12-30 | The Hacker News | [CISA Flags 4 Actively Exploited Flaws in GLPI, CAREL and Nu.Validator Behind W3C Breach](https://thehackernews.com/2026/12/cisa-flags-4-actively-exploited-flaws.html) | explotada |
| 2026-12-30 | Siemens ProductCERT | [SSA-166980 V1.7 (Last Update: 2026-12-30): PHP2Shell Vulnerabilities in Siemens Products](https://cert-portal.siemens.com/productcert/html/ssa-166980.html) | explotada |
| 2026-12-29 | BleepingComputer | [PaperCut patches seven flaws exploited in zero-day attacks](https://www.bleepingcomputer.com/news/security/papercut-patches-seven-flaws-exploited-in-zero-day-attacks/) | explotada, día cero |
| 2026-12-29 | BleepingComputer | [Hackers exploit critical RCE flaw in ByteDance AI agent](https://www.bleepingcomputer.com/news/security/hackers-exploit-critical-rce-flaw-in-bytedance-ai-agent/) | explotada, crítica |
| 2026-12-29 | The Hacker News | [Laravel Livewire Patches Critical Flaw That Could Let Unauthenticated Attackers Execute PHP Code](https://thehackernews.com/2026/12/laravel-livewire-patches-critical-flaw.html) | crítica |
| 2026-12-29 | The Hacker News | [CISA Warns of Active Attacks Exploiting SonicWall, Movable Type, and Rocket Software Flaws](https://thehackernews.com/2026/12/cisa-warns-of-active-exploitation-of.html) | explotada |
| 2026-12-29 | CISA | [CISA Adds Four Known Exploited Vulnerabilities to Catalog](https://www.cisa.gov/news-events/alerts/2026/12/29/cisa-adds-four-known-exploited-vulnerabilities-catalog) | explotada, crítica |
| 2026-12-29 | SecurityWeek | [HaloPSA Zero-Day Halo2Shell Exploited One Day After Disclosure](https://www.securityweek.com/halopsa-zero-day-halo2shell-exploited-one-day-after-disclosure/) | día cero |
| 2026-12-29 | BleepingComputer | [CISA confirms SonicWall auth bypass now exploited in attacks](https://www.bleepingcomputer.com/news/security/cisa-confirms-sonicwall-auth-bypass-now-exploited-in-attacks/) | explotada |
| 2026-12-29 | SecurityWeek | [PaperCut Rolls Out Patches for Exploited Zero-Days](https://www.securityweek.com/papercut-rolls-out-patches-for-exploited-zero-days/) | explotada, día cero |
| 2026-12-29 | The Hacker News | [Hackers Exploit CVSS 10.0 ByteDance UI-TARS Flaw Still Unpatched in 3 npm Packages](https://thehackernews.com/2026/12/hackers-exploit-cvss-100-bytedance-ui.html) | explotada, sin parche |
| 2026-12-29 | The Hacker News | [Halo Confirms Hackers Are Exploiting Halo2Shell on Unpatched Self-Hosted HaloPSA Servers](https://thehackernews.com/2026/12/halo-confirms-hackers-are-exploiting.html) | explotada, día cero, sin parche |
| 2026-12-28 | BleepingComputer | [HaloPSA urges self-hosted users to go offline amid zero-day attacks](https://www.bleepingcomputer.com/news/security/halopsa-urges-self-hosted-users-to-go-offline-amid-zero-day-attacks/) | explotada, día cero, sin parche |
| 2026-12-28 | CISA | [CISA Adds Three Known Exploited Vulnerabilities to Catalog](https://www.cisa.gov/news-events/alerts/2026/12/28/cisa-adds-three-known-exploited-vulnerabilities-catalog) | explotada |

### Vulnerabilidades de los últimos 7 días

**3229** CVE publicados · **6** ya explotados · **128** urgentes · **318** con CVSS ≥ 9 · **253** paquetes maliciosos en los registros · **0** con exploit en Exploit-DB · **5** explotados desde el primer día

Prioridad: *explotada* (CISA KEV o SSVC «active») > *urgente* (EPSS ≥ 10 %, o CVSS ≥ 9 con EPSS ≥ 1 % o prueba de concepto) > *alta* (CVSS ≥ 7, percentil EPSS ≥ 90 o PoC). Un exploit de Exploit-DB cuenta como prueba de concepto.

| Prioridad | CVE | Fabricante | CVSS | EPSS | Publicado |
|---|---|---|---|---|---|
| explotada | CVE-2026-160777 | Halo Service Solutions | 9.3 | 8.5 % | 2026-12-28 |
| explotada | CVE-2026-161211 | Validator | 9.8 | 6.3 % | 2026-12-28 |
| explotada | CVE-2026-160619 | PaperCut | 9.8 | 3.9 % | 2026-12-29 |
| explotada | CVE-2026-160618 | PaperCut | 4.9 | 1.0 % | 2026-12-29 |
| explotada | CVE-2026-160616 | PaperCut | 6.5 | 1.0 % | 2026-12-29 |
| explotada | CVE-2026-149358 | CAREL | 9.3 | — | 2027-01-01 |
| urgente | CVE-2026-149118 | Apache | 8.1 | 29.3 % | 2026-12-27 |
| urgente | CVE-2026-160555 | — | 9.3 | 5.7 % | 2026-12-27 |
| urgente | CVE-2026-160415 | — | 9.3 | 5.5 % | 2026-12-26 |
| urgente | CVE-2026-110355 | — | 9.2 | 4.8 % | 2026-12-26 |
| urgente | CVE-2026-160872 | — | 9.3 | 4.3 % | 2026-12-28 |
| urgente | CVE-2026-162740 | — | 10.0 | 3.7 % | 2026-12-31 |
| urgente | CVE-2026-162739 | — | 10.0 | 3.7 % | 2026-12-31 |
| urgente | CVE-2026-162121 | — | 9.3 | 3.3 % | 2026-12-30 |
| urgente | CVE-2026-71999 | — | 9.3 | 3.2 % | 2026-12-30 |
| urgente | CVE-2026-162577 | — | 9.8 | 3.1 % | 2026-12-30 |
| urgente | CVE-2026-89014 | Draytek | 9.3 | 3.1 % | 2026-12-29 |
| urgente | CVE-2026-162952 | D-Link | 9.1 | 3.0 % | 2026-12-31 |
| urgente | CVE-2026-160603 | — | 10.0 | 2.9 % | 2026-12-28 |
| urgente | CVE-2026-162960 | Linksys | 10.0 | 2.9 % | 2026-12-31 |
| urgente | CVE-2026-162122 | — | 10.0 | 2.9 % | 2026-12-30 |
| urgente | CVE-2026-162124 | — | 9.3 | 2.8 % | 2026-12-30 |
| urgente | CVE-2026-150061 | Linux | 9.1 | 2.7 % | 2026-12-26 |
| urgente | CVE-2026-160317 | — | 10.0 | 2.7 % | 2026-12-27 |
| urgente | CVE-2026-160176 | D-Link | 9.3 | 2.5 % | 2026-12-27 |

### Lenguajes (registros de paquetes, últimos 7 días)

| Lenguaje | Estado | Paquetes maliciosos | Avisos críticos / altos |
|---|---|---|---|
| JavaScript / TypeScript (npm) | 🔴 paquetes maliciosos | 188 | 1 / 38 |
| Python (PyPI) | 🔴 paquetes maliciosos | 64 | 1 / 4 |
| Java / Kotlin (Maven) | 🟠 avisos críticos | 0 | 2 / 2 |
| .NET (C#) (NuGet) | 🔴 el lenguaje se explota | 0 | 0 / 0 |
| PHP (Packagist) | 🟠 avisos críticos | 0 | 1 / 1 |
| Go (Go modules) | 🟡 avisos altos | 0 | 0 / 2 |
| Rust (crates.io) | 🟠 avisos críticos | 0 | 1 / 1 |
| Ruby (RubyGems) | 🔴 paquetes maliciosos | 1 | 2 / 2 |
| Erlang / Elixir (Hex) | 🟢 sin alertas | 0 | 0 / 0 |
| Dart / Flutter (pub.dev) | 🟢 sin alertas | 0 | 0 / 0 |
| Swift (SwiftPM) | 🟢 sin alertas | 0 | 0 / 0 |
| GitHub Actions (Marketplace) | 🟢 sin alertas | 0 | 0 / 0 |

### Sistemas

| Sistema | Estado | CVE nuevos | CVSS ≥ 9 | En KEV (30 días) |
|---|---|---|---|---|
| Aplicaciones web y CMS | 🔴 explotación activa | 930 | 79 | 12 |
| Linux | 🔴 explotación activa | 343 | 4 | 2 |
| Virtualización y nube | 🔴 explotación activa | 19 | 3 | 2 |
| Software empresarial | 🔴 explotación activa | 66 | 19 | 7 |
| Red, VPN y firewalls | 🔴 explotación activa | 3 | 2 | 11 |
| Apple (macOS · iOS) | 🔴 explotación activa | 5 | 1 | 3 |
| Windows y Microsoft | 🔴 explotación activa | 33 | 1 | 4 |
| Navegadores | 🔴 explotación activa | 3 | 0 | 1 |
| Lenguajes y entornos de ejecución | 🔴 explotación activa | 0 | 0 | 1 |
| Otros | 🔴 explotación activa | 1503 | 178 | 30 |
| Librerías de código abierto | 🟠 riesgo alto | 164 | 15 | 0 |
| Routers domésticos, IoT y cámaras | 🟠 riesgo alto | 32 | 9 | 0 |
| IA y agentes (LLM · MCP) | 🟠 riesgo alto | 40 | 6 | 0 |
| Servidores y servicios | 🟠 riesgo alto | 75 | 1 | 0 |
| Industrial (OT · ICS) | 🟢 vigilar | 8 | 0 | 0 |
| Android | 🟢 vigilar | 5 | 0 | 0 |
<!-- CTI:END -->
