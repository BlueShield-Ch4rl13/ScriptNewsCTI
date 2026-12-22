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
**Última actualización:** 2026-12-22 09:58 UTC · **IOCs recolectados:** 1977 · **CVEs KEV recientes:** 48

### Últimos IOCs (defangueados, máx. 25)

| Score | Gravedad | IOC | Tipo | Amenaza | Fuente | Visto |
|---|---|---|---|---|---|---|
| 76 (alta) | alta | `45[.]9[.]156[.]209:59666` | ip:port | Mirai | ThreatFox | 2026-12-21 09:47:40 UTC |
| 68 (media) | media | `185[.]177[.]72[.]43:80` | ip:port | Unknown malware | ThreatFox | 2026-12-22 06:28:54 UTC |
| 65 (media) | media | `hxxp://157[.]211[.]126[.]243:52101/i` | url | Mozi | ThreatFox, URLhaus | 2026-12-22 09:44:00 UTC |
| 61 (media) | media | `hxxp://87[.]2[.]153[.]25:34890/i` | url | Mozi | ThreatFox, URLhaus | 2026-12-22 09:43:58 UTC |
| 60 (media) | media | `33390d038a90aed7bcf7f5729e72c6b5a9db3c4d11cdd141216df9e3b9180eb7` | filehash-sha256 | AMOS | ThreatFox | 2026-12-22 02:28:52 UTC |
| 60 (media) | media | `369c9896d6a3004615de8f12da686ef90bc5f9d70391baafa2385a03a14a1314` | filehash-sha256 | AMOS | ThreatFox | 2026-12-22 02:27:36 UTC |
| 60 (media) | media | `f76b48ea57bff40ccca8f09dd64dd2d2fb47b5fe59b408ad894b65b198050900` | filehash-sha256 | AMOS | ThreatFox | 2026-12-22 02:26:22 UTC |
| 60 (media) | media | `7f924bc61a335e8bd3a7785ae5faf0fe07e33d4675fdfdab821bc8e00f8067a9` | filehash-sha256 | AMOS | ThreatFox | 2026-12-22 02:23:52 UTC |
| 60 (media) | media | `b3486b8d22426fd7f201194aa025ecac340a3318f2bde8b5962c2df220a47c67` | filehash-sha256 | AMOS | ThreatFox | 2026-12-22 02:17:15 UTC |
| 60 (media) | media | `8f6c15540f8ebbd5da32f459c2cb78ef2d47f1c0d2daa8661be17a233bbc3283` | filehash-sha256 | AMOS | ThreatFox | 2026-12-22 02:13:44 UTC |
| 60 (media) | media | `ce3f22005cbd3e4aeaccd928a07971fa3da4cfcf0f7ef86b9bdca60d1ce52aea` | filehash-sha256 | AMOS | ThreatFox | 2026-12-22 02:10:22 UTC |
| 60 (media) | media | `aa0b18508a413999e0be21c8c76b8daba66952c562567498affa310cea7988c1` | filehash-sha256 | AMOS | ThreatFox | 2026-12-22 02:04:57 UTC |
| 60 (media) | media | `83de517530fe80521a32349a5052dd8dd8095e219bbc88816ce7665a68d17672` | filehash-sha256 | AMOS | ThreatFox | 2026-12-22 02:01:26 UTC |
| 59 (media) | media | `c84615bfca83ebf85c4e48ee2ded23841046f5eaeaab7867d9b601961d6efdf0` | filehash-sha256 | Unknown malware | ThreatFox | 2026-12-22 05:03:55 UTC |
| 59 (media) | media | `1360f21c13defb6abfb70dc2302a4790443738bb93954924b8b5f6db630f1696` | filehash-sha256 | AMOS | ThreatFox | 2026-12-22 02:25:07 UTC |
| 59 (media) | media | `106[.]75[.]60[.]229:24242` | ip:port | Unknown malware | ThreatFox | 2026-12-21 20:26:10 UTC |
| 58 (media) | alta | `hxxp://43[.]161[.]243[.]73:28080/c2[.]sh` | url | Unknown Loader | ThreatFox | 2026-12-22 09:44:03 UTC |
| 58 (media) | alta | `3fe0db771a5f010e9f0900ff8e349609d71d87ac2654559ee71c0c576164bfc2` | filehash-sha256 | Unknown Loader | ThreatFox | 2026-12-22 05:03:17 UTC |
| 58 (media) | alta | `hxxp://2[.]26[.]145[.]136:8091/[.]Sx86_64` | url | Unknown Loader | ThreatFox | 2026-12-22 05:03:17 UTC |
| 58 (media) | alta | `103[.]215[.]218[.]5:10473` | ip:port | NjRAT | ThreatFox | 2026-12-22 02:15:04 UTC |
| 57 (media) | alta | `hxxp://149[.]245[.]193[.]189:8000/w5probe[.]sh` | url | Unknown Loader | ThreatFox | 2026-12-22 05:03:17 UTC |
| 57 (media) | media | `hxxps://roshaders[.]cc/api/execute` | url | Unknown malware | ThreatFox | 2026-12-22 05:03:16 UTC |
| 57 (media) | media | `43[.]106[.]51[.]119:443` | ip:port | Unknown malware | ThreatFox | 2026-12-22 00:22:39 UTC |
| 56 (media) | media | `172[.]234[.]157[.]199:8443` | ip:port | Evilginx | ThreatFox | 2026-12-22 09:44:24 UTC |
| 56 (media) | alta | `hxxp://82[.]39[.]155[.]169/mipsel` | url | Mirai | ThreatFox | 2026-12-22 09:44:03 UTC |

### CVEs explotados activamente (CISA KEV, últimos 14 días)

| CVE | Producto | Añadido | Ransomware |
|---|---|---|---|
| CVE-2026-152070 | Acronis Acronis Backup | 2026-12-18 | Unknown |
| CVE-2026-152079 | Acronis Acronis Backup | 2026-12-18 | Unknown |
| CVE-2026-146888 | Mitel MiCollab | 2026-12-18 | Unknown |
| CVE-2026-146879 | Mitel MiCollab | 2026-12-18 | Unknown |
| CVE-2026-146868 | Mitel MiCollab and MiVoice | 2026-12-18 | Unknown |
| CVE-2026-146859 | Mitel MiCollab | 2026-12-18 | Unknown |
| CVE-2026-146857 | Mitel MiCollab | 2026-12-18 | Unknown |
| CVE-2026-155117 | Mitel MiCollab | 2026-12-18 | Unknown |
| CVE-2026-155111 | Mitel MiCollab | 2026-12-18 | Unknown |
| CVE-2026-155112 | Mitel MiCollab | 2026-12-18 | Unknown |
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

### Avisos de seguridad de los últimos 7 días

**305** avisos de 25/26 fuentes (fabricantes, CERT, exploits y noticias) · **51** de algo que ya se explota · **8** de día cero · **17** sin parche

**Lo más citado:** CVE-2026-131524 (6 fuentes, KEV) · CVE-2026-114938 (4 fuentes) · CVE-2026-145705 (4 fuentes, KEV) · CVE-2026-98432 (4 fuentes) · CVE-2026-111497 (3 fuentes, KEV) · CVE-2026-142748 (3 fuentes, KEV) · CVE-2026-105519 (3 fuentes, KEV) · CVE-2026-152654 (3 fuentes)

| Fecha | Fuente | Aviso | Señales |
|---|---|---|---|
| 2026-12-22 | SecurityWeek | [Apple Resolves iOS Zero-Day Linked to Highly Targeted Attack](https://www.securityweek.com/apple-resolves-ios-zero-day-linked-to-highly-targeted-attack/) | día cero |
| 2026-12-22 | The Hacker News | [Apple Patches iPhone Zero-Day Vulnerability Suspected of Exploitation in Targeted Attacks](https://thehackernews.com/2026/12/apple-patches-iphone-zero-day.html) | día cero |
| 2026-12-21 | CERT-EU | [2026-029: Critical Vulnerability in Keycloak](https://cert.europa.eu/publications/security-advisories/2026-029/) | crítica |
| 2026-12-21 | Ubuntu | [USN-9847-2: Linux kernel (Raspberry Pi) vulnerabilities](https://ubuntu.com/security/notices/USN-9847-2) | explotada |
| 2026-12-21 | Ubuntu | [USN-9888-1: PHP vulnerabilities](https://ubuntu.com/security/notices/USN-9888-1) | crítica |
| 2026-12-21 | Segu-Info | [Google descubre una nueva forma de activar una vulnerabilidad crítica en el kernel de Linux (CVE-2026-98432)](http://blog.segu-info.com.ar/2026/12/google-descubre-una-nueva-forma-de.html) | sin parche, crítica |
| 2026-12-21 | INCIBE-CERT | [Uso de una semilla predecible en productos de ConnectWise](https://www.incibe.es/incibe-cert/alerta-temprana/avisos/uso-de-una-semilla-predecible-en-productos-de-connectwise) | crítica |
| 2026-12-21 | INCIBE-CERT · industrial | [Inyección de código en productos de Schneider Electric](https://www.incibe.es/incibe-cert/alerta-temprana/avisos-sci/inyeccion-de-codigo-en-productos-de-schneider-electric) | explotada |
| 2026-12-21 | INCIBE-CERT · industrial | [Múltiples vulnerabilidades en productos de Bosch](https://www.incibe.es/incibe-cert/alerta-temprana/avisos-sci/multiples-vulnerabilidades-en-productos-de-bosch-3) | explotada |
| 2026-12-21 | BleepingComputer | [Critical Keycloak flaw reportedly exploited to hijack accounts](https://www.bleepingcomputer.com/news/security/critical-keycloak-flaw-reportedly-exploited-to-hijack-accounts/) | explotada, crítica |
| 2026-12-19 | SecurityWeek | [Fresh Acronis cPanel Backup Plugin Flaws Exploited in Attacks](https://www.securityweek.com/fresh-acronis-cpanel-backup-plugin-flaws-exploited-in-attacks/) | explotada |
| 2026-12-19 | The Hacker News | [Google Finds New Way to Trigger Critical Linux Kernel Flaw Without Multipath TCP](https://thehackernews.com/2026/12/google-finds-new-way-to-trigger.html) | crítica |
| 2026-12-19 | The Hacker News | [Hackers Exploit Two Acronis Backup Plugin Flaws Threatening Linux Hosting Servers](https://thehackernews.com/2026/12/hackers-exploit-two-acronis-backup.html) | explotada |
| 2026-12-18 | The Hacker News | [Hackers Exploit Eight Mitel MiCollab and MiVoice Flaws, Including Critical RCE Bugs](https://thehackernews.com/2026/12/hackers-exploit-eight-mitel-micollab.html) | explotada, crítica |
| 2026-12-18 | Segu-Info | [Vulnerabilidad crítica en JSON.parse de Node.js 26 permitiría la ejecución remota de código sin necesidad de a](http://blog.segu-info.com.ar/2026/12/vulnerabilidad-critica-en-jsonparse-de.html) | crítica |
| 2026-12-18 | The Hacker News | [Critical LiteLLM Proxy Flaws Enable Admin Takeover and AI Provider API Key Theft](https://thehackernews.com/2026/12/critical-litellm-proxy-flaws-enable.html) | crítica |
| 2026-12-18 | CISA | [CISA Adds 10 Known Exploited Vulnerabilities to Catalog](https://www.cisa.gov/news-events/alerts/2026/12/18/cisa-adds-10-known-exploited-vulnerabilities-catalog) | explotada, crítica |
| 2026-12-18 | SecurityWeek | [Critical Ping Identity Vulnerability Exploited in Attacks](https://www.securityweek.com/critical-ping-identity-vulnerability-exploited-in-attacks/) | explotada, crítica |
| 2026-12-18 | BleepingComputer | [New Barracuda ESG vulnerability exploited in zero-day attacks](https://www.bleepingcomputer.com/news/security/barracuda-patches-security-gateway-zero-day-exploited-in-attacks/) | explotada, día cero |
| 2026-12-18 | SecurityWeek | [Second Anthropic-Found Drupal Flaw Comes Under Attack](https://www.securityweek.com/second-anthropic-found-drupal-flaw-comes-under-attack/) | explotada |
| 2026-12-18 | INCIBE-CERT | [Omisión de autenticación en Keycloak y Red Hat Single Sign-On](https://www.incibe.es/incibe-cert/alerta-temprana/avisos/omision-de-autenticacion-en-keycloak-y-red-hat-single-sign) | crítica |
| 2026-12-18 | INCIBE-CERT · industrial | [Múltiples vulnerabilidades en productos de Siemens](https://www.incibe.es/incibe-cert/alerta-temprana/avisos-sci/multiples-vulnerabilidades-en-productos-de-siemens-3) | explotada |
| 2026-12-18 | INCIBE-CERT · industrial | [Múltiples vulnerabilidades en TPDIN-SC48-20 de Tycon Systems](https://www.incibe.es/incibe-cert/alerta-temprana/avisos-sci/multiples-vulnerabilidades-en-tpdin-sc48-20-de-tycon-systems) | crítica |
| 2026-12-18 | BleepingComputer | [SonicWall warns of critical SMA1000 flaw targeted in attacks](https://www.bleepingcomputer.com/news/security/sonicwall-warns-of-critical-sma1000-flaw-targeted-in-attacks/) | crítica |
| 2026-12-18 | SecurityWeek | [Barracuda Warns of Third Exploited ESG Vulnerability Since November](https://www.securityweek.com/barracuda-warns-of-third-exploited-esg-vulnerability-since-november/) | explotada, crítica |

### Vulnerabilidades de los últimos 7 días

**4729** CVE publicados · **15** ya explotados · **144** urgentes · **468** con CVSS ≥ 9 · **353** paquetes maliciosos en los registros · **0** con exploit en Exploit-DB · **14** explotados desde el primer día

Prioridad: *explotada* (CISA KEV o SSVC «active») > *urgente* (EPSS ≥ 10 %, o CVSS ≥ 9 con EPSS ≥ 1 % o prueba de concepto) > *alta* (CVSS ≥ 7, percentil EPSS ≥ 90 o PoC). Un exploit de Exploit-DB cuenta como prueba de concepto.

| Prioridad | CVE | Fabricante | CVSS | EPSS | Publicado |
|---|---|---|---|---|---|
| explotada | CVE-2026-131524 | Cisco | 10.0 | 9.8 % | 2026-12-16 |
| explotada | CVE-2026-146888 | Mitel | 9.0 | 4.1 % | 2026-12-18 |
| explotada | CVE-2026-152079 | Acronis | 8.8 | 3.5 % | 2026-12-17 |
| explotada | CVE-2026-146859 | Mitel | 7.2 | 3.4 % | 2026-12-18 |
| explotada | CVE-2026-155112 | Mitel | 8.8 | 3.3 % | 2026-12-18 |
| explotada | CVE-2026-151754 | Barracuda Networks | 9.8 | 2.8 % | 2026-12-16 |
| explotada | CVE-2026-133146 | Ping Identity | 9.8 | 2.7 % | 2026-12-17 |
| explotada | CVE-2026-146868 | Mitel | 9.9 | 2.1 % | 2026-12-18 |
| explotada | CVE-2026-155111 | Mitel | 9.8 | 1.8 % | 2026-12-18 |
| explotada | CVE-2026-154269 | Drupal | 5.3 | 1.7 % | 2026-12-17 |
| explotada | CVE-2026-146857 | Mitel | 7.2 | 1.6 % | 2026-12-18 |
| explotada | CVE-2026-146879 | Mitel | 6.5 | 1.6 % | 2026-12-18 |
| explotada | CVE-2026-152070 | Acronis | 8.8 | 1.1 % | 2026-12-17 |
| explotada | CVE-2026-155117 | Mitel | 7.8 | 0.6 % | 2026-12-18 |
| explotada | CVE-2026-155261 | — | 6.9 | 0.6 % | 2026-12-18 |
| urgente | CVE-2026-127507 | Oracle | 9.8 | 7.3 % | 2026-12-15 |
| urgente | CVE-2026-155121 | — | 10.0 | 7.0 % | 2026-12-18 |
| urgente | CVE-2026-155119 | — | 9.8 | 5.0 % | 2026-12-18 |
| urgente | CVE-2026-143945 | — | 9.8 | 4.8 % | 2026-12-17 |
| urgente | CVE-2026-153034 | Canonical (Ubuntu) | 9.9 | 4.5 % | 2026-12-18 |
| urgente | CVE-2026-156256 | Linksys | 10.0 | 4.2 % | 2026-12-21 |
| urgente | CVE-2026-156240 | Linksys | 9.1 | 3.8 % | 2026-12-21 |
| urgente | CVE-2026-156239 | Linksys | 9.1 | 3.7 % | 2026-12-21 |
| urgente | CVE-2026-128988 | — | 9.2 | 3.7 % | 2026-12-17 |
| urgente | CVE-2026-155114 | — | 9.1 | 3.6 % | 2026-12-18 |

### Lenguajes (registros de paquetes, últimos 7 días)

| Lenguaje | Estado | Paquetes maliciosos | Avisos críticos / altos |
|---|---|---|---|
| JavaScript / TypeScript (npm) | 🔴 paquetes maliciosos | 247 | 2 / 5 |
| Python (PyPI) | 🔴 paquetes maliciosos | 93 | 1 / 3 |
| Java / Kotlin (Maven) | 🟡 avisos altos | 0 | 0 / 4 |
| .NET (C#) (NuGet) | 🔴 el lenguaje se explota | 0 | 0 / 0 |
| PHP (Packagist) | 🟡 avisos altos | 0 | 0 / 1 |
| Go (Go modules) | 🔴 paquetes maliciosos | 4 | 0 / 2 |
| Rust (crates.io) | 🔴 paquetes maliciosos | 7 | 0 / 1 |
| Ruby (RubyGems) | 🔴 paquetes maliciosos | 2 | 0 / 0 |
| Erlang / Elixir (Hex) | 🟡 avisos altos | 0 | 0 / 3 |
| Dart / Flutter (pub.dev) | 🟢 sin alertas | 0 | 0 / 0 |
| Swift (SwiftPM) | 🟢 sin alertas | 0 | 0 / 0 |
| GitHub Actions (Marketplace) | 🟡 avisos altos | 0 | 0 / 1 |

### Sistemas

| Sistema | Estado | CVE nuevos | CVSS ≥ 9 | En KEV (30 días) |
|---|---|---|---|---|
| Aplicaciones web y CMS | 🔴 explotación activa | 1286 | 67 | 13 |
| Software empresarial | 🔴 explotación activa | 498 | 71 | 6 |
| Linux | 🔴 explotación activa | 568 | 32 | 2 |
| Red, VPN y firewalls | 🔴 explotación activa | 26 | 7 | 11 |
| Navegadores | 🔴 explotación activa | 259 | 60 | 1 |
| Virtualización y nube | 🔴 explotación activa | 70 | 15 | 2 |
| Windows y Microsoft | 🔴 explotación activa | 52 | 5 | 4 |
| Apple (macOS · iOS) | 🔴 explotación activa | 14 | 0 | 2 |
| Lenguajes y entornos de ejecución | 🔴 explotación activa | 0 | 0 | 1 |
| Otros | 🔴 explotación activa | 1611 | 143 | 29 |
| Routers domésticos, IoT y cámaras | 🟠 riesgo alto | 105 | 49 | 0 |
| Librerías de código abierto | 🟠 riesgo alto | 86 | 9 | 0 |
| IA y agentes (LLM · MCP) | 🟠 riesgo alto | 63 | 7 | 0 |
| Android | 🟠 riesgo alto | 18 | 1 | 0 |
| Industrial (OT · ICS) | 🟠 riesgo alto | 5 | 2 | 0 |
| Servidores y servicios | 🟢 vigilar | 68 | 0 | 0 |
<!-- CTI:END -->
