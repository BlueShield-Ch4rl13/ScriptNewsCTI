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
**Última actualización:** 2026-12-25 09:58 UTC · **IOCs recolectados:** 1859 · **CVEs KEV recientes:** 44

### Últimos IOCs (defangueados, máx. 25)

| Score | Gravedad | IOC | Tipo | Amenaza | Fuente | Visto |
|---|---|---|---|---|---|---|
| 75 (alta) | media | `64[.]89[.]160[.]67:8082` | ip:port | Unknown malware | ThreatFox | 2026-12-25 09:39:41 UTC |
| 71 (alta) | alta | `62[.]105[.]220[.]51:80` | ip:port | Mirai | ThreatFox | 2026-12-25 09:34:47 UTC |
| 71 (alta) | media | `169[.]128[.]70[.]60:7001` | ip:port | Unknown malware | ThreatFox | 2026-12-25 09:34:45 UTC |
| 70 (alta) | media | `8[.]211[.]186[.]31:443` | ip:port | Unknown malware | ThreatFox | 2026-12-25 00:20:57 UTC |
| 64 (media) | media | `149[.]28[.]129[.]194:8080` | ip:port | Unknown malware | ThreatFox | 2026-12-25 09:35:33 UTC |
| 64 (media) | alta | `79[.]137[.]192[.]134:1999` | ip:port | Mirai | ThreatFox | 2026-12-25 09:35:26 UTC |
| 61 (media) | alta | `hxxps://dfsjfisafosdikfos[.]info` | url | Unknown Stealer | ThreatFox | 2026-12-25 09:36:52 UTC |
| 61 (media) | alta | `7d93a5011397de2c7156537389106022af730ce95e2d7276148d5c2c12f841a0` | filehash-sha256 | Unknown Stealer | ThreatFox | 2026-12-25 09:36:41 UTC |
| 60 (media) | alta | `hxxps://lewokodwqko[.]icu` | url | Unknown Stealer | ThreatFox | 2026-12-25 09:36:53 UTC |
| 60 (media) | alta | `hxxps://shopguoerve[.]pro` | url | Unknown Stealer | ThreatFox | 2026-12-25 09:36:52 UTC |
| 60 (media) | alta | `hxxps://isosissisisossfiof[.]com` | url | Unknown Stealer | ThreatFox | 2026-12-25 09:36:51 UTC |
| 60 (media) | media | `82328b90c2cae1ebd98be9ddef4ace7544fdd1c416b1b84738ff2ba4cd2ee677` | filehash-sha256 | AMOS | ThreatFox | 2026-12-25 00:53:43 UTC |
| 60 (media) | media | `efc9d7b6f3d8c682915b9aab7f541a34109ac099887c17d4f133e6b2d152ec91` | filehash-sha256 | AMOS | ThreatFox | 2026-12-25 00:52:22 UTC |
| 60 (media) | media | `7a6e7f263bca2a09099274e38e966688bfc3400dbdb2f03e6260495bf4f75041` | filehash-sha256 | AMOS | ThreatFox | 2026-12-25 00:50:50 UTC |
| 60 (media) | media | `96275d80d1fd46e0b8c7ec89ad9a8b2a36320583be50bee10e47971ab395bfb9` | filehash-sha256 | AMOS | ThreatFox | 2026-12-25 00:47:20 UTC |
| 60 (media) | media | `af0ca1b9197b0d28edee473752af4167d6ec58c9002135018d818728feb775fe` | filehash-sha256 | AMOS | ThreatFox | 2026-12-25 00:45:59 UTC |
| 60 (media) | media | `0f40f3a599dd48a807ef712f160a1913891cee81b2f9398317016961777ce591` | filehash-sha256 | AMOS | ThreatFox | 2026-12-25 00:44:41 UTC |
| 60 (media) | media | `58c6e7ea320ca5e527a601318e6692db083e9ab906b2e61192e8cf0c958bd689` | filehash-sha256 | AMOS | ThreatFox | 2026-12-25 00:41:23 UTC |
| 60 (media) | media | `3ea13c93ff7b594df79bd46f5e63134d1463adbffcfff6a5b911ed59b36e0d22` | filehash-sha256 | AMOS | ThreatFox | 2026-12-25 00:38:00 UTC |
| 60 (media) | media | `9ac0810be016f28add2ddbd044a7837aa59b0842e6cd8b886ca1aa69f5d78bab` | filehash-sha256 | AMOS | ThreatFox | 2026-12-25 00:36:27 UTC |
| 60 (media) | media | `a058668bdd28b60b6ca816a3eb5714e81de0e04ffb2baea4570bfbeadb965eed` | filehash-sha256 | AMOS | ThreatFox | 2026-12-25 00:32:51 UTC |
| 60 (media) | media | `359556cad9709181a00d0a543992d9fd86f80f57fe78fc31e88e75bd10d83902` | filehash-sha256 | Unknown malware | ThreatFox | 2026-12-24 17:55:41 UTC |
| 59 (media) | media | `4344d55585bf47c0e620cd615140ea6e8c233e94c37ccf11dea6a8be130b66ef` | filehash-sha256 | AMOS | ThreatFox | 2026-12-25 00:43:06 UTC |
| 59 (media) | media | `9ac0c049ad9c087c1352f5296aed75a62e48705def3859e1b4f1de50757d2dda` | filehash-sha256 | AMOS | ThreatFox | 2026-12-25 00:39:52 UTC |
| 59 (media) | media | `3c65270bed617a2d8eceded3e50f7da839f02cbbe685fdedb3b629e5b1e01c8d` | filehash-sha256 | Unknown malware | ThreatFox | 2026-12-24 17:55:44 UTC |

### CVEs explotados activamente (CISA KEV, últimos 14 días)

| CVE | Producto | Añadido | Ransomware |
|---|---|---|---|
| CVE-2026-156442 | Quantum CatDV | 2026-12-23 | Unknown |
| CVE-2026-156441 | Quantum CatDV | 2026-12-23 | Unknown |
| CVE-2026-125615 | Six Apart Movable Type | 2026-12-23 | Unknown |
| CVE-2026-144980 | Six Apart Movable Type | 2026-12-23 | Unknown |
| CVE-2026-138442 | ServiceNow ServiceNow AI Platform | 2026-12-22 | Unknown |
| CVE-2026-145459 | Apple iOS and iPadOS | 2026-12-22 | Unknown |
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

### Avisos de seguridad de los últimos 7 días

**175** avisos de 25/26 fuentes (fabricantes, CERT, exploits y noticias) · **28** de algo que ya se explota · **11** de día cero · **5** sin parche

**Lo más citado:** CVE-2026-145459 (3 fuentes, KEV) · CVE-2026-128988 (2 fuentes) · CVE-2026-150630 (2 fuentes) · CVE-2026-151070 (2 fuentes) · CVE-2026-142748 (2 fuentes, KEV) · CVE-2026-151113 (2 fuentes) · CVE-2026-111497 (2 fuentes, KEV) · CVE-2026-146888 (2 fuentes, KEV)

| Fecha | Fuente | Aviso | Señales |
|---|---|---|---|
| 2026-12-24 | The Hacker News | [PaperCut Warns of Active Exploitation of Multiple Unpatched Flaws in Internet-Facing NG/MF Servers](https://thehackernews.com/2026/12/papercut-warns-of-ai-generated-attacks.html) | explotada, día cero, sin parche |
| 2026-12-24 | BleepingComputer | [PaperCut NG, MF servers targeted in AI-assisted zero-day attacks](https://www.bleepingcomputer.com/news/security/papercut-ng-mf-servers-targeted-in-ai-assisted-zero-day-attacks/) | explotada, día cero |
| 2026-12-24 | SecurityWeek | [CISA Orders Urgent Fixes for Two Quantum CatDV Zero-Days](https://www.securityweek.com/cisa-orders-urgent-fixes-for-two-quantum-catdv-zero-days/) | día cero |
| 2026-12-24 | SecurityWeek | [Three Movable Type Vulnerabilities Exploited in Attacks](https://www.securityweek.com/three-movable-type-vulnerabilities-exploited-in-attacks/) | explotada |
| 2026-12-24 | BleepingComputer | [MongoDB warns of critical flaw enabling admin password resets](https://www.bleepingcomputer.com/news/security/critical-mongodb-ops-manager-flaw-lets-hackers-reset-admin-passwords/) | crítica |
| 2026-12-24 | The Hacker News | [Attackers Exploit 3 Critical Trellix HX Flaws, Including a CVSS 10.0 Command Execution Flaw](https://thehackernews.com/2026/12/attackers-exploit-3-critical-trellix-hx.html) | explotada, crítica |
| 2026-12-24 | The Hacker News | [Hackers Exploit Two Quantum CatDV Zero-Days to Create Admin Accounts and Write Files](https://thehackernews.com/2026/12/hackers-exploit-two-quantum-catdv-zero.html) | explotada, día cero, crítica |
| 2026-12-23 | The Hacker News | [Critical MongoDB Ops Manager Flaw Lets Unauthenticated Attackers Reset Admin Passwords](https://thehackernews.com/2026/12/critical-mongodb-ops-manager-flaw-lets.html) | crítica |
| 2026-12-23 | Microsoft | [CVE-2026-142748 .NET Framework Remote Code Execution Vulnerability](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748) | explotada |
| 2026-12-23 | The Hacker News | [Grafana Patches Critical SQL Expressions Flaw That Could Let Viewers Execute Arbitrary Code](https://thehackernews.com/2026/12/grafana-patches-critical-sql.html) | crítica |
| 2026-12-23 | CISA | [CISA Adds Four Known Exploited Vulnerabilities to Catalog](https://www.cisa.gov/news-events/alerts/2026/12/23/cisa-adds-four-known-exploited-vulnerabilities-catalog) | explotada, crítica |
| 2026-12-23 | BleepingComputer | [ServiceNow warns of AI Platform zero-day exploited in attacks](https://www.bleepingcomputer.com/news/security/servicenow-warns-of-ai-platform-zero-day-exploited-in-attacks/) | explotada, día cero |
| 2026-12-23 | SecurityWeek | [CISA Calls for Urgent Patching of ServiceNow Flaw Exploited as Zero-Day](https://www.securityweek.com/cisa-calls-for-urgent-patching-of-servicenow-flaw-exploited-as-zero-day/) | explotada, día cero |
| 2026-12-23 | INCIBE-CERT | [Múltiples vulnerabilidades en Dynamo de NVIDIA](https://www.incibe.es/incibe-cert/alerta-temprana/avisos/multiples-vulnerabilidades-en-dynamo-de-nvidia) | crítica |
| 2026-12-23 | INCIBE-CERT · industrial | [Múltiples vulnerabilidades en productos de Beckhoff](https://www.incibe.es/incibe-cert/alerta-temprana/avisos-sci/multiples-vulnerabilidades-en-productos-de-beckhoff-1) | explotada |
| 2026-12-23 | SecurityWeek | [Critical Trellix Vulnerabilities Linked to Zero-Day Attacks](https://www.securityweek.com/critical-trellix-vulnerabilities-linked-to-zero-day-attacks/) | explotada, día cero, crítica |
| 2026-12-23 | Palo Alto Networks | [CVE-2026-109618 Impact of Critical Vulnerabilities in PHP (CVE-2026-109618, CVE-2026-109619) on Palo Alto Netw](https://security.paloaltonetworks.com/CVE-2026-109618) | explotada, crítica |
| 2026-12-23 | Palo Alto Networks | [CVE-2026-111497 Portfolio Status: Impact of Brotli Vulnerability (CVE-2026-111497) on Palo Alto Networks Produ](https://security.paloaltonetworks.com/CVE-2026-111497) | explotada, crítica |
| 2026-12-22 | The Hacker News | [Hacker Breaches W3C via Critical HTML Validator Flaw, Steals Account Password Hashes](https://thehackernews.com/2026/12/hacker-breaches-w3c-via-critical-html.html) | crítica |
| 2026-12-22 | CISA | [CISA Adds Two Known Exploited Vulnerabilities to Catalog](https://www.cisa.gov/news-events/alerts/2026/12/22/cisa-adds-two-known-exploited-vulnerabilities-catalog) | explotada |
| 2026-12-22 | BleepingComputer | [Apple patches MobileBackup zero-day flaw exploited in attacks](https://www.bleepingcomputer.com/news/security/apple-patches-mobilebackup-zero-day-flaw-exploited-in-attacks/) | explotada, día cero |
| 2026-12-22 | SecurityWeek | [Apple Resolves iOS Zero-Day Linked to Highly Targeted Attack](https://www.securityweek.com/apple-resolves-ios-zero-day-linked-to-highly-targeted-attack/) | explotada, día cero |
| 2026-12-22 | The Hacker News | [Apple Patches iPhone Zero-Day Vulnerability Suspected of Exploitation in Targeted Attacks](https://thehackernews.com/2026/12/apple-patches-iphone-zero-day.html) | explotada, día cero |
| 2026-12-21 | CERT-EU | [2026-029: Critical Vulnerability in Keycloak](https://cert.europa.eu/publications/security-advisories/2026-029/) | crítica |
| 2026-12-21 | Ubuntu | [USN-9847-2: Linux kernel (Raspberry Pi) vulnerabilities](https://ubuntu.com/security/notices/USN-9847-2) | explotada |

### Vulnerabilidades de los últimos 7 días

**4086** CVE publicados · **13** ya explotados · **117** urgentes · **300** con CVSS ≥ 9 · **392** paquetes maliciosos en los registros · **0** con exploit en Exploit-DB · **10** explotados desde el primer día

Prioridad: *explotada* (CISA KEV o SSVC «active») > *urgente* (EPSS ≥ 10 %, o CVSS ≥ 9 con EPSS ≥ 1 % o prueba de concepto) > *alta* (CVSS ≥ 7, percentil EPSS ≥ 90 o PoC). Un exploit de Exploit-DB cuenta como prueba de concepto.

| Prioridad | CVE | Fabricante | CVSS | EPSS | Publicado |
|---|---|---|---|---|---|
| explotada | CVE-2026-146888 | Mitel | 9.0 | 3.8 % | 2026-12-18 |
| explotada | CVE-2026-146859 | Mitel | 7.2 | 3.2 % | 2026-12-18 |
| explotada | CVE-2026-155112 | Mitel | 8.8 | 3.1 % | 2026-12-18 |
| explotada | CVE-2026-146868 | Mitel | 9.9 | 2.5 % | 2026-12-18 |
| explotada | CVE-2026-155111 | Mitel | 9.8 | 1.7 % | 2026-12-18 |
| explotada | CVE-2026-146857 | Mitel | 7.2 | 1.5 % | 2026-12-18 |
| explotada | CVE-2026-156441 | Quantum | 9.1 | 1.4 % | 2026-12-21 |
| explotada | CVE-2026-146879 | Mitel | 6.5 | 1.4 % | 2026-12-18 |
| explotada | CVE-2026-144980 | Six Apart | 8.7 | 1.2 % | 2026-12-23 |
| explotada | CVE-2026-156442 | Quantum | 8.1 | 0.9 % | 2026-12-21 |
| explotada | CVE-2026-155261 | — | 6.9 | 0.6 % | 2026-12-18 |
| explotada | CVE-2026-145459 | Apple | 7.0 | 0.6 % | 2026-12-21 |
| explotada | CVE-2026-155117 | Mitel | 7.8 | 0.6 % | 2026-12-18 |
| urgente | CVE-2026-155121 | — | 10.0 | 7.0 % | 2026-12-18 |
| urgente | CVE-2026-154683 | Joomla | 9.3 | 6.2 % | 2026-12-21 |
| urgente | CVE-2026-155119 | — | 9.8 | 5.0 % | 2026-12-18 |
| urgente | CVE-2026-153034 | Canonical (Ubuntu) | 9.9 | 4.5 % | 2026-12-18 |
| urgente | CVE-2026-156254 | Linksys | 9.1 | 4.3 % | 2026-12-22 |
| urgente | CVE-2026-156569 | — | 9.3 | 4.2 % | 2026-12-21 |
| urgente | CVE-2026-156354 | D-Link | 10.0 | 4.2 % | 2026-12-22 |
| urgente | CVE-2026-155114 | — | 9.1 | 3.6 % | 2026-12-18 |
| urgente | CVE-2026-157272 | — | 9.3 | 3.6 % | 2026-12-22 |
| urgente | CVE-2026-157914 | — | 9.3 | 3.5 % | 2026-12-22 |
| urgente | CVE-2019-25789 | — | 9.3 | 3.4 % | 2026-12-22 |
| urgente | CVE-2026-156590 | D-Link | 9.3 | 3.3 % | 2026-12-22 |

### Lenguajes (registros de paquetes, últimos 7 días)

| Lenguaje | Estado | Paquetes maliciosos | Avisos críticos / altos |
|---|---|---|---|
| JavaScript / TypeScript (npm) | 🔴 paquetes maliciosos | 268 | 3 / 16 |
| Python (PyPI) | 🔴 paquetes maliciosos | 111 | 1 / 9 |
| Java / Kotlin (Maven) | 🟠 avisos críticos | 0 | 2 / 9 |
| .NET (C#) (NuGet) | 🔴 el lenguaje se explota | 0 | 0 / 1 |
| PHP (Packagist) | 🟢 sin alertas | 0 | 0 / 0 |
| Go (Go modules) | 🔴 paquetes maliciosos | 1 | 0 / 3 |
| Rust (crates.io) | 🔴 paquetes maliciosos | 7 | 0 / 1 |
| Ruby (RubyGems) | 🔴 paquetes maliciosos | 5 | 0 / 0 |
| Erlang / Elixir (Hex) | 🟢 sin alertas | 0 | 0 / 0 |
| Dart / Flutter (pub.dev) | 🟢 sin alertas | 0 | 0 / 0 |
| Swift (SwiftPM) | 🟢 sin alertas | 0 | 0 / 0 |
| GitHub Actions (Marketplace) | 🟡 avisos altos | 0 | 0 / 1 |

### Sistemas

| Sistema | Estado | CVE nuevos | CVSS ≥ 9 | En KEV (30 días) |
|---|---|---|---|---|
| Aplicaciones web y CMS | 🔴 explotación activa | 1041 | 54 | 12 |
| Software empresarial | 🔴 explotación activa | 239 | 29 | 7 |
| Virtualización y nube | 🔴 explotación activa | 31 | 13 | 2 |
| Linux | 🔴 explotación activa | 701 | 19 | 2 |
| Windows y Microsoft | 🔴 explotación activa | 23 | 4 | 4 |
| Apple (macOS · iOS) | 🔴 explotación activa | 8 | 0 | 3 |
| Red, VPN y firewalls | 🔴 explotación activa | 6 | 0 | 11 |
| Navegadores | 🔴 explotación activa | 1 | 0 | 1 |
| Lenguajes y entornos de ejecución | 🔴 explotación activa | 0 | 0 | 1 |
| Otros | 🔴 explotación activa | 1678 | 123 | 29 |
| Routers domésticos, IoT y cámaras | 🟠 riesgo alto | 101 | 37 | 0 |
| Librerías de código abierto | 🟠 riesgo alto | 145 | 11 | 0 |
| IA y agentes (LLM · MCP) | 🟠 riesgo alto | 55 | 10 | 0 |
| Servidores y servicios | 🟢 vigilar | 40 | 0 | 0 |
| Android | 🟢 vigilar | 17 | 0 | 0 |
<!-- CTI:END -->
