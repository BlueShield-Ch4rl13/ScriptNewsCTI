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
**Última actualización:** 2026-12-30 21:12 UTC · **IOCs recolectados:** 2563 · **CVEs KEV recientes:** 56

### Últimos IOCs (defangueados, máx. 25)

| Score | Gravedad | IOC | Tipo | Amenaza | Fuente | Visto |
|---|---|---|---|---|---|---|
| 76 (alta) | alta | `77[.]239[.]124[.]27:18129` | ip:port | Mirai | ThreatFox | 2026-12-30 07:03:39 UTC |
| 75 (alta) | media | `204[.]194[.]49[.]13:8787` | ip:port | Unknown malware | ThreatFox | 2026-12-30 07:01:33 UTC |
| 74 (alta) | media | `91[.]219[.]236[.]113:8443` | ip:port | Unknown malware | ThreatFox | 2026-12-30 12:10:57 UTC |
| 74 (alta) | media | `43[.]167[.]13[.]49:6348` | ip:port | XMRIG | ThreatFox | 2026-12-30 07:03:45 UTC |
| 73 (alta) | media | `149[.]245[.]193[.]90:8080` | ip:port | Unknown malware | ThreatFox | 2026-12-30 12:10:54 UTC |
| 73 (alta) | media | `338f6c116a0e5047efa5c5c7dbd579887c1ae081e4d1f0f3f5c4bc742d8f18f5` | filehash-sha256 | WannaCryptor | ThreatFox | 2026-12-30 07:04:40 UTC |
| 72 (alta) | media | `194[.]140[.]199[.]249:9444` | ip:port | Unknown malware | ThreatFox | 2026-12-30 12:10:56 UTC |
| 71 (alta) | critica | `89[.]125[.]246[.]92:8081` | ip:port | Sliver | ThreatFox | 2026-12-30 19:46:48 UTC |
| 71 (alta) | media | `77[.]239[.]124[.]185:80` | ip:port | Unknown malware | ThreatFox | 2026-12-30 12:10:53 UTC |
| 71 (alta) | media | `93[.]113[.]25[.]132:961` | ip:port | Unknown malware | ThreatFox | 2026-12-30 12:09:52 UTC |
| 71 (alta) | media | `45[.]148[.]10[.]16:8788` | ip:port | Unknown malware | ThreatFox | 2026-12-30 03:30:29 UTC |
| 71 (alta) | media | `93[.]123[.]109[.]10:8788` | ip:port | Unknown malware | ThreatFox | 2026-12-30 03:30:24 UTC |
| 71 (alta) | media | `45[.]148[.]10[.]123:8788` | ip:port | Unknown malware | ThreatFox | 2026-12-30 03:30:19 UTC |
| 71 (alta) | media | `143[.]246[.]201[.]97:8080` | ip:port | Unknown malware | ThreatFox | 2026-12-30 01:35:51 UTC |
| 69 (media) | media | `209[.]99[.]184[.]167:8443` | ip:port | Unknown malware | ThreatFox | 2026-12-30 12:21:53 UTC |
| 68 (media) | media | `31[.]77[.]11[.]118:8889` | ip:port | Unknown malware | ThreatFox | 2026-12-30 12:09:50 UTC |
| 65 (media) | alta | `180c3b1768ab1a6d7ba4105a691f33e030baf016907f654ebea5828a8d463fae` | filehash-sha256 | Unknown Stealer | ThreatFox, OTX | 2026-12-30 07:03:16 UTC |
| 65 (media) | alta | `ad7f42475291eda7fe401d3a860e37532c65d60a5269d80c784f2b5ac0e8ec89` | filehash-sha256 | Unknown Stealer | ThreatFox, OTX | 2026-12-30 07:03:10 UTC |
| 65 (media) | alta | `dbe10931b917f37cdfb604dc9d48738c2d9e4fd0378e5a143f49981d12222d26` | filehash-sha256 | Unknown Stealer | ThreatFox, OTX | 2026-12-30 07:03:09 UTC |
| 65 (media) | alta | `e445bd804a51aa4be43bf9ba5cfc937b3c14d13c2ee3d219bb9721b701caf770` | filehash-sha256 | Unknown Stealer | ThreatFox, OTX | 2026-12-30 07:03:08 UTC |
| 65 (media) | alta | `3ff1d04e6f3ae4cee3d34ccb656522a9e155074dbaebb8cb86caec4d5f7dff40` | filehash-sha256 | Unknown Stealer | ThreatFox, OTX | 2026-12-30 07:03:07 UTC |
| 65 (media) | alta | `c77c6ae3bcd5aaeb7b874cad3eeb7f441fecf742596f30dd1f0b4bde22a95e10` | filehash-sha256 | Unknown Stealer | ThreatFox, OTX | 2026-12-30 07:03:06 UTC |
| 65 (media) | alta | `67d80b35e88f170e20a31493a8e0643f5d35df6babbd00a308bf3aaea80ea74b` | filehash-sha256 | Unknown Stealer | ThreatFox, OTX | 2026-12-30 07:03:06 UTC |
| 65 (media) | alta | `9136b7e4891a775d9dd21ec6025310874929648cc066eaafaf48772989d854a3` | filehash-sha256 | Unknown Stealer | ThreatFox, OTX | 2026-12-30 07:03:05 UTC |
| 65 (media) | alta | `ed2e25a47994d57e7262ad1fb60685d2b6d4d6516c65cf45d7b4b2cead375e4e` | filehash-sha256 | Unknown Stealer | ThreatFox, OTX | 2026-12-30 07:03:05 UTC |

### CVEs explotados activamente (CISA KEV, últimos 14 días)

| CVE | Producto | Añadido | Ransomware |
|---|---|---|---|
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
| CVE-2026-146879 | Mitel MiCollab | 2026-12-18 | Unknown |

### Avisos de seguridad de los últimos 7 días

**150** avisos de 26/26 fuentes (fabricantes, CERT, exploits y noticias) · **23** de algo que ya se explota · **10** de día cero · **11** sin parche

**Lo más citado:** CVE-2020-15175 (2 fuentes, KEV) · CVE-2026-107101 (2 fuentes, KEV) · CVE-2026-157642 (2 fuentes) · CVE-2026-160619 (2 fuentes, KEV) · CVE-2026-81735 (2 fuentes)

| Fecha | Fuente | Aviso | Señales |
|---|---|---|---|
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
| 2026-12-28 | SecurityWeek | [PaperCut NG/MF Zero-Days Exploited in AI-Assisted Attacks](https://www.securityweek.com/papercut-ng-mf-zero-days-exploited-in-ai-assisted-attacks/) | explotada, día cero |
| 2026-12-28 | The Hacker News | [Critical Cacti Flaw Lets Attackers Create Admin Accounts Without Logging In on Some Nginx Setups](https://thehackernews.com/2026/12/critical-cacti-flaw-lets-attackers.html) | crítica |
| 2026-12-28 | The Hacker News | [Critical Apache ActiveMQ Flaw Allows Unauthenticated RCE on Brokers with WebSockets Enabled](https://thehackernews.com/2026/12/critical-apache-activemq-flaw-allows.html) | crítica |
| 2026-12-25 | The Hacker News | [Hackers Exploit Coinbase Deposit Processing Bug to Steal Corporate Funds](https://thehackernews.com/2026/12/hackers-exploit-coinbase-deposit.html) | explotada |
| 2026-12-25 | The Hacker News | [Adminer Fixes Critical Pre-Auth RCE Flaw, But Official Docker Image Still Ships Vulnerable Version](https://thehackernews.com/2026/12/adminer-fixes-critical-pre-auth-rce.html) | crítica |
| 2026-12-24 | The Hacker News | [PaperCut Warns of Active Exploitation of Multiple Unpatched Flaws in Internet-Facing NG/MF Servers](https://thehackernews.com/2026/12/papercut-warns-of-ai-generated-attacks.html) | explotada, día cero, sin parche |

### Vulnerabilidades de los últimos 7 días

**3044** CVE publicados · **4** ya explotados · **96** urgentes · **298** con CVSS ≥ 9 · **282** paquetes maliciosos en los registros · **0** con exploit en Exploit-DB · **4** explotados desde el primer día

Prioridad: *explotada* (CISA KEV o SSVC «active») > *urgente* (EPSS ≥ 10 %, o CVSS ≥ 9 con EPSS ≥ 1 % o prueba de concepto) > *alta* (CVSS ≥ 7, percentil EPSS ≥ 90 o PoC). Un exploit de Exploit-DB cuenta como prueba de concepto.

| Prioridad | CVE | Fabricante | CVSS | EPSS | Publicado |
|---|---|---|---|---|---|
| explotada | CVE-2026-161211 | Validator | 9.8 | 6.3 % | 2026-12-28 |
| explotada | CVE-2026-160619 | PaperCut | 9.8 | 1.5 % | 2026-12-29 |
| explotada | CVE-2026-160618 | PaperCut | 4.9 | 0.6 % | 2026-12-29 |
| explotada | CVE-2026-160616 | PaperCut | 6.5 | 0.5 % | 2026-12-29 |
| urgente | CVE-2026-149118 | Apache | 8.1 | 29.3 % | 2026-12-27 |
| urgente | CVE-2026-160555 | — | 9.3 | 5.7 % | 2026-12-27 |
| urgente | CVE-2026-160415 | — | 9.3 | 5.5 % | 2026-12-26 |
| urgente | CVE-2026-110355 | — | 9.2 | 4.8 % | 2026-12-26 |
| urgente | CVE-2026-160872 | — | 9.3 | 4.3 % | 2026-12-28 |
| urgente | CVE-2026-159640 | — | 9.4 | 3.1 % | 2026-12-25 |
| urgente | CVE-2026-89014 | Draytek | 9.3 | 3.1 % | 2026-12-29 |
| urgente | CVE-2020-37295 | — | 9.3 | 2.9 % | 2026-12-24 |
| urgente | CVE-2026-160603 | — | 10.0 | 2.9 % | 2026-12-28 |
| urgente | CVE-2026-162122 | — | 10.0 | 2.8 % | 2026-12-30 |
| urgente | CVE-2026-162121 | — | 9.3 | 2.8 % | 2026-12-30 |
| urgente | CVE-2026-150061 | Linux | 9.1 | 2.7 % | 2026-12-26 |
| urgente | CVE-2026-160317 | — | 10.0 | 2.7 % | 2026-12-27 |
| urgente | CVE-2026-160176 | D-Link | 9.3 | 2.5 % | 2026-12-27 |
| urgente | CVE-2026-154397 | Apache | 9.8 | 2.3 % | 2026-12-28 |
| urgente | CVE-2026-160131 | — | 9.3 | 2.3 % | 2026-12-26 |
| urgente | CVE-2026-82515 | — | 9.3 | 1.7 % | 2026-12-29 |
| urgente | CVE-2026-112890 | — | 9.3 | 1.7 % | 2026-12-26 |
| urgente | CVE-2026-162399 | Red Hat | 9.8 | 1.6 % | 2026-12-30 |
| urgente | CVE-2026-161178 | Código abierto (GitHub) | 9.9 | 1.6 % | 2026-12-28 |
| urgente | CVE-2026-145722 | — | 10.0 | 1.5 % | 2026-12-28 |

### Lenguajes (registros de paquetes, últimos 7 días)

| Lenguaje | Estado | Paquetes maliciosos | Avisos críticos / altos |
|---|---|---|---|
| JavaScript / TypeScript (npm) | 🔴 paquetes maliciosos | 218 | 1 / 35 |
| Python (PyPI) | 🔴 paquetes maliciosos | 60 | 0 / 4 |
| Java / Kotlin (Maven) | 🟠 avisos críticos | 0 | 2 / 2 |
| .NET (C#) (NuGet) | 🔴 el lenguaje se explota | 0 | 0 / 0 |
| PHP (Packagist) | 🟠 avisos críticos | 0 | 1 / 1 |
| Go (Go modules) | 🟡 avisos altos | 0 | 0 / 2 |
| Rust (crates.io) | 🟠 avisos críticos | 0 | 1 / 1 |
| Ruby (RubyGems) | 🔴 paquetes maliciosos | 4 | 0 / 1 |
| Erlang / Elixir (Hex) | 🟢 sin alertas | 0 | 0 / 0 |
| Dart / Flutter (pub.dev) | 🟢 sin alertas | 0 | 0 / 0 |
| Swift (SwiftPM) | 🟢 sin alertas | 0 | 0 / 0 |
| GitHub Actions (Marketplace) | 🟢 sin alertas | 0 | 0 / 0 |

### Sistemas

| Sistema | Estado | CVE nuevos | CVSS ≥ 9 | En KEV (30 días) |
|---|---|---|---|---|
| Aplicaciones web y CMS | 🔴 explotación activa | 843 | 73 | 12 |
| Virtualización y nube | 🔴 explotación activa | 14 | 3 | 2 |
| Linux | 🔴 explotación activa | 344 | 4 | 2 |
| Software empresarial | 🔴 explotación activa | 100 | 25 | 7 |
| Red, VPN y firewalls | 🔴 explotación activa | 4 | 2 | 11 |
| Apple (macOS · iOS) | 🔴 explotación activa | 5 | 1 | 3 |
| Windows y Microsoft | 🔴 explotación activa | 21 | 2 | 4 |
| Navegadores | 🔴 explotación activa | 3 | 0 | 1 |
| Lenguajes y entornos de ejecución | 🔴 explotación activa | 0 | 0 | 1 |
| Otros | 🔴 explotación activa | 1367 | 164 | 31 |
| Librerías de código abierto | 🟠 riesgo alto | 199 | 15 | 0 |
| Routers domésticos, IoT y cámaras | 🟠 riesgo alto | 29 | 6 | 0 |
| IA y agentes (LLM · MCP) | 🟠 riesgo alto | 30 | 2 | 0 |
| Servidores y servicios | 🟠 riesgo alto | 73 | 1 | 0 |
| Android | 🟢 vigilar | 7 | 0 | 0 |
| Industrial (OT · ICS) | 🟢 vigilar | 5 | 0 | 0 |
<!-- CTI:END -->
