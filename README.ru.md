<div align="center">

<img src="assets/hero.svg" width="800" alt="Терминал: hermes tls-extract doctor --live проверяет отпечатки JA4 и Akamai HTTP/2, затем параллельный батч web_extract из 4 URL завершается за 637.74 мс"><br><br>

<img src="assets/b-hermes.svg" height="28" alt="Плагин Hermes"> <img src="assets/b-python.svg" height="28" alt="Python 3.11+"> <img src="assets/b-tls.svg" height="28" alt="TLS JA4 / H2 / H3"> <img src="assets/b-async.svg" height="28" alt="Параллельный async"><br>
<img src="assets/b-spa-pdf.svg" height="28" alt="SPA + PDF"> <img src="assets/b-zero-keys.svg" height="28" alt="Без API-ключей"> <img src="assets/b-mit.svg" height="28" alt="Лицензия MIT"><br><br>

<a href="README.md">🇬🇧 English</a> · <a href="README.ru.md">🇷🇺 Русский</a> · <a href="README.zh.md">🇨🇳 中文</a><br><br>

[![CI](https://github.com/nazavod777/hermes-tls-extract/actions/workflows/ci.yml/badge.svg)](https://github.com/nazavod777/hermes-tls-extract/actions/workflows/ci.yml)

</div>

# 🛡️ hermes-tls-extract

> **Локальный `web_extract`-бэкенд с браузерными отпечатками TLS/HTTP2/HTTP3** — нативный плагин <img src="assets/c-hermes.svg" height="20" align="absmiddle" alt="Hermes Agent">, standalone CLI и sync/async <img src="assets/c-python.svg" height="20" align="absmiddle" alt="Python">-библиотека с реальными отпечатками <img src="assets/c-chrome.svg" height="20" align="absmiddle" alt="Chrome"> <img src="assets/c-firefox.svg" height="20" align="absmiddle" alt="Firefox"> <img src="assets/c-safari.svg" height="20" align="absmiddle" alt="Safari"> на <img src="assets/c-linux.svg" height="20" align="absmiddle" alt="Linux"> <img src="assets/c-macos.svg" height="20" align="absmiddle" alt="macOS"> <img src="assets/c-windows.svg" height="20" align="absmiddle" alt="Windows">.

`hermes-tls-extract` заменяет платные облачные экстракторы быстрым локальным движком извлечения контента. В Hermes Agent он регистрируется нативно как `web.extract_backend: tls-extract` (вы можете оставить любой `web.search_backend`) и повторно использует штатный контракт инструмента `web_extract`, дисковый кэш, проверку URL на секреты и усечение текста. Вне Hermes проект работает как автономный CLI (`hermes-tls-extract` / `python -m tls_extract`) и типизированная sync/async Python-библиотека (`TlsExtractor`, `extract_url`, `extract_urls`).

> [!NOTE]
> **Ноль API-ключей и ноль облачных экстракторов.** Страницы загружаются локально без сторонних облачных API (напрямую либо через ваш собственный прокси). Когда **итоговая возвращённая ошибка** провайдера для любой страницы в вызове является завершённой ошибкой origin HTTP 4xx/5xx в формате `HTTP <code> from origin: ...` (включая WAF и CAPTCHA-челленджи), Hermes срабатывает на `is_origin_http_error` и **не** запускает однократный keyless rescue для этого вызова. Напротив, когда в секции `web:` включены обе настройки `keyless_rescue` и `keyless_fallback` (обе по умолчанию `true`), Hermes запускает однократный keyless rescue, если провайдер выбрасывает исключение (включая таймаут диспетчеризации) **или** каждый некэшированный URL, переданный провайдеру в этом вызове (после дискового кэша Hermes), завершается **не-origin ошибкой** (среди итоговых ошибок батча нет `HTTP <code> from origin:` — например таймауты, сбои транспорта/соединения, прерывания по размеру/бинарному типу или локальные ошибки извлечения, такие как HTTP 200 PDF при `enable_pdf: false`). Чтобы извлечение оставалось строго локальным при любых сбоях, задайте `keyless_rescue: false` (или `keyless_fallback: false`) внутри секции `web:` в `~/.hermes/config.yaml` (любая из этих общих настроек отключает однократный keyless rescue **как для `web_extract`, так и для `web_search`**).

> [!TIP]
> **Поручите настройку AI-агенту.** Передайте любому AI coding agent файл [`AGENTS.md`](AGENTS.md) — в нём собраны пошаговые инструкции по установке, конфигурации и диагностике.

## ✨ Возможности

| Возможность | Что это даёт |
|---|---|
| 🧬 **Реальные отпечатки TLS JA4 / H2 / H3** | Встроенный движок `curl_cffi` с **49 профилями браузеров** (динамические алиасы `chrome` → `chrome154`, `firefox` → `firefox160`, `safari` → `safari270`, `edge`, `tor`) и опциональный адаптер внешнего бинаря `curl-impersonate` с согласованными Client Hints и заголовками навигации |
| ⚡ **Истинная асинхронная параллельность** | Пул `AsyncSession` на каждый event loop (TLS resumption + HTTP/2 multiplexing), глобальный лимит `max_concurrency=8` и per-host лимит `max_per_host=2`, single-flight дедупликация в полёте и условный кэш `ETag` / `Last-Modified` (`304 Not Modified`; оба отключаются при `bypass_cache=True` или наличии чувствительных заголовков запроса), а также парсинг в пуле потоков |
| 🪜 **Адаптивная эскалация и fallback-прокси** | Повторяемые `soft_block` (WAF/access-denied ответы `403`/`406`/`418`/`503` с маркерами блокировки/вендора; без маркера WAF-вендора сопоставление access-denied по телу применяется только к телам `< 16 KiB` — при `>= 16 KiB` статус `503` всё равно повторяется как временный `origin_error` наряду с `502`/`504`, тогда как `403`/`406`/`418` без маркеров WAF-вендора классифицируются как неповторяемый `origin_error`), `rate_limit` (`429`), временный `origin_error` (`502`/`503`/`504`) и временные транспортные ошибки повторяются по `escalation_profiles` (`chrome` → `firefox` → `safari` → `chrome136`; при дефолтном `max_retries=2` выполняется до 3 попыток `chrome` → `firefox` → `safari`, а `chrome136` достигается при `max_retries >= 3` или после дедупликации) через пуловые сессии с ключом `(profile, proxy, ...)` и новым изолированным `_ScopedCookieJar` на каждую попытку. Когда `proxy` не задан и нет подходящего системного `HTTPS_PROXY`/`HTTP_PROXY`/`ALL_PROXY` (`proxy_mode: auto`), схема **direct-first → `fallback_proxy`** включается на финальной повторной попытке (`attempt == max_retries`, `max_retries >= 1`) |
| 🚦 **Честная fail-fast классификация челленджей** | Мгновенно классифицирует интерактивные `hard_challenge` (`Cloudflare Turnstile`, `DataDome`, `PerimeterX/HUMAN`, `AWS WAF`, `reCAPTCHA`, `hCaptcha`) как `HTTP <code> from origin: ... — use browser tool`, тогда как Akamai HTTP `403` `Access Denied` остаётся повторяемым `soft_block`; `auth_wall` (`401`/`407`) также завершается fail-fast без ретраев (`provide authentication credentials` / `configure proxy credentials`) |
| 📄 **Многоступенчатый пайплайн извлечения** | Опциональный pre-fetch GitHub blob fast-path rewrite → диспетчеризация ответа: сначала **PDF** (`pypdf` / опциональный `pymupdf`) → **structured** (`JSON`/`YAML`/`XML`/`RSS`/`Atom`/`Markdown`/`plaintext`, декодирование через `charset`) → **3-фазный HTML** (`charset` + HTML5-дерево `markupever` → `trafilatura` → `lxml` + `markdownify` → спасение SPA-гидратации: JSON-LD, `__NEXT_DATA__`, `__NUXT__`, OpenGraph) |
| 🎯 **Правила для доменов (`domain_rules`)** | Упорядоченные glob/IDN-правила (побеждает первое совпадение) для переопределения `profile`, `proxy`, `extract_mode`, `headers`, `timeout_s`, `impersonate` и `bypass_proxy` |
| 🔒 **Per-hop SSRF-защита и DNS pinning** | Ручной цикл редиректов (`allow_redirects=False`) проверяет каждый переход `Location` и закрепляет проверенные DNS-адреса в direct-режиме через libcurl `RESOLVE` для защиты от DNS rebinding |
| 🧩 **Нативный плагин Hermes `isolation: host`** | Только публичные API Hermes (`plugin.yaml` v2, `kind: backend`, `provides_web_providers: [tls-extract]`), ноль приватных импортов, ленивый импорт зависимостей и полная совместимость с `plugins.isolation: host` |
| 📦 **Двойной формат поставки** | Валидный directory-плагин Hermes Agent (`hermes plugins install ...`) и автономный Python-пакет (`pip` / `uv tool install`) с CLI и sync/async API |

## 🎯 Какие задачи решает

Надёжное извлечение документации, статей, API-ответов и PDF для AI-агента без расходов на платные облачные API и без утечки приватных URL:

<div align="center">
<img src="assets/before-after.svg" width="720" alt="Сравнение: обычные HTTP-клиенты и платные облачные API против hermes-tls-extract с реальными TLS-отпечатками, параллельной async-загрузкой, SPA/PDF и без API-ключей">
<br><sub>Концептуальная иллюстрация рабочего процесса, не буквальный скриншот.</sub>
</div>

| ✅ Решает | ❌ Не делает |
|---|---|
| Soft-блокировки из-за TLS/HTTP2-отпечатков обычных `httpx` / `requests` / `urllib` | Не решает и не обходит интерактивные CAPTCHA, Cloudflare Turnstile, DataDome или PerimeterX |
| Последовательную загрузку в батчах (`max_concurrency=8`, `max_per_host=2`) | Не рендерит чисто клиентские JS-приложения без SSR HTML, JSON-LD, `__NEXT_DATA__` или `__NUXT__` |
| Почти пустые HTML-оболочки Next.js / Nuxt / JSON-LD без запуска headless-браузера | Не авторизуется в закрытые порталы с логином, cookies или пейволлом |
| PDF-ссылки, битые кодировки, RSS/Atom, JSON/YAML/XML и шумную разметку HTML | Не заменяет браузерный инструмент при интерактивном JS (честно останавливается и передаёт управление) |
| Расходы на облачные экстракторы и утечку приватных URL при ошибках origin 4xx/5xx | Не выполняет веб-*поиск* (используется в паре с любым `web.search_backend` в Hermes) |

## 🚀 Установка

<table>
<tr><td width="260"><img src="assets/c-hermes.svg" height="20" align="absmiddle" alt="Hermes Agent"><br><sub><b>Рекомендуется:</b> установка плагина в Hermes Agent и настройка</sub></td><td>

```bash
hermes plugins install https://github.com/nazavod777/hermes-tls-extract
hermes tls-extract setup --dry-run
hermes tls-extract setup --write-hermes
```

</td></tr>
<tr><td width="260"><img src="assets/c-hermes.svg" height="20" align="absmiddle" alt="Конфиг Hermes"><br><sub>Разделение возможностей в <code>~/.hermes/config.yaml</code> (любой <code>web.search_backend</code>)</sub></td><td>

```yaml
web:
  search_backend: searxng        # или brave-free, ddgs, tavily, perplexity, exa, nous
  extract_backend: tls-extract
  keyless_rescue: false          # опционально: отключает keyless rescue и для web_extract, и для web_search

plugins:
  entries:
    hermes-tls-extract:
      settings:
        profile: chrome
        max_concurrency: 8
        max_per_host: 2
```

</td></tr>
<tr><td width="260"><img src="assets/c-python.svg" height="20" align="absmiddle" alt="Локальная установка"><br><sub>Локальный клон / dev-установка (<code>fast-pdf</code> опционально добавляет PyMuPDF)</sub></td><td>

```bash
git clone https://github.com/nazavod777/hermes-tls-extract.git
cd hermes-tls-extract
pip install -e ".[dev]"
pip install -e ".[fast-pdf]"     # опционально: ускорение PDF через PyMuPDF
```

</td></tr>
<tr><td width="260"><img src="assets/c-python.svg" height="20" align="absmiddle" alt="Автономный CLI"><br><sub>Standalone CLI через <code>uv tool</code> или <code>pip</code></sub></td><td>

```bash
uv tool install git+https://github.com/nazavod777/hermes-tls-extract.git
# или:
pip install git+https://github.com/nazavod777/hermes-tls-extract.git
```

</td></tr>
</table>

### 📋 Требования

- <img src="assets/c-python.svg" height="20" align="absmiddle" alt="Python"> **Python 3.11+** (проверено на 3.11, 3.12 и 3.13)
- <img src="assets/c-hermes.svg" height="20" align="absmiddle" alt="Hermes Agent"> **Hermes Agent `>=0.20`** для режима плагина (не требуется для standalone CLI и Python-библиотеки)
- Основные зависимости (ставятся автоматически): `curl-cffi>=0.14`, `trafilatura>=2.0`, `lxml>=5.0`, `markdownify>=1.2.0`, `pypdf>=5.0`, `charset-normalizer>=3.0`, `pyyaml>=6.0`, `markupever>=0.5.0`, `ada-url>=4.0`
- Опционально: бинарь `curl-impersonate` (`HERMES_TLS_EXTRACT_CURL_BIN` или `AGENT_HTTP_IMPERSONATE_BIN`) и `pymupdf>=1.24` (`[fast-pdf]`)
- <img src="assets/c-linux.svg" height="20" align="absmiddle" alt="Linux"> <img src="assets/c-macos.svg" height="20" align="absmiddle" alt="macOS"> <img src="assets/c-windows.svg" height="20" align="absmiddle" alt="Windows"> кроссплатформенно благодаря wheels `curl_cffi`

## ⚙️ Как это работает

```mermaid
flowchart LR
    U["Hermes web_extract / CLI / Python API"] --> S["Планировщик (max_concurrency=8, per_host=2, single-flight)"]
    S --> P["Политика и SSRF (проверка хопов, DNS RESOLVE pin в direct-режиме)"]
    P --> T["TLS-транспорт (curl_cffi 49 профилей / curl-impersonate)"]
    T -->|"повторяемый блок / 502-504 / сбой"| E["Эскалация (до max_retries+1 попыток; fallback_proxy на последней)"]
    E --> T
    T -->|"Turnstile / DataDome / PerimeterX / AWS WAF / reCAPTCHA / hCaptcha"| H["Fail-fast: HTTP code from origin (use browser tool)"]
    T -->|"auth_wall 401 / 407"| A["Fail-fast: provide auth / proxy credentials"]
    T -->|"200 OK"| X["Экстрактор (PDF -> charset+structured -> charset+markupever+3-фазный HTML/SPA)"]
    X --> R["Чистый Markdown + ExtractMetadata"]
```

1. **Планирование и дедупликация** — `FetchScheduler` держит лимиты `max_concurrency=8` и `max_per_host=2` с вежливым jitter, схлопывает одновременные одинаковые URL (single-flight) и подставляет заголовки `If-None-Match` / `If-Modified-Since` из условного in-memory кэша (`cache_ttl_s=60.0`, `cache_max_entries=128`); и single-flight, и условный кэш отключаются при `bypass_cache=True` или наличии чувствительных заголовков запроса.
2. **Проверка политики и DNS pinning** — `policy.py` блокирует запрещённые схемы, userinfo в URL, локальные домены и приватные/metadata IP на исходном URL и на каждом редиректе (`max_redirects=10`). В **direct-режиме** (без прокси) проверенные A/AAAA адреса привязываются через libcurl `RESOLVE`; при работе через прокси локальный SSRF DNS pinning пропускается (HTTP/HTTPS-прокси и `socks5h://` резолвят имена на стороне прокси, тогда как `socks5://` резолвит локально до подключения к прокси — предпочитайте `socks5h://`).
3. **Загрузка с браузерным TLS** — `CurlCffiTransport` переиспользует пул `AsyncSession` на каждый event loop с согласованными заголовками и Client Hints (`CurlImpersonateTransport` доступен как опциональный бинарный транспорт). Ранний обрыв закрывает неошибочные (`status < 400`) бинарные потоки (не текст и не PDF) сразу по заголовкам или magic-байтам, чтобы ответы `4xx`/`5xx` с ошибками и челленджами доходили до классификатора блокировок.
4. **Эскалация или fail-fast** — Повторяемые `soft_block` (WAF/access-denied ответы `403`/`406`/`418`/`503` с маркерами блокировки/вендора, включая Akamai `403` `Access Denied`; без маркера WAF-вендора сопоставление access-denied по телу применяется только к телам `< 16 KiB` — при `>= 16 KiB` статус `503` всё равно повторяется как временный `origin_error` наряду с `502`/`504`, тогда как `403`/`406`/`418` без маркеров WAF-вендора классифицируются как неповторяемый `origin_error`), `rate_limit` (`429`), временный `origin_error` (`502`/`503`/`504`) и временные транспортные ошибки переключают профиль по `escalation_profiles` (`firefox`, `safari`, `chrome136`) через пуловые сессии с ключом `(profile, proxy, ...)` и новым изолированным `_ScopedCookieJar` на каждую попытку (cookies не сохраняются между ретраями и разными URL). При дефолтном `max_retries=2` выполняется до 3 попыток (`chrome` → `firefox` → `safari`); `chrome136` достигается при `max_retries >= 3` или при дедупликации предыдущих целей. Если основной прокси не активен (`proxy` не задан и нет подходящего системного env-прокси при `proxy_mode: auto`), `fallback_proxy` включается на финальной повторной попытке (`attempt == max_retries`, `max_retries >= 1`). Интерактивные челленджи немедленно возвращают `HTTP <code> from origin: ... — use browser tool`, а `auth_wall` (`401`/`407`) завершается fail-fast с подсказкой `provide authentication credentials` / `configure proxy credentials`.
5. **Извлечение вне event loop** — После опционального pre-fetch GitHub blob fast-path rewrite CPU-парсинг выполняется в ограниченном пуле потоков в точном порядке диспетчеризации: сначала **PDF** (`pypdf` / опциональный `pymupdf`) → **structured** (`JSON`/`YAML`/`XML`/`RSS`/`Atom`/`Markdown`/`plaintext`, декодирование через `charset`) → **3-фазный HTML** (декодирование через `charset` + HTML5-дерево `markupever` → `trafilatura` → `lxml` + `markdownify` → спасение SPA-гидратации: JSON-LD, `__NEXT_DATA__`, `__NUXT__`, OpenGraph).
6. **Контракт результата** — `ExtractResult.to_hermes_dict()` возвращает `url` (финальный URL после редиректов), `title`, `content`, `raw_content`, `metadata` (`sourceURL`, `finalURL`, `statusCode`, `profile`, `httpVersion`, `elapsedMs`, `extractionMethod`, `retryCount`, `proxyUsed` и др.) и поле `error` только при ошибке.

<a id="configuration--tweaks"></a>
## 🎛️ Конфигурация и тонкая настройка

Полный справочник по всем 31 полю `ExtractConfig`, всем 8 полям `DomainRule` и всем переменным окружения: [`docs/configuration.md`](docs/configuration.md).

**Приоритет (чем левее, тем выше):**

```text
overrides > env (HERMES_TLS_EXTRACT_*) > plugin_settings > YAML (~/.config/hermes-tls-extract/config.yaml) > defaults
```

### Основные значения по умолчанию (`tls_extract/models.py`)

Сводка 21 наиболее часто настраиваемого параметра; полный справочник 1:1 по всем 31 полю `ExtractConfig`, всем 8 полям `DomainRule` и всем 32 переменным окружения — в [`docs/configuration.md`](docs/configuration.md).

| Параметр | По умолчанию | Описание |
|---|---|---|
| `profile` | `chrome` | Основной алиас браузера (`chrome` → `chrome154`, `firefox` → `firefox160`, `safari` → `safari270`) |
| `escalation_profiles` | `[firefox, safari, chrome136]` | Цепочка резервных профилей при повторяемых soft-блоках |
| `transport` | `auto` | `auto`, `curl_cffi` или `curl_impersonate` |
| `http3` | `false` | Включить HTTP/3 (если поддерживается текущей сборкой) |
| `max_concurrency` | `8` | Глобальный лимит параллельных запросов |
| `max_per_host` | `2` | Лимит параллельных запросов на один хост |
| `connect_timeout_s` | `10.0` | Таймаут TCP/TLS-подключения (сек) |
| `read_timeout_s` | `20.0` | Таймаут чтения ответа (сек) |
| `total_timeout_s` | `30.0` | Общий таймаут на запрос (сек) |
| `max_redirects` | `10` | Максимум SSRF-проверяемых редиректов |
| `max_retries` | `2` | Максимум ретраев при временных сбоях или soft-блоках |
| `max_html_bytes` | `5242880` (5 MiB) | Максимальный размер тела HTML/текстового ответа в байтах |
| `max_pdf_bytes` | `15728640` (15 MiB) | Максимальный размер PDF в байтах |
| `proxy_mode` | `auto` | `auto`, `direct` или `env` |
| `extract_mode` | `auto` | `auto`, `article`, `full` или `raw` |
| `accept_language` | `en-US,en;q=0.9` | Заголовок `Accept-Language` по умолчанию |
| `enable_spa_rescue` | `true` | Извлекать контент из JSON-LD, `__NEXT_DATA__`, `__NUXT__`, OpenGraph |
| `enable_pdf` | `true` | Извлекать текст из PDF постранично |
| `enable_site_fast_paths` | `true` | Pre-fetch URL fast-paths для поддерживаемых публичных сайтов (например GitHub blob → raw; отключается в режиме `raw`) |
| `cache_ttl_s` | `60.0` | TTL условного in-memory кэша `ETag`/`Last-Modified` (сек) |
| `cache_max_entries` | `128` | Максимум записей в условном кэше |

### Пример: `direct-first + fallback_proxy` и `domain_rules`

Сохраните в `~/.config/hermes-tls-extract/config.yaml` (используйте `socks5h://`, чтобы DNS резолвился на стороне прокси; ниже указаны только безопасные плейсхолдеры):

```yaml
profile: chrome
escalation_profiles:
  - firefox
  - safari
  - chrome136
max_concurrency: 8
max_per_host: 2

# При `proxy_mode: auto` режим direct-first требует, чтобы `proxy` не был задан И в окружении
# не было подходящего `HTTPS_PROXY`/`HTTP_PROXY`/`ALL_PROXY` для целевого хоста.
# `fallback_proxy` включается на финальной повторной попытке (`attempt == max_retries`, `max_retries >= 1`)
# после неудачных прямых попыток при повторяемых soft-блоках, rate limits, 502/503/504 или временных сбоях транспорта.
proxy_mode: auto
fallback_proxy: socks5h://proxy.example:1080

domain_rules:
  - pattern: "docs.example.com"
    profile: firefox
    extract_mode: full
    headers:
      Accept-Language: "en-US,en;q=0.9"
  - pattern: "*.example.org"
    proxy: http://proxy.example:8080
    timeout_s: 45.0
  - pattern: "direct.example.net"
    bypass_proxy: true
    impersonate: true
```

## 🧰 CLI и Python API

Вызов через `hermes tls-extract <команда>` (внутри Hermes), `hermes-tls-extract <команда>` (standalone) или `python -m tls_extract <команда>` (`hermes tls-extract` регистрируется при загрузке CLI-хуков Hermes in-process; при `plugins.isolation: host` Hermes пропускает `register_cli_command` — используйте `hermes-tls-extract <команда>` или `python -m tls_extract <команда>`):

```bash
# Проверка окружения, зависимостей, конфига и живого отпечатка JA4/Akamai HTTP/2
hermes-tls-extract doctor --live --json

# Список доступных TLS-профилей (фильтр: chrome, firefox, safari, edge, tor)
hermes-tls-extract profiles --family chrome

# Параллельная загрузка URL (JSON или Markdown, опционально --out / --mode / --header)
hermes-tls-extract fetch --mode auto --json https://example.com https://arxiv.org/pdf/1706.03762

# Предпросмотр или атомарная запись конфигов Hermes и standalone YAML
hermes-tls-extract setup --dry-run
hermes-tls-extract setup --write-hermes
hermes-tls-extract setup --write-standalone --fallback-proxy socks5h://proxy.example:1080

# Бенчмарк повторяемых параллельных прогонов
hermes-tls-extract bench --runs 3 --json https://example.com https://www.python.org/downloads/
```

### Sync и async Python API

```python
import asyncio
from tls_extract import (
    DomainRule,
    ExtractConfig,
    TlsExtractor,
    extract_url,
    extract_urls,
)

# Синхронные хелперы (вне запущенного event loop)
config = ExtractConfig(
    profile="chrome",
    max_concurrency=8,
    max_per_host=2,
    fallback_proxy="socks5h://proxy.example:1080",
    domain_rules=(DomainRule(pattern="*.example.com", extract_mode="full"),),
)
single = extract_url("https://example.com", config=config)
batch = extract_urls(["https://example.com", "https://httpbin.org/json"], config=config)
print(single.title, single.metadata.extraction_method if single.metadata else "")

# Асинхронный пуловый экстрактор (рекомендуется для сервисов и батчей)
async def main() -> None:
    async with TlsExtractor(config=config) as extractor:
        results = await extractor.extract_many(
            ["https://example.com", "https://www.python.org/downloads/"],
            mode="auto",
        )
        for item in results:
            print(item.url, len(item.content), item.error)

asyncio.run(main())
```

## 🔐 Модель безопасности

Подробная модель угроз и изоляция: [`docs/architecture.md`](docs/architecture.md).

- **Per-hop SSRF-защита и DNS pinning в direct-режиме** — `allow_redirects=False` проверяет исходный URL и каждый редирект (только `http`/`https`, без userinfo; блокируются loopback, RFC1918, CGNAT `100.64/10`, link-local/cloud metadata, unspecified, multicast, reserved и `.local`/`.internal`/`.lan`). Нестандартные записи IPv4 в стиле POSIX `inet_aton` (octal/hex/decimal/сокращённые) нормализуются до SSRF-проверки (приватные/зарезервированные цели блокируются, публичные разрешаются). Адреса IPv4-mapped IPv6 (`::ffff:0:0/96`), IPv4-compatible IPv6 (`::/96`) и well-known NAT64 (`64:ff9b::/96`) проверяются по встроенному IPv4-адресу (непубличный блокируется, публичный разрешается), а local-use NAT64 (`64:ff9b:1::/48`) блокируется безусловно. В **direct-режиме** (без прокси) проверенные A/AAAA адреса привязываются через libcurl `RESOLVE`, сохраняя SNI и проверку TLS-сертификата; при работе через прокси локальный SSRF DNS pinning пропускается (HTTP/HTTPS-прокси и `socks5h://` резолвят имена на стороне прокси, тогда как `socks5://` резолвит локально до подключения к прокси — предпочитайте `socks5h://`).
- **Редакция секретов и учётных данных** — креды прокси и чувствительные заголовки (`Authorization`, `Cookie`, API-ключи, bearer-токены) маскируются в логах, ошибках, `safe_config_summary()` и выводе `doctor`.
- **Изоляция cookies на попытку и cross-origin гигиена** — cookies живут в свежем `_ScopedCookieJar` на **каждую попытку** (общие для цепочки редиректов этой попытки, не сохраняются между ретраями и не утекают между разными URL). При редиректе на другой origin чувствительные заголовки сбрасываются.
- **Санитайзер локальных MITM-прокси и CA (`sanitize_env_for_external`)** — на внешних хостах удаляет локальные переменные MITM-прокси/CA от `agy-region-fixer` (и loopback-переменные прокси в паре с CA-файлом `agy-region-fixer`), чтобы они не портили браузерный TLS-отпечаток, при этом сохраняет `googleapis.com` и не трогает обычные внешние прокси и прочие пользовательские CA-файлы.
- **Совместимость с `plugins.isolation: host` и сканнером `safe`** — В runtime-извлечении (`hermes_provider.py`) импортируются только 6 опциональных публичных API Hermes (`agent.web_search_provider`, `agent.secret_scope`, `agent.estop:check_paused`, `agent.redact:redact_sensitive_text`, `hermes_cli.config`, `tools.url_safety:is_safe_url`); импорт и `is_available()` не ходят в сеть.
- **Блокировка приватных URL по умолчанию** — внутри провайдера Hermes `web_extract` (`TlsExtractProvider`) блокировка безусловна (`allow_private_urls` принудительно `False`). Команды CLI `fetch` и `bench` загружают остальные настройки YAML/env через `load_config()`, но игнорируют `allow_private_urls` из config/env и требуют явный флаг `--allow-private`. Команда `doctor --live` вызывает `load_config()` (по умолчанию `False`, учитывает YAML / `HERMES_TLS_EXTRACT_ALLOW_PRIVATE_URLS`). Python API (`TlsExtractor()` / `extract_url()` / `extract_urls()`) по умолчанию использует `ExtractConfig()` (`allow_private_urls=False`) и не загружает YAML или `HERMES_TLS_EXTRACT_*` автоматически (передавайте `config=load_config()` либо явно `ExtractConfig(allow_private_urls=True)`); при дефолтном `proxy_mode="auto"` runtime-запросы всё равно учитывают очищенные переменные окружения `HTTPS_PROXY`/`HTTP_PROXY`/`ALL_PROXY` (для отключения передавайте `config=ExtractConfig(proxy_mode="direct")` в `extract_url()` / `extract_urls()` / `TlsExtractor`, либо `TlsExtractor(env={})`; параметр `env={}` поддерживается в `TlsExtractor`, но не в sync-хелперах).

## 🩺 Диагностика

```bash
hermes-tls-extract doctor                    # офлайн-проверка: Python, curl_cffi, зависимости, конфиг, манифест
hermes-tls-extract doctor --live --json      # живая TLS-проверка на https://tls.peet.ws/api/all
hermes-tls-extract profiles --family chrome  # проверка целей Chrome и маппинга на curl-impersonate
hermes-tls-extract bench --runs 3 --json https://example.com https://httpbin.org/json
```

**Быстрая диагностика:**
- **Повторяемые блокировки и временные сбои (`soft_block` `403`/`406`/`418`/`503` с маркерами, `rate_limit` `429`, временный `origin_error` `502`/`503`/`504`):** проверьте, что в `escalation_profiles` есть другое семейство браузера (`firefox`, `safari`), посмотрите `metadata.retryCount` / `metadata.profile`, либо настройте `domain_rules` или `fallback_proxy` (без маркера WAF-вендора сопоставление access-denied по телу `soft_block` применяется только к телам `< 16 KiB`; при `>= 16 KiB` статус `503` всё равно повторяется как временный `origin_error` наряду с `502`/`504`, тогда как `403`/`406`/`418` без маркеров WAF-вендора классифицируются как неповторяемый `origin_error`).
- **Hard-челленджи (`HTTP 403 from origin: ... — use browser tool`):** не увеличивайте `max_retries` и не повторяйте запрос в цикле — передайте URL браузерному инструменту (`browser_navigate` / Camofox).
- **Пустой HTML на SPA/документации:** убедитесь, что `enable_spa_rescue: true`, и попробуйте `--mode full` (структурный `lxml` + `markdownify`).
- **Неожиданный TLS-отпечаток:** проверьте в выводе `doctor` переменные `HTTPS_PROXY` / `SSL_CERT_FILE` / `CURL_CA_BUNDLE`, версию `curl_cffi` и выбранный `profile`.

## ⚠️ Ограничения

- **Нет обхода CAPTCHA и интерактивных челленджей** — интерактивные `hard_challenge` (`Cloudflare Turnstile`, `DataDome`, `PerimeterX/HUMAN`, `AWS WAF`, `reCAPTCHA`, `hCaptcha`) завершаются fail-fast с `HTTP <code> from origin: ... — use browser tool`, тогда как Akamai HTTP `403` `Access Denied` остаётся повторяемым `soft_block`, а `auth_wall` (`401`/`407`) завершается fail-fast с запросом учётных данных авторизации или прокси.
- **Нет исполнения JavaScript** — чисто клиентские SPA без SSR HTML, JSON-LD, `__NEXT_DATA__`, `__NUXT__` или OpenGraph не рендерятся без браузера.
- **Нет авторизации** — сайты за формой входа, пейволлом или пользовательской сессией не поддерживаются.
- **Доступность HTTP/3** — `http3: true` требует поддержки QUIC/ngtcp2 в установленной сборке `curl_cffi` / `libcurl` (или бинаре `curl-impersonate`) **и** включается только для прямых (без прокси) соединений с включённой имитацией браузера (`impersonate=True`) и профилем с поддержкой HTTP/3 (`profile.supports_http3`, например Chrome/Firefox/Safari/Edge, но не `tor`).
- **Приватные / loopback URL** — безусловно заблокированы внутри провайдера Hermes `web_extract` (`TlsExtractProvider`, принудительно `allow_private_urls=False`). Команды CLI `fetch` и `bench` загружают остальные настройки YAML/env через `load_config()`, но игнорируют `allow_private_urls` из config/env и требуют явный `--allow-private`. Команда `doctor --live` вызывает `load_config()` (по умолчанию `False`, учитывает YAML / `HERMES_TLS_EXTRACT_ALLOW_PRIVATE_URLS`). Python API (`TlsExtractor()` / `extract_url()` / `extract_urls()`) по умолчанию использует `ExtractConfig()` (`allow_private_urls=False`) и не загружает YAML или `HERMES_TLS_EXTRACT_*` автоматически (передавайте `config=load_config()` или явно `ExtractConfig(allow_private_urls=True)`); при дефолтном `proxy_mode="auto"` runtime-запросы всё равно учитывают очищенные `HTTPS_PROXY`/`HTTP_PROXY`/`ALL_PROXY` (для отключения передавайте `config=ExtractConfig(proxy_mode="direct")` в `extract_url()` / `extract_urls()` / `TlsExtractor`, либо `TlsExtractor(env={})`; параметр `env={}` поддерживается в `TlsExtractor`, но не в sync-хелперах).
- **Обрыв бинарников** — неошибочные (`status < 400`) ответы с распознаваемыми бинарными MIME-типами растровых изображений/медиа/архивов/исполняемых файлов (например PNG/JPEG/GIF/WebP/BMP/TIFF/AVIF/ICO, `video/*`, `audio/*`, архивы, `application/octet-stream`, если сигнатура не определена как PDF) прерываются сразу при проверке заголовков или magic-байтов, чтобы ответы `4xx`/`5xx` с ошибками и челленджами доходили до классификатора блокировок.

## ✅ Статус тестов

Офлайн-тесты выполняются без доступа к сети (`addopts = "-m 'not live'"` в `pyproject.toml`):

```bash
ruff check __init__.py tls_extract tests && pytest
```

- **Офлайн-набор:** **3,130+ проходящих офлайн-тестов** в 14 тестовых модулях (включая `tests/test_docs_assets.py`, плюс 3 пропуска по платформе/опциональным зависимостям): приоритеты конфига и редакция секретов, SSRF/DNS pinning/классификация челленджей, профили браузеров, пуловый и `curl-impersonate` транспорты, планировщик/single-flight/условный кэш, HTML/SPA/PDF/structured экстракторы, пайплайн и отмена, контракт Hermes-провайдера, CLI, аудит допуска/изоляции/сканнера плагина и синхронность документации/SVG.
- **Opt-in live-набор (`pytest -m live`, `7/7` пройдено на Python `3.11.18` + `curl_cffi 0.17.1`):**

| Проверка | Результат |
|---|---|
| `chrome` (`chrome154`) | HTTP/2 · JA4 `t13d1517h2_8daaf6152771_cb7bf5808d99` · Akamai H2 `52d84b11737d980aef856699f885ca86` (`175.45 ms`) |
| `firefox` (`firefox160`) | HTTP/2 · JA4 `t13d1517h2_8daaf6152771_3cbfd9057e0d` · Akamai H2 `6ea73faa8fc5aac76bded7bd238f6433` |
| Параллельный батч 4 URL (`max_concurrency=4`, HTML + JSON + Python docs + PDF) | `637.74 ms` wall против `1,079.45 ms` суммы индивидуальных задержек запросов (`4/4` HTTP/2) |

- **Отдельный бенчмарк standalone CLI (`hermes-tls-extract bench --runs 3 --json`, 3 URL: HTML + JSON + PDF = 9 запросов):** `9/9` успешно · `995.78 ms` wall · `9.04 URLs/s` · медиана `238.38 ms`.

## 🗂️ Структура репозитория

| | Путь | Назначение |
|:---:|---|---|
| 🧩 | `plugin.yaml` | Манифест плагина Hermes Agent v2 (`kind: backend`, `provides_web_providers: [tls-extract]`) |
| 🔌 | `__init__.py` | Точка входа Hermes `register(ctx)` + очистка при выгрузке + ленивый экспорт API |
| 📦 | `pyproject.toml` | Метаданные пакета, зависимости, опции `[fast-pdf]` / `[dev]`, CLI script, настройки pytest и ruff |
| 📄 | [`LICENSE`](LICENSE) | Лицензия MIT |
| 📋 | [`CHANGELOG.md`](CHANGELOG.md) | История изменений (формат Keep a Changelog) |
| 🤝 | [`CONTRIBUTING.md`](CONTRIBUTING.md) | Настройка разработки, проверки и правила для контрибьюторов |
| 🛡️ | [`SECURITY.md`](SECURITY.md) | Политика сообщения об уязвимостях и модель угроз |
| 🤖 | [`AGENTS.md`](AGENTS.md) | Краткий плейбук и ограничения для AI-агентов |
| 📖 | `README.md` / `README.ru.md` / `README.zh.md` | Документация на английском, русском и упрощённом китайском |
| 🎨 | `assets/` | Кастомные SVG: hero, диаграмма до/после, бейджи, inline-чипы и иконки футера |
| 📚 | [`docs/architecture.md`](docs/architecture.md) | Архитектура, стадии пайплайна, модель безопасности и изоляция Hermes |
| 🎛️ | [`docs/configuration.md`](docs/configuration.md) | Полный справочник `ExtractConfig`, `DomainRule`, переменных окружения и прокси |
| ⚙️ | `tls_extract/` | `models.py`, `config.py`, `policy.py`, `profiles.py`, `transport.py`, `scheduler.py`, `pipeline.py`, `hermes_provider.py`, `cli.py`, `__init__.py`, `__main__.py` |
| 📄 | `tls_extract/extractors/` | `charset.py`, `html.py`, `pdf.py`, `structured.py`, `__init__.py` |
| 🧪 | `tests/` | Офлайн-тесты (`test_plugin_contract.py`, `test_hardening.py`, `test_docs_assets.py` и др.) + opt-in `tests/live/test_live_fingerprint.py` |
| 🔁 | `.github/workflows/ci.yml` | Матрица GitHub Actions (Linux / macOS / Windows × Python 3.11 / 3.12 / 3.13) |

## 🤝 Благодарности

| Роль | Кто |
|---|---|
| 👤 **Автор и мейнтейнер** | [**nazavod777**](https://github.com/nazavod777) |
| 🤖 **Создано с помощью AI-инструментов** | <img src="assets/c-gemini.svg" height="20" align="absmiddle" alt="Gemini"> (Google) · <img src="assets/c-codex.svg" height="20" align="absmiddle" alt="Codex CLI"> (OpenAI) · <img src="assets/c-t3code.svg" height="20" align="absmiddle" alt="T3 Code"> (терминал) |

Указанные AI-инструменты использовались как ассистенты при разработке — спасибо их командам. Архитектурные решения, ревью и ответственность за код остаются за автором.

## 📄 Лицензия

[MIT](LICENSE)

---

<div align="center"><sub>Понравился проект? Поддержите автора ☕</sub></div>

<div align="center">

<a href="https://nazavod.dev"><img src="assets/site.svg" height="28" alt="nazavod.dev"></a> <a href="https://t.me/bio_nazavod"><img src="assets/telegram.svg" height="28" alt="Telegram"></a> <a href="https://github.com/nazavod777"><img src="assets/github.svg" height="28" alt="GitHub"></a> <a href="https://x.com/nazavod777"><img src="assets/x.svg" height="28" alt="X"></a> <a href="https://antidrain.me"><img src="assets/antidrain.svg" height="28" alt="AntiDrain"></a>

<br><br>
<a href="https://nazavod.dev/coffee/"><img src="assets/coffee.svg" width="300" height="54" alt="Buy me a coffee"></a>

</div>
