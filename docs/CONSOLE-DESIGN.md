# SilicaProxy Console: design

This document brings together:
- **Part A**: the interface proposals (screen mock-ups);
- **Part B**: the chosen implementation plan, with a separate Spring application that does not change the proxy.

---

# Part A: interface proposals

## Context
Today SilicaProxy has no interface. It is administered through REST APIs protected by two keys (READ and ACTION), through Grafana and through the GitOps policy repository. The web console is used to:
- **see** what the proxy does;
- **understand** its decisions;
- **act**: force a sync, clear a cache, simulate a rule;
- **check** the configuration.

## 1. General principles
- **Two roles** matching the existing keys: *Viewer* (see everything) and *Operator* (see and run actions). For a Viewer, action buttons are disabled, with a tooltip explaining why.
- **Global status bar**, always visible: health (UP, DEGRADED or DOWN), age of the last vulnerability sync, age of the last GitOps sync, days left before the CA expires.
- **Side navigation**: Dashboard · Decisions · Observation · Packages · Policies · Vulnerabilities · Dangerous downloads · External validation · Webhooks · Webhook events · Caches · Syncs & jobs · Configuration · System.
- **Global ecosystem filter** (npm, PyPI, Maven or all), kept from one screen to the next.
- Every BLOCK verdict shows its **step** (COMPANY_POLICY, PUBLIC_VULN_MALWARE, REGISTRY_QUARANTINE…) in a clickable coloured badge that leads to the explanation.
- **Two languages**, English and French, picked from the browser's language (English by default).

```
┌───────────────────────────────────────────────────────────────────────────┐
│ ◆ SilicaProxy   ● UP   Vulns sync: 42 min   GitOps: 3 min   CA: 287 d  👤 │
├──────────────┬────────────────────────────────────────────────────────────┤
│ Dashboard    │                                                            │
│ Decisions    │                    (screen content)                        │
│ Observation  │                                                            │
│ Packages     │                                                            │
│ Policies     │                                                            │
│ Vulnerabil.  │                                                            │
│ Ext. valid.  │                                                            │
│ Webhooks     │                                                            │
│ Caches       │                                                            │
│ Syncs        │                                                            │
│ Configuration│                                                            │
│ System       │                                                            │
└──────────────┴────────────────────────────────────────────────────────────┘
```

## 2. Screens

### 2.1 Dashboard
Answers the question: "Is the proxy healthy, and what is it blocking?"
- **KPI tiles**: requests over 24 h, % of BLOCK, number of 429s (pending and throttled), p95 latency added by security checks, pending external validations.
- **Chart** of ALLOW / BLOCK / 429 over time.
- **Blocks by step.**
- **Top 10** blocked packages and **top 10** blocked clients.
- **Alerts**: failed sync, suspended upstream hosts, stale vulnerability source, CA close to expiry, unreachable external validator, webhook events lost or stuck.

```
┌─ Requests 24h ─┐┌─ Blocked ──┐┌─ 429 ──┐┌─ p95 overhead ─┐┌─ Pending ─┐
│    128,431     ││  1,204 0.9%││   37   ││     18 ms      ││     4     │
└────────────────┘└────────────┘└────────┘└────────────────┘└───────────┘
┌─ Verdicts / hour ──────────────────────┐┌─ Blocks by step ──────────────┐
│  ▁▂▃▅▇▆▅▃▂▁▂▃▅▇█▆▅▃  ALLOW BLOCK 429   ││ Quarantine    ██████████ 512  │
│                                        ││ CVE severity  ██████     301  │
└────────────────────────────────────────┘│ Policy        ████       188  │
┌─ ⚠ Alerts ─────────────────────────────┐│ Malware       ██          74  │
│ • registry.npmjs.org throttled (2 min) ││ Ext. valid.   █           41  │
│ • OSV incremental: 3 advisories failed ││                               │
└────────────────────────────────────────┘└───────────────────────────────┘
```

### 2.2 Decision log (audit explorer)
This is the central screen for investigating, for example: "why does my `npm install` fail?"
- **Paginated, filterable table**: date, ecosystem, package@version, verdict, step, reason, duration, client IP, client_id, user-agent.
- **Filters**: period, verdict, step, ecosystem, package, IP or client.
- **Detail panel**: full URL, reason, links to the package page, the rule or the CVE involved.
- **Live mode** and **CSV export**.

```
Filters: [24h ▾] [BLOCK ▾] [All steps ▾] [npm ▾] [package…    ] [IP…   ]  ⏵ Live
┌──────────┬─────┬──────────────────────┬───────┬─────────────────┬──────┬───────────┐
│ Time     │ Eco │ Package              │Verdict│ Step            │ ms   │ Client    │
├──────────┼─────┼──────────────────────┼───────┼─────────────────┼──────┼───────────┤
│ 14:02:11 │ npm │ left-pad@1.4.0       │ BLOCK │ QUARANTINE      │  12  │ ci-runner │
│ 14:02:09 │ pypi│ requests@2.33.1      │ ALLOW │ API_CACHE       │   2  │ 10.0.4.12 │
│ 14:01:57 │ mvn │ log4j-core@2.14.1    │ BLOCK │ PUBLIC_VULN     │   4  │ jenkins   │
└──────────┴─────┴──────────────────────┴───────┴─────────────────┴──────┴───────────┘
```

### 2.3 Packages: search and package page
- **Search** by ecosystem, name and version.
- **Package page**, which holds:
  - the verdict and the decision inputs;
  - the versions seen;
  - the vulnerabilities;
  - the policy rules that apply;
  - the external validation status;
  - the access history.
- **Actions** (Operator): "Force external revalidation", "Propose an exception" (opens the simulator with the fields already filled in).

```
npm › lodash › 4.17.20                                 [Revalidate] [Exception…]
┌─ Verdict: ⛔ BLOCK  (PUBLIC_VULN) ────────────────────────────────────────────┐
│ 1 Company policy .............. no rule                          ✓            │
│ 2 Local vulnerabilities ....... GHSA-35jh-r3h4-6jhm  HIGH 7.2 > MEDIUM limit ⛔│
└───────────────────────────────────────────────────────────────────────────────┘
Versions: 4.17.19 ⛔  4.17.20 ⛔  4.17.21 ✅  (published 4 years ago)
```

### 2.4 Policies (GitOps)
- **Rule list** per ecosystem, with "expiring soon" and "expired" badges.
- **Header**: repository, last sync, "Sync now" button.
- **Evaluator**: enter a package and a version to see which rule applies.
- **Simulator**: YAML editor, with the impact replayed on recent decisions.

```
┌─ Simulator ───────────────────────────┬─ Impact ─────────────────────────────┐
│ - package: "@acme/*"                  │ Rule 1: 0 decisions changed          │
│   version: "*"                        │ Rule 2: 312 ALLOW → BLOCK            │
│   action: BLOCK                       │   top: event-stream (201),           │
│   reason: dependency confusion        │        flatmap-stream (111)          │
│                       [Simulate]      │                                      │
└───────────────────────────────────────┴──────────────────────────────────────┘
```

### 2.5 Vulnerabilities
- **Inventory** by source and by ecosystem.
- **Advisory search**, with a detail page for each one.
- **Ingestion anomalies** and failed OSV advisories.
- **Severity mapping.**

### 2.6 External validation
- **Per-service statistics**: cached results, BLOCKED verdicts, and calls by result in the last 24 hours.
- **"Pending" queue** (PENDING).
- **Permanent BLOCKED verdicts.**
- **Targeted eviction.**

### 2.7 Caches
- **Size and expired entries** of each cache: API, npm tarballs, upstream HEAD, checksums, metadata.
- **Eviction** by package@version.

### 2.8 Syncs & scheduled jobs
- **Job list**: last run, duration, status, next run, ShedLock lock.
- **Run history.**
- **"Run now" button**.

```
┌───────────────────────┬──────────────┬──────────┬────────┬──────────┬─────────┐
│ Job                   │ Schedule     │ Last     │ Durat. │ Status   │         │
├───────────────────────┼──────────────┼──────────┼────────┼──────────┼─────────┤
│ Vulnerabilities (full)│ 02:00 / day  │ 02:00    │ 14 min │ ✅ OK     │ [▶ Run] │
│ OSV incremental       │ hourly       │ 14:00    │ 38 s   │ ⚠ 3 err. │ [▶ Run] │
│ GitOps                │ /5 min       │ 14:05    │ 1 s    │ ✅ OK     │ [▶ Run] │
└───────────────────────┴──────────────┴──────────┴────────┴──────────┴─────────┘
```

### 2.9 Configuration (read only)
- **Tree of properties** by domain.
- **Secrets highlighted**, and masked.
- **"Effective security policy" view** per ecosystem.

```
Quarantine                                          [default] [changed] [env]
  enabled ......................... true
  default-min-age-days ............ 7
  fail-open ....................... false
  per-ecosystem.npm.min-age-days .. 14
```

### 2.10 System
- **Detailed health.**
- **CA certificate** and installation instructions.
- **Suspended upstream hosts.**
- **Link to Grafana.**
- **Administration action log.**

### 2.11 Observation
For a proxy in observation mode (`silicaproxy.enforcement.mode: OBSERVE`): blocks are only recorded, the packages are downloaded.
- **Banner on every page**: the proxy does not protect.
- **Malware really downloaded**, first, as an incident: advisory, dates, clients.
- **Totals**, **steps** and **top packages** that would be refused. The would-429 are kept apart: they are mostly first downloads waiting for a scan.
- **Versions to purge** from the artifact repository, with a CSV export.
- **Steps to enforcement.**

### 2.12 Webhooks (read only)
Answers the question: "Did my APIs receive the events, and if not, since when?"
- **One row per API**: URL (without credentials nor query string), enabled or not, subscribed events, pending events, age of the oldest, events sent and given up in the last 24 hours (links to the journal).
- **Calls of the proxy instance**, apart: retries, expired events, average call, since its startup.
- **Removed APIs**: events that wait for an API that is no longer configured.
- **Health**: runs of the recheck of the packages already downloaded (with a link to the dangerous downloads), block events lost.
- **Global settings**: `lookback-days` and the enforcement mode.

### 2.13 Webhook events
- **Journal** of the events sent to the configured APIs: period, status, event type, API; cursor pagination.
- **Detail drawer** with the exact body sent.
- **"Send again"** for the events given up: one event, or all those of an API (operator, with confirmation).

### 2.14 Dangerous downloads
- **Versions downloaded, then found dangerous**, malware first, with links to the package and advisory pages.
- **State of the analysis**: it only runs for the proxy's webhooks, never in observation mode. When it is off or not complete, the page says that an empty list proves nothing.

## 3. Key journeys
1. **Blocked developer**: Decisions → details → package page → step → simulate an exception.
2. **Upstream incident**: status bar → dashboard → System (suspended hosts).
3. **New critical CVE**: Vulnerabilities → advisory → affected packages and clients.
4. **Slow external validator**: External validation → pending queue → service statistics.
5. **Going live**: Observation → malware → simulate the exceptions → purge the artifact repository → enforce.

## 4. Open questions
- Is an Admin role that can edit the configuration needed?
- Should the console open GitOps merge requests?
- How to split the work between Grafana (long history) and the console (operational view)?

---

# Part B: chosen implementation

## Architecture: the console only goes through the API

```
 Browser ──HTTP(S)──▶ Console (Spring Boot, :8090) ──HTTP + Bearer──▶ SilicaProxy API (:8089)
  (htmx, Chart.js)     Thymeleaf, Spring Security                     /api/**, /api/admin/** (READ)
                       no database, no state                          /actuator/prometheus
```

- **Decision:** the console talks to SilicaProxy only through its API. It has no access to PostgreSQL.
- **New API in the proxy** (branch `feat/admin-read-api`): a **read-only** admin API `/api/admin/**`, protected by the READ key. It covers:
  - the audit (cursor-paginated list, aggregates, versions of a package, candidates for simulation replay);
  - policies and vulnerabilities (inventory, search, advisory, malware, anomalies, failures);
  - external validation (counters, PENDING queue, verdicts);
  - caches, jobs, runs and locks;
  - package metadata;
  - the effective configuration (secrets masked).

  It is documented in the proxy's `docs/api.md`.
- **Actions:** they reuse the existing ACTION endpoints (forced syncs, external validation eviction) and `POST /api/webhooks/deliveries/retry`. The console holds two separate HTTP clients, one with the AUDIT key (which also opens the READ endpoints), the other with the ACTION key.

## Code layout (`com.silicaproxy.console`)

- **`client/`**
  - `ProxyApiClient`: historical API.
  - `ProxyAdminClient`: admin API.
  - DTOs: `ProxyDtos`, `AdminDtos`.
  - `PrometheusScraper` and its parser.
- **`config/`**
  - `SecurityConfig`, `ProxyClientConfig`, `ConsoleProperties`.
  - `SignedCookieSecurityContextRepository`, `CookieFlashMapManager`, `CookieSigner`, `Cookies`: login, flash messages and preferences in signed cookies, no HTTP session.
  - `I18nConfig` and `I18n`: message bundle and browser language detection.
- **`service/`**
  - `StatusService`: global status bar and alerts.
  - `DashboardService`.
  - `ObservationService`: versions downloaded in observation mode, aggregated from the paged decisions.
  - `PackageDetailService`: decision inputs of a version.
  - `PolicyImpactService`: replays a simulation through `/api/policies/simulate`.
  - `PolicyYamlParser`.
  - `ConfigViewService`.
  - `WebhookStatusService`: joins the webhook settings (`/api/admin/config`), the events sent and given up (`/api/admin/webhooks/summary`) and the webhook metrics (`WebhookMetrics`).
  - `WebhookAlerts`: webhook alerts, used by `StatusService`.
  - `DecisionSourceCatalog`.
  - `Formats`.
- **`web/`**: one controller per screen, `ActionRunner` (action, `CONSOLE_AUDIT` log line, flash message), `GlobalModelAdvice`.
- **Thymeleaf templates** in `templates/`, and htmx fragments in `templates/fragments/`.

## Observation mode

- **Outcome of a decision:** the proxy writes `BLOCK` for a 403 and a 429, and `WOULD_BLOCK` for both once observed; only the decision source tells them apart. `AdminDtos.Outcome` is the single place that does it. Templates never test the raw verdict to pick a badge.
- **Mode:** `StatusService` reads the `silicaproxy_enforcement_observing` gauge of the scrape it already does, or `enforcement.mode` from the configuration when the gauge is missing. It is cached with the rest of the status. Unknown mode: no banner.
- **Older proxy:** the missing fields read as 0 or an empty list. `WOULD_BLOCK` and `WOULD_RETRY` are only queried when the summary counts some, because an older proxy answers 400 to them.
- **Dashboard:** the observation blocks only appear in observation mode, or when the period holds observed decisions.
- **Purge list:** the API has no aggregate by version, so the console reads the paged decisions, up to 5,000 per kind on screen and 100,000 for the CSV. When the cap is reached, the malware step is read on its own so that no such row is lost, and the page shows a "truncated" notice. A would-429 is listed only if its scan answered BLOCKED afterwards.
- **Simulation:** the previous state decides.

  | Last decision | Rule allows | Rule blocks |
  |---|---|---|
  | `ALLOW` | unchanged | would become blocked |
  | `BLOCK` | would become allowed | unchanged |
  | 429 | unchanged | unchanged |
  | would-block | would no longer be refused | unchanged (still refused) |
  | would-429 | unchanged | would become blocked (it was downloaded) |

  As before, a version blocked by a company policy already in place is not counted as allowed.

## Languages

- **Detection:** `AcceptHeaderLocaleResolver` reads the browser's `Accept-Language`. Supported languages are English and French; anything else falls back to English.
- **Texts:** `messages.properties` (English, default) and `messages_fr.properties` (French), with the same keys. Templates use `#{...}`, Java code uses `I18n.t(...)`.
- **Formats:** dates, numbers and percentages follow the language (`yyyy-MM-dd` in English, `dd/MM/yyyy` in French).
- **Shared state:** the status (and its alerts) is cached for every user, so alerts keep a message code and its arguments and are rendered in each reader's language.
- **URLs:** time ranges use `1h`, `6h`, `24h`, `7d`, `30d`. The former `7j` and `30j` are still accepted, so old links keep working.

## Theme (derived from the logo)

- **Palette:**
  - midnight blue `#0A2540`: sidebar, dark theme;
  - Silica blue `#0070BA`: primary colour;
  - cyan `#00D4FF`: accent, focus;
  - slate `#657786`;
  - light grey `#AAB8C2`.
- **Motifs taken from the logo:**
  - the logo gradient in the top bar, the login screen and the KPIs;
  - the two triangles of the "A" for the favicon, the separator and the loading icon;
  - the tagline in small, letter-spaced capitals.
- **Themes:** light and dark, with a toggle saved in the browser.

## Older proxies

The pages *Webhook events* and *Dangerous downloads* use endpoints that an older proxy does not have. Such a proxy does not always answer 404: it takes an unknown GET for a download that it cannot relay and answers **502**. `ProxyApiException.endpointUnknown()` covers both, and the page shows "proxy too old" instead of the error page. The *Webhooks* page stays usable without `/api/admin/webhooks/summary`: only its sent and given-up counts are unknown. In the same way, *External validation* shows the calls as unknown without `/api/admin/external-validation/summary`.

## Known limits

- **Dangerous downloads:**
  - a version listed was not necessarily notified (CVEs recorded by the first analysis);
  - late verdicts of external scanners are not listed, only in the webhook events.

- **Package page:** it shows the decision inputs. It does not replay the pipeline.
- **Observation:** a period of 30 days at most, and only what reached the proxy: what the artifact repository had already stored is not listed. The proxy has no time series of the would-429.
- **Simulation replay:**
  - only the simulated rules are considered;
  - it covers at most 500 distinct versions.
- **Caches:** eviction is by version only. The proxy exposes no global purge.
- **Webhook figures:** the pending gauges and the events sent and given up in the last 24 hours come from the proxy's database and are the same on every instance. The other delivery counters belong to the proxy instance that answered the scrape, since its startup. So do the alerts on expired and lost events. The alert on the events given up uses the same 24-hour count as the page; it only falls back to the counter of the instance when that count cannot be read. A figure that is unknown (metrics unavailable, database down) is shown as a dash, never as 0, and raises no alert.
- **External validation calls:** counted in the proxy's validation history, so they are the same on every instance. Under overload the proxy may drop history entries: the counts can then be slightly low. The number of requests held right now still belongs to the instance that answered.
- **Upstream throttling:** the 429s and the suspended hosts live in the memory of each proxy instance. The System page and the alert only tell what the instance that answered saw, and say so: behind a load balancer, they may differ from one page load to the next. Use Grafana for the total.
- **Webhooks without any API:** the proxy exposes no pending gauge when no API is configured, so the events left by removed APIs are not visible then.
- **Action trail:** operator actions are only written to the `CONSOLE_AUDIT` logger. The console keeps no history, so the logs of every replica must be collected.
- **Messages from the proxy:** texts that come from the proxy itself (for example the message of a sync action, or a 409 detail) are shown as the proxy sends them.

## Verification

- **Proxy:** `AdminApiControllerTest` (Testcontainers) covers:
  - audit filters and pagination, aggregates and versions seen;
  - parameter validation;
  - policies, vulnerabilities, external validation, caches and jobs;
  - masking in the configuration.
- **Console:** 44 tests, without Docker. A WireMock plays the proxy:
  - every page rendered, in English and in French, with no missing message;
  - browser language detection (French, English, fallback to English);
  - htmx fragments;
  - CSV export;
  - roles (a VIEWER gets 403 on actions);
  - key used for each call;
  - safe redirects;
  - simulator.
- **End to end:** the proxy and the console were run for real:
  - npm, PyPI and Maven downloads went through the proxy;
  - every page answers 200;
  - the admin API answers 401 without a key;
  - Operator actions are logged.
