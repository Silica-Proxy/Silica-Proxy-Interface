# SilicaProxy Console

The web administration console for [SilicaProxy](https://github.com/Silica-Proxy/Silica-Proxy), the artifact firewall proxy for npm, PyPI and Maven. It answers three questions for the people who run the proxy:

- **What is the proxy doing?** Traffic, verdicts, blocks, latency, pending validations.
- **Why was this package blocked (or allowed)?** Every decision is explained step by step, with the advisory, rule or scanner behind it.
- **What should I do about it?** Upgrade paths, policy simulation, cache eviction, revalidation, manual syncs.

![Dashboard](docs/screenshots/dashboard.png)

It is a standalone Spring Boot application (Thymeleaf + htmx + Chart.js) that **talks to SilicaProxy only through its HTTP API**:

- the proxy REST API (port 8089 by default), including the read-only admin API `/api/admin/**`;
- `/actuator/prometheus`, for live gauges.

The console has no database and keeps no server-side state, so you can run as many replicas as you want.

```mermaid
flowchart LR
    U[Browser] -- "login cookie, CSRF<br/>(signed cookies)" --> C[SilicaProxy Console]
    C -- "AUDIT key: reads, simulation" --> P[SilicaProxy API]
    C -- "ACTION key: syncs, evictions" --> P
    C -- "/actuator/prometheus" --> P
    C -. link .-> G[Grafana]
```

## Contents

- [Screens](#screens)
- [Quick start](#quick-start)
- [Docker](#docker)
- [Configuration](#configuration)
- [Accounts and roles](#accounts-and-roles)
- [Running several replicas](#running-several-replicas)
- [Security](#security)
- [Languages](#languages)
- [Development](#development)

## Screens

The side bar gives access to fourteen screens. A status bar stays visible on every page (proxy health, age of the last vulnerability and GitOps syncs, days before the CA expires), along with a global search (`/` to focus it: package, GHSA/CVE, client IP…), a global ecosystem filter (npm, PyPI, Maven) and a light / dark theme toggle.

| Screen | What you get |
|---|---|
| **Dashboard** | KPIs (requests, blocks, 429s, decision latency, pending validations), verdicts over time, blocks by step, most blocked packages and clients, alerts |
| **Decisions** | Filterable audit log (period, verdict, step, ecosystem, package, client), pagination, live mode, detail drawer, CSV export |
| **Observation** | For a proxy in observation mode: malware really downloaded, what would be refused and by which step, versions to purge from the artifact repository (CSV), steps to enforcement |
| **Packages** | One page per package: requested versions, every decision input, known vulnerabilities, what to do next, history, revalidation |
| **Policies** | GitOps rules, package evaluator, YAML simulator replaying the impact on recent decisions, GitOps sync |
| **Vulnerabilities** | Local advisory database by source and ecosystem, search (id, alias, package), advisory page, latest malware |
| **Dangerous downloads** | Versions downloaded, then found dangerous (malware first), with their downloads and clients, and a warning when the proxy does not run this analysis |
| **External validation** | Per-scanner statistics (calls and errors of the last 24 hours, over all the proxy instances), PENDING queue, BLOCKED verdicts, rejected callbacks, targeted eviction |
| **Webhooks** | APIs called by the proxy: subscribed events, pending events, events sent and given up in the last 24 hours, health of the recheck of packages already downloaded |
| **Webhook events** | Journal of the events sent to your APIs, body of each event, sending again those given up |
| **Caches** | Cache sizes, API cache by source, lookup and eviction by version |
| **Syncs & jobs** | Jobs, run history, ShedLock locks, manual start |
| **Configuration** | Effective configuration (secrets masked), effective policy per ecosystem, validators |
| **System** | Detailed health, CA certificate (download and per-client setup), upstream throttling |

### Decisions: why was this download blocked?

The audit log lists every download seen by the proxy, with its verdict and the step that made it. Click a row to open the detail drawer: URL, reason, client, user agent and, when a third-party scanner was involved, the full external validation history.

![Decision log](docs/screenshots/decisions.png)

![Decision detail](docs/screenshots/decision-detail.png)

### Observation: from observing to enforcing

When the proxy runs in [observation mode](https://github.com/Silica-Proxy/Silica-Proxy/blob/main/docs/observation-mode.md) (`silicaproxy.enforcement.mode: OBSERVE`), it blocks nothing and only records what it would have blocked. Every page then carries a banner saying that the proxy does not protect, and these decisions get their own badges: *would block* (403) and *would 429*. Both were downloaded.

The Observation screen puts known malware first, as an incident, then lists the distinct versions to delete from Nexus or Artifactory before enforcing. The screen reads at most the 5,000 newest decisions of each kind and says so when the list is cut; the CSV export goes up to 100,000, and its file name ends with `-truncated` when that is not enough. Downloads that were only waiting for a scan are counted apart: they are listed only if the scan refused them afterwards.

With a proxy that has no observation mode, there is no banner and the screen stays empty.

### Packages: every decision input, in order

The package page replays the proxy's decision chain for a version (company policy, local vulnerabilities, API cache, upstream registry, deprecation, quarantine, external validation, live OSV / deps.dev), highlights the decisive step and suggests a fix, such as the first version that fixes the known advisories.

![Package page](docs/screenshots/package.png)

### Vulnerabilities

The local advisory database (OSV, GHSA, GitLab Advisory and OpenSSF malicious packages), with an advisory page listing affected packages, ranges and the versions actually requested through the proxy.

| Inventory | Advisory |
|---|---|
| ![Vulnerabilities](docs/screenshots/vulnerabilities.png) | ![Advisory](docs/screenshots/advisory.png) |

### Webhooks: did my APIs receive the events?

The proxy can call your APIs when it blocks a download, or when a package already downloaded turns out to be dangerous (see the proxy's `docs/webhooks.md`). The Webhooks screen lists these APIs, without the credentials or query string of their URL, and tells what each one received and what is still waiting. It needs no extra setting: it reads the proxy's effective configuration, its journal of events and `/actuator/prometheus`.

- **Pending events, and events sent and given up in the last 24 hours**, come from the proxy's database: every proxy instance gives the same values, and a restart does not change them. The sent and given up counts need a proxy with `/api/admin/webhooks/summary`; with an older one, they are shown as unknown.
- **Retries, expired events and average call** belong to the proxy instance that answered, and go back to zero when it restarts. Behind a load balancer, two page loads can therefore show different figures: use Grafana for the total.

An alert is raised when an event was given up in the last 24 hours or expires, when an API has had an event waiting for more than 15 minutes, when events wait for an API that was removed, and when block events are lost.

### More screens

| External validation | Caches |
|---|---|
| ![External validation](docs/screenshots/external-validation.png) | ![Caches](docs/screenshots/caches.png) |
| **Syncs & jobs** | **Configuration** |
| ![Syncs & jobs](docs/screenshots/jobs.png) | ![Configuration](docs/screenshots/configuration.png) |
| **System** | **Dark theme** |
| ![System](docs/screenshots/system.png) | ![Dark theme](docs/screenshots/dashboard-dark.png) |

## Quick start

### Prerequisites

- **Java 25**, or **Docker** (see [Docker](#docker)).
- **A SilicaProxy that exposes the admin API `/api/admin/**`** (added by the proxy's `feat/admin-read-api` branch).
  The calls shown in *External validation* need a proxy with `/api/admin/external-validation/summary`; with an older one, they are shown as unknown.
  The *Webhook events* and *Dangerous downloads* pages need a proxy with `/api/admin/webhooks/deliveries` and `/api/admin/downloads/dangerous`; with an older one, they say that the proxy is too old.
- **The proxy API keys:**
  - `SILICAPROXY_API_KEY_AUDIT` for every read (audit log, validation history, configuration, every READ endpoint) and for the simulator;
  - `SILICAPROXY_API_KEY_ACTION` for operator actions. Without it the console stays usable, but actions answer 401.

### Development

```bash
# Proxy on localhost:8089, built-in accounts viewer/viewer and operator/operator
SILICAPROXY_API_KEY_AUDIT=... SILICAPROXY_API_KEY_ACTION=... \
  ./gradlew bootRun --args='--spring.profiles.active=dev'
# → http://localhost:8090
```

Against a remote proxy, `run-remote.sh` builds the jar and starts it with the `dev` profile:

```bash
SILICAPROXY_API_KEY_AUDIT=... ./run-remote.sh http://proxy.example.com:8089
```

> The `dev` profile declares plain-text accounts (`viewer` / `viewer`, `operator` / `operator`). Never use it in production.

### Production

```bash
./gradlew bootJar
java -jar build/libs/silica-proxy-interface-0.1.0.jar
```

Declare the accounts (see [Accounts and roles](#accounts-and-roles)) and set at least `SILICAPROXY_BASE_URL`, `SILICAPROXY_API_KEY_AUDIT` and `CONSOLE_SESSION_SECRET`. The liveness and readiness probes are at `/actuator/health/liveness` and `/actuator/health/readiness`.

## Docker

A ready-to-run image is published on Docker Hub: [`silicaproxy/silicaproxyinterface`](https://hub.docker.com/r/silicaproxy/silicaproxyinterface), for `linux/amd64` and `linux/arm64`.

1. Hash the password of each account (here `secret`):

   ```bash
   docker run --rm httpd:alpine htpasswd -bnBC 10 "" 'secret' | tr -d ':\n'
   ```

2. Generate the session secret **once**, and keep it (secret manager, `.env` file…):

   ```bash
   openssl rand -base64 48
   ```

3. Start the console, giving it the proxy URL, the API keys, the session secret and the accounts:

   ```bash
   docker run -d --name silica-proxy-console -p 8090:8090 \
     -e SILICAPROXY_BASE_URL=http://proxy.example.com:8089 \
     -e SILICAPROXY_API_KEY_AUDIT=... \
     -e SILICAPROXY_API_KEY_ACTION=... \
     -e CONSOLE_SESSION_SECRET=... \
     -e CONSOLE_USERS_0_USERNAME=alice \
     -e 'CONSOLE_USERS_0_PASSWORDHASH={bcrypt}$2y$10$...' \
     -e CONSOLE_USERS_0_ROLE=OPERATOR \
     silicaproxy/silicaproxyinterface
   # → http://localhost:8090
   ```

- Accounts are `console.users` written as environment variables: `CONSOLE_USERS_<n>_USERNAME`, `CONSOLE_USERS_<n>_PASSWORDHASH` and `CONSOLE_USERS_<n>_ROLE`, with `n` = 0, 1, 2… Keep the hash in single quotes (or in a `--env-file`) so the shell does not expand its `$`.
- Inside the container, `localhost` is the container itself. For a proxy running on the Docker host, use `SILICAPROXY_BASE_URL=http://host.docker.internal:8089`.
- `CONSOLE_SESSION_SECRET` signs the login cookie. Behind a load balancer, **give every replica the same value**: otherwise a request reaching another replica sends the user back to the login page. Do not generate it in the `docker run` command itself, or each container (and each restart) gets a different one.

To build the image from the sources instead:

```bash
docker build -t silica-proxy-console .
```

## Configuration

| Variable | Default | Purpose |
|---|---|---|
| `SILICAPROXY_BASE_URL` | `http://localhost:8089` | URL of the proxy API |
| `SILICAPROXY_API_KEY_AUDIT` | — | Proxy AUDIT key (every read, simulation) |
| `SILICAPROXY_API_KEY_ACTION` | — | Proxy ACTION key (syncs, evictions, revalidation, webhook events) |
| `GRAFANA_URL` | — | Link to Grafana in the side bar |
| `CONSOLE_PORT` | `8090` | HTTP port of the console |
| `CONSOLE_SESSION_SECRET` | random at startup | Secret (32 bytes or more) that signs the login and flash cookies. **Set the same value on every replica**; without it, logins do not survive a restart and are not shared behind a load balancer. |
| `CONSOLE_SESSION_TIMEOUT` | `8h` | How long a login lasts before the user must log in again |
| `CONSOLE_USERS_<n>_USERNAME` | — | Login of account `n` (`n` = 0, 1, 2…, one index per account) |
| `CONSOLE_USERS_<n>_PASSWORDHASH` | — | Password hash of account `n`, e.g. `{bcrypt}$2y$10$...` (see [Accounts and roles](#accounts-and-roles)) |
| `CONSOLE_USERS_<n>_ROLE` | `VIEWER` | Role of account `n`: `VIEWER` or `OPERATOR` |

Other settings (timeouts, maximum audit range, simulator limits) are under `console.*` in [`application.yaml`](src/main/resources/application.yaml).

## Accounts and roles

Accounts are declared under `console.users`. There are two roles:

- `VIEWER`: can read everything and use the simulator; action buttons are shown disabled, with a tooltip;
- `OPERATOR`: can also run actions (syncs, evictions, revalidation, sending webhook events again).

Passwords are Spring Security hashes:

```yaml
console:
  users:
    - username: alice
      password-hash: "{bcrypt}$2a$10$..."
      role: OPERATOR
```

Any bcrypt tool can produce the hash. For example, with `htpasswd` (Apache utilities):

```bash
htpasswd -bnBC 10 "" 'secret' | tr -d ':\n'
```

Every operator action is written to the `CONSOLE_AUDIT` logger.

## Running several replicas

The console keeps no HTTP session. The login (a signed cookie), the CSRF token, the page to return to after login, the flash message after an action and the ecosystem filter all live in cookies, so any replica can serve any request: no sticky sessions needed.

Give every replica the same `CONSOLE_SESSION_SECRET` and the same `console.users`, and collect the `CONSOLE_AUDIT` logs of every replica to keep the full trail.

## Security

- **API keys** stay on the server: the browser only talks to the console. Reads and actions use two separate HTTP clients, so a read can never carry the ACTION key.
- **CSRF** protection is enabled, including for htmx requests.
- **Redirects:** only local paths are followed.
- **CSV export:** cells that look like formulas are neutralised.
- **Configuration:** secrets are masked by the proxy (`****`), then a second time by the console.
- **Front end:** htmx and Chart.js are served as webjars, with no CDN at all.

## Languages

The interface is available in **English** and **French**. The language follows the browser (`Accept-Language` header): French when the browser asks for it, English otherwise.

Texts live in `src/main/resources/messages.properties` (English, the default) and `messages_fr.properties` (French); a test checks that both files have the same keys. Templates read them with `#{...}`, Java code with `I18n.t(...)`. Messages go through `java.text.MessageFormat`: write the typographic apostrophe `’`, never a bare `'`.

## Development

### Project layout

```
src/main/java/com/silicaproxy/console/
├── client/    HTTP clients for the proxy API and Prometheus, DTOs
├── config/    Security, signed cookies, i18n, proxy clients, properties
├── service/   Dashboard, package decision chain, policy simulation, formatting
└── web/       Controllers (one per screen) and error handling
src/main/resources/
├── templates/ Thymeleaf pages and htmx fragments
└── static/    CSS, JS, icons
```

### Tests

```bash
./gradlew test
```

The tests need neither Docker nor a database:

- WireMock plays the proxy API;
- every page is rendered, in English and in French;
- roles and actions are checked, including the key used for each call.

What only runs in a browser (`console.js`, htmx, charts) has its own tests, with [Playwright](https://playwright.dev/java/) and a headless Chromium. They are not part of `test` nor `build`:

```bash
./gradlew installBrowsers   # once, and after a Playwright upgrade
./gradlew uiTest
```

A failed test leaves a trace in `build/reports/ui-traces`, to open on <https://trace.playwright.dev> (the file stays in your browser).

The CI (`.github/workflows`) runs the build, the tests, the browser tests, PMD and Checkstyle on every pull request.

### Screenshots

The images in [`docs/screenshots`](docs/screenshots) were taken at 1440 × 900 against a running proxy, logged in as an operator, in English.

## Contributing and security

Contributions are welcome: see [CONTRIBUTING.md](CONTRIBUTING.md). To report a vulnerability, follow [SECURITY.md](SECURITY.md) and do not open a public issue.

## License

Licensed under the [Apache License 2.0](LICENSE). See [NOTICE](NOTICE).
