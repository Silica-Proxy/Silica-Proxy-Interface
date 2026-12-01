# SilicaProxy Console

The web administration console for [SilicaProxy](../Silica-Proxy). It is a standalone Spring Boot application (Thymeleaf + htmx) used to see, understand and operate the proxy.

**It talks to SilicaProxy only through its HTTP API.** It uses three entry points:

- the proxy's REST API (port 8089), including the read-only admin API `/api/admin/**`;
- `/actuator/prometheus`, for live gauges;
- nothing else: the console has no database access and no persistent state.

| Screen | Content |
|---|---|
| Dashboard | KPIs (requests, blocks, 429s, latency, pending validations), verdicts over time, blocks by step, top blocked packages and clients, alerts |
| Decisions | Filterable audit log (period, verdict, step, ecosystem, package, client), pagination, live mode, details, CSV export |
| Packages | Package page: requested versions, decision inputs (policy, vulnerabilities, deprecation, quarantine, external validation), history, revalidation |
| Policies | GitOps rules, evaluator, YAML simulator replaying the impact on recent decisions, GitOps sync |
| Vulnerabilities | Inventory by source, search (id, alias, package), advisory page, recent malware, anomalies, failed advisories |
| External validation | Per-service statistics, PENDING queue, BLOCKED verdicts, eviction and revocation |
| Caches | Cache sizes, API cache by source, search and eviction by version |
| Syncs & jobs | Jobs, run history, ShedLock locks, manual start |
| Configuration | Effective configuration (secrets masked), effective policy per ecosystem, validators |
| System | Detailed health, CA certificate (download and installation), upstream throttling |

The mock-ups and the plan are in [`docs/CONSOLE-DESIGN.md`](docs/CONSOLE-DESIGN.md).

## Languages

The interface is available in **English** and **French**. The language follows the browser (`Accept-Language` header): French when the browser asks for it, English otherwise (including for any other language).

Texts live in `src/main/resources/messages.properties` (English, the default) and `messages_fr.properties` (French). Both files must have the same keys. Templates read them with `#{...}`; Java code with `I18n.t(...)`. Messages go through `java.text.MessageFormat`: write the typographic apostrophe `’`, never a bare `'`.

## Prerequisites

- **Java 25.**
- **A SilicaProxy that exposes the admin API `/api/admin/**`.** It is added by the proxy's `feat/admin-read-api` branch.
- **The proxy's API keys:**
  - `SILICAPROXY_API_KEY_AUDIT` for every read (audit log, validation history, configuration and every READ endpoint);
  - `SILICAPROXY_API_KEY_ACTION` for operator actions. Without this key, actions answer 401.

## Running

```bash
# Development: proxy on localhost:8089, accounts viewer/viewer and operator/operator
SILICAPROXY_API_KEY_AUDIT=... SILICAPROXY_API_KEY_ACTION=... \
  ./gradlew bootRun --args='--spring.profiles.active=dev'
# → http://localhost:8090
```

In production:

```bash
./gradlew bootJar
java -jar build/libs/silica-proxy-interface-0.1.0.jar
```

| Variable | Default | Purpose |
|---|---|---|
| `SILICAPROXY_BASE_URL` | `http://localhost:8089` | URL of the proxy API |
| `SILICAPROXY_API_KEY_AUDIT` | — | Proxy AUDIT key (every read, simulation) |
| `SILICAPROXY_API_KEY_ACTION` | — | ACTION key (syncs, evictions) |
| `GRAFANA_URL` | — | Link to Grafana in the sidebar |
| `CONSOLE_PORT` | `8090` | HTTP port of the console |
| `CONSOLE_SESSION_SECRET` | random at startup | Secret (32 bytes or more) that signs the login and flash cookies. **Set the same value on every replica**; without it, logins do not survive a restart and are not shared behind a load balancer. |
| `CONSOLE_SESSION_TIMEOUT` | `8h` | How long a login lasts before the operator must log in again |

### Several replicas

The console keeps no HTTP session. The login (a signed cookie), the CSRF token, the page to return to after login, the flash message after an action and the ecosystem filter all live in cookies, so any replica can serve any request: no sticky sessions needed. Give every replica the same `CONSOLE_SESSION_SECRET` and the same `console.users`. Operator actions are written to the `CONSOLE_AUDIT` logger: collect the logs of every replica to keep the trail.

### Accounts

Accounts are declared under `console.users`. There are two roles:

- `VIEWER`: can read everything and use the simulator;
- `OPERATOR`: can also run actions.

Passwords are Spring Security hashes:

```yaml
console:
  users:
    - username: alice
      password-hash: "{bcrypt}$2a$10$..."   # htpasswd -bnBC 10 "" 'secret' | tr -d ':\n'
      role: OPERATOR
```

Every action is logged by the `CONSOLE_AUDIT` logger and also shows on the System screen.

## Security

- **API keys:** they stay on the server. The browser only talks to the console.
- **CSRF:** enabled, including for htmx requests.
- **Redirects:** only redirects to local paths are followed.
- **CSV export:** cells that look like formulas are neutralised.
- **Configuration:** secrets are masked by the proxy (`****`), then a second time by the console.
- **Front end:** htmx and Chart.js are served as webjars, with no CDN at all.

## Tests

```bash
./gradlew test
```

The tests need neither Docker nor a database:

- a WireMock plays the proxy API;
- every page is rendered, in English and in French;
- roles and actions are checked, including the key used for each call.
