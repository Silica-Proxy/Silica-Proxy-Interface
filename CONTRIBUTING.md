# Contributing to SilicaProxy Console

Thank you for contributing! This guide covers the development practices and quality standards for the console.

## Setup

### Prerequisites

- **Java 25+** — check with `java -version`
- **Gradle 9+** — bundled via the Gradle Wrapper
- A running [SilicaProxy](https://github.com/Silica-Proxy/Silica-Proxy) instance to browse real data (not needed for tests)

### Run locally

```bash
git clone https://github.com/Silica-Proxy/Silica-Proxy-Interface.git
cd Silica-Proxy-Interface
./gradlew bootRun
```

See the [README](README.md#configuration) for the proxy URL, API keys and accounts.

## Code Quality

Run the static analysis after every code change:

```bash
./gradlew checkstyleMain pmdMain
```

Fix violations rather than suppressing rules. Suppressions are a last resort and need a justification in a code comment. The configuration lives in `config/`.

Run the full build before pushing:

```bash
./gradlew build
```

## Code Conventions

- **Constructor injection only.** `@Autowired` fields are forbidden (`@MockitoBean` in tests excepted).
- **Naming:** PascalCase classes, camelCase methods and variables, UPPER_SNAKE_CASE constants, test classes suffixed `Test`.
- **Comments:** only for the non-obvious "why", one short line. Javadoc on public classes and methods, one line preferred.
- **No premature abstractions.** Three similar lines beat a helper nobody asked for.
- **Validate at system boundaries** (user input, proxy responses); trust internal code.
- **Terminology:** say "artifact repository", not a vendor name.
- **No CDN.** Front-end assets are served as webjars.
- **i18n:** every user-facing string goes in both `messages.properties` and `messages_fr.properties` (a test checks they match).
- **Security:** reads use the AUDIT client, actions use the ACTION client; never mix them. Keep CSRF on, and never expose a key to the browser.

## Architecture

```
src/main/java/com/silicaproxy/console/
├── client/    HTTP clients for the proxy API and Prometheus, DTOs
├── config/    Security, signed cookies, i18n, proxy clients, properties
├── service/   Dashboard, package decision chain, policy simulation, formatting
└── web/       Controllers (one per screen) and error handling
```

Templates (Thymeleaf + htmx) are in `src/main/resources/templates`, static assets in `src/main/resources/static`. The console is stateless and talks to the proxy only through its HTTP API.

## Testing

```bash
./gradlew test
```

After a change to `console.js`, to the htmx attributes of a template or to a front-end webjar, also run the browser tests (in `src/test/java/com/silicaproxy/console/ui`):

```bash
./gradlew installBrowsers   # once, and after a Playwright upgrade
./gradlew uiTest
```

Tests need neither Docker nor a database: WireMock plays the proxy API. Add tests for new features and bug fixes, and name them descriptively (`shouldHideActionsForReadOnlyUser`).

## Commits and Pull Requests

- Concise subject line (50 chars max), then a blank line and the reason for the change if needed. Reference issues with `Fixes #123`.
- One feature or fix per PR.
- PR title: `[type] Brief description`, where type is `feat`, `fix`, `refactor`, `test`, `docs` or `chore`.
- Before opening the PR: static analysis passes, `./gradlew build` passes, tests and docs are updated (README, screenshots if the UI changed).

## Getting Help

- **Questions or bugs?** Open an issue with reproduction steps.
- **Security issue?** Do not open an issue: see [SECURITY.md](SECURITY.md).
