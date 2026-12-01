# Plan de tests

État des lieux et travail à faire pour couvrir l'interface de la console.

## Existant

- `src/test/java/com/silicaproxy/console/ProxyStubs.java` : stubs WireMock de l'API du proxy.
- `web/ConsolePagesTest.java`, `web/RedirectsTest.java` : tests de pages avec Spring.
- `web/PackagePageTest.java` : étapes de la décision sur la page d’un paquet (jsoup).
- `config/MessageBundlesTest.java` : mêmes clés en anglais et en français.
- `web/JobsPageTest.java`, `web/CachesPageTest.java` : pages `/jobs` et `/caches` (jsoup).
- `web/ProxyPageTestSupport.java` : base commune (WireMock partagé, rendu MockMvc + jsoup).
- `service/` et `client/` : tests unitaires (parseurs YAML et Prometheus, vue de configuration, corps d'erreur).
- CI GitHub (`.github/workflows`) : jobs `build` puis `test` (`./gradlew test`) dans `eclipse-temurin:25-jdk`.

L'interface est rendue côté serveur (Thymeleaf + htmx). Le proxy est simulé avec WireMock.

## Niveau 1 : tests de pages (MockMvc + WireMock), priorité haute

Prolonge `ConsolePagesTest`. Rapide, sans navigateur, tourne dans la CI actuelle.
Vérifie le HTML rendu (`content().string(...)` ou `jsoup` pour cibler un élément).

### Page d'un paquet (`packages/view.html`, `PackageDetailService`)

- [x] Décision `COMPANY_POLICY` : la ligne « Politique entreprise » porte « Décisif » ; les étapes suivantes en ✓ sont affichées en ○.
- [x] Décision `OSV_LIVE` / `DEPS_DEV` : la ligne « API live » apparaît, porte « Décisif », avec la raison de la décision ; les étapes précédentes gardent leur ✓.
- [x] Source sans étape correspondante (`DEFAULT`, `REGISTRY_NOT_FOUND`, `UNIDENTIFIED_ARTIFACT`) : aucune ligne « Décisif », les ✓ restent verts.
- [x] Cache API (`API_CACHE`) : entrée valide décisive, entrée expirée en information, décision servie par une entrée disparue (note).
- [x] Version non demandée récemment (pas de `selectedSeen`) : bandeau « non demandée », aucune ligne « Décisif ».
- [x] Étapes en échec : ✗ pour un blocage, ● pour une information manquante (quarantaine inconnue, validation externe sans résultat).
- [x] Quarantaine : cas désactivée, trop récente, ancienne.
- [x] Dépréciation : npm seulement, dépréciée, dépréciée d'après la dernière décision (note).
- [x] Test unitaire de `decisiveIndex` sur toutes les valeurs de `DecisionSource`.

### `/jobs`

- [x] Le message « 100 dernières exécutions » est présent.
- [x] Ordre des blocs : Jobs, Verrous ShedLock, Historique des exécutions (historique en dernier).
- [x] Filtre `?job=` : titre `· <job>`, lien « Tous les jobs ».
- [x] Liste vide : message « Aucune exécution enregistrée ».

### `/caches`

- [x] En-têtes « Autorisées » / « Bloquées » (fr) et « Allowed » / « Blocked » (en).
- [x] Badges de la recherche : « autorisée » / « bloquée ».
- [x] Cache vide.

### Transverse

- [ ] Chaque page principale répond 200 avec un utilisateur authentifié et redirige vers la connexion sinon.
- [x] Clés i18n : un test qui vérifie que `messages.properties` et `messages_fr.properties` ont exactement les mêmes clés.
- [ ] Erreur du proxy (timeout, 5xx) : la page affiche l'erreur au lieu de planter.

## Niveau 2 : e2e navigateur (Playwright), priorité moyenne

Apporte ce que MockMvc ne voit pas : JavaScript, htmx, Chart.js, CSS appliqué, formulaires, redirections.

### Mise en place

- [ ] Dépendance : `testImplementation 'com.microsoft.playwright:playwright'`.
- [ ] Source set et tâche Gradle séparés (`e2eTest`), pour ne pas ralentir `./gradlew test`.
- [ ] Base de test : `@SpringBootTest(webEnvironment = RANDOM_PORT)` + WireMock, un `Browser` partagé, une `Page` par test.
- [ ] Installation des navigateurs (`playwright install chromium`) ; en CI, image Playwright ou étape d'installation (l'image `eclipse-temurin:25-jdk` actuelle n'en a pas).
- [ ] En cas d'échec : capture d'écran et trace Playwright en artefact CI.

### Parcours à couvrir (3 à 5 suffisent pour commencer)

- [ ] Connexion puis tableau de bord (graphiques Chart.js rendus).
- [ ] Page d'un paquet : ouvrir une version, lire les éléments de la décision, « Revalider ».
- [ ] « Proposer une exception » : ouvrir le formulaire, l'envoyer, vérifier le retour.
- [ ] `/jobs` : lancer une synchronisation, vérifier le message de résultat.
- [ ] Changement de langue fr / en.

## Niveau 3 : e2e contre un vrai proxy, priorité basse

- [ ] Mêmes parcours Playwright contre un vrai SilicaProxy (Docker Compose, ou `run-remote.sh`).
- [ ] Job CI nocturne ou manuel uniquement : plus réaliste, mais plus fragile et plus lent.

## CI

- [ ] Garder `./gradlew test` (niveau 1) bloquant sur chaque PR.
- [ ] Ajouter un job `e2e` (niveau 2), exécuté sur les PR vers `main`.
- [ ] Publier les rapports de test et les traces Playwright en artefacts.
- [ ] Niveau 3 : workflow séparé, déclenché à la main ou par planification.

## Ordre conseillé

1. Test des clés i18n et tests de la page d'un paquet (niveau 1).
2. Tests de `/jobs` et `/caches` (niveau 1).
3. Mise en place Playwright avec le parcours de connexion (niveau 2).
4. Les autres parcours, puis l'intégration en CI.
