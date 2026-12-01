# Console derrière un load balancer : état en mémoire et solutions

La console est conçue sans état persistant (voir `CONSOLE-DESIGN.md`, « Known limits »).
Certains éléments vivent pourtant en mémoire, dans chaque instance. Ce document les recense
et propose des solutions pour un déploiement en plusieurs répliques derrière un load balancer.

> **Statut (branche `stateless-session`)** : option B mise en place. Login dans un cookie signé
> (`CONSOLE_AUTH`), CSRF (`CONSOLE_CSRF`), page de retour après login, messages flash (`CONSOLE_FLASH`) et
> écosystème (`CONSOLE_ECOSYSTEM`) en cookies : la console ne crée plus de session HTTP. Le journal des
> actions a été retiré de la page Système ; les actions restent tracées dans le logger `CONSOLE_AUDIT`.
> Toutes les répliques doivent partager `CONSOLE_SESSION_SECRET` (32 octets minimum).

## État en mémoire aujourd'hui

| Élément | Où | Impact avec un load balancer |
|---|---|---|
| Session HTTP : login, jeton CSRF, messages flash, écosystème sélectionné | Session Tomcat par défaut (`application.yaml`, timeout 8h) ; `SecurityConfig` (form login) ; `RedirectAttributes` ; `Ecosystems.selected(session)` | **Bloquant** sans sticky sessions : retour au login, POST refusés en 403 (CSRF), messages flash perdus |
| Journal des actions | `AdminActionJournal` : 500 entrées en mémoire, plus le logger `CONSOLE_AUDIT` | Chaque instance n'affiche que ses propres actions ; tout est perdu au redémarrage |
| Début de panne du proxy (`unreachableSince`) | `StatusService` | Cosmétique : l'heure diffère selon l'instance et repart de zéro au redémarrage |
| Cache du statut global (15 s) | `StatusService` | Aucun : chaque instance recalcule à partir du proxy |
| Cache des métriques Prometheus (10 s) | `PrometheusScraper` | Aucun |
| Utilisateurs | `InMemoryUserDetailsManager`, chargés depuis la configuration | Aucun si toutes les répliques ont la même configuration |

Tout le reste (décisions, vulnérabilités, policies, configuration) est lu en direct depuis l'API du proxy.

## 1. Session

| Option | Principe | Effort | Avantages | Inconvénients |
|---|---|---|---|---|
| **A. Sticky sessions** | Le load balancer renvoie toujours le même utilisateur vers la même instance (cookie d'affinité) | Aucun code, seulement la config du load balancer | Immédiat | Si une instance redémarre ou est redéployée, ses utilisateurs sont déconnectés et perdent un formulaire en cours. La charge peut se répartir de façon inégale. |
| **B. Console sans état, tout en cookies** | Login dans un cookie signé (HMAC, secret partagé entre les répliques). CSRF avec `CookieCsrfTokenRepository`. Messages flash et écosystème dans des cookies ou l'URL. | Moyen : un `SecurityContextRepository` à écrire, plus des tests | Garde le principe « la console n'a pas d'état ». N'importe quelle instance sert n'importe quelle requête. Aucune infra en plus. | Code de sécurité maison à écrire avec soin (expiration, rotation du secret). Un cookie signé ne se révoque pas avant son expiration, sauf en changeant le secret. |
| **C. Spring Session + Redis** | Les sessions sont stockées dans Redis, partagé par toutes les instances | Faible côté code : une dépendance et de la config | Solution standard et éprouvée | Un Redis de plus à opérer et à superviser. La console dépend d'un composant de plus. |
| **D. Spring Session + JDBC** | Pareil, mais dans un Postgres | Faible | Pas de nouvelle techno si un Postgres existe déjà | Il faut une base ou un schéma dédié à la console. Utiliser la base du proxy irait contre le design. |

Une variante combine A et B : sticky sessions pour le confort, et login en cookie signé pour qu'une
bascule ne déconnecte personne.

## 2. Journal des actions

| Option | Principe | Effort | Avantages | Inconvénients |
|---|---|---|---|---|
| **1. Les logs font foi** | `CONSOLE_AUDIT` en JSON, envoyé à l'agrégateur de logs. La page devient « Actions récentes sur cette instance (hôte X) ». | Très faible | Honnête sur ce qui est affiché, rien à opérer | La page reste partielle. L'historique complet n'est visible que dans l'outil de logs. |
| **2. Le proxy audite ses propres actions** (recommandé) | Le proxy enregistre chaque appel admin (sync GitOps, sync vulnérabilités, éviction de cache…) dans sa base. La console transmet l'identité de l'opérateur dans un en-tête (`X-Console-User`), et lit le journal via un endpoint AUDIT. | Moyen, surtout côté proxy | C'est le bon endroit : on trace aussi les actions faites hors console (curl, scripts). Le journal est global et durable. La console reste sans état. | Il faut modifier le proxy. L'identité transmise est déclarative : le proxy fait confiance à la console, ce qui va de soi puisqu'elle détient la clé ACTION. |
| **3. Stockage partagé de la console** | On réutilise le Redis ou le Postgres de l'option C ou D pour le journal | Faible si C ou D est déjà en place | Rapide | Rend la console avec état. Les actions faites hors console ne sont pas tracées. |

## 3. `unreachableSince`

On le garde par instance et on change le libellé en « injoignable depuis au moins HH:MM ».
Ça suffit, car ce n'est qu'un indicateur.

## Combinaisons recommandées

**Option rapide : déployable tout de suite**
- Sticky sessions (A)
- Journal : les logs font foi, avec le nom de l'hôte affiché (1)
- Une note dans « Known limits » de `CONSOLE-DESIGN.md`

**Option cible : recommandée**
- Session sans état en cookies (B), ou C si un Redis existe déjà
- Journal audité par le proxy (2)
- Résultat : la console redevient strictement sans état, on peut la mettre à l'échelle et la
  redémarrer librement, et l'audit des actions devient complet.

Ça se fait bien par étapes : la rapide d'abord, puis la cible.

## Questions ouvertes

1. Un Redis, ou un Postgres utilisable par la console, existe-t-il déjà en production ?
2. Le code du proxy est-il modifiable dans ce cadre ? C'est nécessaire pour l'option 2 du journal.
