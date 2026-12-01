#!/usr/bin/env bash
# Lance la console sur http://localhost:8090 contre un SilicaProxy distant.
# Usage : SILICAPROXY_API_KEY_AUDIT=... SILICAPROXY_API_KEY_ACTION=... ./run-remote.sh <url de l'API du proxy>
set -euo pipefail
cd "$(dirname "$0")"
: "${SILICAPROXY_API_KEY_AUDIT:?Définir SILICAPROXY_API_KEY_AUDIT (clé audit du proxy)}"
export SILICAPROXY_BASE_URL="${1:?Usage : ./run-remote.sh <url API du proxy, ex. http://proxy.example.com:8089>}"
./gradlew bootJar -q
exec java -jar build/libs/silica-proxy-interface-0.1.0.jar --spring.profiles.active=dev
