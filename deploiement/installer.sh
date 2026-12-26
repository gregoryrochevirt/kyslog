#!/usr/bin/env bash
# kyslog — installation / mise à jour sur un hôte Docker (Compose v2).
# Usage : ./installer.sh [--source] [adresse-annoncée]
# Crée .env (depuis .env.exemple) s'il n'existe pas, tire l'image ghcr.io/gregoryrochevirt/kyslog (ou la construit
# depuis ce dépôt avec --source), démarre la stack, attend le service et affiche l'URL et, au premier démarrage, le
# code d'enrôlement de l'assistant. Relancé plus tard, il met à jour (pull + recréation du conteneur).
set -euo pipefail
cd "$(dirname "$0")"
FICHIERS=(-f docker-compose.yml)
if [ "${1:-}" = "--source" ]; then FICHIERS+=(-f docker-compose.source.yml); shift; fi
command -v docker >/dev/null || { echo "Docker est requis (https://docs.docker.com/engine/install/)" >&2; exit 1; }
docker compose version >/dev/null 2>&1 || { echo "Docker Compose v2 est requis (docker compose)" >&2; exit 1; }
if [ ! -f .env ]; then
  cp .env.exemple .env
  ip="${1:-$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<NF;i++) if($i=="src") print $(i+1)}')}"
  sed -i "s|^KYSLOG_ADRESSE_ANNONCEE=.*|KYSLOG_ADRESSE_ANNONCEE=${ip}|" .env
  echo ".env créé (adresse annoncée : ${ip:-à renseigner})"
elif [ -n "${1:-}" ]; then
  sed -i "s|^KYSLOG_ADRESSE_ANNONCEE=.*|KYSLOG_ADRESSE_ANNONCEE=$1|" .env
fi
set -a; . ./.env; set +a
if [ ${#FICHIERS[@]} -gt 2 ]; then
  docker compose "${FICHIERS[@]}" up -d --build
else
  docker compose "${FICHIERS[@]}" pull
  docker compose "${FICHIERS[@]}" up -d
fi
echo -n "démarrage"
for _ in $(seq 1 60); do
  etat="$(docker inspect -f '{{.State.Health.Status}}' kyslog 2>/dev/null || true)"
  [ "$etat" = healthy ] && break
  echo -n "."; sleep 1
done
echo " ${etat:-?}"
[ "$etat" = healthy ] || { docker compose "${FICHIERS[@]}" logs --tail 30 kyslog; exit 1; }
hote="${KYSLOG_ADRESSE_ANNONCEE:-localhost}"
echo "Interface : http://${hote}:${KYSLOG_PORT_HTTP:-8080}"
echo "Syslog    : ${hote}:${KYSLOG_PORT_SYSLOG:-514} (UDP et TCP)"
code="$(docker exec kyslog cat /data/secrets/enroll-code 2>/dev/null || true)"
if [ -n "$code" ]; then
  echo "Premier démarrage — code d'enrôlement / enrolment code : ${code}"
  echo "(à saisir dans l'assistant de la page d'accueil : compte administrateur, double authentification facultative)"
  echo "Secours / recovery : docker exec kyslog kyslog-ctl reset-admin"
fi
