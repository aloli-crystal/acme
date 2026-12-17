#!/bin/sh
# Lance une commande face à un banc Pebble, puis arrête le banc.
#
#   PEBBLE_BIN=/chemin/pebble CHALLTESTSRV_BIN=/chemin/pebble-challtestsrv \
#     scripts/pebble.sh <commande> [argument...]
#
# Le banc n'écoute que sur 127.0.0.1, sur des ports choisis au hasard. Sans
# PEBBLE_BIN ou CHALLTESTSRV_BIN, les programmes sont cherchés dans le PATH. La
# commande `openssl` est nécessaire.
#
# La commande reçoit ces variables :
#
#   ACME_PEBBLE_DIRECTORY     URL du répertoire ACME
#   ACME_PEBBLE_CA            certificat PEM à accepter pour joindre Pebble
#   ACME_PEBBLE_MANAGEMENT    URL de gestion de Pebble (/roots/0, /intermediates/0)
#   ACME_PEBBLE_CHALLTESTSRV  URL de gestion du serveur de défis (/set-txt, /add-http01)
#   ACME_PEBBLE_DNS           adresse du serveur DNS de test
#   ACME_PEBBLE_HTTP_PORT     port où Pebble valide HTTP-01, tenu par le serveur de défis
#   ACME_PEBBLE_EAB_KID       identifiant de clé pour la liaison à un compte externe
#   ACME_PEBBLE_EAB_HMAC      clé MAC associée, en base64url (clé de test publique)
#
# Réglages facultatifs :
#
#   PEBBLE_EAB_REQUIRED=1     exige une liaison à un compte externe
#   PEBBLE_STRICT=1           mode strict de Pebble
#   PEBBLE_OWN_HTTP01=1       laisse ACME_PEBBLE_HTTP_PORT libre, pour que la
#                             commande y réponde elle-même
#   PEBBLE_WFE_NONCEREJECT    pourcentage de nonces refusés (30)
#   PEBBLE_AUTHZREUSE         pourcentage d'autorisations réutilisées (100)
#   PEBBLE_ALTERNATE_ROOTS    nombre de chaînes alternatives (1)
#   PEBBLE_VA_NOSLEEP         1 pour valider sans délai (1)

set -u

if [ $# -eq 0 ]; then
  echo "usage : $0 <commande> [argument...]" >&2
  exit 64
fi

pebble=${PEBBLE_BIN:-pebble}
challtestsrv=${CHALLTESTSRV_BIN:-pebble-challtestsrv}
for program in "$pebble" "$challtestsrv" openssl; do
  if ! command -v "$program" >/dev/null 2>&1; then
    echo "pebble.sh : programme introuvable : $program" >&2
    exit 69
  fi
done

export PEBBLE_WFE_NONCEREJECT="${PEBBLE_WFE_NONCEREJECT:-30}"
export PEBBLE_AUTHZREUSE="${PEBBLE_AUTHZREUSE:-100}"
export PEBBLE_ALTERNATE_ROOTS="${PEBBLE_ALTERNATE_ROOTS:-1}"
export PEBBLE_VA_NOSLEEP="${PEBBLE_VA_NOSLEEP:-1}"

eab_required=false
[ "${PEBBLE_EAB_REQUIRED:-0}" = 1 ] && eab_required=true
strict=false
[ "${PEBBLE_STRICT:-0}" = 1 ] && strict=true

# Clé d'exemple publiée dans la configuration de Pebble.
ACME_PEBBLE_EAB_KID=kid-1
ACME_PEBBLE_EAB_HMAC=zWNDZM6eQGHWpSRTPal5eIUYFTu7EajVIoguysqZ9wG44nMEtx3MUAsUDkMTQ12W

umask 077
work=$(mktemp -d "${TMPDIR:-/tmp}/acme-pebble.XXXXXX") || exit 73
pebble_pid=
challtestsrv_pid=
command_pid=

stop_servers() {
  for pid in $pebble_pid $challtestsrv_pid; do
    kill "$pid" 2>/dev/null
    wait "$pid" 2>/dev/null
  done
  pebble_pid=
  challtestsrv_pid=
}

cleanup() {
  trap - EXIT HUP INT TERM
  if [ -n "$command_pid" ]; then
    kill "$command_pid" 2>/dev/null
    wait "$command_pid" 2>/dev/null
  fi
  stop_servers
  rm -rf "$work"
}
trap cleanup EXIT
trap 'cleanup; exit 129' HUP
trap 'cleanup; exit 130' INT
trap 'cleanup; exit 143' TERM

show_logs() {
  for log in pebble challtestsrv; do
    echo "--- $log" >&2
    tail -n 40 "$work/$log.log" >&2
  done
}

# Certificat du serveur Pebble, qui sert aussi de racine.
cat >"$work/openssl.cnf" <<CNF
[req]
distinguished_name = dn
x509_extensions = ext
prompt = no
[dn]
CN = banc pebble
[ext]
subjectAltName = DNS:localhost, IP:127.0.0.1
basicConstraints = critical, CA:TRUE
CNF
if ! openssl req -x509 -newkey rsa:2048 -nodes -days 2 -config "$work/openssl.cnf" \
  -keyout "$work/key.pem" -out "$work/cert.pem" 2>"$work/openssl.log"; then
  cat "$work/openssl.log" >&2
  exit 70
fi

# Vrai si un serveur accepte les connexions sur ce port.
listening() {
  openssl s_client -connect "127.0.0.1:$1" </dev/null 2>/dev/null | grep -q CONNECTED
}

# Attend que le processus $1 écoute sur le port $2, 10 secondes au plus. Échoue
# tout de suite s'il s'est arrêté, par exemple parce que le port est pris.
wait_server() {
  tries=0
  while [ $tries -lt 100 ]; do
    kill -0 "$1" 2>/dev/null || return 1
    if listening "$2"; then
      # Le port répondait peut-être déjà pour un autre programme.
      sleep 0.2
      kill -0 "$1" 2>/dev/null
      return
    fi
    tries=$((tries + 1))
    sleep 0.1
  done
  return 1
}

start_servers() {
  random=$(od -An -N2 -tu2 /dev/urandom | tr -d ' ')
  base=$((20000 + random % 10000))
  acme_port=$base
  management_port=$((base + 1))
  http_port=$((base + 2))
  tls_port=$((base + 3))
  dns_port=$((base + 4))
  challenge_port=$((base + 5))

  cat >"$work/pebble.json" <<JSON
{
  "pebble": {
    "listenAddress": "127.0.0.1:$acme_port",
    "managementListenAddress": "127.0.0.1:$management_port",
    "certificate": "$work/cert.pem",
    "privateKey": "$work/key.pem",
    "httpPort": $http_port,
    "tlsPort": $tls_port,
    "ocspResponderURL": "",
    "retryAfter": { "authz": 1, "order": 1 },
    "externalAccountBindingRequired": $eab_required,
    "externalAccountMACKeys": { "$ACME_PEBBLE_EAB_KID": "$ACME_PEBBLE_EAB_HMAC" }
  }
}
JSON

  http01="127.0.0.1:$http_port"
  [ "${PEBBLE_OWN_HTTP01:-0}" = 1 ] && http01=
  "$challtestsrv" -dnsserver "127.0.0.1:$dns_port" -management "127.0.0.1:$challenge_port" \
    -http01 "$http01" -https01 "" -tlsalpn01 "" -doh "" -defaultIPv4 127.0.0.1 -defaultIPv6 "" \
    >"$work/challtestsrv.log" 2>&1 &
  challtestsrv_pid=$!
  "$pebble" -config "$work/pebble.json" -dnsserver "127.0.0.1:$dns_port" -strict="$strict" \
    >"$work/pebble.log" 2>&1 &
  pebble_pid=$!

  wait_server "$challtestsrv_pid" "$challenge_port" && wait_server "$pebble_pid" "$acme_port"
}

attempts=0
until start_servers; do
  stop_servers
  attempts=$((attempts + 1))
  if [ $attempts -ge 5 ]; then
    echo "pebble.sh : le banc ne démarre pas" >&2
    show_logs
    exit 69
  fi
done

export ACME_PEBBLE_DIRECTORY="https://127.0.0.1:$acme_port/dir"
export ACME_PEBBLE_CA="$work/cert.pem"
export ACME_PEBBLE_MANAGEMENT="https://127.0.0.1:$management_port"
export ACME_PEBBLE_CHALLTESTSRV="http://127.0.0.1:$challenge_port"
export ACME_PEBBLE_DNS="127.0.0.1:$dns_port"
export ACME_PEBBLE_HTTP_PORT="$http_port"
export ACME_PEBBLE_EAB_KID ACME_PEBBLE_EAB_HMAC

# En arrière-plan, pour qu'un signal interrompe `wait` et arrête tout.
"$@" &
command_pid=$!
wait "$command_pid"
status=$?
command_pid=
[ $status -eq 0 ] || show_logs
exit $status
