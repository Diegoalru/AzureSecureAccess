#!/usr/bin/env bash
# Checks a running API, local or in Azure. Usage: ./check.sh http://localhost:5080
set -euo pipefail
url="${1%/}"
id="test-$RANDOM$RANDOM"
patient="{\"name\":\"Ana\",\"nationalId\":\"$id\",\"diagnosis\":\"Migraine\"}"

# expect <what> <status> <text in the answer> <curl arguments...>
expect() {
  local what=$1 status=$2 text=$3 answer
  shift 3
  answer=$(curl -sS --max-time 60 -H 'Content-Type: application/json' -w '\n%{http_code}' "$@")
  if [[ "${answer##*$'\n'}" != "$status" || "$answer" != *"$text"* ]]; then
    printf 'FAILED %s. Expected %s with "%s", got:\n%s\n' "$what" "$status" "$text" "$answer" >&2
    exit 1
  fi
  echo "ok  $what"
  last=$answer
}

expect "is healthy" 200 "Healthy" "$url/health"
expect "creates a patient" 201 '"diagnosis":"Migraine"' "$url/patients" -d "$patient"
number=$(sed -nE 's/.*"id":([0-9]+).*/\1/p' <<< "$last")
expect "reads it back decrypted" 200 '"diagnosis":"Migraine"' "$url/patients/$number"
expect "finds it by its encrypted national id" 200 "\"id\":$number" "$url/patients/search" -d "{\"nationalId\":\"$id\"}"
expect "rejects a repeated national id" 409 "already exists" "$url/patients" -d "$patient"
expect "rejects missing data" 400 "Diagnosis" "$url/patients" -d '{"name":"Ana","nationalId":"1","diagnosis":""}'
expect "rejects broken JSON" 400 "" "$url/patients" -d '{bad'
expect "answers 404 for an unknown patient" 404 "" "$url/patients/search" -d '{"nationalId":"nobody"}'
