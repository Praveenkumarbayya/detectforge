#!/usr/bin/env bash
# Deploy DetectForge to Microsoft Sentinel. Run it in Azure Cloud Shell (Bash), from the repo root.
#   bash lab/sentinel/deploy.sh                     deploy, then upload the sanitised test events
#   bash lab/sentinel/deploy.sh upload FILE.json    upload another replay file (see README in this folder)
#   bash lab/sentinel/deploy.sh delete              delete everything this script created
set -euo pipefail
RG=${RG:-detectforge-sentinel}
LOCATION=${LOCATION:-northeurope}
WS=${WS:-detectforge-law}
D=out/sentinel/deploy

upload() {
  local file=$1 endpoint dcr token code n
  [ -f "$file" ] || { echo "No such file: $file" >&2; exit 1; }
  endpoint=$(az deployment group show -g "$RG" -n detectforge-infra --query properties.outputs.endpoint.value -o tsv)
  dcr=$(az deployment group show -g "$RG" -n detectforge-infra --query properties.outputs.immutableId.value -o tsv)
  for n in $(seq 1 20); do
    token=$(az account get-access-token --resource https://monitor.azure.com --query accessToken -o tsv)
    # The token goes in through stdin so it never appears in the process list.
    code=$(printf 'header = "Authorization: Bearer %s"\n' "$token" | curl -sS -K - -o /tmp/detectforge-upload.txt -w '%{http_code}' \
      -X POST "$endpoint/dataCollectionRules/$dcr/streams/Custom-DetectForgeSysmon?api-version=2023-01-01" \
      -H 'Content-Type: application/json' --data-binary "@$file")
    [ "$code" = 204 ] && { echo "Uploaded $file. Data can take several minutes to appear."; return; }
    # A new role assignment takes a while to apply; any other error is real.
    [ "$code" = 403 ] || break
    echo "Waiting for the upload permission to apply (try $n of 20)..."; sleep 30
  done
  echo "Upload failed, HTTP $code:" >&2; cat /tmp/detectforge-upload.txt >&2; exit 1
}

case "${1:-deploy}" in
  deploy)
    [ -f "$D/infra.json" ] || { echo "Run this from the repo root." >&2; exit 1; }
    echo "Subscription: $(az account show --query name -o tsv)"
    for p in OperationalInsights OperationsManagement SecurityInsights Insights; do
      az provider register -n "Microsoft.$p" --wait -o none
    done
    az group create -n "$RG" -l "$LOCATION" -o none
    az deployment group create -g "$RG" -n detectforge-infra -f "$D/infra.json" -p workspaceName="$WS" -o none
    az role assignment create --role "Monitoring Metrics Publisher" \
      --assignee-object-id "$(az ad signed-in-user show --query id -o tsv)" --assignee-principal-type User \
      --scope "$(az deployment group show -g "$RG" -n detectforge-infra --query properties.outputs.dcrId.value -o tsv)" -o none
    # Rules are only accepted once Sentinel can resolve the new SysmonProcessCreate function.
    for n in 1 2 3 4 5 6; do
      az deployment group create -g "$RG" -n detectforge-rules -f "$D/rules.json" -p workspaceName="$WS" -o none && break
      [ "$n" = 6 ] && { echo "Rules were not accepted. The error is above." >&2; exit 1; }
      echo "Sentinel is not ready yet, retrying in a minute..."; sleep 60
    done
    echo "Rules deployed: $(az deployment group show -g "$RG" -n detectforge-rules --query 'length(properties.outputResources)' -o tsv)"
    upload "$D/replay.json"
    ;;
  upload) upload "${2:?Give the replay file to upload}" ;;
  delete) az group delete -n "$RG" ;;   # az asks for confirmation
  *) echo "Usage: deploy.sh [deploy | upload FILE | delete]" >&2; exit 1 ;;
esac
