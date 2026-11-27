#!/usr/bin/env bash
# Collect the logs from the victim VM into the Sentinel workspace.
#  1. Gives the VM a system-assigned managed identity (AMA needs it).
#  2. Installs the Azure Monitor Agent (AMA) on the VM.
#  3. Makes two data collection rules (DCRs):
#       dcr-security-events    Security log            -> SecurityEvent table
#       dcr-sysmon-powershell  Sysmon, PowerShell, Defender -> Event table
#  4. Links both DCRs to the VM.
#  5. Shows the result.
# You can run it again. It sets the same values each time.
set -euo pipefail
export PYTHONWARNINGS=ignore   # hide the az CLI SyntaxWarning on Python 3.14

RG="rg-siem-lab"
WORKSPACE="law-siem-lab"
VM="vm-victim01"
API="2022-06-01"

# XPath queries. Change them here if you want less or more data.
SECURITY_XPATH='"Security!*"'
EVENT_XPATHS='"Microsoft-Windows-Sysmon/Operational!*",
               "Microsoft-Windows-PowerShell/Operational!*[System[(EventID=4103 or EventID=4104)]]",
               "Microsoft-Windows-Windows Defender/Operational!*"'

az_q() { az "$@" 2>&1 | grep -v -e SyntaxWarning -e excludedActions; }

# --- 0. Read the workspace and the VM
echo "Reading the workspace and the VM..."
WS_ID="$(az monitor log-analytics workspace show -g "$RG" -n "$WORKSPACE" --query id -o tsv)"
LOCATION="$(az monitor log-analytics workspace show -g "$RG" -n "$WORKSPACE" --query location -o tsv)"
VM_ID="$(az vm show -g "$RG" -n "$VM" --query id -o tsv)"
POWER="$(az vm show -d -g "$RG" -n "$VM" --query powerState -o tsv)"
SUB_PATH="${WS_ID%%/resourceGroups/*}"

echo "Workspace : $WORKSPACE ($LOCATION)"
echo "VM        : $VM ($POWER)"

if [[ "$POWER" != "VM running" ]]; then
  read -r -p "The VM must run to install the agent. Start it now? [y/N] " OK
  [[ "$OK" == "y" || "$OK" == "Y" ]] || { echo "Stopped. Nothing was changed."; exit 0; }
  az vm start -g "$RG" -n "$VM" --output none
fi

# --- 1. Managed identity
echo "1/5 Turning on the system-assigned managed identity..."
az vm identity assign -g "$RG" -n "$VM" --output none

# --- 2. Azure Monitor Agent
echo "2/5 Installing the Azure Monitor Agent. This takes 2-5 minutes..."
az vm extension set \
  -g "$RG" --vm-name "$VM" \
  --name AzureMonitorWindowsAgent \
  --publisher Microsoft.Azure.Monitor \
  --enable-auto-upgrade true \
  --output none

# --- 3. Data collection rules
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT

cat > "$TMP/dcr-security-events.json" <<EOF
{
  "location": "$LOCATION",
  "kind": "Windows",
  "properties": {
    "description": "Home SIEM lab: Windows Security log to SecurityEvent",
    "dataSources": {
      "windowsEventLogs": [
        { "name": "securityEvents", "streams": ["Microsoft-SecurityEvent"], "xPathQueries": [ $SECURITY_XPATH ] }
      ]
    },
    "destinations": { "logAnalytics": [ { "name": "law", "workspaceResourceId": "$WS_ID" } ] },
    "dataFlows": [ { "streams": ["Microsoft-SecurityEvent"], "destinations": ["law"] } ]
  }
}
EOF

cat > "$TMP/dcr-sysmon-powershell.json" <<EOF
{
  "location": "$LOCATION",
  "kind": "Windows",
  "properties": {
    "description": "Home SIEM lab: Sysmon, PowerShell, and Defender logs to Event",
    "dataSources": {
      "windowsEventLogs": [
        { "name": "sysmonPowerShell", "streams": ["Microsoft-Event"], "xPathQueries": [ $EVENT_XPATHS ] }
      ]
    },
    "destinations": { "logAnalytics": [ { "name": "law", "workspaceResourceId": "$WS_ID" } ] },
    "dataFlows": [ { "streams": ["Microsoft-Event"], "destinations": ["law"] } ]
  }
}
EOF

echo "3/5 Making the data collection rules..."
for DCR in dcr-security-events dcr-sysmon-powershell; do
  DCR_ID="${SUB_PATH}/resourceGroups/${RG}/providers/Microsoft.Insights/dataCollectionRules/${DCR}"
  az rest --method PUT \
    --url "https://management.azure.com${DCR_ID}?api-version=${API}" \
    --body @"$TMP/${DCR}.json" --output none
  echo "    $DCR"
done

# --- 4. Link the rules to the VM
echo "4/5 Linking the rules to the VM..."
for DCR in dcr-security-events dcr-sysmon-powershell; do
  DCR_ID="${SUB_PATH}/resourceGroups/${RG}/providers/Microsoft.Insights/dataCollectionRules/${DCR}"
  az rest --method PUT \
    --url "https://management.azure.com${VM_ID}/providers/Microsoft.Insights/dataCollectionRuleAssociations/${DCR}-assoc?api-version=${API}" \
    --body "{\"properties\":{\"dataCollectionRuleId\":\"${DCR_ID}\"}}" --output none
  echo "    $DCR -> $VM"
done

# --- 5. Show the result
echo "5/5 Result"
echo
echo "Agent:"
az_q vm extension show -g "$RG" --vm-name "$VM" -n AzureMonitorWindowsAgent \
  --query "{name:name, state:provisioningState, version:typeHandlerVersion}" -o table
echo
echo "Rules linked to the VM:"
az_q rest --method GET \
  --url "https://management.azure.com${VM_ID}/providers/Microsoft.Insights/dataCollectionRuleAssociations?api-version=${API}" \
  --query "value[].{association:name, rule:properties.dataCollectionRuleId}" -o table | sed 's#/subscriptions/.*/dataCollectionRules/#.../#'
echo
echo "Done. Data can take 10-20 minutes to arrive the first time."
echo "Then confirm the data with the check queries in the README."
