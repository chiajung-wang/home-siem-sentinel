#!/usr/bin/env bash
# Make the Windows victim VM in Azure.
# The script asks for the admin password. It does not store the password.
set -euo pipefail
export PYTHONWARNINGS=ignore   # hide the az CLI SyntaxWarning on Python 3.14

RG="rg-siem-lab"
LOCATION="eastasia"            # same region as law-siem-lab
VM="vm-victim01"
ADMIN_USER="labadmin"
# VM sizes to try, in order. Azure can run out of capacity for a size in a
# region (error SkuNotAvailable). Then the script tries the next size.
# Both sizes are x64 with 2 vCPU and 8 GB RAM.
SIZES=("Standard_B2ms" "Standard_D2s_v6")
IMAGE="MicrosoftWindowsServer:WindowsServer:2022-datacenter-azure-edition:latest"
SHUTDOWN_LOCAL="2300"          # auto-shutdown time, in your local time (HHMM)

# --- Password (Azure rule: 12-123 characters, 3 of: lower, upper, digit, symbol)
while true; do
  read -r -s -p "Admin password for ${ADMIN_USER}: " PASS1; echo
  read -r -s -p "Type the password again: " PASS2; echo
  if [[ "$PASS1" != "$PASS2" ]]; then echo "The passwords are different. Try again."; continue; fi
  if (( ${#PASS1} < 12 )); then echo "Use 12 characters or more. Try again."; continue; fi
  break
done
unset PASS2

# --- Your public IP address (RDP is allowed only from this address)
DETECTED_IP="$(curl -fsS --max-time 5 https://api.ipify.org || true)"
read -r -p "Your public IP address [${DETECTED_IP:-none found}]: " MY_IP
MY_IP="${MY_IP:-$DETECTED_IP}"
if [[ ! "$MY_IP" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]]; then
  echo "The IP address is not valid: '$MY_IP'"; exit 1
fi

# --- Convert the local shutdown time to UTC (az needs UTC)
OFFSET="$(date +%z)"                                  # for example +0800
SIGN="${OFFSET:0:1}"; OH=$((10#${OFFSET:1:2})); OM=$((10#${OFFSET:3:2}))
LOCAL_MIN=$((10#${SHUTDOWN_LOCAL:0:2} * 60 + 10#${SHUTDOWN_LOCAL:2:2}))
OFF_MIN=$((OH * 60 + OM)); [[ "$SIGN" == "-" ]] && OFF_MIN=$((-OFF_MIN))
UTC_MIN=$(( ((LOCAL_MIN - OFF_MIN) % 1440 + 1440) % 1440 ))
SHUTDOWN_UTC="$(printf "%02d%02d" $((UTC_MIN / 60)) $((UTC_MIN % 60)))"

echo
echo "Resource group : $RG ($LOCATION)"
echo "VM             : $VM, first available of: ${SIZES[*]}"
echo "RDP allowed    : $MY_IP/32 only"
echo "Auto-shutdown  : $SHUTDOWN_LOCAL local = $SHUTDOWN_UTC UTC"
read -r -p "Make this VM? It costs money while it runs. [y/N] " OK
[[ "$OK" == "y" || "$OK" == "Y" ]] || { echo "Stopped. Nothing was made."; exit 0; }

# --- 1. Make the VM (no inbound NSG rules yet)
SIZE=""
for TRY in "${SIZES[@]}"; do
  EXTRA=()
  # v6 sizes support only the NVMe disk controller.
  [[ "$TRY" == *_v6 ]] && EXTRA=(--disk-controller-type NVMe)
  echo "Making the VM with size $TRY. This takes 3-5 minutes..."
  if ERR="$(az vm create \
      --resource-group "$RG" \
      --location "$LOCATION" \
      --name "$VM" \
      --image "$IMAGE" \
      --size "$TRY" \
      --admin-username "$ADMIN_USER" \
      --admin-password "$PASS1" \
      --public-ip-sku Standard \
      --nsg-rule NONE \
      ${EXTRA[@]+"${EXTRA[@]}"} \
      --output none 2>&1)"; then
    SIZE="$TRY"; break
  fi
  if grep -q "SkuNotAvailable" <<<"$ERR"; then
    echo "Size $TRY has no capacity in $LOCATION. Trying the next size."
    continue
  fi
  echo "$ERR" | grep -v -e SyntaxWarning -e excludedActions | grep -E "Code:|Message:|ERROR" || echo "$ERR"
  unset PASS1; exit 1
done
unset PASS1
if [[ -z "$SIZE" ]]; then
  echo "No size in the list is available in $LOCATION. Add a size to SIZES, or try later."
  exit 1
fi

# --- 2. Allow RDP only from your IP address
az network nsg rule create \
  --resource-group "$RG" \
  --nsg-name "${VM}NSG" \
  --name allow-rdp-my-ip \
  --priority 100 \
  --source-address-prefixes "${MY_IP}/32" \
  --destination-port-ranges 3389 \
  --access Allow --protocol Tcp \
  --output none

# --- 3. Auto-shutdown every night
az vm auto-shutdown --resource-group "$RG" --name "$VM" --time "$SHUTDOWN_UTC" --output none

# --- Result
PUBLIC_IP="$(az vm show -d -g "$RG" -n "$VM" --query publicIps -o tsv)"
echo
echo "Done."
echo "VM size  : $SIZE"
echo "RDP to   : $PUBLIC_IP"
echo "User name: $ADMIN_USER"
echo
echo "Next: connect with Windows App (Microsoft Remote Desktop), install all"
echo "Windows updates, then make the 'clean-base' snapshot of the OS disk."
