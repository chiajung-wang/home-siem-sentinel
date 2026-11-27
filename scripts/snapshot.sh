#!/usr/bin/env bash
# Take, list, and restore OS disk snapshots of the victim VM.
#
# Usage:
#   snapshot.sh take    <name>   Make snap-vm-victim01-<name> from the current OS disk
#   snapshot.sh list             List the snapshots
#   snapshot.sh restore <name>   Make a new disk from snap-vm-victim01-<name> and swap it in
#
# Names used in this project: clean-base, logging-ready, pre-attack
set -euo pipefail
export PYTHONWARNINGS=ignore   # hide the az CLI SyntaxWarning on Python 3.14

RG="rg-siem-lab"
VM="vm-victim01"
PREFIX="snap-${VM}-"

usage() { sed -n '2,10p' "$0" | sed 's/^# \{0,1\}//'; exit 1; }
confirm() { read -r -p "$1 [y/N] " a; [[ "$a" == "y" || "$a" == "Y" ]]; }
power() { az vm show -d -g "$RG" -n "$VM" --query powerState -o tsv; }

deallocate_if_needed() {
  local state; state="$(power)"
  if [[ "$state" != "VM deallocated" ]]; then
    echo "The VM is '$state'. Deallocating it..."
    az vm deallocate -g "$RG" -n "$VM" --output none
  fi
}

CMD="${1:-}"; NAME="${2:-}"
[[ -z "$CMD" ]] && usage

case "$CMD" in
# --------------------------------------------------------------------------
list)
  az snapshot list -g "$RG" \
    --query "[?starts_with(name,'${PREFIX}')].{name:name, created:timeCreated, sizeGB:diskSizeGB, incremental:incremental}" \
    -o table
  ;;

# --------------------------------------------------------------------------
take)
  [[ -z "$NAME" ]] && usage
  SNAP="${PREFIX}${NAME}"
  if az snapshot show -g "$RG" -n "$SNAP" --output none 2>/dev/null; then
    echo "The snapshot $SNAP already exists."
    confirm "Delete it and make a new one?" || { echo "Stopped. Nothing was changed."; exit 0; }
    az snapshot delete -g "$RG" -n "$SNAP"
  fi

  WAS_RUNNING=false; [[ "$(power)" == "VM running" ]] && WAS_RUNNING=true
  echo "A snapshot of a stopped disk is cleaner."
  if confirm "Deallocate the VM before the snapshot?"; then deallocate_if_needed; fi

  OS_DISK_ID="$(az vm show -g "$RG" -n "$VM" --query storageProfile.osDisk.managedDisk.id -o tsv)"
  echo "Making $SNAP..."
  az snapshot create -g "$RG" -n "$SNAP" --source "$OS_DISK_ID" \
    --incremental true --sku Standard_LRS --output none

  if $WAS_RUNNING && [[ "$(power)" != "VM running" ]]; then
    confirm "Start the VM again?" && az vm start -g "$RG" -n "$VM" --output none
  fi
  echo "Done: $SNAP"
  ;;

# --------------------------------------------------------------------------
restore)
  [[ -z "$NAME" ]] && usage
  SNAP="${PREFIX}${NAME}"
  SNAP_ID="$(az snapshot show -g "$RG" -n "$SNAP" --query id -o tsv 2>/dev/null)" \
    || { echo "The snapshot $SNAP does not exist. Run: $0 list"; exit 1; }

  # Read the current OS disk, so that the new disk matches it
  OLD_DISK_ID="$(az vm show -g "$RG" -n "$VM" --query storageProfile.osDisk.managedDisk.id -o tsv)"
  OLD_DISK_NAME="${OLD_DISK_ID##*/}"
  SKU="$(az disk show --ids "$OLD_DISK_ID" --query sku.name -o tsv)"
  HYPERV="$(az disk show --ids "$OLD_DISK_ID" --query hyperVGeneration -o tsv)"
  SECTYPE="$(az vm show -g "$RG" -n "$VM" --query securityProfile.securityType -o tsv)"
  ZONE="$(az vm show -g "$RG" -n "$VM" --query 'zones[0]' -o tsv)"
  NEW_DISK="osdisk-${VM}-${NAME}-$(date +%Y%m%d-%H%M)"

  echo
  echo "Snapshot      : $SNAP"
  echo "Current disk  : $OLD_DISK_NAME ($SKU)"
  echo "New disk      : $NEW_DISK"
  echo "Security type : ${SECTYPE:-Standard}, Hyper-V generation ${HYPERV:-V1}${ZONE:+, zone $ZONE}"
  echo
  echo "WARNING: Everything on the VM after the snapshot time is lost."
  echo "         The logs that are already in Sentinel are not changed."
  confirm "Restore the VM to $SNAP?" || { echo "Stopped. Nothing was changed."; exit 0; }

  deallocate_if_needed

  EXTRA=()
  [[ -n "$HYPERV" ]]  && EXTRA+=(--hyper-v-generation "$HYPERV")
  # Pass the security type only for Trusted Launch or Confidential VMs.
  [[ -n "$SECTYPE" && "$SECTYPE" != "Standard" ]] && EXTRA+=(--security-type "$SECTYPE")
  [[ -n "$ZONE" ]]    && EXTRA+=(--zone "$ZONE")

  echo "1/3 Making the new disk from the snapshot..."
  az disk create -g "$RG" -n "$NEW_DISK" --source "$SNAP_ID" --sku "$SKU" \
    ${EXTRA[@]+"${EXTRA[@]}"} --output none

  echo "2/3 Swapping the OS disk..."
  az vm update -g "$RG" -n "$VM" --os-disk "$NEW_DISK" --output none

  echo "3/3 Starting the VM..."
  az vm start -g "$RG" -n "$VM" --output none

  echo
  echo "Done. The VM now uses $NEW_DISK."
  echo "The old disk $OLD_DISK_NAME still exists and costs money."
  if confirm "Delete the old disk $OLD_DISK_NAME now?"; then
    az disk delete --ids "$OLD_DISK_ID" --yes
    echo "Deleted $OLD_DISK_NAME."
  else
    echo "Kept it. To delete it later: az disk delete --ids $OLD_DISK_ID --yes"
  fi
  ;;

*) usage ;;
esac
