# Devices - USB/Thunderbolt/Bluetooth devices (current), mounted volumes, disks; USB history comes from unified logs (UnifiedLogs)
# shellcheck shell=bash
_sp_devices() { # system_profiler text -> CSV rows Bus,Name,VendorID,ProductID,Serial,Manufacturer,Location
  awk -v bus="$1" '
    function q(s){ gsub(/"/,"\"\"",s); return "\"" s "\"" }
    function out(){ if (nm != "" && (vid != "" || pid != "" || ser != "" || man != "")) print q(bus) "," q(nm) "," q(vid) "," q(pid) "," q(ser) "," q(man) "," q(loc); nm = ""; vid = ""; pid = ""; ser = ""; man = ""; loc = "" }
    /:[ \t]*$/ { out(); nm = $0; sub(/^[ \t]+/, "", nm); sub(/:[ \t]*$/, "", nm); next }
    /Vendor ID:/ { v = $0; sub(/.*Vendor ID: */, "", v); vid = v }
    /Product ID:/ { v = $0; sub(/.*Product ID: */, "", v); pid = v }
    /Serial Number:/ { v = $0; sub(/.*Serial Number: */, "", v); ser = v }
    /Manufacturer:/ { v = $0; sub(/.*Manufacturer: */, "", v); man = v }
    /Location ID:/ { v = $0; sub(/.*Location ID: */, "", v); loc = v }
    /Address:/ && bus == "Bluetooth" { v = $0; sub(/.*Address: */, "", v); ser = v }
    END { out() }' "$2"
}
collect_Devices() {
  ds_init Devices Bus Name VendorID ProductID Serial Manufacturer Location
  local dt
  for dt in SPUSBDataType SPUSBHostDataType SPThunderboltDataType SPBluetoothDataType; do
    capture "$dt" 120 system_profiler "$dt"
    case "$dt" in SPUSB*) b=USB ;; SPThunderbolt*) b=Thunderbolt ;; *) b=Bluetooth ;; esac
    _sp_devices "$b" "$(raw_path "$dt")" >> "$(ds_file Devices)"
  done
  capture diskutil_list 60 diskutil list
  capture mount 15 mount
  capture df 15 df -h
  ds_init Volumes Device MountPoint FSType Options
  mount 2>/dev/null | awk '{ dev = $1; mp = $3; o = $0; sub(/^[^(]*\(/, "", o); sub(/\)$/, "", o); split(o, a, ", "); fs = a[1]
    printf "\"%s\",\"%s\",\"%s\",\"%s\"\n", dev, mp, fs, o }' >> "$(ds_file Volumes)"
  grep -E '"/Volumes/' "$(ds_file Volumes)" | grep -v '"apfs"' | while IFS= read -r l; do finding Low Devices "$l" "External / removable volume mounted (includes the collection USB stick)"; done
  ds_init Printers Name Detail
  lpstat -v 2>/dev/null | while IFS= read -r l; do ds_row Printers "$(printf '%s' "$l" | awk '{print $3}' | tr -d ':')" "$l"; done
  return 0
}
