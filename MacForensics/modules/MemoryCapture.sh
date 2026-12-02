# MemoryCapture - volatile memory state; optional full RAM capture with a user-supplied tool (Intel only)
# shellcheck shell=bash
collect_MemoryCapture() {
  local arch memb swp hib
  arch=$(uname -m); memb=$(sysctl -n hw.memsize 2>/dev/null)
  ds_init Volatile Item Value
  ds_row Volatile Architecture "$arch"
  ds_row Volatile PhysicalMemoryBytes "$memb"
  swp=$(sysctl -n vm.swapusage 2>/dev/null); ds_row Volatile SwapUsage "$swp"
  ds_row Volatile VMCompressor "$(sysctl -n vm.compressor_mode 2>/dev/null)"
  hib=$(pmset -g 2>/dev/null | awk '/hibernatemode/{print $2}'); ds_row Volatile HibernateMode "$hib"
  ds_row Volatile BootArgs "$(nvram boot-args 2>/dev/null | cut -f2-)"
  ds_row Volatile KernBootArgs "$(sysctl -n kern.bootargs 2>/dev/null)"
  ds_row Volatile CapturedAtUTC "$(date -u '+%Y-%m-%d %H:%M:%S')"
  capture vm_stat 30 vm_stat
  capture top_by_memory 60 top -l 1 -o mem -n 60
  capture pmset 20 pmset -g
  if [ "$QUICK" != 1 ]; then capture lsof_all_open_files 300 lsof -nP; fi
  local ba; ba="$(nvram boot-args 2>/dev/null) $(sysctl -n kern.bootargs 2>/dev/null)"
  case "$ba" in *amfi_get_out_of_my_way*|*cs_enforcement_disable*|*amfi=0x*|*amfi_allow_any_signature*) finding High MemoryCapture "boot-args: $ba" "Boot arguments weaken code-signing / AMFI enforcement" ;; esac
  case "$ba" in *debug=*|*keepsyms*|*-v*) finding Low MemoryCapture "boot-args: $ba" "Non-default debug boot arguments" ;; esac

  ds_init SwapFiles Path SizeBytes Modified_UTC
  local f s
  for f in /private/var/vm/* ; do [ -e "$f" ] || continue; s=$(file_stat "$f")
    ds_row SwapFiles "$f" "$(echo "$s" | cut -d'|' -f4)" "$(epoch_to_utc "${s%%|*}")"; done

  ds_init Acquisition Tool Path ToolSHA256 Status Image ImageSHA256 Note
  if [ "$OPT_CAPMEM" != 1 ]; then
    ds_row Acquisition "-" "-" "" "NotRequested" "" "" "Use --capture-memory with a tool in tools/ (Intel only)"; return 0
  fi
  if [ "$arch" = arm64 ]; then
    ds_row Acquisition "-" "-" "" "NotPossible" "" "" "Apple Silicon: no supported method for full physical RAM acquisition on a live system (kernel memory is protected; no third-party kexts can map physical memory). Volatile data above + process/network collectors are the substitute."
    log_msg WARN "Full RAM capture is not possible on Apple Silicon - volatile snapshot only"; return 0
  fi
  local tool=""
  for f in "$TOOLS_DIR/osxpmem.app/osxpmem" "$TOOLS_DIR/osxpmem" "$TOOLS_DIR/memcapture"; do [ -x "$f" ] && { tool="$f"; break; }; done
  if [ -z "$tool" ]; then
    ds_row Acquisition "-" "$TOOLS_DIR" "" "NoTool" "" "" "No osxpmem / memcapture executable found in tools/. Nothing bundled."
    log_msg WARN "--capture-memory: no tool in $TOOLS_DIR"; return 0
  fi
  [ "$IS_ROOT" = 1 ] || { ds_row Acquisition "$(basename "$tool")" "$tool" "" "NeedsRoot" "" "" "Run with sudo"; return 0; }
  local free need img th rc
  free=$(df -k "$CASE" | awk 'NR==2{print $4*1024}')
  need=$(awk -v m="$memb" 'BEGIN{printf "%.0f", m*1.1}')
  th=$(sha256_file "$tool")
  if [ -n "$free" ] && [ -n "$memb" ] && [ "$(awk -v a="$free" -v b="$need" 'BEGIN{print (a<b)?1:0}')" = 1 ]; then
    ds_row Acquisition "$(basename "$tool")" "$tool" "$th" "SkippedNoSpace" "" "" "Free $free bytes < 1.1 x RAM ($need)"; return 0
  fi
  mkdir -p "$CASE/memory"; img="$CASE/memory/${HOSTNAME_S}_mem.aff4"
  log_msg INFO "Memory capture with $tool (sha256 $th) -> $img"
  with_timeout 10800 "$tool" -o "$img" > "$CASE/memory/acquisition_console.txt" 2>&1; rc=$?
  if [ $rc -eq 0 ] && [ -s "$img" ]; then ds_row Acquisition "$(basename "$tool")" "$tool" "$th" "OK" "$img" "$(sha256_file "$img")" ""
  else ds_row Acquisition "$(basename "$tool")" "$tool" "$th" "Failed rc=$rc" "$img" "" "osxpmem relies on a kext and generally fails on macOS 11+ with SIP; see memory/acquisition_console.txt"; fi
}
