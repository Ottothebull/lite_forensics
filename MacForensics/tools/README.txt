MacForensics - optional tools folder
====================================
Nothing is bundled. The toolkit runs with what ships on macOS (bash 3.2, sqlite3, plutil, codesign, spctl,
log, lsof, system_profiler, sfltool, ...). Put third-party tools here only after your organization's approval, and
record their SHA256 (MacForensics logs the hash of any tool it runs).

Memory capture (--capture-memory)
---------------------------------
* Apple Silicon (M1-M4): full physical RAM acquisition from a live system is NOT possible with public tools.
  The MemoryCapture collector records volatile state instead (vm_stat, swap, top, open files, boot-args)
  and the Processes/Network collectors capture the running state.
* Intel Macs: MacForensics will run, in this order, the first executable it finds:
      tools/osxpmem.app/osxpmem   (Rekall/Velocidex osxpmem; invoked as: osxpmem -o <image>.aff4)
      tools/osxpmem
      tools/memcapture            (your own wrapper; must accept: -o <output file>)
  osxpmem depends on a kernel extension and generally fails on macOS 11+ with SIP enabled; a commercial
  tool with a supported driver may be required. A free-space check (1.1 x RAM) runs first.

Python 3 (optional)
-------------------
Not required. If a real python3 is present (Homebrew, or /usr/bin/python3 with Command Line Tools installed)
it is used for CSV->JSON and plist fallbacks. The /usr/bin/python3 stub is never invoked without the
Command Line Tools, because it would pop up an installer dialog on the suspect Mac.

RTR
---
In CrowdStrike RTR mode the tools folder defaults to /tmp/MacForensics/tools (upload with `put`).
