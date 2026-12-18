---
name: firmware-iot
description: "Invoke this skill when a task has authorized firmware or an IoT/embedded device image to analyze: obtaining the image from the vendor or from your own device, extracting the filesystem (binwalk, unblob, UBI, JFFS2), triaging credentials and services, static analysis of the binaries, safe qemu emulation, and testing the device's web interface. Hardware steps (UART, JTAG, flashing) stay with the device owner."
---

# Firmware and IoT Device Analysis

Firmware is a bundled OS image: a bootloader, a kernel, and one or more root filesystems. The work is mostly the same as a normal host review, done on the extracted rootfs. This skill documents the safe, authorized path from an image to findings. The standing finding quality gates apply throughout, and every finding needs evidence (file path plus line, or a replayable request).

## Boundaries

- Analyze only firmware you are authorized to: vendor images for your target, your own device, a lab/CTF image, or an engagement-scoped build.
- No destructive flashing. Do not write to flash, `mtd`, `ubi`, or the bootloader of any device, and never attempt to brick, unlock, or factory-reset a device you do not own. Reading a dump from your own device is fine; writing back is not part of this skill.
- Hardware steps (opening the case, soldering, UART/JTAG headers, power sequencing) are owned by the user. You may describe them and read their output; you never operate on the physical device.
- Emulation is offline by default. No outbound network except a bridge to your own lab. Do not let an emulated image phone home to the vendor, and do not register a device to a real cloud account.
- Never paste extracted credentials, private keys, or user data into notes or chat. Reference the file and exchange evidence instead.
- Keep the original image read-only. Extract into a fresh directory and hash the input first.

## When to use

- A task hands you a `.bin`, `.img`, `.trx`, `.chk`, `.tar.gz`, squashfs/ubifs blob, or an OTA package.
- The target is a router, camera, NAS, smart-home hub, printer, or similar embedded device with a web UI.
- You need to know what runs on the device (services, credentials, update mechanism) before testing its network interface.
- You own the device and want its dump analyzed.

## Phase checklists

### Phase 1: acquire

- [ ] Record the source and authorization: vendor download URL, device you own, or engagement scope.
- [ ] Hash the image: `sha256sum firmware.bin`. Keep the original untouched.
- [ ] Vendor path: download the official firmware for the exact model and version. Note the version string in the filename and in the image.
- [ ] Own-device path: dump the flash (SPI NOR/NAND) with `flashrom -p <programmer> -r dump.bin`, or read the console over UART and pull the rootfs. Both are user-run hardware steps.
- [ ] Identify the container: `file firmware.bin`, then `binwalk firmware.bin` to list signatures.

### Phase 2: extract

- [ ] `binwalk -e firmware.bin` for the common case. Use `--run-as=root` only inside a disposable container when extractors need it.
- [ ] `unblob firmware.bin -d out/` when binwalk misses something. It handles many more formats and reports what it found.
- [ ] Nested images: recurse on each extracted member until you reach a filesystem.
- [ ] UBI/UBIFS: `ubireader_extract_images -o out fw.ubi` then `ubireader_extract_files <ubi image>`.
- [ ] JFFS2: `jefferson -d out fs.jffs2`.
- [ ] SquashFS: `unsquashfs -d out-rootfs image.squashfs`. CPIO/initramfs: `cpio -idmv < initramfs.cpio` inside a fresh dir.
- [ ] If extraction only yields an encrypted or signed blob, stop and report it. Do not seek a vendor key or a leaked bypass.
- [ ] Confirm a rootfs: look for `/etc`, `/bin`, `/sbin`, `/usr`, `/www`, `/web`.

### Phase 3: filesystem triage

- [ ] Identify the base system: `/etc/os-release`, `/etc/issue`, busybox version, kernel version in `/lib/modules` or `uname` strings.
- [ ] Accounts: read `/etc/passwd` and `/etc/shadow`. Flag weak or default hashes and empty passwords, then crack offline with `john`/`hashcat` in your container.
- [ ] Hardcoded secrets: `grep -rE 'api[_-]?key|secret|password|token|BEGIN (RSA|PRIVATE)' rootfs/etc rootfs/www rootfs/usr` and review `*.conf`, `*.ini`, `*.cgi`. Never print the raw value.
- [ ] SSH and TLS keys: `/etc/ssh/`, `/etc/dropbear/`, private keys under `/etc/ssl/private/`.
- [ ] Startup: `/etc/init.d/`, `/etc/rc.local`, `/etc/inittab`, systemd units, `/etc/crontab`. List every service that starts at boot.
- [ ] Network services: `upnpd`, `httpd`/`lighttpd`/`boa`/`uhttpd`, `telnetd`, `dropbear`, `ftpd`, `ntpd`, `mqtt`, vendor daemons. Find their configs and default ports.
- [ ] Backdoors: hardcoded telnet shell on a fixed port, `authorized_keys` with a vendor key, a debug account, a `shell` CGI.
- [ ] Update mechanism: `/etc/opkg*`, an update client binary, signed-manifest checks. Note whether the update is signed and whether the signature is actually verified.
- [ ] Web root: `/www`, `/web`, `/htdocs`, CGI and `.lua`/`.php` handlers above root.

### Phase 4: static binary analysis

- [ ] Inventory interesting binaries: `find rootfs -type f -perm -u+x | xargs file | grep ELF` and prioritize the daemons and CGI handlers.
- [ ] Architecture: `file bin`, `readelf -h bin`. Note MIPS/ARM/x86 and 32/64-bit; this picks the qemu target in Phase 5.
- [ ] Mitigations: `readelf -lW bin | grep GNU_STACK` (NX), `readelf -dW bin | grep -E 'BIND_NOW|FLAGS'` (RELRO, BIND_NOW), `readelf -sW bin | grep __stack_chk_fail` (stack canary), presence of `__libc_start_main` (PIE is per-`readelf -h` `Type: DYN`). Report a missing mitigation only alongside an exploitable bug.
- [ ] Strings: `strings -a -n 6 bin` for commands, paths, credentials, and `system()` arguments. Cross-check with `grep` on the rootfs scripts.
- [ ] Dangerous sinks: `system`, `popen`, `execve`, `sprintf`, `strcpy` in the binaries that take network input. `readelf -sW bin | grep -E 'system|popen|strcpy|sprintf'`.
- [ ] Decompile when Ghidra is present (`analyzeHeadless` or the GUI). Otherwise use `objdump -d` and `radare2`/`rizin` if installed. Keep the finding tied to a function address.
- [ ] NVRAM and config writing: how the device stores settings (`nvram`, `/tmp/`, a config partition). It is where command injection usually lands.

### Phase 5: emulate (only when useful)

- [ ] Single binary, user mode: `qemu-mipsel -L rootfs ./bin/httpd` (or `qemu-arm`, `qemu-aarch64`). Copy the matching libc/lib dirs from the rootfs. Use `-strace` to watch syscalls.
- [ ] Run it as an unprivileged user with a `chroot` into the extracted rootfs, in a disposable Docker container.
- [ ] Full system: firmadyne or FAT (`fat.py`) only when present. They need a network namespace and a kernel. Point their interface at a host-only bridge you control; no internet.
- [ ] Bind emulated services to localhost or your lab bridge: `qemu-mipsel -L rootfs ./bin/httpd` after setting its config to `127.0.0.1`.
- [ ] Verify emulation is real: `ss -ltnp` shows the port, the login page answers with `curl -s http://127.0.0.1:8080/`.
- [ ] Know the limits. Many daemons need NVRAM, `/dev/mtd`, or a hardware watchdog. If it crashes, patch the minimum or fall back to static analysis, and say so.

### Phase 6: test the web interface

- [ ] Enumerate the web root: pages, CGI endpoints, auth paths, hidden admin routes (`grep -r 'cgi-bin' rootfs/www`).
- [ ] Map each endpoint to its handler binary or script.
- [ ] Test authentication: default credentials from the vendor doc, login bypass, session cookie flags.
- [ ] Command injection: endpoints that pass a parameter to `system()` or a shell script. Test only on an emulated instance or a device you own.
- [ ] Path traversal, file upload, and firmware update endpoints (unsigned update is a finding).
- [ ] Use the `web` skill for the generic web checks once the service is reachable.

### Phase 7: hardware notes (user-owned steps)

Read and record, do not operate:

- [ ] UART: the user finds the header/test points, identifies the baud, and connects. You get the boot log and a shell.
- [ ] JTAG/SWD: the user attaches and dumps; you analyze the dump.
- [ ] Flash read: the user runs the programmer and hands you the dump.

## Tools

| Tool | Use | Fallback if absent |
|---|---|---|
| `file`, `readelf`, `objdump`, `strings` | identify and inspect binaries | `python3` with `pyelftools` or plain `grep -a` |
| `binwalk` | signature scan and extract | `unblob`, or `python3` manual carve by magic |
| `unblob` | robust extraction | `binwalk -e` |
| `ubireader_extract_files` | UBI/UBIFS | `ubireader`-less: report the UBI and stop |
| `jefferson` | JFFS2 | `mount -t jffs2` on a loop device if permitted |
| `unsquashfs`, `cpio`, `tar` | common rootfs formats | `python3` with `squashfs-tools` bindings if installed |
| `qemu-<arch>` / `qemu-<arch>-static` | user-mode emulation | static analysis only |
| firmadyne / FAT | full-system emulation | user-mode qemu for one binary |
| `ghidra` / `rizin` / `radare2` | decompile | `objdump -d`, `strings` |
| `john` / `hashcat` | offline hash cracking | `python3` dictionary check against `passwd`/`shadow` |
| `flashrom` | flash dump | not a container tool; user owns the hardware |

Only run tools that exist in the container. Standalone tools (binwalk, qemu, Kali packages) are installed at runtime and may be absent; when one is, say so and use the fallback.

## Environment notes

- Workers run as uid 10001. Extraction to a temp directory is fine; do not touch system paths.
- `python3` is always present, so a quick parser or a magic-based carve is always possible.
- Keep every artifact (dump, extracted rootfs, emulated logs) in the work dir and reference them by relative path.
- Clean up emulated processes and any loop mounts you created before finishing.

## Completion self-check

- [ ] The image was hashed and the original was never modified.
- [ ] The rootfs is extracted and the base system identified.
- [ ] Accounts, secrets, boot services, and the update mechanism were reviewed.
- [ ] Each finding names a file (and line or binary address) and the evidence.
- [ ] Any emulation was offline and its limits were stated.
- [ ] No secret value, key, or user data appears in notes or chat.
- [ ] Hardware steps were left to the user and nothing was written to the device.
