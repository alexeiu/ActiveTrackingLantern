# ActiveTrackingLantern

**Sony ZV-E1 Standalone AF Extraction & Direct DJI Gimbal Tracking**

Independent reverse-engineering findings and freestanding ARM64 proof-of-concept code enabling a **Sony ZV-E1 (Firmware 2.02)** to extract live standalone Touch/Face/Eye autofocus coordinates directly from camera memory and steer a **DJI RS-series gimbal (RS 3 Mini / RS 4)** over its built-in Bluetooth subsystem — **with no smartphone, no ESP32, no Wi-Fi, and no USB cable during operation**.

<p>
  <a href="https://github.com/alexeiu/ActiveTrackingLantern/archive/refs/heads/main.zip"><img src="https://img.shields.io/badge/Download_Code-ZIP-2ea44f?style=for-the-badge&logo=github" alt="Download ActiveTrackingLantern ZIP"></a>
  <a href="https://ziglang.org/download/"><img src="https://img.shields.io/badge/Prereq_1-Zig_Compiler-f7a41d?style=for-the-badge&logo=zig&logoColor=white" alt="Download Zig Compiler"></a>
  <a href="https://github.com/ArcaneLantern/zve1-open-gate-test"><img src="https://img.shields.io/badge/Prereq_2-Open_Gate_Kit-0969da?style=for-the-badge&logo=github" alt="Get Open Gate Test Kit"></a>
</p>

*One-click ZIP download: extract the folder and double-click `ActiveTrackInstaller.cmd` on Windows (or run `./tools/installer.sh` on Linux/macOS). Plain link: [Download main.zip](https://github.com/alexeiu/ActiveTrackingLantern/archive/refs/heads/main.zip).*

> [!WARNING]
> **Research & Educational Use Only — Hardware Risk**
> All memory offsets, UIPC commands, and RAM patches in this repository were verified exclusively on a **Sony ZV-E1 running Firmware 2.02**. Offsets will differ on other camera models or firmware versions. While the payload operates purely in RAM (no flash/firmware writes), incorrect memory or IPC calls can crash or reboot the camera, and active gimbal motor commands can move attached hardware unexpectedly. Use strictly at your own risk.

---

## Quickstart (Start Here — No Terminal Needed)

1. **Download the 3 things above** using the buttons at the top:
   - Install **Zig 0.13+** (from `Prereq 1`).
   - Download & extract **[`zve1-open-gate-test`](https://github.com/ArcaneLantern/zve1-open-gate-test)** (`Prereq 2`) and run its one-time setup for your OS (`.venv` + USB/Zadig driver).
   - Click **`Download Code | ZIP`** and **extract** the `ActiveTrackingLantern-main` folder somewhere easy (like `Downloads` or `Documents`).
2. **Open the `ActiveTrackingLantern-main` folder** and launch the installer window:
   - **Windows:** double-click **`ActiveTrackInstaller.cmd`**
   - **Linux / macOS:** run **`./tools/installer.sh`** (or `python3 tools/installer_window.py`)
3. **In the installer window:**
   - The app automatically looks for **Zig** and your **`zve1-open-gate-test`** folder (if not found, open **`▸ Advanced / Settings`** and select them once).
   - Turn on your DJI gimbal (already paired once to the ZV-E1 via Bluetooth) and click **`Scan Gimbal (BLE)`** — or paste its BLE MAC address (`aa:bb:cc:dd:ee:ff`).
   - Connect your **ZV-E1 (FW 2.02)** to your computer via USB and turn it on.
   - Click **`Build & Install on Camera`**. Your settings are saved locally in `~/.active_tracking_lantern.json`.
4. **Unplug USB and shoot:**
   - Three native menus appear on the camera (**Setup → Display Option**): **`Active Track Target`**, **`Active Track Speed`**, and **`Active Track On/Off`**.
   - *(Optional)* Assign **`Active Track On/Off`** to any camera custom key (e.g. `C1`/`C2`) for instant one-click toggling — or map your **DJI RS 4 M-button** to **`C1`** on the gimbal to toggle Active Tracking wirelessly while keeping the RS 4 **Record** button live during tracking.

<details>
<summary><b>Alternative: Manual 4-Step CLI Setup</b></summary>

### 1. Prerequisites
- Install **[Zig 0.13+](https://ziglang.org/download/)** (`zig` on `PATH`, or set the `ZIG` environment variable).
- Download Arcane Lantern's **[`zve1-open-gate-test`](https://github.com/ArcaneLantern/zve1-open-gate-test)** kit separately and complete its one-time USB / Zadig setup for your OS.
  *(This repository does not redistribute any kit or Sony files; `tools/deploy_with_kit.py` is an optional wrapper that imports your local kit via `KIT_DIR`.)*

### 2. Pair Gimbal & Find Its BLE MAC
- Pair your **DJI RS 3 Mini / RS 4** once with the Sony ZV-E1 using the camera's normal Bluetooth menu.
- Look up the MAC via *nRF Connect* on **Android** (iOS hides raw BLE MAC addresses), Windows Device Manager, or the installer's **`Scan Gimbal (BLE)`** button. Format: `aa:bb:cc:dd:ee:ff`.

### 3. Build (1 Command)
Replace `aa:bb:cc:dd:ee:ff` with your gimbal's BLE MAC address:

**Windows (PowerShell):**
```powershell
.\payload\build.ps1 -Stage 4 -GimbalMac "aa:bb:cc:dd:ee:ff" -C2Toggle -ActiveTrackMenu -RunSeconds 1800
```

**Linux / macOS:**
```bash
STAGE=4 GIMBAL_MAC=aa:bb:cc:dd:ee:ff C2_TOGGLE=1 ACTIVE_TRACK_MENU=1 RUN_SECONDS=1800 ./payload/build.sh
```

This compiles `payload/takeover_probe.so` (`< 65,520` bytes, freestanding ARM64, RAM-only).

### 4. Deploy & Use (1 Command)
Put the camera in service mode using the kit's instructions, then deploy:

**Windows (PowerShell):**
```powershell
$env:KIT_DIR = "C:\path\to\zve1-open-gate-test\windows"
.\tools\deploy.ps1 send
```

**Linux / macOS:**
```bash
export KIT_DIR="$HOME/re/zve1-open-gate-test/macos"
./tools/deploy.sh send
```

*(Optional)* To read diagnostic logs after sending, replug USB and run `.\tools\deploy.ps1 poll` (or `./tools/deploy.sh poll`). Use `dry` first to verify payload size and SHA-256 without touching USB, `clear` to remove the RAM log file, or `remove` to clean up a leftover matching `libJit.so`.

</details>

---

## Verified Hardware Milestones (ZV-E1 FW 2.02)

| Area | Status | Summary | Reference |
|---|---|---|---|
| **Standalone Live AF & Touch-Tracking Coordinates** | Verified on hardware | Direct `/dev/mem` read of `AppBoard` (`0x410008500`): Touch-Tracking (`+0x114b8`), Face/Eye (`+0x113e8`), and Horizon/Orientation (`+0x115dc`), activated standalone via `/dev/uipc` (`CP_Distributor` `cmd 0x0f` / `0x19`) at 20 Hz. | [docs/af-tracking-coordinates.md](docs/af-tracking-coordinates.md) |
| **Broadcom BSA Bluetooth Takeover & Clean Teardown** | Verified on hardware | Raw ARM64 syscall client for `/tmp_bt/bt-daemon-socket` (no `dlopen(libbsa.so)`), temporary ownership takeover at `bsa_server @ 0x5455b0`, and a 3-step clean teardown so the gimbal stays paired and the camera powers off normally (IBIS park, no battery pull). | [docs/bluetooth-bsa-uipc.md](docs/bluetooth-bsa-uipc.md) |
| **Direct BLE GATT → DJI DUML Gimbal Control** | Verified on hardware | 50 Hz closed-loop proportional controller (`include/track_ctrl.h`) sending DUML velocity frames (`0x04/0x0C`) to GATT `0xFFF5` on DJI RS 3 Mini & RS 4, with auto landscape/portrait axis mapping, 300 ms safety watchdog, idle silence (preserves physical joystick), and ESTOP. | [docs/dji-duml-gimbal.md](docs/dji-duml-gimbal.md) |
| **Native Sony Camera Menus & 1-Click Custom Key** | Verified on hardware | Three native English menus injected purely in RAM (`Active Track Target`, `Active Track Speed`, `Active Track On/Off` via a 2,232-byte PIC ARM64 callback block) plus a post-translation custom-key hook (`0x1f7c71c`) for instant `< 0.5 s` toggle without popups; survives warm sleep. | [docs/native-menu-and-c2-hook.md](docs/native-menu-and-c2-hook.md) |

---

## System Architecture

```mermaid
flowchart TB
    subgraph ZVE1["Sony ZV-E1 (Firmware 2.02, aarch64 Linux)"]
        UIPC_CP["/dev/uipc -> CP_Distributor<br/>cmd 0x0f + 0x19 @ 20 Hz"]
        APPBOARD["/dev/mem AppBoard (0x410008500)<br/>Touch +0x114b8, Face/Eye +0x113e8, Orient +0x115dc"]
        MENU["RAM-only appFw.so Hooks<br/>Native Menus + 1-Click Custom Key"]
        PAYLOAD["takeover_probe.so (-nostdlib ARM64)<br/>track_ctrl.h @ 50 Hz + duml.h"]
        BSA["bsa_server (/tmp_bt/bt-daemon-socket)<br/>Owner @ 0x5455b0 (save & restore)"]

        UIPC_CP --> APPBOARD
        APPBOARD --> PAYLOAD
        MENU --> PAYLOAD
        PAYLOAD <--> BSA
    end

    GIMBAL["DJI RS 3 Mini / RS 4<br/>BLE GATT 0xFFF0 (Notify 0xFFF4, Write 0xFFF5)"]
    BSA <-->|"BLE GATT (DUML 0x04/0x0C)"| GIMBAL
```

---

## Repository Layout

```text
.
├── docs/
│   ├── af-tracking-coordinates.md   # AppBoard /dev/mem layouts, CP_Distributor UIPC & Dataflow structs
│   ├── bluetooth-bsa-uipc.md        # bsa_server UIPC wire format, ownership @ 0x5455b0 & clean teardown
│   ├── dji-duml-gimbal.md           # DJI BLE GATT, DUML protocol, axis mapping & safety controller
│   └── native-menu-and-c2-hook.md   # RAM-only native Sony menu entries & 1-click custom key hook
├── include/
│   ├── bt_wire.h                    # Broadcom BSA UIPC wire encoder/decoder
│   ├── duml.h                       # DJI DUML frame builder (CRC-8 / CRC-16)
│   ├── track_ctrl.h                 # 50 Hz P-controller, orientation mapper, watchdog & ESTOP
│   └── zve1_bsa_types.h             # Verified DWARF struct definitions for host layout checks
├── payload/
│   ├── takeover_probe.c             # Main freestanding ARM64 payload (STAGE 0..4)
│   ├── active_track_menu_block.c    # Zero-relocation PIC ARM64 callback block for native menus
│   ├── active_track_menu_blob.h     # Generated byte array from active_track_menu_block.c
│   ├── af_inspect.c                 # Read-only AF / memory diagnostic probe
│   ├── build.sh                     # Linux / macOS cross-build script (Zig)
│   └── build.ps1                    # Windows PowerShell cross-build script (Zig)
├── tools/
│   ├── installer_window.py          # Native desktop installer GUI (tkinter, stdlib only)
│   ├── installer.sh                 # Linux / macOS launcher for installer_window.py
│   ├── deploy_with_kit.py           # Optional wrapper importing external zve1-open-gate-test via KIT_DIR
│   ├── deploy.ps1                   # Windows PowerShell launcher for deploy_with_kit.py
│   ├── deploy.sh                    # Linux / macOS launcher for deploy_with_kit.py
│   ├── build_active_track_menu.py   # Compiles active_track_menu_block.c -> active_track_menu_blob.h
│   ├── extract_bsa_msgids.py        # Pure-Python ELF64 extractor for BSA UIPC message IDs
│   └── duml.py                      # Python DUML reference implementation & self-test
├── ActiveTrackInstaller.cmd         # Windows double-click launcher for the desktop installer
├── tests/
│   └── test_wire_duml_track.c       # Host-side unit tests (no camera required)
├── LICENSE                          # GNU GPL v3.0
├── NOTICE                           # Copyright & prior work acknowledgments
└── CITATION.cff                     # Citation metadata for GitHub
```

---

<details>
<summary><b>Advanced / Developer Debug Stages & Host Tests</b></summary>

### Host Unit Tests (No Camera Required)

Verifies BSA UIPC struct sizes and byte offsets against `zve1_bsa_types.h`, DUML framing/CRCs, auto-orientation mapping, target filtering, speed presets, watchdog timeout, idle silence, and ESTOP:

```bash
# Using GCC or Clang
gcc -Wall -Wextra -Werror tests/test_wire_duml_track.c -o test_wire_duml_track
./test_wire_duml_track

# Or using Zig
zig cc -Wall -Wextra -Werror tests/test_wire_duml_track.c -o test_wire_duml_track
./test_wire_duml_track

# Python DUML reference self-test
python3 tools/duml.py
```

### Debug Stages (`STAGE=0..4`)

Payloads are compiled with `-nostdlib -ffreestanding -fno-builtin` so they make raw Linux `aarch64` syscalls and never link against `libc` or `libbsa.so` (staying under the 65,520-byte `SET_FILE2` size limit).

- **`STAGE=0`**: Read-only BSA socket & `/usr/lib/libbsa.so` msgid inspection (zero writes, zero radio).
- **`STAGE=1`** *(default)*: Read-only check of `bsa_server @ 0x5455b0` (zero writes, zero radio).
- **`STAGE=2`**: Temporary owner reset + `BLE_ENABLE` + `REGISTER` + clean restore (no gimbal connection).
- **`STAGE=3`**: BLE connect + GATT service discovery (`0xFFF0`) + optional read-only battery ping (`SEND_PING=1`, no motor commands).
- **`STAGE=4`**: Full 50 Hz standalone tracking loop with watchdog, deadzone, speed clamp, and ESTOP.

```bash
# Regenerate the native menu blob if you edited payload/active_track_menu_block.c
python3 tools/build_active_track_menu.py

# Stage 1: safe read-only BSA owner inspection (default, no writes, no radio)
./payload/build.sh

# Stage 3: BLE connect + read-only battery ping (no motor commands)
STAGE=3 GIMBAL_MAC=aa:bb:cc:dd:ee:ff SEND_PING=1 ./payload/build.sh

# Read-only AF / memory diagnostic probe
./payload/build.sh af_inspect
```

</details>

---

## Hard Safety Rules (Learned on Hardware)

1. **Never send `CP_Distributor` `cmd 0x11`** — causes an immediate camera reboot.
2. **Never bulk-scan `/proc/<im_pid>/mem`** — triggers a camera reboot; only perform targeted small `pread64` reads on known `.bss` addresses (`appFw_base + 0x5f33a08`, 504 bytes) and read `AppBoard` via `mmap(/dev/mem, ...)`.
3. **Always restore `bsa_server` ownership (`0x5455b0`) *before* closing the UIPC socket** — otherwise `bsa_sv_ble_client_disconnected` disables Sony's GATT stack and prevents clean camera shutdown.
4. **Never write to camera flash** — all hooks and menus are strictly RAM-only.

---

## Prior Work & Acknowledgments

This project stands on the shoulders of open Sony camera reverse-engineering work:

- **[ma1co/Sony-PMCA-RE](https://github.com/ma1co/Sony-PMCA-RE)** — Foundational Sony camera firmware, updater, and service-mode research.
- **[Arcane Lantern](https://github.com/ArcaneLantern/zve1-open-gate-test)** — Sony Alpha / ZV-E1 service-mode (`054C:0336`, `SET_FILE2`) open-gate research and test harness ecosystem that enabled clean, flash-free RAM experiments on modern BIONZ XR bodies.
- **[Zig](https://ziglang.org/)** — Effortless freestanding `aarch64-linux-gnu.2.25` cross-compilation.

All AF/tracking memory maps, `CP_Distributor` standalone activation sequences, Broadcom BSA UIPC protocol/teardown fixes, DJI DUML bridge, and RAM-only native Sony menu hooks documented here are independent findings by **[alexeiu](https://github.com/alexeiu)**.

---

## License & Citation

- Licensed under the **GNU General Public License v3.0** — see [LICENSE](LICENSE) and [NOTICE](NOTICE).
- If you build upon these findings, please credit this repository (you can use GitHub's **"Cite this repository"** button powered by [CITATION.cff](CITATION.cff)).
