# Sony ZV-E1 Broadcom BSA Bluetooth Subsystem & Clean Teardown (FW 2.02)

The Sony ZV-E1 runs a Broadcom BSA Bluetooth stack (`bsa_server`) exposing a UNIX domain UIPC control socket. This document details how to act as a **BLE GATT Central** directly from a freestanding payload without crashing `im.elf` and without breaking Sony's Bluetooth stack or camera power-off sequence.

---

## 1. Why Raw Syscalls Instead of `dlopen(libbsa.so)`

Early experiments that called `dlopen("/usr/lib/libbsa.so")` from a constructor loaded inside `im.elf` triggered `INIT_ARRAY` / `librt` conflicts and caused the camera to drop USB and reboot.

The solution in [payload/takeover_probe.c](../payload/takeover_probe.c) is a **freestanding ARM64 shared object** (`-nostdlib -ffreestanding -fno-builtin`) that speaks the Broadcom BSA UIPC wire protocol directly over raw Linux `aarch64` syscalls (`socket`, `connect`, `read`, `write`, `ppoll`).

---

## 2. BSA UIPC Control Socket & Wire Format

- **Control Socket:** `/tmp_bt/bt-daemon-socket` (created when Bluetooth is enabled in the camera menu; absent when Bluetooth is switched off).
- **Wire Framing** (implemented in [include/bt_wire.h](../include/bt_wire.h) and verified against `bsa_server` DWARF structs in [include/zve1_bsa_types.h](../include/zve1_bsa_types.h)):
  - `uint16_t LE`: `body_len + 2`
  - `uint16_t LE`: `msgid`
  - `uint8_t[body_len]`: command payload (no `BT_HDR` prefix on the wire)
- **Server Acknowledgment:** 4-byte ack echoing `msgid | 0x8000` (e.g., `BLE_ENABLE 1700` → `0x86a4`, `REGISTER 1704` → `0x86a8`).

### Verified UIPC Message IDs (ZV-E1 FW 2.02)

Extracted from `/usr/lib/libbsa.so` using [tools/extract_bsa_msgids.py](../tools/extract_bsa_msgids.py) and confirmed on-camera (`STAGE=0`):

| Operation | Message ID | Notes |
|---|---|---|
| `BSA_BleEnable` | `1700` | Claims BLE client ownership if unset |
| `BSA_BleClAppRegister` | `1704` | Registers GATT client interface (`client_if`) |
| `BSA_BleClAppDeregister` | `1705` | Releases GATT client interface |
| `BSA_BleClConnect` (`OPEN`) | `1706` | Connects to target BLE MAC (`1 ms` when already bonded/connected) |
| `BSA_BleClClose` | `1708` | Closes GATT connection |
| `BSA_BleClWrite` | `1710` | GATT characteristic & CCCD (`0x2902`) writes |
| `BSA_BleClSearch` | `1712` | Service discovery (`0xFFF0`) |
| `BSA_BleClNotifRegister` | `1713` | Subscribe to GATT notifications (`0xFFF4`) |
| `BSA_BleClNotifDeregister` | `1714` | Unsubscribe from GATT notifications |
| `BSA_BleClCacheLoad` | `1715` | Responds to BSA GATT cache load events |
| `BSA_BleSeSendRsp` | `1725` | Sends ATT Write Response (`614` B) for `0x46d0` (`BSA_BLE_SE_WRITE_EVT`) |

Common status codes returned by `bsa_server`:
- `0xCB`: BLE client already enabled (owned by another channel).
- `0xCD`: Channel mismatch with stored BLE owner.
- `0x641`: BLE client not enabled.

---

## 3. BLE Client Ownership Gate (`bsa_server @ 0x5455b0`)

`bsa_server` allows only **one** BLE client owner at a time, tracked in global memory at **`0x5455b0`** (4 bytes):

- `+0x00` (`0x5455b0`): `active` flag (`uint8_t`, `1` when owned)
- `+0x02` (`0x5455b2`): `owner_channel` (`int16_t`, `-1` / `0xFFFF` when unowned)

At boot, Sony's own Bluetooth client claims ownership (`{01, 00, 00, 00}`). Subsequent `BLE_ENABLE` / `REGISTER` requests from a second UIPC socket are rejected with `0xCB` / `0xCD`.

### Safe Temporary Takeover

1. Locate `bsa_server` PID and verify `/proc/<pid>/maps` covers `0x5455b0` as `rw-p`.
2. Read and save the original 4 bytes via `pread64(/proc/<pid>/mem, ...)`.
3. Temporarily write the `bsa_sv_ble_init` unowned state `{0x00, orig[1], 0xFF, 0xFF}` via `pwrite64`.
4. Connect to `/tmp_bt/bt-daemon-socket`, send `BLE_ENABLE (1700)` and `REGISTER (1704)` — `bsa_server` assigns ownership to our socket channel.
5. In `STAGE=4`, skip `DISC_START (200)` / `DISC_ABORT (201)` and go directly to `OPEN (1706)` (connects in ~1 ms when the gimbal is already bonded to the camera).
6. **Time-sliced `owner_ch` write-pulse (BLE remote coexistence):** During the 50 Hz (`20 ms`) tracking loop, ownership at `0x5455b0` is returned to Sony's channel (`orig_owner`) and pulsed to our channel only for the ~1 ms around each `0xFFF5` `WRITE_NO_RSP` until both `0x86ae` ACK and `0x46c4` `WRITE_EVT` arrive. Sony therefore keeps BLE ownership ~95 % of the time so DJI RS 4 **Record**, **M-button (C1)**, **AF-ON**, and **Shutter** continue to work natively during Active Tracking. If an ATT Write Request (`0x46d0`) happens to land during a 1 ms write pulse, `BSA_BleSeSendRsp (1725)` acknowledges it immediately so the gimbal's BLE remote client never stalls.

---

## 4. The 3-Step Clean Teardown Fix (No Battery Pull!)

Early tests that simply called `close(fd)` after a session triggered `bsa_sv_ble_client_disconnected (0x4e8848)` inside `bsa_server`. Because our socket was still registered as the active owner, `bsa_server` ran `BTA_GATTC_Disable()` and `BTA_GATTS_Disable()`, leaving Sony's Bluetooth manager stuck and preventing the camera from powering off cleanly.

The **hardware-verified 3-step teardown** completely resolves this:

1. **Stop motors & unsubscribe cleanly:**
   - Send a single DUML emergency-stop (`ESTOP` zero velocity frame).
   - Write `CCCD 0x2902 = {0x00, 0x00}` on `0xFFF4`.
   - Send `NOTIFDEREG (1714)`.
2. **Deregister & absorb the gimbal's auto-reconnect event:**
   - Send `DEREGISTER (1705)`.
   - Wait up to `1200 ms` on our UIPC socket until the DJI gimbal auto-reconnects (~270–300 ms, event `0x46d1` / `SE_OPEN_EVT`) plus an `80 ms` settle window so Sony's client does not receive unexpected out-of-state events.
3. **Restore ownership *before* closing the socket:**
   - Write the saved 4 bytes (`{0x01, 0x00, 0x00, 0x00}`) back to `0x5455b0` **before** calling `close(fd)`.
   - When `close(fd)` runs afterward, `bsa_sv_ble_client_disconnected` sees our channel no longer matches the stored owner and leaves Sony's GATT stack completely intact.

### Verified Result (Repeated Across Multiple Sessions)
- The DJI RS gimbal stays connected to the camera.
- Re-engaging tracking reconnects in ~1 ms.
- Flipping the ZV-E1 power switch parks IBIS and powers off/on cleanly with zero battery pulls.
