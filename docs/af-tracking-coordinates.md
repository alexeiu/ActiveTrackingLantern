# Sony ZV-E1 Live AF, Touch-Tracking & Orientation Coordinates (FW 2.02)

This document summarizes hardware-verified findings for reading live standalone **Touch-Tracking**, **Face/Eye AF**, and **camera orientation** data directly from memory on a **Sony ZV-E1 (Firmware 2.02)** — without USB PTP, without Wi-Fi, and without an external app (such as Monitor+).

---

## 1. Memory Access Model (`im.elf` & `/dev/mem`)

Cross-process reads via `/proc/<pid>/mem` or `process_vm_readv` fail on `VM_IO | VM_PFNMAP` mappings (returning `EIO` / `READFAIL`). Instead, shared DMM / `AppBoard` regions must be mapped directly from `/dev/mem`:

```c
int fd = open("/dev/mem", O_RDONLY | O_SYNC);
void *map = mmap(NULL, 0x19000, PROT_READ, MAP_SHARED, fd, 0x410008000ULL);
const unsigned char *appboard = (const unsigned char *)map + 0x500;
```

- **Physical base of `AppBoard`:** `0x410008000 + 0x500` = **`0x410008500`** (total mapped region `0x19000` bytes).
- **Important:** Never bulk-scan `/proc/<im_pid>/mem` — scanning large virtual address ranges in `im.elf` triggers a camera reboot. Only use `mmap(/dev/mem, ...)` for `AppBoard` and a targeted 504-byte `pread64` for the `cmd 0x0f` template in `appFw.so` `.bss` (see Section 3).

---

## 2. Verified Live `AppBoard` Tables (Standalone Operation)

All coordinates are normalized against `denom_x = 655360` and `denom_y = 491520`. Each box already stores its **center coordinates `(cx, cy)`** alongside `(w, h)`.

### 2.1 Common Table Layout

| Offset from Table Base | Type | Meaning |
|---|---|---|
| `+0x00` | `uint16_t` | `count` (number of active entries, `0..16`) |
| `+0x08` | `uint32_t` | `denom_x` (`655360`) |
| `+0x0c` | `uint32_t` | `denom_y` (`491520`) |
| `+0x10 + i * 0x18` | `struct` (24 B) | Entry `i`: `{ uint32_t type, uint32_t state, uint32_t cx, uint32_t cy, uint32_t w, uint32_t h }` |

### 2.2 Live Touch-Tracking Table — `AppBoard + 0x114b8` (`0x4100199b8`)

- Holds the active Touch-Tracking box tapped by the user on the rear LCD.
- **`type == 2`**: Active Touch-Tracking target (highest priority).
- **`type == 1`**: Inactive placeholder (ignore).
- *(Note: `AppBoard + 0xd238` / `ptp::ds_frame_data` only holds the static focus frame in standalone live view and is populated only when a PTP remote frame stream is active.)*

### 2.3 Live Face & Eye Table — `AppBoard + 0x113e8` (`0x4100198e8`)

- Holds detected human/subject faces and eyes in standalone live view.
- **`type == 2`**: Detected **Eye** (preferred when present).
- **`type == 1`**: Detected **Face** (fallback; select largest area `w * h`).

### 2.4 Camera Orientation / Horizon (`water`) — `AppBoard + 0x115dc`

- `int32_t` roll angle in degrees (signed two's complement, e.g. `-90` = `0xffffffa6` when mounted vertically with the camera's right side facing up).
- Used by `track_orient_update()` in [include/track_ctrl.h](../include/track_ctrl.h) for automatic landscape/portrait axis switching with hysteresis.

---

## 3. Activating the Standalone 20 Hz Stream (`/dev/uipc`)

In normal standalone live view (with no remote app connected), the camera does not continuously refresh the `AppBoard` tracking tables unless the `CP_Distributor` service is nudged via `/dev/uipc`.

- **Device:** `/dev/uipc`
- **Target Queue ID (QID):** `0x9088076b` (`CP_Distributor`)
- **Initialization:**
  - `ioctl(ufd, 0x80000010, &req)` where `req` supplies an **`unsigned int info[4]`** buffer (must be 32-bit `unsigned int[4]`, not `unsigned long`), followed by `mmap(0, info[0], ...)`.
- **Keep-Alive Sequence (sent every 50 ms = 20 Hz):**
  1. **`cmd 0x0f`** (`0x1f8` = 504 bytes):
     - Read live once via `pread64` from `/proc/<im_pid>/mem` at `appFw_base + 0x5f33a08`.
     - Save the original byte/word at `+0x74`, set `+0x74 = 2`, and send using UIPC `valloc` (`0x8000000a`) + `snd` (`0x80000004`).
  2. **`cmd 0x19`** (`8` bytes):
     - Send `{ 2, 1 }` (hits CP handler `GATE3` at `0x533936`).
- **Clean Restore on Exit:**
  - Send `cmd 0x0f` with `+0x74 = orig_74` and `cmd 0x19` with `{ 1, 0 }`.

> [!CAUTION]
> **Never send `cmd 0x11`** to `CP_Distributor` — hardware testing confirmed it causes an immediate camera reboot.

---

## 4. Internal Dataflow Framework (`dataflowInfraFramework.so`)

During static and live analysis of `im.elf` (138 loaded ELF modules), `dataflowInfraFramework.so` was also decoded as the camera's internal DMM data bus (`C_DataflowInfra_StdData_Parser` / `Maker`). While `AppBoard` (`0x410008500`) proved simpler and cleaner for standalone tracking, the decoded Dataflow structures are documented here for other researchers.

### 4.1 Container Headers

- **`DATA_STRUCTURE_HEADER`:**
  - `+0x00` (`char[4]`): Signature marker (`"SSYC"`, `"SSSS"`, `"SSOS"`, `"SSAU"`, `"SSHA"`)
  - `+0x08` (`uint32_t`): `data_format_version`
  - `+0x0c` (`uint32_t`): `entry_sum`
  - `+0x10` (`uint32_t`): `first_entry_offset`
- **`DATA_STRUCTURE_ENTRY_HEADER`:**
  - `+0x00` (`char[4]`): Entry marker `"ETRY"` (`45 54 52 59`)
  - `+0x04` (`uint32_t`): `cate_id`
    - `4`: `Entry_FaceInfo` (`0x130` = 304 bytes)
    - `0x12` (`18`): `Entry_FocusInfo` (`0x140` = 320 bytes)
    - `0x1c` (`28`): `Entry_EframingInfo` (`0x10` = 16 bytes)
  - `+0x0c` (`uint32_t`): `entry_data_offset`
  - `+0x10` (`uint32_t`): `entry_data_size`
  - `+0x14` (`uint32_t`): `next_entry_offset`

### 4.2 `PIN_YC_FACE_INFO` (`304` Bytes = `0x130`)

Inside `C_DataflowInfra_Entry_FaceInfo`, `PIN_YC_FACE_INFO` begins at object offset `+0x1c`:

| Offset (`pin_off`) | Size / Type | Getter | Field |
|---|---|---|---|
| `0x00..0x17` | 24 B | `GetData_All` | Header / preamble |
| `0x18..0xd7` | 192 B (`0xc0`) | `GetData_Face` | `PIN_YC_FACE_DATA` (face array) |
| `0xd8..0xef` | 24 B | `GetData_VotDataTiming` | `PIN_YC_IMAGE_OUT_CREATE_TIME` (VOT) |
| `0xf0..0xff` | 16 B | `GetData_VotData` | `PIN_YC_SUBJECT_DATA` (VOT subject) |
| `0x100..0x117` | 24 B | `GetData_TrackingDataTiming` | `PIN_YC_IMAGE_OUT_CREATE_TIME` (Tracking) |
| `0x118..0x127` | 16 B | `GetData_TrackingData` | `PIN_YC_SUBJECT_DATA` (Tracking subject) |
| `0x128` | `uint8_t` | `GetData_FaceMode` | Face detection mode |
| `0x129` | `uint8_t` | `GetData_FaceNum` | Number of detected faces |
| `0x12a` | `uint8_t` | `GetData_VotDataValid` | VOT valid flag (`0`/`1`) |
| `0x12b` | `uint8_t` | `GetData_VotFaceInfo` | VOT face info |
| `0x12c` | `uint8_t` | `GetData_TrackingDataValid` | Tracking valid flag (`0`/`1`) |
| `0x12d..0x12f` | 3 × `uint8_t` | `GetData_*Aspect` | Face / VOT / Tracking aspect ratio |

### 4.3 `PIN_YC_FOCUS_INFO` (`320` Bytes = `0x140`)

Inside `C_DataflowInfra_Entry_FocusInfo`, `PIN_YC_FOCUS_INFO` begins at object offset `+0x1c`:

| Offset (`pin_off`) | Size / Type | Getter | Field |
|---|---|---|---|
| `0x03` | `uint8_t` | `GetData_AfFocusingState` | AF focusing state |
| `0x4a..0x4c` | 3 × `uint8_t` | `GetData_freeWindow{Num,Width,Height}` | Free AF window count & dimensions |
| `0x4e..0x50` | 2 × `uint16_t` | `GetData_valid{Width,Height}` | Valid coordinate range |
| `0x58..0xd7` | 16 × 8 B | `GetData_freeWindowCoordinates` | Free AF window coordinates (`idx < 15`) |
| `0xd8..0xdf` | `uint64_t` | `GetData_freeWindowCoordinatesKegaki` | Kegaki coordinates |
| `0xe0..0xfd` | 15 × `uint16_t` | `GetData_fixedWindowLocalNumber` | Fixed window local numbers |
| `0x100..0x12e` | 3 × 15 B | `GetData_fixedWindow{MainAssist,AFState,AFSystem}` | Fixed window flags & states |
| `0x132` | `uint8_t` | `GetData_fixedWindowNum` | Fixed window count |
| `0x139` | `uint8_t` | `GetData_uc_TrackingStatus` | Tracking status |

---

## 5. Relevant `/dev/mem` Regions (`im.elf`)

| Physical Base | Size | Notes |
|---|---|---|
| `0x410008000` | `0x19000` | `AppBoard` (`libInfraAppRemoteBoard.so`, live base `+0x500`) |
| `0x410268000` | `0x7c000` | DMM / Shared Memory |
| `0x410524000` | `0x5c3000` | Large DMM pool (~6 MB) |
| `0x410ae6000` | `0x341000` | DMM pool (~3.25 MB) |
| `0x410e26000` | `0x201000` | DMM pool (~2 MB) |
| `0x4a5b00000` | `0x500000` | Large shared buffer (5 MB) |
