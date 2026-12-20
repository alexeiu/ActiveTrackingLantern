# Direct DJI RS-Series Gimbal Control (BLE GATT + DUML + Safety Controller)

Both the **DJI RS 3 Mini** and **DJI RS 4** share the same BLE GATT service layout and DUML speed-control framing. The Sony ZV-E1 drives the gimbal directly at **50 Hz** from [payload/takeover_probe.c](../payload/takeover_probe.c) using [include/duml.h](../include/duml.h) and [include/track_ctrl.h](../include/track_ctrl.h).

---

## 1. DJI RS BLE GATT Layout

- **Primary Service:** `0000fff0-0000-1000-8000-00805f9b34fb` (`0xFFF0`)
  - **`0xFFF4`** (`notify`): Gimbal telemetry / replies (subscribe via `NOTIFREG 1713` + `CCCD 0x2902 = {0x01, 0x00}`).
  - **`0xFFF5`** (`write-without-response`, `write`): Outbound DUML commands (velocity frames & status pings).
  - **`0xFFF3`** (`write-without-response`, `notify`): Secondary service channel.

> **Prerequisite:** Pair/bond the DJI gimbal with the Sony ZV-E1 once through the standard Bluetooth pairing flow so `bsa_server` already holds the link keys. Provide your gimbal's BLE MAC at compile time via `GIMBAL_MAC=aa:bb:cc:dd:ee:ff` (or `-DMAC0=.. -DMAC5=..`).

---

## 2. DUML Wire Protocol ([include/duml.h](../include/duml.h) & [tools/duml.py](../tools/duml.py))

Each DUML frame uses:
- Byte `0`: SOF `0x55`
- Bytes `1..2`: Length + version (`(total_len & 0x03FF) | 0x0400`, little-endian)
- Byte `3`: **CRC-8** over bytes `0..2`
- Bytes `4..10`: Sender, receiver, sequence number, command type, `cmd_set`, `cmd_id`
- Bytes `11..11+N-1`: Payload
- Last 2 bytes: **CRC-16** over bytes `0..11+N-1`

### Key Command Pairs

| Command | `cmd_set / cmd_id` | Purpose |
|---|---|---|
| Gimbal Speed Control | `0x04 / 0x0C` | 7-byte payload: `int16_t yaw`, `int16_t roll`, `int16_t pitch` (little-endian, units ≈ `0.1 °/s`), `uint8_t ctrl` |
| Battery / Status Ping | `0x0D / 0x02` | Read-only check used in `STAGE=3` (`SEND_PING=1`) with zero motor movement |

All CRC tables and frame outputs are cross-checked by host unit tests in [tests/test_wire_duml_track.c](../tests/test_wire_duml_track.c) and [tools/duml.py](../tools/duml.py).

---

## 3. Closed-Loop 50 Hz Controller & Safety Guarantees ([include/track_ctrl.h](../include/track_ctrl.h))

The tracking controller runs at **50 Hz** (`20 ms` tick) using fixed-point `Q16.16` normalized coordinates (`0..65536`, center `32768`) so zero floating-point instructions are needed inside the freestanding ARM64 payload.

### Mandatory Safety Rules
1. **Starts Disarmed (`armed = 0`):** No motor command can be emitted until explicitly armed.
2. **300 ms Target Watchdog (`TRACK_WATCHDOG_MS = 300`):** If valid AF/tracking coordinates stop arriving for 300 ms, velocity immediately drops to `0`.
3. **Idle Zero-Suppression:** When transitioning from moving to stopped, the controller sends **one** zero-speed stop frame and then remains silent. This prevents locking out the gimbal's physical joystick.
4. **Emergency Stop (`track_estop`):** Disarms immediately and emits a single guaranteed stop frame.
5. **Deadzone & Speed Clamp:** Configurable per preset so small AF jitter never causes micro-hunting.

### Built-In Speed Presets (Selectable via Native Camera Menu)

| Preset | `kp_yaw` | `kp_pitch` | Deadzone (`Q16.16`) | Max Speed |
|---|---|---|---|---|
| **Slow** (`0`) | `280` | `180` | `1638` (~2.5%) | `260` (~26 °/s) |
| **Standard** (`1`, default) | `480` | `280` | `983` (~1.5%) | `480` (~48 °/s) |
| **Fast** (`2`) | `780` | `440` | `655` (~1.0%) | `800` (~80 °/s) |

### Automatic Landscape / Portrait Axis Mapping

Using the live horizon angle at `AppBoard + 0x115dc` (`track_orient_update()` + `track_map_sensor_to_gimbal()`):
- **Landscape:** Sensor `X` drives Gimbal **Yaw**, Sensor `Y` drives Gimbal **Pitch**.
- **Portrait (right side of camera up, `water ≈ -90°`):** Sensor `Y` drives Gimbal **Yaw** (`yaw > 0` decreases `Y`), Sensor `X` drives Gimbal **Pitch** (`pitch > 0` decreases `X`).
- Hysteresis prevents rapid axis flipping near ±45°.
