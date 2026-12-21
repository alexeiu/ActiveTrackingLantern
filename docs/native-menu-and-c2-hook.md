# RAM-Only Native Sony Menus & 1-Click Custom Key Hook (ZV-E1 FW 2.02)

To operate the tracking bridge like a native camera feature (with zero external app), [payload/takeover_probe.c](../payload/takeover_probe.c) and [payload/active_track_menu_block.c](../payload/active_track_menu_block.c) inject three native English menu entries and a post-translation 1-click custom-key hook purely in RAM inside `appFw.so`.

- **Zero flash writes:** Everything lives strictly in RAM.
- **Survives warm sleep:** Normal power off/on preserves the RAM-resident menus and state; a full battery removal restores stock behavior completely.

---

## 1. Three Native Sony Camera Menus (v3)

All menus live in Sony's native **Setup → Display Option** list (and two of them are also exposed in the native **Custom Key** assignment menu for both Video & Photo modes):

| Menu | Leaf / `menu_id` / `item_map` | Custom Key Slot | Options |
|---|---|---|---|
| **Active Track Target** | `L1013` @ `0x54e2ea8` (`menu_id 1012`, `idx 0x3f5`, rows `3095..3097`) | Slot 4 @ `0x3b1a9c4` (`ev 0x021600a0/a1`) | `0`: **Touch + Subject** (default), `1`: **Touch Only**, `2`: **Subject Only** |
| **Active Track Speed** | `L1016` @ `0x54e3aa8` (`menu_id 1015`, `idx 0x3f8`, rows `3107..3109`) | — | `0`: **Slow** (~26 °/s), `1`: **Standard** (~48 °/s, default), `2`: **Fast** (~80 °/s) |
| **Active Track On/Off** | `L1014` @ `0x54eb8b0` (`menu_id 1013`, `idx 0x3f6`, 2 rows) | Slot 5 @ `0x3b1aad4` (`ev 0x02160070/71`) | `0`: **Off**, `1`: **On** |

### Zero-Relocation PIC ARM64 Callback Block

- Source: [payload/active_track_menu_block.c](../payload/active_track_menu_block.c)
- Builder: [tools/build_active_track_menu.py](../tools/build_active_track_menu.py) → generates [payload/active_track_menu_blob.h](../payload/active_track_menu_blob.h)
- Compiled as a single ~2.2 KB position-independent ARM64 block (`-fPIE -fno-plt -ffixed-x18 -mgeneral-regs-only`) verified by the builder to contain **zero relocations**, zero `.data`/`.bss`/`.got` sections, and fit inside a single 4 KB page (`mmap(PROT_READ | PROT_EXEC)`).
- Creates all 11 custom English menu strings natively via `libObj::mktext` (`0x123a58`).
- Supports seamless in-place live upgrades (`v1/v2 → v3`) without rebooting the camera.

---

## 2. Bindable 1-Click Custom Key Toggle (`0x1f7c71c`, Post-Translation)

Instead of hijacking a hardcoded physical button (like `C2`), the v3 hook intercepts Sony's input pipeline **after** custom-key translation (`bl` at `0x1f7c718` in `presenter_controller_manager::process_input_event`):

- **Hook site:** `appFw.so + 0x1f7c71c`
  - Stock instruction: `ldr w0, [x29, #0x1f8]` (`0xb941fba0`)
  - Patched branch: `b 0x17d6c00` (`0x17e16939`)
- **Code cave:** `.rela.dyn` cave at `appFw.so + 0x17d6c00` (29 ARM64 instructions)
- **Shared state:** `appFw.so + 0x17d6c80` → `{ toggle_cnt, swallow_flag, magic = 0x43325452, generation, last_ble_ev, ble_ev_cnt }`
- **Behavior:**
  - When the user binds **`Active Track On/Off`** to *any* custom button in Sony's normal Custom Key menu and presses it, Sony translates the physical button into event **`0x02160070`**.
  - Also intercepts Sony's BLE remote `C1` event (**`0x020f0052`** `EVENT_INPUT_KEY_BLUETOOTH_LOWENERGY_CUSTOM_ON`, repeat `0x020f0053`, release `0x020f0054`) so a **DJI RS 4 M-button** mapped to `C1` toggles Active Tracking ON/OFF wirelessly in 1 click.
  - The stub catches `0x02160070` and `0x020f0052`, increments `toggle_cnt`, and replaces both `w0` and `[x29, #0x1f8]` with `0x020f00bc` (`EVENT_FUNC_CUSTOM_NOT_SET_ON`) so tracking toggles instantaneously with **no `Off / On` popup dialog**.
  - Swallows matching repeat and key-release events (`0x02160071`, `0x020f0053`, `0x020f0054`), and waits briefly for `0x020f0054` before taking `bsa_server` ownership so Sony's BLE remote state machine never gets stuck in repeat mode.
  - The `generation` counter cleanly shuts down any previous background daemon instance (and releases any kept idle GATT `client_if`) when a newer payload is loaded.
  - Any legacy entry hook at `0x1f7c61c` is automatically restored to its stock `0xd11203ff` instruction, leaving `C2` completely free if unbound.
