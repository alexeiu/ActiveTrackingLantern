#!/usr/bin/env python3
"""Native desktop installer for ActiveTrackingLantern (GPL-3.0).

Uses only Python's standard library (tkinter) for the UI - no pip install
needed to launch. Optional BLE gimbal scanning uses 'bleak' (with a 1-click
install prompt if missing).

No Sony firmware files, Arcane Lantern kit files, personal paths, or MAC
addresses are stored in this repository. User preferences are saved locally in
~/.active_tracking_lantern.json.
"""
from __future__ import annotations

import ast
import asyncio
import ctypes
import hashlib
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import threading
import tkinter as tk
import webbrowser
from pathlib import Path
from tkinter import filedialog, messagebox, scrolledtext, ttk

REPO_ROOT = Path(__file__).resolve().parent.parent
PAYLOAD_DIR = REPO_ROOT / "payload"
DEFAULT_SO = PAYLOAD_DIR / "takeover_probe.so"
DEPLOY_SCRIPT = REPO_ROOT / "tools" / "deploy_with_kit.py"
ASSETS_DIR = REPO_ROOT / "tools" / "assets"
ICON_ICO = ASSETS_DIR / "icon.ico"
ICON_PNG = ASSETS_DIR / "icon.png"
CONFIG_PATH = Path.home() / ".active_tracking_lantern.json"
LIB_MAX = 65520
FIRMWARE = "2.02"
PERMANENT_RUN_SECONDS = 604800  # 7 days (effectively permanent until camera power-off)

MAC_RE = re.compile(r"^[0-9a-fA-F]{2}(:[0-9a-fA-F]{2}){5}$")
DJI_NAME_RE = re.compile(r"\b(dji|ronin|rs\s*[2345](?:\s*pro|\s*mini)?|rsc\s*2)\b", re.IGNORECASE)
DJI_MFR_IDS = {0x08AA, 0x2CA3}

STAGES = [
    ("4", "Stage 4 - Full Active Tracking (50 Hz + Gimbal)"),
    ("3", "Stage 3 - BLE Connect & GATT Discovery"),
    ("2", "Stage 2 - BSA Owner Check & Restore"),
    ("1", "Stage 1 - Read-Only BSA Inspection"),
    ("0", "Stage 0 - Read-Only Socket & Symbol Check"),
]

# Sleek dark studio palette
BG = "#0f1115"
CARD = "#171a21"
CARD_SOFT = "#1d212b"
BORDER = "#262b36"
TEXT = "#eef1f6"
MUTED = "#949eb0"
DIM = "#646e80"
ACCENT = "#3b82f6"
ACCENT_HOVER = "#2563eb"
SUCCESS = "#22c55e"
SUCCESS_BG = "#122119"
SUCCESS_BORDER = "#1f4d34"
WARN = "#f59e0b"
ERROR = "#ef4444"
ERROR_BG = "#241417"
ERROR_BORDER = "#5a242c"
INPUT_BG = "#0c0e12"
BTN_BG = "#232834"
BTN_HOVER = "#2e3545"
DANGER_BG = "#3a1b20"
DANGER_HOVER = "#53232a"
DANGER_FG = "#fca5a5"
FONT_UI = "Segoe UI" if os.name == "nt" else "Helvetica"
FONT_MONO = "Consolas" if os.name == "nt" else "Menlo"


def load_config() -> dict:
    try:
        if CONFIG_PATH.is_file():
            return json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
    except Exception:
        pass
    return {}


def save_config(data: dict) -> None:
    try:
        CONFIG_PATH.write_text(json.dumps(data, indent=2), encoding="utf-8")
    except Exception:
        pass


def find_kit_python(kit_dir: Path) -> Path | None:
    if not kit_dir.is_dir():
        return None
    for cand in (
        kit_dir / ".venv" / "Scripts" / "python.exe",
        kit_dir / ".venv" / "bin" / "python",
    ):
        if cand.is_file():
            return cand
    return None


def is_valid_kit_dir(kit_dir_str: str) -> tuple[bool, str]:
    if not kit_dir_str.strip():
        return False, "Not set"
    p = Path(kit_dir_str).expanduser()
    if not p.is_dir():
        return False, "Folder missing"
    if not find_kit_python(p):
        return False, "Run kit setup (.venv)"
    ct1 = p / "tools" / "camera_tests" / "CT1_usb_first_contact" / "ct1_common.py"
    ct1_alt = p / "CT1_usb_first_contact" / "ct1_common.py"
    if not ct1.is_file() and not ct1_alt.is_file():
        return False, "Missing CT1 files"
    return True, "Ready"


def _platform_folder_names() -> list[str]:
    if os.name == "nt":
        return ["windows"]
    if sys.platform == "darwin":
        return ["macos", "darwin"]
    return ["linux", "macos"]


def detect_kit_dir(saved: str = "") -> str:
    if saved and is_valid_kit_dir(saved)[0]:
        return saved
    env_kit = os.environ.get("KIT_DIR", "")
    if env_kit and is_valid_kit_dir(env_kit)[0]:
        return env_kit

    home = Path.home()
    roots = [
        home / "re",
        home / "Downloads",
        home / "Documents",
        home / "Desktop",
        REPO_ROOT.parent,
    ]
    plats = _platform_folder_names()
    candidates: list[Path] = []
    for root in roots:
        if not root.is_dir():
            continue
        for pat in ("zve1-open-gate-test", "zve1-open-gate-test*"):
            for base in sorted(root.glob(pat)):
                if not base.is_dir():
                    continue
                for plat in plats:
                    cand = base / plat
                    if cand.is_dir():
                        candidates.append(cand)
                if (base / "tools" / "camera_tests").is_dir():
                    candidates.append(base)

    for cand in candidates:
        if is_valid_kit_dir(str(cand))[0]:
            return str(cand)
    for cand in candidates:
        if (cand / "tools" / "camera_tests" / "CT1_usb_first_contact" / "ct1_common.py").is_file():
            return str(cand)
    return saved or env_kit


def detect_zig(saved: str = "") -> str:
    if saved and Path(saved).is_file():
        return saved
    env_zig = os.environ.get("ZIG", "")
    if env_zig and (Path(env_zig).is_file() or shutil.which(env_zig)):
        return env_zig
    which = shutil.which("zig")
    if which:
        return which

    exe = "zig.exe" if os.name == "nt" else "zig"
    home = Path.home()
    roots: list[Path] = [
        home / "re",
        home / "Downloads",
        home / "Documents",
        home / "Desktop",
        REPO_ROOT.parent,
    ]
    if os.name == "nt":
        roots.append(Path("C:/"))
        local_app = os.environ.get("LOCALAPPDATA", "")
        if local_app:
            roots.append(Path(local_app))
            winget_pkgs = Path(local_app) / "Microsoft" / "WinGet" / "Packages"
            if winget_pkgs.is_dir():
                for found in sorted(winget_pkgs.glob(f"*zig*/**/{exe}")):
                    if found.is_file():
                        return str(found)
    else:
        roots.extend([Path("/opt"), Path("/usr/local"), Path("/opt/homebrew/bin")])

    matches: list[Path] = []
    for root in roots:
        if not root.is_dir():
            continue
        direct = root / exe
        if direct.is_file():
            matches.append(direct)
        for d in sorted(root.glob("zig*")):
            if not d.is_dir():
                continue
            cand = d / exe
            if cand.is_file():
                matches.append(cand)
            else:
                for nested in sorted(d.glob(f"zig*/{exe}")):
                    if nested.is_file():
                        matches.append(nested)
    if matches:
        return str(sorted(matches, key=lambda p: p.as_posix())[-1])
    return ""


def is_valid_zig(zig_str: str) -> tuple[bool, str]:
    s = zig_str.strip()
    if not s:
        return False, "Not found"
    if Path(s).expanduser().is_file() or shutil.which(s):
        return True, "Ready"
    return False, "Missing"


def _scan_ble_devices(timeout: float = 6.0) -> list[dict]:
    from bleak import BleakScanner

    found = asyncio.run(BleakScanner.discover(timeout=timeout, return_adv=True))
    items: list[dict] = []
    for addr, (dev, adv) in found.items():
        name = (dev.name or adv.local_name or "").strip()
        uuids = [u.lower() for u in (adv.service_uuids or [])]
        mfr_ids = set((adv.manufacturer_data or {}).keys())
        is_dji = (
            any("0000fff0" in u for u in uuids)
            or bool(DJI_NAME_RE.search(name))
            or bool(mfr_ids & DJI_MFR_IDS)
        )
        if not name and not is_dji:
            continue
        items.append(
            {
                "mac": addr.upper(),
                "name": name or "(unnamed DJI device)",
                "rssi": adv.rssi if adv.rssi is not None else -999,
                "is_dji": is_dji,
                "valid_mac": bool(MAC_RE.match(addr)),
            }
        )
    items.sort(key=lambda x: (not x["is_dji"], -x["rssi"], x["name"].lower()))
    return items


def _format_log_line(line: str) -> str:
    """Pretty-print the Python dict returned by deploy_with_kit.py --poll."""
    stripped = line.strip()
    if stripped.startswith("RESULT: {") and "'result':" in stripped:
        try:
            payload = ast.literal_eval(stripped[len("RESULT: "):])
            if isinstance(payload, dict) and isinstance(payload.get("result"), str):
                text = payload["result"].rstrip("\n")
                header = f"RESULT: result_there={payload.get('result_there')}\n"
                return header + ("--- Camera Log ---\n" + text + "\n--- End Camera Log ---\n" if text else "(empty)\n")
        except Exception:
            pass
    return line


def _friendly_step_from_line(line: str) -> str | None:
    """Map technical stdout lines into concise user-friendly status messages."""
    low = line.lower()
    if "switching to service mode" in low:
        return "Switching ZV-E1 to service mode..."
    if "waiting for the camera to switch" in low:
        return "Waiting for camera USB reconnect..."
    if "found a camera in service mode" in low:
        return "Camera connected in service mode."
    if "authenticating" in low:
        return "Authenticating with camera..."
    if "known-answer read:" in low:
        return "Firmware 2.02 verified."
    if "sending " in low and ".so" in low:
        return "Uploading Active Track payload to camera RAM..."
    if "write and load: status 0x00000000" in low:
        return "Payload loaded and running in RAM."
    if "confirmed: /tmp/jiritsu/libjit.so is not on the camera" in low:
        return "Temporary upload file cleaned up."
    return None


class InstallerApp(tk.Tk):
    def __init__(self) -> None:
        if os.name == "nt":
            try:
                ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID(
                    "ActiveTrackingLantern.Installer"
                )
            except Exception:
                pass
        super().__init__()
        self.title("ActiveTrackingLantern")
        self.geometry("760x620")
        self.minsize(680, 520)
        self.configure(bg=BG)
        self._apply_app_icon()

        self.cfg = load_config()
        self.busy = False
        self.current_proc: subprocess.Popen | None = None
        self.adv_open = False
        self.log_open = False

        self.kit_var = tk.StringVar(value=detect_kit_dir(self.cfg.get("kit_dir", "")))
        self.zig_var = tk.StringVar(value=detect_zig(self.cfg.get("zig_path", "")))
        self.mac_var = tk.StringVar(value=self.cfg.get("gimbal_mac", ""))
        self.menu_var = tk.BooleanVar(value=bool(self.cfg.get("active_track_menu", True)))
        self.c2_var = tk.BooleanVar(value=bool(self.cfg.get("c2_toggle", True)))
        self.ping_var = tk.BooleanVar(value=bool(self.cfg.get("send_ping", False)))
        self.stage_var = tk.StringVar(value=str(self.cfg.get("stage", "4")))
        self.status_var = tk.StringVar(value="Ready")

        self._setup_styles()
        self._build_ui()

        for var in (self.kit_var, self.zig_var, self.mac_var, self.stage_var):
            var.trace_add("write", lambda *_: self._refresh_status())

        self._refresh_status()
        self._refresh_payload_info()
        self._show_ready_panel()
        self._log_autodetect_summary()
        self.protocol("WM_DELETE_WINDOW", self._on_close)

    def _apply_app_icon(self) -> None:
        self._icon_photo: tk.PhotoImage | None = None
        if os.name == "nt" and ICON_ICO.is_file():
            try:
                self.iconbitmap(default=str(ICON_ICO))
            except tk.TclError:
                pass
        if ICON_PNG.is_file():
            try:
                self._icon_photo = tk.PhotoImage(file=str(ICON_PNG))
                self.iconphoto(True, self._icon_photo)
            except tk.TclError:
                pass

    def _setup_styles(self) -> None:
        style = ttk.Style(self)
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass
        style.configure("TCombobox", fieldbackground=INPUT_BG, background=BTN_BG, foreground=TEXT, arrowcolor=TEXT)
        style.map(
            "TCombobox",
            fieldbackground=[("readonly", INPUT_BG)],
            selectbackground=[("readonly", INPUT_BG)],
            selectforeground=[("readonly", TEXT)],
        )

    def _make_card(self, parent: tk.Widget, title: str | None = None, pad_y: int = 12, pad_x: int = 16) -> tk.Frame:
        outer = tk.Frame(parent, bg=BORDER, padx=1, pady=1)
        outer.pack(fill="x", pady=(0, 10))
        inner = tk.Frame(outer, bg=CARD, padx=pad_x, pady=pad_y)
        inner.pack(fill="x")
        if title:
            tk.Label(
                inner, text=title, bg=CARD, fg=TEXT, font=(FONT_UI, 10, "bold"), anchor="w"
            ).pack(fill="x", pady=(0, 8))
        return inner

    def _make_button(
        self,
        parent: tk.Widget,
        text: str,
        command,
        kind: str = "normal",
        pad_x: int = 12,
        pad_y: int = 7,
        font_size: int = 9,
    ) -> tk.Button:
        if kind == "primary":
            bg, hbg, fg, bold = ACCENT, ACCENT_HOVER, "#ffffff", True
        elif kind == "danger":
            bg, hbg, fg, bold = DANGER_BG, DANGER_HOVER, DANGER_FG, False
        elif kind == "ghost":
            bg, hbg, fg, bold = CARD, CARD_SOFT, MUTED, False
        else:
            bg, hbg, fg, bold = BTN_BG, BTN_HOVER, TEXT, False

        btn = tk.Button(
            parent,
            text=text,
            command=command,
            bg=bg,
            fg=fg,
            activebackground=hbg,
            activeforeground=fg,
            disabledforeground=DIM,
            relief="flat",
            bd=0,
            padx=pad_x,
            pady=pad_y,
            font=(FONT_UI, font_size, "bold" if bold else "normal"),
            cursor="hand2",
        )
        btn.bind("<Enter>", lambda _e: btn.configure(bg=hbg) if str(btn["state"]) != "disabled" else None)
        btn.bind("<Leave>", lambda _e: btn.configure(bg=bg))
        return btn

    def _make_pill(self, parent: tk.Widget, text: str) -> tk.Label:
        return tk.Label(
            parent, text=text, bg=CARD_SOFT, fg=MUTED, font=(FONT_UI, 8, "bold"), padx=10, pady=4
        )

    def _build_ui(self) -> None:
        self.root_wrap = tk.Frame(self, bg=BG, padx=20, pady=16)
        self.root_wrap.pack(fill="both", expand=True)

        # Header
        hdr = tk.Frame(self.root_wrap, bg=BG)
        hdr.pack(fill="x", pady=(0, 12))
        title_row = tk.Frame(hdr, bg=BG)
        title_row.pack(fill="x")
        tk.Label(title_row, text="●", bg=BG, fg=ACCENT, font=(FONT_UI, 14)).pack(side="left", padx=(0, 8))
        tk.Label(title_row, text="ActiveTrackingLantern", bg=BG, fg=TEXT, font=(FONT_UI, 17, "bold")).pack(side="left")
        tk.Label(
            title_row, text="  ZV-E1 · FW 2.02  ", bg=CARD_SOFT, fg=MUTED, font=(FONT_UI, 8, "bold"), pady=3
        ).pack(side="left", padx=(12, 0), pady=(3, 0))
        tk.Label(
            hdr,
            text="Standalone AF Tracking -> DJI RS Gimbal  ·  RAM-only (no phone, no cables during use)",
            bg=BG,
            fg=MUTED,
            font=(FONT_UI, 9),
            anchor="w",
        ).pack(fill="x", padx=(24, 0), pady=(2, 0))

        # Readiness pills
        strip = tk.Frame(self.root_wrap, bg=BG)
        strip.pack(fill="x", pady=(0, 12))
        self.pill_kit = self._make_pill(strip, "● Kit: ...")
        self.pill_kit.pack(side="left", padx=(0, 6))
        self.pill_zig = self._make_pill(strip, "● Zig: ...")
        self.pill_zig.pack(side="left", padx=(0, 6))
        self.pill_so = self._make_pill(strip, "● Payload: ...")
        self.pill_so.pack(side="left", padx=(0, 6))
        self._make_button(strip, "Re-check", self._action_autodetect, pad_x=10, pad_y=3, font_size=8).pack(side="right")

        # Main setup card
        main_card = self._make_card(self.root_wrap, "1. Gimbal Setup", pad_y=14, pad_x=16)

        mac_lbl_row = tk.Frame(main_card, bg=CARD)
        mac_lbl_row.pack(fill="x", pady=(0, 4))
        tk.Label(mac_lbl_row, text="Gimbal BLE MAC Address", bg=CARD, fg=MUTED, font=(FONT_UI, 9)).pack(side="left")
        self.mac_badge = tk.Label(mac_lbl_row, text="", bg=CARD, font=(FONT_UI, 8, "bold"))
        self.mac_badge.pack(side="right")

        mac_row = tk.Frame(main_card, bg=CARD)
        mac_row.pack(fill="x", pady=(0, 12))
        tk.Entry(
            mac_row,
            textvariable=self.mac_var,
            bg=INPUT_BG,
            fg=TEXT,
            insertbackground=TEXT,
            relief="flat",
            highlightthickness=1,
            highlightbackground=BORDER,
            highlightcolor=ACCENT,
            font=(FONT_MONO, 11),
        ).pack(side="left", fill="x", expand=True, ipady=6, padx=(0, 10))
        self.btn_scan = self._make_button(mac_row, "Scan Gimbal (BLE)", self._action_scan_gimbal, pad_x=14, pad_y=7)
        self.btn_scan.pack(side="left")

        opts_row = tk.Frame(main_card, bg=CARD)
        opts_row.pack(fill="x")
        cb_kw = dict(
            bg=CARD,
            fg=TEXT,
            selectcolor=INPUT_BG,
            activebackground=CARD,
            activeforeground=TEXT,
            font=(FONT_UI, 9),
        )
        tk.Checkbutton(opts_row, text="Native Menus (Target / Speed / On-Off)", variable=self.menu_var, **cb_kw).pack(
            side="left", padx=(0, 16)
        )
        tk.Checkbutton(opts_row, text="1-Click C2 Toggle", variable=self.c2_var, **cb_kw).pack(side="left")

        # Hero CTA row
        cta_row = tk.Frame(self.root_wrap, bg=BG)
        cta_row.pack(fill="x", pady=(2, 12))
        self.btn_oneclick = self._make_button(
            cta_row,
            "Build & Install on Camera",
            self._action_build_and_install,
            kind="primary",
            pad_x=20,
            pad_y=12,
            font_size=11,
        )
        self.btn_oneclick.pack(side="left", fill="x", expand=True, padx=(0, 8))
        self.btn_build = self._make_button(cta_row, "Build Only", self._action_build, pad_x=16, pad_y=12, font_size=10)
        self.btn_build.pack(side="left")

        # Clean User Status / "What to do next" Card (separated from Debug Logs!)
        self.info_outer = tk.Frame(self.root_wrap, bg=BORDER, padx=1, pady=1)
        self.info_outer.pack(fill="x", pady=(0, 10))
        self.info_card = tk.Frame(self.info_outer, bg=CARD, padx=16, pady=14)
        self.info_card.pack(fill="x")

        # Toggle bar for Advanced / Debug and Debug Log (both collapsed by default)
        toggles_bar = tk.Frame(self.root_wrap, bg=BG)
        toggles_bar.pack(fill="x", pady=(0, 6))
        self.adv_toggle_btn = self._make_button(
            toggles_bar,
            "▸  Advanced / Settings",
            self._toggle_advanced,
            kind="ghost",
            pad_x=12,
            pad_y=6,
            font_size=9,
        )
        self.adv_toggle_btn.pack(side="left", padx=(0, 6))
        self.log_toggle_btn = self._make_button(
            toggles_bar,
            "▸  Debug Log",
            self._toggle_log,
            kind="ghost",
            pad_x=12,
            pad_y=6,
            font_size=9,
        )
        self.log_toggle_btn.pack(side="left")

        # Collapsible Advanced / Settings body
        self.adv_outer = tk.Frame(self.root_wrap, bg=BORDER, padx=1, pady=1)
        adv_shell = tk.Frame(self.adv_outer, bg=CARD, padx=14, pady=10)
        adv_shell.pack(fill="x")

        r_kit = tk.Frame(adv_shell, bg=CARD)
        r_kit.pack(fill="x", pady=(0, 6))
        tk.Label(r_kit, text="Arcane Lantern Kit:", bg=CARD, fg=MUTED, width=16, anchor="w", font=(FONT_UI, 9)).pack(side="left")
        tk.Entry(
            r_kit, textvariable=self.kit_var, bg=INPUT_BG, fg=TEXT, insertbackground=TEXT,
            relief="flat", highlightthickness=1, highlightbackground=BORDER, highlightcolor=ACCENT,
            font=(FONT_MONO, 8),
        ).pack(side="left", fill="x", expand=True, ipady=4, padx=(0, 6))
        self._make_button(r_kit, "Browse...", self._browse_kit, pad_x=10, pad_y=4, font_size=8).pack(side="left")

        r_zig = tk.Frame(adv_shell, bg=CARD)
        r_zig.pack(fill="x", pady=(0, 8))
        tk.Label(r_zig, text="Zig Compiler:", bg=CARD, fg=MUTED, width=16, anchor="w", font=(FONT_UI, 9)).pack(side="left")
        tk.Entry(
            r_zig, textvariable=self.zig_var, bg=INPUT_BG, fg=TEXT, insertbackground=TEXT,
            relief="flat", highlightthickness=1, highlightbackground=BORDER, highlightcolor=ACCENT,
            font=(FONT_MONO, 8),
        ).pack(side="left", fill="x", expand=True, ipady=4, padx=(0, 6))
        self._make_button(r_zig, "Browse...", self._browse_zig, pad_x=10, pad_y=4, font_size=8).pack(side="left", padx=(0, 6))
        self._make_button(r_zig, "Get Zig", self._open_zig_download, pad_x=10, pad_y=4, font_size=8).pack(side="left")

        r_stage = tk.Frame(adv_shell, bg=CARD)
        r_stage.pack(fill="x", pady=(0, 8))
        tk.Label(r_stage, text="Payload Stage:", bg=CARD, fg=MUTED, width=16, anchor="w", font=(FONT_UI, 9)).pack(side="left")
        self.stage_combo = ttk.Combobox(r_stage, values=[l for _, l in STAGES], state="readonly", width=42)
        idx = next((i for i, (c, _) in enumerate(STAGES) if c == self.stage_var.get()), 0)
        self.stage_combo.current(idx)
        self.stage_combo.bind("<<ComboboxSelected>>", self._on_stage_change)
        self.stage_combo.pack(side="left", padx=(0, 10))
        self.ping_cb = tk.Checkbutton(r_stage, text="Send Ping (Stage 3)", variable=self.ping_var, **cb_kw)
        self.ping_cb.pack(side="left")

        r_dbg = tk.Frame(adv_shell, bg=CARD)
        r_dbg.pack(fill="x")
        self.btn_send = self._make_button(r_dbg, "Install Existing .so", self._action_send, pad_x=10, pad_y=5, font_size=8)
        self.btn_send.pack(side="left", padx=(0, 6))
        self.btn_dry = self._make_button(r_dbg, "Dry Run", lambda: self._action_deploy("dry"), pad_x=10, pad_y=5, font_size=8)
        self.btn_dry.pack(side="left", padx=(0, 6))
        self.btn_poll = self._make_button(r_dbg, "Poll Log", lambda: self._action_deploy("poll"), pad_x=10, pad_y=5, font_size=8)
        self.btn_poll.pack(side="left", padx=(0, 6))
        self.btn_clear_cam = self._make_button(r_dbg, "Clear Camera Log", lambda: self._action_deploy("clear"), pad_x=10, pad_y=5, font_size=8)
        self.btn_clear_cam.pack(side="left", padx=(0, 6))
        self.btn_remove = self._make_button(
            r_dbg, "Remove libJit.so", lambda: self._action_deploy("remove"), kind="danger", pad_x=10, pad_y=5, font_size=8
        )
        self.btn_remove.pack(side="left")

        self.action_buttons = [
            self.btn_oneclick, self.btn_build, self.btn_scan,
            self.btn_send, self.btn_dry, self.btn_poll, self.btn_clear_cam, self.btn_remove,
        ]

        # Collapsible Debug Log drawer
        self.log_outer = tk.Frame(self.root_wrap, bg=BORDER, padx=1, pady=1)
        log_card = tk.Frame(self.log_outer, bg=CARD, padx=14, pady=10)
        log_card.pack(fill="both", expand=True)

        log_hdr = tk.Frame(log_card, bg=CARD)
        log_hdr.pack(fill="x", pady=(0, 6))
        tk.Label(log_hdr, text="Technical Debug Log", bg=CARD, fg=MUTED, font=(FONT_UI, 9, "bold")).pack(side="left")
        self._make_button(log_hdr, "Clear", self._clear_log, kind="ghost", pad_x=8, pad_y=2, font_size=8).pack(side="right")

        self.log = scrolledtext.ScrolledText(
            log_card,
            bg=INPUT_BG,
            fg=TEXT,
            insertbackground=TEXT,
            relief="flat",
            font=(FONT_MONO, 8),
            wrap="word",
            height=11,
        )
        self.log.pack(fill="both", expand=True)
        self.log.tag_config("ok", foreground=SUCCESS)
        self.log.tag_config("err", foreground=ERROR)
        self.log.tag_config("info", foreground=ACCENT)
        self.log.tag_config("muted", foreground=MUTED)
        self.log.configure(state="disabled")

        # Footer
        self.footer = tk.Frame(self.root_wrap, bg=BG)
        self.footer.pack(side="bottom", fill="x", pady=(8, 0))
        self.status_dot = tk.Label(self.footer, text="●", bg=BG, fg=SUCCESS, font=(FONT_UI, 9))
        self.status_dot.pack(side="left", padx=(0, 5))
        tk.Label(self.footer, textvariable=self.status_var, bg=BG, fg=MUTED, font=(FONT_UI, 9), anchor="w").pack(side="left")
        tk.Label(
            self.footer,
            text="RAM-only · Pull battery ~10 s to revert to stock",
            bg=BG,
            fg=DIM,
            font=(FONT_UI, 8),
            anchor="e",
        ).pack(side="right")

    # ---- Clean user-facing status card views ----

    def _clear_info_card(self, border: str, bg: str) -> None:
        self.info_outer.configure(bg=border)
        self.info_card.configure(bg=bg)
        for child in self.info_card.winfo_children():
            child.destroy()

    def _show_ready_panel(self) -> None:
        self._clear_info_card(BORDER, CARD)
        tk.Label(
            self.info_card, text="Before You Install", bg=CARD, fg=TEXT, font=(FONT_UI, 10, "bold"), anchor="w"
        ).pack(fill="x", pady=(0, 6))
        steps = [
            "1.  Pair your DJI gimbal with the ZV-E1 once using the camera's Bluetooth menu.",
            "2.  Connect the ZV-E1 to this computer via USB and turn it on.",
            "3.  Select or scan your gimbal's BLE MAC above, then click Build & Install on Camera.",
        ]
        for line in steps:
            tk.Label(self.info_card, text=line, bg=CARD, fg=MUTED, font=(FONT_UI, 9), anchor="w").pack(fill="x", pady=1)

    def _show_running_panel(self, title: str, detail: str) -> None:
        self._clear_info_card(ACCENT, CARD)
        tk.Label(
            self.info_card, text=f"●  {title}", bg=CARD, fg=ACCENT, font=(FONT_UI, 11, "bold"), anchor="w"
        ).pack(fill="x", pady=(0, 4))
        self.running_detail_lbl = tk.Label(
            self.info_card, text=detail, bg=CARD, fg=MUTED, font=(FONT_UI, 9), anchor="w"
        )
        self.running_detail_lbl.pack(fill="x")

    def _update_running_detail(self, detail: str) -> None:
        lbl = getattr(self, "running_detail_lbl", None)
        if lbl is not None and lbl.winfo_exists():
            lbl.configure(text=detail)

    def _show_installed_panel(self, size_bytes: int | None = None, stage: int = 4) -> None:
        self._clear_info_card(SUCCESS_BORDER, SUCCESS_BG)
        sz_info = f" ({size_bytes / 1024:.1f} KB)" if size_bytes else ""
        if stage != 4:
            tk.Label(
                self.info_card,
                text=f"✓  Debug Stage {stage} Loaded{sz_info}",
                bg=SUCCESS_BG,
                fg=SUCCESS,
                font=(FONT_UI, 11, "bold"),
                anchor="w",
            ).pack(fill="x", pady=(0, 4))
            tk.Label(
                self.info_card,
                text="This is a debug stage (no tracking menus). Switch to Stage 4 under Advanced / Settings for full Active Track.",
                bg=SUCCESS_BG,
                fg=TEXT,
                font=(FONT_UI, 9),
                anchor="w",
                justify="left",
                wraplength=680,
            ).pack(fill="x")
            return

        tk.Label(
            self.info_card,
            text=f"✓  Installed & Ready{sz_info} — You Can Unplug USB Now!",
            bg=SUCCESS_BG,
            fg=SUCCESS,
            font=(FONT_UI, 11, "bold"),
            anchor="w",
        ).pack(fill="x", pady=(0, 8))

        guide = [
            ("Where to find the settings:", True),
            ("   Menu  ->  Setup  ->  Display Option", False),
            ("   •  Active Track Target   (Touch + Subject / Touch Only / Subject Only)", False),
            ("   •  Active Track Speed    (Slow / Standard / Fast)", False),
            ("   •  Active Track On/Off   (Off / On)", False),
            ("Optional 1-click button:", True),
            ("   Menu  ->  Setup  ->  Operation Customize  ->  Custom Key/Dial Set.", False),
            ("   Assign 'Active Track On/Off' to any button (e.g. C2) for instant toggling.", False),
            ("Reset to stock anytime:", True),
            ("   Normal power off/on keeps it active. Pull the battery for ~10 s to fully remove it.", False),
        ]
        for text, is_hdr in guide:
            tk.Label(
                self.info_card,
                text=text,
                bg=SUCCESS_BG,
                fg=TEXT if is_hdr else "#b7d3c2",
                font=(FONT_UI, 9, "bold" if is_hdr else "normal"),
                anchor="w",
            ).pack(fill="x", pady=(5 if is_hdr and text != guide[0][0] else 1, 0))

    def _show_error_panel(self, title: str, detail: str) -> None:
        self._clear_info_card(ERROR_BORDER, ERROR_BG)
        top = tk.Frame(self.info_card, bg=ERROR_BG)
        top.pack(fill="x", pady=(0, 4))
        tk.Label(
            top, text=f"✕  {title}", bg=ERROR_BG, fg=ERROR, font=(FONT_UI, 11, "bold"), anchor="w"
        ).pack(side="left")
        self._make_button(top, "Open Debug Log", self._ensure_log_open, pad_x=10, pad_y=4, font_size=8).pack(side="right")
        tk.Label(
            self.info_card,
            text=detail,
            bg=ERROR_BG,
            fg="#f5c6cb",
            font=(FONT_UI, 9),
            anchor="w",
            justify="left",
            wraplength=680,
        ).pack(fill="x")

    # ---- Expanders ----

    def _resize_for_drawers(self) -> None:
        h = 620
        if self.adv_open:
            h += 150
        if self.log_open:
            h += 210
        w = max(self.winfo_width(), 760)
        self.geometry(f"{w}x{h}")

    def _toggle_advanced(self) -> None:
        self.adv_open = not self.adv_open
        if self.adv_open:
            self.adv_toggle_btn.configure(text="▾  Advanced / Settings")
            self.adv_outer.pack(fill="x", pady=(0, 8), before=self.footer)
        else:
            self.adv_toggle_btn.configure(text="▸  Advanced / Settings")
            self.adv_outer.pack_forget()
        self._resize_for_drawers()

    def _toggle_log(self) -> None:
        self.log_open = not self.log_open
        if self.log_open:
            self.log_toggle_btn.configure(text="▾  Debug Log")
            self.log_outer.pack(fill="both", expand=True, before=self.footer)
        else:
            self.log_toggle_btn.configure(text="▸  Debug Log")
            self.log_outer.pack_forget()
        self._resize_for_drawers()

    def _ensure_log_open(self) -> None:
        if not self.log_open:
            self._toggle_log()

    # ---- Misc handlers ----

    def _on_stage_change(self, _evt=None) -> None:
        idx = self.stage_combo.current()
        if 0 <= idx < len(STAGES):
            self.stage_var.set(STAGES[idx][0])

    def _browse_kit(self) -> None:
        path = filedialog.askdirectory(title="Select zve1-open-gate-test platform folder (e.g. windows or macos)")
        if path:
            self.kit_var.set(path)
            self._save_current_config()

    def _browse_zig(self) -> None:
        path = filedialog.askopenfilename(
            title="Select Zig compiler executable",
            filetypes=[("Zig executable", "zig.exe zig"), ("All files", "*.*")],
        )
        if path:
            self.zig_var.set(path)
            self._save_current_config()

    def _open_zig_download(self) -> None:
        webbrowser.open("https://ziglang.org/download/")

    def _refresh_status(self) -> None:
        kit_ok, kit_msg = is_valid_kit_dir(self.kit_var.get())
        self.pill_kit.configure(text=f"● Kit: {kit_msg}", fg=SUCCESS if kit_ok else WARN)

        zig_ok, zig_msg = is_valid_zig(self.zig_var.get())
        self.pill_zig.configure(text=f"● Zig: {zig_msg}", fg=SUCCESS if zig_ok else WARN)

        stage = int(self.stage_var.get() or "4")
        mac = self.mac_var.get().strip()
        if stage < 3:
            self.mac_badge.configure(text=f"Optional for Stage {stage}", fg=DIM)
        elif not mac:
            self.mac_badge.configure(text="Enter or scan your gimbal's MAC", fg=WARN)
        elif MAC_RE.match(mac):
            self.mac_badge.configure(text="Valid MAC ✓", fg=SUCCESS)
        else:
            self.mac_badge.configure(text="Expected aa:bb:cc:dd:ee:ff", fg=ERROR)

        self.ping_cb.configure(state="normal" if stage == 3 else "disabled")

    def _refresh_payload_info(self) -> None:
        if DEFAULT_SO.is_file():
            data = DEFAULT_SO.read_bytes()
            sz = len(data)
            sha = hashlib.sha256(data).hexdigest()[:8]
            self.pill_so.configure(
                text=f"● Payload: {sz / 1024:.1f} KB ({sha})",
                fg=SUCCESS if sz <= LIB_MAX else ERROR,
            )
        else:
            self.pill_so.configure(text="● Payload: Not built", fg=MUTED)

    def _log_autodetect_summary(self) -> None:
        kit_ok, kit_msg = is_valid_kit_dir(self.kit_var.get())
        zig_ok, zig_msg = is_valid_zig(self.zig_var.get())
        self._log(f"[init] Kit: {self.kit_var.get() if kit_ok else kit_msg}\n", "muted")
        self._log(f"[init] Zig: {self.zig_var.get() if zig_ok else zig_msg}\n", "muted")

    def _action_autodetect(self) -> None:
        kit = detect_kit_dir("")
        zig = detect_zig("")
        if kit:
            self.kit_var.set(kit)
        if zig:
            self.zig_var.set(zig)
        self._refresh_status()
        self._refresh_payload_info()
        self._save_current_config()
        self._log("\n=== Environment Check ===\n", "info")
        self._log_autodetect_summary()

    def _save_current_config(self) -> None:
        save_config(
            {
                "kit_dir": self.kit_var.get().strip(),
                "zig_path": self.zig_var.get().strip(),
                "gimbal_mac": self.mac_var.get().strip(),
                "active_track_menu": bool(self.menu_var.get()),
                "c2_toggle": bool(self.c2_var.get()),
                "send_ping": bool(self.ping_var.get()),
                "stage": self.stage_var.get(),
            }
        )

    def _log(self, text: str, tag: str | None = None) -> None:
        self.log.configure(state="normal")
        if tag:
            self.log.insert("end", text, tag)
        else:
            self.log.insert("end", text)
        self.log.see("end")
        self.log.configure(state="disabled")

    def _clear_log(self) -> None:
        self.log.configure(state="normal")
        self.log.delete("1.0", "end")
        self.log.configure(state="disabled")

    def _set_busy(self, busy: bool, status: str, dot_color: str = ACCENT) -> None:
        self.busy = busy
        self.status_var.set(status)
        self.status_dot.configure(fg=dot_color)
        state = "disabled" if busy else "normal"
        for btn in self.action_buttons:
            btn.configure(state=state)

    def _run_command(self, label: str, cmd: list[str], cwd: Path, on_done=None, show_progress: bool = False) -> None:
        if self.busy:
            return
        self._save_current_config()
        self._set_busy(True, f"{label}...", ACCENT)
        if show_progress:
            self._show_running_panel(label, "Starting...")
        self._log(f"\n=== {label} ===\n", "info")

        def worker() -> None:
            env = os.environ.copy()
            env["PYTHONIOENCODING"] = "utf-8"
            env["PYTHONUNBUFFERED"] = "1"
            cflags = getattr(subprocess, "CREATE_NO_WINDOW", 0) if os.name == "nt" else 0
            rc = -1
            try:
                proc = subprocess.Popen(
                    cmd,
                    cwd=str(cwd),
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    env=env,
                    creationflags=cflags,
                )
                self.current_proc = proc
                assert proc.stdout is not None
                for raw in proc.stdout:
                    self.after(0, self._log, _format_log_line(raw))
                    if show_progress:
                        step = _friendly_step_from_line(raw)
                        if step:
                            self.after(0, self._update_running_detail, step)
                rc = proc.wait()
            except Exception as exc:
                self.after(0, self._log, f"ERROR: {exc}\n", "err")
            finally:
                self.current_proc = None

            def finish() -> None:
                if rc == 0:
                    self._log(f"--- {label}: OK ---\n", "ok")
                    self._set_busy(False, f"{label} complete", SUCCESS)
                else:
                    self._log(f"--- {label}: FAILED (exit {rc}) ---\n", "err")
                    self._set_busy(False, f"{label} failed (exit {rc})", ERROR)
                    self._show_error_panel(
                        f"{label} Failed",
                        f"Process exited with code {rc}. Check the Debug Log for details.",
                    )
                self._refresh_payload_info()
                if on_done:
                    on_done(rc)

            self.after(0, finish)

        threading.Thread(target=worker, daemon=True).start()

    def _validate_build_inputs(self) -> tuple[str, int, list[str]] | None:
        zig_str = self.zig_var.get().strip()
        if not is_valid_zig(zig_str)[0]:
            messagebox.showerror("Zig Not Found", "Select a valid Zig 0.13+ executable under Advanced / Settings.")
            return None

        stage = int(self.stage_var.get() or "4")
        flags = [f"-DSTAGE={stage}", f"-DRUN_SECONDS={PERMANENT_RUN_SECONDS}"]
        if stage >= 3:
            mac = self.mac_var.get().strip()
            if not MAC_RE.match(mac):
                messagebox.showerror("Gimbal MAC Missing", "Enter or scan your gimbal's BLE MAC (aa:bb:cc:dd:ee:ff).")
                return None
            for i, part in enumerate(mac.split(":")):
                flags.append(f"-DMAC{i}=0x{part}")
        if self.c2_var.get():
            flags.append("-DC2_TOGGLE=1")
        if self.menu_var.get():
            flags.append("-DACTIVE_TRACK_MENU=1")
        if stage == 3 and self.ping_var.get():
            flags.append("-DSEND_PING=1")
        return zig_str, stage, flags

    def _build_cmd(self, zig_str: str, flags: list[str]) -> list[str]:
        return [
            zig_str, "cc",
            "--target=aarch64-linux-gnu.2.25",
            "-shared", "-fPIC", "-nostdlib", "-ffreestanding", "-fno-builtin",
            "-fno-stack-protector", "-Os", "-s",
            "-Wall", "-Wextra", "-Werror", "-Wno-unused-function",
            *flags,
            "takeover_probe.c",
            "-o", "takeover_probe.so",
        ]

    def _action_build_and_install(self) -> None:
        validated = self._validate_build_inputs()
        if not validated:
            return
        kit_str = self.kit_var.get().strip()
        kit_ok, kit_msg = is_valid_kit_dir(kit_str)
        if not kit_ok:
            messagebox.showerror("Kit Not Ready", f"Check your zve1-open-gate-test folder under Advanced / Settings.\n({kit_msg})")
            return

        zig_str, stage, flags = validated
        stage_note = "" if stage == 4 else f"\n(Using debug Stage {stage} selected in Advanced / Settings.)"
        if not messagebox.askyesno(
            "Build & Install on Camera",
            f"Build Stage {stage} and install it to your Sony ZV-E1 (FW {FIRMWARE})?{stage_note}\n\n"
            "Make sure the camera is powered on and connected via USB.\n"
            "Everything runs in RAM only (no firmware writes).",
        ):
            return

        def after_build(rc: int) -> None:
            if rc != 0 or not DEFAULT_SO.is_file():
                return
            sz = DEFAULT_SO.stat().st_size
            if sz > LIB_MAX:
                self._log(f"ERROR: payload is {sz:,} bytes (over {LIB_MAX:,}-byte limit).\n", "err")
                self._show_error_panel("Payload Too Large", f"Built file is {sz:,} bytes (limit is {LIB_MAX:,} bytes).")
                return
            self._action_deploy("send", confirm=False, stage_hint=stage)

        self._run_command(
            f"Building payload (Stage {stage})",
            self._build_cmd(zig_str, flags),
            PAYLOAD_DIR,
            on_done=after_build,
            show_progress=True,
        )

    def _action_build(self) -> None:
        validated = self._validate_build_inputs()
        if not validated:
            return
        zig_str, stage, flags = validated

        def after_build(rc: int) -> None:
            if rc == 0 and DEFAULT_SO.is_file():
                sz = DEFAULT_SO.stat().st_size
                self._clear_info_card(SUCCESS_BORDER, SUCCESS_BG)
                tk.Label(
                    self.info_card,
                    text=f"✓  Build Complete ({sz / 1024:.1f} KB / {LIB_MAX / 1024:.1f} KB max)",
                    bg=SUCCESS_BG,
                    fg=SUCCESS,
                    font=(FONT_UI, 10, "bold"),
                    anchor="w",
                ).pack(fill="x", pady=(0, 3))
                tk.Label(
                    self.info_card,
                    text="payload/takeover_probe.so is ready. Connect your ZV-E1 via USB and click 'Build & Install on Camera' (or 'Install Existing .so' under Advanced).",
                    bg=SUCCESS_BG,
                    fg="#b7d3c2",
                    font=(FONT_UI, 9),
                    anchor="w",
                    wraplength=680,
                    justify="left",
                ).pack(fill="x")

        self._run_command(
            f"Building payload (Stage {stage})",
            self._build_cmd(zig_str, flags),
            PAYLOAD_DIR,
            on_done=after_build,
            show_progress=True,
        )

    def _action_send(self) -> None:
        if not DEFAULT_SO.is_file():
            messagebox.showwarning("No Payload", "Build payload/takeover_probe.so first.")
            return
        self._action_deploy("send", confirm=True, stage_hint=int(self.stage_var.get() or "4"))

    def _action_deploy(self, mode: str, confirm: bool = True, stage_hint: int = 4) -> None:
        kit_str = self.kit_var.get().strip()
        kit_ok, kit_msg = is_valid_kit_dir(kit_str)
        if not kit_ok:
            messagebox.showerror("Kit Not Ready", f"Check your zve1-open-gate-test folder under Advanced / Settings.\n({kit_msg})")
            return
        kit_dir = Path(kit_str).expanduser().resolve()
        py = find_kit_python(kit_dir)
        assert py is not None

        if mode in ("dry", "send") and not DEFAULT_SO.is_file():
            messagebox.showwarning("No Payload", "Build payload/takeover_probe.so first.")
            return

        if confirm and mode == "send":
            if not messagebox.askyesno(
                "Install on Camera",
                f"Upload existing payload/takeover_probe.so to your ZV-E1 (FW {FIRMWARE})?\n\n"
                "Make sure the camera is powered on and connected via USB.",
            ):
                return
        if mode == "remove":
            if not messagebox.askyesno(
                "Remove Leftover libJit.so",
                "Remove /tmp/jiritsu/libJit.so from the camera if its SHA-256 matches your local payload?",
            ):
                return

        if mode in ("dry", "poll", "clear", "remove"):
            self._ensure_log_open()

        flag_map = {
            "dry": ["--send"],
            "send": ["--send", "--go", "--firmware-shown", FIRMWARE],
            "poll": ["--poll", "--go", "--firmware-shown", FIRMWARE],
            "clear": ["--clear", "--go", "--firmware-shown", FIRMWARE],
            "remove": ["--remove-lib", "--go", "--firmware-shown", FIRMWARE],
        }
        label_map = {
            "dry": "Dry Run",
            "send": "Installing on ZV-E1",
            "poll": "Poll Camera Log",
            "clear": "Clear Camera Log",
            "remove": "Remove Leftover libJit.so",
        }
        cmd = [
            str(py), "-I", "-B", str(DEPLOY_SCRIPT),
            "--kit-dir", str(kit_dir),
            "--lib", str(DEFAULT_SO),
            *flag_map[mode],
        ]

        def after_deploy(rc: int) -> None:
            if rc == 0 and mode == "send":
                sz = DEFAULT_SO.stat().st_size if DEFAULT_SO.is_file() else None
                self._show_installed_panel(size_bytes=sz, stage=stage_hint)

        self._run_command(
            label_map[mode],
            cmd,
            kit_dir,
            on_done=after_deploy,
            show_progress=(mode == "send"),
        )

    def _action_scan_gimbal(self) -> None:
        if importlib.util.find_spec("bleak") is None:
            if not messagebox.askyesno(
                "BLE Scanner Dependency Missing",
                "Scanning requires the optional Python package 'bleak'.\n\n"
                "Install 'bleak' now via pip?\n\n"
                "(Or look up the MAC with 'nRF Connect' on Android.)",
            ):
                return
            self._ensure_log_open()
            self._run_command(
                "Install bleak",
                [sys.executable, "-m", "pip", "install", "bleak"],
                REPO_ROOT,
                on_done=lambda rc: self.after(0, self._open_scan_dialog) if rc == 0 else None,
            )
            return
        self._open_scan_dialog()

    def _open_scan_dialog(self) -> None:
        dlg = tk.Toplevel(self)
        dlg.title("Scan for DJI Gimbal (BLE)")
        dlg.geometry("560x380")
        dlg.configure(bg=BG)
        dlg.transient(self)
        dlg.grab_set()

        wrap = tk.Frame(dlg, bg=BG, padx=16, pady=14)
        wrap.pack(fill="both", expand=True)

        tk.Label(
            wrap,
            text="Turn on your DJI gimbal (RS 3 Mini / RS 4) and keep it nearby.",
            bg=BG,
            fg=TEXT,
            font=(FONT_UI, 10, "bold"),
            anchor="w",
        ).pack(fill="x")
        status_lbl = tk.Label(wrap, text="Scanning (6 s)...", bg=BG, fg=MUTED, font=(FONT_UI, 9), anchor="w")
        status_lbl.pack(fill="x", pady=(2, 8))

        frame_list = tk.Frame(wrap, bg=BORDER, padx=1, pady=1)
        frame_list.pack(fill="both", expand=True, pady=(0, 10))
        listbox = tk.Listbox(
            frame_list,
            bg=INPUT_BG,
            fg=TEXT,
            selectbackground=ACCENT,
            selectforeground="#ffffff",
            relief="flat",
            font=(FONT_MONO, 9),
            activestyle="none",
        )
        listbox.pack(fill="both", expand=True)

        devices: list[dict] = []

        def use_selected(_evt=None) -> None:
            sel = listbox.curselection()
            if not sel:
                return
            item = devices[sel[0]]
            if not item["valid_mac"]:
                messagebox.showwarning(
                    "Not a Raw MAC Address",
                    f"Your OS returned '{item['mac']}' instead of a raw BLE MAC.\n\n"
                    "macOS hides real BLE MAC addresses; use nRF Connect on Android or a Windows PC.",
                    parent=dlg,
                )
                return
            self.mac_var.set(item["mac"].lower())
            self._save_current_config()
            self._log(f"[ble-scan] Selected {item['name']} -> {item['mac'].lower()}\n", "ok")
            dlg.destroy()

        listbox.bind("<Double-Button-1>", use_selected)

        btn_row = tk.Frame(wrap, bg=BG)
        btn_row.pack(fill="x")
        btn_use = self._make_button(btn_row, "Use Selected MAC", use_selected, kind="primary", pad_x=14, pad_y=6)
        btn_use.pack(side="left", padx=(0, 8))
        btn_rescan = self._make_button(btn_row, "Rescan", lambda: start_scan(), pad_x=12, pad_y=6)
        btn_rescan.pack(side="left")
        self._make_button(btn_row, "Close", dlg.destroy, pad_x=12, pad_y=6).pack(side="right")

        def start_scan() -> None:
            btn_rescan.configure(state="disabled")
            btn_use.configure(state="disabled")
            status_lbl.configure(text="Scanning for Bluetooth LE devices (6 s)...", fg=MUTED)
            listbox.delete(0, "end")
            devices.clear()

            def worker() -> None:
                err_msg = ""
                found_items: list[dict] = []
                try:
                    found_items = _scan_ble_devices(timeout=6.0)
                except Exception as exc:
                    err_msg = str(exc)

                def finish() -> None:
                    if not dlg.winfo_exists():
                        return
                    btn_rescan.configure(state="normal")
                    if err_msg:
                        status_lbl.configure(text=f"Scan failed: {err_msg}", fg=ERROR)
                        self._log(f"[ble-scan] ERROR: {err_msg}\n", "err")
                        return
                    devices.extend(found_items)
                    if not devices:
                        status_lbl.configure(text="No named BLE devices found. Is Bluetooth on?", fg=WARN)
                        return
                    dji_indices: list[int] = []
                    for idx, item in enumerate(devices):
                        tag = "[DJI]" if item["is_dji"] else "     "
                        listbox.insert("end", f"{tag}  {item['mac']:<17}  {item['rssi']:>4} dBm  {item['name']}")
                        if item["is_dji"]:
                            listbox.itemconfig(idx, fg=SUCCESS)
                            dji_indices.append(idx)
                    btn_use.configure(state="normal")
                    if dji_indices:
                        listbox.selection_set(dji_indices[0])
                        listbox.see(dji_indices[0])
                        status_lbl.configure(
                            text=f"Found {len(devices)} device(s) ({len(dji_indices)} DJI match). Double-click to select.",
                            fg=SUCCESS,
                        )
                    else:
                        status_lbl.configure(
                            text=f"Found {len(devices)} device(s) (no DJI match yet). Is the gimbal powered on?",
                            fg=WARN,
                        )

                dlg.after(0, finish)

            threading.Thread(target=worker, daemon=True).start()

        start_scan()

    def _on_close(self) -> None:
        if self.busy and self.current_proc is not None:
            if not messagebox.askyesno("Operation Running", "A build or camera transfer is still running. Close anyway?"):
                return
        self._save_current_config()
        self.destroy()


def main() -> None:
    app = InstallerApp()
    app.mainloop()


if __name__ == "__main__":
    main()
