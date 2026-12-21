#!/usr/bin/env python3
"""Optional deployment wrapper for ActiveTrackingLantern (GPL-3.0).

This script contains NO code from Arcane Lantern's zve1-open-gate-test kit.
Instead, it dynamically imports the kit's GPL-3.0 Python harness modules
(ct1_common, ct6_level1_run, zv_run, ct1_stage2_service) from the directory
specified by the KIT_DIR environment variable (or --kit-dir).

Because loading a library starts a background thread inside the camera process
and returns immediately from SET_FILE2, sending and polling are separate
service-mode sessions:

  --send        Verify FW 2.02, upload payload as libJit.so (write + load),
                then unlink it immediately (code stays resident in RAM).
  --poll        Open a fresh session and print the result file written by the
                background thread (/tmp_wbshd/zve1_takeover_result.txt).
  --clear       Delete the result file on the camera RAM disk.
  --remove-lib  Remove a leftover libJit.so ONLY if its SHA-256 matches the
                selected local payload (or an explicitly supplied --allow-sha256).

Environment variables:
  KIT_DIR              Path to your local zve1-open-gate-test platform folder
                       (e.g. .../zve1-open-gate-test/windows or .../macos).
  ACTIVE_TRACK_LIB     Payload path (default: payload/takeover_probe.so).
  ACTIVE_TRACK_RESULT  Service-partition-relative result path
                       (default: ../../tmp_wbshd/zve1_takeover_result.txt).

Dry run (no USB traffic):
  python tools/deploy_with_kit.py --send

Live run (requires --go --firmware-shown 2.02):
  python tools/deploy_with_kit.py --send --go --firmware-shown 2.02
"""
import argparse
import os
import sys
from pathlib import Path

FIRMWARE = "2.02"
REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_LIB = REPO_ROOT / "payload" / "takeover_probe.so"
DEFAULT_RESULT = "../../tmp_wbshd/zve1_takeover_result.txt"


def resolve_camera_tests_dir(kit_dir: Path) -> Path:
    """Accept either <kit>/<platform> or <kit>/<platform>/tools/camera_tests."""
    candidates = [
        kit_dir / "tools" / "camera_tests",
        kit_dir,
    ]
    for cand in candidates:
        if (cand / "CT1_usb_first_contact" / "ct1_common.py").is_file():
            return cand
    sys.exit(
        f"ERROR: Could not find CT1_usb_first_contact/ct1_common.py under KIT_DIR={kit_dir}\n"
        "Set KIT_DIR to your local zve1-open-gate-test platform folder "
        "(e.g. .../zve1-open-gate-test/windows or .../zve1-open-gate-test/macos)."
    )


def load_kit_modules(kit_dir: Path):
    camera_tests = resolve_camera_tests_dir(kit_dir)
    for rel in (
        "CT1_usb_first_contact",
        "CT6_memory_read_check",
        "CT6_memory_read_check/helper_zv",
        "CT6_memory_read_check/helper",
    ):
        sys.path.insert(0, str(camera_tests / rel))

    import ct1_common as c                  # noqa: E402
    import ct6_level1_run as R              # noqa: E402
    import zv_run as Z                      # noqa: E402
    import ct1_stage2_service as service    # noqa: E402

    return c, R, Z, service


def allow_result_delete(R):
    # The kit's Guard only allows one delete of RESULT_PATH, gated by
    # allow_result_delete. We delete our own result path here.
    if R.GUARDS:
        R.GUARDS[-1].allow_result_delete = True


def body_send(c, R, Z, session, camera, out, lib_path: Path):
    Z.known_answer(session, camera)
    there, _ = R.read(camera, R.LIB_PATH)
    if there:
        raise c.StopTest("a libJit.so is already on the service partition; nothing was written")
    R.select(camera, R.LIB_PATH)
    session.say("Sending %s (%d bytes)" % (lib_path.name, len(R.LIB_BYTES)))
    out["write_status"], _ = R.command(camera, R.SET_FILE2, b"\x00\xff\x00" + R.LIB_BYTES)
    session.say(
        "Write and load: status %s - background thread is now running on the camera"
        % R.text(out["write_status"])
    )
    R.remove(session, camera, out)  # safe: Linux keeps the mapped code resident after unlink


def body_poll(R, Z, session, camera, out, result_path: bytes):
    Z.known_answer(session, camera)
    there, data = R.read(camera, result_path)
    out["result_there"] = there
    out["result"] = data.decode("latin-1", "replace")
    if there:
        session.say("Result so far:\n%s" % out["result"])
    else:
        session.say("No result file yet (thread may not have started yet).")


def body_clear(R, Z, session, camera, out, result_path: bytes):
    Z.known_answer(session, camera)
    there, _ = R.read(camera, result_path)
    if not there:
        session.say("No result file to clear")
        return
    R.select(camera, result_path)
    allow_result_delete(R)
    out["clear_status"], _ = R.command(camera, R.FILE_DELETE2, b"\x00\xff")
    session.say("Delete request: status %s" % R.text(out["clear_status"]))


def body_remove_lib(c, R, Z, session, camera, out, lib_path: Path, extra_hashes: set):
    Z.known_answer(session, camera)
    there, data = R.read(camera, R.LIB_PATH)
    out["left_there"] = there
    if not there:
        session.say("No libJit.so on the service partition: nothing to remove")
        return
    sha = c.sha256(data)
    out["left_sha256"], out["left_bytes"] = sha, len(data)
    allowed = {h.lower() for h in extra_hashes if h}
    if lib_path.is_file():
        allowed.add(c.sha256(lib_path.read_bytes()).lower())
    if sha.lower() not in allowed:
        raise c.StopTest(
            "libJit.so on camera (SHA-256 %s) does not match local payload or --allow-sha256. Left alone."
            % sha
        )
    R.select(camera, R.LIB_PATH)
    out["remove_status"], _ = R.command(camera, R.FILE_DELETE2, b"\x00\xff")
    session.say(
        "Removed leftover %d-byte library (SHA-256 %s...): status %s"
        % (len(data), sha[:16], R.text(out["remove_status"]))
    )
    out["still_there"], _ = R.read(camera, R.LIB_PATH)
    session.say("Still on the service partition: %s" % ("YES" if out["still_there"] else "no"))


def parse_args():
    parser = argparse.ArgumentParser(
        description="Optional ActiveTrackingLantern deploy wrapper for Arcane Lantern's zve1-open-gate-test kit."
    )
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--send", action="store_true", help="Upload and load payload, then unlink libJit.so.")
    mode.add_argument("--poll", action="store_true", help="Read result file from camera RAM disk.")
    mode.add_argument("--clear", action="store_true", help="Delete result file on camera RAM disk.")
    mode.add_argument("--remove-lib", action="store_true", help="Delete leftover matching libJit.so.")

    parser.add_argument("--kit-dir", default=os.environ.get("KIT_DIR", ""), help="Path to zve1-open-gate-test platform folder (or set KIT_DIR).")
    parser.add_argument("--lib", default=os.environ.get("ACTIVE_TRACK_LIB", str(DEFAULT_LIB)), help="Payload .so path (default: payload/takeover_probe.so).")
    parser.add_argument("--result", default=os.environ.get("ACTIVE_TRACK_RESULT", DEFAULT_RESULT), help="Result path relative to service partition.")
    parser.add_argument("--allow-sha256", action="append", default=[], help="Extra SHA-256 allowed for --remove-lib (repeatable).")
    parser.add_argument("--go", action="store_true", help="Perform live USB transfer (otherwise dry run).")
    parser.add_argument("--firmware-shown", default="", help="Safety check: must match 2.02 for live runs.")
    return parser.parse_args()


def main():
    args = parse_args()

    if not args.kit_dir:
        sys.exit(
            "ERROR: KIT_DIR is not set.\n"
            "Download Arcane Lantern's zve1-open-gate-test kit separately and set KIT_DIR "
            "(or pass --kit-dir) to its platform folder (e.g. .../windows or .../macos)."
        )

    kit_dir = Path(args.kit_dir).expanduser().resolve()
    lib_path = Path(args.lib).expanduser().resolve()
    result_path = args.result.encode("utf-8")

    c, R, Z, service = load_kit_modules(kit_dir)

    Z.use("check")  # configures firmware 2.02 check; kit library stays unsent
    R.PATHS = tuple(R.PATHS) + (result_path,)

    if args.send:
        if not lib_path.is_file():
            sys.exit(f"ERROR: payload not found: {lib_path}\nBuild it first with payload/build.ps1 or payload/build.sh.")
        data = lib_path.read_bytes()
        sha = c.sha256(data)
        if len(data) > R.LIB_MAX:
            sys.exit(f"ERROR: {lib_path.name} is {len(data)} bytes, over the kit's {R.LIB_MAX}-byte limit.")
        R.LIB_BYTES, R.LIB_SHA256 = data, sha
        body = lambda s, cam, o: body_send(c, R, Z, s, cam, o, lib_path)
        label = "atl_send"
        print(f"library: {lib_path}  {len(data)} bytes  SHA-256 {sha}")
    elif args.poll:
        body = lambda s, cam, o: body_poll(R, Z, s, cam, o, result_path)
        label = "atl_poll"
    elif args.remove_lib:
        body = lambda s, cam, o: body_remove_lib(c, R, Z, s, cam, o, lib_path, set(args.allow_sha256))
        label = "atl_removelib"
    else:
        body = lambda s, cam, o: body_clear(R, Z, s, cam, o, result_path)
        label = "atl_clear"

    live = args.go and args.firmware_shown == FIRMWARE
    if not live:
        print(f"dry: would run {label} (add --go --firmware-shown {FIRMWARE} for a live run); nothing was sent")
        if args.go and args.firmware_shown != FIRMWARE:
            print(f"NOTE: --firmware-shown must be {FIRMWARE} (got {args.firmware_shown!r}).", file=sys.stderr)
            sys.exit(2)
        return

    with c.Session(label, test="CT6") as session:
        session.results.update(model="ZV-E1", purpose=label)
        inner = service.connect(session)
        out = session.results["active_track"] = {}
        R.service_session(
            session,
            inner,
            lambda cam: body(session, cam, out),
            R.LIB_BYTES if args.send else b"",
        )
        print("RESULT:", out)


if __name__ == "__main__":
    main()
