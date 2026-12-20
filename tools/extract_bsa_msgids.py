#!/usr/bin/env python3
"""Extract exact BSA_BLE_CL_* UIPC message IDs from ZV-E1 firmware (libbsa.so / bsa_server).

Runs offline on macOS against the unpacked firmware binaries:
  python3 tools/extract_bsa_msgids.py ~/Downloads/zve1_fw_out/.../lib/libbsa.so
  python3 tools/extract_bsa_msgids.py ~/Downloads/zve1_fw_out/.../bin/bsa_server

Works with pure Python (no external objdump/readelf required) by reading ELF64
.dynsym/.symtab and decoding aarch64 MOVZ/MOVN W0/W1 immediates inside BSA_BleCl*.
"""
import struct
import sys
from pathlib import Path

TARGETS = [
    "BSA_BleEnable",
    "BSA_BleDisable",
    "BSA_BleClAppRegister",
    "BSA_BleClAppDeregister",
    "BSA_BleClConnect",
    "BSA_BleClCancelOpen",
    "BSA_BleClClose",
    "BSA_BleClSearch",
    "BSA_BleClRead",
    "BSA_BleClWrite",
    "BSA_BleClExecWrite",
    "BSA_BleClNotifRegister",
    "BSA_BleClNotifDeregister",
]


def parse_elf64_symbols(blob: bytes):
    if blob[:4] != b"\x7fELF" or blob[4] != 2 or blob[5] != 1:
        raise ValueError("Expected little-endian ELF64")
    e_shoff, = struct.unpack_from("<Q", blob, 40)
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", blob, 58)
    sections = []
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        sh = struct.unpack_from("<IIQQQQIIQQ", blob, off)
        sections.append(sh)

    def sec_bytes(idx):
        _, _, _, _, sh_off, sh_size, _, _, _, _ = sections[idx]
        return blob[sh_off:sh_off + sh_size]

    shstr = sec_bytes(e_shstrndx)

    def sec_name(idx):
        name_off = sections[idx][0]
        end = shstr.find(b"\x00", name_off)
        return shstr[name_off:end].decode("ascii", "replace")

    syms = {}
    for idx, sh in enumerate(sections):
        sh_type = sh[1]
        if sh_type not in (2, 11):  # SHT_SYMTAB, SHT_DYNSYM
            continue
        strtab = sec_bytes(sh[6])
        symdata = sec_bytes(idx)
        for o in range(0, len(symdata), 24):
            st_name, st_info, st_other, st_shndx, st_val, st_size = struct.unpack_from("<IBBHQQ", symdata, o)
            if st_val == 0 or st_shndx == 0:
                continue
            end = strtab.find(b"\x00", st_name)
            name = strtab[st_name:end].decode("ascii", "replace")
            if name in TARGETS or name == "bsa_send_receive_message":
                syms[name] = (st_val, st_size, st_shndx)

    # Map virtual address -> file offset via executable section or PT_LOAD
    e_phoff, = struct.unpack_from("<Q", blob, 32)
    e_phentsize, e_phnum = struct.unpack_from("<HH", blob, 54)
    loads = []
    for i in range(e_phnum):
        p_type, p_flags, p_offset, p_vaddr, _, p_filesz, p_memsz, _ = struct.unpack_from("<IIQQQQQQ", blob, e_phoff + i * e_phentsize)
        if p_type == 1:  # PT_LOAD
            loads.append((p_vaddr, p_vaddr + p_filesz, p_offset))

    def vaddr_to_off(va):
        for start, end, foff in loads:
            if start <= va < end:
                return foff + (va - start)
        return None

    return syms, vaddr_to_off


def scan_movz_w0_near_bl(blob: bytes, func_off: int, func_size: int, func_va: int, target_va: int | None):
    """Scan aarch64 instructions in a function for MOVZ W0, #imm (1600..1800)."""
    size = func_size if func_size and func_size < 1024 else 256
    candidates = []
    for rel in range(0, size, 4):
        if func_off + rel + 4 > len(blob):
            break
        insn, = struct.unpack_from("<I", blob, func_off + rel)
        # MOVZ Wd, #imm16: 0101 0010 100 imm16(16) Rd(5) -> mask 0xFFE00000 == 0x52800000
        if (insn & 0xFFE00000) == 0x52800000:
            rd = insn & 0x1F
            imm16 = (insn >> 5) & 0xFFFF
            if rd in (0, 1) and 1650 <= imm16 <= 1800:
                candidates.append((rel, rd, imm16))
        # BL imm26: 100101 imm26
        if target_va is not None and (insn & 0xFC000000) == 0x94000000:
            imm26 = insn & 0x03FFFFFF
            if imm26 & 0x02000000:
                imm26 -= 0x04000000
            dest = func_va + rel + (imm26 << 2)
            if dest == target_va and candidates:
                return candidates[-1][2], candidates
    if len(candidates) == 1:
        return candidates[0][2], candidates
    return (candidates[0][2] if candidates else None), candidates


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        sys.exit(2)
    path = Path(sys.argv[1])
    blob = path.read_bytes()
    syms, vaddr_to_off = parse_elf64_symbols(blob)
    send_va = syms["bsa_send_receive_message"][0] if "bsa_send_receive_message" in syms else None

    print(f"File: {path} (bsa_send_receive_message={hex(send_va) if send_va else 'not in symtab'})")
    found_map = {}
    for name in TARGETS:
        if name not in syms:
            print(f"  {name:26s}: (not found)")
            continue
        va, sz, _ = syms[name]
        off = vaddr_to_off(va)
        if off is None:
            print(f"  {name:26s}: va={hex(va)} (no file offset)")
            continue
        best, all_cands = scan_movz_w0_near_bl(blob, off, sz, va, send_va)
        cand_str = ", ".join(f"+0x{r:x}:w{d}={v}" for r, d, v in all_cands)
        print(f"  {name:26s}: msgid={best if best is not None else '?'}  [{cand_str}]")
        if best is not None:
            found_map[name] = best

    if found_map:
        print("\nBuild flags for takeover/build.sh:")
        flags = []
        mapping = {
            "BSA_BleClAppDeregister": "BSA_MSGID_DEREGISTER",
            "BSA_BleClSearch": "BSA_MSGID_SEARCH",
            "BSA_BleClWrite": "BSA_MSGID_WRITE",
            "BSA_BleClNotifRegister": "BSA_MSGID_NOTIFREG",
        }
        for sym_name, macro in mapping.items():
            if sym_name in found_map:
                flags.append(f"-D{macro}={found_map[sym_name]}")
        print("  " + " ".join(flags))


if __name__ == "__main__":
    main()
