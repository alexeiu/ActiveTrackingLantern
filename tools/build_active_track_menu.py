"""Compile payload/active_track_menu_block.c (v3: Target + Speed + bindable On/Off) into a
zero-relocation PIC ARM64 blob and generate payload/active_track_menu_blob.h.
"""
import os
import shutil
import struct
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "payload" / "active_track_menu_block.c"
OUT = ROOT / "payload" / "active_track_menu_blob.h"


def resolve_zig() -> str:
    env_zig = os.environ.get("ZIG")
    if env_zig:
        p = Path(env_zig)
        assert p.exists(), f"ZIG env var points to missing binary: {p}"
        return str(p)
    found = shutil.which("zig")
    assert found, "zig not found on PATH; install Zig 0.13+ or set the ZIG environment variable"
    return found


EXPECTED_SYMS = (
    "atrack_avail",
    "atrack_cond",
    "atrack_get",
    "atrack_set",
    "atrack_commit",
    "atrack_spd_get",
    "atrack_spd_set",
    "atrack_spd_commit",
    "atrack_onoff_get",
    "atrack_onoff_set",
    "atrack_onoff_commit",
)


def parse_elf64(elf_bytes: bytes):
    assert elf_bytes[:4] == b"\x7fELF" and elf_bytes[4] == 2 and elf_bytes[5] == 1
    e_shoff = struct.unpack_from("<Q", elf_bytes, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", elf_bytes, 58)

    shdrs = []
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link, sh_info, sh_addralign, sh_entsize = \
            struct.unpack_from("<IIQQQQIIQQ", elf_bytes, off)
        shdrs.append({
            "name_off": sh_name, "type": sh_type, "flags": sh_flags,
            "addr": sh_addr, "offset": sh_offset, "size": sh_size,
            "link": sh_link, "entsize": sh_entsize,
        })

    shstr_off = shdrs[e_shstrndx]["offset"]
    for s in shdrs:
        end = elf_bytes.index(b"\x00", shstr_off + s["name_off"])
        s["name"] = elf_bytes[shstr_off + s["name_off"]:end].decode("ascii")

    by_name = {s["name"]: s for s in shdrs}

    bad = [s["name"] for s in shdrs if s["name"].startswith(".rela") or s["name"] in (".got", ".data", ".bss", ".dynamic")]
    assert not bad, f"Block must have no data/relocation sections, found: {bad}"

    text = by_name[".text"]
    assert text["addr"] == 0, f".text must start at 0, got {hex(text['addr'])}"
    code = bytearray(elf_bytes[text["offset"]:text["offset"] + text["size"]])

    symtab = by_name[".symtab"]
    strtab = shdrs[symtab["link"]]
    syms = {}
    n_syms = symtab["size"] // symtab["entsize"]
    for i in range(n_syms):
        off = symtab["offset"] + i * symtab["entsize"]
        st_name, st_info, st_other, st_shndx, st_value, st_size = struct.unpack_from("<IBBHQQ", elf_bytes, off)
        if st_name:
            end = elf_bytes.index(b"\x00", strtab["offset"] + st_name)
            name = elf_bytes[strtab["offset"] + st_name:end].decode("ascii")
            syms[name] = st_value

    return code, syms


def main():
    zig = resolve_zig()
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        ld = td / "link.ld"
        ld.write_text(
            "ENTRY(atrack_get)\n"
            "SECTIONS {\n"
            "  . = 0;\n"
            "  .text : { *(.text.0hdr) *(.text*) *(.rodata*) }\n"
            "  /DISCARD/ : { *(.comment) *(.note*) *(.eh_frame*) *(.data*) *(.bss*) *(.got*) }\n"
            "}\n",
            encoding="ascii",
        )
        obj = td / "block.o"
        elf = td / "block.elf"
        cflags = [
            "-target", "aarch64-linux-gnu", "-Oz",
            "-ffreestanding", "-fno-builtin", "-fno-stack-protector",
            "-fPIE", "-fno-plt", "-ffixed-x18", "-mgeneral-regs-only",
            "-fno-asynchronous-unwind-tables", "-ffunction-sections",
            "-Wall", "-Wextra", "-Werror",
        ]
        subprocess.run([zig, "cc"] + cflags + ["-c", str(SRC), "-o", str(obj)], check=True)
        subprocess.run(
            [zig, "cc", "-target", "aarch64-linux-gnu", "-nostdlib", "-static",
             f"-Wl,-T,{ld}", str(obj), "-o", str(elf)],
            check=True,
        )
        code, syms = parse_elf64(elf.read_bytes())

    assert len(code) <= 4096, f"Block must fit in one 4KB page, got {len(code)}"
    for name in EXPECTED_SYMS:
        assert name in syms and syms[name] >= 72 and (syms[name] % 4) == 0, f"bad symbol {name}: {syms.get(name)}"

    magic, ver, base, data = struct.unpack_from("<IIQQ", code, 0)
    assert magic == 0x41544D4E and ver == 3 and base == 0 and data == 0, f"bad hdr: {hex(magic)} {ver} {base} {data}"

    struct.pack_into("<11I", code, 24, *(syms[n] for n in EXPECTED_SYMS))

    for i in range(72, len(code) - 4, 4):
        w = struct.unpack_from("<I", code, i)[0]
        if (w & 0x9F000000) == 0x90000000:
            imm = (((w >> 5) & 0x7FFFF) << 2) | ((w >> 29) & 3)
            if imm != 0 and i < 0x600:
                raise AssertionError(f"Non-zero ADRP imm={imm} at 0x{i:x}")

    lines = [
        "/* Auto-generated by tools/build_active_track_menu.py from payload/active_track_menu_block.c (v3). Do not edit. */",
        "#pragma once",
        "#define ATMENU_MAGIC             0x41544d4eU",
        "#define ATMENU_VERSION           3U",
        f"#define ATMENU_BLOCK_BYTES       {len(code)}UL",
        f"#define ATMENU_OFF_AVAIL         0x{syms['atrack_avail']:x}UL",
        f"#define ATMENU_OFF_COND          0x{syms['atrack_cond']:x}UL",
        f"#define ATMENU_OFF_GET           0x{syms['atrack_get']:x}UL",
        f"#define ATMENU_OFF_SET           0x{syms['atrack_set']:x}UL",
        f"#define ATMENU_OFF_COMMIT        0x{syms['atrack_commit']:x}UL",
        f"#define ATMENU_OFF_SPD_GET       0x{syms['atrack_spd_get']:x}UL",
        f"#define ATMENU_OFF_SPD_SET       0x{syms['atrack_spd_set']:x}UL",
        f"#define ATMENU_OFF_SPD_COMMIT    0x{syms['atrack_spd_commit']:x}UL",
        f"#define ATMENU_OFF_ONOFF_GET     0x{syms['atrack_onoff_get']:x}UL",
        f"#define ATMENU_OFF_ONOFF_SET     0x{syms['atrack_onoff_set']:x}UL",
        f"#define ATMENU_OFF_ONOFF_COMMIT  0x{syms['atrack_onoff_commit']:x}UL",
        f"static const unsigned char g_atmenu_block[{len(code)}] = {{",
    ]
    for i in range(0, len(code), 16):
        chunk = ", ".join(f"0x{b:02x}" for b in code[i:i + 16])
        lines.append(f"    {chunk},")
    lines.append("};")
    OUT.write_text("\n".join(lines) + "\n", encoding="ascii")
    print(f"OK: {OUT} ({len(code)} bytes, v3; "
          + " ".join(f"{k}=0x{syms[k]:x}" for k in EXPECTED_SYMS) + ")")


if __name__ == "__main__":
    main()
