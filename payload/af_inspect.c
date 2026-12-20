/* af_inspect.c - v228 (Standalone 18s Live-View test WITHOUT Monitor+):
 * Sends cmd 0x0f (+0x74 = 2) AND cmd 0x19 ({2, 1}, 8 bytes -> GATE3 @ 0x533936 -> AppBoard + 0x113e8!),
 * decodes live Face/Eye boxes from AppBoard + 0x113e8 (type=1 Face, type=2 Eye),
 * and cleanly restores cmd 0x0f (+0x74 = orig) and cmd 0x19 ({1, 0}) at t=18s!
 */
#define NR_ioctl             29
#define NR_openat            56
#define NR_close             57
#define NR_getdents64        61
#define NR_read              63
#define NR_write             64
#define NR_pread64           67
#define NR_pwrite64          68
#define NR_readlinkat        78
#define NR_exit              93
#define NR_nanosleep         101
#define NR_clock_gettime     113
#define NR_getpid            172
#define NR_munmap            215
#define NR_clone             220
#define NR_mmap              222
#define NR_mprotect          226
#define NR_wait4             260

#define PROT_READ     1
#define PROT_WRITE    2
#define PROT_EXEC     4
#define MAP_SHARED    1

#define AT_FDCWD      (-100)
#define O_RDONLY      0
#define O_WRONLY      1
#define O_RDWR        2
#define O_CREAT       0100
#define O_TRUNC       01000
#define O_APPEND      02000
#define O_DIRECTORY   040000
#define SIGCHLD       17

static const char RESULT[] = "/tmp_wbshd/zve1_takeover_result.txt";

struct ts_t {
    long tv_sec;
    long tv_nsec;
};

static long sc(long n, long a, long b, long c, long d) {
    register long x8 __asm__("x8") = n;
    register long x0 __asm__("x0") = a;
    register long x1 __asm__("x1") = b;
    register long x2 __asm__("x2") = c;
    register long x3 __asm__("x3") = d;
    __asm__ volatile("svc 0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2), "r"(x3) : "memory");
    return x0;
}

static long sc6(long n, long a, long b, long c, long d, long e, long f) {
    register long x8 __asm__("x8") = n;
    register long x0 __asm__("x0") = a;
    register long x1 __asm__("x1") = b;
    register long x2 __asm__("x2") = c;
    register long x3 __asm__("x3") = d;
    register long x4 __asm__("x4") = e;
    register long x5 __asm__("x5") = f;
    __asm__ volatile("svc 0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5) : "memory");
    return x0;
}

__attribute__((noinline)) static long raw_fork(void) {
    register long x0 __asm__("x0") = SIGCHLD;
    register long x1 __asm__("x1") = 0;
    register long x2 __asm__("x2") = 0;
    register long x3 __asm__("x3") = 0;
    register long x4 __asm__("x4") = 0;
    register long x8 __asm__("x8") = NR_clone;
    __asm__ volatile("svc 0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4) : "cc", "memory");
    return x0;
}

static void sleep_ms(unsigned long ms) {
    struct ts_t req;
    req.tv_sec = (long)(ms / 1000UL);
    req.tv_nsec = (long)((ms % 1000UL) * 1000000UL);
    sc(NR_nanosleep, (long)&req, 0, 0, 0);
}

static unsigned long now_ms(void) {
    struct ts_t ts;
    ts.tv_sec = 0; ts.tv_nsec = 0;
    sc(NR_clock_gettime, 1, (long)&ts, 0, 0);
    return (unsigned long)ts.tv_sec * 1000UL + (unsigned long)(ts.tv_nsec / 1000000L);
}

static void append(char *buf, long *k, const char *s, long cap) {
    while (*s && *k < cap - 1) buf[(*k)++] = *s++;
    buf[*k] = 0;
}

static void append_hex(char *buf, long *k, unsigned long v, long cap) {
    static const char H[] = "0123456789abcdef";
    char t[16];
    int q = 0;
    do { t[q++] = H[v & 0xf]; v >>= 4; } while (v);
    while (q && *k < cap - 1) buf[(*k)++] = t[--q];
    buf[*k] = 0;
}

static void append_hex8(char *buf, long *k, unsigned int v, long cap) {
    static const char H[] = "0123456789abcdef";
    for (int i = 7; i >= 0; i--) {
        if (*k < cap - 1) buf[(*k)++] = H[(v >> (i * 4)) & 0xfU];
    }
    buf[*k] = 0;
}

static void append_ul(char *buf, long *k, unsigned long v, long cap) {
    char t[24];
    int q = 0;
    do { t[q++] = (char)('0' + v % 10UL); v /= 10UL; } while (v);
    while (q && *k < cap - 1) buf[(*k)++] = t[--q];
    buf[*k] = 0;
}

static void append_sl(char *buf, long *k, long v, long cap) {
    if (v < 0) {
        if (*k < cap - 1) buf[(*k)++] = '-';
        append_ul(buf, k, (unsigned long)(-v), cap);
    } else {
        append_ul(buf, k, (unsigned long)v, cap);
    }
}

static void log_line(const char *s) {
    long fd = sc(NR_openat, AT_FDCWD, (long)RESULT, O_WRONLY | O_CREAT | O_APPEND, 0644);
    if (fd < 0) return;
    long n = 0;
    while (s[n]) n++;
    sc(NR_write, fd, (long)s, n, 0);
    sc(NR_write, fd, (long)"\n", 1, 0);
    sc(NR_close, fd, 0, 0, 0);
}

static char lowc(char c) {
    return (c >= 'A' && c <= 'Z') ? (char)(c + 32) : c;
}

static int has_cs(const char *h, const char *n) {
    for (; *h; h++) {
        const char *a = h, *b = n;
        while (*b && *a == *b) { a++; b++; }
        if (!*b) return 1;
    }
    return 0;
}

static int has_ci(const char *h, const char *n) {
    for (; *h; h++) {
        const char *a = h, *b = n;
        while (*b && lowc(*a) == lowc(*b)) { a++; b++; }
        if (!*b) return 1;
    }
    return 0;
}

static int str_eq(const char *a, const char *b) {
    while (*a && *b && *a == *b) { a++; b++; }
    return *a == 0 && *b == 0;
}

static unsigned long parse_hex_step(const char *s, const char **endp) {
    unsigned long v = 0;
    for (;;) {
        char c = *s;
        unsigned long d;
        if (c >= '0' && c <= '9') d = (unsigned long)(c - '0');
        else if (c >= 'a' && c <= 'f') d = (unsigned long)(c - 'a' + 10);
        else if (c >= 'A' && c <= 'F') d = (unsigned long)(c - 'A' + 10);
        else break;
        v = (v << 4) | d;
        s++;
    }
    if (endp) *endp = s;
    return v;
}

static int is_digits(const char *s) {
    if (!*s) return 0;
    for (; *s; s++) if (*s < '0' || *s > '9') return 0;
    return 1;
}

static long parse_dec(const char *s) {
    long v = 0;
    for (; *s >= '0' && *s <= '9'; s++) v = v * 10L + (long)(*s - '0');
    return v;
}

static long find_im_pid(void) {
    long fd = sc(NR_openat, AT_FDCWD, (long)"/proc", O_RDONLY | O_DIRECTORY, 0);
    if (fd < 0) return 530;
    char dbuf[1024];
    long found = 530;
    for (;;) {
        long n = sc(NR_getdents64, fd, (long)dbuf, sizeof(dbuf), 0);
        if (n <= 0) break;
        long pos = 0;
        while (pos < n) {
            unsigned short reclen = (unsigned short)((unsigned char)dbuf[pos + 16] | ((unsigned char)dbuf[pos + 17] << 8));
            const char *name = dbuf + pos + 19;
            if (is_digits(name)) {
                char path[48]; long pk = 0;
                append(path, &pk, "/proc/", 48);
                append(path, &pk, name, 48);
                append(path, &pk, "/comm", 48);
                long cfd = sc(NR_openat, AT_FDCWD, (long)path, O_RDONLY, 0);
                if (cfd >= 0) {
                    char comm[48];
                    long cr = sc(NR_read, cfd, (long)comm, sizeof(comm) - 1, 0);
                    sc(NR_close, cfd, 0, 0, 0);
                    if (cr > 0) {
                        comm[cr] = 0;
                        for (long i = 0; i < cr; i++) if (comm[i] == '\n') comm[i] = 0;
                        if (str_eq(comm, "im.elf")) {
                            found = parse_dec(name);
                            sc(NR_close, fd, 0, 0, 0);
                            return found;
                        }
                    }
                }
            }
            if (reclen == 0) break;
            pos += reclen;
        }
    }
    sc(NR_close, fd, 0, 0, 0);
    return found;
}

struct elf64_ehdr {
    unsigned char e_ident[16];
    unsigned short e_type, e_machine;
    unsigned int e_version;
    unsigned long e_entry, e_phoff, e_shoff;
    unsigned int e_flags;
    unsigned short e_ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx;
};

struct elf64_shdr {
    unsigned int sh_name, sh_type;
    unsigned long sh_flags, sh_addr, sh_offset, sh_size;
    unsigned int sh_link, sh_info;
    unsigned long sh_addralign, sh_entsize;
};

struct elf64_rela {
    unsigned long r_offset;
    unsigned long r_info;
    long r_addend;
};

struct elf64_sym {
    unsigned int st_name;
    unsigned char st_info;
    unsigned char st_other;
    unsigned short st_shndx;
    unsigned long st_value;
    unsigned long st_size;
};

static char g_app_path[160];
static char g_arb_path[160];
static char g_rem_path[160];
static char g_osal_path[160];
static char g_map_chunk[2048];
static char g_map_line[384];

static struct elf64_shdr g_sh[64];
static int g_nsh = 0;
static char g_chunk[32768] __attribute__((aligned(8)));

static unsigned long g_dynsym_off = 0, g_dynsym_sz = 0;
static unsigned long g_dynstr_off = 0, g_dynstr_sz = 0;
static unsigned long g_rplt_off = 0, g_rplt_sz = 0;
static unsigned long g_plt_off = 0, g_plt_sz = 0, g_plt_va = 0;
static unsigned long g_tx_off = 0, g_tx_sz = 0, g_tx_va = 0;
static unsigned long g_ro_off = 0, g_ro_sz = 0, g_ro_va = 0;
static unsigned long g_da_off = 0, g_da_sz = 0, g_da_va = 0;

static void find_lib_paths(void) {
    g_app_path[0] = 0;
    g_arb_path[0] = 0;
    g_rem_path[0] = 0;
    g_osal_path[0] = 0;
    long fd = sc(NR_openat, AT_FDCWD, (long)"/proc/self/maps", O_RDONLY, 0);
    if (fd < 0) return;

    long lpos = 0;
    for (;;) {
        long r = sc(NR_read, fd, (long)g_map_chunk, sizeof(g_map_chunk), 0);
        if (r <= 0) break;
        for (long i = 0; i < r; i++) {
            char ch = g_map_chunk[i];
            if (ch == '\n') {
                g_map_line[lpos] = 0; lpos = 0;
                const char *p = g_map_line;
                (void)parse_hex_step(p, &p);
                if (*p != '-') continue;
                p++;
                (void)parse_hex_step(p, &p);
                while (*p == ' ' || *p == '\t') p++;
                while (*p && *p != ' ' && *p != '\t') p++;
                while (*p == ' ' || *p == '\t') p++;
                (void)parse_hex_step(p, &p);
                while (*p && *p != ' ' && *p != '\t') p++;
                while (*p == ' ' || *p == '\t') p++;
                while (*p && *p != ' ' && *p != '\t') p++;
                while (*p == ' ' || *p == '\t') p++;
                while (*p && *p != ' ' && *p != '\t') p++;
                while (*p == ' ' || *p == '\t') p++;
                const char *path = p;
                if (path[0] == '/') {
                    if (!g_app_path[0] && has_cs(path, "appFw.so")) {
                        long k = 0; append(g_app_path, &k, path, 160);
                    } else if (!g_arb_path[0] && has_cs(path, "libInfraAppRemoteBoard.so")) {
                        long k = 0; append(g_arb_path, &k, path, 160);
                    } else if (!g_rem_path[0] && has_cs(path, "libInfraRemote.so")) {
                        long k = 0; append(g_rem_path, &k, path, 160);
                    } else if (!g_osal_path[0] && (has_ci(path, "libosal") || has_ci(path, "osal.so"))) {
                        long k = 0; append(g_osal_path, &k, path, 160);
                    }
                }
            } else if (lpos < (long)sizeof(g_map_line) - 1) g_map_line[lpos++] = ch;
        }
    }
    sc(NR_close, fd, 0, 0, 0);
}

static int is_ascii_print(char c) {
    return (c >= 0x20 && c <= 0x7e);
}

static long va_to_off(unsigned long va, unsigned long *off_out) {
    for (int i = 0; i < g_nsh; i++) {
        if (g_sh[i].sh_type == 8U) continue;
        if (g_sh[i].sh_addr != 0 && va >= g_sh[i].sh_addr && va < g_sh[i].sh_addr + g_sh[i].sh_size) {
            *off_out = g_sh[i].sh_offset + (va - g_sh[i].sh_addr);
            return 1;
        }
    }
    return 0;
}

static void read_cstr_at_off(long fd, unsigned long off, char *out, long cap) {
    out[0] = 0;
    long r = sc(NR_pread64, fd, (long)out, cap - 1, (long)off);
    if (r <= 0) { out[0] = 0; return; }
    out[r] = 0;
    for (long i = 0; i < r; i++) {
        if (out[i] == 0) break;
        if (!is_ascii_print(out[i])) { out[0] = 0; return; }
    }
}

static void read_dynstr_sym(long fd, unsigned long sym_idx, char *out, long cap) {
    out[0] = 0;
    if (!g_dynsym_off || !g_dynstr_off) return;
    if ((sym_idx + 1UL) * sizeof(struct elf64_sym) > g_dynsym_sz) return;
    struct elf64_sym sym;
    if (sc(NR_pread64, fd, (long)&sym, sizeof(sym), (long)(g_dynsym_off + sym_idx * sizeof(sym))) != (long)sizeof(sym)) return;
    if (sym.st_name >= g_dynstr_sz) return;
    read_cstr_at_off(fd, g_dynstr_off + sym.st_name, out, cap);
}

static unsigned long decode_adrp_pg(unsigned long va, unsigned int i0) {
    long immlo = (long)((i0 >> 29) & 3U);
    long immhi = (long)((i0 >> 5) & 0x7ffffU);
    if (immhi & 0x40000L) immhi -= 0x80000L;
    return (va & ~0xfffUL) + (unsigned long)(((immhi << 2) | immlo) << 12);
}

static void resolve_plt_sym(long fd, unsigned long plt_target_va, char *out, long cap) {
    out[0] = 0;
    if (!g_plt_off || !g_rplt_off) return;
    if (plt_target_va < g_plt_va || plt_target_va + 12UL > g_plt_va + g_plt_sz) return;
    unsigned int ins[3];
    unsigned long foff = g_plt_off + (plt_target_va - g_plt_va);
    if (sc(NR_pread64, fd, (long)ins, sizeof(ins), (long)foff) != (long)sizeof(ins)) return;
    if ((ins[0] & 0x9f00001fU) != 0x90000010U || (ins[1] & 0xffc003ffU) != 0xf9400211U) return;
    unsigned long got_va = decode_adrp_pg(plt_target_va, ins[0]) + (unsigned long)((ins[1] >> 10) & 0xfffU) * 8UL;
    for (unsigned long pos = 0; pos < g_rplt_sz; ) {
        unsigned long cn = g_rplt_sz - pos;
        if (cn > sizeof(g_chunk)) cn = sizeof(g_chunk);
        cn -= cn % sizeof(struct elf64_rela);
        if (cn == 0) break;
        long rb = sc(NR_pread64, fd, (long)g_chunk, (long)cn, (long)(g_rplt_off + pos));
        if (rb <= 0) break;
        pos += (unsigned long)rb;
        unsigned long nr = (unsigned long)rb / sizeof(struct elf64_rela);
        const struct elf64_rela *rp = (const struct elf64_rela *)g_chunk;
        for (unsigned long j = 0; j < nr; j++) {
            if (rp[j].r_offset == got_va) {
                read_dynstr_sym(fd, rp[j].r_info >> 32, out, cap);
                return;
            }
        }
    }
}

static int load_elf_sections(long fd) {
    g_dynsym_off = g_dynsym_sz = 0;
    g_dynstr_off = g_dynstr_sz = 0;
    g_rplt_off = g_rplt_sz = 0;
    g_plt_off = g_plt_sz = g_plt_va = 0;
    g_tx_off = g_tx_sz = g_tx_va = 0;
    g_ro_off = g_ro_sz = g_ro_va = 0;
    g_da_off = g_da_sz = g_da_va = 0;

    struct elf64_ehdr eh;
    if (sc(NR_pread64, fd, (long)&eh, sizeof(eh), 0) != (long)sizeof(eh)) return 0;
    if (eh.e_ident[0] != 0x7f || eh.e_ident[1] != 'E' || eh.e_ident[2] != 'L' || eh.e_ident[3] != 'F') return 0;
    g_nsh = (eh.e_shnum < 64) ? (int)eh.e_shnum : 64;
    if (eh.e_shentsize != sizeof(struct elf64_shdr) || eh.e_shoff == 0) return 0;
    sc(NR_pread64, fd, (long)g_sh, (long)g_nsh * (long)sizeof(struct elf64_shdr), (long)eh.e_shoff);

    unsigned long shstr_off = (eh.e_shstrndx < g_nsh) ? g_sh[eh.e_shstrndx].sh_offset : 0;
    for (int i = 0; i < g_nsh; i++) {
        char sn[32]; sn[0] = 0;
        if (shstr_off) {
            long sr = sc(NR_pread64, fd, (long)sn, 31, (long)(shstr_off + g_sh[i].sh_name));
            if (sr > 0) sn[sr] = 0;
        }
        if (str_eq(sn, ".dynsym")) { g_dynsym_off = g_sh[i].sh_offset; g_dynsym_sz = g_sh[i].sh_size; }
        if (str_eq(sn, ".dynstr")) { g_dynstr_off = g_sh[i].sh_offset; g_dynstr_sz = g_sh[i].sh_size; }
        if (str_eq(sn, ".rela.plt")) { g_rplt_off = g_sh[i].sh_offset; g_rplt_sz = g_sh[i].sh_size; }
        if (str_eq(sn, ".plt")) { g_plt_off = g_sh[i].sh_offset; g_plt_sz = g_sh[i].sh_size; g_plt_va = g_sh[i].sh_addr; }
        if (str_eq(sn, ".text")) { g_tx_off = g_sh[i].sh_offset; g_tx_sz = g_sh[i].sh_size; g_tx_va = g_sh[i].sh_addr; }
        if (str_eq(sn, ".rodata")) { g_ro_off = g_sh[i].sh_offset; g_ro_sz = g_sh[i].sh_size; g_ro_va = g_sh[i].sh_addr; }
        if (str_eq(sn, ".data")) { g_da_off = g_sh[i].sh_offset; g_da_sz = g_sh[i].sh_size; g_da_va = g_sh[i].sh_addr; }
    }
    return 1;
}

static void dump_func_slice(long fd, unsigned long start_va, unsigned long bytes, const char *tag) {
    unsigned long start_off = 0;
    if (!va_to_off(start_va, &start_off)) return;
    if (bytes > 512UL) bytes = 512UL;
    unsigned int w[128];
    long rb = sc(NR_pread64, fd, (long)w, (long)bytes, (long)start_off);
    if (rb <= 0) return;
    unsigned long nw = (unsigned long)rb / 4UL;

    for (unsigned long i = 0; i < nw; i += 8) {
        char ln[150]; long lk = 0;
        append(ln, &lk, tag, 150);
        append(ln, &lk, " 0x", 150); append_hex(ln, &lk, start_va + i * 4UL, 150);
        append(ln, &lk, ":", 150);
        for (unsigned long j = 0; j < 8 && i + j < nw; j++) {
            append(ln, &lk, " ", 150);
            append_hex8(ln, &lk, w[i + j], 150);
        }
        log_line(ln);
    }

    unsigned long reg_val[32];
    int reg_valid[32];
    for (int r = 0; r < 32; r++) { reg_val[r] = 0; reg_valid[r] = 0; }

    for (unsigned long i = 0; i < nw; i++) {
        unsigned int ins = w[i];
        unsigned long cur_va = start_va + i * 4UL;
        if ((ins & 0xfc000000U) == 0x94000000U || (ins & 0xfc000000U) == 0x14000000U) {
            int is_bl = ((ins & 0xfc000000U) == 0x94000000U);
            long imm26 = (long)(ins & 0x03ffffffU);
            if (imm26 & 0x02000000L) imm26 -= 0x04000000L;
            unsigned long tgt = (unsigned long)((long)cur_va + imm26 * 4L);
            if (is_bl || tgt < start_va || tgt >= start_va + nw * 4UL) {
                char sym[100]; sym[0] = 0;
                resolve_plt_sym(fd, tgt, sym, 100);
                char ln[180]; long lk = 0;
                append(ln, &lk, "  ", 180); append(ln, &lk, tag, 180);
                append(ln, &lk, is_bl ? " BL @0x" : " B @0x", 180); append_hex(ln, &lk, cur_va, 180);
                append(ln, &lk, " -> 0x", 180); append_hex(ln, &lk, tgt, 180);
                if (sym[0]) { append(ln, &lk, " ", 180); append(ln, &lk, sym, 180); }
                log_line(ln);
            }
            if (is_bl) for (int r = 0; r < 19; r++) reg_valid[r] = 0;
        } else if ((ins & 0x9f000000U) == 0x90000000U) {
            unsigned int rd = ins & 31U;
            reg_val[rd] = decode_adrp_pg(cur_va, ins);
            reg_valid[rd] = 1;
        } else if ((ins & 0xff800000U) == 0x91000000U) {
            unsigned int rd = ins & 31U;
            unsigned int rn = (ins >> 5) & 31U;
            if (rn != 31U && reg_valid[rn]) {
                unsigned long imm = (unsigned long)((ins >> 10) & 0xfffU);
                if (ins & (1U << 22)) imm <<= 12;
                unsigned long val = reg_val[rn] + imm;
                reg_val[rd] = val;
                reg_valid[rd] = 1;
                int chained = (i + 1 < nw && ((w[i + 1] & 0xff800000U) == 0x91000000U) && (((w[i + 1] >> 5) & 31U) == rd));
                if (!chained) {
                    char str[90]; str[0] = 0;
                    unsigned long toff = 0;
                    if (va_to_off(val, &toff)) read_cstr_at_off(fd, toff, str, 90);
                    char ln[180]; long lk = 0;
                    append(ln, &lk, "  ", 180); append(ln, &lk, tag, 180);
                    append(ln, &lk, " VAL @0x", 180); append_hex(ln, &lk, cur_va, 180);
                    append(ln, &lk, " x", 180); append_ul(ln, &lk, rd, 180);
                    append(ln, &lk, "=0x", 180); append_hex(ln, &lk, val, 180);
                    if (str[0]) { append(ln, &lk, " \"", 180); append(ln, &lk, str, 180); append(ln, &lk, "\"", 180); }
                    log_line(ln);
                }
            } else {
                reg_valid[rd] = 0;
            }
        } else if ((ins & 0xffc00000U) == 0xf9400000U) {
            unsigned int rt = ins & 31U;
            unsigned int rn = (ins >> 5) & 31U;
            if (rn != 31U && reg_valid[rn]) {
                unsigned long ea = reg_val[rn] + (unsigned long)((ins >> 10) & 0xfffU) * 8UL;
                char ln[140]; long lk = 0;
                append(ln, &lk, "  ", 140); append(ln, &lk, tag, 140);
                append(ln, &lk, " LDR @0x", 140); append_hex(ln, &lk, cur_va, 140);
                append(ln, &lk, " [0x", 140); append_hex(ln, &lk, ea, 140);
                append(ln, &lk, "]", 140);
                log_line(ln);
            }
            reg_valid[rt] = 0;
        }
    }
}

static void find_adrp_xref_and_dump(long fd, unsigned long target_va, const char *tag) {
    if (!g_tx_off || !g_tx_sz) return;
    unsigned long target_pg = target_va & ~0xfffUL;
    unsigned long target_lo = target_va & 0xfffUL;
    int hits = 0;
    for (unsigned long pos = 0; pos < g_tx_sz && hits < 3; pos += sizeof(g_chunk) - 32UL) {
        unsigned long cn = g_tx_sz - pos;
        if (cn > sizeof(g_chunk)) cn = sizeof(g_chunk);
        long rb = sc(NR_pread64, fd, (long)g_chunk, (long)cn, (long)(g_tx_off + pos));
        if (rb < 8) break;
        unsigned long nw = (unsigned long)rb / 4UL;
        const unsigned int *w = (const unsigned int *)g_chunk;
        for (unsigned long i = 0; i + 1 < nw && hits < 3; i++) {
            if ((w[i] & 0x9f000000U) == 0x90000000U) {
                unsigned long cur_va = g_tx_va + pos + i * 4UL;
                if (decode_adrp_pg(cur_va, w[i]) == target_pg) {
                    unsigned int rd = w[i] & 31U;
                    for (unsigned long j = i + 1; j < nw && j <= i + 6; j++) {
                        if ((w[j] & 0xff800000U) == 0x91000000U && (((w[j] >> 5) & 31U) == rd)) {
                            unsigned long imm = (unsigned long)((w[j] >> 10) & 0xfffU);
                            if (imm == target_lo) {
                                char ln[120]; long lk = 0;
                                append(ln, &lk, tag, 120);
                                append(ln, &lk, " XREF @0x", 120);
                                append_hex(ln, &lk, cur_va, 120);
                                log_line(ln);
                                unsigned long fstart = (cur_va > 0x100UL) ? ((cur_va - 0x100UL) & ~3UL) : cur_va;
                                dump_func_slice(fd, fstart, 384UL, tag);
                                hits++;
                                break;
                            }
                        }
                    }
                }
            }
        }
    }
}

static unsigned long find_exact_dynsym(long fd, const char *exact) {
    if (!g_dynsym_off || !g_dynsym_sz || !g_dynstr_off) return 0;
    unsigned long nsym = g_dynsym_sz / sizeof(struct elf64_sym);
    char name[128];
    for (unsigned long i = 1; i < nsym; i++) {
        struct elf64_sym sym;
        if (sc(NR_pread64, fd, (long)&sym, sizeof(sym), (long)(g_dynsym_off + i * sizeof(sym))) != (long)sizeof(sym)) break;
        if (sym.st_shndx == 0 || sym.st_value == 0 || sym.st_name >= g_dynstr_sz) continue;
        read_cstr_at_off(fd, g_dynstr_off + sym.st_name, name, 128);
        if (str_eq(name, exact)) return sym.st_value;
    }
    return 0;
}

typedef int (*fn_osal_valloc_t)(unsigned int qid, void **msg_out, unsigned int size, int wait_flag);
typedef int (*fn_osal_snd_t)(unsigned int qid, void *msg);
typedef int (*fn_osal_free_t)(unsigned int qid, void *msg);

static unsigned long find_libosal_uipc_base(void) {
    long fd = sc(NR_openat, AT_FDCWD, (long)"/proc/self/maps", O_RDONLY, 0);
    if (fd < 0) return 0;
    unsigned long base = 0;
    long lpos = 0;
    for (;;) {
        long r = sc(NR_read, fd, (long)g_map_chunk, sizeof(g_map_chunk), 0);
        if (r <= 0) break;
        for (long i = 0; i < r; i++) {
            char ch = g_map_chunk[i];
            if (ch == '\n') {
                g_map_line[lpos] = 0; lpos = 0;
                const char *p = g_map_line;
                unsigned long lo = parse_hex_step(p, &p);
                if (*p != '-') continue;
                p++;
                (void)parse_hex_step(p, &p);
                while (*p == ' ' || *p == '\t') p++;
                while (*p && *p != ' ' && *p != '\t') p++;
                while (*p == ' ' || *p == '\t') p++;
                unsigned long foff = parse_hex_step(p, &p);
                while (*p && *p != ' ' && *p != '\t') p++;
                while (*p == ' ' || *p == '\t') p++;
                while (*p && *p != ' ' && *p != '\t') p++;
                while (*p == ' ' || *p == '\t') p++;
                while (*p && *p != ' ' && *p != '\t') p++;
                while (*p == ' ' || *p == '\t') p++;
                if (foff == 0 && has_cs(p, "libosal_uipc.so")) {
                    base = lo;
                    sc(NR_close, fd, 0, 0, 0);
                    return base;
                }
            } else if (lpos < (long)sizeof(g_map_line) - 1) g_map_line[lpos++] = ch;
        }
    }
    sc(NR_close, fd, 0, 0, 0);
    return base;
}

static int send_mp_cmd19(unsigned long osal_base, unsigned int mode, unsigned int flag, const char *label) {
    const unsigned int QID = 0x9088076bU;
    fn_osal_valloc_t fn_valloc = (fn_osal_valloc_t)(osal_base + 0x67b0UL);
    fn_osal_snd_t fn_snd = (fn_osal_snd_t)(osal_base + 0x5e60UL);
    fn_osal_free_t fn_free = (fn_osal_free_t)(osal_base + 0x6968UL);

    void *msg = 0;
    int rc_v = fn_valloc(QID, &msg, 16U, 0);
    int rc_s = -999;
    if (rc_v == 0 && msg != 0) {
        volatile unsigned int *u = (volatile unsigned int *)msg;
        u[0] = 0x19U;
        u[1] = 8U;
        u[2] = mode;
        u[3] = flag;
        rc_s = fn_snd(QID, msg);
        if (rc_s != 0) fn_free(QID, msg);
    }
    char ln[160]; long lk = 0;
    append(ln, &lk, "CMD19 ", 160); append(ln, &lk, label, 160);
    append(ln, &lk, " mode=", 160); append_ul(ln, &lk, mode, 160);
    append(ln, &lk, " flag=", 160); append_ul(ln, &lk, flag, 160);
    append(ln, &lk, " valloc=", 160); append_sl(ln, &lk, rc_v, 160);
    append(ln, &lk, " snd=", 160); append_sl(ln, &lk, rc_s, 160);
    log_line(ln);
    return (rc_v == 0 && rc_s == 0) ? 0 : -1;
}

static unsigned int sum_region(const volatile unsigned char *base, unsigned long off, unsigned long len) {
    unsigned int s = 0;
    for (unsigned long i = 0; i < len; i++) s += (unsigned int)base[off + i];
    return s;
}

static void log_appboard_sample(const volatile unsigned char *ab, unsigned long elapsed_ms, const char *phase, int force_log) {
    const volatile unsigned char *fd = ab + 0xd238UL;
    unsigned int cnt = (unsigned int)(*(const volatile unsigned short *)(fd + 0x00UL));
    unsigned int dx = *(const volatile unsigned int *)(fd + 0x08UL);
    unsigned int dy = *(const volatile unsigned int *)(fd + 0x0cUL);
    unsigned int s0 = sum_region(ab, 0xd238UL, 0x298UL);
    unsigned int s1 = sum_region(ab, 0x113e8UL, 0x1acUL);

    if (!force_log && cnt == 0 && s0 == 0) return;

    char ln[240]; long lk = 0;
    append(ln, &lk, "AB t=", 240); append_ul(ln, &lk, elapsed_ms, 240);
    append(ln, &lk, "ms [", 240); append(ln, &lk, phase, 240);
    append(ln, &lk, "] cnt=", 240); append_ul(ln, &lk, cnt, 240);
    append(ln, &lk, " d=", 240); append_ul(ln, &lk, dx, 240);
    append(ln, &lk, "x", 240); append_ul(ln, &lk, dy, 240);
    append(ln, &lk, " s0=", 240); append_ul(ln, &lk, s0, 240);
    append(ln, &lk, " s1=", 240); append_ul(ln, &lk, s1, 240);
    log_line(ln);

    unsigned int n = cnt;
    if (n > 6U) n = 6U;
    for (unsigned int i = 0; i < n; i++) {
        const volatile unsigned int *e = (const volatile unsigned int *)(fd + 0x10UL + (unsigned long)i * 0x18UL);
        long k = 0;
        append(ln, &k, "  F[", 240); append_ul(ln, &k, i, 240);
        append(ln, &k, "] type=0x", 240); append_hex(ln, &k, e[0], 240);
        append(ln, &k, " st=0x", 240); append_hex(ln, &k, e[1], 240);
        append(ln, &k, " x=", 240); append_ul(ln, &k, e[2], 240);
        append(ln, &k, " y=", 240); append_ul(ln, &k, e[3], 240);
        append(ln, &k, " w=", 240); append_ul(ln, &k, e[4], 240);
        append(ln, &k, " h=", 240); append_ul(ln, &k, e[5], 240);
        log_line(ln);
    }
}

static void dump_cp_halfwords(long fd, unsigned long off, unsigned long bytes, const char *tag) {
    if (bytes > 1024UL) bytes = 1024UL;
    unsigned short h[512];
    long rb = sc(NR_pread64, fd, (long)h, (long)bytes, (long)off);
    if (rb <= 0) return;
    unsigned long nh = (unsigned long)rb / 2UL;
    for (unsigned long i = 0; i < nh; i += 8) {
        char ln[150]; long lk = 0;
        append(ln, &lk, tag, 150); append(ln, &lk, " 0x", 150); append_hex(ln, &lk, off + i * 2UL, 150);
        append(ln, &lk, ":", 150);
        for (unsigned long j = 0; j < 8 && i + j < nh; j++) {
            append(ln, &lk, " ", 150);
            unsigned int v = h[i + j];
            static const char H[] = "0123456789abcdef";
            if (lk + 4 < 150) {
                ln[lk++] = H[(v >> 12) & 0xfU];
                ln[lk++] = H[(v >> 8) & 0xfU];
                ln[lk++] = H[(v >> 4) & 0xfU];
                ln[lk++] = H[v & 0xfU];
                ln[lk] = 0;
            }
        }
        log_line(ln);
    }
}

static unsigned long find_appfw_base(void) {
    long fd = sc(NR_openat, AT_FDCWD, (long)"/proc/self/maps", O_RDONLY, 0);
    if (fd < 0) return 0;
    long lpos = 0;
    for (;;) {
        long r = sc(NR_read, fd, (long)g_map_chunk, sizeof(g_map_chunk), 0);
        if (r <= 0) break;
        for (long i = 0; i < r; i++) {
            char ch = g_map_chunk[i];
            if (ch == '\n') {
                g_map_line[lpos] = 0; lpos = 0;
                const char *p = g_map_line;
                unsigned long lo = parse_hex_step(p, &p);
                if (*p != '-') continue;
                p++;
                (void)parse_hex_step(p, &p);
                while (*p == ' ' || *p == '\t') p++;
                while (*p && *p != ' ' && *p != '\t') p++;
                while (*p == ' ' || *p == '\t') p++;
                unsigned long foff = parse_hex_step(p, &p);
                while (*p && *p != ' ' && *p != '\t') p++;
                while (*p == ' ' || *p == '\t') p++;
                while (*p && *p != ' ' && *p != '\t') p++;
                while (*p == ' ' || *p == '\t') p++;
                while (*p && *p != ' ' && *p != '\t') p++;
                while (*p == ' ' || *p == '\t') p++;
                if (foff == 0 && has_cs(p, "appFw.so")) {
                    sc(NR_close, fd, 0, 0, 0);
                    return lo;
                }
            } else if (lpos < (long)sizeof(g_map_line) - 1) g_map_line[lpos++] = ch;
        }
    }
    sc(NR_close, fd, 0, 0, 0);
    return 0;
}

static void scan_cp_bl_target(long fd, unsigned long target, const char *tag) {
    unsigned long off = 0;
    int hits = 0;
    for (;;) {
        long rb = sc(NR_pread64, fd, (long)g_chunk, (long)sizeof(g_chunk), (long)off);
        if (rb < 4) break;
        unsigned long nh = (unsigned long)rb / 2UL;
        const unsigned short *h = (const unsigned short *)g_chunk;
        for (unsigned long i = 0; i + 1 < nh; i++) {
            unsigned int hw1 = h[i];
            unsigned int hw2 = h[i + 1];
            if ((hw1 & 0xf800U) == 0xf000U && ((hw2 & 0xd000U) == 0xd000U || (hw2 & 0xd000U) == 0x9000U)) {
                {
                    unsigned int S = (hw1 >> 10) & 1U;
                    unsigned int imm10 = hw1 & 0x3ffU;
                    unsigned int J1 = (hw2 >> 13) & 1U;
                    unsigned int J2 = (hw2 >> 11) & 1U;
                    unsigned int imm11 = hw2 & 0x7ffU;
                    unsigned int I1 = (~(J1 ^ S)) & 1U;
                    unsigned int I2 = (~(J2 ^ S)) & 1U;
                    unsigned int uoff = (S << 24) | (I1 << 23) | (I2 << 22) | (imm10 << 12) | (imm11 << 1);
                    long soff = (S) ? (long)(int)(uoff | 0xfe000000U) : (long)uoff;
                    unsigned long pc = off + i * 2UL + 4UL;
                    unsigned long dst = (unsigned long)((long)pc + soff);
                    if (dst == target && hits < 24) {
                        char ln[96]; long lk = 0;
                        append(ln, &lk, tag, 96);
                        append(ln, &lk, ((hw2 & 0x4000U) ? " BL @0x" : " BW @0x"), 96);
                        append_hex(ln, &lk, off + i * 2UL, 96);
                        log_line(ln);
                        hits++;
                    }
                }
            }
        }
        if ((unsigned long)rb < sizeof(g_chunk)) break;
        off += (unsigned long)rb - 2UL;
    }
}

static void scan_cp_movw_movt(long fd, unsigned short lo16, unsigned short hi16, const char *tag) {
    /* Thumb-2 MOVW: hw1 = 0xf240 | (imm4) | (i<<10), hw2 = (imm3<<12) | (Rd<<8) | imm8
     * For lo16 = 0x076b: imm4=0, i=0 -> hw1=0xf240; imm3=7, imm8=0x6b -> (hw2 & 0xf0ff)==0x706b
     * For hi16 = 0x9088: imm4=9, i=0 -> hw1=0xf2c9; imm3=0, imm8=0x88 -> (hw2 & 0xf0ff)==0x0088
     */
    unsigned int w1_lo = 0xf240U | (((unsigned int)lo16 >> 12) & 0xfU) | ((((unsigned int)lo16 >> 11) & 1U) << 10);
    unsigned int w2_lo_mask = 0xf0ffU;
    unsigned int w2_lo_val  = ((((unsigned int)lo16 >> 8) & 7U) << 12) | ((unsigned int)lo16 & 0xffU);
    unsigned int w1_hi = 0xf2c0U | (((unsigned int)hi16 >> 12) & 0xfU) | ((((unsigned int)hi16 >> 11) & 1U) << 10);
    unsigned int w2_hi_mask = 0xf0ffU;
    unsigned int w2_hi_val  = ((((unsigned int)hi16 >> 8) & 7U) << 12) | ((unsigned int)hi16 & 0xffU);

    unsigned long off = 0;
    int hits = 0;
    for (;;) {
        long rb = sc(NR_pread64, fd, (long)g_chunk, (long)sizeof(g_chunk), (long)off);
        if (rb < 8) break;
        unsigned long nh = (unsigned long)rb / 2UL;
        const unsigned short *h = (const unsigned short *)g_chunk;
        for (unsigned long i = 0; i + 2 < nh; i++) {
            if (h[i] == w1_lo && (h[i + 1] & w2_lo_mask) == w2_lo_val) {
                unsigned int rd = (h[i + 1] >> 8) & 0xfU;
                for (unsigned long j = i + 2; j + 1 < nh && j <= i + 16; j++) {
                    if (h[j] == w1_hi && (h[j + 1] & w2_hi_mask) == w2_hi_val && (((h[j + 1] >> 8) & 0xfU) == rd)) {
                        if (hits < 24) {
                            char ln[96]; long lk = 0;
                            append(ln, &lk, tag, 96);
                            append(ln, &lk, " r", 96); append_ul(ln, &lk, rd, 96);
                            append(ln, &lk, " @0x", 96); append_hex(ln, &lk, off + i * 2UL, 96);
                            log_line(ln);
                            hits++;
                        }
                        break;
                    }
                }
            }
        }
        if ((unsigned long)rb < sizeof(g_chunk)) break;
        off += (unsigned long)rb - 32UL;
    }
}

static void dump_str_at(long fd, unsigned long off, const char *tag) {
    char b[64];
    long rb = sc(NR_pread64, fd, (long)b, 48, (long)off);
    if (rb <= 0) return;
    b[rb] = 0;
    for (long i = 0; i < rb; i++) if (b[i] < 0x20 || b[i] > 0x7e) b[i] = '.';
    char ln[128]; long lk = 0;
    append(ln, &lk, tag, 128); append(ln, &lk, " @0x", 128); append_hex(ln, &lk, off, 128);
    append(ln, &lk, ": ", 128); append(ln, &lk, b, 128);
    log_line(ln);
}

static void scan_u32_3(long fd, unsigned int a, unsigned int b, unsigned int c) {
    unsigned long off = 0;
    int hits = 0;
    for (;;) {
        long rb = sc(NR_pread64, fd, (long)g_chunk, (long)sizeof(g_chunk), (long)off);
        if (rb < 4) break;
        unsigned long nw = (unsigned long)rb / 4UL;
        const unsigned int *w = (const unsigned int *)g_chunk;
        for (unsigned long i = 0; i < nw; i++) {
            unsigned int v = w[i];
            if ((v == a || v == b || v == c) && hits < 24) {
                char ln[96]; long lk = 0;
                append(ln, &lk, "PTR 0x", 96); append_hex8(ln, &lk, v, 96);
                append(ln, &lk, " @0x", 96); append_hex(ln, &lk, off + i * 4UL, 96);
                log_line(ln);
                hits++;
            }
        }
        off += (unsigned long)rb;
    }
}

static long g_im_pid __attribute__((unused)) = 0;
static unsigned long g_appfw_base __attribute__((unused)) = 0;

struct uipc_hdr_t {
    unsigned int qid;
    unsigned int pad;
    void *arg;
};

struct uipc_valloc_arg_t {
    void **msg_out;
    unsigned int size;
    int wait;
};

static long uipc_open_raw(void **shm_out, unsigned long *sz_out) {
    long ufd = sc(NR_openat, AT_FDCWD, (long)"/dev/uipc", O_RDWR, 0);
    if (ufd < 0) return ufd;
    unsigned int info[4];
    for (int i = 0; i < 4; i++) info[i] = 0;
    struct uipc_hdr_t h;
    h.qid = 0; h.pad = 0; h.arg = info;
    long rc = sc(NR_ioctl, ufd, (long)0x80000010UL, (long)&h, 0);
    if (rc < 0 || info[0] == 0) {
        sc(NR_close, ufd, 0, 0, 0);
        return -1;
    }
    unsigned long msz = (unsigned long)info[0];
    long m = sc6(NR_mmap, 0, (long)msz, PROT_READ | PROT_WRITE, MAP_SHARED, ufd, 0);
    if (m < 0 && m > -4096) {
        sc(NR_close, ufd, 0, 0, 0);
        return -2;
    }
    *shm_out = (void *)m;
    *sz_out = msz;
    return ufd;
}

static int uipc_send_cmd(long ufd, unsigned int cmd_id, const void *payload, unsigned int payload_sz) {
    const unsigned int QID = 0x9088076bU;
    void *msg = 0;
    struct uipc_valloc_arg_t va;
    va.msg_out = &msg;
    va.size = 8U + payload_sz;
    va.wait = 0;
    struct uipc_hdr_t h;
    h.qid = QID; h.pad = 0; h.arg = &va;
    long rcv = sc(NR_ioctl, ufd, (long)0x8000000aUL, (long)&h, 0);
    if (rcv != 0 || msg == 0) return (int)(rcv ? rcv : -99);

    volatile unsigned int *u = (volatile unsigned int *)msg;
    u[0] = cmd_id;
    u[1] = payload_sz;
    volatile unsigned char *dst = (volatile unsigned char *)msg + 8;
    const unsigned char *src = (const unsigned char *)payload;
    for (unsigned int i = 0; i < payload_sz; i++) dst[i] = src[i];

    h.qid = QID; h.pad = 0; h.arg = msg;
    long rcs = sc(NR_ioctl, ufd, (long)0x80000004UL, (long)&h, 0);
    if (rcs != 0) {
        h.qid = QID; h.pad = 0; h.arg = msg;
        sc(NR_ioctl, ufd, (long)0x8000000bUL, (long)&h, 0);
        return (int)rcs;
    }
    return 0;
}

static char g_ab_path[128];
static unsigned long g_ab_va = 0;

static void find_appboard_map(void) {
    g_ab_path[0] = 0;
    g_ab_va = 0;
    long fd = sc(NR_openat, AT_FDCWD, (long)"/proc/self/maps", O_RDONLY, 0);
    if (fd < 0) return;
    long lpos = 0;
    for (;;) {
        long r = sc(NR_read, fd, (long)g_map_chunk, sizeof(g_map_chunk), 0);
        if (r <= 0) break;
        for (long i = 0; i < r; i++) {
            char ch = g_map_chunk[i];
            if (ch == '\n') {
                g_map_line[lpos] = 0; lpos = 0;
                if (has_cs(g_map_line, "AppBoard") || has_cs(g_map_line, "appboard")) {
                    const char *p = g_map_line;
                    unsigned long lo = parse_hex_step(p, &p);
                    if (g_ab_va == 0) g_ab_va = lo;
                    while (*p && *p != '/') p++;
                    if (*p == '/' && g_ab_path[0] == 0) {
                        long k = 0;
                        append(g_ab_path, &k, p, sizeof(g_ab_path));
                    }
                    log_line(g_map_line);
                }
            } else if (lpos < (long)sizeof(g_map_line) - 1) g_map_line[lpos++] = ch;
        }
    }
    sc(NR_close, fd, 0, 0, 0);
}

static void dump_elf_words(long fd, unsigned long off, unsigned long bytes, const char *tag) {
    if (bytes > 512UL) bytes = 512UL;
    unsigned int w[128];
    long rb = sc(NR_pread64, fd, (long)w, (long)bytes, (long)off);
    if (rb <= 0) return;
    unsigned long nw = (unsigned long)rb / 4UL;
    for (unsigned long i = 0; i < nw; i += 4) {
        char ln[128]; long lk = 0;
        append(ln, &lk, tag, 128); append(ln, &lk, " 0x", 128); append_hex(ln, &lk, off + i * 4UL, 128);
        append(ln, &lk, ":", 128);
        for (unsigned long j = 0; j < 4 && i + j < nw; j++) {
            append(ln, &lk, " ", 128); append_hex8(ln, &lk, w[i + j], 128);
        }
        log_line(ln);
    }
}

static void list_dir(const char *path, const char *tag) {
    long fd = sc(NR_openat, AT_FDCWD, (long)path, O_RDONLY | O_DIRECTORY, 0);
    if (fd < 0) return;
    log_line(tag);
    char dbuf[1024];
    for (;;) {
        long n = sc(NR_getdents64, fd, (long)dbuf, sizeof(dbuf), 0);
        if (n <= 0) break;
        long pos = 0;
        while (pos < n) {
            unsigned short reclen = (unsigned short)((unsigned char)dbuf[pos + 16] | ((unsigned char)dbuf[pos + 17] << 8));
            const char *name = dbuf + pos + 19;
            if (name[0] != '.') log_line(name);
            if (reclen == 0) break;
            pos += reclen;
        }
    }
    sc(NR_close, fd, 0, 0, 0);
}

static void dump_text_file(const char *path, const char *tag) {
    long fd = sc(NR_openat, AT_FDCWD, (long)path, O_RDONLY, 0);
    if (fd < 0) return;
    log_line(tag);
    long lpos = 0;
    for (;;) {
        long r = sc(NR_read, fd, (long)g_map_chunk, sizeof(g_map_chunk), 0);
        if (r <= 0) break;
        for (long i = 0; i < r; i++) {
            char ch = g_map_chunk[i];
            if (ch == '\n') {
                g_map_line[lpos] = 0; lpos = 0;
                log_line(g_map_line);
            } else if (lpos < (long)sizeof(g_map_line) - 1) {
                g_map_line[lpos++] = ch;
            }
        }
    }
    if (lpos > 0) { g_map_line[lpos] = 0; log_line(g_map_line); }
    sc(NR_close, fd, 0, 0, 0);
}

static void list_proc_nonpid(void) {
    long fd = sc(NR_openat, AT_FDCWD, (long)"/proc", O_RDONLY | O_DIRECTORY, 0);
    if (fd < 0) return;
    log_line("--- /proc (non-pid) ---");
    char dbuf[1024];
    char line[220]; long lk = 0; line[0] = 0;
    for (;;) {
        long n = sc(NR_getdents64, fd, (long)dbuf, sizeof(dbuf), 0);
        if (n <= 0) break;
        long pos = 0;
        while (pos < n) {
            unsigned short reclen = (unsigned short)((unsigned char)dbuf[pos + 16] | ((unsigned char)dbuf[pos + 17] << 8));
            const char *name = dbuf + pos + 19;
            if (name[0] != '.' && !is_digits(name)) {
                if (lk > 180) { log_line(line); lk = 0; line[0] = 0; }
                if (lk > 0) append(line, &lk, " ", 220);
                append(line, &lk, name, 220);
            }
            if (reclen == 0) break;
            pos += reclen;
        }
    }
    if (lk > 0) log_line(line);
    sc(NR_close, fd, 0, 0, 0);
}

static void read_pa_u32(long mfd, unsigned long pa, int count, const char *tag) {
    unsigned long page = pa & ~0xfffUL;
    unsigned long off = pa & 0xfffUL;
    long m = sc6(NR_mmap, 0, 0x2000L, PROT_READ, MAP_SHARED, mfd, (long)page);
    if (m < 0 && m > -4096) return;
    const volatile unsigned int *p = (const volatile unsigned int *)((unsigned long)m + off);
    char ln[180]; long lk = 0;
    append(ln, &lk, tag, 180); append(ln, &lk, " pa=0x", 180); append_hex(ln, &lk, pa, 180);
    append(ln, &lk, ":", 180);
    for (int i = 0; i < count; i++) {
        append(ln, &lk, " ", 180); append_hex8(ln, &lk, p[i], 180);
    }
    log_line(ln);
    sc(NR_munmap, m, 0x2000L, 0, 0);
}

static void scan_appfw_bl_cmd(long fd, unsigned long target_va, const char *tag) {
    if (!load_elf_sections(fd)) return;
    int hits = 0;
    for (unsigned long off = 0; off < g_tx_sz && hits < 32; off += sizeof(g_chunk)) {
        unsigned long chunk_sz = sizeof(g_chunk);
        if (off + chunk_sz > g_tx_sz) chunk_sz = g_tx_sz - off;
        long rb = sc(NR_pread64, fd, (long)g_chunk, (long)chunk_sz, (long)(g_tx_off + off));
        if (rb < 4) break;
        unsigned long nw = (unsigned long)rb / 4UL;
        const unsigned int *w = (const unsigned int *)g_chunk;
        for (unsigned long i = 0; i < nw && hits < 32; i++) {
            unsigned int ins = w[i];
            /* BL: (ins & 0xfc000000) == 0x94000000 */
            if ((ins & 0xfc000000U) == 0x94000000U) {
                int imm26 = (int)(ins & 0x03ffffffU);
                if (imm26 & 0x02000000) imm26 |= (int)0xfc000000U;
                unsigned long pc = g_tx_va + off + i * 4UL;
                unsigned long dst = (unsigned long)((long)pc + (long)imm26 * 4L);
                if (dst == target_va) {
                    /* Look back 10 insns for mov w1/w2, #imm (0x52800000) */
                    unsigned int cmd_imm = 0xffffU;
                    for (unsigned long k = 1; k <= 10 && i >= k; k++) {
                        unsigned int p = w[i - k];
                        if ((p & 0xffe0001eU) == 0x52800000U || (p & 0xffe0001fU) == 0x52800001U || (p & 0xffe0001fU) == 0x52800002U) {
                            unsigned int v = (p >> 5) & 0xffffU;
                            if (v <= 0x3fU) { cmd_imm = v; break; }
                        }
                    }
                    char ln[120]; long lk = 0;
                    append(ln, &lk, tag, 120); append(ln, &lk, " BL @0x", 120); append_hex(ln, &lk, pc, 120);
                    append(ln, &lk, " imm=0x", 120); append_hex(ln, &lk, cmd_imm, 120);
                    log_line(ln);
                    hits++;
                }
            }
        }
    }
}

static unsigned long g_arb_base __attribute__((unused)) = 0;

static unsigned long find_lib_base(const char *needle) {
    long fd = sc(NR_openat, AT_FDCWD, (long)"/proc/self/maps", O_RDONLY, 0);
    if (fd < 0) return 0;
    long lpos = 0;
    for (;;) {
        long r = sc(NR_read, fd, (long)g_map_chunk, sizeof(g_map_chunk), 0);
        if (r <= 0) break;
        for (long i = 0; i < r; i++) {
            char ch = g_map_chunk[i];
            if (ch == '\n') {
                g_map_line[lpos] = 0; lpos = 0;
                const char *p = g_map_line;
                unsigned long lo = parse_hex_step(p, &p);
                if (*p != '-') continue;
                p++;
                (void)parse_hex_step(p, &p);
                while (*p == ' ' || *p == '\t') p++;
                while (*p && *p != ' ' && *p != '\t') p++;
                while (*p == ' ' || *p == '\t') p++;
                unsigned long foff = parse_hex_step(p, &p);
                while (*p && *p != ' ' && *p != '\t') p++;
                while (*p == ' ' || *p == '\t') p++;
                while (*p && *p != ' ' && *p != '\t') p++;
                while (*p == ' ' || *p == '\t') p++;
                while (*p && *p != ' ' && *p != '\t') p++;
                while (*p == ' ' || *p == '\t') p++;
                if (foff == 0 && has_cs(p, needle)) {
                    sc(NR_close, fd, 0, 0, 0);
                    return lo;
                }
            } else if (lpos < (long)sizeof(g_map_line) - 1) g_map_line[lpos++] = ch;
        }
    }
    sc(NR_close, fd, 0, 0, 0);
    return 0;
}

/* v216: find every copy of the (655360, 491520) denom pair in im.elf rw memory
 * via /proc/<im>/mem (not our CoW copy), then diff a 24-word window around each hit. */
#define MAXHITS 16
static unsigned long g_hit[MAXHITS];
static int g_nhit = 0;

static void scan_denom_region(long mfd, unsigned long lo, unsigned long len, unsigned long deadline) {
    for (unsigned long off = 0; off < len && g_nhit < MAXHITS; off += sizeof(g_chunk) - 8UL) {
        if (now_ms() > deadline) return;
        unsigned long cn = sizeof(g_chunk);
        if (off + cn > len) cn = len - off;
        long rb = sc(NR_pread64, mfd, (long)g_chunk, (long)cn, (long)(lo + off));
        if (rb < 8) continue;
        const unsigned int *w = (const unsigned int *)g_chunk;
        unsigned long nw = (unsigned long)rb / 4UL;
        for (unsigned long i = 0; i + 1 < nw && g_nhit < MAXHITS; i++) {
            if (w[i] == 0x000a0000U && w[i + 1] == 0x00078000U) {
                unsigned long a = lo + off + i * 4UL;
                if (g_nhit == 0 || g_hit[g_nhit - 1] != a) g_hit[g_nhit++] = a;
            }
        }
    }
}

static void scan_im_denom(long mfd, unsigned long deadline) {
    long fd = sc(NR_openat, AT_FDCWD, (long)"/proc/self/maps", O_RDONLY, 0);
    if (fd < 0) return;
    long lpos = 0;
    unsigned long scanned_total = 0;
    for (;;) {
        long r = sc(NR_read, fd, (long)g_map_chunk, sizeof(g_map_chunk), 0);
        if (r <= 0) break;
        for (long i = 0; i < r; i++) {
            char ch = g_map_chunk[i];
            if (ch != '\n') {
                if (lpos < (long)sizeof(g_map_line) - 1) g_map_line[lpos++] = ch;
                continue;
            }
            g_map_line[lpos] = 0; lpos = 0;
            const char *p = g_map_line;
            unsigned long lo = parse_hex_step(p, &p);
            if (*p != '-') continue;
            p++;
            unsigned long hi = parse_hex_step(p, &p);
            if (!(p[0] == ' ' && p[1] == 'r' && p[2] == 'w')) continue;
            /* v217 safety: anonymous/heap rw only (no file or device mappings), small regions, capped total */
            if (has_cs(g_map_line, "/") || has_cs(g_map_line, "[v")) continue;
            if (hi <= lo || hi - lo > (8UL << 20)) continue;
            if (scanned_total + (hi - lo) > (32UL << 20)) break;
            scanned_total += hi - lo;
            scan_denom_region(mfd, lo, hi - lo, deadline);
        }
    }
    sc(NR_close, fd, 0, 0, 0);
}

static unsigned int g_prevwin[MAXHITS][24];
static int g_havewin[MAXHITS];
static int g_winlogs = 0;

static void diff_denom_windows(long mfd, unsigned long el) {
    for (int h = 0; h < g_nhit; h++) {
        unsigned int cur[24];
        unsigned long base = g_hit[h] - 0x40UL;
        long rb = sc(NR_pread64, mfd, (long)cur, 96L, (long)base);
        if (rb != 96L) continue;
        if (g_havewin[h]) {
            for (int i = 0; i < 24 && g_winlogs < 80; i++) {
                if (cur[i] != g_prevwin[h][i]) {
                    char ln[140]; long lk = 0;
                    append(ln, &lk, "W", 140); append_ul(ln, &lk, (unsigned long)h, 140);
                    append(ln, &lk, " t=", 140); append_ul(ln, &lk, el, 140);
                    append(ln, &lk, " @0x", 140); append_hex(ln, &lk, base + (unsigned long)i * 4UL, 140);
                    append(ln, &lk, " ", 140); append_hex8(ln, &lk, g_prevwin[h][i], 140);
                    append(ln, &lk, " -> ", 140); append_hex8(ln, &lk, cur[i], 140);
                    log_line(ln);
                    g_winlogs++;
                }
            }
        }
        for (int i = 0; i < 24; i++) g_prevwin[h][i] = cur[i];
        g_havewin[h] = 1;
    }
}

static void scan_appfw_cmd13(long fd) {
    if (!load_elf_sections(fd)) return;
    int hits = 0;
    for (unsigned long off = 0; off < g_tx_sz && hits < 16; off += sizeof(g_chunk)) {
        unsigned long cn = sizeof(g_chunk);
        if (off + cn > g_tx_sz) cn = g_tx_sz - off;
        long rb = sc(NR_pread64, fd, (long)g_chunk, (long)cn, (long)(g_tx_off + off));
        if (rb < 16) break;
        unsigned long nw = (unsigned long)rb / 4UL;
        const unsigned int *w = (const unsigned int *)g_chunk;
        for (unsigned long i = 0; i + 8 < nw && hits < 16; i++) {
            /* mov w?, #0x13: (ins & 0xffffffe0) == 0x52800260 */
            if ((w[i] & 0xffffffe0U) == 0x52800260U) {
                for (unsigned long j = 1; j <= 10 && i + j < nw; j++) {
                    /* mov w?, #0x14: (ins & 0xffffffe0) == 0x52800280 */
                    if ((w[i + j] & 0xffffffe0U) == 0x52800280U) {
                        unsigned long pc = g_tx_va + off + i * 4UL;
                        char ln[120]; long lk = 0;
                        append(ln, &lk, "CMD13_PAIR @0x", 120); append_hex(ln, &lk, pc, 120);
                        append(ln, &lk, " +", 120); append_ul(ln, &lk, j * 4UL, 120);
                        log_line(ln);
                        hits++;
                        break;
                    }
                }
            }
        }
    }
}

static void dump_cp_hw(long cpfd, unsigned long off, unsigned long nbytes, const char *tag) {
    if (nbytes > 256UL) nbytes = 256UL;
    unsigned short hw[128];
    if (sc(NR_pread64, cpfd, (long)hw, (long)nbytes, (long)off) != (long)nbytes) return;
    unsigned long nh = nbytes / 2UL;
    static const char H[] = "0123456789abcdef";
    for (unsigned long i = 0; i < nh; i += 8) {
        char ln[128]; long lk = 0;
        append(ln, &lk, tag, 128); append(ln, &lk, " 0x", 128); append_hex(ln, &lk, off + i * 2UL, 128);
        append(ln, &lk, ":", 128);
        for (unsigned long j = 0; j < 8 && i + j < nh; j++) {
            append(ln, &lk, " ", 128);
            unsigned short v = hw[i + j];
            for (int s = 12; s >= 0; s -= 4) {
                if (lk < 127) ln[lk++] = H[(v >> s) & 0xfU];
            }
            ln[lk] = 0;
        }
        log_line(ln);
    }
}

static void log_face_sample(const volatile unsigned char *ab, unsigned long el, const char *tag) {
    const volatile unsigned char *fb = ab + 0x113e8UL;
    unsigned int cnt = (unsigned int)(*(const volatile unsigned short *)(fb + 0x00UL));
    unsigned int dx = *(const volatile unsigned int *)(fb + 0x08UL);
    unsigned int dy = *(const volatile unsigned int *)(fb + 0x0cUL);
    unsigned int s1 = sum_region(ab, 0x113e8UL, 0x1acUL);
    char ln[180]; long lk = 0;
    append(ln, &lk, "FACE t=", 180); append_ul(ln, &lk, el, 180);
    append(ln, &lk, "ms [", 180); append(ln, &lk, tag, 180);
    append(ln, &lk, "] cnt=", 180); append_ul(ln, &lk, cnt, 180);
    append(ln, &lk, " d=", 180); append_ul(ln, &lk, dx, 180);
    append(ln, &lk, "x", 180); append_ul(ln, &lk, dy, 180);
    append(ln, &lk, " s1=", 180); append_ul(ln, &lk, s1, 180);
    log_line(ln);
    unsigned int n = cnt;
    if (n > 6U) n = 6U;
    for (unsigned int i = 0; i < n; i++) {
        const volatile unsigned int *e = (const volatile unsigned int *)(fb + 0x10UL + i * 0x18UL);
        char fl[160]; long fk = 0;
        append(fl, &fk, "  B[", 160); append_ul(fl, &fk, i, 160);
        append(fl, &fk, "] type=", 160); append_ul(fl, &fk, e[0], 160);
        append(fl, &fk, " st=", 160); append_ul(fl, &fk, e[1], 160);
        append(fl, &fk, " x=", 160); append_ul(fl, &fk, e[2], 160);
        append(fl, &fk, " y=", 160); append_ul(fl, &fk, e[3], 160);
        append(fl, &fk, " w=", 160); append_ul(fl, &fk, e[4], 160);
        append(fl, &fk, " h=", 160); append_ul(fl, &fk, e[5], 160);
        log_line(fl);
    }
}

static void scan_cp_senders_1912c18(long afd, long mfd) {
    if (!load_elf_sections(afd)) return;
    const unsigned long target = 0x1912c18UL;
    int hits = 0;
    for (unsigned long off = 0; off < g_tx_sz && hits < 40; off += sizeof(g_chunk)) {
        unsigned long cn = sizeof(g_chunk);
        if (off + cn > g_tx_sz) cn = g_tx_sz - off;
        long rb = sc(NR_pread64, afd, (long)g_chunk, (long)cn, (long)(g_tx_off + off));
        if (rb < 4) break;
        unsigned long nw = (unsigned long)rb / 4UL;
        const unsigned int *w = (const unsigned int *)g_chunk;
        for (unsigned long i = 0; i < nw && hits < 40; i++) {
            unsigned int ins = w[i];
            if ((ins & 0xfc000000U) == 0x94000000U) {
                int imm26 = (int)(ins & 0x03ffffffU);
                if (imm26 & 0x02000000) imm26 |= (int)0xfc000000U;
                unsigned long pc = g_tx_va + off + i * 4UL;
                unsigned long dst = (unsigned long)((long)pc + (long)imm26 * 4L);
                if (dst == target) {
                    /* Look back 16 insns for mov w?, #imm (cmd_id, size) and adrp+add */
                    unsigned int cmd_id = 0xffffU, sz_id = 0xffffU;
                    unsigned long bss_va = 0;
                    for (unsigned long k = 1; k <= 16 && i >= k; k++) {
                        unsigned int p = w[i - k];
                        if ((p & 0xffe00000U) == 0x52800000U) {
                            unsigned int v = (p >> 5) & 0xffffU;
                            if (v <= 0x30U && cmd_id == 0xffffU) cmd_id = v;
                            else if (v > 0 && sz_id == 0xffffU) sz_id = v;
                        }
                        if ((p & 0x9f000000U) == 0x90000000U && k > 1) {
                            unsigned int next = w[i - k + 1];
                            if ((next & 0xffc00000U) == 0x91000000U) {
                                unsigned int rd = p & 0x1fU;
                                unsigned int rn = (next >> 5) & 0x1fU;
                                if (rd == rn) {
                                    unsigned long pg = decode_adrp_pg(pc - k * 4UL, p);
                                    unsigned long lo = (unsigned long)((next >> 10) & 0xfffU);
                                    bss_va = pg + lo;
                                }
                            }
                        }
                    }
                    char ln[180]; long lk = 0;
                    append(ln, &lk, "SND @0x", 180); append_hex(ln, &lk, pc, 180);
                    append(ln, &lk, " cmd=0x", 180); append_hex(ln, &lk, cmd_id, 180);
                    append(ln, &lk, " sz=0x", 180); append_hex(ln, &lk, sz_id, 180);
                    append(ln, &lk, " bss=0x", 180); append_hex(ln, &lk, bss_va, 180);
                    log_line(ln);
                    if ((cmd_id == 0x13U || sz_id == 0x14U || cmd_id == 0x11U) && bss_va != 0 && mfd >= 0 && g_appfw_base != 0) {
                        unsigned int d[8];
                        if (sc(NR_pread64, mfd, (long)d, 32L, (long)(g_appfw_base + bss_va)) == 32L) {
                            char dl[180]; long dk = 0;
                            append(dl, &dk, "  LIVE 0x", 180); append_hex(dl, &dk, bss_va, 180);
                            append(dl, &dk, ":", 180);
                            for (int j = 0; j < 8; j++) {
                                append(dl, &dk, " ", 180); append_hex8(dl, &dk, d[j], 180);
                            }
                            log_line(dl);
                        }
                    }
                    hits++;
                }
            }
        }
    }
}

static void scan_cp_attach_in_range(long cpfd, unsigned long start, unsigned long end, unsigned long attach_addr) {
    unsigned long off = start;
    int hits = 0;
    while (off < end && hits < 32) {
        unsigned long cn = sizeof(g_chunk);
        if (off + cn > end) cn = end - off;
        long rb = sc(NR_pread64, cpfd, (long)g_chunk, (long)cn, (long)off);
        if (rb < 4) break;
        unsigned long nh = (unsigned long)rb / 2UL;
        const unsigned short *h = (const unsigned short *)g_chunk;
        for (unsigned long i = 0; i + 1 < nh && hits < 32; i++) {
            unsigned int hw1 = h[i], hw2 = h[i + 1];
            /* Match both BL (0xd000) and B.W (0x9000) */
            if ((hw1 & 0xf800U) == 0xf000U && (hw2 & 0x9000U) == 0x9000U) {
                unsigned int s = (hw1 >> 10) & 1U;
                unsigned int j1 = (hw2 >> 13) & 1U;
                unsigned int j2 = (hw2 >> 11) & 1U;
                unsigned int i1 = (~(j1 ^ s)) & 1U;
                unsigned int i2 = (~(j2 ^ s)) & 1U;
                unsigned int imm10 = hw1 & 0x3ffU;
                unsigned int imm11 = hw2 & 0x7ffU;
                unsigned int uoff = (s << 24) | (i1 << 23) | (i2 << 22) | (imm10 << 12) | (imm11 << 1);
                if (s) uoff |= 0xfe000000U;
                unsigned long pc = off + i * 2UL;
                unsigned long dst = (unsigned long)((long)(pc + 4UL) + (long)(int)uoff);
                if (dst == attach_addr) {
                    unsigned int cmd = 0xffU;
                    for (unsigned long k = 1; k <= 8 && i >= k; k++) {
                        if ((h[i - k] & 0xff00U) == 0x2100U) { cmd = h[i - k] & 0xffU; break; }
                    }
                    char ln[96]; long lk = 0;
                    append(ln, &lk, "ATT @0x", 96); append_hex(ln, &lk, pc, 96);
                    append(ln, &lk, " cmd=0x", 96); append_hex(ln, &lk, cmd, 96);
                    log_line(ln);
                    hits++;
                }
            }
        }
        if ((unsigned long)rb < sizeof(g_chunk)) break;
        off += (unsigned long)rb - 4UL;
    }
}

#define O_NONBLOCK    04000

static void dump_input_devices(void) {
    long fd = sc(NR_openat, AT_FDCWD, (long)"/proc/bus/input/devices", O_RDONLY, 0);
    if (fd >= 0) {
        char buf[4096];
        long n = sc(NR_read, fd, (long)buf, (long)sizeof(buf) - 1, 0);
        sc(NR_close, fd, 0, 0, 0);
        if (n > 0) {
            buf[n] = 0;
            long s = 0;
            for (long i = 0; i <= n; i++) {
                if (buf[i] == '\n' || buf[i] == 0) {
                    buf[i] = 0;
                    const char *ln = buf + s;
                    if (ln[0] == 'I' || ln[0] == 'N' || ln[0] == 'H') {
                        char out[160]; long ok = 0;
                        append(out, &ok, "INP ", 160); append(out, &ok, ln, 160);
                        log_line(out);
                    }
                    s = i + 1;
                }
            }
        }
    } else {
        log_line("INP /proc/bus/input/devices unreadable");
    }
    long dfd = sc(NR_openat, AT_FDCWD, (long)"/dev/input", O_RDONLY | O_DIRECTORY, 0);
    if (dfd >= 0) {
        char db[1024];
        for (;;) {
            long n = sc(NR_getdents64, dfd, (long)db, sizeof(db), 0);
            if (n <= 0) break;
            long pos = 0;
            while (pos < n) {
                unsigned short rl = (unsigned short)((unsigned char)db[pos + 16] | ((unsigned char)db[pos + 17] << 8));
                const char *nm = db + pos + 19;
                if (nm[0] != '.') {
                    char out[96]; long ok = 0;
                    append(out, &ok, "DEV_INP ", 96); append(out, &ok, nm, 96);
                    log_line(out);
                }
                if (rl == 0) break;
                pos += rl;
            }
        }
        sc(NR_close, dfd, 0, 0, 0);
    }
}

static void scan_appboard_denom_tables(const volatile unsigned char *ab, unsigned long el) {
    /* Find every 0x000a0000 (655360) followed by 0x00078000 (491520) across AppBoard (0..0x18a00) */
    int hits = 0;
    for (unsigned long off = 8; off + 0x28 <= 0x18a00UL && hits < 24; off += 4) {
        unsigned int w0 = *(const volatile unsigned int *)(ab + off);
        unsigned int w1 = *(const volatile unsigned int *)(ab + off + 4);
        if (w0 == 655360U && w1 == 491520U) {
            unsigned long base = off - 8UL;
            unsigned int cnt = (unsigned int)(*(const volatile unsigned short *)(ab + base));
            unsigned int hdr2 = *(const volatile unsigned int *)(ab + base + 4);
            char ln[180]; long lk = 0;
            append(ln, &lk, "TBL t=", 180); append_ul(ln, &lk, el, 180);
            append(ln, &lk, "ms @+0x", 180); append_hex(ln, &lk, base, 180);
            append(ln, &lk, " cnt=", 180); append_ul(ln, &lk, cnt, 180);
            append(ln, &lk, " h4=0x", 180); append_hex(ln, &lk, hdr2, 180);
            log_line(ln);
            unsigned int show = (cnt <= 4U) ? cnt : 4U;
            for (unsigned int i = 0; i < show && base + 0x10UL + (i + 1) * 0x18UL <= 0x18a00UL; i++) {
                const volatile unsigned int *e = (const volatile unsigned int *)(ab + base + 0x10UL + i * 0x18UL);
                char fl[180]; long fk = 0;
                append(fl, &fk, "  E[", 180); append_ul(fl, &fk, i, 180);
                append(fl, &fk, "] t=0x", 180); append_hex(fl, &fk, e[0], 180);
                append(fl, &fk, " st=0x", 180); append_hex(fl, &fk, e[1], 180);
                append(fl, &fk, " x=", 180); append_ul(fl, &fk, e[2], 180);
                append(fl, &fk, " y=", 180); append_ul(fl, &fk, e[3], 180);
                append(fl, &fk, " w=", 180); append_ul(fl, &fk, e[4], 180);
                append(fl, &fk, " h=", 180); append_ul(fl, &fk, e[5], 180);
                log_line(fl);
            }
            hits++;
            off += 0x10;
        }
    }
}

static unsigned int g_ab_blk_hash[1600];
static unsigned int g_ab_blk_chg[1600];

static void ab_diff_snapshot(const volatile unsigned char *ab, int init_only) {
    unsigned long nblk = 0x18a00UL / 64UL;
    if (nblk > 1600UL) nblk = 1600UL;
    for (unsigned long b = 0; b < nblk; b++) {
        unsigned int h = 2166136261U;
        const volatile unsigned int *p = (const volatile unsigned int *)(ab + b * 64UL);
        for (int j = 0; j < 16; j++) {
            h ^= p[j];
            h *= 16777619U;
        }
        if (init_only) {
            g_ab_blk_hash[b] = h;
            g_ab_blk_chg[b] = 0;
        } else if (h != g_ab_blk_hash[b]) {
            g_ab_blk_hash[b] = h;
            g_ab_blk_chg[b]++;
        }
    }
}

static void ab_diff_report(const volatile unsigned char *ab) {
    unsigned long nblk = 0x18a00UL / 64UL;
    if (nblk > 1600UL) nblk = 1600UL;
    int shown = 0;
    for (unsigned long b = 0; b < nblk && shown < 40; b++) {
        unsigned int c = g_ab_blk_chg[b];
        if (c == 0) continue;
        unsigned long off = b * 64UL;
        /* Skip already-known face table 0x113e0..0x115c0 to surface NEW Touch-Tracking / key regions */
        if (off >= 0x113c0UL && off < 0x115c0UL) continue;
        const volatile unsigned int *p = (const volatile unsigned int *)(ab + off);
        char ln[220]; long lk = 0;
        append(ln, &lk, "CHG +0x", 220); append_hex(ln, &lk, off, 220);
        append(ln, &lk, " n=", 220); append_ul(ln, &lk, c, 220);
        append(ln, &lk, ":", 220);
        for (int j = 0; j < 8; j++) {
            append(ln, &lk, " ", 220); append_hex8(ln, &lk, p[j], 220);
        }
        log_line(ln);
        shown++;
    }
}

static void log_box_table(const volatile unsigned char *ab, unsigned long off, const char *name, unsigned long el) {
    const volatile unsigned char *tb = ab + off;
    unsigned int cnt = (unsigned int)(*(const volatile unsigned short *)(tb + 0x00UL));
    unsigned int dx = *(const volatile unsigned int *)(tb + 0x08UL);
    unsigned int dy = *(const volatile unsigned int *)(tb + 0x0cUL);
    char ln[180]; long lk = 0;
    append(ln, &lk, name, 180); append(ln, &lk, " t=", 180); append_ul(ln, &lk, el, 180);
    append(ln, &lk, "ms cnt=", 180); append_ul(ln, &lk, cnt, 180);
    append(ln, &lk, " d=", 180); append_ul(ln, &lk, dx, 180);
    append(ln, &lk, "x", 180); append_ul(ln, &lk, dy, 180);
    log_line(ln);
    unsigned int n = (cnt <= 4U) ? cnt : 4U;
    for (unsigned int i = 0; i < n; i++) {
        const volatile unsigned int *e = (const volatile unsigned int *)(tb + 0x10UL + i * 0x18UL);
        char fl[180]; long fk = 0;
        append(fl, &fk, "  [", 180); append_ul(fl, &fk, i, 180);
        append(fl, &fk, "] t=0x", 180); append_hex(fl, &fk, e[0], 180);
        append(fl, &fk, " st=0x", 180); append_hex(fl, &fk, e[1], 180);
        append(fl, &fk, " x=", 180); append_ul(fl, &fk, e[2], 180);
        append(fl, &fk, " y=", 180); append_ul(fl, &fk, e[3], 180);
        append(fl, &fk, " w=", 180); append_ul(fl, &fk, e[4], 180);
        append(fl, &fk, " h=", 180); append_ul(fl, &fk, e[5], 180);
        log_line(fl);
    }
}

static void ab_diff_report_hot(const volatile unsigned char *ab) {
    unsigned long nblk = 0x18a00UL / 64UL;
    if (nblk > 1600UL) nblk = 1600UL;
    int shown = 0;
    /* First report ALL blocks with >= 4 changes (live moving data!) */
    for (unsigned long b = 0; b < nblk && shown < 50; b++) {
        unsigned int c = g_ab_blk_chg[b];
        if (c < 4U) continue;
        unsigned long off = b * 64UL;
        const volatile unsigned int *p = (const volatile unsigned int *)(ab + off);
        char ln[220]; long lk = 0;
        append(ln, &lk, "HOT +0x", 220); append_hex(ln, &lk, off, 220);
        append(ln, &lk, " n=", 220); append_ul(ln, &lk, c, 220);
        append(ln, &lk, ":", 220);
        for (int j = 0; j < 8; j++) {
            append(ln, &lk, " ", 220); append_hex8(ln, &lk, p[j], 220);
        }
        log_line(ln);
        shown++;
    }
    if (shown == 0) log_line("HOT: none with n>=4");
}

#ifdef RECON_KEYS
static void recon_keys_run(void) {
    /* 1) List interesting /dev entries */
    {
        long dfd = sc(NR_openat, AT_FDCWD, (long)"/dev", O_RDONLY | O_DIRECTORY, 0);
        if (dfd >= 0) {
            char db[2048];
            int cnt = 0;
            for (;;) {
                long n = sc(NR_getdents64, dfd, (long)db, sizeof(db), 0);
                if (n <= 0) break;
                long pos = 0;
                while (pos < n) {
                    unsigned short rl = (unsigned short)((unsigned char)db[pos + 16] | ((unsigned char)db[pos + 17] << 8));
                    const char *nm = db + pos + 19;
                    int skip = (nm[0] == '.') ||
                               (nm[0] == 't' && nm[1] == 't' && nm[2] == 'y') ||
                               (nm[0] == 'r' && nm[1] == 'a' && nm[2] == 'm') ||
                               (nm[0] == 'l' && nm[1] == 'o' && nm[2] == 'o' && nm[3] == 'p') ||
                               (nm[0] == 'v' && nm[1] == 'c' && nm[2] == 's') ||
                               (nm[0] == 'p' && nm[1] == 't' && nm[2] == 'y');
                    if (!skip && cnt < 80) {
                        cnt++;
                        char ln[96]; long lk = 0;
                        append(ln, &lk, "DEV ", 96); append(ln, &lk, nm, 96);
                        log_line(ln);
                    }
                    if (rl == 0) break;
                    pos += rl;
                }
            }
            sc(NR_close, dfd, 0, 0, 0);
        }
    }

    /* 2) List /proc/<im_pid>/fd symlinks */
    {
        char fdir[48]; long fk = 0;
        append(fdir, &fk, "/proc/", 48);
        append_ul(fdir, &fk, (unsigned long)g_im_pid, 48);
        append(fdir, &fk, "/fd", 48);
        long dfd = sc(NR_openat, AT_FDCWD, (long)fdir, O_RDONLY | O_DIRECTORY, 0);
        if (dfd >= 0) {
            char db[2048];
            int cnt = 0;
            for (;;) {
                long n = sc(NR_getdents64, dfd, (long)db, sizeof(db), 0);
                if (n <= 0) break;
                long pos = 0;
                while (pos < n) {
                    unsigned short rl = (unsigned short)((unsigned char)db[pos + 16] | ((unsigned char)db[pos + 17] << 8));
                    const char *nm = db + pos + 19;
                    if (is_digits(nm) && cnt < 80) {
                        char p[64], tgt[128]; long pk = 0;
                        append(p, &pk, fdir, 64); append(p, &pk, "/", 64); append(p, &pk, nm, 64);
                        long r = sc(NR_readlinkat, AT_FDCWD, (long)p, (long)tgt, sizeof(tgt) - 1);
                        if (r > 0) {
                            tgt[r] = 0;
                            if (!has_cs(tgt, "anon_inode") && !has_cs(tgt, "pipe:") && !has_cs(tgt, "socket:")) {
                                cnt++;
                                char ln[180]; long lk = 0;
                                append(ln, &lk, "IMFD ", 180); append(ln, &lk, nm, 180);
                                append(ln, &lk, " -> ", 180); append(ln, &lk, tgt, 180);
                                log_line(ln);
                            }
                        }
                    }
                    if (rl == 0) break;
                    pos += rl;
                }
            }
            sc(NR_close, dfd, 0, 0, 0);
        }
    }

    /* 3) Find key/button/input/event .so modules in /proc/<im_pid>/maps */
    {
        char mp[48]; long mk = 0;
        append(mp, &mk, "/proc/", 48); append_ul(mp, &mk, (unsigned long)g_im_pid, 48); append(mp, &mk, "/maps", 48);
        long fd = sc(NR_openat, AT_FDCWD, (long)mp, O_RDONLY, 0);
        if (fd >= 0) {
            char chunk[1024], line[256];
            long lpos = 0;
            int cnt = 0;
            for (;;) {
                long r = sc(NR_read, fd, (long)chunk, sizeof(chunk), 0);
                if (r <= 0) break;
                for (long i = 0; i < r; i++) {
                    char ch = chunk[i];
                    if (ch == '\n') {
                        line[lpos] = 0; lpos = 0;
                        if (has_cs(line, " 00000000 ") && has_cs(line, ".so") &&
                            (has_ci(line, "key") || has_ci(line, "btn") || has_ci(line, "input") ||
                             has_ci(line, "drv") || has_ci(line, "dev") || has_ci(line, "ui") ||
                             has_ci(line, "hid") || has_ci(line, "evt") || has_ci(line, "sw") ||
                             has_ci(line, "gpio") || has_ci(line, "panel") || has_ci(line, "touch")) &&
                            cnt < 60) {
                            cnt++;
                            char ln[220]; long lk = 0;
                            append(ln, &lk, "SO ", 220); append(ln, &lk, line, 220);
                            log_line(ln);
                        }
                    } else if (lpos < (long)sizeof(line) - 1) {
                        line[lpos++] = ch;
                    }
                }
            }
            sc(NR_close, fd, 0, 0, 0);
        }
    }

    /* 4) Check /proc/interrupts for key/gpio/touch IRQs */
    {
        long fd = sc(NR_openat, AT_FDCWD, (long)"/proc/interrupts", O_RDONLY, 0);
        if (fd >= 0) {
            char buf[4096];
            long n = sc(NR_read, fd, (long)buf, sizeof(buf) - 1, 0);
            sc(NR_close, fd, 0, 0, 0);
            if (n > 0) {
                buf[n] = 0;
                long s = 0; int cnt = 0;
                for (long i = 0; i <= n && cnt < 30; i++) {
                    if (buf[i] == '\n' || buf[i] == 0) {
                        buf[i] = 0;
                        const char *ln = buf + s;
                        if (has_ci(ln, "key") || has_ci(ln, "gpio") || has_ci(ln, "touch") ||
                            has_ci(ln, "btn") || has_ci(ln, "sw") || has_ci(ln, "uipc") || has_ci(ln, "irq")) {
                            cnt++;
                            char out[180]; long ok = 0;
                            append(out, &ok, "IRQ ", 180); append(out, &ok, ln, 180);
                            log_line(out);
                        }
                        s = i + 1;
                    }
                }
            }
        }
    }
    log_line("af_inspect: recon_keys done");
}
#endif

#ifdef TEST_C2_HOOK
#define C2_HOOK_OFF   0x1f7c61cUL
#define C2_CAVE_OFF   0x17d6c00UL
#define C2_DATA_OFF   0x17d6c80UL
#define C2_ORIG_INSN  0xd11203ffU
#define C2_HOOK_INSN  0x17e16979U
#define C2_MAGIC      0x43325452U

static void sync_icache_line(unsigned long addr) {
    unsigned long p = addr & ~63UL;
    __asm__ volatile("dc cvau, %0" : : "r"(p) : "memory");
    __asm__ volatile("dsb ish" : : : "memory");
    __asm__ volatile("ic ivau, %0" : : "r"(p) : "memory");
    __asm__ volatile("dsb ish" : : : "memory");
    __asm__ volatile("isb" : : : "memory");
}

static int install_c2_hook_self(unsigned long base) {
    if (base == 0) return -1;
    volatile unsigned int *hook_p = (volatile unsigned int *)(base + C2_HOOK_OFF);
    volatile unsigned int *cave_p = (volatile unsigned int *)(base + C2_CAVE_OFF);
    volatile unsigned int *data_p = (volatile unsigned int *)(base + C2_DATA_OFF);

    unsigned int cur = *hook_p;
    {
        char ln[128]; long lk = 0;
        append(ln, &lk, "C2_HOOK pre base=0x", 128); append_hex(ln, &lk, base, 128);
        append(ln, &lk, " insn=0x", 128); append_hex8(ln, &lk, cur, 128);
        log_line(ln);
    }
    if (cur != C2_ORIG_INSN && cur != C2_HOOK_INSN) {
        log_line("C2_HOOK abort: unexpected instruction at 0x1f7c61c");
        return -2;
    }

    long rc1 = sc(NR_mprotect, (long)((base + C2_CAVE_OFF) & ~0xfffUL), 4096, PROT_READ | PROT_WRITE | PROT_EXEC, 0);
    if (rc1 != 0) {
        char ln[96]; long lk = 0;
        append(ln, &lk, "C2_HOOK mprotect cave err=", 96); append_sl(ln, &lk, rc1, 96);
        log_line(ln);
        return -3;
    }

    if (cur == C2_ORIG_INSN) {
        static const unsigned int stub[16] = {
            0xb9400830U, /* ldr w16, [x1, #8] */
            0x52800071U, /* movz w17, #0x0003 */
            0x72a042b1U, /* movk w17, #0x0215, lsl #16 (EVENT_INPUT_KEY_TACT_CUSTOM2_ON) */
            0x6b11021fU, /* cmp w16, w17 */
            0x54000141U, /* b.ne done (+0x38) */
            0x10000370U, /* adr x16, +0x6c (DATA @ +0x80) */
            0xb9400211U, /* ldr w17, [x16] */
            0x11000631U, /* add w17, w17, #1 */
            0xb9000211U, /* str w17, [x16] */
            0xb9400611U, /* ldr w17, [x16, #4] (swallow_flag) */
            0x34000091U, /* cbz w17, done (+0x38) */
            0x52801791U, /* movz w17, #0x00bc */
            0x72a041f1U, /* movk w17, #0x020f, lsl #16 (EVENT_FUNC_CUSTOM_NOT_SET_ON) */
            0xb9000831U, /* str w17, [x1, #8] */
            0xd11203ffU, /* done: sub sp, sp, #0x480 */
            0x141e9679U, /* b 0x1f7c620 */
        };
        data_p[0] = 0U;        /* c2_count */
        data_p[1] = 1U;        /* swallow_flag = 1 */
        data_p[2] = C2_MAGIC;  /* magic */
        data_p[3] = 1U;        /* gen */
        for (int i = 0; i < 16; i++) cave_p[i] = stub[i];
        sync_icache_line(base + C2_CAVE_OFF);

        long rc2 = sc(NR_mprotect, (long)((base + C2_HOOK_OFF) & ~0xfffUL), 4096, PROT_READ | PROT_WRITE | PROT_EXEC, 0);
        if (rc2 != 0) {
            char ln[96]; long lk = 0;
            append(ln, &lk, "C2_HOOK mprotect hook err=", 96); append_sl(ln, &lk, rc2, 96);
            log_line(ln);
            return -4;
        }
        *hook_p = C2_HOOK_INSN;
        sync_icache_line(base + C2_HOOK_OFF);
        (void)sc(NR_mprotect, (long)((base + C2_HOOK_OFF) & ~0xfffUL), 4096, PROT_READ | PROT_EXEC, 0);
        log_line("C2_HOOK installed OK");
    } else {
        data_p[1] = 1U;
        data_p[3] = data_p[3] + 1U;
        log_line("C2_HOOK reused existing hook OK");
    }
    return 0;
}

static void c2_test_worker(void) {
    unsigned long t0 = now_ms();
    char mp[48]; long mk = 0;
    append(mp, &mk, "/proc/", 48); append_ul(mp, &mk, (unsigned long)g_im_pid, 48); append(mp, &mk, "/mem", 48);
    long mfd = sc(NR_openat, AT_FDCWD, (long)mp, O_RDWR, 0);
    if (mfd < 0) {
        log_line("C2_TEST open /proc/im/mem failed");
        return;
    }
    unsigned int prev_cnt = 0;
    unsigned int d[4] = {0, 0, 0, 0};
    if (sc(NR_pread64, mfd, (long)d, 16, (long)(g_appfw_base + C2_DATA_OFF)) == 16) {
        prev_cnt = d[0];
    }
    /* Watch for 30 seconds */
    for (int i = 0; i < 300; i++) {
        if (sc(NR_pread64, mfd, (long)d, 16, (long)(g_appfw_base + C2_DATA_OFF)) == 16) {
            if (d[0] != prev_cnt) {
                prev_cnt = d[0];
                char ln[128]; long lk = 0;
                append(ln, &lk, "C2_PRESS t=", 128); append_ul(ln, &lk, now_ms() - t0, 128);
                append(ln, &lk, "ms count=", 128); append_ul(ln, &lk, prev_cnt, 128);
                log_line(ln);
            }
        }
        sleep_ms(100);
    }
    /* Release C2 swallow at end of test */
    unsigned int zero = 0U;
    sc(NR_pwrite64, mfd, (long)&zero, 4, (long)(g_appfw_base + C2_DATA_OFF + 4UL));
    sc(NR_close, mfd, 0, 0, 0);
    log_line("C2_TEST done (swallow released)");
}
#endif

static void worker_run(void) {
#ifdef RECON_KEYS
    recon_keys_run();
    return;
#endif
#ifdef TEST_C2_HOOK
    c2_test_worker();
    return;
#endif
    unsigned long t0 = now_ms();
    sleep_ms(300);

    long abfd = sc(NR_openat, AT_FDCWD, (long)"/dev/mem", O_RDONLY, 0);
    const volatile unsigned char *ab_raw = 0;
    const volatile unsigned char *ab = 0;
    if (abfd >= 0) {
        long m = sc6(NR_mmap, 0, 0x19000L, PROT_READ, MAP_SHARED, abfd, (long)0x410008000UL);
        if (!(m < 0 && m > -4096)) {
            ab_raw = (const volatile unsigned char *)m;
            ab = ab_raw + 0x500UL;
        }
    }

    void *ushm = 0;
    unsigned long usz = 0;
    long ufd = uipc_open_raw(&ushm, &usz);

    char mpath[48]; long mk = 0;
    append(mpath, &mk, "/proc/", 48);
    append_ul(mpath, &mk, (unsigned long)g_im_pid, 48);
    append(mpath, &mk, "/mem", 48);
    long mfd = sc(NR_openat, AT_FDCWD, (long)mpath, O_RDONLY, 0);

    {
        char ln[180]; long lk = 0;
        append(ln, &lk, "INIT v230 pid=", 180); append_ul(ln, &lk, (unsigned long)g_im_pid, 180);
        append(ln, &lk, " ufd=", 180); append_sl(ln, &lk, ufd, 180);
        append(ln, &lk, " mfd=", 180); append_sl(ln, &lk, mfd, 180);
        append(ln, &lk, " ab=", 180); append_ul(ln, &lk, ab ? 1UL : 0UL, 180);
        log_line(ln);
    }

    /* Wait 12s so user cleanly unplugs USB and enters Live View */
    sleep_ms(12000);

    if (ab) ab_diff_snapshot(ab, 1);

    unsigned char c0f[0x1f8];
    unsigned int c19[2];
    c19[0] = 2U; c19[1] = 1U;
    unsigned int orig_74 = 1U;
    unsigned int prev_d238 = 0xffffffffU, prev_113e8 = 0xffffffffU, prev_114b8 = 0xffffffffU;
    int first_read = 1, logs = 0;

    /* 125 ticks x 200ms = 25 seconds of Live View capture */
    for (int tick = 0; tick < 125; tick++) {
        unsigned long el = now_ms() - t0;

        if (ufd >= 0 && mfd >= 0 && g_appfw_base != 0) {
            long rb = sc(NR_pread64, mfd, (long)c0f, 0x1f8L, (long)(g_appfw_base + 0x5f33a08UL));
            if (rb == 0x1f8L) {
                unsigned int cur74 = *(const unsigned int *)(c0f + 0x74);
                if (first_read) { orig_74 = cur74; first_read = 0; }
                *(unsigned int *)(c0f + 0x74) = 2U;
                (void)uipc_send_cmd(ufd, 0x0fU, c0f, 0x1f8U);
            }
            (void)uipc_send_cmd(ufd, 0x19U, c19, 8U);
        }

        if (ab) {
            ab_diff_snapshot(ab, 0);
            unsigned int s0 = sum_region(ab, 0xd238UL, 0x100UL);
            unsigned int s1 = sum_region(ab, 0x113e8UL, 0xd0UL);
            unsigned int s2 = sum_region(ab, 0x114b8UL, 0xd0UL);
            if (s0 != prev_d238 && logs < 50) {
                log_box_table(ab, 0xd238UL, "D238", el);
                prev_d238 = s0;
                logs++;
            }
            if (s1 != prev_113e8 && logs < 50) {
                log_box_table(ab, 0x113e8UL, "113E8", el);
                prev_113e8 = s1;
                logs++;
            }
            if (s2 != prev_114b8 && logs < 50) {
                log_box_table(ab, 0x114b8UL, "114B8", el);
                prev_114b8 = s2;
                logs++;
            }
        }
        sleep_ms(200);
    }

    if (ab) ab_diff_report_hot(ab);

    if (ufd >= 0 && mfd >= 0 && g_appfw_base != 0) {
        if (sc(NR_pread64, mfd, (long)c0f, 0x1f8L, (long)(g_appfw_base + 0x5f33a08UL)) == 0x1f8L) {
            *(unsigned int *)(c0f + 0x74) = orig_74;
            (void)uipc_send_cmd(ufd, 0x0fU, c0f, 0x1f8U);
        }
        c19[0] = 1U; c19[1] = 0U;
        (void)uipc_send_cmd(ufd, 0x19U, c19, 8U);
    }

    if (mfd >= 0) sc(NR_close, mfd, 0, 0, 0);
    if (ushm) sc(NR_munmap, (long)ushm, (long)usz, 0, 0);
    if (ufd >= 0) sc(NR_close, ufd, 0, 0, 0);
    if (ab_raw) sc(NR_munmap, (long)ab_raw, 0x19000L, 0, 0);
    if (abfd >= 0) sc(NR_close, abfd, 0, 0, 0);

    {
        char ln[96]; long lk = 0;
        append(ln, &lk, "af_inspect: v230 done elapsed=", 96);
        append_ul(ln, &lk, now_ms() - t0, 96);
        append(ln, &lk, "ms", 96);
        log_line(ln);
    }
}

__attribute__((noinline)) static long spawn_worker(void (*fn)(void)) {
    long p1 = raw_fork();
    if (p1 < 0) return p1;
    if (p1 == 0) {
        long p2 = raw_fork();
        if (p2 == 0) {
            for (long fd = 3; fd < 256; fd++) sc(NR_close, fd, 0, 0, 0);
            fn();
        }
        sc(NR_exit, 0, 0, 0, 0);
        for (;;) {}
    }
    int st = 0;
    sc(NR_wait4, p1, (long)&st, 0, 0);
    return 0;
}

__attribute__((constructor)) static void af_inspect_ctor(void) {
    long tfd = sc(NR_openat, AT_FDCWD, (long)RESULT, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (tfd >= 0) sc(NR_close, tfd, 0, 0, 0);
    g_im_pid = sc(NR_getpid, 0, 0, 0, 0);
    g_appfw_base = find_appfw_base();
    g_im_pid = sc(NR_getpid, 0, 0, 0, 0);
    g_appfw_base = find_appfw_base();
    log_line("af_inspect: v228 start (fork)");
#ifdef TEST_C2_HOOK
    if (install_c2_hook_self(g_appfw_base) < 0) return;
#endif
    if (spawn_worker(worker_run) < 0) log_line("af_inspect: fork failed");
}
