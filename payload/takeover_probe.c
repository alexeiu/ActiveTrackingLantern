/* takeover_probe.c — Staged, cautious ZV-E1 BSA owner check, takeover, BLE connect & tracking bridge.
 *
 * Raw aarch64 syscalls ONLY (-nostdlib -ffreestanding -fno-builtin). Zero dlopen(libbsa.so),
 * zero libpthread, zero libc — avoiding the INIT_ARRAY/librt crash seen in earlier stub runs.
 *
 * Compile-time safety stages (always start with read-only STAGE=0 or STAGE=1!):
 *   STAGE=0          : READ-ONLY BSA INSPECTOR. Dumps /proc/net/unix BT sockets and reads
 *                      /usr/lib/libbsa.so directly on camera (pread64 ELF64 parser) to extract
 *                      exact BSA_Ble* / BSA_Mgt* UIPC msgids. Zero writes, zero radio.
 *
 *   STAGE=1 (default): READ-ONLY. Finds bsa_server, verifies /proc/<pid>/maps rw-p mapping
 *                      covering 0x5455b0 (active flag +0x5b0, owner_channel +0x5b2), reads
 *                      and logs the bytes via pread64(/proc/pid/mem) and process_vm_readv.
 *                      Zero memory writes, zero socket writes, zero radio activity.
 *
 *   STAGE=2          : CAUTIOUS TAKEOVER TEST. Saves original 4 bytes at 0x5455b0, temporarily
 *                      writes {0, orig[1], 0xFF, 0xFF} (bsa_sv_ble_init state), opens our own
 *                      UIPC socket to /tmp_bt/bt-daemon-socket, sends BLE_ENABLE (1700) +
 *                      REGISTER (1704), logs our assigned owner channel and REGISTER_EVT,
 *                      then cleanly closes and restores the original 4 bytes.
 *
 *   STAGE=3          : BLE CONNECT + READ-ONLY GIMBAL CHECK (requires -DGIMBAL_MAC="aa:bb:cc:dd:ee:ff").
 *                      Does Stage 2 takeover, sends OPEN (1706) to RS 3 Mini, waits for OPEN_EVT
 *                      (conn_id). If BSA_MSGID_SEARCH / BSA_MSGID_NOTIFREG / BSA_MSGID_WRITE are
 *                      provided (from tools/extract_bsa_msgids.py), discovers 0xFFF0, subscribes
 *                      0xFFF4, optionally sends ONE read-only battery ping (-DSEND_PING=1, NO motion),
 *                      logs NOTIF_EVT replies for 5s, then sends CLOSE (1708) and restores owner.
 *
 *   STAGE=4          : TRACKING GIMBAL LOOP (requires STAGE=3 msgids + GIMBAL_MAC).
 *                      Connects, subscribes 0xFFF4, runs 50 Hz track_ctrl loop with 300ms watchdog,
 *                      deadzone, conservative max_speed clamp, idle zero-suppression, and final
 *                      emergency-stop before closing & restoring owner.
 *
 * All progress is appended to /tmp_wbshd/zve1_takeover_result.txt.
 */
#include "../include/bt_wire.h"
#include "../include/duml.h"
#include "../include/track_ctrl.h"
#if STAGE == 4 && defined(ACTIVE_TRACK_MENU)
#include "active_track_menu_blob.h"
#endif

#ifndef STAGE
#define STAGE 1
#endif

#ifndef RUN_SECONDS
#define RUN_SECONDS 15
#endif

/* ZV-E1 fw 2.02 msgids verified from /usr/lib/libbsa.so via STAGE=0 */
#ifndef BSA_MSGID_DEREGISTER
#define BSA_MSGID_DEREGISTER 1705
#endif
#ifndef BSA_MSGID_WRITE
#define BSA_MSGID_WRITE      1710
#endif
#ifndef BSA_MSGID_SEARCH
#define BSA_MSGID_SEARCH     1712
#endif
#ifndef BSA_MSGID_NOTIFREG
#define BSA_MSGID_NOTIFREG   1713
#endif
#ifndef BSA_MSGID_NOTIFDEREG
#define BSA_MSGID_NOTIFDEREG 1714
#endif
#ifndef BSA_MSGID_CACHE_LOAD
#define BSA_MSGID_CACHE_LOAD 1715
#endif
#ifndef BSA_MSGID_SE_SEND_RSP
#define BSA_MSGID_SE_SEND_RSP 1725
#endif

/* Linux aarch64 syscall numbers */
#define NR_ioctl            29
#define NR_openat           56
#define NR_close            57
#define NR_getdents64       61
#define NR_read             63
#define NR_write            64
#define NR_pread64          67
#define NR_pwrite64         68
#define NR_ppoll            73
#define NR_readlinkat       78
#define NR_nanosleep        101
#define NR_clock_gettime    113
#define NR_getpid           172
#define NR_socket           198
#define NR_connect          203
#define NR_setsockopt       208
#define NR_munmap           215
#define NR_mmap             222
#define NR_mprotect         226
#define NR_process_vm_readv 270
#define NR_process_vm_writev 271

#define PROT_READ    1
#define PROT_WRITE   2
#define PROT_EXEC    4
#define MAP_SHARED   1
#define MAP_PRIVATE  2
#define MAP_ANONYMOUS 0x20

#define AT_FDCWD     (-100)
#define O_RDONLY     0
#define O_WRONLY     1
#define O_RDWR       2
#define O_CREAT      0100
#define O_TRUNC      01000
#define O_APPEND     02000
#define O_DIRECTORY  0x4000

#define AF_UNIX      1
#define SOCK_STREAM  1
#define SOL_SOCKET   1
#define SO_RCVTIMEO  20
#define POLLIN       1
#define CLOCK_MONOTONIC 1

/* bsa_server fw 2.02 offsets (see docs/bluetooth-bsa-uipc.md) */
#define BSA_DEFAULT_BASE 0x400000UL
#define BSA_OWNER_VA     0x5455b0UL  /* +0x5b0: flag byte, +0x5b2: u16 owner channel */

typedef unsigned long size_t;

struct iovec {
    void *iov_base;
    size_t iov_len;
};

struct pollfd {
    int fd;
    short events;
    short revents;
};

struct timespec {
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

static const char RESULT[] = "/tmp_wbshd/zve1_takeover_result.txt";
#if STAGE >= 2
static const char SOCK[]   = "/tmp_bt/bt-daemon-socket";
#endif

static size_t slen(const char *s) { size_t n = 0; while (s[n]) n++; return n; }

static void append(char *buf, long *k, const char *s, long cap) {
    while (*s && *k < cap - 1) buf[(*k)++] = *s++;
    buf[*k] = 0;
}

static void append_ul(char *buf, long *k, unsigned long v, long cap) {
    char t[24]; int q = 0;
    do { t[q++] = (char)('0' + v % 10); v /= 10; } while (v);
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

static void append_hex(char *buf, long *k, unsigned long v, int min_digits, long cap) {
    static const char H[] = "0123456789abcdef";
    char t[16]; int q = 0;
    do { t[q++] = H[v & 0xf]; v >>= 4; } while (v || q < min_digits);
    while (q && *k < cap - 1) buf[(*k)++] = t[--q];
    buf[*k] = 0;
}

static int is_digits(const char *s) {
    if (!*s) return 0;
    for (; *s; s++) if (*s < '0' || *s > '9') return 0;
    return 1;
}

static int contains(const char *hay, const char *needle) {
    for (; *hay; hay++) {
        const char *h = hay, *n = needle;
        while (*n && *h == *n) { h++; n++; }
        if (!*n) return 1;
    }
    return 0;
}

static unsigned long parse_ul(const char *s) {
    unsigned long v = 0;
    while (*s >= '0' && *s <= '9') { v = v * 10 + (unsigned long)(*s - '0'); s++; }
    return v;
}

static unsigned long parse_hex(const char *s, const char **endp) {
    unsigned long v = 0;
    for (;;) {
        char c = *s;
        unsigned d;
        if (c >= '0' && c <= '9') d = (unsigned)(c - '0');
        else if (c >= 'a' && c <= 'f') d = (unsigned)(c - 'a' + 10);
        else if (c >= 'A' && c <= 'F') d = (unsigned)(c - 'A' + 10);
        else break;
        v = (v << 4) | d;
        s++;
    }
    if (endp) *endp = s;
    return v;
}

static unsigned long long g_t0_ms = 0;
static unsigned long long now_ms(void);

static void log_line(const char *s) {
    long fd = sc(NR_openat, AT_FDCWD, (long)RESULT, O_WRONLY | O_CREAT | O_APPEND, 0644);
    if (fd < 0) return;
    if (g_t0_ms != 0) {
        char pfx[24]; long pk = 0;
        append(pfx, &pk, "[+", 24);
        append_ul(pfx, &pk, (unsigned long)(now_ms() - g_t0_ms), 24);
        append(pfx, &pk, "ms] ", 24);
        sc(NR_write, fd, (long)pfx, pk, 0);
    }
    sc(NR_write, fd, (long)s, (long)slen(s), 0);
    sc(NR_write, fd, (long)"\n", 1, 0);
    sc(NR_close, fd, 0, 0, 0);
}

static void log_bytes(const char *tag, const unsigned char *b, long n) {
    static const char H[] = "0123456789abcdef";
    char line[384]; long k = 0;
    append(line, &k, tag, 384);
    for (long i = 0; i < n && k < (long)sizeof(line) - 3; i++) {
        line[k++] = H[b[i] >> 4];
        line[k++] = H[b[i] & 15];
    }
    line[k] = 0;
    log_line(line);
}

static long read_file(const char *path, char *buf, long cap) {
    long fd = sc(NR_openat, AT_FDCWD, (long)path, O_RDONLY, 0);
    if (fd < 0) return fd;
    long total = 0;
    for (;;) {
        long r = sc(NR_read, fd, (long)(buf + total), cap - total - 1, 0);
        if (r <= 0) break;
        total += r;
        if (total >= cap - 1) break;
    }
    sc(NR_close, fd, 0, 0, 0);
    buf[total] = 0;
    return total;
}

static unsigned long long now_ms(void) {
    struct timespec ts = {0, 0};
    sc(NR_clock_gettime, CLOCK_MONOTONIC, (long)&ts, 0, 0);
    return (unsigned long long)ts.tv_sec * 1000ULL + (unsigned long long)(ts.tv_nsec / 1000000L);
}

static void sleep_ms(unsigned long ms) {
    struct timespec ts;
    ts.tv_sec = (long)(ms / 1000UL);
    ts.tv_nsec = (long)((ms % 1000UL) * 1000000UL);
    sc(NR_nanosleep, (long)&ts, 0, 0, 0);
}

/* ---- Find bsa_server PID and verify /proc/<pid>/maps ---- */
static long find_bsa_pid(void) {
    static char dirbuf[8192];
    static char cmd[256];
    long dfd = sc(NR_openat, AT_FDCWD, (long)"/proc", O_DIRECTORY, 0);
    if (dfd < 0) return -1;
    long found = -1;
    for (;;) {
        long n = sc(NR_getdents64, dfd, (long)dirbuf, sizeof dirbuf, 0);
        if (n <= 0) break;
        long off = 0;
        while (off < n) {
            unsigned short reclen = *(unsigned short *)(dirbuf + off + 16);
            char *name = dirbuf + off + 19;
            if (is_digits(name)) {
                char p[64]; long k = 0;
                append(p, &k, "/proc/", 64); append(p, &k, name, 64); append(p, &k, "/cmdline", 64);
                long cl = read_file(p, cmd, sizeof cmd);
                if (cl > 0) {
                    for (long i = 0; i < cl; i++) if (cmd[i] == 0) cmd[i] = ' ';
                    if (contains(cmd, "bsa_server")) {
                        found = (long)parse_ul(name);
                        break;
                    }
                }
            }
            off += reclen;
        }
        if (found > 0) break;
    }
    sc(NR_close, dfd, 0, 0, 0);
    return found;
}

static int verify_bsa_target_addr(long pid, unsigned long *out_addr) {
    static char maps[65536];
    char p[64]; long k = 0;
    append(p, &k, "/proc/", 64);
    append_ul(p, &k, (unsigned long)pid, 64);
    append(p, &k, "/maps", 64);
    long n = read_file(p, maps, sizeof maps);
    if (n <= 0) {
        log_line("err: cannot read bsa_server /proc/pid/maps");
        return -1;
    }

    unsigned long base = 0;
    long s = 0;
    /* First pass: find bsa_server base address */
    for (long i = 0; i <= n; i++) {
        if (maps[i] == '\n' || maps[i] == 0) {
            maps[i] = 0;
            char *line = maps + s;
            if (contains(line, "bsa_server") && base == 0) {
                base = parse_hex(line, 0);
            }
            maps[i] = '\n';
            s = i + 1;
        }
    }
    if (base == 0) base = BSA_DEFAULT_BASE;

    unsigned long target = (base - BSA_DEFAULT_BASE) + BSA_OWNER_VA;
    int writable_ok = 0;

    s = 0;
    for (long i = 0; i <= n; i++) {
        if (maps[i] == '\n' || maps[i] == 0) {
            maps[i] = 0;
            char *line = maps + s;
            const char *ep = 0;
            unsigned long start = parse_hex(line, &ep);
            if (*ep == '-') {
                unsigned long end = parse_hex(ep + 1, &ep);
                if (target >= start && target + 4 <= end) {
                    while (*ep == ' ') ep++;
                    char ln[256]; long m = 0;
                    append(ln, &m, "target map: ", 256);
                    append(ln, &m, line, 256);
                    log_line(ln);
                    if (ep[0] == 'r' && ep[1] == 'w') writable_ok = 1;
                }
            }
            s = i + 1;
        }
    }

    char info[128]; long m = 0;
    append(info, &m, "bsa_server pid=", 128); append_sl(info, &m, pid, 128);
    append(info, &m, " base=0x", 128); append_hex(info, &m, base, 1, 128);
    append(info, &m, " target=0x", 128); append_hex(info, &m, target, 1, 128);
    append(info, &m, writable_ok ? " rw=OK" : " rw=NO", 128);
    log_line(info);

    if (!writable_ok) return -1;
    *out_addr = target;
    return 0;
}

/* ---- Read / Write bsa_server memory (pread64/pwrite64 with process_vm_* fallback) ---- */
static int mem_read(long pid, unsigned long addr, void *buf, size_t len) {
    char p[64]; long k = 0;
    append(p, &k, "/proc/", 64); append_ul(p, &k, (unsigned long)pid, 64); append(p, &k, "/mem", 64);
    long fd = sc(NR_openat, AT_FDCWD, (long)p, O_RDONLY, 0);
    if (fd >= 0) {
        long r = sc(NR_pread64, fd, (long)buf, (long)len, (long)addr);
        sc(NR_close, fd, 0, 0, 0);
        if (r == (long)len) return 0;
    }
    struct iovec loc = { buf, len };
    struct iovec rem = { (void *)addr, len };
    long r = sc6(NR_process_vm_readv, pid, (long)&loc, 1, (long)&rem, 1, 0);
    return (r == (long)len) ? 0 : -1;
}

static int mem_write(long pid, unsigned long addr, const void *buf, size_t len) {
    char p[64]; long k = 0;
    append(p, &k, "/proc/", 64); append_ul(p, &k, (unsigned long)pid, 64); append(p, &k, "/mem", 64);
    long fd = sc(NR_openat, AT_FDCWD, (long)p, O_RDWR, 0);
    if (fd >= 0) {
        long w = sc(NR_pwrite64, fd, (long)buf, (long)len, (long)addr);
        sc(NR_close, fd, 0, 0, 0);
        if (w == (long)len) return 0;
    }
    struct iovec loc = { (void *)buf, len };
    struct iovec rem = { (void *)addr, len };
    long w = sc6(NR_process_vm_writev, pid, (long)&loc, 1, (long)&rem, 1, 0);
    return (w == (long)len) ? 0 : -1;
}

static void log_owner_state(const char *label, long pid, unsigned long addr) {
    unsigned char b[8] = {0};
    if (mem_read(pid, addr, b, 8) < 0) {
        char ln[96]; long k = 0;
        append(ln, &k, label, 96); append(ln, &k, ": mem_read FAILED", 96);
        log_line(ln);
        return;
    }
    unsigned owner_ch = (unsigned)b[2] | ((unsigned)b[3] << 8);
    char ln[128]; long k = 0;
    append(ln, &k, label, 128);
    append(ln, &k, ": flag=0x", 128); append_hex(ln, &k, b[0], 2, 128);
    append(ln, &k, " pad=0x", 128); append_hex(ln, &k, b[1], 2, 128);
    append(ln, &k, " owner_ch=0x", 128); append_hex(ln, &k, owner_ch, 4, 128);
    append(ln, &k, " (", 128); append_sl(ln, &k, (short)owner_ch, 128); append(ln, &k, ")", 128);
    log_line(ln);
}

#if STAGE >= 2

static long uipc_connect(void) {
    long fd = sc(NR_socket, AF_UNIX, SOCK_STREAM, 0, 0);
    if (fd < 0) return fd;
    unsigned char addr[110];
    for (int i = 0; i < 110; i++) addr[i] = 0;
    addr[0] = AF_UNIX;
    for (size_t i = 0; SOCK[i]; i++) addr[2 + i] = (unsigned char)SOCK[i];
    long tv[2] = { 2, 0 };
    sc6(NR_setsockopt, fd, SOL_SOCKET, SO_RCVTIMEO, (long)tv, sizeof tv, 0);
    long r = sc(NR_connect, fd, (long)addr, (long)(2 + slen(SOCK) + 1), 0);
    if (r < 0) {
        sc(NR_close, fd, 0, 0, 0);
        return r;
    }
    return fd;
}

typedef struct {
    int got_enable_ack;
    int got_register_ack;
    int got_register;
    unsigned char client_if;
    unsigned short reg_status;
    int got_open;
    unsigned short open_status;
    unsigned short conn_id;
    int got_search_ack;
    unsigned short search_ack_status;
    int got_search_cmpl;
    unsigned short search_status;
    int got_cache_load;
    unsigned short cache_conn_id;
    unsigned char cache_mac[6];
    int got_cache_load_ack;
    unsigned short cache_load_ack_status;
    int got_cache_save;
    int got_notifreg_ack;
    int got_notifdereg_ack;
    int got_write_ack;
    unsigned short write_ack_status;
    int got_write;
    unsigned short write_status;
    int got_notif;
    int got_close;
    int got_se_close;
    int got_se_open;
    int pending_se_rsp;
    unsigned short se_conn_id;
    unsigned int se_trans_id;
    unsigned short se_handle;
    unsigned short se_offset;
    int got_se_remote_off;
    int got_se_remote_rel;
    int got_disc_cmpl;
    int disc_count;
    int target_disc_hits;
    int quiet_loop;
    unsigned long write_evt_count;
    unsigned long notif_count;
    unsigned long duml_ok_count;
    unsigned long duml_bad_count;
    unsigned long duml_ack_logs;
    unsigned char target_mac[6];
    int has_target_mac;
    unsigned char rx_acc[2048];
    long rx_len;
} BleSessionState;

static unsigned short rd16u(const unsigned char *p) {
    return (unsigned short)((unsigned)p[0] | ((unsigned)p[1] << 8));
}

static void log_disc_dev(const unsigned char *pay, long plen, BleSessionState *st) {
    int is_target = 0;
    if (st->has_target_mac && plen >= 6) {
        is_target = 1;
        for (int i = 0; i < 6; i++) if (pay[i] != st->target_mac[i]) { is_target = 0; break; }
    }
    if (is_target) st->target_disc_hits++;

    char ln[192]; long k = 0;
    append(ln, &k, "[ble_dev] mac=", 192);
    for (int i = 0; i < 6; i++) {
        if (i) append(ln, &k, ":", 192);
        append_hex(ln, &k, pay[i], 2, 192);
    }
    append(ln, &k, " plen=", 192); append_sl(ln, &k, plen, 192);
    if (plen >= 10 && pay[9] != 0) {
        append(ln, &k, " name=\"", 192);
        for (long j = 9; j < plen && j < 49 && pay[j] != 0 && k < 185; j++) {
            unsigned char ch = pay[j];
            ln[k++] = (ch >= 0x20 && ch <= 0x7e) ? (char)ch : '.';
        }
        ln[k] = 0;
        append(ln, &k, "\"", 192);
    }
    log_line(ln);

    /* On first sighting of target MAC, dump all non-zero 32-byte slices of pay[256..plen] */
    if (is_target && st->target_disc_hits == 1 && plen > 256) {
        for (long off = 256; off < plen; off += 32) {
            long chunk = (plen - off >= 32) ? 32 : (plen - off);
            int nz = 0;
            for (long j = 0; j < chunk; j++) if (pay[off + j] != 0) { nz = 1; break; }
            if (!nz) continue;
            char pfx[48]; long pk = 0;
            append(pfx, &pk, "[target_disc+0x", 48);
            append_hex(pfx, &pk, (unsigned long)off, 3, 48);
            append(pfx, &pk, "] ", 48);
            log_bytes(pfx, pay + off, chunk);
        }
    }
}

static void parse_uipc_stream(const unsigned char *buf, long n, BleSessionState *st) {
    if (n <= 0) return;
    if (st->rx_len + n > (long)sizeof(st->rx_acc)) {
        st->rx_len = 0;
        if (n > (long)sizeof(st->rx_acc)) n = (long)sizeof(st->rx_acc);
    }
    for (long i = 0; i < n; i++) st->rx_acc[st->rx_len++] = buf[i];

    long off = 0;
    while (off + 4 <= st->rx_len) {
        unsigned short flen = rd16u(st->rx_acc + off);
        unsigned short fid  = rd16u(st->rx_acc + off + 2);
        if (flen < 2) { off += 2; continue; }
        if (off + 2 + flen > st->rx_len) break; /* wait for rest of split frame */
        const unsigned char *pay = st->rx_acc + off + 4;
        long plen = (long)flen - 2;

        if (fid == 0x40cb && plen >= 12) {
            st->disc_count++;
            if (st->disc_count <= 16) log_disc_dev(pay, plen, st);
            off += 2 + flen;
            continue;
        }

        if (!st->quiet_loop) {
            log_bytes("[rx] ", st->rx_acc + off, 2 + flen);
            char ln[128]; long k = 0;
            append(ln, &k, "  frame id=0x", 128); append_hex(ln, &k, fid, 4, 128);
            append(ln, &k, " plen=", 128); append_sl(ln, &k, plen, 128);
            if (plen >= 2) {
                append(ln, &k, " w0=0x", 128); append_hex(ln, &k, rd16u(pay), 4, 128);
            }
            log_line(ln);
        }

        if (fid == 0x40cc) st->got_disc_cmpl = 1;
        /* Exact ZV-E1 fw 2.02 wire callback IDs decoded from bsa_sv_ble_cl_task (0x4e88c0..0x4e90c0) */
        if (fid == 0x86a4) st->got_enable_ack = 1;
        if ((fid == 0x86a8 || fid == 1704) && plen >= 3) {
            st->got_register_ack = 1;
            st->reg_status = rd16u(pay);
            if (st->reg_status == 0) {
                st->client_if = pay[2];
                st->got_register = 1;
            }
        }
        if (fid == 0x86b1) st->got_notifreg_ack = 1;
        if (fid == 0x86b2) st->got_notifdereg_ack = 1;
        if ((fid == 0x46c0 || fid == 2) && plen >= 5) {
            st->open_status = rd16u(pay);
            st->conn_id = rd16u(pay + 2);
            st->got_open = 1;
        }
        if (fid == 0x86b0 && plen >= 2) {
            st->got_search_ack = 1;
            st->search_ack_status = rd16u(pay);
        }
        if (fid == 0x86b3 && plen >= 2) {
            st->got_cache_load_ack = 1;
            st->cache_load_ack_status = rd16u(pay);
        }
        if (fid == 0x46cb && plen >= 10) {
            st->cache_conn_id = rd16u(pay);
            for (int i = 0; i < 6; i++) st->cache_mac[i] = pay[4 + i];
            st->got_cache_load = 1;
        }
        if (fid == 0x46ca || fid == 0x46cc) {
            st->got_cache_save = 1;
        }
        if (fid == 0x46c6 && plen >= 12 && !st->quiet_loop) {
            log_bytes("[search_res] ", pay, plen > 48 ? 48 : plen);
        }
        if ((fid == 0x46c7 || fid == 4) && plen >= 2) {
            st->search_status = rd16u(pay);
            st->got_search_cmpl = 1;
        }
        if (fid == 0x46c3 && plen >= 2 && !st->quiet_loop) {
            log_bytes("[read_evt] ", pay, plen > 48 ? 48 : plen);
        }
        if (fid == 0x86ae && plen >= 2) {
            st->got_write_ack = 1;
            st->write_ack_status = rd16u(pay);
        }
        if (fid == 0x46c4 && plen >= 2) {
            /* Wire layout verified live: pay[0..1]=conn_id (e.g. 0x000a), pay[2..3]=status (0=OK) */
            st->write_status = (plen >= 4) ? rd16u(pay + 2) : rd16u(pay);
            st->got_write = 1;
            st->write_evt_count++;
        }
        if (fid == 0x46c2 || fid == 8) st->got_close = 1;
        if (fid == 0x46d2) st->got_se_close = 1;
        if (fid == 0x46d1) st->got_se_open = 1;
        if (fid == 0x46d0 && plen >= 22) {
            unsigned int tid = (unsigned int)pay[8] | ((unsigned int)pay[9] << 8) |
                               ((unsigned int)pay[10] << 16) | ((unsigned int)pay[11] << 24);
            unsigned short cid = rd16u(pay + 12);
            unsigned short hdl = rd16u(pay + 14);
            unsigned short ofs = rd16u(pay + 16);
            unsigned short vlen = rd16u(pay + 18);
            st->se_conn_id = cid;
            st->se_trans_id = tid;
            st->se_handle = hdl;
            st->se_offset = ofs;
            st->pending_se_rsp = 1;
            if (st->quiet_loop && vlen >= 2 && (long)(20 + vlen) <= plen) {
                unsigned short lim = vlen > 16 ? 16 : vlen;
                for (unsigned short j = 0; j + 1 < lim; j += 2) {
                    if (pay[20 + j] == 0x01) {
                        unsigned char code = pay[20 + j + 1];
                        if (code == 0x21) st->got_se_remote_off = 1;
                        else if (code == 0x20) st->got_se_remote_rel = 1;
                    }
                }
            }
        }
        if (fid == 0x46c8 && plen >= 0x56) {
            unsigned short nlen = rd16u(pay + 0x54);
            if ((long)nlen > plen - 0x56) nlen = (unsigned short)(plen - 0x56);
            st->got_notif = 1;
            st->notif_count++;
            const unsigned char *val = pay + 0x56;
            if (!st->quiet_loop) log_bytes("[notif] ", val, nlen);
            unsigned long pos = 0;
            while (pos < (unsigned long)nlen) {
                unsigned long dlen = duml_frame_len(val + pos, (unsigned long)nlen - pos);
                if (dlen == 0) break;
                int c8 = (duml_crc8(val + pos, 3) == val[pos + 3]);
                unsigned short got16 = rd16u(val + pos + dlen - 2);
                int c16 = (duml_crc16(val + pos, dlen - 2) == got16);
                if (c8 && c16) st->duml_ok_count++;
                else st->duml_bad_count++;
                unsigned char df_flags = val[pos + 8];
                unsigned short df_seq = rd16u(val + pos + 6);
                int is_reply = (val[pos + 9] == 0x04 && val[pos + 10] == 0x0C) ||
                               ((df_flags & 0x80U) != 0) ||
                               (df_seq >= 1U && df_seq <= 500U);
                if (!st->quiet_loop || (is_reply && st->duml_ack_logs < 24) || st->duml_ack_logs < 4) {
                    if (st->quiet_loop) st->duml_ack_logs++;
                    char dl[192]; long dk = 0;
                    append(dl, &dk, st->quiet_loop ? "  [duml_ack] cmd=0x" : "  [duml_rx] cmd=0x", 192);
                    append_hex(dl, &dk, val[pos + 9], 2, 192);
                    append(dl, &dk, "/0x", 192); append_hex(dl, &dk, val[pos + 10], 2, 192);
                    append(dl, &dk, " src=0x", 192); append_hex(dl, &dk, val[pos + 4], 2, 192);
                    append(dl, &dk, " dst=0x", 192); append_hex(dl, &dk, val[pos + 5], 2, 192);
                    append(dl, &dk, " fl=0x", 192); append_hex(dl, &dk, df_flags, 2, 192);
                    append(dl, &dk, " seq=0x", 192); append_hex(dl, &dk, df_seq, 4, 192);
                    append(dl, &dk, " len=", 192); append_ul(dl, &dk, dlen, 192);
                    append(dl, &dk, " crc=", 192);
                    append(dl, &dk, (c8 && c16) ? "OK" : (c8 ? "BAD16" : "BAD8"), 192);
                    if (dlen > 13) {
                        static const char HH[] = "0123456789abcdef";
                        append(dl, &dk, " p=", 192);
                        unsigned long plen_d = dlen - 13;
                        for (unsigned long pi = 0; pi < plen_d && pi < 12 && dk < 188; pi++) {
                            unsigned char b = val[pos + 11 + pi];
                            dl[dk++] = HH[b >> 4];
                            dl[dk++] = HH[b & 15];
                        }
                        dl[dk] = 0;
                    }
                    log_line(dl);
                }
                pos += dlen;
            }
        }

        off += 2 + flen;
    }
    if (off > 0) {
        long rem = st->rx_len - off;
        for (long i = 0; i < rem; i++) st->rx_acc[i] = st->rx_acc[off + i];
        st->rx_len = rem;
    }
}

static long uipc_send_frame_ex(long fd, unsigned msgid, const unsigned char *body, long bn, const char *label, int quiet) {
    unsigned char msg[700];
    if (bn < 0 || bn + 4 > (long)sizeof(msg)) return -1;
    long n = bt_bsa_frame(msg, msgid, body, bn);
    if (!quiet) {
        if (label) log_line(label);
        log_bytes("[tx] ", msg, n);
    }
    return sc(NR_write, fd, (long)msg, n, 0);
}

static void uipc_flush_se_rsp(long fd, BleSessionState *st) {
    if (!st->pending_se_rsp) return;
    st->pending_se_rsp = 0;
    unsigned char rb[614];
    for (int i = 0; i < 614; i++) rb[i] = 0;
    rb[0] = (unsigned char)(st->se_conn_id & 0xFF);
    rb[1] = (unsigned char)((st->se_conn_id >> 8) & 0xFF);
    rb[2] = (unsigned char)(st->se_trans_id & 0xFF);
    rb[3] = (unsigned char)((st->se_trans_id >> 8) & 0xFF);
    rb[4] = 0; /* GATT_SUCCESS */
    rb[5] = 0;
    rb[6] = (unsigned char)(st->se_handle & 0xFF);
    rb[7] = (unsigned char)((st->se_handle >> 8) & 0xFF);
    rb[8] = (unsigned char)(st->se_offset & 0xFF);
    rb[9] = (unsigned char)((st->se_offset >> 8) & 0xFF);
    uipc_send_frame_ex(fd, BSA_MSGID_SE_SEND_RSP, rb, 614, 0, 1);
}

static long uipc_send_frame(long fd, unsigned msgid, const unsigned char *body, long bn, const char *label) {
    return uipc_send_frame_ex(fd, msgid, body, bn, label, 0);
}

static void uipc_wait_until(long fd, int timeout_ms, BleSessionState *st,
                            const int *done1, const int *done2) {
    if (timeout_ms <= 0) return;
    unsigned long long deadline = now_ms() + (unsigned long long)timeout_ms;
    for (;;) {
        if ((done1 && *done1) || (done2 && *done2)) break;
        unsigned long long now = now_ms();
        if (now >= deadline) break;
        long rem = (long)(deadline - now);
        struct pollfd pfd = { (int)fd, POLLIN, 0 };
        struct timespec ts = { rem / 1000L, (rem % 1000L) * 1000000L };
        long pr = sc6(NR_ppoll, (long)&pfd, 1, (long)&ts, 0, 8, 0);
        if (pr == -4 /* EINTR */) continue;
        if (pr <= 0) break;
        unsigned char rbuf[1024];
        long got = sc(NR_read, fd, (long)rbuf, sizeof rbuf, 0);
        if (got <= 0) break;
        parse_uipc_stream(rbuf, got, st);
        uipc_flush_se_rsp(fd, st);
    }
}

static void uipc_drain(long fd, int timeout_ms, BleSessionState *st) {
    uipc_wait_until(fd, timeout_ms, st, 0, 0);
}

static int send_enable_only(long fd, long bsa_pid, unsigned long owner_addr,
                            unsigned char orig_owner[4], int *owner_taken, BleSessionState *st) {
    if (mem_read(bsa_pid, owner_addr, orig_owner, 4) < 0) {
        log_line("takeover: failed to read original owner bytes");
        return -1;
    }
    log_owner_state("before takeover", bsa_pid, owner_addr);

    /* Reset to bsa_sv_ble_init state: flag=0, owner_channel=0xFFFF */
    unsigned char rst[4] = { 0x00, orig_owner[1], 0xFF, 0xFF };
    if (mem_write(bsa_pid, owner_addr, rst, 4) < 0) {
        log_line("takeover: mem_write reset FAILED");
        return -1;
    }
    *owner_taken = 1;
    log_owner_state("after reset", bsa_pid, owner_addr);

    unsigned char eb[4];
    long en = bt_body_enable(eb);
    st->got_enable_ack = 0;
    uipc_send_frame(fd, 1700, eb, en, "step 1: BLE_ENABLE (1700)");
    uipc_wait_until(fd, 400, st, &st->got_enable_ack, &st->got_close);
    log_owner_state("after BLE_ENABLE", bsa_pid, owner_addr);
    return 0;
}

static void send_register_app(long fd, unsigned uuid16, BleSessionState *st) {
    unsigned char rb[32];
    long rn = bt_body_register(rb, uuid16, 0);
    st->got_register_ack = 0;
    uipc_send_frame(fd, 1704, rb, rn, "step 2: REGISTER (1704)");
    uipc_wait_until(fd, 800, st, &st->got_register_ack, &st->got_close);
}

static void restore_owner(long bsa_pid, unsigned long owner_addr, const unsigned char orig_owner[4]) {
    if (mem_write(bsa_pid, owner_addr, orig_owner, 4) == 0) {
        log_owner_state("restored owner", bsa_pid, owner_addr);
    } else {
        log_line("warn: failed to restore original owner bytes");
    }
}

#endif /* STAGE >= 2 */

#if STAGE >= 3
static void respond_cache_load(long fd, BleSessionState *st, const unsigned char mac[6]) {
    if (!st->got_cache_load && !st->got_close) {
        uipc_wait_until(fd, 100, st, &st->got_cache_load, &st->got_close);
    }
    if (!st->got_cache_load || st->got_close) return;
    const unsigned char *cmac = st->cache_mac;
    unsigned short cid = (st->cache_conn_id != 0xFFFF) ? st->cache_conn_id : st->conn_id;
    int all_zero = 1;
    for (int i = 0; i < 6; i++) if (cmac[i] != 0) { all_zero = 0; break; }
    if (all_zero) cmac = mac;
    unsigned char clb[296];
    long cln = bt_body_cache_load(clb, cid, cmac, 0, 0);
    st->got_cache_load = 0;
    st->got_cache_load_ack = 0;
    st->got_cache_save = 0;
    st->cache_load_ack_status = 0xFFFF;
    uipc_send_frame(fd, BSA_MSGID_CACHE_LOAD, clb, cln,
                    "step 3c: CACHE_LOAD empty (1715 -> unblock p_srcb->state)");
    uipc_wait_until(fd, 1500, st, &st->got_cache_load_ack, &st->got_close);
    if (!st->got_close) {
        uipc_wait_until(fd, 250, st, &st->got_cache_save, &st->got_close);
    }
}

#if !defined(MAC_BYTES) && defined(MAC0) && defined(MAC1) && defined(MAC2) && defined(MAC3) && defined(MAC4) && defined(MAC5)
#define MAC_BYTES { MAC0, MAC1, MAC2, MAC3, MAC4, MAC5 }
#endif
#ifndef MAC_BYTES
#error "STAGE >= 3 requires -DMAC_BYTES={0xaa,0xbb,0xcc,0xdd,0xee,0xff} or -DMAC0=.. -DMAC5=.."
#endif

#if STAGE == 4
static unsigned long long g_loop_t0_ms = 0;
#endif

#if STAGE == 4 && !defined(TEST_GENTLE_NUDGE) && !defined(TEST_SWEEP) && !defined(NO_FACE_STREAM)
/* Standalone ZV-E1 fw 2.02 Face/Eye bounding-box stream (verified in af_inspect v228):
 * - AppBoard physical base = 0x410008000 + 0x500 = 0x410008500
 * - Face/Eye table at AppBoard + 0x113e8 (u16 count, +0x08 u32 denom_x, +0x0c u32 denom_y,
 *   +0x10 + i*0x18: {u32 type (1=Face, 2=Eye), u32 st, u32 cx, u32 cy, u32 w, u32 h})
 * - Enabled by sending live cmd 0x0f (0x1f8B from appFw_base+0x5f33a08 with +0x74=2)
 *   and cmd 0x19 (8B {2, 1}) to CP_Distributor QID 0x9088076b via /dev/uipc.
 */
static long g_im_pid = 0;
static unsigned long g_appfw_base = 0;
static long g_ab_fd = -1;
static const volatile unsigned char *g_ab_raw = 0;
static const volatile unsigned char *g_ab = 0;
static long g_cp_ufd = -1;
static void *g_cp_ushm = 0;
static unsigned long g_cp_usz = 0;
static long g_im_mfd = -1;
static unsigned int g_orig_0f_74 = 1U;
static int g_have_orig_74 = 0;
static unsigned long long g_last_cp_refresh_ms = 0;

struct cp_uipc_hdr_t {
    unsigned int qid;
    unsigned int pad;
    void *arg;
};

struct cp_uipc_valloc_t {
    void **msg_out;
    unsigned int size;
    int wait;
};

static unsigned long parse_hex_step_fs(const char *s, const char **endp) {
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

static unsigned long find_appfw_base_self(void) {
    long fd = sc(NR_openat, AT_FDCWD, (long)"/proc/self/maps", O_RDONLY, 0);
    if (fd < 0) return 0;
    char chunk[1024];
    char line[256];
    long lpos = 0;
    for (;;) {
        long r = sc(NR_read, fd, (long)chunk, sizeof(chunk), 0);
        if (r <= 0) break;
        for (long i = 0; i < r; i++) {
            char ch = chunk[i];
            if (ch == '\n') {
                line[lpos] = 0; lpos = 0;
                const char *p = line;
                unsigned long lo = parse_hex_step_fs(p, &p);
                if (*p != '-') continue;
                p++;
                (void)parse_hex_step_fs(p, &p);
                while (*p == ' ' || *p == '\t') p++;
                while (*p && *p != ' ' && *p != '\t') p++;
                while (*p == ' ' || *p == '\t') p++;
                unsigned long foff = parse_hex_step_fs(p, &p);
                while (*p && *p != ' ' && *p != '\t') p++;
                while (*p == ' ' || *p == '\t') p++;
                while (*p && *p != ' ' && *p != '\t') p++;
                while (*p == ' ' || *p == '\t') p++;
                while (*p && *p != ' ' && *p != '\t') p++;
                while (*p == ' ' || *p == '\t') p++;
                if (foff == 0 && contains(p, "appFw.so")) {
                    sc(NR_close, fd, 0, 0, 0);
                    return lo;
                }
            } else if (lpos < (long)sizeof(line) - 1) {
                line[lpos++] = ch;
            }
        }
    }
    sc(NR_close, fd, 0, 0, 0);
    return 0;
}

static long cp_uipc_open(void **shm_out, unsigned long *sz_out) {
    long ufd = sc(NR_openat, AT_FDCWD, (long)"/dev/uipc", O_RDWR, 0);
    if (ufd < 0) return ufd;
    unsigned int info[4] = { 0, 0, 0, 0 };
    struct cp_uipc_hdr_t h;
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

static int cp_uipc_send(long ufd, unsigned int cmd_id, const void *payload, unsigned int payload_sz) {
    const unsigned int QID = 0x9088076bU;
    void *msg = 0;
    struct cp_uipc_valloc_t va;
    va.msg_out = &msg;
    va.size = 8U + payload_sz;
    va.wait = 0;
    struct cp_uipc_hdr_t h;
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

static void face_stream_init(void) {
    g_ab_fd = sc(NR_openat, AT_FDCWD, (long)"/dev/mem", O_RDONLY, 0);
    if (g_ab_fd >= 0) {
        long m = sc6(NR_mmap, 0, 0x19000L, PROT_READ, MAP_SHARED, g_ab_fd, (long)0x410008000UL);
        if (!(m < 0 && m > -4096)) {
            g_ab_raw = (const volatile unsigned char *)m;
            g_ab = g_ab_raw + 0x500UL;
        }
    }
    g_cp_ufd = cp_uipc_open(&g_cp_ushm, &g_cp_usz);
    if (g_im_pid > 0) {
        char mpath[48]; long mk = 0;
        append(mpath, &mk, "/proc/", 48);
        append_ul(mpath, &mk, (unsigned long)g_im_pid, 48);
        append(mpath, &mk, "/mem", 48);
        g_im_mfd = sc(NR_openat, AT_FDCWD, (long)mpath, O_RDONLY, 0);
    }
    g_have_orig_74 = 0;
    g_orig_0f_74 = 1U;
    g_last_cp_refresh_ms = 0;
    {
        char ln[160]; long lk = 0;
        append(ln, &lk, "stage4: face_stream init ab=", 160); append_ul(ln, &lk, g_ab ? 1UL : 0UL, 160);
        append(ln, &lk, " ufd=", 160); append_sl(ln, &lk, g_cp_ufd, 160);
        append(ln, &lk, " mfd=", 160); append_sl(ln, &lk, g_im_mfd, 160);
        append(ln, &lk, " appfw=0x", 160); append_hex(ln, &lk, g_appfw_base, 1, 160);
        log_line(ln);
    }
}

static void face_stream_refresh(unsigned long long now) {
    if (g_cp_ufd < 0 || g_im_mfd < 0 || g_appfw_base == 0) return;
    if (g_last_cp_refresh_ms != 0 && now < g_last_cp_refresh_ms + 50ULL) return;
    g_last_cp_refresh_ms = now;

    unsigned char c0f[0x1f8];
    if (sc(NR_pread64, g_im_mfd, (long)c0f, 0x1f8L, (long)(g_appfw_base + 0x5f33a08UL)) == 0x1f8L) {
        if (!g_have_orig_74) {
            g_orig_0f_74 = *(const unsigned int *)(c0f + 0x74);
            g_have_orig_74 = 1;
        }
        *(unsigned int *)(c0f + 0x74) = 2U;
        (void)cp_uipc_send(g_cp_ufd, 0x0fU, c0f, 0x1f8U);
    }
    unsigned int c19[2] = { 2U, 1U };
    (void)cp_uipc_send(g_cp_ufd, 0x19U, c19, 8U);
}

static void face_stream_shutdown(void) {
    if (g_cp_ufd >= 0 && g_im_mfd >= 0 && g_appfw_base != 0) {
        unsigned char c0f[0x1f8];
        if (sc(NR_pread64, g_im_mfd, (long)c0f, 0x1f8L, (long)(g_appfw_base + 0x5f33a08UL)) == 0x1f8L) {
            *(unsigned int *)(c0f + 0x74) = g_orig_0f_74;
            (void)cp_uipc_send(g_cp_ufd, 0x0fU, c0f, 0x1f8U);
        }
        unsigned int c19[2] = { 1U, 0U };
        (void)cp_uipc_send(g_cp_ufd, 0x19U, c19, 8U);
    }
    if (g_im_mfd >= 0) { sc(NR_close, g_im_mfd, 0, 0, 0); g_im_mfd = -1; }
    if (g_cp_ushm) { sc(NR_munmap, (long)g_cp_ushm, (long)g_cp_usz, 0, 0); g_cp_ushm = 0; }
    if (g_cp_ufd >= 0) { sc(NR_close, g_cp_ufd, 0, 0, 0); g_cp_ufd = -1; }
    if (g_ab_raw) { sc(NR_munmap, (long)g_ab_raw, 0x19000L, 0, 0); g_ab_raw = 0; g_ab = 0; }
    if (g_ab_fd >= 0) { sc(NR_close, g_ab_fd, 0, 0, 0); g_ab_fd = -1; }
}
#endif

#if STAGE == 4
static unsigned int g_last_tgt_src = 0;  /* 0=none, 1=FACE, 2=EYE, 3=TOUCH_TRK */
static unsigned int g_last_d238_t = 0;
static int g_cur_orient = TRACK_ORIENT_PORTRAIT_RIGHT;
static int g_orient_logged = 0;
#endif

#if STAGE == 4 && defined(C2_TOGGLE)
#define C2_OLD_HOOK_OFF   0x1f7c61cUL
#define C2_OLD_ORIG_INSN  0xd11203ffU
#define C2_OLD_HOOK_INSN  0x17e16979U
#define C2_HOOK_OFF       0x1f7c71cUL
#define C2_CAVE_OFF       0x17d6c00UL
#define C2_DATA_OFF       0x17d6c80UL
#define C2_ORIG_INSN      0xb941fba0U /* ldr w0, [x29, #0x1f8] (post custom-key translation) */
#define C2_HOOK_INSN      0x17e16939U /* b 0x17d6c00 */
#define C2_MAGIC          0x43325452U

static unsigned int g_c2_gen = 0;
static unsigned int g_c2_cnt = 0;
static unsigned int g_c2_seen216 = 0;
static unsigned int g_c2_ble_ev = 0;
static int g_c2_ble_edge = 0;
static int g_c2_hook_ok = 0;
static long g_c2_mfd = -1;
static long g_keep_bsa_pid = 0;
static unsigned char g_keep_client_if = 0;
static unsigned short g_keep_conn_id = 0xFFFF;

static void c2_sync_icache(unsigned long addr) {
    unsigned long p = addr & ~63UL;
    __asm__ volatile("dc cvau, %0" : : "r"(p) : "memory");
    __asm__ volatile("dsb ish" : : : "memory");
    __asm__ volatile("ic ivau, %0" : : "r"(p) : "memory");
    __asm__ volatile("dsb ish" : : : "memory");
    __asm__ volatile("isb" : : : "memory");
}

static int c2_install_hook_self(unsigned long base) {
    if (base == 0) return -1;
    volatile unsigned int *old_p  = (volatile unsigned int *)(base + C2_OLD_HOOK_OFF);
    volatile unsigned int *hook_p = (volatile unsigned int *)(base + C2_HOOK_OFF);
    volatile unsigned int *data_p = (volatile unsigned int *)(base + C2_DATA_OFF);

    unsigned int old_cur = *old_p;
    unsigned int cur = *hook_p;
    if (cur != C2_ORIG_INSN && cur != C2_HOOK_INSN) {
        log_line("c2: unexpected insn at 0x1f7c71c, aborting hook");
        return -2;
    }
    if ((cur == C2_HOOK_INSN || old_cur == C2_OLD_HOOK_INSN) && data_p[2] != C2_MAGIC) {
        log_line("c2: foreign hook present, aborting");
        return -5;
    }

    /* Post-translation hook @ 0x1f7c71c: intercepts mapped Custom Key event 0x02160070
     * (Active Track On/Off, bound to ANY button in Movie or Photo mode!) AND Sony BLE
     * remote C1 (EVENT_INPUT_KEY_BLUETOOTH_LOWENERGY_CUSTOM_ON = 0x020f0052, repeat 0x53,
     * off 0x54). Swallows press + repeat + release (-> 0x020f00bc) for instant 1-click toggle. */
    static const unsigned int stub[29] = {
        /* +0x00 */ 0xb941fba0U, /* ldr w0, [x29, #0x1f8] */
        /* +0x04 */ 0x100003f0U, /* adr x16, data_p */
        /* +0x08 */ 0x52800e11U, /* movz w17, #0x0070 */
        /* +0x0c */ 0x72a042d1U, /* movk w17, #0x0216, lsl #16 */
        /* +0x10 */ 0x4b110011U, /* sub w17, w0, w17 */
        /* +0x14 */ 0x340001f1U, /* cbz w17, on_press */
        /* +0x18 */ 0x7100063fU, /* cmp w17, #1 */
        /* +0x1c */ 0x54000200U, /* b.eq on_rel */
        /* +0x20 */ 0x52800a51U, /* movz w17, #0x0052 */
        /* +0x24 */ 0x72a041f1U, /* movk w17, #0x020f, lsl #16 */
        /* +0x28 */ 0x4b110011U, /* sub w17, w0, w17 */
        /* +0x2c */ 0x71000a3fU, /* cmp w17, #2 */
        /* +0x30 */ 0x54000208U, /* b.hi back_720 */
        /* +0x34 */ 0xb9001200U, /* str w0, [x16, #16] */
        /* +0x38 */ 0xb9401611U, /* ldr w17, [x16, #20] */
        /* +0x3c */ 0x11000631U, /* add w17, w17, #1 */
        /* +0x40 */ 0xb9001611U, /* str w17, [x16, #20] */
        /* +0x44 */ 0x12001c11U, /* and w17, w0, #0xff */
        /* +0x48 */ 0x71014a3fU, /* cmp w17, #0x52 */
        /* +0x4c */ 0x54000081U, /* b.ne on_rel */
        /* +0x50 */ 0xb9400211U, /* on_press: ldr w17, [x16] */
        /* +0x54 */ 0x11000631U, /* add w17, w17, #1 */
        /* +0x58 */ 0xb9000211U, /* str w17, [x16] */
        /* +0x5c */ 0xb9400611U, /* on_rel: ldr w17, [x16, #4] */
        /* +0x60 */ 0x34000091U, /* cbz w17, back_720 */
        /* +0x64 */ 0x52801780U, /* movz w0, #0x00bc */
        /* +0x68 */ 0x72a041e0U, /* movk w0, #0x020f, lsl #16 */
        /* +0x6c */ 0xb901fba0U, /* str w0, [x29, #0x1f8] */
        /* +0x70 */ 0x141e96acU, /* back_720: b 0x1f7c720 */
    };

    if (sc(NR_mprotect, (long)((base + C2_CAVE_OFF) & ~0xfffUL), 4096,
           PROT_READ | PROT_WRITE | PROT_EXEC, 0) != 0) {
        log_line("c2: mprotect cave failed");
        return -3;
    }

    long mfd = sc(NR_openat, AT_FDCWD, (long)"/proc/self/mem", O_RDWR, 0);
    if (mfd < 0) {
        log_line("c2: open /proc/self/mem failed");
        return -4;
    }

    /* Cleanly remove any old 0x1f7c61c entry hook or pause current 0x1f7c71c hook before updating cave */
    int paused = 0;
    if (old_cur == C2_OLD_HOOK_INSN) {
        unsigned int orig_old = C2_OLD_ORIG_INSN;
        (void)sc(NR_pwrite64, mfd, (long)&orig_old, 4, (long)(base + C2_OLD_HOOK_OFF));
        c2_sync_icache(base + C2_OLD_HOOK_OFF);
        paused = 1;
    }
    if (cur == C2_HOOK_INSN) {
        unsigned int orig_w = C2_ORIG_INSN;
        (void)sc(NR_pwrite64, mfd, (long)&orig_w, 4, (long)(base + C2_HOOK_OFF));
        c2_sync_icache(base + C2_HOOK_OFF);
        paused = 1;
    }
    if (paused) sleep_ms(15);

    int had_magic = (data_p[2] == C2_MAGIC);
    unsigned int new_gen = had_magic ? (data_p[3] + 1U) : 1U;
    if (!had_magic) data_p[0] = 0U;
    data_p[1] = 1U;
    data_p[2] = C2_MAGIC;
    data_p[3] = new_gen;
    data_p[4] = 0U;
    data_p[5] = 0U;

    if (sc(NR_pwrite64, mfd, (long)stub, (long)sizeof(stub), (long)(base + C2_CAVE_OFF)) != (long)sizeof(stub)) {
        sc(NR_close, mfd, 0, 0, 0);
        log_line("c2: pwrite stub failed");
        return -6;
    }
    unsigned int hook_w = C2_HOOK_INSN;
    if (sc(NR_pwrite64, mfd, (long)&hook_w, 4, (long)(base + C2_HOOK_OFF)) != 4) {
        sc(NR_close, mfd, 0, 0, 0);
        log_line("c2: pwrite hook failed");
        return -7;
    }
    sc(NR_close, mfd, 0, 0, 0);
    c2_sync_icache(base + C2_CAVE_OFF);
    c2_sync_icache(base + C2_CAVE_OFF + 64UL);
    c2_sync_icache(base + C2_HOOK_OFF);

    g_c2_cnt = data_p[0];
    g_c2_gen = new_gen;
    g_c2_seen216 = 0U;
    {
        char ln[128]; long lk = 0;
        append(ln, &lk, "c2: 1-click custom-key hook @0x1f7c71c (ev=0x02160070) OK (gen=", 128);
        append_ul(ln, &lk, g_c2_gen, 128);
        append(ln, &lk, ")", 128);
        log_line(ln);
    }
    return 0;
}

/* Returns: 0=no event, 1=Active Track On/Off custom key or BLE remote C1 pressed, -1=superseded/exited */
static int c2_poll_state(void) {
    if (g_c2_mfd < 0 || g_appfw_base == 0) return -1;
    unsigned int d[6];
    if (sc(NR_pread64, g_c2_mfd, (long)d, 24, (long)(g_appfw_base + C2_DATA_OFF)) != 24) return -1;
    if (d[2] != C2_MAGIC || d[3] != g_c2_gen) return -1;
    g_c2_ble_edge = 0;
    if (d[5] != g_c2_seen216) {
        g_c2_seen216 = d[5];
        g_c2_ble_ev = d[4];
        g_c2_ble_edge = 1;
    }
    if (d[0] != g_c2_cnt) {
        g_c2_cnt = d[0];
        return 1;
    }
    return 0;
}
#endif

#if STAGE == 4
static int g_target_mode = TRACK_TGT_AUTO;
static int g_speed_mode  = TRACK_SPEED_STANDARD;
#endif

#if STAGE == 4 && defined(ACTIVE_TRACK_MENU)
static unsigned long g_atmenu_data_va = 0;
static unsigned int g_atmenu_last_label = 0;
static unsigned int g_atmenu_last_commits = 0;
static unsigned int g_atmenu_last_commits2 = 0;
static unsigned int g_atmenu_last_commits3 = 0;
static int g_atmenu_onoff_req = -1; /* -1=none, 0=Off requested via menu, 1=On requested via menu */

static int atmenu_mem_rd(long fd, unsigned long va, void *buf, long len) {
    return sc(NR_pread64, fd, (long)buf, len, (long)va) == len;
}

static int atmenu_mem_wr(long fd, unsigned long va, const void *buf, long len) {
    unsigned char back[32];
    if (sc(NR_pwrite64, fd, (long)buf, len, (long)va) != len) return 0;
    if (len <= (long)sizeof(back)) {
        if (sc(NR_pread64, fd, (long)back, len, (long)va) != len) return 0;
        const unsigned char *p = (const unsigned char *)buf;
        for (long i = 0; i < len; i++) if (back[i] != p[i]) return 0;
    }
    return 1;
}

static int atmenu_eq(const unsigned char *a, const unsigned char *b, long n) {
    for (long i = 0; i < n; i++) if (a[i] != b[i]) return 0;
    return 1;
}

static int atmenu_check_bytes(long fd, unsigned long va, const unsigned char *exp, long n, const char *tag) {
    unsigned char got[24];
    if (n > (long)sizeof(got) || !atmenu_mem_rd(fd, va, got, n) || !atmenu_eq(got, exp, n)) {
        char ln[96]; long lk = 0;
        append(ln, &lk, "atmenu: guard failed at ", 96); append(ln, &lk, tag, 96);
        log_line(ln);
        return 0;
    }
    return 1;
}

static int atmenu_check_u64(long fd, unsigned long va, unsigned long exp, const char *tag) {
    unsigned long got = 0;
    if (!atmenu_mem_rd(fd, va, &got, 8) || got != exp) {
        char ln[96]; long lk = 0;
        append(ln, &lk, "atmenu: ptr guard failed at ", 96); append(ln, &lk, tag, 96);
        log_line(ln);
        return 0;
    }
    return 1;
}

static unsigned long atmenu_tree_find(long fd, unsigned long container_va, int key, int exp_val) {
    unsigned long n = 0;
    if (!atmenu_mem_rd(fd, container_va + 0x10UL, &n, 8)) return 0;
    for (unsigned int steps = 0; n && steps < 64U; steps++) {
        int k = 0, v = 0;
        if (!atmenu_mem_rd(fd, n + 0x20UL, &k, 4)) return 0;
        if (k == key) {
            if (!atmenu_mem_rd(fd, n + 0x24UL, &v, 4)) return 0;
            return (v == exp_val) ? n : 0;
        }
        unsigned long next = 0;
        if (!atmenu_mem_rd(fd, n + (key < k ? 0x10UL : 0x18UL), &next, 8)) return 0;
        n = next;
    }
    return 0;
}

/* Install Menu 2 (Leaf 1016 @ 0x54e3aa8: "Active Track Speed" -> Slow / Standard / Fast) */
static int atmenu2_install(long fd, unsigned long base, unsigned long code_va, int repoint_only) {
    static const unsigned char g_zero2[2] = { 0, 0 };
    static const unsigned char g_cnt3[4]  = { 0x03, 0x00, 0x00, 0x00 };
    static const unsigned char g_set[4]   = { 0xc6, 0x07, 0x00, 0x00 };
    static const unsigned char g_r0[4]    = { 0x23, 0x0c, 0x00, 0x00 }; /* 3107 */
    static const unsigned char g_r1[4]    = { 0x24, 0x0c, 0x00, 0x00 }; /* 3108 */
    static const unsigned char g_r2[4]    = { 0x25, 0x0c, 0x00, 0x00 }; /* 3109 */
    static const unsigned char n_one2[2]  = { 0x01, 0x00 };

    unsigned int ttl_hlp[4] = { 0 };
    if (!atmenu_mem_rd(fd, base + 0x54e3aa8UL, ttl_hlp, 16) ||
        !(ttl_hlp[0] == 0x0200883fU || (ttl_hlp[0] >> 24) == 1U) ||
        !(ttl_hlp[3] == 0x0200883bU || (ttl_hlp[3] >> 24) == 1U)) {
        log_line("atmenu2: guard failed at L1016 hdr");
        return -1;
    }

    if (!repoint_only) {
        int ok = 1;
        ok = ok && atmenu_check_bytes(fd, base + 0x54e3aeeUL, g_zero2, 2, "L1016_c13");
        ok = ok && atmenu_check_bytes(fd, base + 0x54e3afcUL, g_cnt3,  4, "L1016_cnt3");
        ok = ok && atmenu_check_bytes(fd, base + 0x54e3b0cUL, g_set,   4, "L1016_set");
        ok = ok && atmenu_check_u64(fd, base + 0x54e3b00UL, base + 0x54c60f8UL, "L1016_rows");
        ok = ok && atmenu_check_u64(fd, base + 0x54e3b20UL, base + 0x1ce1194UL, "L1016_get");
        ok = ok && atmenu_check_u64(fd, base + 0x54e3b28UL, base + 0x1d4e8f8UL, "L1016_set_fn");
        ok = ok && atmenu_check_u64(fd, base + 0x54e3b30UL, base + 0x1d61ba0UL, "L1016_commit");
        ok = ok && atmenu_check_u64(fd, base + 0x54e3b50UL, base + 0x1ce10b4UL, "L1016_avail");
        ok = ok && atmenu_check_bytes(fd, base + 0x54c60f8UL, g_r0,    4, "row3107");
        ok = ok && atmenu_check_bytes(fd, base + 0x54c61b0UL, g_r1,    4, "row3108");
        ok = ok && atmenu_check_bytes(fd, base + 0x54c6268UL, g_r2,    4, "row3109");
        ok = ok && atmenu_check_bytes(fd, base + 0x54c612eUL, g_zero2, 2, "row3107_c13");
        ok = ok && atmenu_check_bytes(fd, base + 0x54c61e6UL, g_zero2, 2, "row3108_c13");
        ok = ok && atmenu_check_bytes(fd, base + 0x54c629eUL, g_zero2, 2, "row3109_c13");
        ok = ok && atmenu_check_u64(fd, base + 0x54c6190UL, base + 0x1ce115cUL, "row3107_inh");
        ok = ok && atmenu_check_u64(fd, base + 0x54c6248UL, base + 0x1ce1124UL, "row3108_inh");
        ok = ok && atmenu_check_u64(fd, base + 0x54c6300UL, base + 0x1ce10ecUL, "row3109_inh");
        if (!ok) return -2;
    }

    unsigned long p_cond   = code_va + ATMENU_OFF_COND;
    unsigned long p_avail  = code_va + ATMENU_OFF_AVAIL;
    unsigned long p_get    = code_va + ATMENU_OFF_SPD_GET;
    unsigned long p_set    = code_va + ATMENU_OFF_SPD_SET;
    unsigned long p_commit = code_va + ATMENU_OFF_SPD_COMMIT;

    int w = 1;
    w = w && atmenu_mem_wr(fd, base + 0x54e3b18UL, &p_cond,   8);
    w = w && atmenu_mem_wr(fd, base + 0x54e3b20UL, &p_get,    8);
    w = w && atmenu_mem_wr(fd, base + 0x54e3b28UL, &p_set,    8);
    w = w && atmenu_mem_wr(fd, base + 0x54e3b30UL, &p_commit, 8);
    w = w && atmenu_mem_wr(fd, base + 0x54e3b50UL, &p_avail,  8);
    w = w && atmenu_mem_wr(fd, base + 0x54c6150UL, &p_cond,   8);
    w = w && atmenu_mem_wr(fd, base + 0x54c6208UL, &p_cond,   8);
    w = w && atmenu_mem_wr(fd, base + 0x54c62c0UL, &p_cond,   8);
    w = w && atmenu_mem_wr(fd, base + 0x54c6190UL, &p_avail,  8);
    w = w && atmenu_mem_wr(fd, base + 0x54c6248UL, &p_avail,  8);
    w = w && atmenu_mem_wr(fd, base + 0x54c6300UL, &p_avail,  8);
    if (!repoint_only) {
        w = w && atmenu_mem_wr(fd, base + 0x54c612eUL, n_one2,    2);
        w = w && atmenu_mem_wr(fd, base + 0x54c61e6UL, n_one2,    2);
        w = w && atmenu_mem_wr(fd, base + 0x54c629eUL, n_one2,    2);
        w = w && atmenu_mem_wr(fd, base + 0x54e3aeeUL, n_one2,    2);
    }
    if (!w) {
        log_line("atmenu2: partial write error!");
        return -3;
    }
    log_line(repoint_only ? "atmenu2: Active Track Speed repointed to v3 OK"
                          : "atmenu2: Active Track Speed (L1016: Slow/Standard/Fast) installed OK");
    return 0;
}

/* Install Menu 3 (Leaf 1014 @ 0x54eb8b0: "Active Track On/Off", Custom Key Display Option slot 5,
 * ev_on=0x2160070, ev_off=0x2160071, bindable to ANY custom button!) */
static int atmenu3_install(long fd, unsigned long base, unsigned long code_va) {
    static const unsigned char g_zero14[14]= { 0 };
    static const unsigned char g_cnt2[4]   = { 0x02, 0x00, 0x00, 0x00 };
    static const unsigned char g_set[4]    = { 0xc4, 0x07, 0x00, 0x00 };
    static const unsigned char g_ev0[8]    = { 0x01, 0x00, 0x00, 0x20, 0x01, 0x00, 0x00, 0x20 };
    static const unsigned char g_kscr0[4]  = { 0x8b, 0x04, 0x00, 0x00 };
    static const unsigned char g_r0[4]     = { 0x1a, 0x0c, 0x00, 0x00 }; /* 3098 */
    static const unsigned char g_r1[4]     = { 0x1b, 0x0c, 0x00, 0x00 }; /* 3099 */
    static const unsigned char g_ckcnt5[4] = { 0x05, 0x00, 0x00, 0x00 };

    unsigned int ttl_hlp[4] = { 0 };
    if (!atmenu_mem_rd(fd, base + 0x54eb8b0UL, ttl_hlp, 16) ||
        !(ttl_hlp[0] == 0x021c63c9U || (ttl_hlp[0] >> 24) == 1U) ||
        !(ttl_hlp[3] == 0x021c63c6U || (ttl_hlp[3] >> 24) == 1U)) {
        log_line("atmenu3: guard failed at L1014 hdr");
        return -1;
    }

    int ok = 1;
    ok = ok && atmenu_check_bytes(fd, base + 0x54eb8c8UL, g_ev0,    8,  "L1014_ev");
    ok = ok && atmenu_check_bytes(fd, base + 0x54eb8d4UL, g_kscr0,  4,  "L1014_kscr");
    ok = ok && atmenu_check_bytes(fd, base + 0x54eb8f6UL, g_zero14, 2,  "L1014_c13");
    ok = ok && atmenu_check_bytes(fd, base + 0x54eb904UL, g_cnt2,   4,  "L1014_cnt2");
    ok = ok && atmenu_check_bytes(fd, base + 0x54eb914UL, g_set,    4,  "L1014_set");
    ok = ok && atmenu_check_u64(fd, base + 0x54eb908UL, base + 0x54bf900UL, "L1014_rows");
    ok = ok && atmenu_check_u64(fd, base + 0x54eb928UL, base + 0x1ce146cUL, "L1014_get");
    ok = ok && atmenu_check_u64(fd, base + 0x54eb930UL, base + 0x1d4e710UL, "L1014_set_fn");
    ok = ok && atmenu_check_u64(fd, base + 0x54eb938UL, base + 0x1d61b20UL, "L1014_commit");
    ok = ok && atmenu_check_u64(fd, base + 0x54eb958UL, base + 0x1ce13c4UL, "L1014_avail");
    ok = ok && atmenu_check_bytes(fd, base + 0x54bf900UL, g_r0,     4,  "row3098");
    ok = ok && atmenu_check_bytes(fd, base + 0x54bf9b8UL, g_r1,     4,  "row3099");
    ok = ok && atmenu_check_bytes(fd, base + 0x54bf936UL, g_zero14, 2,  "row3098_c13");
    ok = ok && atmenu_check_bytes(fd, base + 0x54bf9eeUL, g_zero14, 2,  "row3099_c13");
    ok = ok && atmenu_check_u64(fd, base + 0x54bf998UL, base + 0x1ce1434UL, "row3098_inh");
    ok = ok && atmenu_check_u64(fd, base + 0x54bfa50UL, base + 0x1ce13fcUL, "row3099_inh");
    ok = ok && atmenu_check_bytes(fd, base + 0x3b1a580UL, g_ckcnt5, 4,  "ck_cnt5");
    ok = ok && atmenu_check_bytes(fd, base + 0x3b1aad4UL, g_zero14, 4,  "ck_slot5");
    ok = ok && atmenu_check_bytes(fd, base + 0x3b1ab8eUL, g_zero14, 14, "ck_slot5_types");

    unsigned long ev_on_node = 0, ev_off_node = 0;
    if (ok) {
        ev_on_node  = atmenu_tree_find(fd, base + 0x75ca3d8UL, 0x02160070, 1001);
        ev_off_node = atmenu_tree_find(fd, base + 0x75ca3d8UL, 0x02160071, 1001);
        if (!ev_on_node || !ev_off_node) {
            log_line("atmenu3: event tree guard failed (0x02160070/71)");
            ok = 0;
        }
    }
    if (!ok) return -2;

    unsigned long p_cond   = code_va + ATMENU_OFF_COND;
    unsigned long p_avail  = code_va + ATMENU_OFF_AVAIL;
    unsigned long p_get    = code_va + ATMENU_OFF_ONOFF_GET;
    unsigned long p_set    = code_va + ATMENU_OFF_ONOFF_SET;
    unsigned long p_commit = code_va + ATMENU_OFF_ONOFF_COMMIT;
    static const unsigned char n_one2[2]    = { 0x01, 0x00 };
    static const unsigned char n_v0[4]      = { 0x00, 0x00, 0x00, 0x00 };
    static const unsigned char n_v1[4]      = { 0x01, 0x00, 0x00, 0x00 };
    static const unsigned char n_ev[8]      = { 0x70, 0x00, 0x16, 0x02, 0x71, 0x00, 0x16, 0x02 };
    static const unsigned char n_kscr[4]    = { 0xc5, 0x00, 0x00, 0x00 };
    static const unsigned char n_ckidx[4]   = { 0xf6, 0x03, 0x00, 0x00 }; /* 0x3f6 -> mid 1013 (L1014) */
    static const unsigned char n_cktypes[14]= { 0x01, 0x01, 0x00, 0x00, 0x00, 0x01, 0x01,
                                                0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00 };
    static const unsigned char n_ckcnt6[4]  = { 0x06, 0x00, 0x00, 0x00 };
    int mid_new = 1013;

    int w = 1;
    w = w && atmenu_mem_wr(fd, base + 0x54eb920UL, &p_cond,   8);
    w = w && atmenu_mem_wr(fd, base + 0x54eb928UL, &p_get,    8);
    w = w && atmenu_mem_wr(fd, base + 0x54eb930UL, &p_set,    8);
    w = w && atmenu_mem_wr(fd, base + 0x54eb938UL, &p_commit, 8);
    w = w && atmenu_mem_wr(fd, base + 0x54eb958UL, &p_avail,  8);
    w = w && atmenu_mem_wr(fd, base + 0x54bf958UL, &p_cond,   8);
    w = w && atmenu_mem_wr(fd, base + 0x54bfa10UL, &p_cond,   8);
    w = w && atmenu_mem_wr(fd, base + 0x54bf998UL, &p_avail,  8);
    w = w && atmenu_mem_wr(fd, base + 0x54bfa50UL, &p_avail,  8);
    w = w && atmenu_mem_wr(fd, base + 0x54bf960UL, n_v0,      4);
    w = w && atmenu_mem_wr(fd, base + 0x54bfa18UL, n_v1,      4);
    w = w && atmenu_mem_wr(fd, base + 0x54bf936UL, n_one2,    2);
    w = w && atmenu_mem_wr(fd, base + 0x54bf9eeUL, n_one2,    2);
    w = w && atmenu_mem_wr(fd, base + 0x54eb8c8UL, n_ev,      8);
    w = w && atmenu_mem_wr(fd, base + 0x54eb8d4UL, n_kscr,    4);
    w = w && atmenu_mem_wr(fd, ev_on_node  + 0x24UL, &mid_new, 4);
    w = w && atmenu_mem_wr(fd, ev_off_node + 0x24UL, &mid_new, 4);
    w = w && atmenu_mem_wr(fd, base + 0x54eb8f6UL, n_one2,    2);
    w = w && atmenu_mem_wr(fd, base + 0x3b1aad4UL, n_ckidx,   4);
    w = w && atmenu_mem_wr(fd, base + 0x3b1ab8eUL, n_cktypes, 14);
    w = w && atmenu_mem_wr(fd, base + 0x3b1a580UL, n_ckcnt6,  4);
    if (!w) {
        log_line("atmenu3: partial write error!");
        return -3;
    }
    log_line("atmenu3: Active Track On/Off (L1014, Custom Key slot 5, ev=0x2160070) installed OK");
    return 0;
}

static int atmenu_install_self(unsigned long base) {
    if (base == 0) return -1;
    long fd = sc(NR_openat, AT_FDCWD, (long)"/proc/self/mem", O_RDWR, 0);
    if (fd < 0) {
        log_line("atmenu: open /proc/self/mem failed");
        return -2;
    }

    unsigned long cur_get = 0;
    if (!atmenu_mem_rd(fd, base + 0x54e2f20UL, &cur_get, 8)) {
        sc(NR_close, fd, 0, 0, 0);
        log_line("atmenu: cannot read leaf+0x78");
        return -3;
    }

    int prev_ver = 0;
    unsigned int init_tgt = (unsigned int)TRACK_TGT_AUTO;
    unsigned int init_spd = (unsigned int)TRACK_SPEED_STANDARD;

    if (cur_get != base + 0x1ce1584UL) {
        unsigned long blk = cur_get & ~0xfffUL;
        unsigned int hdr[2] = { 0, 0 };
        unsigned long dp = 0;
        unsigned int d0[14] = { 0 };
        if (blk != 0 &&
            atmenu_mem_rd(fd, blk, hdr, 8) && hdr[0] == ATMENU_MAGIC &&
            atmenu_mem_rd(fd, blk + 16UL, &dp, 8) && dp != 0 &&
            atmenu_mem_rd(fd, dp, d0, 56) && d0[0] == ATMENU_MAGIC) {
            if (hdr[1] == ATMENU_VERSION) {
                g_atmenu_data_va = dp;
                if (d0[2] < 3U) g_target_mode = (int)d0[2];
                if (d0[6] < 3U) g_speed_mode  = (int)d0[6];
                g_atmenu_last_commits  = d0[5];
                g_atmenu_last_commits2 = d0[9];
                g_atmenu_last_commits3 = d0[13];
                char ln[128]; long lk = 0;
                append(ln, &lk, "atmenu: reused v3 menu OK (tgt=", 128);
                append_ul(ln, &lk, (unsigned long)g_target_mode, 128);
                append(ln, &lk, " spd=", 128); append_ul(ln, &lk, (unsigned long)g_speed_mode, 128);
                append(ln, &lk, ")", 128);
                log_line(ln);
                sc(NR_close, fd, 0, 0, 0);
                return 0;
            }
            if (hdr[1] == 1U || hdr[1] == 2U) {
                prev_ver = (int)hdr[1];
                if (d0[2] < 3U) init_tgt = d0[2];
                if (hdr[1] == 2U && d0[6] < 3U) init_spd = d0[6];
                log_line(hdr[1] == 2U ? "atmenu: upgrading live v2 -> v3 (+ bindable Active Track On/Off)"
                                      : "atmenu: upgrading live v1 -> v3 (Target + Speed + On/Off)");
            } else {
                log_line("atmenu: unknown ATMN version, aborting");
                sc(NR_close, fd, 0, 0, 0);
                return -4;
            }
        } else {
            log_line("atmenu: leaf+0x78 holds foreign pointer, aborting");
            sc(NR_close, fd, 0, 0, 0);
            return -4;
        }
    }

    unsigned long node_on = 0, node_off = 0;
    if (prev_ver == 0) {
        /* Strictly verify EVERY guard on ZV-E1 fw 2.02 before writing a single byte */
        static const unsigned char g_elf[8]    = { 0x7f, 0x45, 0x4c, 0x46, 0x02, 0x01, 0x01, 0x03 };
        static const unsigned char g_cktab[4]  = { 0x06, 0x00, 0x00, 0x00 };
        static const unsigned char g_ckgrp[8]  = { 0x38, 0x00, 0x00, 0x00, 0x72, 0x60, 0x00, 0x02 };
        static const unsigned char g_ckcnt[4]  = { 0x04, 0x00, 0x00, 0x00 };
        static const unsigned char g_zero14[14]= { 0 };
        static const unsigned char g_r0[4]     = { 0x17, 0x0c, 0x00, 0x00 };
        static const unsigned char g_r1[4]     = { 0x18, 0x0c, 0x00, 0x00 };
        static const unsigned char g_r2[4]     = { 0x19, 0x0c, 0x00, 0x00 };
        static const unsigned char g_leaf0[16] = { 0x17, 0x6e, 0x1c, 0x02, 0xff, 0xff, 0xff, 0xff,
                                                   0xff, 0xff, 0xff, 0xff, 0x16, 0x6e, 0x1c, 0x02 };
        static const unsigned char g_leaf1[16] = { 0xff, 0xff, 0xff, 0xff, 0xc3, 0x07, 0x00, 0x00,
                                                   0x22, 0x3b, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };
        static const unsigned char g_ev0[8]    = { 0x01, 0x00, 0x00, 0x20, 0x01, 0x00, 0x00, 0x20 };
        static const unsigned char g_kscr0[4]  = { 0x8b, 0x04, 0x00, 0x00 };
        static const unsigned char g_cnt3[4]   = { 0x03, 0x00, 0x00, 0x00 };

        int ok = 1;
        ok = ok && atmenu_check_bytes(fd, base + 0x0UL,         g_elf,    8,  "elf");
        ok = ok && atmenu_check_bytes(fd, base + 0x3ab7550UL,   g_cktab,  4,  "ck_tabs");
        ok = ok && atmenu_check_bytes(fd, base + 0x3b1a578UL,   g_ckgrp,  8,  "ck_grp");
        ok = ok && atmenu_check_bytes(fd, base + 0x3b1a580UL,   g_ckcnt,  4,  "ck_cnt");
        ok = ok && atmenu_check_bytes(fd, base + 0x3b1a9c4UL,   g_zero14, 4,  "ck_slot4");
        ok = ok && atmenu_check_bytes(fd, base + 0x3b1aa7eUL,   g_zero14, 14, "ck_types");
        ok = ok && atmenu_check_bytes(fd, base + 0x54818c0UL,   g_r0,     4,  "row3095");
        ok = ok && atmenu_check_bytes(fd, base + 0x5481978UL,   g_r1,     4,  "row3096");
        ok = ok && atmenu_check_bytes(fd, base + 0x5481a30UL,   g_r2,     4,  "row3097");
        ok = ok && atmenu_check_bytes(fd, base + 0x54818f6UL,   g_zero14, 2,  "row3095_c13");
        ok = ok && atmenu_check_bytes(fd, base + 0x54819aeUL,   g_zero14, 2,  "row3096_c13");
        ok = ok && atmenu_check_bytes(fd, base + 0x5481a66UL,   g_zero14, 2,  "row3097_c13");
        ok = ok && atmenu_check_bytes(fd, base + 0x54e2ea8UL,   g_leaf0,  16, "leaf_hdr");
        ok = ok && atmenu_check_bytes(fd, base + 0x54e2ec0UL,   g_ev0,    8,  "leaf_ev");
        ok = ok && atmenu_check_bytes(fd, base + 0x54e2eccUL,   g_kscr0,  4,  "leaf_kscr");
        ok = ok && atmenu_check_bytes(fd, base + 0x54e2eeeUL,   g_zero14, 2,  "leaf_c13");
        ok = ok && atmenu_check_bytes(fd, base + 0x54e2efcUL,   g_cnt3,   4,  "leaf_cnt3");
        ok = ok && atmenu_check_bytes(fd, base + 0x54e2f08UL,   g_leaf1,  16, "leaf_set");
        ok = ok && atmenu_check_u64(fd, base + 0x54e2f00UL, base + 0x54818c0UL, "leaf_rows");
        ok = ok && atmenu_check_u64(fd, base + 0x54e2f20UL, base + 0x1ce1584UL, "leaf_get");
        ok = ok && atmenu_check_u64(fd, base + 0x54e2f28UL, base + 0x1d4e61cUL, "leaf_set_fn");
        ok = ok && atmenu_check_u64(fd, base + 0x54e2f30UL, base + 0x1d61ae0UL, "leaf_commit");
        ok = ok && atmenu_check_u64(fd, base + 0x54e2f50UL, base + 0x1ce14a4UL, "leaf_avail");
        ok = ok && atmenu_check_u64(fd, base + 0x5481958UL, base + 0x1ce154cUL, "row3095_inh");
        ok = ok && atmenu_check_u64(fd, base + 0x5481a10UL, base + 0x1ce1514UL, "row3096_inh");
        ok = ok && atmenu_check_u64(fd, base + 0x5481ac8UL, base + 0x1ce14dcUL, "row3097_inh");

        if (ok) {
            node_on  = atmenu_tree_find(fd, base + 0x75ca3d8UL, 34996384, 999);
            node_off = atmenu_tree_find(fd, base + 0x75ca3d8UL, 34996385, 999);
            if (!node_on || !node_off) {
                log_line("atmenu: event tree guard failed (0x75ca3d8)");
                ok = 0;
            }
        }
        if (!ok) {
            sc(NR_close, fd, 0, 0, 0);
            return -5;
        }
    }

    long code_m = sc6(NR_mmap, 0, 4096, PROT_READ | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    long data_m = sc6(NR_mmap, 0, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if ((unsigned long)code_m >= 0xfffffffffffff000UL || (unsigned long)data_m >= 0xfffffffffffff000UL) {
        if ((unsigned long)code_m < 0xfffffffffffff000UL) sc(NR_munmap, code_m, 4096, 0, 0);
        if ((unsigned long)data_m < 0xfffffffffffff000UL) sc(NR_munmap, data_m, 4096, 0, 0);
        sc(NR_close, fd, 0, 0, 0);
        log_line("atmenu: mmap code/data failed");
        return -6;
    }

    unsigned long code_va = (unsigned long)code_m;
    unsigned long data_va = (unsigned long)data_m;

    /* Initialize RW data page (v3 layout: +0x08=target, +0x18=speed, +0x28=onoff) */
    volatile unsigned int *dp = (volatile unsigned int *)data_va;
    dp[0]  = ATMENU_MAGIC;
    dp[1]  = ATMENU_VERSION;
    dp[2]  = init_tgt;
    dp[6]  = init_spd;
    dp[10] = 0U; /* Off */

    unsigned long hdr_ptrs[2] = { base, data_va };
    if (sc(NR_pwrite64, fd, (long)g_atmenu_block, (long)ATMENU_BLOCK_BYTES, (long)code_va) != (long)ATMENU_BLOCK_BYTES ||
        !atmenu_mem_wr(fd, code_va + 8UL, hdr_ptrs, 16)) {
        sc(NR_munmap, code_m, 4096, 0, 0);
        sc(NR_munmap, data_m, 4096, 0, 0);
        sc(NR_close, fd, 0, 0, 0);
        log_line("atmenu: write code block failed");
        return -7;
    }

    /* Menu 1 (Leaf 1013: Active Track Target) pointers */
    unsigned long p_get    = code_va + ATMENU_OFF_GET;
    unsigned long p_set    = code_va + ATMENU_OFF_SET;
    unsigned long p_commit = code_va + ATMENU_OFF_COMMIT;
    unsigned long p_avail  = code_va + ATMENU_OFF_AVAIL;

    int w_ok = 1;
    w_ok = w_ok && atmenu_mem_wr(fd, base + 0x54e2f20UL, &p_get,    8);
    w_ok = w_ok && atmenu_mem_wr(fd, base + 0x54e2f28UL, &p_set,    8);
    w_ok = w_ok && atmenu_mem_wr(fd, base + 0x54e2f30UL, &p_commit, 8);
    w_ok = w_ok && atmenu_mem_wr(fd, base + 0x54e2f50UL, &p_avail,  8);
    w_ok = w_ok && atmenu_mem_wr(fd, base + 0x5481958UL, &p_avail,  8);
    w_ok = w_ok && atmenu_mem_wr(fd, base + 0x5481a10UL, &p_avail,  8);
    w_ok = w_ok && atmenu_mem_wr(fd, base + 0x5481ac8UL, &p_avail,  8);

    if (prev_ver == 0) {
        static const unsigned char n_one2[2]    = { 0x01, 0x00 };
        static const unsigned char n_ev[8]      = { 0xa0, 0x00, 0x16, 0x02, 0xa1, 0x00, 0x16, 0x02 };
        static const unsigned char n_kscr[4]    = { 0xc5, 0x00, 0x00, 0x00 };
        static const unsigned char n_ckidx[4]   = { 0xf5, 0x03, 0x00, 0x00 };
        static const unsigned char n_cktypes[14]= { 0x01, 0x01, 0x00, 0x00, 0x00, 0x01, 0x01,
                                                    0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00 };
        static const unsigned char n_ckcnt5[4]  = { 0x05, 0x00, 0x00, 0x00 };
        int mid_new = 1012;

        w_ok = w_ok && atmenu_mem_wr(fd, base + 0x54818f6UL, n_one2,    2);
        w_ok = w_ok && atmenu_mem_wr(fd, base + 0x54819aeUL, n_one2,    2);
        w_ok = w_ok && atmenu_mem_wr(fd, base + 0x5481a66UL, n_one2,    2);
        w_ok = w_ok && atmenu_mem_wr(fd, base + 0x54e2ec0UL, n_ev,      8);
        w_ok = w_ok && atmenu_mem_wr(fd, base + 0x54e2eccUL, n_kscr,    4);
        w_ok = w_ok && atmenu_mem_wr(fd, node_on  + 0x24UL,  &mid_new,  4);
        w_ok = w_ok && atmenu_mem_wr(fd, node_off + 0x24UL,  &mid_new,  4);
        w_ok = w_ok && atmenu_mem_wr(fd, base + 0x54e2eeeUL, n_one2,    2);
        w_ok = w_ok && atmenu_mem_wr(fd, base + 0x3b1a9c4UL, n_ckidx,   4);
        w_ok = w_ok && atmenu_mem_wr(fd, base + 0x3b1aa7eUL, n_cktypes, 14);
        w_ok = w_ok && atmenu_mem_wr(fd, base + 0x3b1a580UL, n_ckcnt5,  4);
    }

    if (w_ok) {
        /* Menu 2 (Leaf 1016: Active Track Speed) */
        (void)atmenu2_install(fd, base, code_va, prev_ver == 2);
        /* Menu 3 (Leaf 1014: Active Track On/Off, Custom Key slot 5) */
        (void)atmenu3_install(fd, base, code_va);
    }

    sc(NR_close, fd, 0, 0, 0);
    if (!w_ok) {
        log_line("atmenu: partial write error!");
        return -8;
    }

    g_atmenu_data_va = data_va;
    g_target_mode = (int)init_tgt;
    g_speed_mode  = (int)init_spd;
    {
        char ln[128]; long lk = 0;
        append(ln, &lk, "atmenu: v3 installed OK (code=0x", 128); append_hex(ln, &lk, code_va, 1, 128);
        append(ln, &lk, " data=0x", 128); append_hex(ln, &lk, data_va, 1, 128);
        append(ln, &lk, ")", 128);
        log_line(ln);
    }
    return 0;
}

static void atmenu_poll_mode(void) {
    if (g_c2_mfd < 0 || g_atmenu_data_va == 0) return;
    unsigned int d[27];
    if (sc(NR_pread64, g_c2_mfd, (long)d, 108, (long)g_atmenu_data_va) != 108) return;
    if (d[0] != ATMENU_MAGIC || d[1] != ATMENU_VERSION) return;
    if (d[14] != g_atmenu_last_label) {
        g_atmenu_last_label = d[14];
        char ln[160]; long lk = 0;
        append(ln, &lk, "atmenu: label_state=", 160); append_ul(ln, &lk, d[14], 160);
        append(ln, &lk, " tgt=0x", 160); append_hex(ln, &lk, d[16], 1, 160);
        append(ln, &lk, " spd=0x", 160); append_hex(ln, &lk, d[20], 1, 160);
        append(ln, &lk, " onoff=0x", 160); append_hex(ln, &lk, d[24], 1, 160);
        log_line(ln);
    }
    if (d[2] < 3U && ((int)d[2] != g_target_mode || d[5] != g_atmenu_last_commits)) {
        g_target_mode = (int)d[2];
        g_atmenu_last_commits = d[5];
        char ln[128]; long lk = 0;
        append(ln, &lk, "atmenu: target_mode=", 128); append_ul(ln, &lk, d[2], 128);
        append(ln, &lk, d[2] == 0U ? " (Touch+Subject)" : (d[2] == 1U ? " (Touch Only)" : " (Subject Only)"), 128);
        append(ln, &lk, " commits=", 128); append_ul(ln, &lk, d[5], 128);
        log_line(ln);
    }
    if (d[6] < 3U && ((int)d[6] != g_speed_mode || d[9] != g_atmenu_last_commits2)) {
        g_speed_mode = (int)d[6];
        g_atmenu_last_commits2 = d[9];
        char ln[128]; long lk = 0;
        append(ln, &lk, "atmenu: speed_mode=", 128); append_ul(ln, &lk, d[6], 128);
        append(ln, &lk, d[6] == 0U ? " (Slow)" : (d[6] == 1U ? " (Standard)" : " (Fast)"), 128);
        append(ln, &lk, " commits2=", 128); append_ul(ln, &lk, d[9], 128);
        log_line(ln);
    }
    if (d[10] < 2U && d[13] != g_atmenu_last_commits3) {
        g_atmenu_last_commits3 = d[13];
        g_atmenu_onoff_req = (int)d[10];
        char ln[128]; long lk = 0;
        append(ln, &lk, "atmenu: onoff menu commit=", 128); append_ul(ln, &lk, d[10], 128);
        append(ln, &lk, d[10] ? " (On)" : " (Off)", 128);
        log_line(ln);
    }
}
#endif

static void read_tracking_target(int *has_target, int *tx_q16, int *ty_q16) {
#ifdef TEST_GENTLE_NUDGE
    /* Optional controlled bench test: gentle off-center target to verify motion */
    *has_target = 1;
    *tx_q16 = TRACK_Q16_CENTER + 4096; /* ~6.25% right of center */
    *ty_q16 = TRACK_Q16_CENTER;
#elif defined(TEST_SWEEP)
    /* Optional controlled bench sweep: right (yaw=200) -> center (deadzone) -> left (yaw=-200) -> watchdog gap */
    unsigned long long base_ms = g_loop_t0_ms ? g_loop_t0_ms : g_t0_ms;
    unsigned long elapsed = (unsigned long)(now_ms() - base_ms) % 8000UL;
    if (elapsed < 2000UL) {
        *has_target = 1;
        *tx_q16 = TRACK_Q16_CENTER + 32768;
        *ty_q16 = TRACK_Q16_CENTER;
    } else if (elapsed < 3500UL) {
        *has_target = 1;
        *tx_q16 = TRACK_Q16_CENTER;
        *ty_q16 = TRACK_Q16_CENTER;
    } else if (elapsed < 5500UL) {
        *has_target = 1;
        *tx_q16 = TRACK_Q16_CENTER - 32768;
        *ty_q16 = TRACK_Q16_CENTER;
    } else {
        *has_target = 0; /* triggers 300ms watchdog -> single STOP -> idle silent */
        *tx_q16 = TRACK_Q16_CENTER;
        *ty_q16 = TRACK_Q16_CENTER;
    }
#elif STAGE == 4 && !defined(NO_FACE_STREAM)
    *has_target = 0;
    *tx_q16 = TRACK_Q16_CENTER;
    *ty_q16 = TRACK_Q16_CENTER;
    g_last_tgt_src = 0;
    if (!g_ab) return;

    int found = 0;
    int best_prio = -1;
    unsigned long long best_area = 0;
    unsigned int best_x = 0, best_y = 0, best_dx = 655360U, best_dy = 491520U;
    unsigned int best_src = 0;

    /* 1) Highest priority: Sony Touch-Tracking / Lock-on box at AppBoard + 0x114b8 (type == 2) */
    if (track_target_allow_touch(g_target_mode)) {
        const volatile unsigned char *tb = g_ab + 0x114b8UL;
        unsigned int tcnt = (unsigned int)(*(const volatile unsigned short *)(tb + 0x00UL));
        unsigned int tdx = *(const volatile unsigned int *)(tb + 0x08UL);
        unsigned int tdy = *(const volatile unsigned int *)(tb + 0x0cUL);
        if (tcnt > 0U && tcnt <= 16U && tdx > 0U && tdy > 0U) {
            for (unsigned int i = 0; i < tcnt; i++) {
                const volatile unsigned int *e = (const volatile unsigned int *)(tb + 0x10UL + i * 0x18UL);
                unsigned int raw_t = e[0];
                unsigned int x = e[2];
                unsigned int y = e[3];
                unsigned int w = e[4];
                unsigned int h = e[5];
                if (x > tdx || y > tdy) continue;
                if (raw_t != g_last_d238_t) {
                    g_last_d238_t = raw_t;
                    char dl[128]; long dk = 0;
                    append(dl, &dk, "  [114b8] t=0x", 128); append_hex(dl, &dk, raw_t, 1, 128);
                    append(dl, &dk, " st=0x", 128); append_hex(dl, &dk, e[1], 1, 128);
                    append(dl, &dk, " w=", 128); append_ul(dl, &dk, w, 128);
                    append(dl, &dk, " h=", 128); append_ul(dl, &dk, h, 128);
                    log_line(dl);
                }
                /* type == 2 is active locked-on Touch-Tracking; type == 1 is idle placeholder */
                if (raw_t == 2U && w > 0U && h > 0U) {
                    int prio = 10;
                    unsigned long long area = (unsigned long long)w * (unsigned long long)h;
                    if (!found || prio > best_prio || (prio == best_prio && area > best_area)) {
                        found = 1;
                        best_prio = prio;
                        best_area = area;
                        best_x = x;
                        best_y = y;
                        best_dx = tdx;
                        best_dy = tdy;
                        best_src = 3U;
                    }
                }
            }
        }
    }

    /* 2) Fallback: Eye (type==2) and Face (type==1) table at AppBoard + 0x113e8 */
    if (!found && track_target_allow_subject(g_target_mode)) {
        const volatile unsigned char *fb = g_ab + 0x113e8UL;
        unsigned int cnt = (unsigned int)(*(const volatile unsigned short *)(fb + 0x00UL));
        unsigned int dx = *(const volatile unsigned int *)(fb + 0x08UL);
        unsigned int dy = *(const volatile unsigned int *)(fb + 0x0cUL);
        if (cnt > 0U && cnt <= 16U && dx > 0U && dy > 0U) {
            for (unsigned int i = 0; i < cnt; i++) {
                const volatile unsigned int *e = (const volatile unsigned int *)(fb + 0x10UL + i * 0x18UL);
                unsigned int type = e[0];
                unsigned int x = e[2];
                unsigned int y = e[3];
                unsigned int w = e[4];
                unsigned int h = e[5];
                if (x > dx || y > dy) continue;
                int prio = (type == 2U) ? 2 : ((type == 1U) ? 1 : 0);
                unsigned long long area = (unsigned long long)w * (unsigned long long)h;
                if (!found || prio > best_prio || (prio == best_prio && area > best_area)) {
                    found = 1;
                    best_prio = prio;
                    best_area = area;
                    best_x = x;
                    best_y = y;
                    best_dx = dx;
                    best_dy = dy;
                    best_src = (type == 2U) ? 2U : 1U;
                }
            }
        }
    }
    if (!found) return;

    int qx = (int)(((unsigned long long)best_x * 65536ULL) / (unsigned long long)best_dx);
    int qy = (int)(((unsigned long long)best_y * 65536ULL) / (unsigned long long)best_dy);
    if (qx < 0) qx = 0; else if (qx > 65536) qx = 65536;
    if (qy < 0) qy = 0; else if (qy > 65536) qy = 65536;
    *has_target = 1;
    g_last_tgt_src = best_src;
#ifndef AUTO_ORIENT
#define AUTO_ORIENT 1
#endif
#if AUTO_ORIENT
    {
        int roll_deg = *(const volatile int *)(g_ab + 0x115dcUL);
        int new_orient = track_orient_update(g_cur_orient, roll_deg);
        if (new_orient != g_cur_orient || !g_orient_logged) {
            g_cur_orient = new_orient;
            g_orient_logged = 1;
            char ol[96]; long ok = 0;
            append(ol, &ok, "  [orient] roll=", 96); append_sl(ol, &ok, roll_deg, 96);
            append(ol, &ok, " mode=", 96);
            append(ol, &ok, new_orient == TRACK_ORIENT_LANDSCAPE ? "LAND" :
                            (new_orient == TRACK_ORIENT_PORTRAIT_RIGHT ? "PORT_R" :
                            (new_orient == TRACK_ORIENT_PORTRAIT_LEFT ? "PORT_L" : "INV")), 96);
            log_line(ol);
        }
        track_map_sensor_to_gimbal(g_cur_orient, qx, qy, tx_q16, ty_q16);
    }
#else
#ifndef PORTRAIT_RIGHT_UP
#define PORTRAIT_RIGHT_UP 1
#endif
#if PORTRAIT_RIGHT_UP
    /* Camera mounted vertically (right side up):
     * sensor Y drives gimbal yaw (yaw > 0 decreases Y -> invert_yaw = 0)
     * sensor X drives gimbal pitch (pitch > 0 decreases X -> invert_pitch = 0) */
    *tx_q16 = qy;
    *ty_q16 = qx;
#else
    *tx_q16 = qx;
    *ty_q16 = 65536 - qy;
#endif
#endif
#else
    *has_target = 0;
    *tx_q16 = TRACK_Q16_CENTER;
    *ty_q16 = TRACK_Q16_CENTER;
#endif
}
#endif

static unsigned int rd32u(const unsigned char *p) {
    return (unsigned int)p[0] | ((unsigned int)p[1] << 8)
         | ((unsigned int)p[2] << 16) | ((unsigned int)p[3] << 24);
}
static unsigned long rd64u(const unsigned char *p) {
    return (unsigned long)rd32u(p) | ((unsigned long)rd32u(p + 4) << 32);
}
static int str_eq(const char *a, const char *b) {
    while (*a && *b && *a == *b) { a++; b++; }
    return *a == 0 && *b == 0;
}
static void dump_va_code(long fd, unsigned long *pt_va, unsigned long *pt_end, unsigned long *pt_off, int npt,
                         const char *label, unsigned long va, long len) {
    long foff = -1;
    for (int p = 0; p < npt; p++) {
        if (va >= pt_va[p] && va < pt_end[p]) { foff = (long)(pt_off[p] + (va - pt_va[p])); break; }
    }
    if (foff < 0) {
        char ln[128]; long k = 0;
        append(ln, &k, label, 128); append(ln, &k, ": va not in PT_LOAD", 128);
        log_line(ln);
        return;
    }
    unsigned char code[512];
    if (len > (long)sizeof(code)) len = (long)sizeof(code);
    long cr = sc(NR_pread64, fd, (long)code, len, foff);
    for (long off_c = 0; off_c < cr; off_c += 32) {
        char pfx[96]; long pk = 0;
        append(pfx, &pk, "CODE ", 96); append(pfx, &pk, label, 96);
        append(pfx, &pk, "+0x", 96); append_hex(pfx, &pk, (unsigned long)off_c, 2, 96);
        append(pfx, &pk, ": ", 96);
        long chunk = (cr - off_c >= 32) ? 32 : (cr - off_c);
        log_bytes(pfx, code + off_c, chunk);
    }
}
static void scan_mem_for_mac(long pid, const char *tag, unsigned long base_va, unsigned long scan_len,
                             const unsigned char mac[6], int max_hits) {
    unsigned char blk[256];
    int hits = 0;
    for (unsigned long off = 0; off < scan_len && hits < max_hits; off += 240) {
        if (mem_read(pid, base_va + off, blk, 256) < 0) break;
        for (int j = 0; j <= 240 && hits < max_hits; j++) {
            if (blk[j] == mac[0] && blk[j+1] == mac[1] && blk[j+2] == mac[2] &&
                blk[j+3] == mac[3] && blk[j+4] == mac[4] && blk[j+5] == mac[5]) {
                unsigned long mva = base_va + off + (unsigned long)j;
                unsigned long rva = (mva >= base_va + 24) ? (mva - 24) : base_va;
                unsigned char ctx[64];
                if (mem_read(pid, rva, ctx, 64) == 0) {
                    char pfx[48]; long pk = 0;
                    append(pfx, &pk, tag, 48); append(pfx, &pk, "+0x", 48);
                    append_hex(pfx, &pk, rva - base_va, 4, 48);
                    append(pfx, &pk, ": ", 48);
                    log_bytes(pfx, ctx, 32);
                    pk = 0;
                    append(pfx, &pk, tag, 48); append(pfx, &pk, "+0x", 48);
                    append_hex(pfx, &pk, (rva - base_va) + 32, 4, 48);
                    append(pfx, &pk, ": ", 48);
                    log_bytes(pfx, ctx + 32, 32);
                }
                hits++;
                j += 16;
            }
        }
    }
}
static void dump_nonzero_range(long pid, const char *tag, unsigned long base_va, unsigned long start_off,
                               unsigned long len, int max_lines) {
    int lines = 0;
    unsigned char buf[256];
    for (unsigned long off = start_off; off < start_off + len && lines < max_lines; off += 256) {
        long want = (long)((start_off + len - off < 256) ? (start_off + len - off) : 256);
        if (mem_read(pid, base_va + off, buf, (size_t)want) < 0) break;
        for (long sub = 0; sub + 32 <= want && lines < max_lines; sub += 32) {
            int nz = 0;
            for (long j = 0; j < 32; j++) if (buf[sub + j] != 0) { nz = 1; break; }
            if (!nz) continue;
            char pfx[48]; long pk = 0;
            append(pfx, &pk, tag, 48); append(pfx, &pk, "+0x", 48);
            append_hex(pfx, &pk, off + (unsigned long)sub, 4, 48);
            append(pfx, &pk, ": ", 48);
            log_bytes(pfx, buf + sub, 32);
            lines++;
        }
    }
}
typedef struct {
    long fd;
    unsigned long str_off;
    unsigned long str_sz;
    char *buf;
    unsigned long cap;
    unsigned long win_start;
    long win_len;
} ElfStrWin;

static void elf_strwin_init(ElfStrWin *w, long fd, unsigned long str_off, unsigned long str_sz,
                            char *buf, unsigned long cap) {
    w->fd = fd;
    w->str_off = str_off;
    w->str_sz = str_sz;
    w->buf = buf;
    w->cap = cap;
    w->win_start = (unsigned long)-1;
    w->win_len = 0;
}

static const char *elf_sym_name(ElfStrWin *w, unsigned int st_name, unsigned long min_span) {
    if (st_name == 0 || (unsigned long)st_name >= w->str_sz) return 0;
    unsigned long need_end = (unsigned long)st_name + min_span;
    if (need_end > w->str_sz) need_end = w->str_sz;
    if (w->win_start == (unsigned long)-1 || (unsigned long)st_name < w->win_start ||
        need_end > w->win_start + (unsigned long)w->win_len) {
        w->win_start = (unsigned long)st_name;
        unsigned long avail = w->str_sz - w->win_start;
        long to_read = (long)((avail < w->cap - 1) ? avail : (w->cap - 1));
        w->win_len = sc(NR_pread64, w->fd, (long)w->buf, to_read, (long)(w->str_off + w->win_start));
        if (w->win_len <= 0) {
            w->win_start = (unsigned long)-1;
            return 0;
        }
        w->buf[w->win_len] = 0;
    }
    return w->buf + ((unsigned long)st_name - w->win_start);
}

static void dump_gatt_diag(long bsa_pid, unsigned long owner_addr, const unsigned char mac[6]) {
    unsigned long base = owner_addr - BSA_OWNER_VA + BSA_DEFAULT_BASE;
    unsigned long delta = base - BSA_DEFAULT_BASE;
    unsigned long va_bta_gattc_cb = 0;
    unsigned long va_search = 0;
    unsigned long va_write = 0;
    unsigned long va_cl_task = 0;
    unsigned long va_start_disc = 0;

    char exe[64]; long ek = 0;
    append(exe, &ek, "/proc/", 64); append_ul(exe, &ek, (unsigned long)bsa_pid, 64); append(exe, &ek, "/exe", 64);
    long fd = sc(NR_openat, AT_FDCWD, (long)exe, O_RDONLY, 0);
    if (fd >= 0) {
        unsigned char eh[64];
        if (sc(NR_pread64, fd, (long)eh, 64, 0) == 64 && eh[0] == 0x7f && eh[1] == 'E') {
            unsigned long phoff = rd64u(eh + 32);
            unsigned int phentsz = (unsigned int)eh[54] | ((unsigned int)eh[55] << 8);
            unsigned int phnum   = (unsigned int)eh[56] | ((unsigned int)eh[57] << 8);
            unsigned long pt_va[16], pt_end[16], pt_off[16];
            int npt = 0;
            for (unsigned int i = 0; i < phnum && i < 16; i++) {
                unsigned char ph[56];
                if (sc(NR_pread64, fd, (long)ph, 56, (long)(phoff + i * phentsz)) != 56) break;
                if (rd32u(ph) == 1) {
                    pt_off[npt] = rd64u(ph + 8);
                    pt_va[npt]  = rd64u(ph + 16);
                    pt_end[npt] = pt_va[npt] + rd64u(ph + 32);
                    npt++;
                }
            }
            unsigned long shoff = rd64u(eh + 40);
            unsigned int shentsz = (unsigned int)eh[58] | ((unsigned int)eh[59] << 8);
            unsigned int shnum   = (unsigned int)eh[60] | ((unsigned int)eh[61] << 8);
            unsigned long sym_off = 0, sym_sz = 0, str_off = 0, str_sz = 0;
            for (unsigned int i = 0; i < shnum && i < 64; i++) {
                unsigned char sh[64];
                if (sc(NR_pread64, fd, (long)sh, 64, (long)(shoff + i * shentsz)) != 64) break;
                unsigned int sht = rd32u(sh + 4);
                if (sht == 2 /* SHT_SYMTAB */) {
                    sym_off = rd64u(sh + 24);
                    sym_sz  = rd64u(sh + 32);
                    unsigned int link = rd32u(sh + 40);
                    unsigned char strsh[64];
                    if (link < shnum && sc(NR_pread64, fd, (long)strsh, 64, (long)(shoff + link * shentsz)) == 64) {
                        str_off = rd64u(strsh + 24);
                        str_sz  = rd64u(strsh + 32);
                    }
                    break;
                }
            }
            if (sym_off == 0) {
                log_line("diag: bsa_server SHT_SYMTAB absent (stripped)");
            } else {
                static char strwin[16384];
                ElfStrWin sw;
                elf_strwin_init(&sw, fd, str_off, str_sz, strwin, sizeof(strwin));
                unsigned char syms[64 * 24];
                int sym_logs = 0;
                for (unsigned long so = 0; so + 24 <= sym_sz; so += sizeof(syms)) {
                    long want = (long)((sym_sz - so < sizeof(syms)) ? (sym_sz - so) : sizeof(syms));
                    long got = sc(NR_pread64, fd, (long)syms, want, (long)(sym_off + so));
                    if (got < 24) break;
                    for (long p = 0; p + 24 <= got; p += 24) {
                        unsigned int st_name = rd32u(syms + p);
                        unsigned long st_val = rd64u(syms + p + 8);
                        unsigned long st_size = rd64u(syms + p + 16);
                        if (st_val == 0) continue;
                        const char *nm = elf_sym_name(&sw, st_name, 64);
                        if (!nm) continue;
                        int match = contains(nm, "bsa_sv_ble_cl") ||
                                    str_eq(nm, "bta_gattc_cb") || str_eq(nm, "gatt_cb") ||
                                    str_eq(nm, "l2cb") || str_eq(nm, "btu_cb") ||
                                    str_eq(nm, "bta_gattc_start_discover") || str_eq(nm, "bta_gattc_disc_cmpl") ||
                                    contains(nm, "bta_gattc_ci_") || contains(nm, "bta_gattc_co_") ||
                                    str_eq(nm, "bta_gattc_search") || str_eq(nm, "GATT_Discover") ||
                                    str_eq(nm, "attp_send_cl_msg") || str_eq(nm, "gatt_act_discovery");
                        if (match && sym_logs < 40) {
                            sym_logs++;
                            char ln[128]; long lk = 0;
                            append(ln, &lk, "SYM ", 128); append(ln, &lk, nm, 128);
                            append(ln, &lk, "=0x", 128); append_hex(ln, &lk, st_val, 1, 128);
                            append(ln, &lk, " sz=", 128); append_ul(ln, &lk, st_size, 128);
                            log_line(ln);
                            if (str_eq(nm, "bta_gattc_cb")) va_bta_gattc_cb = st_val;
                            if (contains(nm, "bsa_sv_ble_cl_search")) va_search = st_val;
                            if (contains(nm, "bsa_sv_ble_cl_write")) va_write = st_val;
                            if (contains(nm, "bsa_sv_ble_cl_task")) va_cl_task = st_val;
                            if (str_eq(nm, "bta_gattc_start_discover")) va_start_disc = st_val;
                        }
                    }
                }
            }
            if (va_search) dump_va_code(fd, pt_va, pt_end, pt_off, npt, "bsa_sv_ble_cl_search", va_search, 160);
            if (va_write)  dump_va_code(fd, pt_va, pt_end, pt_off, npt, "bsa_sv_ble_cl_write", va_write, 160);
            if (!va_start_disc) va_start_disc = 0x4ad8b4UL;
            dump_va_code(fd, pt_va, pt_end, pt_off, npt, "bta_gattc_start_discover+0xa0", va_start_disc + 0xa0, 192);
            if (va_cl_task == 0) va_cl_task = 0x4e88c0UL;
            dump_va_code(fd, pt_va, pt_end, pt_off, npt, "bsa_sv_ble_cl_task+0x00", va_cl_task, 256);
            dump_va_code(fd, pt_va, pt_end, pt_off, npt, "bsa_sv_ble_cl_task+0x200", va_cl_task + 0x200, 384);
        }
        sc(NR_close, fd, 0, 0, 0);
    }

    unsigned char gp[8] = {0};
    if (mem_read(bsa_pid, delta + 0x53e9b8UL, gp, 8) == 0) {
        unsigned long gcb = rd64u(gp);
        char gln[64]; long gk = 0;
        append(gln, &gk, "diag gatt_cb=0x", 64); append_hex(gln, &gk, gcb, 1, 64);
        log_line(gln);
        if (gcb >= 0x10000UL) {
            dump_nonzero_range(bsa_pid, "gatt_tcb", gcb, 0, 0x180, 12);
            dump_nonzero_range(bsa_pid, "gatt_tail", gcb, 0x5800, 0x400, 12);
        }
    }
    if (!va_bta_gattc_cb) va_bta_gattc_cb = 0x681a18UL;
    dump_nonzero_range(bsa_pid, "bta_gattc_cb", delta + va_bta_gattc_cb, 0, 0x1000, 16);
    scan_mem_for_mac(bsa_pid, "bta_gattc_cb", delta + va_bta_gattc_cb, 0x5ba0UL, mac, 4);
    dump_nonzero_range(bsa_pid, "l2cb_lcb", delta + 0x65b028UL, 0x60, 0x180, 12);
}

#if STAGE == 0
static int starts_with(const char *s, const char *pre) {
    while (*pre) { if (*s != *pre) return 0; s++; pre++; }
    return 1;
}
static void dump_bt_unix(void) {
    static char nb[16384];
    long n = read_file("/proc/net/unix", nb, sizeof nb);
    if (n <= 0) { log_line("unix: unreadable"); return; }
    long s = 0;
    for (long i = 0; i <= n; i++) {
        if (nb[i] == '\n' || nb[i] == 0) {
            nb[i] = 0;
            if (contains(nb + s, "bt") || contains(nb + s, "tmp_bt") ||
                contains(nb + s, "bsa") || contains(nb + s, "uipc")) {
                char ln[256]; long k = 0;
                append(ln, &k, "UNIX ", 256); append(ln, &k, nb + s, 256);
                log_line(ln);
            }
            s = i + 1;
        }
    }
}
static void dump_tmp_bt(void) {
    static char db[4096];
    long dfd = sc(NR_openat, AT_FDCWD, (long)"/tmp_bt", O_DIRECTORY, 0);
    if (dfd < 0) { log_line("tmp_bt: cannot open"); return; }
    for (;;) {
        long n = sc(NR_getdents64, dfd, (long)db, sizeof db, 0);
        if (n <= 0) break;
        long off = 0;
        while (off < n) {
            unsigned short reclen = *(unsigned short *)(db + off + 16);
            char *name = db + off + 19;
            if (name[0] != '.') {
                char ln[128]; long k = 0;
                append(ln, &k, "TMP_BT ", 128); append(ln, &k, name, 128);
                log_line(ln);
            }
            off += reclen;
        }
    }
    sc(NR_close, dfd, 0, 0, 0);
}

static void dump_elf_syms_and_code(const char *path, int is_libbsa) {
    long fd = sc(NR_openat, AT_FDCWD, (long)path, O_RDONLY, 0);
    if (fd < 0) {
        char ln[128]; long k = 0;
        append(ln, &k, "open failed: ", 128); append(ln, &k, path, 128);
        log_line(ln);
        return;
    }
    unsigned char eh[64];
    if (sc(NR_pread64, fd, (long)eh, 64, 0) != 64 || eh[0] != 0x7f || eh[1] != 'E') {
        log_line("elf: bad hdr"); sc(NR_close, fd, 0, 0, 0); return;
    }
    unsigned long phoff = rd64u(eh + 32);
    unsigned int phentsz = (unsigned int)eh[54] | ((unsigned int)eh[55] << 8);
    unsigned int phnum   = (unsigned int)eh[56] | ((unsigned int)eh[57] << 8);

    unsigned long pt_va[16], pt_end[16], pt_off[16];
    int npt = 0;
    for (unsigned int i = 0; i < phnum && i < 16; i++) {
        unsigned char ph[56];
        if (sc(NR_pread64, fd, (long)ph, 56, (long)(phoff + i * phentsz)) != 56) break;
        if (rd32u(ph) == 1 /* PT_LOAD */) {
            pt_off[npt] = rd64u(ph + 8);
            pt_va[npt]  = rd64u(ph + 16);
            pt_end[npt] = pt_va[npt] + rd64u(ph + 32);
            npt++;
        }
    }

    unsigned long shoff = rd64u(eh + 40);
    unsigned int shentsz = (unsigned int)eh[58] | ((unsigned int)eh[59] << 8);
    unsigned int shnum   = (unsigned int)eh[60] | ((unsigned int)eh[61] << 8);

    unsigned long lib_vas[16];
    unsigned long lib_szs[16];
    char lib_names[16][40];
    int n_lib = 0;

    unsigned long va_cache_load_exec = 0x4e8000UL;
    unsigned long va_cl_cback        = 0x4e839cUL;
    unsigned long va_cl_evt_code     = 0x4e78f8UL;
    unsigned long va_cl_task         = 0x4e88c0UL;
    unsigned long va_init_cache      = 0x4ad7f0UL;
    unsigned long va_co_open         = 0x4ba8d4UL;
    unsigned long va_co_load         = 0x4ba980UL;
    unsigned long va_ci_open         = 0x4ae568UL;
    unsigned long va_ci_load         = 0x4ae664UL;
    unsigned long va_ci_cache_load   = 0x4b3390UL;

    for (unsigned int i = 0; i < shnum && i < 64; i++) {
        unsigned char sh[64];
        if (sc(NR_pread64, fd, (long)sh, 64, (long)(shoff + i * shentsz)) != 64) break;
        unsigned int sht = rd32u(sh + 4);
        if (sht != 2 && sht != 11) continue; /* SHT_SYMTAB or SHT_DYNSYM */
        if (!is_libbsa && sht != 2) continue;
        unsigned long sym_off = rd64u(sh + 24);
        unsigned long sym_sz  = rd64u(sh + 32);
        unsigned int link     = rd32u(sh + 40);
        unsigned char strsh[64];
        if (link >= shnum || sc(NR_pread64, fd, (long)strsh, 64, (long)(shoff + link * shentsz)) != 64) continue;
        unsigned long str_off = rd64u(strsh + 24);
        unsigned long str_sz  = rd64u(strsh + 32);

        static char strwin[16384];
        ElfStrWin sw;
        elf_strwin_init(&sw, fd, str_off, str_sz, strwin, sizeof(strwin));
        unsigned char syms[64 * 24];
        int sym_logs = 0;
        for (unsigned long so = 0; so + 24 <= sym_sz; so += sizeof(syms)) {
            long want = (long)((sym_sz - so < sizeof(syms)) ? (sym_sz - so) : sizeof(syms));
            long got = sc(NR_pread64, fd, (long)syms, want, (long)(sym_off + so));
            if (got < 24) break;
            for (long p = 0; p + 24 <= got; p += 24) {
                unsigned int st_name = rd32u(syms + p);
                unsigned long st_val = rd64u(syms + p + 8);
                unsigned long st_size = rd64u(syms + p + 16);
                if (st_val == 0) continue;
                const char *nm = elf_sym_name(&sw, st_name, 80);
                if (!nm) continue;
                if (is_libbsa) {
                    int m = starts_with(nm, "BSA_Ble") || str_eq(nm, "bsa_send_receive_message");
                    if (m && sym_logs < 64) {
                        sym_logs++;
                        char ln[128]; long lk = 0;
                        append(ln, &lk, "LIBSYM ", 128); append(ln, &lk, nm, 128);
                        append(ln, &lk, "=0x", 128); append_hex(ln, &lk, st_val, 1, 128);
                        append(ln, &lk, " sz=", 128); append_ul(ln, &lk, st_size, 128);
                        log_line(ln);
                        int want_dump = str_eq(nm, "bsa_send_receive_message") ||
                                        (starts_with(nm, "BSA_BleCl") &&
                                         (contains(nm, "Cache") || contains(nm, "Search") ||
                                          contains(nm, "Write") || contains(nm, "Read") ||
                                          contains(nm, "Notif") || contains(nm, "Open") ||
                                          contains(nm, "Close") || contains(nm, "Exec")));
                        if (want_dump && n_lib < 16) {
                            int dup = 0;
                            for (int d = 0; d < n_lib; d++) if (lib_vas[d] == st_val) { dup = 1; break; }
                            if (!dup) {
                                lib_vas[n_lib] = st_val;
                                lib_szs[n_lib] = (st_size >= 16 && st_size <= 256) ? st_size : 160;
                                long j = 0;
                                while (nm[j] && j < 39) { lib_names[n_lib][j] = nm[j]; j++; }
                                lib_names[n_lib][j] = 0;
                                n_lib++;
                            }
                        }
                    }
                } else {
                    int m = contains(nm, "bsa_sv_ble_cl") ||
                            str_eq(nm, "bta_gattc_init_cache") ||
                            contains(nm, "bta_gattc_ci_") ||
                            contains(nm, "bta_gattc_co_cache");
                    if (m && sym_logs < 64) {
                        sym_logs++;
                        char ln[128]; long lk = 0;
                        append(ln, &lk, "BSASYM ", 128); append(ln, &lk, nm, 128);
                        append(ln, &lk, "=0x", 128); append_hex(ln, &lk, st_val, 1, 128);
                        append(ln, &lk, " sz=", 128); append_ul(ln, &lk, st_size, 128);
                        log_line(ln);
                    }
                    if (str_eq(nm, "bsa_sv_ble_cl_cache_load_exec_cback")) va_cache_load_exec = st_val;
                    if (str_eq(nm, "bsa_sv_ble_cl_cback")) va_cl_cback = st_val;
                    if (str_eq(nm, "bsa_sv_ble_cl_evt_code")) va_cl_evt_code = st_val;
                    if (str_eq(nm, "bsa_sv_ble_cl_task")) va_cl_task = st_val;
                    if (str_eq(nm, "bta_gattc_init_cache")) va_init_cache = st_val;
                    if (str_eq(nm, "bta_gattc_co_cache_open")) va_co_open = st_val;
                    if (str_eq(nm, "bta_gattc_co_cache_load")) va_co_load = st_val;
                    if (str_eq(nm, "bta_gattc_ci_open")) va_ci_open = st_val;
                    if (str_eq(nm, "bta_gattc_ci_load")) va_ci_load = st_val;
                    if (str_eq(nm, "bta_gattc_ci_cache_load")) va_ci_cache_load = st_val;
                }
            }
        }
    }

    if (is_libbsa) {
        for (int i = 0; i < n_lib; i++) {
            dump_va_code(fd, pt_va, pt_end, pt_off, npt, lib_names[i], lib_vas[i], (long)lib_szs[i]);
        }
    } else {
        dump_va_code(fd, pt_va, pt_end, pt_off, npt, "bsa_sv_ble_cl_cache_load_exec_cback", va_cache_load_exec, 384);
        dump_va_code(fd, pt_va, pt_end, pt_off, npt, "bsa_sv_ble_cl_cback", va_cl_cback, 320);
        dump_va_code(fd, pt_va, pt_end, pt_off, npt, "bsa_sv_ble_cl_evt_code", va_cl_evt_code, 288);
        dump_va_code(fd, pt_va, pt_end, pt_off, npt, "bsa_sv_ble_cl_task+0x300", va_cl_task + 0x300, 512);
        dump_va_code(fd, pt_va, pt_end, pt_off, npt, "bta_gattc_init_cache", va_init_cache, 224);
        dump_va_code(fd, pt_va, pt_end, pt_off, npt, "bta_gattc_co_cache_open", va_co_open, 192);
        dump_va_code(fd, pt_va, pt_end, pt_off, npt, "bta_gattc_co_cache_load", va_co_load, 224);
        dump_va_code(fd, pt_va, pt_end, pt_off, npt, "bta_gattc_ci_open", va_ci_open, 256);
        dump_va_code(fd, pt_va, pt_end, pt_off, npt, "bta_gattc_ci_load", va_ci_load, 256);
        dump_va_code(fd, pt_va, pt_end, pt_off, npt, "bta_gattc_ci_cache_load", va_ci_cache_load, 192);

        /* Scan PT_LOAD file regions for pointer va_cache_load_exec to locate bsa_sv_ble_cl handler table */
        static unsigned char fblk[4096];
        int tbl_found = 0;
        for (int p = 0; p < npt && !tbl_found; p++) {
            unsigned long seg_len = pt_end[p] - pt_va[p];
            for (unsigned long off = 0; off + 8 <= seg_len && !tbl_found; off += 4000) {
                long want = (long)((seg_len - off < 4096) ? (seg_len - off) : 4096);
                long got = sc(NR_pread64, fd, (long)fblk, want, (long)(pt_off[p] + off));
                if (got < 8) break;
                for (long q = 0; q + 8 <= got; q += 8) {
                    if (rd64u(fblk + q) == va_cache_load_exec) {
                        unsigned long hit_va = pt_va[p] + off + (unsigned long)q;
                        unsigned long start_va = (hit_va >= pt_va[p] + 128) ? (hit_va - 128) : pt_va[p];
                        dump_va_code(fd, pt_va, pt_end, pt_off, npt, "bsa_cl_tbl", start_va, 256);
                        tbl_found = 1;
                        break;
                    }
                }
            }
        }
    }
    sc(NR_close, fd, 0, 0, 0);
}
#endif

#if STAGE >= 3
#define NR_exit   93
#define NR_clone  220
#define NR_wait4  260
#define SIGCHLD   17

__attribute__((noinline))
static long raw_fork(void) {
    register long x0 __asm__("x0") = SIGCHLD;
    register long x1 __asm__("x1") = 0;
    register long x2 __asm__("x2") = 0;
    register long x3 __asm__("x3") = 0;
    register long x4 __asm__("x4") = 0;
    register long x8 __asm__("x8") = NR_clone;
    __asm__ volatile(
        "svc 0\n"
        : "+r"(x0)
        : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4)
        : "cc", "memory"
    );
    return x0;
}

__attribute__((noinline))
static long spawn_worker(void (*fn)(void)) {
    long p1 = raw_fork();
    if (p1 < 0) return p1;
    if (p1 == 0) {
        long p2 = raw_fork();
        if (p2 == 0) {
            for (long fd = 3; fd < 256; fd++) {
                sc(NR_close, fd, 0, 0, 0);
            }
            fn();
        }
        sc(NR_exit, 0, 0, 0, 0);
        for (;;) {}
    }
    int st = 0;
    sc(NR_wait4, p1, (long)&st, 0, 0);
    return 0;
}
#endif

#if STAGE == 0 && defined(INSPECT_AF)
static char to_lower_c(char c) {
    return (c >= 'A' && c <= 'Z') ? (char)(c + ('a' - 'A')) : c;
}
static int contains_ci(const char *hay, const char *needle) {
    for (; *hay; hay++) {
        const char *h = hay, *n = needle;
        while (*n && to_lower_c(*h) == to_lower_c(*n)) { h++; n++; }
        if (!*n) return 1;
    }
    return 0;
}
static int is_af_symbol2(const char *nm) {
    if (contains_ci(nm, "interface") || contains_ci(nm, "surface") ||
        contains_ci(nm, "stacktrace") || contains_ci(nm, "backtrace") ||
        contains_ci(nm, "DeleteStill") || contains_ci(nm, "DeleteMovie")) {
        return 0;
    }
    return contains_ci(nm, "track") || contains_ci(nm, "touch") ||
           contains_ci(nm, "subj") || contains_ci(nm, "reticle") ||
           contains_ci(nm, "af_") || contains_ci(nm, "afarea") ||
           contains_ci(nm, "afbox") || contains_ci(nm, "focus") ||
           contains_ci(nm, "focuss") || contains_ci(nm, "liveview") ||
           contains_ci(nm, "frame") || contains_ci(nm, "face") ||
           contains_ci(nm, "eye") || contains_ci(nm, "detect") ||
           contains_ci(nm, "recogn") || contains_ci(nm, "indication") ||
           contains_ci(nm, "appboard") || contains_ci(nm, "coord") ||
           contains_ci(nm, "rect") || contains_ci(nm, "roi") ||
           contains_ci(nm, "evf") || contains_ci(nm, "osd") ||
           contains_ci(nm, "box") || contains_ci(nm, "target");
}
static const char *base_name(const char *path) {
    const char *b = path;
    for (const char *p = path; *p; p++) if (*p == '/') b = p + 1;
    return b;
}
static void scan_target_so_syms(const char *elf_path, int include_undef, int dump_all_cap, int match_cap) {
    const char *tag = base_name(elf_path);
    long fd = sc(NR_openat, AT_FDCWD, (long)elf_path, O_RDONLY, 0);
    if (fd < 0) return;
    unsigned char eh[64];
    if (sc(NR_pread64, fd, (long)eh, 64, 0) == 64 && eh[0] == 0x7f && eh[1] == 'E') {
        unsigned long shoff = rd64u(eh + 40);
        unsigned int shentsz = (unsigned int)eh[58] | ((unsigned int)eh[59] << 8);
        unsigned int shnum   = (unsigned int)eh[60] | ((unsigned int)eh[61] << 8);
        int sym_logs = 0;
        int has_symtab = 0, has_dynsym = 0;
        unsigned long symtab_cnt = 0, dynsym_cnt = 0;
        for (unsigned int i = 0; i < shnum && i < 256; i++) {
            unsigned char sh[64];
            if (sc(NR_pread64, fd, (long)sh, 64, (long)(shoff + i * shentsz)) != 64) break;
            unsigned int sht = rd32u(sh + 4);
            if (sht != 2 && sht != 11) continue;
            unsigned long sym_off = rd64u(sh + 24);
            unsigned long sym_sz  = rd64u(sh + 32);
            if (sht == 2) { has_symtab = 1; symtab_cnt = sym_sz / 24UL; }
            else          { has_dynsym = 1; dynsym_cnt = sym_sz / 24UL; }
            unsigned int link = rd32u(sh + 40);
            unsigned char strsh[64];
            if (link >= shnum || sc(NR_pread64, fd, (long)strsh, 64, (long)(shoff + link * shentsz)) != 64) continue;
            unsigned long str_off = rd64u(strsh + 24);
            unsigned long str_sz  = rd64u(strsh + 32);
            static char strwin[65536];
            ElfStrWin sw;
            elf_strwin_init(&sw, fd, str_off, str_sz, strwin, sizeof(strwin));
            unsigned char syms[64 * 24];
            for (unsigned long so = 0; so + 24 <= sym_sz && sym_logs < match_cap; so += sizeof(syms)) {
                long want = (long)((sym_sz - so < sizeof(syms)) ? (sym_sz - so) : sizeof(syms));
                long got = sc(NR_pread64, fd, (long)syms, want, (long)(sym_off + so));
                if (got < 24) break;
                for (long p = 0; p + 24 <= got && sym_logs < match_cap; p += 24) {
                    unsigned int st_name = rd32u(syms + p);
                    unsigned short st_shndx = (unsigned short)((unsigned)syms[p + 6] | ((unsigned)syms[p + 7] << 8));
                    unsigned long st_val = rd64u(syms + p + 8);
                    unsigned long st_size = rd64u(syms + p + 16);
                    int is_undef = (st_shndx == 0 && st_val == 0);
                    if (is_undef && !include_undef) continue;
                    const char *nm = elf_sym_name(&sw, st_name, 256);
                    if (!nm) continue;
                    int want_sym = (sym_logs < dump_all_cap) || is_af_symbol2(nm);
                    if (want_sym) {
                        char ln[256]; long lk = 0;
                        append(ln, &lk, tag, 256);
                        append(ln, &lk, is_undef ? " UND " : (sht == 2 ? " SYM " : " DYN "), 256);
                        append(ln, &lk, nm, 256);
                        append(ln, &lk, "=0x", 256); append_hex(ln, &lk, st_val, 1, 256);
                        append(ln, &lk, " sz=", 256); append_ul(ln, &lk, st_size, 256);
                        log_line(ln);
                        sym_logs++;
                    }
                }
            }
        }
        {
            char ln[160]; long lk = 0;
            append(ln, &lk, "ELF ", 160); append(ln, &lk, tag, 160);
            append(ln, &lk, " sym=", 160); append_sl(ln, &lk, has_symtab, 160);
            append(ln, &lk, "(", 160); append_ul(ln, &lk, symtab_cnt, 160); append(ln, &lk, ")", 160);
            append(ln, &lk, " dyn=", 160); append_sl(ln, &lk, has_dynsym, 160);
            append(ln, &lk, "(", 160); append_ul(ln, &lk, dynsym_cnt, 160); append(ln, &lk, ")", 160);
            append(ln, &lk, " hits=", 160); append_sl(ln, &lk, sym_logs, 160);
            log_line(ln);
        }
    }
    sc(NR_close, fd, 0, 0, 0);
}
static void inspect_self_af(void) {
    scan_target_so_syms("/usr/lib/libInfraAppRemoteBoard.so", 0, 60, 80);
    scan_target_so_syms("/usr/lib/libInfraPtpExtCmd.so", 0, 60, 80);
    scan_target_so_syms("/usr/lib/libInfraPtpControl.so", 0, 40, 60);
    scan_target_so_syms("/usr/lib/libptp.so", 0, 0, 60);
    scan_target_so_syms("/usr/lib/libExternalCommand.so", 0, 40, 60);
    scan_target_so_syms("/usr/lib/libInfraRemote.so", 0, 0, 120);
    scan_target_so_syms("/usr/lib/libInfraAvbbc.so", 0, 0, 100);
    scan_target_so_syms("/usr/lib/libInfraInterchipDatatrans.so", 0, 40, 60);
    scan_target_so_syms("/usr/lib/libMWF.so", 0, 0, 60);
    scan_target_so_syms("/usr/lib/libObj.so", 0, 0, 60);
    scan_target_so_syms("/usr/lib/appFw.so", 1, 0, 80);
}
#endif

#if STAGE == 0 && defined(INSPECT_CLEANUP)
static void inspect_bsa_cleanup(void) {
    long pid = find_bsa_pid();
    {
        char ln[64]; long k = 0;
        append(ln, &k, "bsa_pid=", 64); append_sl(ln, &k, pid, 64);
        log_line(ln);
    }
    if (pid <= 0) return;

    unsigned long oa = 0;
    if (verify_bsa_target_addr(pid, &oa) == 0) {
        log_owner_state("live owner", pid, oa);
        unsigned char cb[160];
        for (int i = 0; i < 160; i++) cb[i] = 0;
        if (mem_read(pid, oa - 0x20UL, cb, sizeof(cb)) == 0) {
            for (long off = 0; off < (long)sizeof(cb); off += 32) {
                char pfx[48]; long pk = 0;
                append(pfx, &pk, "cb+0x", 48);
                append_hex(pfx, &pk, (oa - 0x20UL) + (unsigned long)off, 6, 48);
                append(pfx, &pk, ": ", 48);
                log_bytes(pfx, cb + off, 32);
            }
        }
    }

    /* 1) libbsa.so: list BleClient / Notif / Dereg / Disable functions + dump NotifDereg */
    {
        long lfd = sc(NR_openat, AT_FDCWD, (long)"/usr/lib/libbsa.so", O_RDONLY, 0);
        if (lfd >= 0) {
            unsigned char eh[64];
            if (sc(NR_pread64, lfd, (long)eh, 64, 0) == 64 && eh[0] == 0x7f && eh[1] == 'E') {
                unsigned long phoff = rd64u(eh + 32);
                unsigned int phentsz = (unsigned int)eh[54] | ((unsigned int)eh[55] << 8);
                unsigned int phnum   = (unsigned int)eh[56] | ((unsigned int)eh[57] << 8);
                unsigned long pt_va[16], pt_end[16], pt_off[16];
                int npt = 0;
                for (unsigned int i = 0; i < phnum && i < 16; i++) {
                    unsigned char ph[56];
                    if (sc(NR_pread64, lfd, (long)ph, 56, (long)(phoff + i * phentsz)) != 56) break;
                    if (rd32u(ph) == 1) {
                        pt_off[npt] = rd64u(ph + 8);
                        pt_va[npt]  = rd64u(ph + 16);
                        pt_end[npt] = pt_va[npt] + rd64u(ph + 32);
                        npt++;
                    }
                }
                unsigned long shoff = rd64u(eh + 40);
                unsigned int shentsz = (unsigned int)eh[58] | ((unsigned int)eh[59] << 8);
                unsigned int shnum   = (unsigned int)eh[60] | ((unsigned int)eh[61] << 8);
                unsigned long dump_vas[8];
                char dump_nms[8][40];
                int ndump = 0;
                for (unsigned int i = 0; i < shnum && i < 64; i++) {
                    unsigned char sh[64];
                    if (sc(NR_pread64, lfd, (long)sh, 64, (long)(shoff + i * shentsz)) != 64) break;
                    unsigned int sht = rd32u(sh + 4);
                    if (sht != 11) continue; /* DYNSYM */
                    unsigned long sym_off = rd64u(sh + 24), sym_sz = rd64u(sh + 32);
                    unsigned int link = rd32u(sh + 40);
                    unsigned char strsh[64];
                    if (link >= shnum || sc(NR_pread64, lfd, (long)strsh, 64, (long)(shoff + link * shentsz)) != 64) continue;
                    unsigned long str_off = rd64u(strsh + 24), str_sz = rd64u(strsh + 32);
                    char sw[2048];
                    unsigned long ws = (unsigned long)-1; long wl = 0;
                    unsigned char syms[64 * 24];
                    for (unsigned long so = 0; so + 24 <= sym_sz; so += sizeof(syms)) {
                        long want = (long)((sym_sz - so < sizeof(syms)) ? (sym_sz - so) : sizeof(syms));
                        long got = sc(NR_pread64, lfd, (long)syms, want, (long)(sym_off + so));
                        if (got < 24) break;
                        for (long p = 0; p + 24 <= got; p += 24) {
                            unsigned int st_name = rd32u(syms + p);
                            unsigned long st_val = rd64u(syms + p + 8);
                            if (st_val == 0 || st_name == 0 || (unsigned long)st_name >= str_sz) continue;
                            if (ws == (unsigned long)-1 || (unsigned long)st_name < ws || (unsigned long)st_name + 80 > ws + (unsigned long)wl) {
                                ws = (unsigned long)st_name;
                                long tr = (long)((str_sz - ws < sizeof(sw) - 1) ? (str_sz - ws) : (sizeof(sw) - 1));
                                wl = sc(NR_pread64, lfd, (long)sw, tr, (long)(str_off + ws));
                                if (wl <= 0) { ws = (unsigned long)-1; continue; }
                                sw[wl] = 0;
                            }
                            const char *nm = sw + ((unsigned long)st_name - ws);
                            if (starts_with(nm, "BSA_Ble") && (contains(nm, "Dereg") || contains(nm, "Disab") || contains(nm, "Notif") || contains(nm, "Close") || contains(nm, "Enable"))) {
                                char ln[128]; long lk = 0;
                                append(ln, &lk, "LIB ", 128); append(ln, &lk, nm, 128);
                                append(ln, &lk, "=0x", 128); append_hex(ln, &lk, st_val, 1, 128);
                                log_line(ln);
                                if (contains(nm, "NotifDereg") && ndump < 8) {
                                    dump_vas[ndump] = st_val;
                                    long j = 0; while (nm[j] && j < 39) { dump_nms[ndump][j] = nm[j]; j++; }
                                    dump_nms[ndump][j] = 0;
                                    ndump++;
                                }
                            }
                        }
                    }
                }
                for (int i = 0; i < ndump; i++) {
                    dump_va_code(lfd, pt_va, pt_end, pt_off, npt, dump_nms[i], dump_vas[i], 160);
                }
            }
            sc(NR_close, lfd, 0, 0, 0);
        }
    }

    /* 2) bsa_server ELF: symbols and code for BLE lifecycle & deregister/close/disconnect */
    char exe[64]; long ek = 0;
    append(exe, &ek, "/proc/", 64); append_ul(exe, &ek, (unsigned long)pid, 64); append(exe, &ek, "/exe", 64);
    long fd = sc(NR_openat, AT_FDCWD, (long)exe, O_RDONLY, 0);
    if (fd < 0) { log_line("err: open bsa exe failed"); return; }
    unsigned char eh[64];
    if (sc(NR_pread64, fd, (long)eh, 64, 0) == 64 && eh[0] == 0x7f && eh[1] == 'E') {
        unsigned long phoff = rd64u(eh + 32);
        unsigned int phentsz = (unsigned int)eh[54] | ((unsigned int)eh[55] << 8);
        unsigned int phnum   = (unsigned int)eh[56] | ((unsigned int)eh[57] << 8);
        unsigned long pt_va[16], pt_end[16], pt_off[16];
        int npt = 0;
        for (unsigned int i = 0; i < phnum && i < 16; i++) {
            unsigned char ph[56];
            if (sc(NR_pread64, fd, (long)ph, 56, (long)(phoff + i * phentsz)) != 56) break;
            if (rd32u(ph) == 1) {
                pt_off[npt] = rd64u(ph + 8);
                pt_va[npt]  = rd64u(ph + 16);
                pt_end[npt] = pt_va[npt] + rd64u(ph + 32);
                npt++;
            }
        }
        unsigned long shoff = rd64u(eh + 40);
        unsigned int shentsz = (unsigned int)eh[58] | ((unsigned int)eh[59] << 8);
        unsigned int shnum   = (unsigned int)eh[60] | ((unsigned int)eh[61] << 8);

        unsigned long target_vas[16];
        long target_lens[16];
        char target_nms[16][48];
        int nt = 0;

        for (unsigned int i = 0; i < shnum && i < 64; i++) {
            unsigned char sh[64];
            if (sc(NR_pread64, fd, (long)sh, 64, (long)(shoff + i * shentsz)) != 64) break;
            if (rd32u(sh + 4) != 2) continue; /* SHT_SYMTAB */
            unsigned long sym_off = rd64u(sh + 24), sym_sz = rd64u(sh + 32);
            unsigned int link = rd32u(sh + 40);
            unsigned char strsh[64];
            if (link >= shnum || sc(NR_pread64, fd, (long)strsh, 64, (long)(shoff + link * shentsz)) != 64) continue;
            unsigned long str_off = rd64u(strsh + 24), str_sz = rd64u(strsh + 32);
            char sw[2048];
            unsigned long ws = (unsigned long)-1; long wl = 0;
            unsigned char syms[64 * 24];
            int logged = 0;
            for (unsigned long so = 0; so + 24 <= sym_sz; so += sizeof(syms)) {
                long want = (long)((sym_sz - so < sizeof(syms)) ? (sym_sz - so) : sizeof(syms));
                long got = sc(NR_pread64, fd, (long)syms, want, (long)(sym_off + so));
                if (got < 24) break;
                for (long p = 0; p + 24 <= got; p += 24) {
                    unsigned int st_name = rd32u(syms + p);
                    unsigned long st_val = rd64u(syms + p + 8);
                    unsigned long st_size = rd64u(syms + p + 16);
                    if (st_val == 0 || st_name == 0 || (unsigned long)st_name >= str_sz) continue;
                    if (ws == (unsigned long)-1 || (unsigned long)st_name < ws || (unsigned long)st_name + 80 > ws + (unsigned long)wl) {
                        ws = (unsigned long)st_name;
                        long tr = (long)((str_sz - ws < sizeof(sw) - 1) ? (str_sz - ws) : (sizeof(sw) - 1));
                        wl = sc(NR_pread64, fd, (long)sw, tr, (long)(str_off + ws));
                        if (wl <= 0) { ws = (unsigned long)-1; continue; }
                        sw[wl] = 0;
                    }
                    const char *nm = sw + ((unsigned long)st_name - ws);
                    int is_interesting =
                        contains(nm, "disconnected") ||
                        str_eq(nm, "bsa_sv_ble_hdlr") ||
                        str_eq(nm, "BTA_GATTC_Enable") ||
                        str_eq(nm, "BTA_GATTS_Enable") ||
                        str_eq(nm, "BTA_GATTC_Disable") ||
                        str_eq(nm, "BTA_GATTS_Disable");
                    if (is_interesting && logged < 80) {
                        logged++;
                        char ln[128]; long lk = 0;
                        append(ln, &lk, "SYM ", 128); append(ln, &lk, nm, 128);
                        append(ln, &lk, "=0x", 128); append_hex(ln, &lk, st_val, 1, 128);
                        append(ln, &lk, " sz=", 128); append_ul(ln, &lk, st_size, 128);
                        log_line(ln);
                    }
                    int want_code =
                        str_eq(nm, "bsa_sv_ble_hdlr") ||
                        str_eq(nm, "BTA_GATTC_Enable") ||
                        str_eq(nm, "BTA_GATTS_Enable") ||
                        str_eq(nm, "bsa_sv_mgt_client_disconnected") ||
                        str_eq(nm, "bsa_sv_dm_client_disconnected");
                    if (want_code && nt < 16) {
                        target_vas[nt] = st_val;
                        long l = str_eq(nm, "bsa_sv_ble_hdlr") ? 512 : ((st_size >= 16 && st_size <= 384) ? (long)st_size : 256);
                        target_lens[nt] = l;
                        long j = 0; while (nm[j] && j < 47) { target_nms[nt][j] = nm[j]; j++; }
                        target_nms[nt][j] = 0;
                        nt++;
                    }
                }
            }
        }
        for (int i = 0; i < nt; i++) {
            dump_va_code(fd, pt_va, pt_end, pt_off, npt, target_nms[i], target_vas[i], target_lens[i]);
        }
    }
    sc(NR_close, fd, 0, 0, 0);
}
#endif

__attribute__((noinline))
static void run_probe(void) {
    {
#if STAGE < 3
        long tfd = sc(NR_openat, AT_FDCWD, (long)RESULT, O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (tfd >= 0) sc(NR_close, tfd, 0, 0, 0);
#endif
        g_t0_ms = now_ms();
        char hdr[96]; long k = 0;
        append(hdr, &k, "takeover_probe: start STAGE=", 96);
        append_sl(hdr, &k, STAGE, 96);
        log_line(hdr);
    }

#if STAGE == 0
    {
#ifdef INSPECT_AF
        inspect_self_af();
#elif defined(INSPECT_CLEANUP)
        inspect_bsa_cleanup();
#else
        long pid = find_bsa_pid();
        char ln[64]; long k = 0;
        append(ln, &k, "bsa_pid=", 64); append_sl(ln, &k, pid, 64);
        log_line(ln);
        dump_elf_syms_and_code("/usr/lib/libbsa.so", 1);
        if (pid > 0) {
            unsigned long oa = 0;
            if (verify_bsa_target_addr(pid, &oa) == 0) {
                log_owner_state("live owner", pid, oa);
            }
            char exe[64]; long ek = 0;
            append(exe, &ek, "/proc/", 64); append_ul(exe, &ek, (unsigned long)pid, 64); append(exe, &ek, "/exe", 64);
            dump_elf_syms_and_code(exe, 0);
        }
#endif
    }
    log_line("takeover_probe: done");
    return;
#endif

    long bsa_pid = find_bsa_pid();
    if (bsa_pid <= 0) {
        log_line("err: bsa_server process not found (is Bluetooth on?)");
        return;
    }

    unsigned long owner_addr = 0;
    if (verify_bsa_target_addr(bsa_pid, &owner_addr) < 0) {
        log_line("abort: target owner address failed rw-p verification");
        return;
    }

#if STAGE == 1
    /* Pure read-only dump around 0x5455b0 */
    log_owner_state("stage1 pread", bsa_pid, owner_addr);
    unsigned char raw16[16] = {0};
    if (mem_read(bsa_pid, owner_addr - 8, raw16, 16) == 0) {
        log_bytes("mem[0x5455a8..+16]: ", raw16, 16);
    }
    struct iovec loc = { raw16, 16 };
    struct iovec rem = { (void *)(owner_addr - 8), 16 };
    long pvm = sc6(NR_process_vm_readv, bsa_pid, (long)&loc, 1, (long)&rem, 1, 0);
    {
        char ln[96]; long k = 0;
        append(ln, &k, "process_vm_readv=", 96); append_sl(ln, &k, pvm, 96);
        log_line(ln);
    }
#elif STAGE >= 2
    long fd = uipc_connect();
    if (fd < 0) {
        log_line("err: connect /tmp_bt/bt-daemon-socket failed");
        return;
    }

    unsigned char orig_owner[4] = {0};
    int owner_taken = 0;
#if STAGE == 4 && defined(C2_TOGGLE)
    int was_superseded = 0;
#endif
    BleSessionState st;
    for (unsigned long i = 0; i < sizeof(st); i++) ((unsigned char *)&st)[i] = 0;
    st.conn_id = 0xFFFF;

    if (send_enable_only(fd, bsa_pid, owner_addr, orig_owner, &owner_taken, &st) == 0) {
        int fast_resumed = 0;
#if STAGE == 4 && defined(C2_TOGGLE)
        if (g_keep_bsa_pid == bsa_pid && g_keep_client_if != 0 && g_keep_conn_id != 0xFFFF) {
            const unsigned char kmac[6] = MAC_BYTES;
            for (int i = 0; i < 6; i++) st.target_mac[i] = kmac[i];
            st.has_target_mac = 1;
            st.got_register = 1;
            st.client_if = g_keep_client_if;
            st.got_open = 1;
            st.open_status = 0;
            st.conn_id = g_keep_conn_id;
            st.got_search_cmpl = 1;
            st.search_status = 0;

            unsigned char nb[64];
            long nn = bt_body_notifreg(nb, st.client_if, 0xFFF0, 0xFFF4, kmac);
            st.got_notifreg_ack = 0;
            uipc_send_frame(fd, BSA_MSGID_NOTIFREG, nb, nn, "fast-resume: NOTIFREG 0xFFF4");
            uipc_wait_until(fd, 300, &st, &st.got_notifreg_ack, &st.got_close);

            if (!st.got_close) {
                const unsigned char cccd[2] = { 0x01, 0x00 };
                unsigned char wb[244];
                long wn = bt_body_write_descr(wb, st.conn_id, 0xFFF0, 0xFFF4, 0x2902, 2, cccd, 2);
                st.got_write_ack = 0;
                st.write_ack_status = 0xFFFF;
                st.got_write = 0;
                st.write_status = 0xFFFF;
                uipc_send_frame(fd, BSA_MSGID_WRITE, wb, wn, "fast-resume: WRITE CCCD 0x2902={01,00}");
                uipc_wait_until(fd, 150, &st, &st.got_write_ack, &st.got_close);
                if (st.got_write_ack && st.write_ack_status == 0 && !st.got_close && !st.got_write) {
                    uipc_wait_until(fd, 800, &st, &st.got_write, &st.got_close);
                }
            }
            if (st.got_write && st.write_status == 0 && !st.got_close) {
                fast_resumed = 1;
                log_line("fast-resume: cached GATT link LIVE (zero disconnect!)");
            } else {
                char fl[96]; long fk = 0;
                append(fl, &fk, "fast-resume: stale (gw=", 96); append_sl(fl, &fk, st.got_write, 96);
                append(fl, &fk, " ws=0x", 96); append_hex(fl, &fk, st.write_status, 4, 96);
                append(fl, &fk, " cl=", 96); append_sl(fl, &fk, st.got_close, 96);
                append(fl, &fk, ") -> deregister & fresh connect", 96);
                log_line(fl);
                unsigned char old_cif = g_keep_client_if;
                unsigned short old_cid = g_keep_conn_id;
                int was_closed = st.got_close;

                g_keep_bsa_pid = 0;
                g_keep_client_if = 0;
                g_keep_conn_id = 0xFFFF;
                st.got_register = 0; st.client_if = 0;
                st.got_open = 0; st.open_status = 0xFFFF; st.conn_id = 0xFFFF;
                st.got_close = 0;
                st.got_search_cmpl = 0; st.search_status = 0xFFFF;

                /* Release the stale GATT registration before calling REGISTER(0xFE01),
                 * otherwise bsa_server rejects every retry with GATT_ERROR (0x0085). */
                if (!was_closed) {
                    unsigned char ndb[64];
                    long ndn = bt_body_notifdereg(ndb, old_cif, 0xFFF0, 0xFFF4, kmac);
                    st.got_notifdereg_ack = 0;
                    uipc_send_frame(fd, BSA_MSGID_NOTIFDEREG, ndb, ndn, "fast-resume: NOTIFDEREG stale");
                    uipc_wait_until(fd, 200, &st, &st.got_notifdereg_ack, &st.got_close);
                    if (!st.got_close && old_cid != 0xFFFF) {
                        unsigned char cb[2];
                        long cn = bt_body_close(cb, old_cid);
                        uipc_send_frame(fd, 1708, cb, cn, "fast-resume: CLOSE stale (1708)");
                        uipc_drain(fd, 100, &st);
                    }
                }
#ifdef BSA_MSGID_DEREGISTER
                if (old_cif != 0) {
                    unsigned char db[1];
                    long dn = bt_body_deregister(db, old_cif);
                    st.got_se_open = 0;
                    uipc_send_frame(fd, BSA_MSGID_DEREGISTER, db, dn, "fast-resume: DEREGISTER stale");
                    uipc_wait_until(fd, 500, &st, &st.got_se_open, 0);
                    if (st.got_se_open) {
                        uipc_drain(fd, 80, &st);
                        log_line("fast-resume: absorbed RS4 auto-reconnect (0x46d1)");
                    }
                }
#endif
                st.got_close = 0;
                st.got_open = 0;
                st.open_status = 0xFFFF;
                st.conn_id = 0xFFFF;
            }
        }
#endif
        if (!fast_resumed) {
            send_register_app(fd, 0xFE01, &st);
        }
#if STAGE >= 3
        if (!st.got_register) {
            log_line("stage3: REGISTER did not yield client_if yet; inspect [rx] frames above");
        } else {
            const unsigned char mac[6] = MAC_BYTES;
            for (int i = 0; i < 6; i++) st.target_mac[i] = mac[i];
            st.has_target_mac = 1;
            unsigned char ob_dir[8], ob_bg[8];
            long on_dir = bt_body_open(ob_dir, st.client_if, mac, 1);
            long on_bg  = bt_body_open(ob_bg,  st.client_if, mac, 0);
            const unsigned char *active_ob = ob_dir;
            long active_on = on_dir;
            int cancel_sent = 0;
            if (!fast_resumed) {
            {
                char ln[96]; long k = 0;
                append(ln, &k, "stage3: registered client_if=", 96);
                append_ul(ln, &k, st.client_if, 96);
                log_line(ln);
            }
#if !defined(SKIP_DISC) && (STAGE != 4 || defined(DO_DISC))
            /* Step 2b: Pure BLE-only scan (mode=0x10, update=1, dur=4) to dump target ADV/addr_type */
            {
                unsigned char dsb[40], dab[4];
                long dsn = bt_body_disc_start(dsb, 4, 0x10, 1);
                st.got_disc_cmpl = 0; st.disc_count = 0; st.target_disc_hits = 0;
                uipc_send_frame(fd, 200, dsb, dsn, "step 2b: DISC_START BLE-only (200, mode=0x10, upd=1, dur=4)");
                unsigned long long dw = now_ms() + 5000ULL;
                while (!st.got_disc_cmpl && st.target_disc_hits < 2 && now_ms() < dw) {
                    uipc_drain(fd, 250, &st);
                }
                if (!st.got_disc_cmpl) {
                    long dan = bt_body_disc_abort(dab);
                    uipc_send_frame(fd, 201, dab, dan, "step 2b: DISC_ABORT (201)");
                    uipc_drain(fd, 400, &st);
                }
                char ln[64]; long k = 0;
                append(ln, &k, "step 2b: disc_count=", 64); append_sl(ln, &k, st.disc_count, 64);
                log_line(ln);
            }
#endif

            /* Phase A: single direct OPEN (3s if reusing conn_id, else 8s) */
            st.got_open = 0; st.got_close = 0; st.got_cache_load = 0; st.open_status = 0xFFFF; st.conn_id = 0xFFFF; st.cache_conn_id = 0xFFFF;
            uipc_send_frame(fd, 1706, ob_dir, on_dir, "step 3a: OPEN (1706, is_direct=1)");
            {
                unsigned long long t_open = now_ms();
                unsigned long long wait_end = t_open + 8000ULL;
                int dumped_pending = 0;
                while (!st.got_open && !st.got_close && now_ms() < wait_end) {
                    uipc_wait_until(fd, 250, &st, &st.got_open, &st.got_close);
                    if (!dumped_pending && !st.got_open && !st.got_close && now_ms() >= t_open + 2000ULL) {
                        dumped_pending = 1;
                        unsigned long base = owner_addr - BSA_OWNER_VA + BSA_DEFAULT_BASE;
                        unsigned char code[128];
                        if (mem_read(bsa_pid, (base - BSA_DEFAULT_BASE) + 0x444a78UL, code, 128) == 0) {
                            for (long co = 0; co < 128; co += 32) {
                                char pfx[48]; long pk = 0;
                                append(pfx, &pk, "CODE gatt_connect+0x", 48);
                                append_hex(pfx, &pk, (unsigned long)co, 2, 48);
                                append(pfx, &pk, ": ", 48);
                                log_bytes(pfx, code + co, 32);
                            }
                        }
                        unsigned char gp[8] = {0};
                        if (mem_read(bsa_pid, (base - BSA_DEFAULT_BASE) + 0x53e9b8UL, gp, 8) == 0) {
                            unsigned long gcb = (unsigned long)gp[0] | ((unsigned long)gp[1] << 8)
                                | ((unsigned long)gp[2] << 16) | ((unsigned long)gp[3] << 24)
                                | ((unsigned long)gp[4] << 32) | ((unsigned long)gp[5] << 40)
                                | ((unsigned long)gp[6] << 48) | ((unsigned long)gp[7] << 56);
                            char gln[64]; long gk = 0;
                            append(gln, &gk, "gatt_cb=0x", 64); append_hex(gln, &gk, gcb, 1, 64);
                            log_line(gln);
                            if (gcb >= 0x10000UL) {
                                unsigned char blk[256];
                                int hits = 0;
                                for (unsigned long go = 0; go < 0x6000UL && hits < 3; go += 240) {
                                    if (mem_read(bsa_pid, gcb + go, blk, 256) < 0) break;
                                    for (int j = 0; j <= 240 && hits < 3; j++) {
                                        if (blk[j] == mac[0] && blk[j+1] == mac[1] && blk[j+2] == mac[2] &&
                                            blk[j+3] == mac[3] && blk[j+4] == mac[4] && blk[j+5] == mac[5]) {
                                            unsigned long mva = gcb + go + (unsigned long)j;
                                            unsigned char ctx[48];
                                            unsigned long rva = (mva >= gcb + 16) ? (mva - 16) : mva;
                                            if (mem_read(bsa_pid, rva, ctx, 48) == 0) {
                                                char pfx[48]; long pk = 0;
                                                append(pfx, &pk, "gatt_cb+0x", 48);
                                                append_hex(pfx, &pk, rva - gcb, 4, 48);
                                                append(pfx, &pk, ": ", 48);
                                                log_bytes(pfx, ctx, 48);
                                            }
                                            hits++;
                                            j += 16;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            if (st.got_open && st.open_status == 0 && st.conn_id != 0xFFFF && !st.got_close) {
#if defined(BSA_MSGID_SEARCH) && defined(BSA_MSGID_NOTIFREG) && defined(BSA_MSGID_WRITE)
                if (!st.got_search_cmpl || st.search_status != 0) {
                /* Respond to 0x46cb (CACHE_LOAD_EVT) so bsa_server transitions p_srcb->state out of LOAD(1) */
                respond_cache_load(fd, &st, mac);
#ifndef SKIP_SEARCH
                {
#ifdef SEARCH_FFF0_FIRST
                    const unsigned s1_uuid = 0xFFF0, s2_uuid = 0;
                    const char *s1_lbl = "step 4a: SEARCH 0xFFF0", *s2_lbl = "step 4b: SEARCH all (uuid=0)";
#else
                    const unsigned s1_uuid = 0, s2_uuid = 0xFFF0;
                    const char *s1_lbl = "step 4a: SEARCH all (uuid=0)", *s2_lbl = "step 4b: SEARCH 0xFFF0";
#endif
                    (void)s2_uuid; (void)s2_lbl;
                    unsigned char sb[24];
                    long sn = bt_body_search(sb, st.conn_id, s1_uuid);
                    for (int s_try = 0; s_try < 3 && !st.got_close; s_try++) {
                        st.got_search_ack = 0; st.search_ack_status = 0;
                        st.got_search_cmpl = 0; st.search_status = 0xFFFF;
                        uipc_send_frame(fd, BSA_MSGID_SEARCH, sb, sn, s1_lbl);
                        unsigned long long sw = now_ms() + 5000ULL;
                        while (!st.got_search_cmpl && !st.got_close && now_ms() < sw) {
                            uipc_wait_until(fd, 250, &st, &st.got_search_cmpl, &st.got_close);
                            if (st.got_search_ack && st.search_ack_status != 0) break;
                        }
                        if (st.got_search_cmpl && st.search_status == 0) break;
                        if (s_try < 2 && !st.got_close) {
                            uipc_drain(fd, 150, &st);
                        }
                    }
                    if (!st.got_search_cmpl && !st.got_close) {
                        log_line("step 4a: SEARCH timed out (5s) -> dumping live bsa_server GATT/L2CAP state");
                        dump_gatt_diag(bsa_pid, owner_addr, mac);
                    }
#ifdef TRY_FALLBACKS
                    if ((!st.got_search_cmpl || st.search_status != 0) && !st.got_close) {
                        /* Reconnect cleanly so a stuck discovery doesn't block subsequent commands */
                        unsigned char cb[2];
                        long cn = bt_body_close(cb, st.conn_id);
                        uipc_send_frame(fd, 1708, cb, cn, "step 4a: CLOSE before retry (1708)");
                        uipc_drain(fd, 600, &st);
                        sleep_ms(400);
                        st.got_open = 0; st.got_close = 0; st.got_cache_load = 0; st.open_status = 0xFFFF; st.conn_id = 0xFFFF; st.cache_conn_id = 0xFFFF;
                        uipc_send_frame(fd, 1706, ob_dir, on_dir, "step 4b: re-OPEN (1706, is_direct=1)");
                        unsigned long long ow = now_ms() + 5000ULL;
                        while (!st.got_open && !st.got_close && now_ms() < ow) uipc_drain(fd, 200, &st);
                        if (st.got_open && st.open_status == 0 && st.conn_id != 0xFFFF && !st.got_close) {
                            respond_cache_load(fd, &st, mac);
                            sn = bt_body_search(sb, st.conn_id, s2_uuid);
                            st.got_search_ack = 0; st.search_ack_status = 0;
                            st.got_search_cmpl = 0; st.search_status = 0xFFFF;
                            uipc_send_frame(fd, BSA_MSGID_SEARCH, sb, sn, s2_lbl);
                            sw = now_ms() + 4000ULL;
                            while (!st.got_search_cmpl && !st.got_close && now_ms() < sw) {
                                uipc_drain(fd, 250, &st);
                                if (st.got_search_ack && st.search_ack_status != 0) break;
                            }
                            if ((!st.got_search_cmpl || st.search_status != 0) && !st.got_close) {
                                cn = bt_body_close(cb, st.conn_id);
                                uipc_send_frame(fd, 1708, cb, cn, "step 4c: CLOSE before no-search WRITE test");
                                uipc_drain(fd, 600, &st);
                                sleep_ms(400);
                                st.got_open = 0; st.got_close = 0; st.open_status = 0xFFFF; st.conn_id = 0xFFFF;
                                uipc_send_frame(fd, 1706, ob_dir, on_dir, "step 4c: re-OPEN no-search (1706, is_direct=1)");
                                ow = now_ms() + 5000ULL;
                                while (!st.got_open && !st.got_close && now_ms() < ow) uipc_drain(fd, 200, &st);
                                if (st.got_open && !st.got_close) uipc_drain(fd, 500, &st);
                            }
                        }
                    }
#endif
                }
#endif
                }
#endif
            } else {
                uipc_send_frame(fd, 1707, ob_dir, on_dir, "step 3a: CANCEL_OPEN (is_direct=1)");
                uipc_drain(fd, 1500, &st);
                cancel_sent = 1;
            }

            /* Phase B: background auto-connect (is_direct=0, up to 12s) if not cleanly open */
            if (!st.got_open || st.open_status != 0 || st.conn_id == 0xFFFF || st.got_close) {
                active_ob = ob_bg;
                active_on = on_bg;
                for (int bg_try = 1; bg_try <= 2; bg_try++) {
                    cancel_sent = 0;
                    st.got_open = 0; st.got_close = 0; st.got_cache_load = 0; st.open_status = 0xFFFF; st.conn_id = 0xFFFF; st.cache_conn_id = 0xFFFF;
                    uipc_send_frame(fd, 1706, ob_bg, on_bg,
                                    bg_try == 1 ? "step 3b: OPEN (1706, is_direct=0, try 1)"
                                                : "step 3b: OPEN (1706, is_direct=0, try 2)");
                    unsigned long long wait_end = now_ms() + 12000ULL;
                    while (!st.got_open && !st.got_close && now_ms() < wait_end) {
                        uipc_wait_until(fd, 250, &st, &st.got_open, &st.got_close);
                    }
                    if (!st.got_open || st.open_status != 0 || st.conn_id == 0xFFFF || st.got_close) {
                        uipc_send_frame(fd, 1707, ob_bg, on_bg, "step 3b: CANCEL_OPEN (is_direct=0)");
                        uipc_drain(fd, 500, &st);
                        cancel_sent = 1;
                        break;
                    }
#if defined(BSA_MSGID_SEARCH) && defined(BSA_MSGID_NOTIFREG) && defined(BSA_MSGID_WRITE)
                    respond_cache_load(fd, &st, mac);
#ifndef SKIP_SEARCH
                    {
                        unsigned char sb[24];
                        long sn = bt_body_search(sb, st.conn_id, 0);
                        st.got_search_ack = 0; st.search_ack_status = 0;
                        st.got_search_cmpl = 0; st.search_status = 0xFFFF;
                        uipc_send_frame(fd, BSA_MSGID_SEARCH, sb, sn, "step 4a: SEARCH all (uuid=0)");
                        unsigned long long sw = now_ms() + 5000ULL;
                        while (!st.got_search_cmpl && !st.got_close && now_ms() < sw) {
                            uipc_wait_until(fd, 250, &st, &st.got_search_cmpl, &st.got_close);
                            if (st.got_search_ack && st.search_ack_status != 0) break;
                        }
                    }
                    if (st.got_close && bg_try == 1) {
                        log_line("step 3r: peer closed after bgconn SEARCH (stale link), retrying");
                        sleep_ms(500);
                        continue;
                    }
#endif
#endif
                    break;
                }
            }
            } /* end if (!fast_resumed) */

            if (st.got_open && st.open_status == 0 && st.conn_id != 0xFFFF && !st.got_close) {
#if defined(BSA_MSGID_SEARCH) && defined(BSA_MSGID_NOTIFREG) && defined(BSA_MSGID_WRITE)
                int run_gatt_io = 1;
#if !defined(SKIP_SEARCH) && !defined(TRY_FALLBACKS)
                if (!st.got_search_cmpl || st.search_status != 0) run_gatt_io = 0;
#endif
                if (!fast_resumed && run_gatt_io && !st.got_close) {
                    unsigned char nb[64];
                    long nn = bt_body_notifreg(nb, st.client_if, 0xFFF0, 0xFFF4, mac);
                    st.got_notifreg_ack = 0;
                    uipc_send_frame(fd, BSA_MSGID_NOTIFREG, nb, nn, "step 5a: NOTIFREG 0xFFF4");
                    uipc_wait_until(fd, 300, &st, &st.got_notifreg_ack, &st.got_close);
                }

                if (!fast_resumed && run_gatt_io && !st.got_close) {
                    const unsigned char cccd[2] = { 0x01, 0x00 };
                    unsigned char wb[244];
                    long wn = bt_body_write_descr(wb, st.conn_id, 0xFFF0, 0xFFF4, 0x2902, 2, cccd, 2);
                    st.got_write = 0;
                    uipc_send_frame(fd, BSA_MSGID_WRITE, wb, wn, "step 5b: WRITE CCCD 0x2902={01,00}");
                    uipc_wait_until(fd, 2000, &st, &st.got_write, &st.got_close);
                }

#if STAGE == 3
#ifdef SEND_PING
                if (run_gatt_io && !st.got_close) {
                    unsigned char duml[32];
                    unsigned long dl = duml_battery_query_frame(duml, 1);
                    unsigned char wb[244];
                    long wn = bt_body_write(wb, st.conn_id, 0xFFF0, 0xFFF5, 1, duml, (unsigned)dl);
                    uipc_send_frame(fd, BSA_MSGID_WRITE, wb, wn, "step 6a: DUML battery query (WRITE_NO_RSP)");
                    uipc_drain(fd, 2500, &st);
                    if (!st.got_notif && !st.got_close) {
                        dl = duml_battery_query_frame(duml, 2);
                        wn = bt_body_write(wb, st.conn_id, 0xFFF0, 0xFFF5, 2, duml, (unsigned)dl);
                        uipc_send_frame(fd, BSA_MSGID_WRITE, wb, wn, "step 6b: DUML battery query (WRITE_REQ)");
                        uipc_drain(fd, 2500, &st);
                    }
                }
#else
                if (run_gatt_io && !st.got_close) uipc_drain(fd, 5000, &st);
#endif
#elif STAGE == 4
                if (run_gatt_io) {
#ifdef C2_TOGGLE
                g_keep_bsa_pid = bsa_pid;
                g_keep_client_if = st.client_if;
                g_keep_conn_id = st.conn_id;
#endif
#if !defined(TEST_GENTLE_NUDGE) && !defined(TEST_SWEEP) && !defined(NO_FACE_STREAM)
                face_stream_init();
                face_stream_refresh(now_ms());
#endif
                TrackCtrl ctrl;
                track_init(&ctrl);
                track_apply_speed_preset(&ctrl, g_speed_mode);
#if defined(C2_TOGGLE) && defined(ACTIVE_TRACK_MENU)
                int applied_speed_mode = g_speed_mode;
#endif
#ifndef INVERT_YAW
#define INVERT_YAW 0
#endif
#ifndef INVERT_PITCH
#define INVERT_PITCH 0
#endif
                ctrl.invert_yaw = INVERT_YAW;
                ctrl.invert_pitch = INVERT_PITCH;
                g_orient_logged = 0;
                g_loop_t0_ms = now_ms();
                track_arm(&ctrl, g_loop_t0_ms);
                unsigned short seq = 1;
                unsigned long long next_tick = g_loop_t0_ms;
                unsigned long long loop_end = g_loop_t0_ms + (unsigned long long)RUN_SECONDS * 1000ULL;
                unsigned long long last_log_ms = 0;
                unsigned long ticks = 0, tx_cmds = 0, track_logs = 0;
                int prev_send = -1, prev_yaw = 0, prev_pitch = 0;
                st.quiet_loop = 1;
                {
                    char el[96]; long ek = 0;
                    append(el, &ek, "stage4: entering 50Hz tracking loop (connect=", 96);
                    append_ul(el, &ek, (unsigned long)(g_loop_t0_ms - g_t0_ms), 96);
                    append(el, &ek, "ms)", 96);
                    log_line(el);
                }
#if STAGE == 4 && defined(C2_TOGGLE)
                /* Time-slice owner_ch: keep Sony (orig_owner) as BLE owner ~95% of each 20ms tick
                 * so RS-4 Record, M/C1, AF-ON, and Shutter all work 100% natively during tracking.
                 * Pulse owner_ch -> my_owner for ~1ms around each 0xFFF5 WRITE_NO_RSP until both
                 * 0x86ae ACK and 0x46c4 WRITE_EVT arrive on our socket, then immediately hand back. */
                unsigned char my_owner[4] = { 0 };
                long bsa_mfd = -1;
                int pulse_owner = 0;
                if (owner_taken && mem_read(bsa_pid, owner_addr, my_owner, 4) == 0) {
                    char bp[64]; long bk = 0;
                    append(bp, &bk, "/proc/", 64); append_ul(bp, &bk, (unsigned long)bsa_pid, 64); append(bp, &bk, "/mem", 64);
                    bsa_mfd = sc(NR_openat, AT_FDCWD, (long)bp, O_RDWR, 0);
                    if (bsa_mfd >= 0) {
                        if (sc(NR_pwrite64, bsa_mfd, (long)orig_owner, 4, (long)owner_addr) == 4) {
                            owner_taken = 0;
                            pulse_owner = 1;
                            log_line("stage4: owner_ch write-pulse active (Sony keeps BLE remote live!)");
                        } else {
                            sc(NR_close, bsa_mfd, 0, 0, 0);
                            bsa_mfd = -1;
                        }
                    }
                }
                int off_via_ble_custom = 0;
#endif
#ifdef C2_TOGGLE
                unsigned long long c2_arm_after = g_loop_t0_ms + 250ULL;
                unsigned long long c2_last_poll = 0;
                st.got_se_remote_off = 0;
                st.got_se_remote_rel = 0;
#endif
                while (!st.got_close && now_ms() < loop_end) {
                    unsigned long long tick_now = now_ms();
                    ticks++;
#ifdef C2_TOGGLE
                    if (tick_now >= c2_last_poll + 20ULL) {
                        c2_last_poll = tick_now;
#ifdef ACTIVE_TRACK_MENU
                        atmenu_poll_mode();
                        if (g_speed_mode != applied_speed_mode) {
                            applied_speed_mode = g_speed_mode;
                            track_apply_speed_preset(&ctrl, applied_speed_mode);
                        }
#endif
                        int ev = c2_poll_state();
                        if (ev < 0) {
                            was_superseded = 1;
                            log_line("c2: superseded/exiting during tracking");
                            break;
                        }
                        if (ev > 0 && tick_now >= c2_arm_after) {
                            if (g_c2_ble_edge && (g_c2_ble_ev == 0x020f0052U || g_c2_ble_ev == 0x020f0053U))
                                off_via_ble_custom = 1;
                            log_line(off_via_ble_custom ? "c2: toggle OFF requested (BLE M/C1)"
                                                        : "c2: toggle OFF requested (custom key)");
                            break;
                        }
                        if (st.got_se_remote_off && tick_now >= c2_arm_after) {
                            log_line("c2: toggle OFF requested (BLE remote SE M/C1)");
                            if (pulse_owner) {
                                /* owner_ch is already Sony (0): give Sony ~180ms to receive/ACK release (01 20) */
                                if (!st.got_se_remote_rel) sleep_ms(180);
                            } else if (!st.got_se_remote_rel) {
                                uipc_wait_until(fd, 250, &st, &st.got_se_remote_rel, &st.got_close);
                            }
                            break;
                        }
#ifdef ACTIVE_TRACK_MENU
                        if (g_atmenu_onoff_req == 0) {
                            g_atmenu_onoff_req = -1;
                            log_line("atmenu: toggle OFF requested (menu)");
                            break;
                        }
#endif
                    }
#endif
#if !defined(TEST_GENTLE_NUDGE) && !defined(TEST_SWEEP) && !defined(NO_FACE_STREAM)
                    face_stream_refresh(tick_now);
#endif
                    int has_t = 0, tx = 0, ty = 0;
                    read_tracking_target(&has_t, &tx, &ty);
                    TrackOutput out = track_step(&ctrl, tick_now, has_t, tx, ty);
                    if (out.send) {
                        unsigned char duml[32];
                        unsigned long dl = duml_speed_frame(duml, out.yaw, 0, out.pitch, seq++, 1);
                        unsigned char wb[244];
#ifndef WRITE_TYPE
#define WRITE_TYPE 1
#endif
                        long wn = bt_body_write(wb, st.conn_id, 0xFFF0, 0xFFF5, WRITE_TYPE, duml, (unsigned)dl);
#if STAGE == 4 && defined(C2_TOGGLE)
                        if (pulse_owner && bsa_mfd >= 0) {
                            (void)sc(NR_pwrite64, bsa_mfd, (long)my_owner, 4, (long)owner_addr);
                            st.got_write = 0;
                            uipc_send_frame_ex(fd, BSA_MSGID_WRITE, wb, wn, 0, 1);
                            uipc_wait_until(fd, 12, &st, &st.got_write, &st.got_close);
                            (void)sc(NR_pwrite64, bsa_mfd, (long)orig_owner, 4, (long)owner_addr);
                        } else
#endif
                        {
                            uipc_send_frame_ex(fd, BSA_MSGID_WRITE, wb, wn, 0, 1);
                        }
                        tx_cmds++;
                    }
                    int changed = (out.send != prev_send) ||
                                  (out.send && (out.yaw != prev_yaw || out.pitch != prev_pitch));
                    if (track_logs < 200UL &&
                        (changed || (out.send && tick_now >= last_log_ms + 1000ULL) ||
                         (!out.send && tick_now >= last_log_ms + 5000ULL))) {
                        track_logs++;
                        char ml[160]; long mk = 0;
                        append(ml, &mk, "  [track] t=", 160);
                        append_ul(ml, &mk, (unsigned long)(tick_now - g_loop_t0_ms), 160);
                        append(ml, &mk, "ms src=", 160);
                        append(ml, &mk, g_last_tgt_src == 3U ? "TRK" : (g_last_tgt_src == 2U ? "EYE" : (g_last_tgt_src == 1U ? "FACE" : "NONE")), 160);
                        append(ml, &mk, " x=", 160); append_ul(ml, &mk, (unsigned long)((tx * 100) / 65536), 160);
                        append(ml, &mk, "% y=", 160); append_ul(ml, &mk, (unsigned long)((ty * 100) / 65536), 160);
                        append(ml, &mk, "% send=", 160); append_sl(ml, &mk, out.send, 160);
                        append(ml, &mk, " yaw=", 160); append_sl(ml, &mk, out.yaw, 160);
                        append(ml, &mk, " pitch=", 160); append_sl(ml, &mk, out.pitch, 160);
                        log_line(ml);
                        last_log_ms = tick_now;
                        prev_send = out.send;
                        prev_yaw = out.yaw;
                        prev_pitch = out.pitch;
                    }
                    next_tick += 20ULL;
                    for (;;) {
                        unsigned long long cur = now_ms();
                        if (cur >= next_tick || st.got_close || cur >= loop_end) break;
                        uipc_drain(fd, (int)(next_tick - cur), &st);
                    }
                    if (now_ms() > next_tick + 100ULL) next_tick = now_ms();
                }
                st.quiet_loop = 0;
#if STAGE == 4 && defined(C2_TOGGLE)
                if (pulse_owner) {
                    if (off_via_ble_custom) {
                        /* Let Sony finish BLE_CUSTOM_OFF (01 20 -> 0x020f0054) before retaking owner_ch */
                        unsigned long long w0 = now_ms();
                        while (now_ms() < w0 + 300ULL) {
                            if (c2_poll_state() < 0) break;
                            if (g_c2_ble_ev == 0x020f0054U) {
                                sleep_ms(30);
                                break;
                            }
                            sleep_ms(5);
                        }
                        g_c2_ble_ev = 0;
                    }
                    if (bsa_mfd >= 0) {
                        if (sc(NR_pwrite64, bsa_mfd, (long)my_owner, 4, (long)owner_addr) == 4) {
                            owner_taken = 1;
                        }
                        sc(NR_close, bsa_mfd, 0, 0, 0);
                        bsa_mfd = -1;
                    }
                }
#endif
                {
                    char sl[160]; long sk = 0;
                    append(sl, &sk, "stage4: summary ticks=", 160); append_ul(sl, &sk, ticks, 160);
                    append(sl, &sk, " tx_cmds=", 160); append_ul(sl, &sk, tx_cmds, 160);
                    append(sl, &sk, " write_evt=", 160); append_ul(sl, &sk, st.write_evt_count, 160);
                    append(sl, &sk, " notifs=", 160); append_ul(sl, &sk, st.notif_count, 160);
                    append(sl, &sk, " duml_ok=", 160); append_ul(sl, &sk, st.duml_ok_count, 160);
                    append(sl, &sk, " duml_bad=", 160); append_ul(sl, &sk, st.duml_bad_count, 160);
                    log_line(sl);
                }
                track_estop(&ctrl);
                {
                    TrackOutput stop_out = track_step(&ctrl, now_ms(), 0, 0, 0);
                    if (stop_out.send && !st.got_close) {
                        unsigned char duml[32];
                        unsigned long dl = duml_speed_frame(duml, 0, 0, 0, seq++, 1);
                        unsigned char wb[244];
                        long wn = bt_body_write(wb, st.conn_id, 0xFFF0, 0xFFF5, 1, duml, (unsigned)dl);
                        st.got_write = 0;
                        uipc_send_frame(fd, BSA_MSGID_WRITE, wb, wn, "stage4: ESTOP zero");
                        uipc_wait_until(fd, 100, &st, &st.got_write, &st.got_close);
                    }
                }
#if !defined(TEST_GENTLE_NUDGE) && !defined(TEST_SWEEP) && !defined(NO_FACE_STREAM)
                face_stream_shutdown();
#endif
                if (!st.got_close) {
                    const unsigned char cccd_off[2] = { 0x00, 0x00 };
                    unsigned char wb[244];
                    long wn = bt_body_write_descr(wb, st.conn_id, 0xFFF0, 0xFFF4, 0x2902, 2, cccd_off, 2);
                    st.got_write = 0;
                    uipc_send_frame(fd, BSA_MSGID_WRITE, wb, wn, "cleanup: WRITE CCCD 0x2902={00,00}");
                    uipc_wait_until(fd, 800, &st, &st.got_write, &st.got_close);

                    unsigned char nb[64];
                    long nn = bt_body_notifdereg(nb, st.client_if, 0xFFF0, 0xFFF4, mac);
                    st.got_notifdereg_ack = 0;
                    uipc_send_frame(fd, BSA_MSGID_NOTIFDEREG, nb, nn, "cleanup: NOTIFDEREG 0xFFF4 (1714)");
                    uipc_wait_until(fd, 200, &st, &st.got_notifdereg_ack, &st.got_close);
                }
                }
#endif
#else
                log_line("note: define BSA_MSGID_SEARCH/NOTIFREG/WRITE (via tools/extract_bsa_msgids.py) for GATT I/O");
                uipc_drain(fd, 2000, &st);
#endif
#if STAGE != 4
                if (!st.got_close) {
                    unsigned char cb[2];
                    long cn = bt_body_close(cb, st.conn_id);
                    uipc_send_frame(fd, 1708, cb, cn, "cleanup: CLOSE (1708)");
                    uipc_drain(fd, 400, &st);
                }
#endif
            } else {
                log_line("stage3: OPEN timed out or failed");
                if (!cancel_sent) {
                    uipc_send_frame(fd, 1707, active_ob, active_on, "cleanup: CANCEL_OPEN (1707)");
                    uipc_drain(fd, 350, &st);
                }
            }
        }
#endif
#ifdef BSA_MSGID_DEREGISTER
        {
            int keep_link = 0;
#if STAGE == 4 && defined(C2_TOGGLE)
            if (g_keep_conn_id != 0xFFFF && !st.got_close && !was_superseded) {
                keep_link = 1;
                log_line("cleanup: keeping GATT client_if alive (zero RS4 disconnect!)");
            } else {
                if (was_superseded && !st.got_close && st.conn_id != 0xFFFF) {
                    unsigned char cb[2];
                    long cn = bt_body_close(cb, st.conn_id);
                    uipc_send_frame(fd, 1708, cb, cn, "cleanup: CLOSE superseded (1708)");
                    uipc_drain(fd, 250, &st);
                }
                g_keep_bsa_pid = 0;
                g_keep_client_if = 0;
                g_keep_conn_id = 0xFFFF;
            }
#endif
            if (!keep_link && st.got_register) {
                unsigned char db[1];
                long dn = bt_body_deregister(db, st.client_if);
                st.got_se_close = 0;
                st.got_se_open = 0;
                uipc_send_frame(fd, BSA_MSGID_DEREGISTER, db, dn, "cleanup: DEREGISTER");
                uipc_wait_until(fd, 1200, &st, &st.got_se_open, 0);
                if (st.got_se_open) {
                    uipc_drain(fd, 80, &st);
                    log_line("cleanup: absorbed RS4 auto-reconnect (0x46d1) before owner restore");
                }
            }
        }
#endif
    }

    /* Restore Sony's BLE owner BEFORE closing our UIPC socket so bsa_sv_ble_client_disconnected
     * (0x4e8848) sees owner_ch != our_channel and skips BTA_GATTC_Disable + BTA_GATTS_Disable. */
    if (owner_taken) {
        restore_owner(bsa_pid, owner_addr, orig_owner);
        sleep_ms(20);
    }
    sc(NR_close, fd, 0, 0, 0);
#endif

    log_line("takeover_probe: done");
}

#if STAGE == 4 && defined(C2_TOGGLE)
static void release_kept_gatt(void) {
    if (g_keep_client_if == 0) return;
    long bsa_pid = find_bsa_pid();
    if (bsa_pid <= 0 || bsa_pid != g_keep_bsa_pid) {
        g_keep_bsa_pid = 0; g_keep_client_if = 0; g_keep_conn_id = 0xFFFF;
        return;
    }
    unsigned long owner_addr = 0;
    if (verify_bsa_target_addr(bsa_pid, &owner_addr) < 0) {
        g_keep_bsa_pid = 0; g_keep_client_if = 0; g_keep_conn_id = 0xFFFF;
        return;
    }
    long fd = uipc_connect();
    if (fd < 0) {
        g_keep_bsa_pid = 0; g_keep_client_if = 0; g_keep_conn_id = 0xFFFF;
        return;
    }
    BleSessionState st;
    for (unsigned long i = 0; i < sizeof(st); i++) ((unsigned char *)&st)[i] = 0;
    unsigned char orig_owner[4] = {0};
    int owner_taken = 0;
    if (send_enable_only(fd, bsa_pid, owner_addr, orig_owner, &owner_taken, &st) == 0) {
        if (g_keep_conn_id != 0xFFFF) {
            unsigned char cb[2];
            long cn = bt_body_close(cb, g_keep_conn_id);
            uipc_send_frame(fd, 1708, cb, cn, "idle-exit: CLOSE kept (1708)");
            uipc_drain(fd, 200, &st);
        }
#ifdef BSA_MSGID_DEREGISTER
        unsigned char db[1];
        long dn = bt_body_deregister(db, g_keep_client_if);
        st.got_se_open = 0;
        uipc_send_frame(fd, BSA_MSGID_DEREGISTER, db, dn, "idle-exit: DEREGISTER kept");
        uipc_wait_until(fd, 800, &st, &st.got_se_open, 0);
        if (st.got_se_open) uipc_drain(fd, 80, &st);
#endif
    }
    if (owner_taken) {
        restore_owner(bsa_pid, owner_addr, orig_owner);
        sleep_ms(20);
    }
    sc(NR_close, fd, 0, 0, 0);
    g_keep_bsa_pid = 0; g_keep_client_if = 0; g_keep_conn_id = 0xFFFF;
}

static void c2_daemon_main(void) {
    g_t0_ms = now_ms();
    char mp[48]; long mk = 0;
    append(mp, &mk, "/proc/", 48); append_ul(mp, &mk, (unsigned long)g_im_pid, 48); append(mp, &mk, "/mem", 48);
    g_c2_mfd = sc(NR_openat, AT_FDCWD, (long)mp, O_RDONLY, 0);
    if (g_c2_mfd < 0) {
        log_line("c2: failed to open /proc/im/mem");
        return;
    }
    log_line("c2: daemon ready (bind Active Track On/Off to any Custom Key or use Setup menu)");
    unsigned long long last_toggle_ms = 0;
    for (;;) {
#ifdef ACTIVE_TRACK_MENU
        atmenu_poll_mode();
#endif
        int ev = c2_poll_state();
        if (ev < 0) {
            release_kept_gatt();
            log_line("c2: daemon exiting (superseded or im.elf gone)");
            break;
        }
        int start_now = 0;
        if (ev > 0) start_now = 1;
#ifdef ACTIVE_TRACK_MENU
        if (g_atmenu_onoff_req == 1) {
            g_atmenu_onoff_req = -1;
            start_now = 1;
        } else if (g_atmenu_onoff_req == 0) {
            g_atmenu_onoff_req = -1;
        }
#endif
        if (start_now) {
            unsigned long long now = now_ms();
            if (now >= last_toggle_ms + 300ULL) {
                last_toggle_ms = now;
                int is_ble = (ev > 0 && g_c2_ble_edge &&
                              (g_c2_ble_ev == 0x020f0052U || g_c2_ble_ev == 0x020f0053U));
                if (is_ble) {
                    /* Wait for the BLE remote button release (01 20 -> 0x020f0054) BEFORE taking
                     * bsa_server owner_ch=1, so Sony finishes the key-up + ATT response cleanly
                     * instead of getting stuck in 0x020f0053 repeat mode. */
                    unsigned long long w0 = now_ms();
                    int got_rel = 0;
                    while (now_ms() < w0 + 300ULL) {
                        int pev = c2_poll_state();
                        if (pev < 0) break;
                        if (g_c2_ble_ev == 0x020f0054U) {
                            got_rel = 1;
                            sleep_ms(30);
                            break;
                        }
                        sleep_ms(5);
                    }
                    g_c2_ble_ev = 0;
                    char wl[96]; long wk = 0;
                    append(wl, &wk, "c2: BLE_CUSTOM release wait=", 96);
                    append_ul(wl, &wk, (unsigned long)(now_ms() - w0), 96);
                    append(wl, &wk, got_rel ? "ms (OK)" : "ms (timeout)", 96);
                    log_line(wl);
                }
                log_line(is_ble ? "c2: toggle ON (BLE M/C1) -> starting tracking session"
                                : "c2: toggle ON (custom key) -> starting tracking session");
                run_probe();
                last_toggle_ms = now_ms();
                (void)c2_poll_state();
#ifdef ACTIVE_TRACK_MENU
                atmenu_poll_mode();
                g_atmenu_onoff_req = -1;
#endif
                log_line("c2: session ended -> idle, waiting for next toggle");
            }
        }
        sleep_ms(30);
    }
    if (g_c2_mfd >= 0) { sc(NR_close, g_c2_mfd, 0, 0, 0); g_c2_mfd = -1; }
}
#endif

__attribute__((constructor)) static void takeover_probe_ctor(void) {
#if STAGE >= 3
    {
        long tfd = sc(NR_openat, AT_FDCWD, (long)RESULT, O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (tfd >= 0) sc(NR_close, tfd, 0, 0, 0);
#if STAGE == 4 && !defined(TEST_GENTLE_NUDGE) && !defined(TEST_SWEEP) && !defined(NO_FACE_STREAM)
        g_im_pid = sc(NR_getpid, 0, 0, 0, 0);
        g_appfw_base = find_appfw_base_self();
#endif
        log_line("takeover_probe: ctor STAGE>=3 (fork)");
    }
#if STAGE == 4 && defined(C2_TOGGLE)
#ifdef ACTIVE_TRACK_MENU
    (void)atmenu_install_self(g_appfw_base);
#endif
    if (c2_install_hook_self(g_appfw_base) == 0) {
        g_c2_hook_ok = 1;
        if (spawn_worker(c2_daemon_main) < 0) {
            log_line("takeover_probe: fork failed");
        }
    }
#else
    if (spawn_worker(run_probe) < 0) {
        log_line("takeover_probe: fork failed");
    }
#endif
#else
    run_probe();
#endif
}
