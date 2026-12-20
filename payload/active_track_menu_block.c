/* active_track_menu_block.c — Standalone freestanding PIC ARM64 callback block (v3) for
 * three native Sony ZV-E1 fw 2.02 menu items (all English, RAM-only, zero coprocessor writes):
 *
 *   Menu 1 (Leaf 1013 @ 0x54e2ea8, "Active Track Target", Custom Key slot 4):
 *     0 = "Touch + Subject" (row 3095)
 *     1 = "Touch Only"      (row 3096)
 *     2 = "Subject Only"    (row 3097)
 *
 *   Menu 2 (Leaf 1016 @ 0x54e3aa8, "Active Track Speed"):
 *     0 = "Slow"            (row 3107)
 *     1 = "Standard"        (row 3108, default)
 *     2 = "Fast"            (row 3109)
 *
 *   Menu 3 (Leaf 1014 @ 0x54eb8b0, "Active Track On/Off", Custom Key slot 5, ev=0x2160070):
 *     0 = "Off"             (row 3098, default)
 *     1 = "On"              (row 3099)
 *
 * Compiled via tools/build_active_track_menu.py into payload/active_track_menu_blob.h.
 */
typedef unsigned long u64;
typedef unsigned int u32;

typedef void *(*dlsym_t)(void *handle, const char *name);
typedef int (*mktext_t)(void *table, const char *text, void *record_ptr);

#define ATMENU_MAGIC       0x41544d4eu /* "ATMN" */
#define ATMENU_VERSION     3u
#define ATMENU_STATES      3u
#define ATMENU_ONOFF_N     2u
#define ATMENU_NLABELS     11u

/* Verified ZV-E1 fw 2.02 offsets */
#define APPFW_DLSYM       0x17de7c0UL
#define LIBOBJ_INST       0x174428UL
#define LIBOBJ_MKTEXT     0x123a58UL
#define LIBOBJ_IMPL       0x2eb9a0UL

struct atmenu_hdr {
    u32 magic;
    u32 version;
    u64 base;           /* +0x08: appFw.so load base (filled by installer) */
    u64 data;           /* +0x10: RW data page VA (filled by installer) */
    u32 e_avail;        /* +0x18: atrack_avail */
    u32 e_cond;         /* +0x1c: atrack_cond */
    u32 e_get;          /* +0x20: atrack_get (Menu 1 Target) */
    u32 e_set;          /* +0x24: atrack_set (Menu 1 Target) */
    u32 e_commit;       /* +0x28: atrack_commit (Menu 1 Target) */
    u32 e_spd_get;      /* +0x2c: atrack_spd_get (Menu 2 Speed) */
    u32 e_spd_set;      /* +0x30: atrack_spd_set (Menu 2 Speed) */
    u32 e_spd_commit;   /* +0x34: atrack_spd_commit (Menu 2 Speed) */
    u32 e_onoff_get;    /* +0x38: atrack_onoff_get (Menu 3 On/Off) */
    u32 e_onoff_set;    /* +0x3c: atrack_onoff_set (Menu 3 On/Off) */
    u32 e_onoff_commit; /* +0x40: atrack_onoff_commit (Menu 3 On/Off) */
    u32 pad;
};

struct atmenu_data {
    u32 magic;                    /* +0x00 */
    u32 version;                  /* +0x04 */
    u32 target_mode;              /* +0x08: 0=Touch+Subject, 1=Touch Only, 2=Subject Only */
    u32 staged;                   /* +0x0c */
    u32 gets;                     /* +0x10 */
    u32 commits;                  /* +0x14 */
    u32 speed_mode;               /* +0x18: 0=Slow, 1=Standard, 2=Fast */
    u32 staged2;                  /* +0x1c */
    u32 gets2;                    /* +0x20 */
    u32 commits2;                 /* +0x24 */
    u32 onoff_mode;               /* +0x28: 0=Off, 1=On */
    u32 staged3;                  /* +0x2c */
    u32 gets3;                    /* +0x30 */
    u32 commits3;                 /* +0x34 */
    u32 label_state;              /* +0x38: 0=untried, 9=busy, 1=ok, 2..5=err */
    u32 pad;                      /* +0x3c */
    u32 label_ids[ATMENU_NLABELS];/* +0x40..+0x6b */
    u32 pad2;                     /* +0x6c */
    u64 rec[2 * ATMENU_NLABELS];  /* +0x70: 11 RecordPtrs (16B each), kept alive */
};

struct atmenu_label {
    u32 obj_va;
    u32 text_off;
    u32 help_off;
    u32 stock_text;
    u32 stock_help;
    char text[24];
};

__attribute__((section(".text.0hdr"), used))
static const volatile struct atmenu_hdr H = {
    ATMENU_MAGIC, ATMENU_VERSION, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
};

static const u32 ALIAS_TGT[ATMENU_STATES]   = { 3095u, 3096u, 3097u };
static const u32 ALIAS_SPD[ATMENU_STATES]   = { 3107u, 3108u, 3109u };
static const u32 ALIAS_ONOFF[ATMENU_ONOFF_N]= { 3098u, 3099u };

static const struct atmenu_label LABELS[ATMENU_NLABELS] = {
    /* Menu 1: Active Track Target (Leaf 1013 + rows 3095..3097) */
    { 0x54e2ea8u, 0x00u, 0x0cu, 0x021c6e17u, 0x021c6e16u, "Active Track Target" },
    { 0x54818c0u, 0x04u, 0x0cu, 0x021c6e1au, 0x021c6e0fu, "Touch + Subject"     },
    { 0x5481978u, 0x04u, 0x0cu, 0x021c6e1cu, 0x021c6e18u, "Touch Only"          },
    { 0x5481a30u, 0x04u, 0x0cu, 0x021c6e1bu, 0x021c6e09u, "Subject Only"        },
    /* Menu 2: Active Track Speed (Leaf 1016 + rows 3107..3109) */
    { 0x54e3aa8u, 0x00u, 0x0cu, 0x0200883fu, 0x0200883bu, "Active Track Speed"  },
    { 0x54c60f8u, 0x04u, 0x0cu, 0x021c63c2u, 0x0200883cu, "Slow"                },
    { 0x54c61b0u, 0x04u, 0x0cu, 0x021c63c4u, 0x0200883eu, "Standard"            },
    { 0x54c6268u, 0x04u, 0x0cu, 0x02008848u, 0x021c63bfu, "Fast"                },
    /* Menu 3: Active Track On/Off (Leaf 1014 + rows 3098..3099, bindable Custom Key) */
    { 0x54eb8b0u, 0x00u, 0x0cu, 0x021c63c9u, 0x021c63c6u, "Active Track On/Off" },
    { 0x54bf900u, 0x04u, 0x0cu, 0x0200a024u, 0x021c63c8u, "Off"                 },
    { 0x54bf9b8u, 0x04u, 0x0cu, 0x0200a00fu, 0x021c63c7u, "On"                  },
};

static const u32 G_INST[7] = {
    0xf0000ba0u, 0xf944d000u, 0xf100001fu, 0xf0000ba0u,
    0x9126a000u, 0x9a9f1000u, 0xd65f03c0u
};

static const u32 G_MKTEXT[8] = {
    0xa9bb7bfdu, 0x910003fdu, 0xa90153f3u, 0xaa0003f4u,
    0xaa0103e0u, 0xa9025bf5u, 0xaa0103f5u, 0xaa0203f6u
};

#define FN(type, off) ((type)(H.base + (off)))
#define DATA()        ((volatile struct atmenu_data *)H.data)

static inline long sc1(long n, long a) {
    register long x8 __asm__("x8") = n, x0 __asm__("x0") = a;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8) : "memory", "cc");
    return x0;
}

static inline long sc3(long n, long a, long b, long c) {
    register long x8 __asm__("x8") = n, x0 __asm__("x0") = a, x1 __asm__("x1") = b, x2 __asm__("x2") = c;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2) : "memory", "cc");
    return x0;
}

static inline long sc4(long n, long a, long b, long c, long d) {
    register long x8 __asm__("x8") = n, x0 __asm__("x0") = a, x1 __asm__("x1") = b, x2 __asm__("x2") = c, x3 __asm__("x3") = d;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2), "r"(x3) : "memory", "cc");
    return x0;
}

__attribute__((noinline)) static u32 label_make(void) {
    static const char s_inst[] = "_ZN2ux6resmgr15ResourceManager15sys_getInstanceEv";
    static const char s_pm[] __attribute__((aligned(8))) = "/proc/self/mem";
    volatile struct atmenu_data *d = DATA();

    u64 a = (u64)FN(dlsym_t, APPFW_DLSYM)(0, s_inst);
    u64 lb = a - LIBOBJ_INST;
    if (!a || (lb & 0xfffUL)) return 2u;

    for (u32 k = 0; k < 7u; k++)
        if (((const volatile u32 *)(lb + LIBOBJ_INST))[k] != G_INST[k]) return 2u;
    for (u32 k = 0; k < 8u; k++)
        if (((const volatile u32 *)(lb + LIBOBJ_MKTEXT))[k] != G_MKTEXT[k]) return 2u;

    u64 impl = *(const volatile u64 *)(lb + LIBOBJ_IMPL);
    u64 table = impl ? *(const volatile u64 *)(impl + 0x20UL) : 0UL;
    if (!table) return 3u;

    for (u32 k = 0; k < ATMENU_NLABELS; k++) {
        u64 obj = H.base + (u64)LABELS[k].obj_va;
        u32 t = *(const volatile u32 *)(obj + (u64)LABELS[k].text_off);
        u32 h = *(const volatile u32 *)(obj + (u64)LABELS[k].help_off);
        if (!(t == LABELS[k].stock_text || (t >> 24) == 1u) ||
            !(h == LABELS[k].stock_help || (h >> 24) == 1u)) return 4u;
    }

    long fd = sc3(56, -100, (long)s_pm, 2);
    if (fd < 0) return 5u;

    u32 code = 1u;
    for (u32 k = 0; k < ATMENU_NLABELS && code == 1u; k++) {
        int id = ((mktext_t)(lb + LIBOBJ_MKTEXT))((void *)table, LABELS[k].text, (void *)&d->rec[2u * k]);
        if (id == -1 || ((u32)id >> 24) != 1u) { code = 3u; break; }
        d->label_ids[k] = (u32)id;
        volatile u32 v = (u32)id;
        u64 obj = H.base + (u64)LABELS[k].obj_va;
        if (sc4(68, fd, (long)&v, 4, (long)(obj + (u64)LABELS[k].text_off)) != 4 ||
            sc4(68, fd, (long)&v, 4, (long)(obj + (u64)LABELS[k].help_off)) != 4) {
            code = 5u;
        }
    }
    sc1(57, fd);
    return code;
}

static void ensure_labels(void) {
    volatile struct atmenu_data *d = DATA();
    if (d->label_state) return;
    d->label_state = 9u;
    d->label_state = label_make();
}

u32 atrack_avail(void) {
    ensure_labels();
    return 0u;
}

u32 atrack_cond(void) {
    return 1u;
}

/* ---- Menu 1: Active Track Target (Leaf 1013, aliases 3095..3097) ---- */
u32 atrack_get(void) {
    volatile struct atmenu_data *d = DATA();
    ensure_labels();
    u32 s = d->staged;
    d->gets++;
    if (s) return s - 1u;
    u32 m = d->target_mode;
    return m < ATMENU_STATES ? m : 0u;
}

void atrack_set(u32 raw) {
    ensure_labels();
    if (raw < ATMENU_STATES) DATA()->staged = raw + 1u;
}

u32 atrack_commit(u32 alias) {
    volatile struct atmenu_data *d = DATA();
    ensure_labels();
    u32 t = 99u;
    for (u32 k = 0; k < ATMENU_STATES; k++) {
        if (ALIAS_TGT[k] == alias) t = k;
    }
    d->staged = 0u;
    d->commits++;
    if (t >= ATMENU_STATES) return 0u;
    d->target_mode = t;
    return 1u;
}

/* ---- Menu 2: Active Track Speed (Leaf 1016, aliases 3107..3109) ---- */
u32 atrack_spd_get(void) {
    volatile struct atmenu_data *d = DATA();
    ensure_labels();
    u32 s = d->staged2;
    d->gets2++;
    if (s) return s - 1u;
    u32 m = d->speed_mode;
    return m < ATMENU_STATES ? m : 1u;
}

void atrack_spd_set(u32 raw) {
    ensure_labels();
    if (raw < ATMENU_STATES) DATA()->staged2 = raw + 1u;
}

u32 atrack_spd_commit(u32 alias) {
    volatile struct atmenu_data *d = DATA();
    ensure_labels();
    u32 t = 99u;
    for (u32 k = 0; k < ATMENU_STATES; k++) {
        if (ALIAS_SPD[k] == alias) t = k;
    }
    d->staged2 = 0u;
    d->commits2++;
    if (t >= ATMENU_STATES) return 0u;
    d->speed_mode = t;
    return 1u;
}

/* ---- Menu 3: Active Track On/Off (Leaf 1014, aliases 3098=Off, 3099=On) ---- */
u32 atrack_onoff_get(void) {
    volatile struct atmenu_data *d = DATA();
    ensure_labels();
    u32 s = d->staged3;
    d->gets3++;
    if (s) return s - 1u;
    u32 m = d->onoff_mode;
    return m < ATMENU_ONOFF_N ? m : 0u;
}

void atrack_onoff_set(u32 raw) {
    ensure_labels();
    if (raw < ATMENU_ONOFF_N) DATA()->staged3 = raw + 1u;
}

u32 atrack_onoff_commit(u32 alias) {
    volatile struct atmenu_data *d = DATA();
    ensure_labels();
    u32 t = 99u;
    for (u32 k = 0; k < ATMENU_ONOFF_N; k++) {
        if (ALIAS_ONOFF[k] == alias) t = k;
    }
    d->staged3 = 0u;
    d->commits3++;
    if (t >= ATMENU_ONOFF_N) return 0u;
    d->onoff_mode = t;
    return 1u;
}
