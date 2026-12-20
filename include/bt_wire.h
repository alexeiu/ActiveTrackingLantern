/* C twin of uipc/bt_wire.py: the same envelope and bodies, little-endian, no libc. */
static inline long bt_put16(unsigned char *o, unsigned v) { o[0] = v & 0xFF; o[1] = (v >> 8) & 0xFF; return 2; }

static inline long bt_header(unsigned char *o, unsigned event, unsigned body_len) {
    bt_put16(o, event); bt_put16(o + 2, body_len); bt_put16(o + 4, 0); bt_put16(o + 6, 0);
    return 8;
}

static inline long bt_close_cmd(unsigned char *o, unsigned conn_id) {   /* 1708, body 2 bytes */
    long n = bt_header(o, 1708, 2);
    return n + bt_put16(o + n, conn_id);
}

static inline long bt_register_cmd(unsigned char *o, unsigned uuid16, unsigned client_if) {
    /* 1704, body 32 bytes = tBSA_BLE_CL_REGISTER: len@0 (=2), uuid16 @4, client_if @20, p_cback @24 (zeroed) */
    long n = bt_header(o, 1704, 32);
    for (int i = 0; i < 32; i++) o[n + i] = 0;
    bt_put16(o + n, 2);
    bt_put16(o + n + 4, uuid16);
    o[n + 20] = (unsigned char)client_if;
    return n + 32;
}

static inline long bt_open_cmd(unsigned char *o, unsigned client_if, const unsigned char *mac, unsigned is_direct) {
    /* 1706, body 8 bytes: client_if@0, bd_addr@1..6, is_direct@7 */
    long n = bt_header(o, 1706, 8);
    o[n] = (unsigned char)client_if;
    for (int i = 0; i < 6; i++) o[n + 1 + i] = mac[i];
    o[n + 7] = (unsigned char)is_direct;
    return n + 8;
}

static inline long bt_frame(unsigned char *o, unsigned event, const unsigned char *payload, long n) {
    /* uipc_cl_control_send framing: u16 LE (n+2), u16 LE event, then payload */
    bt_put16(o, (unsigned)(n + 2));
    bt_put16(o + 2, event);
    for (long i = 0; i < n; i++) o[4 + i] = payload[i];
    return 4 + n;
}

static inline long bt_enable_cmd(unsigned char *o) {   /* 1700, body = tBSA_BLE_ENABLE, 4 bytes (dummy int) */
    long n = bt_header(o, 1700, 4);
    for (int i = 0; i < 4; i++) o[n + i] = 0;
    return n + 4;
}

/* Bodies only (no BT_HDR). bsa_send_receive_message frames them as u16(n+2), u16 msgid, body. */
static inline long bt_body_enable(unsigned char *o) {                 /* tBSA_BLE_ENABLE: 4 bytes */
    for (int i = 0; i < 4; i++) o[i] = 0;
    return 4;
}
static inline long bt_body_register(unsigned char *o, unsigned uuid16, unsigned client_if) {  /* tBSA_BLE_CL_REGISTER: 32 bytes */
    for (int i = 0; i < 32; i++) o[i] = 0;
    bt_put16(o, 2);
    bt_put16(o + 4, uuid16);
    o[20] = (unsigned char)client_if;
    return 32;
}
static inline long bt_bsa_frame(unsigned char *o, unsigned msgid, const unsigned char *body, long n) {
    bt_put16(o, (unsigned)(n + 2));
    bt_put16(o + 2, msgid);
    for (long i = 0; i < n; i++) o[4 + i] = body[i];
    return 4 + n;
}

static inline long bt_body_deregister(unsigned char *o, unsigned client_if) { /* tBSA_BLE_CL_DEREGISTER: 1 byte */
    o[0] = (unsigned char)client_if;
    return 1;
}

static inline long bt_body_open(unsigned char *o, unsigned client_if, const unsigned char *mac, unsigned is_direct) {
    /* tBSA_BLE_CL_OPEN: 8 bytes */
    o[0] = (unsigned char)client_if;
    for (int i = 0; i < 6; i++) o[1 + i] = mac[i];
    o[7] = (unsigned char)(is_direct ? 1 : 0);
    return 8;
}

static inline long bt_body_close(unsigned char *o, unsigned conn_id) { /* tBSA_BLE_CL_CLOSE: 2 bytes */
    bt_put16(o, conn_id);
    return 2;
}

static inline void bt_fill_char_id(unsigned char *o, unsigned srvc16, unsigned char16, unsigned char inst_id) {
    /* tBTA_GATTC_CHAR_ID: 52 bytes (srvc_id@0 [28 bytes], char_id@28 [24 bytes]) */
    for (int i = 0; i < 52; i++) o[i] = 0;
    bt_put16(o + 0, 2);
    bt_put16(o + 4, srvc16);
    o[24] = 1; /* srvc_id.is_primary */
    bt_put16(o + 28, 2);
    bt_put16(o + 32, char16);
    o[48] = inst_id;
}

static inline long bt_body_search(unsigned char *o, unsigned conn_id, unsigned uuid16) {
    /* tBSA_BLE_CL_SEARCH: 24 bytes (conn_id@0, uuid@4; uuid16==0 => discover all services) */
    for (int i = 0; i < 24; i++) o[i] = 0;
    bt_put16(o + 0, conn_id);
    if (uuid16 != 0) {
        bt_put16(o + 4, 2);
        bt_put16(o + 8, uuid16);
    }
    return 24;
}

static inline long bt_body_notifreg(unsigned char *o, unsigned client_if, unsigned srvc16, unsigned char16, const unsigned char *mac) {
    /* tBSA_BLE_CL_NOTIFREG: 64 bytes (client_if@0, notification_id@4 [52], bd_addr@56 [6]) */
    for (int i = 0; i < 64; i++) o[i] = 0;
    o[0] = (unsigned char)client_if;
    bt_fill_char_id(o + 4, srvc16, char16, 0);
    for (int i = 0; i < 6; i++) o[56 + i] = mac[i];
    return 64;
}

static inline long bt_body_notifdereg(unsigned char *o, unsigned client_if, unsigned srvc16, unsigned char16, const unsigned char *mac) {
    /* tBSA_BLE_CL_NOTIFDEREG (msgid=1714 / 0x6b2): identical 64-byte layout to NOTIFREG */
    return bt_body_notifreg(o, client_if, srvc16, char16, mac);
}

static inline long bt_body_write(unsigned char *o, unsigned conn_id, unsigned srvc16, unsigned char16,
                          unsigned write_type, const unsigned char *val, unsigned len) {
    /* tBSA_BLE_CL_WRITE: 244 bytes */
    if (len > 100) len = 100;
    for (int i = 0; i < 244; i++) o[i] = 0;
    bt_put16(o + 0, conn_id);
    bt_fill_char_id(o + 4, srvc16, char16, 0);
    o[56] = (unsigned char)write_type; /* 1=WRITE_NO_RSP, 2=WRITE */
    bt_put16(o + 58, len);
    bt_put16(o + 60, 0); /* offset */
    for (unsigned i = 0; i < len; i++) o[62 + i] = val[i];
    return 244;
}

static inline long bt_body_write_descr(unsigned char *o, unsigned conn_id, unsigned srvc16, unsigned char16,
                                unsigned descr16, unsigned write_type, const unsigned char *val, unsigned len) {
    /* tBSA_BLE_CL_WRITE with descr=1 (e.g. CCCD 0x2902): 244 bytes */
    long n = bt_body_write(o, conn_id, srvc16, char16, write_type, val, len);
    bt_fill_char_id(o + 0xa4, srvc16, char16, 0);
    bt_put16(o + 0xd8, 2);
    bt_put16(o + 0xdc, descr16);
    o[0xec] = 0; /* descr inst_id */
    o[0xf0] = 1; /* descr = 1 */
    return n;
}

static inline long bt_body_disc_start(unsigned char *o, unsigned duration_1280ms, unsigned char inq_mode, unsigned char update) {
    /* tBSA_DISC_START verified against bsa_sv_disc_hdlr (0x4c1fb8, msgid=200): 40 bytes */
    for (int i = 0; i < 40; i++) o[i] = 0;
    if (duration_1280ms < 1) duration_1280ms = 1;
    if (duration_1280ms > 0x2f) duration_1280ms = 0x2f; /* bsa_sv_disc_hdlr rejects 0 and 0x30 */
    o[0x00] = (unsigned char)duration_1280ms; /* -> BTA_DM_INQ.duration */
    o[0x20] = inq_mode;                       /* -> BTA_DM_INQ.mode (0x10 = BLE-only general) */
    o[0x24] = (update <= 2) ? update : 1;     /* -> update mode (1 = BSA_DISC_UPDATE_ANY) */
    return 40;
}

static inline long bt_body_disc_abort(unsigned char *o) {
    /* tBSA_DISC_ABORT (msgid=201): 4 bytes */
    for (int i = 0; i < 4; i++) o[i] = 0;
    return 4;
}

static inline long bt_body_cache_load(unsigned char *o, unsigned conn_id, const unsigned char *mac,
                                      unsigned more, unsigned num_attr) {
    /* tBSA_BLE_CL_CACHE_LOAD (msgid=1715): 296 bytes (0x128), verified from BSA_BleClCacheLoad & 0x4e8000 */
    for (int i = 0; i < 296; i++) o[i] = 0;
    bt_put16(o + 0, more);
    bt_put16(o + 2, num_attr);
    bt_put16(o + 6, conn_id);
    for (int i = 0; i < 6; i++) o[8 + i] = mac[i];
    return 296;
}

