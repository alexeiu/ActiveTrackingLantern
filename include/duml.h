/* duml.h — DJI DUML frame encoder for RS-series gimbals (1:1 C port of tools/duml.py).
 * Pure C, no libc/libm required (-nostdlib -ffreestanding safe). */
#pragma once

static unsigned char duml_crc8(const unsigned char *data, unsigned long len) {
    unsigned char c = 0x77;
    for (unsigned long i = 0; i < len; i++) {
        c ^= data[i];
        for (int b = 0; b < 8; b++) {
            c = (c & 1) ? (unsigned char)((c >> 1) ^ 0x8C) : (unsigned char)(c >> 1);
        }
    }
    return c;
}

static unsigned short duml_crc16(const unsigned char *data, unsigned long len) {
    unsigned short c = 0x3692;
    for (unsigned long i = 0; i < len; i++) {
        unsigned short x = (unsigned short)((c ^ data[i]) & 0xFF);
        for (int b = 0; b < 8; b++) {
            x = (x & 1) ? (unsigned short)((x >> 1) ^ 0x8408) : (unsigned short)(x >> 1);
        }
        c = (unsigned short)((c >> 8) ^ x);
    }
    return c;
}

static unsigned long duml_encode(unsigned char *out,
                                 unsigned char cmd_set,
                                 unsigned char cmd_id,
                                 const unsigned char *payload,
                                 unsigned long payload_len,
                                 unsigned short seq,
                                 int want_reply) {
    unsigned long total = 13UL + payload_len;
    unsigned short ver_len = (unsigned short)((1U << 10) | (total & 0x3FFU));
    out[0] = 0x55;
    out[1] = (unsigned char)(ver_len & 0xFF);
    out[2] = (unsigned char)((ver_len >> 8) & 0xFF);
    out[3] = duml_crc8(out, 3);
    out[4] = 0x02;
    out[5] = 0x04;
    out[6] = (unsigned char)(seq & 0xFF);
    out[7] = (unsigned char)((seq >> 8) & 0xFF);
    out[8] = want_reply ? 0x03 : 0x00;
    out[9] = cmd_set;
    out[10] = cmd_id;
    for (unsigned long i = 0; i < payload_len; i++) {
        out[11 + i] = payload[i];
    }
    unsigned short c16 = duml_crc16(out, 11 + payload_len);
    out[11 + payload_len] = (unsigned char)(c16 & 0xFF);
    out[12 + payload_len] = (unsigned char)((c16 >> 8) & 0xFF);
    return total;
}

static void duml_put_le16_i(unsigned char *o, int v) {
    if (v < -32768) v = -32768;
    if (v > 32767) v = 32767;
    unsigned short u = (unsigned short)(v & 0xFFFF);
    o[0] = (unsigned char)(u & 0xFF);
    o[1] = (unsigned char)((u >> 8) & 0xFF);
}

static void duml_speed_payload(unsigned char *out7, int yaw, int roll, int pitch, unsigned char ctrl) {
    /* ControlGimbalSpeed (cmd set 0x04, id 0x0C): raw units ~0.1 deg/s */
    duml_put_le16_i(out7 + 0, yaw);
    duml_put_le16_i(out7 + 2, roll);
    duml_put_le16_i(out7 + 4, pitch);
    out7[6] = ctrl;
}

static unsigned long duml_speed_frame(unsigned char *out,
                                      int yaw, int roll, int pitch,
                                      unsigned short seq, int want_reply) {
    unsigned char pay[7];
    duml_speed_payload(pay, yaw, roll, pitch, 0x80);
    return duml_encode(out, 0x04, 0x0C, pay, 7, seq, want_reply);
}

static unsigned long duml_battery_query_frame(unsigned char *out, unsigned short seq) {
    /* Benign read-only query: cmd_set=0x0D (battery), cmd_id=0x02, empty payload */
    return duml_encode(out, 0x0D, 0x02, (const unsigned char *)0, 0, seq, 1);
}

static unsigned long duml_frame_len(const unsigned char *buf, unsigned long avail) {
    if (avail < 13UL || buf[0] != 0x55) return 0;
    unsigned long len = (unsigned long)buf[1] | (((unsigned long)buf[2] & 3UL) << 8);
    if (len < 13UL || len > avail) return 0;
    return len;
}

static int duml_frame_crc_ok(const unsigned char *frame, unsigned long len) {
    if (len < 13UL || frame[0] != 0x55) return 0;
    if (duml_crc8(frame, 3) != frame[3]) return 0;
    unsigned short got16 = (unsigned short)((unsigned)frame[len - 2] | ((unsigned)frame[len - 1] << 8));
    return duml_crc16(frame, len - 2) == got16;
}

