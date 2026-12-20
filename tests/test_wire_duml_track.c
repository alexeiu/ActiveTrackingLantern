/* Host verification suite for bt_wire.h, duml.h, and track_ctrl.h.
 * Compile & run locally: gcc -Wall -Wextra -Werror tests/test_wire_duml_track.c -o /tmp/test_zve1 && /tmp/test_zve1 */
#include <assert.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>

#include "../include/bt_wire.h"
#include "../include/duml.h"
#include "../include/track_ctrl.h"
#include "../include/zve1_bsa_types.h"

static void test_wire_layouts(void) {
    unsigned char buf[256];
    const unsigned char mac[6] = {0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff};

    /* Verify sizes match bsa_server DWARF structs */
    assert(bt_body_deregister(buf, 3) == sizeof(tBSA_BLE_CL_DEREGISTER));
    assert(bt_body_open(buf, 3, mac, 1) == sizeof(tBSA_BLE_CL_OPEN));
    assert(bt_body_close(buf, 0x1234) == sizeof(tBSA_BLE_CL_CLOSE));
    assert(bt_body_search(buf, 7, 0xFFF0) == sizeof(tBSA_BLE_CL_SEARCH));
    assert(bt_body_notifreg(buf, 5, 0xFFF0, 0xFFF4, mac) == sizeof(tBSA_BLE_CL_NOTIFREG));
    assert(bt_body_notifdereg(buf, 5, 0xFFF0, 0xFFF4, mac) == sizeof(tBSA_BLE_CL_NOTIFREG));
    assert(bt_body_write(buf, 9, 0xFFF0, 0xFFF5, 1, (const unsigned char *)"abc", 3) == sizeof(tBSA_BLE_CL_WRITE));

    /* Verify exact byte offsets inside tBSA_BLE_CL_SEARCH (24 bytes) */
    bt_body_search(buf, 0x1234, 0xFFF0);
    tBSA_BLE_CL_SEARCH *s = (tBSA_BLE_CL_SEARCH *)buf;
    assert(s->conn_id == 0x1234);
    assert(s->uuid.len == 2);
    assert(s->uuid.uu.uuid16 == 0xFFF0);

    /* Verify exact byte offsets inside tBSA_BLE_CL_NOTIFREG (64 bytes) */
    bt_body_notifreg(buf, 5, 0xFFF0, 0xFFF4, mac);
    tBSA_BLE_CL_NOTIFREG *nr = (tBSA_BLE_CL_NOTIFREG *)buf;
    assert(nr->client_if == 5);
    assert(nr->notification_id.srvc_id.id.uuid.len == 2);
    assert(nr->notification_id.srvc_id.id.uuid.uu.uuid16 == 0xFFF0);
    assert(nr->notification_id.srvc_id.is_primary == 1);
    assert(nr->notification_id.char_id.uuid.len == 2);
    assert(nr->notification_id.char_id.uuid.uu.uuid16 == 0xFFF4);
    assert(memcmp(nr->bd_addr, mac, 6) == 0);

    /* Verify exact byte offsets inside tBSA_BLE_CL_WRITE (244 bytes) */
    const unsigned char payload[4] = {0x55, 0x0d, 0x04, 0x33};
    bt_body_write(buf, 9, 0xFFF0, 0xFFF5, 1, payload, 4);
    tBSA_BLE_CL_WRITE *w = (tBSA_BLE_CL_WRITE *)buf;
    assert(w->conn_id == 9);
    assert(w->char_id.srvc_id.id.uuid.uu.uuid16 == 0xFFF0);
    assert(w->char_id.srvc_id.is_primary == 1);
    assert(w->char_id.char_id.uuid.uu.uuid16 == 0xFFF5);
    assert(w->write_type == 1);
    assert(w->len == 4);
    assert(w->offset == 0);
    assert(memcmp(w->value, payload, 4) == 0);
    assert(w->descr == 0);

    /* Verify bt_body_search(..., 0) and bt_body_write_descr(..., 0x2902) */
    bt_body_search(buf, 0x1234, 0);
    assert(s->conn_id == 0x1234 && s->uuid.len == 0);

    const unsigned char cccd[2] = {0x01, 0x00};
    assert(bt_body_write_descr(buf, 9, 0xFFF0, 0xFFF4, 0x2902, 2, cccd, 2) == sizeof(tBSA_BLE_CL_WRITE));
    assert(w->conn_id == 9);
    assert(w->write_type == 2);
    assert(w->len == 2 && w->value[0] == 1 && w->value[1] == 0);
    assert(w->descr == 1);
    assert(w->descr_id.char_id.srvc_id.id.uuid.uu.uuid16 == 0xFFF0);
    assert(w->descr_id.char_id.char_id.uuid.uu.uuid16 == 0xFFF4);
    assert(w->descr_id.descr_id.uuid.len == 2);
    assert(w->descr_id.descr_id.uuid.uu.uuid16 == 0x2902);

    /* Verify bt_bsa_frame envelope length & msgid */
    unsigned char fbuf[320];
    long fn = bt_bsa_frame(fbuf, 1704, buf, 32);
    assert(fn == 36);
    assert(fbuf[0] == 34 && fbuf[1] == 0);
    assert(fbuf[2] == (1704 & 0xFF) && fbuf[3] == (1704 >> 8));

    /* Verify bt_body_enable, bt_body_register, and BT_HDR helpers */
    assert(bt_body_enable(buf) == 4);
    assert(buf[0] == 0 && buf[1] == 0 && buf[2] == 0 && buf[3] == 0);
    assert(bt_body_register(buf, 0xFE01, 2) == 32);
    assert(buf[0] == 2 && buf[4] == 0x01 && buf[5] == 0xFE && buf[20] == 2);
    assert(bt_enable_cmd(fbuf) == 12);
    assert(bt_register_cmd(fbuf, 0xFE01, 2) == 40);
    assert(bt_open_cmd(fbuf, 1, mac, 1) == 16);
    assert(bt_close_cmd(fbuf, 0x1234) == 10);
    assert(bt_frame(fbuf, 1700, buf, 4) == 8);

    /* Verify BSA_DiscStart (40B) and BSA_DiscAbort (4B) */
    assert(bt_body_disc_start(buf, 4, 0x10, 1) == 40);
    assert(buf[0x00] == 4 && buf[0x14] == 0 && buf[0x1c] == 0 && buf[0x20] == 0x10 && buf[0x24] == 1 && buf[0x25] == 0);
    assert(bt_body_disc_start(buf, 0x30, 0x10, 1) == 40 && buf[0x00] == 0x2f);
    assert(bt_body_disc_abort(buf) == 4);

    /* Verify BSA_BleClCacheLoad (msgid=1715, 296B) */
    unsigned char clbuf[300];
    assert(bt_body_cache_load(clbuf, 0x0004, mac, 0, 0) == 296);
    assert(clbuf[0] == 0 && clbuf[1] == 0 && clbuf[2] == 0 && clbuf[3] == 0);
    assert(clbuf[6] == 4 && clbuf[7] == 0);
    assert(memcmp(clbuf + 8, mac, 6) == 0);
    assert(bt_bsa_frame(fbuf, 1715, clbuf, 296) == 300);
    assert(fbuf[0] == (298 & 0xFF) && fbuf[1] == (298 >> 8));
}

static void test_duml_vectors(void) {
    /* Exact self-test vector from tools/duml.py */
    const unsigned char want[20] = {
        0x55, 0x14, 0x04, 0x6d, 0x02, 0x04, 0x00, 0x04, 0x03, 0x04,
        0x0c, 0xc8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80, 0x87, 0x94
    };
    unsigned char frame[32];
    unsigned long n = duml_speed_frame(frame, 200, 0, 0, 0x400, 1);
    assert(n == 20);
    assert(memcmp(frame, want, 20) == 0);

    /* Battery query frame CRC sanity */
    unsigned long bn = duml_battery_query_frame(frame, 1);
    assert(bn == 13);
    assert(frame[0] == 0x55);
    assert(frame[3] == duml_crc8(frame, 3));
    assert(duml_frame_len(frame, bn) == 13);
    assert(duml_frame_crc_ok(frame, 13) == 1);

    /* Stacked DUML frames inside one BLE notification (as seen on RS 3 Mini 0xFFF4) */
    unsigned char stacked[64];
    unsigned long n1 = duml_speed_frame(stacked, 200, 0, 0, 0x400, 1);
    unsigned long n2 = duml_battery_query_frame(stacked + n1, 0x401);
    unsigned long tot = n1 + n2;
    assert(tot == 33);
    unsigned long pos = 0;
    int count = 0;
    while (pos < tot) {
        unsigned long dl = duml_frame_len(stacked + pos, tot - pos);
        assert(dl > 0);
        assert(duml_frame_crc_ok(stacked + pos, dl) == 1);
        pos += dl;
        count++;
    }
    assert(count == 2 && pos == tot);
    stacked[n1 + n2 - 1] ^= 0xFF;
    assert(duml_frame_crc_ok(stacked + n1, n2) == 0);
    assert(duml_frame_len(stacked + n1, n2 - 1) == 0);
}

static void test_track_controller(void) {
    TrackCtrl c;
    track_init(&c);

    /* 1. Starts disarmed: never emits motion even with off-center target */
    TrackOutput o = track_step(&c, 1000, 1, TRACK_Q16_CENTER + 10000, TRACK_Q16_CENTER);
    assert(o.send == 0);

    /* 2. Armed + deadzone suppresses tiny jitter */
    track_arm(&c, 1000);
    o = track_step(&c, 1020, 1, TRACK_Q16_CENTER + 200, TRACK_Q16_CENTER - 200);
    assert(o.send == 0);

    /* 3. Armed + target outside deadzone commands clamped motion */
    o = track_step(&c, 1040, 1, TRACK_Q16_CENTER + 32768, TRACK_Q16_CENTER);
    assert(o.send == 1);
    assert(o.yaw > 0 && o.yaw <= c.max_speed);
    assert(o.pitch == 0);

    /* 4. Disarm while moving emits single zero frame */
    track_disarm(&c);
    o = track_step(&c, 1050, 1, TRACK_Q16_CENTER + 32768, TRACK_Q16_CENTER);
    assert(o.send == 1 && o.yaw == 0 && o.pitch == 0);
    track_arm(&c, 1060);

    /* 5. Watchdog: 300ms without target emits STOP ONCE, then stays silent */
    o = track_step(&c, 1080, 1, TRACK_Q16_CENTER + 20000, TRACK_Q16_CENTER);
    assert(o.send == 1 && o.yaw > 0);
    o = track_step(&c, 1380, 0, 0, 0);
    assert(o.send == 1 && o.yaw == 0 && o.pitch == 0);
    o = track_step(&c, 1400, 0, 0, 0);
    assert(o.send == 0);

    /* 6. E-Stop while moving disarms and emits one zero frame */
    o = track_step(&c, 1420, 1, TRACK_Q16_CENTER + 15000, TRACK_Q16_CENTER);
    assert(o.send == 1 && o.yaw > 0);
    track_estop(&c);
    o = track_step(&c, 1440, 1, TRACK_Q16_CENTER + 15000, TRACK_Q16_CENTER);
    assert(o.send == 1 && o.yaw == 0 && o.pitch == 0);
    o = track_step(&c, 1460, 1, TRACK_Q16_CENTER + 15000, TRACK_Q16_CENTER);
    assert(o.send == 0);
}

static void test_orientation_mapping(void) {
    int tx = 0, ty = 0;

    /* Hysteresis & buckets */
    assert(track_orient_update(TRACK_ORIENT_PORTRAIT_RIGHT, -90) == TRACK_ORIENT_PORTRAIT_RIGHT);
    assert(track_orient_update(TRACK_ORIENT_PORTRAIT_RIGHT, -45) == TRACK_ORIENT_PORTRAIT_RIGHT); /* hysteresis hold */
    assert(track_orient_update(TRACK_ORIENT_PORTRAIT_RIGHT, 0)   == TRACK_ORIENT_LANDSCAPE);
    assert(track_orient_update(TRACK_ORIENT_LANDSCAPE, 45)       == TRACK_ORIENT_LANDSCAPE);      /* hysteresis hold */
    assert(track_orient_update(TRACK_ORIENT_LANDSCAPE, 90)       == TRACK_ORIENT_PORTRAIT_LEFT);
    assert(track_orient_update(TRACK_ORIENT_LANDSCAPE, 180)      == TRACK_ORIENT_UPSIDE_DOWN);
    assert(track_orient_update(TRACK_ORIENT_LANDSCAPE, -180)     == TRACK_ORIENT_UPSIDE_DOWN);
    assert(track_orient_update(TRACK_ORIENT_LANDSCAPE, 999)      == TRACK_ORIENT_LANDSCAPE);      /* invalid ignored */

    /* Portrait right-up (-90 deg, hardware verified): tx=qy, ty=qx */
    track_map_sensor_to_gimbal(TRACK_ORIENT_PORTRAIT_RIGHT, 40000, 50000, &tx, &ty);
    assert(tx == 50000 && ty == 40000);

    /* Landscape (0 deg): right=+X, up=-Y (so top of sensor y=10000 => ty=55536 > center => pitch UP) */
    track_map_sensor_to_gimbal(TRACK_ORIENT_LANDSCAPE, 50000, 10000, &tx, &ty);
    assert(tx == 50000 && ty == 55536);

    /* Portrait left-up (+90 deg): exact opposite of portrait right-up */
    track_map_sensor_to_gimbal(TRACK_ORIENT_PORTRAIT_LEFT, 40000, 50000, &tx, &ty);
    assert(tx == 15536 && ty == 25536);

    /* Upside-down (180 deg): exact opposite of landscape */
    track_map_sensor_to_gimbal(TRACK_ORIENT_UPSIDE_DOWN, 50000, 10000, &tx, &ty);
    assert(tx == 15536 && ty == 10000);
}

static void test_target_mode_filter(void) {
    assert(track_target_allow_touch(TRACK_TGT_AUTO) == 1);
    assert(track_target_allow_subject(TRACK_TGT_AUTO) == 1);
    assert(track_target_allow_touch(TRACK_TGT_TOUCH_ONLY) == 1);
    assert(track_target_allow_subject(TRACK_TGT_TOUCH_ONLY) == 0);
    assert(track_target_allow_touch(TRACK_TGT_SUBJECT) == 0);
    assert(track_target_allow_subject(TRACK_TGT_SUBJECT) == 1);

    TrackCtrl c;
    track_init(&c);
    assert(c.max_speed == 480);
    track_apply_speed_preset(&c, TRACK_SPEED_SLOW);
    assert(c.kp_yaw == 280 && c.deadzone_q16 == 1638 && c.max_speed == 260);
    track_apply_speed_preset(&c, TRACK_SPEED_FAST);
    assert(c.kp_yaw == 780 && c.deadzone_q16 == 655 && c.max_speed == 800);
    track_apply_speed_preset(&c, TRACK_SPEED_STANDARD);
    assert(c.kp_yaw == 480 && c.max_speed == 480);
}

int main(void) {
    test_wire_layouts();
    test_duml_vectors();
    test_track_controller();
    test_orientation_mapping();
    test_target_mode_filter();
    printf("ALL TESTS PASSED (bt_wire DWARF layouts, DUML CRC/self-test vector, track_ctrl safety + orientation + target filter)\n");
    return 0;
}
