/* track_ctrl.h — Gimbal tracking PID/P controller + safety watchdog (pure C, no libc/libm).
 *
 * Implements the 5 safety rules documented in docs/dji-duml-gimbal.md:
 *   1. Starts DISARMED (armed = 0): no motion commands emitted until explicitly armed.
 *   2. 300 ms watchdog: if no fresh tracking frame arrives within 300 ms, commands 0.
 *   3. No idle zero-spam: sends a zero frame ONCE when transitioning to stop, then
 *      stays silent so the RS 3 Mini's physical joystick is never locked.
 *   4. Emergency stop (track_estop): immediately disarms and requests one zero frame.
 *   5. Deadzone + conservative speed clamp to prevent violent gimbal motion during testing.
 *
 * Tracking coordinates use Q16.16 fixed-point normalized [0 .. 65536], where
 * 32768 (0x8000) is frame center (matching Sony's Live-View tracking header).
 */
#pragma once

#define TRACK_Q16_CENTER   32768
#define TRACK_WATCHDOG_MS  300ULL

/* Target source filter (matches native ZV-E1 "Active Track Target" menu states 0..2) */
#define TRACK_TGT_AUTO        0  /* Touch + Subject (Touch priority, fallback Subject/Eye/Face) */
#define TRACK_TGT_TOUCH_ONLY  1  /* Touch Only (AppBoard + 0x114b8 type==2) */
#define TRACK_TGT_SUBJECT     2  /* Subject Only (AppBoard + 0x113e8) */

/* Speed presets (matches native ZV-E1 "Active Track Speed" menu states 0..2) */
#define TRACK_SPEED_SLOW      0  /* Cinematic: wide deadzone, gentle speed */
#define TRACK_SPEED_STANDARD  1  /* Balanced default */
#define TRACK_SPEED_FAST      2  /* Dynamic: tight deadzone, snappy for cars/action */

static int track_target_allow_touch(int mode) {
    return (mode != TRACK_TGT_SUBJECT);
}

static int track_target_allow_subject(int mode) {
    return (mode != TRACK_TGT_TOUCH_ONLY);
}

/* Camera roll orientation buckets (degrees from ZV-E1 AppBoard + 0x115dc):
 *   0 = Landscape upright (~0 deg)
 *   1 = Portrait right-side/grip up (~-90 deg, verified on ZV-E1 + RS 4)
 *   2 = Portrait left-side up (~+90 deg)
 *   3 = Upside-down (~+/-180 deg)
 */
#define TRACK_ORIENT_LANDSCAPE       0
#define TRACK_ORIENT_PORTRAIT_RIGHT  1
#define TRACK_ORIENT_PORTRAIT_LEFT   2
#define TRACK_ORIENT_UPSIDE_DOWN     3

static int track_orient_update(int cur_orient, int roll_deg) {
    if (roll_deg < -180 || roll_deg > 180) return cur_orient;
    /* Hysteresis band (+/-10 deg around 45/135 deg) prevents mode flicker */
    if (roll_deg > -35 && roll_deg < 35) return TRACK_ORIENT_LANDSCAPE;
    if (roll_deg > -145 && roll_deg < -55) return TRACK_ORIENT_PORTRAIT_RIGHT;
    if (roll_deg > 55 && roll_deg < 145) return TRACK_ORIENT_PORTRAIT_LEFT;
    if (roll_deg <= -155 || roll_deg >= 155) return TRACK_ORIENT_UPSIDE_DOWN;
    return cur_orient;
}

static void track_map_sensor_to_gimbal(int orient, int qx, int qy, int *out_tx, int *out_ty) {
    /* Gimbal convention: yaw > 0 pans RIGHT, pitch > 0 tilts UP.
     * Sensor coords: +X = landscape right, +Y = landscape down. */
    switch (orient) {
    case TRACK_ORIENT_PORTRAIT_RIGHT: /* -90 deg (grip up): right=+Y, up=+X */
        *out_tx = qy;
        *out_ty = qx;
        break;
    case TRACK_ORIENT_PORTRAIT_LEFT:  /* +90 deg (grip down): right=-Y, up=-X */
        *out_tx = 65536 - qy;
        *out_ty = 65536 - qx;
        break;
    case TRACK_ORIENT_UPSIDE_DOWN:    /* +/-180 deg: right=-X, up=+Y */
        *out_tx = 65536 - qx;
        *out_ty = qy;
        break;
    case TRACK_ORIENT_LANDSCAPE:      /* 0 deg (upright): right=+X, up=-Y */
    default:
        *out_tx = qx;
        *out_ty = 65536 - qy;
        break;
    }
}

typedef struct {
    /* Tuning parameters */
    int kp_yaw;          /* raw 0.1 deg/s per full half-frame (32768) error */
    int kp_pitch;        /* raw 0.1 deg/s per full half-frame (32768) error */
    int deadzone_q16;    /* error below this (in Q16.16) produces 0 output */
    int max_speed;       /* symmetric clamp in raw units (~0.1 deg/s), e.g. 200 = 20 deg/s */
    int invert_yaw;      /* 0 or 1 */
    int invert_pitch;    /* 0 or 1 */

    /* Runtime state */
    int armed;
    int moving;          /* 1 if last sent speed command was non-zero */
    int pending_stop;    /* 1 if a single zero frame must be sent now */
    unsigned long long last_frame_ms;
    int last_yaw;
    int last_pitch;
} TrackCtrl;

typedef struct {
    int send;            /* 1 = transmit speed frame, 0 = stay silent */
    int yaw;
    int pitch;
} TrackOutput;

static void track_apply_speed_preset(TrackCtrl *c, int speed_mode) {
    switch (speed_mode) {
    case TRACK_SPEED_SLOW:
        c->kp_yaw       = 280;
        c->kp_pitch     = 180;
        c->deadzone_q16 = 1638;  /* ~2.5% */
        c->max_speed    = 260;   /* ~26 deg/s */
        break;
    case TRACK_SPEED_FAST:
        c->kp_yaw       = 780;
        c->kp_pitch     = 440;
        c->deadzone_q16 = 655;   /* ~1.0% */
        c->max_speed    = 800;   /* ~80 deg/s */
        break;
    case TRACK_SPEED_STANDARD:
    default:
        c->kp_yaw       = 480;
        c->kp_pitch     = 280;
        c->deadzone_q16 = 983;   /* ~1.5% */
        c->max_speed    = 480;   /* ~48 deg/s */
        break;
    }
}

static void track_init(TrackCtrl *c) {
    track_apply_speed_preset(c, TRACK_SPEED_STANDARD);
    c->invert_yaw   = 0;
    c->invert_pitch = 0;

    c->armed        = 0;     /* ALWAYS starts disarmed */
    c->moving       = 0;
    c->pending_stop = 0;
    c->last_frame_ms = 0;
    c->last_yaw     = 0;
    c->last_pitch   = 0;
}

static void track_arm(TrackCtrl *c, unsigned long long now_ms) {
    c->armed = 1;
    c->last_frame_ms = now_ms;
}

static void track_disarm(TrackCtrl *c) {
    c->armed = 0;
    if (c->moving) {
        c->pending_stop = 1;
        c->moving = 0;
    }
    c->last_yaw = 0;
    c->last_pitch = 0;
}

static void track_estop(TrackCtrl *c) {
    c->armed = 0;
    c->moving = 0;
    c->pending_stop = 1;
    c->last_yaw = 0;
    c->last_pitch = 0;
}

static int track_axis(int err_q16, int deadzone_q16, int kp, int max_speed, int invert) {
    int mag = err_q16 < 0 ? -err_q16 : err_q16;
    if (mag <= deadzone_q16) return 0;

    /* Remove deadzone for smooth onset, scale by kp over half-frame (32768) */
    int adj = (err_q16 > 0) ? (err_q16 - deadzone_q16) : (err_q16 + deadzone_q16);
    long long v = ((long long)adj * (long long)kp) / (long long)(TRACK_Q16_CENTER - deadzone_q16);
    if (invert) v = -v;
    if (v > max_speed) v = max_speed;
    if (v < -max_speed) v = -max_speed;
    return (int)v;
}

static TrackOutput track_step(TrackCtrl *c,
                              unsigned long long now_ms,
                              int has_target,
                              int target_x_q16,
                              int target_y_q16) {
    TrackOutput out = {0, 0, 0};

    if (c->pending_stop) {
        c->pending_stop = 0;
        out.send = 1;
        out.yaw = 0;
        out.pitch = 0;
        return out;
    }

    if (!c->armed) {
        return out;
    }

    if (has_target) {
        c->last_frame_ms = now_ms;
        int ex = target_x_q16 - TRACK_Q16_CENTER;
        int ey = target_y_q16 - TRACK_Q16_CENTER;
        int yv = track_axis(ex, c->deadzone_q16, c->kp_yaw, c->max_speed, c->invert_yaw);
        int pv = track_axis(ey, c->deadzone_q16, c->kp_pitch, c->max_speed, c->invert_pitch);
        c->last_yaw = yv;
        c->last_pitch = pv;
    } else if (now_ms - c->last_frame_ms >= TRACK_WATCHDOG_MS) {
        /* 0.3 s watchdog tripped: force zero */
        c->last_yaw = 0;
        c->last_pitch = 0;
    }

    if (c->last_yaw != 0 || c->last_pitch != 0) {
        c->moving = 1;
        out.send = 1;
        out.yaw = c->last_yaw;
        out.pitch = c->last_pitch;
    } else if (c->moving) {
        /* Transitioned to zero: send STOP once, then stay silent to keep joystick unlocked */
        c->moving = 0;
        out.send = 1;
        out.yaw = 0;
        out.pitch = 0;
    }
    return out;
}
