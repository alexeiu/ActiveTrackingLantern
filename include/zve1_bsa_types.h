/* Auto-generated from bsa_server DWARF (ZV-E1 fw 2.02) */
/* DO NOT EDIT. Regenerate from the extractor script. */
#pragma once
/* Fixed-width ints — avoid <stdint.h> so this builds with -nostdinc. */
typedef unsigned char       uint8_t;
typedef unsigned short      uint16_t;
typedef unsigned int        uint32_t;
typedef unsigned long long  uint64_t;
typedef uint8_t  UINT8;
typedef uint16_t UINT16;
typedef uint32_t UINT32;
typedef uint64_t UINT64;
typedef UINT8    BOOLEAN;

typedef UINT8 BD_ADDR[6];
typedef UINT8 BD_NAME[249];
typedef UINT8 DEV_CLASS[3];
typedef UINT8 LINK_KEY[16];
typedef void*/*fn*/ tBSA_BLE_CBACK;
typedef UINT8 tGATT_IF;
typedef tGATT_IF tBSA_BLE_IF;
typedef struct _tBSA_BLE_CL_CANCEL_OPEN {
    tBSA_BLE_IF client_if;  /* +0x0 */
    BD_ADDR bd_addr;  /* +0x1 */
    BOOLEAN is_direct;  /* +0x7 */
} tBSA_BLE_CL_CANCEL_OPEN; /* sizeof=8 */

typedef struct _tBT_UUID {
    UINT16 len;  /* +0x0 */
    union {
        UINT16 uuid16;
        UINT32 uuid32;
        UINT8  uuid128[16];
    } uu;  /* +0x4 — reconstructed anonymous union (DWARF emitted it as "_anon") */
} tBT_UUID; /* sizeof=20 */

typedef struct _tBTA_GATT_ID {
    tBT_UUID uuid;  /* +0x0 */
    UINT8 inst_id;  /* +0x14 */
} tBTA_GATT_ID; /* sizeof=24 */

typedef struct _tBTA_GATT_SRVC_ID {
    tBTA_GATT_ID id;  /* +0x0 */
    BOOLEAN is_primary;  /* +0x18 */
} tBTA_GATT_SRVC_ID; /* sizeof=28 */

typedef struct _tBTA_GATTC_CHAR_ID {
    tBTA_GATT_SRVC_ID srvc_id;  /* +0x0 */
    tBTA_GATT_ID char_id;  /* +0x1c */
} tBTA_GATTC_CHAR_ID; /* sizeof=52 */

typedef struct _tBTA_GATTC_CHAR_DESCR_ID {
    tBTA_GATTC_CHAR_ID char_id;  /* +0x0 */
    tBTA_GATT_ID descr_id;  /* +0x34 */
} tBTA_GATTC_CHAR_DESCR_ID; /* sizeof=76 */

typedef tBTA_GATTC_CHAR_DESCR_ID tBSA_BLE_CL_CHAR_DESCR_ID;
typedef tBTA_GATTC_CHAR_ID tBSA_BLE_CL_CHAR_ID;
typedef struct _tBSA_BLE_CL_CLOSE {
    UINT16 conn_id;  /* +0x0 */
} tBSA_BLE_CL_CLOSE; /* sizeof=2 */

typedef struct _tBSA_BLE_CL_DEREGISTER {
    tBSA_BLE_IF client_if;  /* +0x0 */
} tBSA_BLE_CL_DEREGISTER; /* sizeof=1 */

typedef struct _tBSA_BLE_CL_EXEC_WRITE {
    UINT16 conn_id;  /* +0x0 */
    UINT8 is_execute;  /* +0x2 */
} tBSA_BLE_CL_EXEC_WRITE; /* sizeof=4 */

typedef struct _tBSA_BLE_CL_INDCONF {
    UINT16 conn_id;  /* +0x0 */
    tBSA_BLE_CL_CHAR_ID char_id;  /* +0x4 */
} tBSA_BLE_CL_INDCONF; /* sizeof=56 */

typedef struct _tBSA_BLE_CL_NOTIFREG {
    tBSA_BLE_IF client_if;  /* +0x0 */
    tBSA_BLE_CL_CHAR_ID notification_id;  /* +0x4 */
    BD_ADDR bd_addr;  /* +0x38 */
} tBSA_BLE_CL_NOTIFREG; /* sizeof=64 */

typedef tBSA_BLE_CL_NOTIFREG tBSA_BLE_CL_NOTIFDEREG;
typedef struct _tBSA_BLE_CL_OPEN {
    tBSA_BLE_IF client_if;  /* +0x0 */
    BD_ADDR bd_addr;  /* +0x1 */
    BOOLEAN is_direct;  /* +0x7 */
} tBSA_BLE_CL_OPEN; /* sizeof=8 */

typedef struct _tBSA_BLE_CL_READ {
    UINT16 conn_id;  /* +0x0 */
    tBSA_BLE_CL_CHAR_ID char_id;  /* +0x4 */
    tBSA_BLE_CL_CHAR_DESCR_ID descr_id;  /* +0x38 */
    UINT8 auth_req;  /* +0x84 */
    BOOLEAN descr;  /* +0x85 */
} tBSA_BLE_CL_READ; /* sizeof=136 */

typedef struct _tBSA_BLE_CL_REGISTER {
    tBT_UUID uuid;  /* +0x0 */
    tBSA_BLE_IF client_if;  /* +0x14 */
    tBSA_BLE_CBACK * p_cback;  /* +0x18 */
} tBSA_BLE_CL_REGISTER; /* sizeof=32 */

typedef struct _tBSA_BLE_CL_SEARCH {
    UINT16 conn_id;  /* +0x0 */
    tBT_UUID uuid;  /* +0x4 */
} tBSA_BLE_CL_SEARCH; /* sizeof=24 */

typedef UINT8 tBTA_GATTC_WRITE_TYPE;
typedef tBTA_GATTC_WRITE_TYPE tBSA_BLE_WRITE_TYPE;
typedef struct _tBSA_BLE_CL_WRITE {
    UINT16 conn_id;  /* +0x0 */
    tBSA_BLE_CL_CHAR_ID char_id;  /* +0x4 */
    tBSA_BLE_WRITE_TYPE write_type;  /* +0x38 */
    UINT16 len;  /* +0x3a */
    UINT16 offset;  /* +0x3c */
    UINT8 value[100];  /* +0x3e */
    UINT8 auth_req;  /* +0xa2 */
    tBSA_BLE_CL_CHAR_DESCR_ID descr_id;  /* +0xa4 */
    BOOLEAN descr;  /* +0xf0 */
} tBSA_BLE_CL_WRITE; /* sizeof=244 */

typedef struct _tBSA_BLE_DISABLE {
    int dummy;  /* +0x0 */
} tBSA_BLE_DISABLE; /* sizeof=4 */

typedef struct _tBSA_BLE_ENABLE {
    int dummy;  /* +0x0 */
} tBSA_BLE_ENABLE; /* sizeof=4 */

typedef UINT16 tBSA_STATUS;
