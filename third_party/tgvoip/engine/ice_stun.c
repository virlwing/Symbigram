/*
 * ICE candidates and ICE STUN Binding messages. Strict C89.
 */
#include "ice_stun.h"
#include "mbedtls_compat.h"

#include <string.h>

#define STUN_COOKIE 0x2112a442u
#define STUN_FP_XOR 0x5354554eu
#define STUN_HEADER 20u

#define ATTR_USERNAME        0x0006u
#define ATTR_MESSAGE_INTEGRITY 0x0008u
#define ATTR_XOR_MAPPED      0x0020u
#define ATTR_PRIORITY        0x0024u
#define ATTR_USE_CANDIDATE   0x0025u
#define ATTR_FINGERPRINT     0x8028u
#define ATTR_ICE_CONTROLLED  0x8029u
#define ATTR_ICE_CONTROLLING 0x802au

static int nonempty_fits(const char *s, hal_size max_len)
{
    return (s != NULL && s[0] != '\0' && strlen(s) <= max_len) ? 1 : 0;
}

static void put16(hal_u8 *p, hal_u16 v)
{
    p[0] = (hal_u8)(v >> 8);
    p[1] = (hal_u8)(v & 0xffu);
}

static void put32(hal_u8 *p, hal_u32 v)
{
    p[0] = (hal_u8)(v >> 24);
    p[1] = (hal_u8)((v >> 16) & 0xffu);
    p[2] = (hal_u8)((v >> 8) & 0xffu);
    p[3] = (hal_u8)(v & 0xffu);
}

static hal_u16 get16(const hal_u8 *p)
{
    return (hal_u16)(((hal_u16)p[0] << 8) | (hal_u16)p[1]);
}

static hal_u32 get32(const hal_u8 *p)
{
    return ((hal_u32)p[0] << 24) | ((hal_u32)p[1] << 16)
         | ((hal_u32)p[2] << 8) | (hal_u32)p[3];
}

static hal_u32 crc32(const hal_u8 *data, hal_size len)
{
    hal_u32 crc = 0xffffffffu;
    hal_size i;
    int bit;

    for (i = 0u; i < len; i++) {
        crc ^= (hal_u32)data[i];
        for (bit = 0; bit < 8; bit++) {
            if ((crc & 1u) != 0u) crc = (crc >> 1) ^ 0xedb88320u;
            else crc >>= 1;
        }
    }
    return crc ^ 0xffffffffu;
}

static int hmac_sha1(const char *password, const hal_u8 *data, hal_size len,
                     hal_u8 out[20])
{
    const mbedtls_md_info_t *md = mbedtls_md_info_from_type(MBEDTLS_MD_SHA1);
    int rc;

    if (md == NULL) return HAL_ERR_IO;
    rc = mbedtls_md_hmac(md, (const unsigned char *)password,
                         strlen(password), data, len, out);
    return rc == 0 ? HAL_OK : HAL_ERR_IO;
}

static int stun_start(hal_u8 *out, hal_size cap, hal_u16 type,
                      const hal_u8 tx[ICE_STUN_TX_LEN])
{
    if (out == NULL || cap < STUN_HEADER || tx == NULL) return HAL_ERR_INVAL;
    memset(out, 0, STUN_HEADER);
    put16(out, type);
    put16(out + 2u, 0u);
    put32(out + 4u, STUN_COOKIE);
    memcpy(out + 8u, tx, ICE_STUN_TX_LEN);
    return HAL_OK;
}

static int stun_add(hal_u8 *out, hal_size cap, hal_size *len, hal_u16 type,
                    const hal_u8 *value, hal_size value_len)
{
    hal_size padded;
    hal_size need;

    if (value_len > 65535u) return HAL_ERR_INVAL;
    padded = (value_len + 3u) & ~(hal_size)3u;
    need = 4u + padded;
    if (*len > cap || need > cap - *len) return HAL_ERR_INVAL;
    put16(out + *len, (hal_u16)type);
    put16(out + *len + 2u, (hal_u16)value_len);
    if (value_len != 0u && value != NULL) memcpy(out + *len + 4u, value, value_len);
    if (padded > value_len) memset(out + *len + 4u + value_len, 0, padded - value_len);
    *len += need;
    return HAL_OK;
}

static int stun_add_integrity_fingerprint(hal_u8 *out, hal_size cap, hal_size *len,
                                          const char *password)
{
    hal_u8 mac[20];
    hal_u8 fp[4];
    hal_size mi_offset;
    hal_u32 value;
    int rc;

    mi_offset = *len;
    put16(out + 2u, (hal_u16)(mi_offset + 4u));
    rc = hmac_sha1(password, out, mi_offset, mac);
    if (rc != HAL_OK) return rc;
    rc = stun_add(out, cap, len, ATTR_MESSAGE_INTEGRITY, mac, sizeof(mac));
    if (rc != HAL_OK) return rc;

    /* FINGERPRINT covers the message including MESSAGE-INTEGRITY, with the
     * header length already including this final attribute. */
    put16(out + 2u, (hal_u16)(*len - 12u));
    value = crc32(out, *len) ^ STUN_FP_XOR;
    put32(fp, value);
    rc = stun_add(out, cap, len, ATTR_FINGERPRINT, fp, sizeof(fp));
    if (rc != HAL_OK) return rc;
    return HAL_OK;
}

int ice_stun_build_binding_probe(const hal_u8 transaction[ICE_STUN_TX_LEN],
                                 hal_u8 *out, hal_size cap, hal_size *out_len)
{
    if (transaction == NULL || out == NULL || out_len == NULL
        || cap < STUN_HEADER)
        return HAL_ERR_INVAL;
    put16(out, 0x0001u);
    put16(out + 2u, 0u);
    put32(out + 4u, STUN_COOKIE);
    memcpy(out + 8u, transaction, ICE_STUN_TX_LEN);
    *out_len = STUN_HEADER;
    return HAL_OK;
}

int ice_stun_build_request(const ice_stun_request *req, hal_u8 *out,
                           hal_size cap, hal_size *out_len)
{
    hal_size len;
    hal_u8 priority[4];
    int rc;

    if (req == NULL || out == NULL || out_len == NULL || req->username == NULL
        || req->password == NULL)
        return HAL_ERR_INVAL;
    if (strlen(req->username) > ICE_STUN_MAX_USERNAME || req->password[0] == '\0')
        return HAL_ERR_INVAL;
    *out_len = 0u;
    rc = stun_start(out, cap, 0x0001u, req->transaction);
    if (rc != HAL_OK) return rc;
    len = STUN_HEADER;
    rc = stun_add(out, cap, &len, ATTR_USERNAME, (const hal_u8 *)req->username,
                  strlen(req->username));
    if (rc != HAL_OK) return rc;
    if (req->use_candidate) {
        rc = stun_add(out, cap, &len, ATTR_USE_CANDIDATE, NULL, 0u);
        if (rc != HAL_OK) return rc;
    }
    rc = stun_add(out, cap, &len, req->controlling ? ATTR_ICE_CONTROLLING
                                                  : ATTR_ICE_CONTROLLED,
                  req->tiebreaker, 8u);
    if (rc != HAL_OK) return rc;
    put32(priority, req->priority);
    rc = stun_add(out, cap, &len, ATTR_PRIORITY, priority, sizeof(priority));
    if (rc != HAL_OK) return rc;
    rc = stun_add_integrity_fingerprint(out, cap, &len, req->password);
    if (rc != HAL_OK) return rc;
    put16(out + 2u, (hal_u16)(len - STUN_HEADER));
    *out_len = len;
    return HAL_OK;
}

static int addr_is_ipv4(const hal_addr *addr)
{
    return (addr != NULL && addr->family == HAL_ADDR_IPV4) ? 1 : 0;
}

int ice_stun_build_response(const hal_u8 transaction[ICE_STUN_TX_LEN],
                            const hal_addr *mapped, const char *password,
                            hal_u8 *out, hal_size cap, hal_size *out_len)
{
    hal_u8 value[8];
    hal_size len;
    int rc;

    if (transaction == NULL || mapped == NULL || password == NULL || out == NULL
        || out_len == NULL || password[0] == '\0' || !addr_is_ipv4(mapped))
        return HAL_ERR_INVAL;
    *out_len = 0u;
    rc = stun_start(out, cap, 0x0101u, transaction);
    if (rc != HAL_OK) return rc;
    len = STUN_HEADER;

    put16(value, 0x0001u);
    put16(value + 2u, (hal_u16)(mapped->port ^ 0x2112u));
    value[4] = (hal_u8)(mapped->ip[0] ^ 0x21u);
    value[5] = (hal_u8)(mapped->ip[1] ^ 0x12u);
    value[6] = (hal_u8)(mapped->ip[2] ^ 0xa4u);
    value[7] = (hal_u8)(mapped->ip[3] ^ 0x42u);
    rc = stun_add(out, cap, &len, ATTR_XOR_MAPPED, value, sizeof(value));
    if (rc != HAL_OK) return rc;

    rc = stun_add_integrity_fingerprint(out, cap, &len, password);
    if (rc != HAL_OK) return rc;
    put16(out + 2u, (hal_u16)(len - STUN_HEADER));
    *out_len = len;
    return HAL_OK;
}

static int parse_ipv4(const char *text, hal_u8 out[4])
{
    int i;
    int n;
    int value;

    for (i = 0; i < 4; i++) {
        value = 0;
        n = 0;
        while (*text >= '0' && *text <= '9') {
            value = value * 10 + (*text - '0');
            if (value > 255 || ++n > 3) return HAL_ERR_INVAL;
            text++;
        }
        if (n == 0) return HAL_ERR_INVAL;
        out[i] = (hal_u8)value;
        if (i < 3) {
            if (*text != '.') return HAL_ERR_INVAL;
            text++;
        }
    }
    return (*text == '\0') ? HAL_OK : HAL_ERR_INVAL;
}

static int parse_u32_text(const char *s, hal_size n, hal_u32 *out)
{
    hal_u32 v = 0u;
    hal_size i;

    if (n == 0u) return HAL_ERR_INVAL;
    for (i = 0u; i < n; i++) {
        if (s[i] < '0' || s[i] > '9') return HAL_ERR_INVAL;
        if (v > 429496729u) return HAL_ERR_INVAL;
        v = v * 10u + (hal_u32)(s[i] - '0');
        if (v > 4294967295u) return HAL_ERR_INVAL;
    }
    *out = v;
    return HAL_OK;
}

static int next_token(const char **cursor, const char **token, hal_size *len)
{
    const char *s = *cursor;

    while (*s == ' ') s++;
    if (*s == '\0') return 0;
    *token = s;
    while (*s != '\0' && *s != ' ') s++;
    *len = (hal_size)(s - *token);
    *cursor = s;
    return 1;
}

int ice_candidate_parse(const char *sdp, ice_candidate *out)
{
    const char *p;
    const char *token;
    const char *type_key;
    const char *type_value;
    hal_size len;
    hal_size type_key_len;
    hal_size type_value_len;
    hal_size foundation_len;
    hal_u32 value;
    int component;
    int port;
    char address[64];

    if (sdp == NULL || out == NULL) return HAL_ERR_INVAL;
    memset(out, 0, sizeof(*out));
    p = sdp;
    if (p[0] == 'a' && p[1] == '=') p += 2;
    if (strncmp(p, "candidate:", 10u) != 0) return HAL_ERR_INVAL;
    p += 10;
    token = p;
    while (*p != '\0' && *p != ' ') p++;
    foundation_len = (hal_size)(p - token);
    if (foundation_len == 0u || foundation_len > 15u) return HAL_ERR_INVAL;
    memcpy(out->foundation, token, foundation_len);
    out->foundation[foundation_len] = '\0';

    if (!next_token(&p, &token, &len) || parse_u32_text(token, len, &value) != HAL_OK
        || value < 1u || value > 256u) return HAL_ERR_INVAL;
    component = (int)value;
    if (!next_token(&p, &token, &len)) return HAL_ERR_INVAL;
    if (len != 3u || strncmp(token, "udp", 3u) != 0) return HAL_ERR_INVAL;
    if (!next_token(&p, &token, &len) || parse_u32_text(token, len, &out->priority) != HAL_OK)
        return HAL_ERR_INVAL;
    if (!next_token(&p, &token, &len) || len == 0u || len >= sizeof(address))
        return HAL_ERR_INVAL;
    memcpy(address, token, len);
    address[len] = '\0';
    if (strchr(address, ':') != NULL) return HAL_ERR_UNSUPPORTED;
    {
        const char *q = address;
        while (*q != '\0') {
            if (!((*q >= '0' && *q <= '9') || *q == '.')) return HAL_ERR_UNSUPPORTED;
            q++;
        }
    }
    if (parse_ipv4(address, out->addr.ip) != HAL_OK) return HAL_ERR_INVAL;
    if (!next_token(&p, &token, &len) || parse_u32_text(token, len, &value) != HAL_OK
        || value == 0u || value > 65535u) return HAL_ERR_INVAL;
    port = (int)value;
    if (!next_token(&p, &type_key, &type_key_len) || type_key_len != 3u
        || strncmp(type_key, "typ", 3u) != 0) return HAL_ERR_INVAL;
    if (!next_token(&p, &type_value, &type_value_len) || type_value_len == 0u
        || type_value_len > 11u) return HAL_ERR_INVAL;
    memcpy(out->type, type_value, type_value_len);
    out->type[type_value_len] = '\0';

    out->component = component;
    out->addr.family = HAL_ADDR_IPV4;
    out->addr.port = (hal_u16)port;
    strcpy(out->transport, "udp");
    return HAL_OK;
}

hal_u32 ice_candidate_priority(hal_u32 type_preference, hal_u32 local_preference,
                              int component)
{
    return (type_preference << 24) | ((local_preference & 0xffffu) << 8)
         | (hal_u32)(256 - component);
}

int ice_candidate_host(ice_candidate *out, const char *foundation,
                       const hal_addr *addr)
{
    if (out == NULL || foundation == NULL || addr == NULL
        || !nonempty_fits(foundation, 15u) || !addr_is_ipv4(addr))
        return HAL_ERR_INVAL;
    memset(out, 0, sizeof(*out));
    strcpy(out->foundation, foundation);
    out->component = 1;
    strcpy(out->transport, "udp");
    out->priority = ice_candidate_priority(ICE_CANDIDATE_TYPE_HOST,
                                           ICE_LOCAL_PREFERENCE, 1);
    out->addr = *addr;
    strcpy(out->type, "host");
    return HAL_OK;
}

static int append_text(char *out, hal_size cap, hal_size *len, const char *text)
{
    hal_size n = (hal_size)strlen(text);
    if (*len > cap || n >= cap - *len) return HAL_ERR_INVAL;
    memcpy(out + *len, text, n);
    *len += n;
    out[*len] = '\0';
    return HAL_OK;
}

static int append_u32(char *out, hal_size cap, hal_size *len, hal_u32 value)
{
    char tmp[11];
    int n = 0;

    do {
        tmp[n++] = (char)('0' + (value % 10u));
        value /= 10u;
    } while (value != 0u);
    while (n > 0) {
        if (*len + 1u >= cap) return HAL_ERR_INVAL;
        out[(*len)++] = tmp[--n];
        out[*len] = '\0';
    }
    return HAL_OK;
}

int ice_candidate_format(const ice_candidate *c, char *out, hal_size cap,
                         hal_size *out_len)
{
    hal_size len = 0u;
    int i;
    int rc;

    if (c == NULL || out == NULL || out_len == NULL || cap == 0u
        || !addr_is_ipv4(&c->addr) || !nonempty_fits(c->foundation, 15u)
        || !nonempty_fits(c->transport, 7u) || !nonempty_fits(c->type, 11u)
        || c->component < 1 || c->component > 256)
        return HAL_ERR_INVAL;
    out[0] = '\0';
    rc = append_text(out, cap, &len, "candidate:");
    if (rc == HAL_OK) rc = append_text(out, cap, &len, c->foundation);
    if (rc == HAL_OK) rc = append_text(out, cap, &len, " ");
    if (rc == HAL_OK) rc = append_u32(out, cap, &len, (hal_u32)c->component);
    if (rc == HAL_OK) rc = append_text(out, cap, &len, " ");
    if (rc == HAL_OK) rc = append_text(out, cap, &len, c->transport);
    if (rc == HAL_OK) rc = append_text(out, cap, &len, " ");
    if (rc == HAL_OK) rc = append_u32(out, cap, &len, c->priority);
    if (rc == HAL_OK) rc = append_text(out, cap, &len, " ");
    for (i = 0; i < 4 && rc == HAL_OK; i++) {
        char octet[4];
        int n = 0;
        unsigned int v = c->addr.ip[i];
        do {
            octet[n++] = (char)('0' + (v % 10u));
            v /= 10u;
        } while (v != 0u);
        while (n > 0 && rc == HAL_OK) {
            char one[2];
            one[0] = octet[--n];
            one[1] = '\0';
            rc = append_text(out, cap, &len, one);
        }
        if (i < 3 && rc == HAL_OK) rc = append_text(out, cap, &len, ".");
    }
    if (rc == HAL_OK) rc = append_text(out, cap, &len, " ");
    if (rc == HAL_OK) rc = append_u32(out, cap, &len, (hal_u32)c->addr.port);
    if (rc == HAL_OK) rc = append_text(out, cap, &len, " typ ");
    if (rc == HAL_OK) rc = append_text(out, cap, &len, c->type);
    if (rc != HAL_OK) return rc;
    *out_len = len;
    return HAL_OK;
}

int ice_stun_is_message(const hal_u8 *data, hal_size len)
{
    return (data != NULL && len >= STUN_HEADER && data[0] < 4u
            && get32(data + 4u) == STUN_COOKIE) ? 1 : 0;
}

int ice_stun_parse(const hal_u8 *msg, hal_size len, ice_stun_message *out)
{
    hal_u16 type;
    hal_u16 body_len;
    hal_size pos;
    hal_size end;

    if (msg == NULL || out == NULL || len < STUN_HEADER) return HAL_ERR_INVAL;
    memset(out, 0, sizeof(*out));
    if (get32(msg + 4u) != STUN_COOKIE) return HAL_ERR_INVAL;
    type = get16(msg);
    if (type == 0x0001u) out->is_request = 1;
    else if (type == 0x0101u) out->is_success = 1;
    else return HAL_ERR_INVAL;
    body_len = get16(msg + 2u);
    if ((hal_size)body_len + STUN_HEADER != len || (body_len & 3u) != 0u)
        return HAL_ERR_INVAL;
    memcpy(out->transaction, msg + 8u, ICE_STUN_TX_LEN);
    end = len;
    pos = STUN_HEADER;

    while (pos < end) {
        hal_u16 attr;
        hal_u16 value_len;
        hal_size padded;
        const hal_u8 *value;

        if (pos + 4u > end) return HAL_ERR_INVAL;
        attr = get16(msg + pos);
        value_len = get16(msg + pos + 2u);
        padded = ((hal_size)value_len + 3u) & ~(hal_size)3u;
        if (pos + 4u + padded > end) return HAL_ERR_INVAL;
        value = msg + pos + 4u;

        if (attr == ATTR_USERNAME) {
            if (value_len > ICE_STUN_MAX_USERNAME) return HAL_ERR_INVAL;
            memcpy(out->username, value, value_len);
            out->username[value_len] = '\0';
            out->has_username = 1;
        } else if (attr == ATTR_PRIORITY) {
            if (value_len != 4u) return HAL_ERR_INVAL;
            out->priority = get32(value);
            out->has_priority = 1;
        } else if (attr == ATTR_USE_CANDIDATE) {
            if (value_len != 0u) return HAL_ERR_INVAL;
            out->use_candidate = 1;
        } else if (attr == ATTR_ICE_CONTROLLING || attr == ATTR_ICE_CONTROLLED) {
            if (value_len != 8u) return HAL_ERR_INVAL;
            memcpy(out->tiebreaker, value, 8u);
            out->has_role = 1;
            out->controlling = (attr == ATTR_ICE_CONTROLLING);
        } else if (attr == ATTR_XOR_MAPPED) {
            if (value_len != 8u || get16(value) != 0x0001u) return HAL_ERR_INVAL;
            out->xor_mapped.family = HAL_ADDR_IPV4;
            out->xor_mapped.port = (hal_u16)(get16(value + 2u) ^ 0x2112u);
            out->xor_mapped.ip[0] = (hal_u8)(value[4] ^ 0x21u);
            out->xor_mapped.ip[1] = (hal_u8)(value[5] ^ 0x12u);
            out->xor_mapped.ip[2] = (hal_u8)(value[6] ^ 0xa4u);
            out->xor_mapped.ip[3] = (hal_u8)(value[7] ^ 0x42u);
            out->has_xor_mapped = 1;
        } else if (attr == ATTR_MESSAGE_INTEGRITY) {
            if (value_len != 20u) return HAL_ERR_INVAL;
            out->has_integrity = 1;
        } else if (attr == ATTR_FINGERPRINT) {
            if (value_len != 4u) return HAL_ERR_INVAL;
            out->has_fingerprint = 1;
        } else if (attr < 0x8000u) {
            return HAL_ERR_UNSUPPORTED;
        }
        pos += 4u + padded;
    }
    return HAL_OK;
}

static int constant_equals(const hal_u8 *a, const hal_u8 *b, hal_size n)
{
    hal_u8 diff = 0u;
    hal_size i;

    for (i = 0u; i < n; i++) diff |= (hal_u8)(a[i] ^ b[i]);
    return diff == 0u;
}

int ice_stun_verify(const hal_u8 *msg, hal_size len, const char *password)
{
    hal_u8 tmp[ICE_STUN_MAX_MESSAGE];
    hal_u8 mac[20];
    hal_u8 expected[4];
    hal_u16 body_len;
    hal_size pos;
    hal_size mi_offset = 0u;
    hal_size fp_offset = 0u;
    const hal_u8 *mi_value = NULL;
    const hal_u8 *fp_value = NULL;
    int rc;

    if (msg == NULL || password == NULL || len < STUN_HEADER
        || len > ICE_STUN_MAX_MESSAGE)
        return HAL_ERR_INVAL;
    body_len = get16(msg + 2u);
    if ((hal_size)body_len + STUN_HEADER != len) return HAL_ERR_INVAL;

    pos = STUN_HEADER;
    while (pos < len) {
        hal_u16 attr;
        hal_u16 value_len;
        hal_size padded;
        if (pos + 4u > len) return HAL_ERR_INVAL;
        attr = get16(msg + pos);
        value_len = get16(msg + pos + 2u);
        padded = ((hal_size)value_len + 3u) & ~(hal_size)3u;
        if (pos + 4u + padded > len) return HAL_ERR_INVAL;
        if (attr == ATTR_MESSAGE_INTEGRITY) {
            if (value_len != 20u || mi_offset != 0u) return HAL_ERR_INVAL;
            mi_offset = pos;
            mi_value = msg + pos + 4u;
        } else if (attr == ATTR_FINGERPRINT) {
            if (value_len != 4u || fp_offset != 0u) return HAL_ERR_INVAL;
            fp_offset = pos;
            fp_value = msg + pos + 4u;
        }
        pos += 4u + padded;
    }
    if (mi_offset == 0u || fp_offset == 0u || mi_offset >= fp_offset) return HAL_ERR_INVAL;

    memcpy(tmp, msg, mi_offset);
    put16(tmp + 2u, (hal_u16)(mi_offset + 4u));
    rc = hmac_sha1(password, tmp, mi_offset, mac);
    if (rc != HAL_OK) return rc;
    if (!constant_equals(mac, mi_value, 20u)) return HAL_ERR_INVAL;

    memcpy(tmp, msg, fp_offset);
    put16(tmp + 2u, (hal_u16)(fp_offset - 12u));
    put32(expected, crc32(tmp, fp_offset) ^ STUN_FP_XOR);
    if (!constant_equals(expected, fp_value, 4u)) return HAL_ERR_INVAL;
    return HAL_OK;
}
