#include "HimayatiRequestInspector.h"

#include <string.h>

typedef enum {
    HG_FIELD_SOURCE_HEADER = 1,
    HG_FIELD_SOURCE_QUERY,
    HG_FIELD_SOURCE_BODY
} HGFieldSource;

typedef struct {
    const unsigned char *bytes;
    size_t length;
    size_t position;
    size_t token_count;
    int limit_exceeded;
    int opaque_encoded_value;
} HGJSONParser;

static unsigned char hg_ascii_lower(unsigned char value) {
    if (value >= 'A' && value <= 'Z') return (unsigned char)(value + ('a' - 'A'));
    return value;
}

static unsigned char hg_key_char(unsigned char value) {
    value = hg_ascii_lower(value);
    return value == '-' ? '_' : value;
}

static int hg_key_equals(const unsigned char *key, size_t length, const char *expected) {
    size_t index;
    if (key == NULL || expected == NULL || length != strlen(expected)) return 0;
    for (index = 0u; index < length; index++) {
        if (hg_key_char(key[index]) != hg_key_char((unsigned char)expected[index])) return 0;
    }
    return 1;
}

static void hg_mark_incomplete(HGRequestInspectorResult *result,
                               HGInspectorReason reason,
                               unsigned int conservative_flags) {
    if (result->inspection_complete) result->reason = reason;
    result->inspection_complete = 0;
    result->data_flags |= conservative_flags;
    result->uncertain_data_flags |= conservative_flags;
}

static void hg_mark_detected(HGRequestInspectorResult *result,
                             HGFieldSource source,
                             unsigned int detected_flags) {
    result->data_flags |= detected_flags;
    result->detected_data_flags |= detected_flags;
    if (source == HG_FIELD_SOURCE_HEADER) {
        result->header_data_flags |= detected_flags;
    } else if (source == HG_FIELD_SOURCE_QUERY) {
        result->query_data_flags |= detected_flags;
    } else if (source == HG_FIELD_SOURCE_BODY) {
        result->body_data_flags |= detected_flags;
    }
}

static void hg_classify_field_name(const unsigned char *name, size_t length,
                                   HGFieldSource source, HGRequestInspectorResult *result) {
    static const char *const credentials[] = {
        "authorization","proxy_authorization","cookie","cookie2","password","passwd",
        "token","access_token","refresh_token","api_key","apikey","key","auth",
        "authentication","credential","credentials","secret","client_secret",
        "private_key","session","session_id","jwt","signature","sig","roblosecurity",
        "x_csrf_token","csrf_token","x_api_key","x_auth_token","x_access_token",
        "x_refresh_token","set_cookie"
    };
    static const char *const personal[] = {
        "user_id","userid","username","display_name","player_name","job_id","jobid",
        "place_id","placeid","executor","device_id","deviceid","email","phone",
        "ip_address","ipaddress","account_id","accountid","x_user_id","x_device_id",
        "x_player_id","x_account_id","x_email","x_phone","x_client_ip"
    };
    static const char *const sensitive_headers[] = {
        "authorization","proxy_authorization","cookie","cookie2","set_cookie",
        "x_csrf_token","x_api_key","x_auth_token","x_access_token","x_refresh_token",
        "authentication"
    };
    size_t i;
    unsigned int flags = HG_ENDPOINT_DATA_NONE;
    int credential_match = 0, personal_match = 0, header_match = 0;

    for (i = 0u; i < sizeof(credentials)/sizeof(credentials[0]); i++) {
        if (hg_key_equals(name, length, credentials[i])) { credential_match = 1; break; }
    }
    for (i = 0u; i < sizeof(personal)/sizeof(personal[0]); i++) {
        if (hg_key_equals(name, length, personal[i])) { personal_match = 1; break; }
    }
    if (source == HG_FIELD_SOURCE_HEADER) {
        for (i = 0u; i < sizeof(sensitive_headers)/sizeof(sensitive_headers[0]); i++) {
            if (hg_key_equals(name, length, sensitive_headers[i])) { header_match = 1; break; }
        }
    }

    if (credential_match) {
        flags |= HG_ENDPOINT_DATA_CREDENTIALS;
        if (source == HG_FIELD_SOURCE_HEADER) {
            flags |= HG_ENDPOINT_DATA_SENSITIVE_HEADERS;
        } else if (source == HG_FIELD_SOURCE_QUERY) {
            flags |= HG_ENDPOINT_DATA_SENSITIVE_QUERY;
        }
    }
    if (personal_match) {
        flags |= HG_ENDPOINT_DATA_PERSONAL_IDENTIFIERS;
        if (source == HG_FIELD_SOURCE_HEADER) {
            flags |= HG_ENDPOINT_DATA_SENSITIVE_HEADERS;
        } else if (source == HG_FIELD_SOURCE_QUERY) {
            flags |= HG_ENDPOINT_DATA_SENSITIVE_QUERY;
        }
    }
    if (header_match) flags |= HG_ENDPOINT_DATA_SENSITIVE_HEADERS;

    if (flags != HG_ENDPOINT_DATA_NONE) {
        hg_mark_detected(result, source, flags);
    }
}

static int hg_is_header_token(unsigned char c) {
    if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
        (c >= '0' && c <= '9')) return 1;
    switch (c) {
        case '!': case '#': case '$': case '%': case '&': case '\'':
        case '*': case '+': case '-': case '.': case '^': case '_':
        case '`': case '|': case '~': return 1;
        default: return 0;
    }
}

static int hg_is_query_key_char(unsigned char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
           (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.';
}

static void hg_inspect_query(const char *query, size_t length,
                             HGRequestInspectorResult *result) {
    size_t start = 0u, i;
    if (length == 0u) return;
    if (query == NULL) {
        hg_mark_incomplete(result, HG_INSPECTOR_REASON_INVALID_INPUT,
                           HG_ENDPOINT_DATA_SENSITIVE_QUERY);
        return;
    }
    if (length > HG_INSPECTOR_MAX_QUERY_LENGTH) {
        hg_mark_incomplete(result, HG_INSPECTOR_REASON_QUERY_LIMIT,
                           HG_ENDPOINT_DATA_SENSITIVE_QUERY);
        length = HG_INSPECTOR_MAX_QUERY_LENGTH;
    }
    for (i = 0u; i <= length; i++) {
        if (i == length || query[i] == '&') {
            size_t end = i, key_end = start, j, key_length;
            int valid = 1;
            while (key_end < end && query[key_end] != '=') key_end++;
            key_length = key_end - start;
            if (key_length == 0u) valid = 0;
            for (j = start; j < key_end; j++) {
                if (!hg_is_query_key_char((unsigned char)query[j])) { valid = 0; break; }
            }
            if (!valid) {
                hg_mark_incomplete(result, HG_INSPECTOR_REASON_AMBIGUOUS_QUERY_KEY,
                                   HG_ENDPOINT_DATA_SENSITIVE_QUERY);
            } else {
                hg_classify_field_name((const unsigned char *)&query[start],
                                       key_length, HG_FIELD_SOURCE_QUERY, result);
            }
            start = i + 1u;
        }
    }
}

static int hg_body_contains_marker(const unsigned char *body, size_t length,
                                   const char *marker) {
    size_t marker_length = strlen(marker), i, j;
    if (body == NULL || marker_length == 0u || length < marker_length) return 0;
    for (i = 0u; i <= length - marker_length; i++) {
        for (j = 0u; j < marker_length; j++) {
            if (hg_ascii_lower(body[i+j]) != hg_ascii_lower((unsigned char)marker[j])) break;
        }
        if (j == marker_length) return 1;
    }
    return 0;
}

static void hg_inspect_body_markers(const unsigned char *body, size_t length,
                                    HGRequestInspectorResult *result) {
    static const char *const markers[] = {
        ".roblosecurity","roblosecurity","x-csrf-token","access_token",
        "refresh_token","bearer ","\"authorization\"","\"cookie\"","\"password\""
    };
    size_t i;
    for (i = 0u; i < sizeof(markers)/sizeof(markers[0]); i++) {
        if (hg_body_contains_marker(body, length, markers[i])) {
            hg_mark_detected(result, HG_FIELD_SOURCE_BODY,
                             HG_ENDPOINT_DATA_CREDENTIALS);
            return;
        }
    }
}

static void hg_inspect_form(const unsigned char *body, size_t length,
                            HGRequestInspectorResult *result) {
    size_t start = 0u, i;
    for (i = 0u; i <= length; i++) {
        if (i == length || body[i] == '&') {
            size_t end = i, key_end = start, j, key_length;
            int valid = 1;
            while (key_end < end && body[key_end] != '=') key_end++;
            key_length = key_end - start;
            if (key_length == 0u) valid = 0;
            for (j = start; j < key_end; j++) {
                if (!hg_is_query_key_char(body[j])) { valid = 0; break; }
            }
            if (!valid) {
                hg_mark_incomplete(result, HG_INSPECTOR_REASON_MALFORMED_FORM,
                                   HG_ENDPOINT_DATA_CREDENTIALS |
                                   HG_ENDPOINT_DATA_PERSONAL_IDENTIFIERS);
            } else {
                hg_classify_field_name(body + start, key_length, HG_FIELD_SOURCE_BODY, result);
            }
            start = i + 1u;
        }
    }
}

static void hg_json_ws(HGJSONParser *p) {
    while (p->position < p->length) {
        unsigned char c = p->bytes[p->position];
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n') p->position++;
        else break;
    }
}

static int hg_json_hex(unsigned char c) {
    if (c >= '0' && c <= '9') return (int)(c - '0');
    c = hg_ascii_lower(c);
    if (c >= 'a' && c <= 'f') return (int)(c - 'a' + 10);
    return -1;
}

static int hg_json_base64_char(unsigned char c) {
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
           (c >= '0' && c <= '9') || c == '+' || c == '/' ||
           c == '-' || c == '_';
}

static int hg_json_string(HGJSONParser *p, unsigned char *out, size_t capacity,
                          size_t *out_length, int decode_key) {
    size_t produced = 0u;
    size_t encoded_length = 0u;
    size_t padding_count = 0u;
    size_t jwt_segment_lengths[3] = {0u, 0u, 0u};
    unsigned int jwt_dots = 0u;
    int base64_candidate = 1;
    int base64_marker = 0;
    int padding_started = 0;
    int jwt_candidate = 1;

    if (p->position >= p->length || p->bytes[p->position] != '"') return 0;
    p->position++;
    while (p->position < p->length) {
        unsigned char c = p->bytes[p->position++];
        if (c == '"') {
            if (out_length != NULL) *out_length = produced;
            if (!decode_key) {
                int base64_length_valid =
                    padding_count == 0u
                        ? (encoded_length % 4u != 1u)
                        : (encoded_length % 4u == 0u &&
                           ((padding_count == 1u &&
                             (encoded_length - padding_count) % 4u == 3u) ||
                            (padding_count == 2u &&
                             (encoded_length - padding_count) % 4u == 2u)));
                int jwt_shape_valid =
                    jwt_candidate && jwt_dots == 2u &&
                    jwt_segment_lengths[0] >= 8u &&
                    jwt_segment_lengths[1] >= 8u &&
                    jwt_segment_lengths[2] >= 8u;
                int base64_shape_valid =
                    base64_candidate && base64_marker && encoded_length >= 24u &&
                    padding_count <= 2u && base64_length_valid;
                if (base64_shape_valid || jwt_shape_valid) {
                    p->opaque_encoded_value = 1;
                }
            }
            return 1;
        }
        if (c < 0x20u) return 0;
        if (c == '\\') {
            unsigned char esc;
            if (p->position >= p->length) return 0;
            esc = p->bytes[p->position++];
            switch (esc) {
                case '"': c = '"'; break;
                case '\\': c = '\\'; break;
                case '/': c = '/'; break;
                case 'b': c = '\b'; break;
                case 'f': c = '\f'; break;
                case 'n': c = '\n'; break;
                case 'r': c = '\r'; break;
                case 't': c = '\t'; break;
                case 'u': {
                    int a, b, d, e;
                    unsigned int cp;
                    if (p->length - p->position < 4u) return 0;
                    a = hg_json_hex(p->bytes[p->position]);
                    b = hg_json_hex(p->bytes[p->position+1u]);
                    d = hg_json_hex(p->bytes[p->position+2u]);
                    e = hg_json_hex(p->bytes[p->position+3u]);
                    if (a < 0 || b < 0 || d < 0 || e < 0) return 0;
                    cp = ((unsigned int)a << 12) | ((unsigned int)b << 8) |
                         ((unsigned int)d << 4) | (unsigned int)e;
                    p->position += 4u;
                    if (cp > 0x7fu) {
                        if (decode_key) return 0;
                        base64_candidate = 0;
                        jwt_candidate = 0;
                        continue;
                    }
                    c = (unsigned char)cp;
                    break;
                }
                default: return 0;
            }
        }
        if (decode_key) {
            if (c > 0x7fu || produced >= capacity) return 0;
            out[produced++] = c;
        } else {
            if (c == '.') {
                base64_candidate = 0;
                if (jwt_dots < 2u) jwt_dots++;
                else jwt_candidate = 0;
            } else if (hg_json_base64_char(c)) {
                if (padding_started) base64_candidate = 0;
                if ((c >= '0' && c <= '9') || c == '+' || c == '/')
                    base64_marker = 1;
                if (jwt_candidate) jwt_segment_lengths[jwt_dots]++;
            } else if (c == '=') {
                padding_started = 1;
                padding_count++;
                encoded_length++;
                base64_marker = 1;
                jwt_candidate = 0;
                if (padding_count > 2u) base64_candidate = 0;
                continue;
            } else {
                base64_candidate = 0;
                jwt_candidate = 0;
            }
            encoded_length++;
        }
    }
    return 0;
}
static int hg_json_value(HGJSONParser *p, HGRequestInspectorResult *result,
                         unsigned int depth);

static int hg_json_object(HGJSONParser *p, HGRequestInspectorResult *result,
                          unsigned int depth) {
    unsigned char key[HG_INSPECTOR_MAX_JSON_KEY_LENGTH];
    size_t key_length;
    p->position++;
    hg_json_ws(p);
    if (p->position < p->length && p->bytes[p->position] == '}') {
        p->position++; return 1;
    }
    for (;;) {
        if (!hg_json_string(p, key, sizeof(key), &key_length, 1)) return 0;
        hg_classify_field_name(key, key_length, HG_FIELD_SOURCE_BODY, result);
        hg_json_ws(p);
        if (p->position >= p->length || p->bytes[p->position] != ':') return 0;
        p->position++;
        if (!hg_json_value(p, result, depth + 1u)) return 0;
        hg_json_ws(p);
        if (p->position >= p->length) return 0;
        if (p->bytes[p->position] == '}') { p->position++; return 1; }
        if (p->bytes[p->position] != ',') return 0;
        p->position++;
        hg_json_ws(p);
    }
}

static int hg_json_array(HGJSONParser *p, HGRequestInspectorResult *result,
                         unsigned int depth) {
    p->position++;
    hg_json_ws(p);
    if (p->position < p->length && p->bytes[p->position] == ']') {
        p->position++; return 1;
    }
    for (;;) {
        if (!hg_json_value(p, result, depth + 1u)) return 0;
        hg_json_ws(p);
        if (p->position >= p->length) return 0;
        if (p->bytes[p->position] == ']') { p->position++; return 1; }
        if (p->bytes[p->position] != ',') return 0;
        p->position++;
        hg_json_ws(p);
    }
}

static int hg_json_number(HGJSONParser *p) {
    size_t start = p->position;
    if (p->position < p->length && p->bytes[p->position] == '-') p->position++;
    if (p->position >= p->length) return 0;
    if (p->bytes[p->position] == '0') {
        p->position++;
        if (p->position < p->length && p->bytes[p->position] >= '0' &&
            p->bytes[p->position] <= '9') return 0;
    } else if (p->bytes[p->position] >= '1' && p->bytes[p->position] <= '9') {
        while (p->position < p->length && p->bytes[p->position] >= '0' &&
               p->bytes[p->position] <= '9') p->position++;
    } else return 0;
    if (p->position < p->length && p->bytes[p->position] == '.') {
        p->position++;
        if (p->position >= p->length || p->bytes[p->position] < '0' ||
            p->bytes[p->position] > '9') return 0;
        while (p->position < p->length && p->bytes[p->position] >= '0' &&
               p->bytes[p->position] <= '9') p->position++;
    }
    if (p->position < p->length &&
        (p->bytes[p->position] == 'e' || p->bytes[p->position] == 'E')) {
        p->position++;
        if (p->position < p->length &&
            (p->bytes[p->position] == '+' || p->bytes[p->position] == '-')) p->position++;
        if (p->position >= p->length || p->bytes[p->position] < '0' ||
            p->bytes[p->position] > '9') return 0;
        while (p->position < p->length && p->bytes[p->position] >= '0' &&
               p->bytes[p->position] <= '9') p->position++;
    }
    return p->position > start;
}

static int hg_json_literal(HGJSONParser *p, const char *literal) {
    size_t n = strlen(literal);
    if (p->length - p->position < n ||
        memcmp(p->bytes + p->position, literal, n) != 0) return 0;
    p->position += n;
    return 1;
}

static int hg_json_value(HGJSONParser *p, HGRequestInspectorResult *result,
                         unsigned int depth) {
    unsigned char c;
    if (depth > HG_INSPECTOR_MAX_JSON_DEPTH ||
        p->token_count >= HG_INSPECTOR_MAX_JSON_TOKENS) {
        p->limit_exceeded = 1;
        return 0;
    }
    p->token_count++;
    hg_json_ws(p);
    if (p->position >= p->length) return 0;
    c = p->bytes[p->position];
    if (c == '{') return hg_json_object(p, result, depth);
    if (c == '[') return hg_json_array(p, result, depth);
    if (c == '"') return hg_json_string(p, NULL, 0u, NULL, 0);
    if (c == 't') return hg_json_literal(p, "true");
    if (c == 'f') return hg_json_literal(p, "false");
    if (c == 'n') return hg_json_literal(p, "null");
    return hg_json_number(p);
}

static HGInspectorReason hg_inspect_json(const unsigned char *body, size_t length,
                                         HGRequestInspectorResult *result) {
    HGJSONParser p;
    p.bytes = body;
    p.length = length;
    p.position = 0u;
    p.token_count = 0u;
    p.limit_exceeded = 0;
    p.opaque_encoded_value = 0;
    if (!hg_json_value(&p, result, 0u)) {
        return p.limit_exceeded ? HG_INSPECTOR_REASON_JSON_LIMIT
                                : HG_INSPECTOR_REASON_MALFORMED_JSON;
    }
    hg_json_ws(&p);
    if (p.position != p.length) return HG_INSPECTOR_REASON_MALFORMED_JSON;
    return p.opaque_encoded_value ? HG_INSPECTOR_REASON_OPAQUE_ENCODED_VALUE
                                  : HG_INSPECTOR_REASON_OK;
}

HGRequestInspectorResult HGRequestInspect(const HGRequestInspectorInput *input) {
    HGRequestInspectorResult result = {0};
    size_t i, count;
    int headers_valid = 1;
    int query_valid = 1;
    int body_valid = 1;

    result.data_flags = HG_ENDPOINT_DATA_NONE;
    result.detected_data_flags = HG_ENDPOINT_DATA_NONE;
    result.header_data_flags = HG_ENDPOINT_DATA_NONE;
    result.query_data_flags = HG_ENDPOINT_DATA_NONE;
    result.body_data_flags = HG_ENDPOINT_DATA_NONE;
    result.uncertain_data_flags = HG_ENDPOINT_DATA_NONE;
    result.reason = HG_INSPECTOR_REASON_OK;
    result.inspection_complete = 1;

    if (input == NULL) {
        hg_mark_incomplete(&result, HG_INSPECTOR_REASON_INVALID_INPUT,
                           HG_ENDPOINT_DATA_CREDENTIALS |
                           HG_ENDPOINT_DATA_PERSONAL_IDENTIFIERS |
                           HG_ENDPOINT_DATA_SENSITIVE_HEADERS |
                           HG_ENDPOINT_DATA_SENSITIVE_QUERY);
        return result;
    }

    /*
     * Validate each source independently. A broken Body pointer must not
     * prevent inspection of valid Header names or Query metadata.
     */
    if (input->header_count > 0u && input->header_names == NULL) {
        hg_mark_incomplete(&result, HG_INSPECTOR_REASON_INVALID_HEADER_NAME,
                           HG_ENDPOINT_DATA_CREDENTIALS |
                           HG_ENDPOINT_DATA_SENSITIVE_HEADERS);
        headers_valid = 0;
    }
    if (input->query_length > 0u && input->query == NULL) {
        hg_mark_incomplete(&result, HG_INSPECTOR_REASON_INVALID_INPUT,
                           HG_ENDPOINT_DATA_SENSITIVE_QUERY);
        query_valid = 0;
    }
    if (input->body_length > 0u && input->body == NULL) {
        hg_mark_incomplete(&result, HG_INSPECTOR_REASON_INVALID_INPUT,
                           HG_ENDPOINT_DATA_CREDENTIALS |
                           HG_ENDPOINT_DATA_PERSONAL_IDENTIFIERS);
        body_valid = 0;
    }
    if ((input->body_capture_complete != 0 && input->body_capture_complete != 1) ||
        (input->body_streamed != 0 && input->body_streamed != 1) ||
        (unsigned int)input->body_kind > (unsigned int)HG_INSPECTOR_BODY_BINARY) {
        hg_mark_incomplete(&result, HG_INSPECTOR_REASON_INVALID_INPUT,
                           HG_ENDPOINT_DATA_CREDENTIALS |
                           HG_ENDPOINT_DATA_PERSONAL_IDENTIFIERS);
        body_valid = 0;
    }

    if (headers_valid) {
        count = input->header_count;
        if (count > HG_INSPECTOR_MAX_HEADERS) {
            count = HG_INSPECTOR_MAX_HEADERS;
            hg_mark_incomplete(&result, HG_INSPECTOR_REASON_HEADER_LIMIT,
                               HG_ENDPOINT_DATA_CREDENTIALS |
                               HG_ENDPOINT_DATA_SENSITIVE_HEADERS);
        }

        for (i = 0u; i < count; i++) {
            const char *name = input->header_names[i];
            size_t length = 0u, j;
            if (name == NULL) {
                hg_mark_incomplete(&result, HG_INSPECTOR_REASON_INVALID_HEADER_NAME,
                                   HG_ENDPOINT_DATA_CREDENTIALS |
                                   HG_ENDPOINT_DATA_SENSITIVE_HEADERS);
                continue;
            }
            while (length <= HG_INSPECTOR_MAX_HEADER_NAME && name[length] != '\0') length++;
            if (length == 0u || length > HG_INSPECTOR_MAX_HEADER_NAME) {
                hg_mark_incomplete(&result, HG_INSPECTOR_REASON_INVALID_HEADER_NAME,
                                   HG_ENDPOINT_DATA_CREDENTIALS |
                                   HG_ENDPOINT_DATA_SENSITIVE_HEADERS);
                continue;
            }
            for (j = 0u; j < length; j++) {
                if (!hg_is_header_token((unsigned char)name[j])) break;
            }
            if (j != length) {
                hg_mark_incomplete(&result, HG_INSPECTOR_REASON_INVALID_HEADER_NAME,
                                   HG_ENDPOINT_DATA_CREDENTIALS |
                                   HG_ENDPOINT_DATA_SENSITIVE_HEADERS);
                continue;
            }
            hg_classify_field_name((const unsigned char *)name, length,
                                   HG_FIELD_SOURCE_HEADER, &result);
        }
    }

    if (query_valid) {
        hg_inspect_query(input->query, input->query_length, &result);
    }

    if (body_valid) {
        if (input->body_streamed) {
            hg_mark_incomplete(&result, HG_INSPECTOR_REASON_STREAMED_BODY,
                               HG_ENDPOINT_DATA_CREDENTIALS |
                               HG_ENDPOINT_DATA_PERSONAL_IDENTIFIERS);
        }
        if (!input->body_capture_complete) {
            hg_mark_incomplete(&result, HG_INSPECTOR_REASON_INCOMPLETE_BODY,
                               HG_ENDPOINT_DATA_CREDENTIALS |
                               HG_ENDPOINT_DATA_PERSONAL_IDENTIFIERS);
        }
        if (input->body_length > HG_INSPECTOR_MAX_BODY_LENGTH) {
            hg_mark_incomplete(&result, HG_INSPECTOR_REASON_BODY_LIMIT,
                               HG_ENDPOINT_DATA_CREDENTIALS |
                               HG_ENDPOINT_DATA_PERSONAL_IDENTIFIERS);
            hg_inspect_body_markers(input->body, HG_INSPECTOR_MAX_BODY_LENGTH, &result);
            return result;
        }

        if (input->body_length > 0u) {
            if (input->body_kind == HG_INSPECTOR_BODY_MULTIPART) {
                hg_mark_incomplete(&result, HG_INSPECTOR_REASON_UNSUPPORTED_MULTIPART,
                                   HG_ENDPOINT_DATA_CREDENTIALS |
                                   HG_ENDPOINT_DATA_PERSONAL_IDENTIFIERS);
            } else if (input->body_kind == HG_INSPECTOR_BODY_COMPRESSED) {
                /* Never scan compressed octets for plaintext markers. */
                hg_mark_incomplete(&result, HG_INSPECTOR_REASON_UNSUPPORTED_CONTENT_ENCODING,
                                   HG_ENDPOINT_DATA_CREDENTIALS |
                                   HG_ENDPOINT_DATA_PERSONAL_IDENTIFIERS);
            } else if (input->body_kind == HG_INSPECTOR_BODY_BINARY) {
                hg_mark_incomplete(&result, HG_INSPECTOR_REASON_UNSUPPORTED_BINARY_FORMAT,
                                   HG_ENDPOINT_DATA_CREDENTIALS |
                                   HG_ENDPOINT_DATA_PERSONAL_IDENTIFIERS);
            } else {
                hg_inspect_body_markers(input->body, input->body_length, &result);
                if (input->body_kind == HG_INSPECTOR_BODY_FORM_URLENCODED) {
                    hg_inspect_form(input->body, input->body_length, &result);
                } else if (input->body_kind == HG_INSPECTOR_BODY_JSON) {
                    HGInspectorReason json_reason =
                        hg_inspect_json(input->body, input->body_length, &result);
                    if (json_reason != HG_INSPECTOR_REASON_OK) {
                        hg_mark_incomplete(&result, json_reason,
                                           HG_ENDPOINT_DATA_CREDENTIALS |
                                           HG_ENDPOINT_DATA_PERSONAL_IDENTIFIERS);
                    }
                } else {
                    hg_mark_incomplete(&result, HG_INSPECTOR_REASON_UNSUPPORTED_BODY_KIND,
                                       HG_ENDPOINT_DATA_CREDENTIALS |
                                       HG_ENDPOINT_DATA_PERSONAL_IDENTIFIERS);
                }
            }
        }

        if (input->body_streamed && input->body_length == 0u) {
            hg_mark_incomplete(&result, HG_INSPECTOR_REASON_STREAMED_BODY,
                               HG_ENDPOINT_DATA_CREDENTIALS |
                               HG_ENDPOINT_DATA_PERSONAL_IDENTIFIERS);
        }
    }

    return result;
}

const char *HGInspectorReasonName(HGInspectorReason reason) {
    switch (reason) {
        case HG_INSPECTOR_REASON_OK: return "ok";
        case HG_INSPECTOR_REASON_INVALID_INPUT: return "invalid-input";
        case HG_INSPECTOR_REASON_HEADER_LIMIT: return "header-limit";
        case HG_INSPECTOR_REASON_INVALID_HEADER_NAME: return "invalid-header-name";
        case HG_INSPECTOR_REASON_QUERY_LIMIT: return "query-limit";
        case HG_INSPECTOR_REASON_AMBIGUOUS_QUERY_KEY: return "ambiguous-query-key";
        case HG_INSPECTOR_REASON_BODY_LIMIT: return "body-limit";
        case HG_INSPECTOR_REASON_STREAMED_BODY: return "streamed-body";
        case HG_INSPECTOR_REASON_INCOMPLETE_BODY: return "incomplete-body";
        case HG_INSPECTOR_REASON_UNSUPPORTED_BODY_KIND: return "unsupported-body-kind";
        case HG_INSPECTOR_REASON_MALFORMED_FORM: return "malformed-form";
        case HG_INSPECTOR_REASON_MALFORMED_JSON: return "malformed-json";
        case HG_INSPECTOR_REASON_JSON_LIMIT: return "json-limit";
        case HG_INSPECTOR_REASON_OPAQUE_ENCODED_VALUE: return "opaque-encoded-value";
        case HG_INSPECTOR_REASON_UNSUPPORTED_MULTIPART: return "unsupported-multipart";
        case HG_INSPECTOR_REASON_UNSUPPORTED_CONTENT_ENCODING: return "unsupported-content-encoding";
        case HG_INSPECTOR_REASON_UNSUPPORTED_BINARY_FORMAT: return "unsupported-binary-format";
        default: return "unknown";
    }
}
