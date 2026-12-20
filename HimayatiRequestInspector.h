#ifndef HIMAYATI_REQUEST_INSPECTOR_H
#define HIMAYATI_REQUEST_INSPECTOR_H

#include "HimayatiEndpointPolicy.h"
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define HG_INSPECTOR_MAX_HEADERS 64u
#define HG_INSPECTOR_MAX_HEADER_NAME 128u
#define HG_INSPECTOR_MAX_QUERY_LENGTH 8192u
#define HG_INSPECTOR_MAX_BODY_LENGTH 32768u
#define HG_INSPECTOR_MAX_JSON_DEPTH 16u
#define HG_INSPECTOR_MAX_JSON_TOKENS 4096u
#define HG_INSPECTOR_MAX_JSON_KEY_LENGTH 255u

typedef enum {
    HG_INSPECTOR_BODY_NONE = 0,
    HG_INSPECTOR_BODY_FORM_URLENCODED,
    HG_INSPECTOR_BODY_JSON,
    HG_INSPECTOR_BODY_OTHER,
    HG_INSPECTOR_BODY_MULTIPART,
    HG_INSPECTOR_BODY_COMPRESSED,
    HG_INSPECTOR_BODY_BINARY
} HGInspectorBodyKind;

typedef enum {
    HG_INSPECTOR_REASON_OK = 0,
    HG_INSPECTOR_REASON_INVALID_INPUT,
    HG_INSPECTOR_REASON_HEADER_LIMIT,
    HG_INSPECTOR_REASON_INVALID_HEADER_NAME,
    HG_INSPECTOR_REASON_QUERY_LIMIT,
    HG_INSPECTOR_REASON_AMBIGUOUS_QUERY_KEY,
    HG_INSPECTOR_REASON_BODY_LIMIT,
    HG_INSPECTOR_REASON_STREAMED_BODY,
    HG_INSPECTOR_REASON_INCOMPLETE_BODY,
    HG_INSPECTOR_REASON_UNSUPPORTED_BODY_KIND,
    HG_INSPECTOR_REASON_MALFORMED_FORM,
    HG_INSPECTOR_REASON_MALFORMED_JSON,
    HG_INSPECTOR_REASON_JSON_LIMIT,
    HG_INSPECTOR_REASON_OPAQUE_ENCODED_VALUE,
    HG_INSPECTOR_REASON_UNSUPPORTED_MULTIPART,
    HG_INSPECTOR_REASON_UNSUPPORTED_CONTENT_ENCODING,
    HG_INSPECTOR_REASON_UNSUPPORTED_BINARY_FORMAT
} HGInspectorReason;

/* Header NAMES only: header values are never exposed or copied. Query points
 * to the raw query component without '?' or '#'; query values are never
 * returned or stored. Encoded parameter names are treated as ambiguous.
 *
 * Body support is limited to JSON and application/x-www-form-urlencoded.
 * Base64/JWT-shaped opaque JSON string values, multipart bodies, compressed
 * bodies, other binary formats, unknown encodings, streams and partial
 * captures remain incomplete; values are never decoded/stored. The caller
 * may set a specific body kind from parsed metadata, without passing or
 * retaining Content-Type/Content-Encoding header values here. */
typedef struct {
    const char *const *header_names;
    size_t header_count;
    const char *query;
    size_t query_length;
    const unsigned char *body;
    size_t body_length;
    HGInspectorBodyKind body_kind;
    int body_capture_complete;
    int body_streamed;
} HGRequestInspectorInput;

/* Metadata-only result. No URL, field name/value, header value, body byte,
 * cookie, token, user ID, device ID, or copied string is returned.
 * Forward data_flags to HGEndpointInput.observed_data_flags and
 * inspection_complete to HGEndpointInput.body_inspection_complete. */
typedef struct {
    /* Union of confirmed findings and conservative uncertainty flags. */
    unsigned int data_flags;

    /* Confirmed findings, retained even when a different source is incomplete. */
    unsigned int detected_data_flags;
    unsigned int header_data_flags;
    unsigned int query_data_flags;
    unsigned int body_data_flags;

    /* Conservative flags caused by incomplete or ambiguous inspection. */
    unsigned int uncertain_data_flags;

    HGInspectorReason reason;
    int inspection_complete;
} HGRequestInspectorResult;

HGRequestInspectorResult HGRequestInspect(const HGRequestInspectorInput *input);
const char *HGInspectorReasonName(HGInspectorReason reason);

#ifdef __cplusplus
}
#endif

#endif
