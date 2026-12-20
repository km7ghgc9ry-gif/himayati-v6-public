#ifndef HIMAYATI_REQUEST_ADAPTER_H
#define HIMAYATI_REQUEST_ADAPTER_H

#include "HimayatiRequestInspector.h"
#include "HimayatiShadowPolicy.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    HG_ADAPTER_REASON_OK = 0,
    HG_ADAPTER_REASON_INVALID_INPUT,
    HG_ADAPTER_REASON_URL_COMPONENTS_INCOMPLETE,
    HG_ADAPTER_REASON_MISSING_URL_FIELD,
    HG_ADAPTER_REASON_PATH_NOT_PERCENT_ENCODED,
    HG_ADAPTER_REASON_QUERY_NOT_PERCENT_ENCODED,
    HG_ADAPTER_REASON_URL_USERINFO_PRESENT,
    HG_ADAPTER_REASON_UNSUPPORTED_SCHEME,
    HG_ADAPTER_REASON_PORT_NOT_443,
    HG_ADAPTER_REASON_INSPECTION_INCOMPLETE
} HGRequestAdapterReason;

/*
 * URL fields must come from a trusted Foundation URLComponents instance
 * created from the actual URLRequest URL:
 * - scheme and host from URLComponents
 * - path from percentEncodedPath (never the decoded path property)
 * - query from percentEncodedQuery (without '?' or '#')
 * - effective_port is URLComponents.port or the scheme's actual default port
 * - url_has_userinfo is true if URLComponents.user or .password is present
 *
 * Header names must come from URLRequest.allHTTPHeaderFields.keys only.
 * Do not pass header values to the inspector.
 *
 * If URLRequest.httpBodyStream is non-nil, do not read or consume it.
 * Set inspection.body_streamed=1 and body_capture_complete=0.
 *
 * This module does not parse URLs, infer content types, copy body streams,
 * alter requests, or install URLSession hooks. It only joins already parsed
 * request metadata with the bounded inspector and endpoint Shadow policy.
 */
typedef struct {
    int url_components_valid;
    int path_is_percent_encoded;
    int query_is_percent_encoded;
    int url_has_userinfo;

    unsigned int effective_port;
    const char *scheme;
    const char *host;
    const char *method;
    const char *path;

    const HGRequestInspectorInput *inspection;

    int panic_mode;
    int quarantined_host;
} HGRequestAdapterInput;

/*
 * Privacy-minimal output. No URL, hostname, path, query, header/body value,
 * cookie, token, account name, device ID, or request-owned string is returned.
 */
typedef struct {
    HGRequestAdapterReason adapter_reason;
    HGInspectorReason inspector_reason;
    /* Aggregate confirmed plus conservative flags for audit/diagnostics. */
    unsigned int data_flags;
    unsigned int detected_data_flags;
    unsigned int uncertain_data_flags;
    unsigned int header_data_flags;
    unsigned int query_data_flags;
    unsigned int body_data_flags;
    int inspection_complete;
    HGShadowResult shadow;
} HGRequestAdapterResult;

HGRequestAdapterResult HGRequestAdapterEvaluate(const HGRequestAdapterInput *input,
                                                const HGEndpointRule *rules,
                                                size_t rule_count);

const char *HGRequestAdapterReasonName(HGRequestAdapterReason reason);

#ifdef __cplusplus
}
#endif

#endif
