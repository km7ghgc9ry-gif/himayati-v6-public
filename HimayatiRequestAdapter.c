#include "HimayatiRequestAdapter.h"

static const unsigned int HG_ADAPTER_ALL_SENSITIVE_FLAGS =
    HG_ENDPOINT_DATA_CREDENTIALS |
    HG_ENDPOINT_DATA_PERSONAL_IDENTIFIERS |
    HG_ENDPOINT_DATA_SENSITIVE_HEADERS |
    HG_ENDPOINT_DATA_SENSITIVE_QUERY;

static HGRequestAdapterResult hg_adapter_result(HGRequestAdapterReason adapter_reason,
                                                 HGInspectorReason inspector_reason,
                                                 unsigned int data_flags,
                                                 unsigned int detected_data_flags,
                                                 unsigned int uncertain_data_flags,
                                                 unsigned int header_data_flags,
                                                 unsigned int query_data_flags,
                                                 unsigned int body_data_flags,
                                                 int inspection_complete,
                                                 HGShadowResult shadow) {
    HGRequestAdapterResult result;
    result.adapter_reason = adapter_reason;
    result.inspector_reason = inspector_reason;
    result.data_flags = data_flags;
    result.detected_data_flags = detected_data_flags;
    result.uncertain_data_flags = uncertain_data_flags;
    result.header_data_flags = header_data_flags;
    result.query_data_flags = query_data_flags;
    result.body_data_flags = body_data_flags;
    result.inspection_complete = inspection_complete ? 1 : 0;
    result.shadow = shadow;
    return result;
}

static HGShadowResult hg_adapter_review_shadow(void) {
    HGShadowResult result;
    result.policy_decision = HG_ENDPOINT_REVIEW;
    result.policy_reason = HG_ENDPOINT_REASON_INVALID_INPUT;
    result.event = HG_SHADOW_EVENT_NEEDS_REVIEW;
    result.action = HG_SHADOW_ACTION_PASS_THROUGH;
    result.matched_rule_index = -1;
    return result;
}

static int hg_adapter_has_text(const char *value) {
    return value != NULL && value[0] != '\0';
}

static unsigned char hg_adapter_ascii_lower(unsigned char value) {
    if (value >= 'A' && value <= 'Z') {
        return (unsigned char)(value + ('a' - 'A'));
    }
    return value;
}

static int hg_adapter_is_https(const char *scheme) {
    static const char expected[] = "https";
    size_t index = 0u;
    if (scheme == NULL) return 0;
    while (expected[index] != '\0') {
        if (scheme[index] == '\0' ||
            hg_adapter_ascii_lower((unsigned char)scheme[index]) !=
            (unsigned char)expected[index]) return 0;
        index++;
    }
    return scheme[index] == '\0';
}

HGRequestAdapterResult HGRequestAdapterEvaluate(const HGRequestAdapterInput *input,
                                                const HGEndpointRule *rules,
                                                size_t rule_count) {
    HGRequestInspectorResult inspected;
    HGEndpointInput endpoint;
    HGShadowResult shadow;
    HGRequestAdapterReason adapter_reason = HG_ADAPTER_REASON_OK;
    unsigned int flags;
    unsigned int detected_flags;
    unsigned int uncertain_flags;
    int metadata_valid = 1;
    int inspection_complete;

    if (input == NULL) {
        inspected = HGRequestInspect(NULL);
        shadow = hg_adapter_review_shadow();
        return hg_adapter_result(HG_ADAPTER_REASON_INVALID_INPUT,
                                 inspected.reason,
                                 inspected.data_flags,
                                 inspected.detected_data_flags,
                                 inspected.uncertain_data_flags,
                                 inspected.header_data_flags,
                                 inspected.query_data_flags,
                                 inspected.body_data_flags,
                                 0,
                                 shadow);
    }

    /*
     * Never treat missing inspection metadata as an empty safe request.
     * HGRequestInspect(NULL) returns conservative flags and incomplete status.
     */
    inspected = HGRequestInspect(input->inspection);
    flags = inspected.data_flags;
    detected_flags = inspected.detected_data_flags;
    uncertain_flags = inspected.uncertain_data_flags;

    if ((input->url_components_valid != 0 && input->url_components_valid != 1) ||
        (input->path_is_percent_encoded != 0 && input->path_is_percent_encoded != 1) ||
        (input->query_is_percent_encoded != 0 && input->query_is_percent_encoded != 1) ||
        (input->url_has_userinfo != 0 && input->url_has_userinfo != 1)) {
        adapter_reason = HG_ADAPTER_REASON_INVALID_INPUT;
        metadata_valid = 0;
    } else if (input->url_components_valid == 0) {
        adapter_reason = HG_ADAPTER_REASON_URL_COMPONENTS_INCOMPLETE;
        metadata_valid = 0;
    } else if (!hg_adapter_has_text(input->scheme) ||
               !hg_adapter_has_text(input->host) ||
               !hg_adapter_has_text(input->method) ||
               !hg_adapter_has_text(input->path) ||
               input->effective_port == 0u ||
               input->effective_port > 65535u) {
        adapter_reason = HG_ADAPTER_REASON_MISSING_URL_FIELD;
        metadata_valid = 0;
    } else if (input->path_is_percent_encoded == 0) {
        adapter_reason = HG_ADAPTER_REASON_PATH_NOT_PERCENT_ENCODED;
        metadata_valid = 0;
    } else if (input->query_is_percent_encoded == 0) {
        adapter_reason = HG_ADAPTER_REASON_QUERY_NOT_PERCENT_ENCODED;
        metadata_valid = 0;
    } else if (input->url_has_userinfo != 0) {
        adapter_reason = HG_ADAPTER_REASON_URL_USERINFO_PRESENT;
        flags |= HG_ENDPOINT_DATA_CREDENTIALS;
        detected_flags |= HG_ENDPOINT_DATA_CREDENTIALS;
        metadata_valid = 0;
    } else if (!hg_adapter_is_https(input->scheme)) {
        adapter_reason = HG_ADAPTER_REASON_UNSUPPORTED_SCHEME;
        metadata_valid = 0;
    } else if (input->effective_port != 443u) {
        adapter_reason = HG_ADAPTER_REASON_PORT_NOT_443;
        metadata_valid = 0;
    }

    inspection_complete = inspected.inspection_complete && metadata_valid;
    if (!inspected.inspection_complete) {
        if (adapter_reason == HG_ADAPTER_REASON_OK) {
            adapter_reason = HG_ADAPTER_REASON_INSPECTION_INCOMPLETE;
        }
        /* Keep the inspector's source-specific uncertainty; the aggregate
         * flags below remain conservative for legacy diagnostics. */
        flags |= HG_ADAPTER_ALL_SENSITIVE_FLAGS;
    }

    if (!metadata_valid) {
        /*
         * Missing or ambiguously parsed URL metadata cannot authorize a route.
         * Conservative flags plus an incomplete inspection force REVIEW in
         * the endpoint engine, while emergency controls still take precedence.
         */
        flags |= HG_ADAPTER_ALL_SENSITIVE_FLAGS;
        uncertain_flags |= HG_ADAPTER_ALL_SENSITIVE_FLAGS;
    }

    endpoint.scheme = input->scheme;
    endpoint.host = input->host;
    endpoint.method = input->method;
    endpoint.path = input->path;
    endpoint.observed_data_flags = detected_flags;
    endpoint.uncertain_data_flags = uncertain_flags;
    endpoint.body_inspection_complete = inspection_complete;
    endpoint.panic_mode = input->panic_mode;
    endpoint.quarantined_host = input->quarantined_host;

    shadow = HGShadowPolicyEvaluate(&endpoint, rules, rule_count);

    return hg_adapter_result(adapter_reason,
                             inspected.reason,
                             flags,
                             detected_flags,
                             uncertain_flags,
                             inspected.header_data_flags,
                             inspected.query_data_flags,
                             inspected.body_data_flags,
                             inspection_complete,
                             shadow);
}

const char *HGRequestAdapterReasonName(HGRequestAdapterReason reason) {
    switch (reason) {
        case HG_ADAPTER_REASON_OK: return "ok";
        case HG_ADAPTER_REASON_INVALID_INPUT: return "invalid-input";
        case HG_ADAPTER_REASON_URL_COMPONENTS_INCOMPLETE: return "url-components-incomplete";
        case HG_ADAPTER_REASON_MISSING_URL_FIELD: return "missing-url-field";
        case HG_ADAPTER_REASON_PATH_NOT_PERCENT_ENCODED: return "path-not-percent-encoded";
        case HG_ADAPTER_REASON_QUERY_NOT_PERCENT_ENCODED: return "query-not-percent-encoded";
        case HG_ADAPTER_REASON_URL_USERINFO_PRESENT: return "url-userinfo-present";
        case HG_ADAPTER_REASON_UNSUPPORTED_SCHEME: return "unsupported-scheme";
        case HG_ADAPTER_REASON_PORT_NOT_443: return "port-not-443";
        case HG_ADAPTER_REASON_INSPECTION_INCOMPLETE: return "inspection-incomplete";
        default: return "unknown";
    }
}
