#include "HimayatiEndpointPolicy.h"

#include <string.h>

typedef enum {
    HG_ENDPOINT_METHOD_INVALID = 0,
    HG_ENDPOINT_METHOD_READ,
    HG_ENDPOINT_METHOD_WRITE,
    HG_ENDPOINT_METHOD_UNSUPPORTED
} HGEndpointMethodClass;

static size_t hg_bounded_length(const char *value, size_t maximum) {
    size_t length = 0;
    if (value == NULL) return maximum + 1u;
    while (length <= maximum && value[length] != '\0') length++;
    return length;
}

static int hg_has_text(const char *value, size_t maximum) {
    size_t length = hg_bounded_length(value, maximum);
    return length > 0u && length <= maximum;
}

static unsigned char hg_ascii_lower(unsigned char value) {
    if (value >= 'A' && value <= 'Z') {
        return (unsigned char)(value + ('a' - 'A'));
    }
    return value;
}

static int hg_ascii_equal_case_insensitive(const char *left, const char *right) {
    size_t index = 0u;
    if (left == NULL || right == NULL) return 0;
    while (left[index] != '\0' && right[index] != '\0') {
        if (hg_ascii_lower((unsigned char)left[index]) !=
            hg_ascii_lower((unsigned char)right[index])) return 0;
        index++;
    }
    return left[index] == '\0' && right[index] == '\0';
}

static int hg_hosts_equal(const char *left, const char *right) {
    size_t left_length = hg_bounded_length(left, 255u);
    size_t right_length = hg_bounded_length(right, 255u);
    size_t index;

    if (left_length == 0u || left_length > 255u ||
        right_length == 0u || right_length > 255u) return 0;
    if (left[left_length - 1u] == '.') left_length--;
    if (right[right_length - 1u] == '.') right_length--;
    if (left_length != right_length || left_length == 0u) return 0;

    for (index = 0u; index < left_length; index++) {
        if (hg_ascii_lower((unsigned char)left[index]) !=
            hg_ascii_lower((unsigned char)right[index])) return 0;
    }
    return 1;
}

static HGEndpointMethodClass hg_classify_method(const char *method) {
    if (!hg_has_text(method, 32u)) return HG_ENDPOINT_METHOD_INVALID;

    if (strcmp(method, "GET") == 0 ||
        strcmp(method, "HEAD") == 0 ||
        strcmp(method, "OPTIONS") == 0) {
        return HG_ENDPOINT_METHOD_READ;
    }

    if (strcmp(method, "POST") == 0 ||
        strcmp(method, "PUT") == 0 ||
        strcmp(method, "PATCH") == 0 ||
        strcmp(method, "DELETE") == 0) {
        return HG_ENDPOINT_METHOD_WRITE;
    }

    return HG_ENDPOINT_METHOD_UNSUPPORTED;
}

/*
 * The policy engine does not decode or rewrite a URL path. It accepts a
 * conservative, already-parsed path and rejects syntax that commonly creates
 * parser disagreement or path traversal ambiguity.
 */
static int hg_is_safe_exact_path(const char *path) {
    size_t length = hg_bounded_length(path, HG_ENDPOINT_MAX_PATH_LENGTH);
    size_t segment_start = 1u;
    size_t index;

    if (length == 0u || length > HG_ENDPOINT_MAX_PATH_LENGTH || path[0] != '/') {
        return 0;
    }

    for (index = 0u; index < length; index++) {
        unsigned char character = (unsigned char)path[index];
        if (character < 0x21u || character > 0x7eu ||
            character == '%' || character == '?' || character == '#' ||
            character == '\\') {
            return 0;
        }
        if (character == '/' && index > 0u && path[index - 1u] == '/') {
            return 0;
        }
    }

    for (index = 1u; index <= length; index++) {
        if (index == length || path[index] == '/') {
            size_t segment_length = index - segment_start;
            if ((segment_length == 1u && path[segment_start] == '.') ||
                (segment_length == 2u && path[segment_start] == '.' &&
                 path[segment_start + 1u] == '.')) {
                return 0;
            }
            segment_start = index + 1u;
        }
    }

    return 1;
}

static HGEndpointResult hg_result(HGEndpointDecision decision,
                                  HGEndpointReason reason,
                                  int matched_rule_index) {
    HGEndpointResult result;
    result.decision = decision;
    result.reason = reason;
    result.matched_rule_index = matched_rule_index;
    return result;
}

static int hg_rule_is_valid(const HGEndpointRule *rule) {
    HGEndpointMethodClass method_class;
    const unsigned int known_flags =
        HG_ENDPOINT_DATA_CREDENTIALS |
        HG_ENDPOINT_DATA_PERSONAL_IDENTIFIERS |
        HG_ENDPOINT_DATA_SENSITIVE_HEADERS |
        HG_ENDPOINT_DATA_SENSITIVE_QUERY;

    if (rule == NULL ||
        !hg_has_text(rule->host, 255u) ||
        !hg_has_text(rule->method, 32u) ||
        !hg_is_safe_exact_path(rule->path) ||
        !hg_has_text(rule->purpose, HG_ENDPOINT_MAX_METADATA_LENGTH) ||
        !hg_has_text(rule->evidence_ref, HG_ENDPOINT_MAX_METADATA_LENGTH)) {
        return 0;
    }

    if (HGHostClassify(rule->host) != HG_HOST_ROBLOX_DOCUMENTED_EXACT) {
        return 0;
    }

    method_class = hg_classify_method(rule->method);
    if (method_class != HG_ENDPOINT_METHOD_READ && 
        method_class != HG_ENDPOINT_METHOD_WRITE) {
        return 0;
    }

    if ((rule->allowed_data_flags & ~known_flags) != 0u) return 0;
    if (rule->allow_write != 0 && rule->allow_write != 1) return 0;
    if (method_class == HG_ENDPOINT_METHOD_READ && rule->allow_write != 0) return 0;

    return 1;
}

HGEndpointResult HGEndpointPolicyEvaluate(const HGEndpointInput *input,
                                          const HGEndpointRule *rules,
                                          size_t rule_count) {
    HGEndpointMethodClass request_method_class;
    size_t index;
    int matched_index = -1;
    const unsigned int known_flags =
        HG_ENDPOINT_DATA_CREDENTIALS |
        HG_ENDPOINT_DATA_PERSONAL_IDENTIFIERS |
        HG_ENDPOINT_DATA_SENSITIVE_HEADERS |
        HG_ENDPOINT_DATA_SENSITIVE_QUERY;

    if (input == NULL) {
        return hg_result(HG_ENDPOINT_REVIEW, HG_ENDPOINT_REASON_INVALID_INPUT, -1);
    }

    /* Emergency controls are evaluated before ordinary route authorization. */
    if (input->panic_mode != 0) {
        return hg_result(HG_ENDPOINT_BLOCK, HG_ENDPOINT_REASON_PANIC_LOCK, -1);
    }
    if (input->quarantined_host != 0) {
        return hg_result(HG_ENDPOINT_BLOCK, HG_ENDPOINT_REASON_QUARANTINED_HOST, -1);
    }

    if (!hg_has_text(input->scheme, 16u) ||
        !hg_has_text(input->host, 255u) ||
        !hg_has_text(input->method, 32u) ||
        (input->body_inspection_complete != 0 && input->body_inspection_complete != 1) ||
        (input->observed_data_flags & ~known_flags) != 0u ||
        (input->uncertain_data_flags & ~known_flags) != 0u) {
        return hg_result(HG_ENDPOINT_REVIEW, HG_ENDPOINT_REASON_INVALID_INPUT, -1);
    }
    if (!hg_ascii_equal_case_insensitive(input->scheme, "https")) {
        return hg_result(HG_ENDPOINT_REVIEW, HG_ENDPOINT_REASON_UNSUPPORTED_SCHEME, -1);
    }
    if (!hg_is_safe_exact_path(input->path)) {
        return hg_result(HG_ENDPOINT_REVIEW, HG_ENDPOINT_REASON_INVALID_PATH, -1);
    }

    if (HGHostClassify(input->host) == HG_HOST_INVALID) {
        return hg_result(HG_ENDPOINT_REVIEW, HG_ENDPOINT_REASON_INVALID_HOST, -1);
    }
    if (HGHostClassify(input->host) != HG_HOST_ROBLOX_DOCUMENTED_EXACT) {
        return hg_result(HG_ENDPOINT_REVIEW, HG_ENDPOINT_REASON_NON_ROBLOX_HOST, -1);
    }

    request_method_class = hg_classify_method(input->method);
    if (request_method_class == HG_ENDPOINT_METHOD_INVALID ||
        request_method_class == HG_ENDPOINT_METHOD_UNSUPPORTED) {
        return hg_result(HG_ENDPOINT_REVIEW, HG_ENDPOINT_REASON_UNSUPPORTED_METHOD, -1);
    }

    if (rule_count > HG_ENDPOINT_MAX_RULES || (rule_count > 0u && rules == NULL)) {
        return hg_result(HG_ENDPOINT_REVIEW, HG_ENDPOINT_REASON_INVALID_RULESET, -1);
    }
    if (rule_count == 0u) {
        return hg_result(HG_ENDPOINT_REVIEW, HG_ENDPOINT_REASON_ROUTE_NOT_FOUND, -1);
    }

    /* Validate the full immutable ruleset before using any entry. */
    for (index = 0u; index < rule_count; index++) {
        if (!hg_rule_is_valid(&rules[index])) {
            return hg_result(HG_ENDPOINT_REVIEW, HG_ENDPOINT_REASON_INVALID_RULESET, -1);
        }
    }

    for (index = 0u; index < rule_count; index++) {
        const HGEndpointRule *rule = &rules[index];
        if (hg_hosts_equal(input->host, rule->host) &&
            strcmp(input->method, rule->method) == 0 &&
            strcmp(input->path, rule->path) == 0) {
            if (matched_index >= 0) {
                return hg_result(HG_ENDPOINT_REVIEW, HG_ENDPOINT_REASON_AMBIGUOUS_ROUTE, -1);
            }
            matched_index = (int)index;
        }
    }

    if (matched_index < 0) {
        return hg_result(HG_ENDPOINT_REVIEW, HG_ENDPOINT_REASON_ROUTE_NOT_FOUND, -1);
    }

    if (request_method_class == HG_ENDPOINT_METHOD_WRITE &&
        rules[(size_t)matched_index].allow_write != 1) {
        return hg_result(HG_ENDPOINT_REVIEW, HG_ENDPOINT_REASON_WRITE_NOT_AUTHORIZED,
                         matched_index);
    }

    if ((input->observed_data_flags &
         ~rules[(size_t)matched_index].allowed_data_flags) != 0u) {
        return hg_result(HG_ENDPOINT_REVIEW, HG_ENDPOINT_REASON_DATA_NOT_AUTHORIZED,
                         matched_index);
    }

    /*
     * Match and authorize confirmed findings first. An incomplete second
     * source (for example, a body stream) must not erase a confirmed Cookie
     * header, but it must still prevent the route from becoming ALLOW.
     */
    if (input->body_inspection_complete == 0 ||
        input->uncertain_data_flags != HG_ENDPOINT_DATA_NONE) {
        return hg_result(HG_ENDPOINT_REVIEW, HG_ENDPOINT_REASON_UNINSPECTABLE_BODY,
                         matched_index);
    }

    return hg_result(HG_ENDPOINT_ALLOW, HG_ENDPOINT_REASON_ALLOWED_EXACT_ROUTE,
                     matched_index);
}

const char *HGEndpointDecisionName(HGEndpointDecision decision) {
    switch (decision) {
        case HG_ENDPOINT_ALLOW: return "ALLOW";
        case HG_ENDPOINT_BLOCK: return "BLOCK";
        case HG_ENDPOINT_REVIEW: return "REVIEW";
        default: return "UNKNOWN";
    }
}

const char *HGEndpointReasonName(HGEndpointReason reason) {
    switch (reason) {
        case HG_ENDPOINT_REASON_NONE: return "none";
        case HG_ENDPOINT_REASON_INVALID_INPUT: return "invalid-input";
        case HG_ENDPOINT_REASON_PANIC_LOCK: return "panic-lock";
        case HG_ENDPOINT_REASON_QUARANTINED_HOST: return "quarantined-host";
        case HG_ENDPOINT_REASON_INVALID_HOST: return "invalid-host";
        case HG_ENDPOINT_REASON_NON_ROBLOX_HOST: return "non-roblox-host";
        case HG_ENDPOINT_REASON_INVALID_PATH: return "invalid-path";
        case HG_ENDPOINT_REASON_UNSUPPORTED_METHOD: return "unsupported-method";
        case HG_ENDPOINT_REASON_UNINSPECTABLE_BODY: return "uninspectable-body";
        case HG_ENDPOINT_REASON_INVALID_RULESET: return "invalid-ruleset";
        case HG_ENDPOINT_REASON_ROUTE_NOT_FOUND: return "route-not-found";
        case HG_ENDPOINT_REASON_AMBIGUOUS_ROUTE: return "ambiguous-route";
        case HG_ENDPOINT_REASON_WRITE_NOT_AUTHORIZED: return "write-not-authorized";
        case HG_ENDPOINT_REASON_DATA_NOT_AUTHORIZED: return "data-not-authorized";
        case HG_ENDPOINT_REASON_ALLOWED_EXACT_ROUTE: return "allowed-exact-route";
        case HG_ENDPOINT_REASON_UNSUPPORTED_SCHEME: return "unsupported-scheme";
        default: return "unknown";
    }
}
