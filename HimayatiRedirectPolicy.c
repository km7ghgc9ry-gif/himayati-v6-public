#include "HimayatiRedirectPolicy.h"

#include <stddef.h>
#include <string.h>

static size_t hg_redirect_bounded_length(const char *value, size_t maximum) {
    size_t length = 0u;
    if (value == NULL) return maximum + 1u;
    while (length <= maximum && value[length] != '\0') length++;
    return length;
}

static unsigned char hg_redirect_ascii_lower(unsigned char value) {
    if (value >= 'A' && value <= 'Z') {
        return (unsigned char)(value + ('a' - 'A'));
    }
    return value;
}

static int hg_redirect_ascii_equal(const char *left, const char *right) {
    size_t index = 0u;
    if (left == NULL || right == NULL) return 0;
    while (left[index] != '\0' && right[index] != '\0') {
        if (hg_redirect_ascii_lower((unsigned char)left[index]) !=
            hg_redirect_ascii_lower((unsigned char)right[index])) return 0;
        index++;
    }
    return left[index] == '\0' && right[index] == '\0';
}

static int hg_redirect_host_equal(const char *left, const char *right) {
    size_t left_length = hg_redirect_bounded_length(left, 255u);
    size_t right_length = hg_redirect_bounded_length(right, 255u);
    size_t index;

    if (left_length == 0u || left_length > 255u ||
        right_length == 0u || right_length > 255u) return 0;

    if (left[left_length - 1u] == '.') left_length--;
    if (right[right_length - 1u] == '.') right_length--;

    if (left_length == 0u || left_length != right_length) return 0;

    for (index = 0u; index < left_length; index++) {
        if (hg_redirect_ascii_lower((unsigned char)left[index]) !=
            hg_redirect_ascii_lower((unsigned char)right[index])) return 0;
    }
    return 1;
}

static int hg_redirect_is_valid_source(const HGRedirectInput *input) {
    HGHostClass source_class;

    if (input == NULL ||
        hg_redirect_bounded_length(input->source_scheme, 16u) == 0u ||
        hg_redirect_bounded_length(input->source_scheme, 16u) > 16u ||
        hg_redirect_bounded_length(input->source_host, 255u) == 0u ||
        hg_redirect_bounded_length(input->source_host, 255u) > 255u ||
        input->source_port == 0u || input->source_port > 65535u) {
        return 0;
    }

    if (!hg_redirect_ascii_equal(input->source_scheme, "http") &&
        !hg_redirect_ascii_equal(input->source_scheme, "https")) {
        return 0;
    }

    source_class = HGHostClassify(input->source_host);
    return source_class != HG_HOST_INVALID;
}

static int hg_redirect_is_status(int status_code) {
    return (status_code >= 300 && status_code <= 303) ||
           status_code == 307 || status_code == 308;
}

static HGRedirectResult hg_redirect_result(HGRedirectEvent event,
                                           HGRedirectReason reason,
                                           HGRedirectAction action,
                                           HGEndpointDecision destination_decision,
                                           HGEndpointReason destination_reason,
                                           int status,
                                           unsigned int hop_number,
                                           int origin_changed,
                                           int matched_rule_index) {
    HGRedirectResult result;
    result.event = event;
    result.reason = reason;
    result.action = action;
    result.destination_decision = destination_decision;
    result.destination_reason = destination_reason;
    result.response_status = status;
    result.hop_number = hop_number;
    result.origin_changed = origin_changed ? 1 : 0;
    result.matched_rule_index = matched_rule_index;
    return result;
}

HGRedirectResult HGRedirectPolicyEvaluate(const HGRedirectInput *input,
                                          const HGEndpointRule *rules,
                                          size_t rule_count) {
    HGShadowResult shadow;
    int origin_changed;

    if (input == NULL) {
        return hg_redirect_result(HG_REDIRECT_EVENT_INVALID_INPUT,
                                  HG_REDIRECT_REASON_INVALID_INPUT,
                                  HG_REDIRECT_ACTION_PASS_THROUGH,
                                  HG_ENDPOINT_REVIEW,
                                  HG_ENDPOINT_REASON_INVALID_INPUT,
                                  0, 0u, 0, -1);
    }

    if (!hg_redirect_is_status(input->response_status)) {
        return hg_redirect_result(HG_REDIRECT_EVENT_NOT_A_REDIRECT,
                                  HG_REDIRECT_REASON_NON_REDIRECT_STATUS,
                                  HG_REDIRECT_ACTION_PASS_THROUGH,
                                  HG_ENDPOINT_REVIEW,
                                  HG_ENDPOINT_REASON_INVALID_INPUT,
                                  input->response_status,
                                  input->hop_number, 0, -1);
    }

    /*
     * An explicit emergency control always wins, including if the redirect
     * chain has exceeded the observer's hop threshold.
     */
    if (input->destination.panic_mode != 0 ||
        input->destination.quarantined_host != 0) {
        shadow = HGShadowPolicyEvaluate(&input->destination, rules, rule_count);
        return hg_redirect_result(HG_REDIRECT_EVENT_EMERGENCY_BLOCK,
                                  HG_REDIRECT_REASON_NONE,
                                  HG_REDIRECT_ACTION_BLOCK_EMERGENCY,
                                  shadow.policy_decision,
                                  shadow.policy_reason,
                                  input->response_status,
                                  input->hop_number, 0,
                                  shadow.matched_rule_index);
    }

    if (input->hop_number == 0u) {
        return hg_redirect_result(HG_REDIRECT_EVENT_INVALID_INPUT,
                                  HG_REDIRECT_REASON_INVALID_INPUT,
                                  HG_REDIRECT_ACTION_PASS_THROUGH,
                                  HG_ENDPOINT_REVIEW,
                                  HG_ENDPOINT_REASON_INVALID_INPUT,
                                  input->response_status, 0u, 0, -1);
    }

    if (input->hop_number > HG_REDIRECT_MAX_OBSERVED_HOPS) {
        return hg_redirect_result(HG_REDIRECT_EVENT_HOP_LIMIT_REVIEW,
                                  HG_REDIRECT_REASON_HOP_LIMIT_EXCEEDED,
                                  HG_REDIRECT_ACTION_PASS_THROUGH,
                                  HG_ENDPOINT_REVIEW,
                                  HG_ENDPOINT_REASON_INVALID_INPUT,
                                  input->response_status,
                                  input->hop_number, 0, -1);
    }

    if (!hg_redirect_is_valid_source(input) ||
        input->destination_port == 0u ||
        input->destination_port > 65535u ||
        input->destination.scheme == NULL ||
        input->destination.host == NULL) {
        return hg_redirect_result(HG_REDIRECT_EVENT_NEEDS_REVIEW,
                                  HG_REDIRECT_REASON_INVALID_SOURCE_ORIGIN,
                                  HG_REDIRECT_ACTION_PASS_THROUGH,
                                  HG_ENDPOINT_REVIEW,
                                  HG_ENDPOINT_REASON_INVALID_INPUT,
                                  input->response_status,
                                  input->hop_number, 0, -1);
    }

    origin_changed =
        !hg_redirect_ascii_equal(input->source_scheme, input->destination.scheme) ||
        !hg_redirect_host_equal(input->source_host, input->destination.host) ||
        input->source_port != input->destination_port;

    if (input->destination_port != 443u) {
        return hg_redirect_result(HG_REDIRECT_EVENT_NEEDS_REVIEW,
                                  HG_REDIRECT_REASON_DESTINATION_PORT_NOT_443,
                                  HG_REDIRECT_ACTION_PASS_THROUGH,
                                  HG_ENDPOINT_REVIEW,
                                  HG_ENDPOINT_REASON_UNSUPPORTED_SCHEME,
                                  input->response_status,
                                  input->hop_number, origin_changed, -1);
    }

    /*
     * Evaluate the concrete newRequest fields. The HTTP status is deliberately
     * not used to infer the method: 301/302/303 clients can differ, while 307
     * and 308 preserve method semantics. The URLSession-provided method wins.
     */
    shadow = HGShadowPolicyEvaluate(&input->destination, rules, rule_count);

    if (shadow.action == HG_SHADOW_ACTION_BLOCK_EMERGENCY) {
        return hg_redirect_result(HG_REDIRECT_EVENT_EMERGENCY_BLOCK,
                                  HG_REDIRECT_REASON_NONE,
                                  HG_REDIRECT_ACTION_BLOCK_EMERGENCY,
                                  shadow.policy_decision,
                                  shadow.policy_reason,
                                  input->response_status,
                                  input->hop_number, origin_changed,
                                  shadow.matched_rule_index);
    }

    switch (shadow.event) {
        case HG_SHADOW_EVENT_WOULD_ALLOW:
            return hg_redirect_result(HG_REDIRECT_EVENT_WOULD_ALLOW,
                                      HG_REDIRECT_REASON_NONE,
                                      HG_REDIRECT_ACTION_PASS_THROUGH,
                                      shadow.policy_decision,
                                      shadow.policy_reason,
                                      input->response_status,
                                      input->hop_number, origin_changed,
                                      shadow.matched_rule_index);

        case HG_SHADOW_EVENT_WOULD_BLOCK:
            return hg_redirect_result(HG_REDIRECT_EVENT_WOULD_BLOCK,
                                      HG_REDIRECT_REASON_NONE,
                                      HG_REDIRECT_ACTION_PASS_THROUGH,
                                      shadow.policy_decision,
                                      shadow.policy_reason,
                                      input->response_status,
                                      input->hop_number, origin_changed,
                                      shadow.matched_rule_index);

        case HG_SHADOW_EVENT_NEEDS_REVIEW:
        default:
            return hg_redirect_result(HG_REDIRECT_EVENT_NEEDS_REVIEW,
                                      HG_REDIRECT_REASON_NONE,
                                      HG_REDIRECT_ACTION_PASS_THROUGH,
                                      HG_ENDPOINT_REVIEW,
                                      shadow.policy_reason,
                                      input->response_status,
                                      input->hop_number, origin_changed,
                                      shadow.matched_rule_index);
    }
}

const char *HGRedirectEventName(HGRedirectEvent event) {
    switch (event) {
        case HG_REDIRECT_EVENT_INVALID_INPUT: return "invalid-input";
        case HG_REDIRECT_EVENT_NOT_A_REDIRECT: return "not-a-redirect";
        case HG_REDIRECT_EVENT_HOP_LIMIT_REVIEW: return "hop-limit-review";
        case HG_REDIRECT_EVENT_WOULD_ALLOW: return "would-allow";
        case HG_REDIRECT_EVENT_WOULD_BLOCK: return "would-block";
        case HG_REDIRECT_EVENT_NEEDS_REVIEW: return "needs-review";
        case HG_REDIRECT_EVENT_EMERGENCY_BLOCK: return "emergency-block";
        default: return "unknown";
    }
}

const char *HGRedirectReasonName(HGRedirectReason reason) {
    switch (reason) {
        case HG_REDIRECT_REASON_NONE: return "none";
        case HG_REDIRECT_REASON_INVALID_INPUT: return "invalid-input";
        case HG_REDIRECT_REASON_NON_REDIRECT_STATUS: return "non-redirect-status";
        case HG_REDIRECT_REASON_HOP_LIMIT_EXCEEDED: return "hop-limit-exceeded";
        case HG_REDIRECT_REASON_INVALID_SOURCE_ORIGIN: return "invalid-source-origin";
        case HG_REDIRECT_REASON_DESTINATION_PORT_NOT_443: return "destination-port-not-443";
        default: return "unknown";
    }
}

const char *HGRedirectActionName(HGRedirectAction action) {
    switch (action) {
        case HG_REDIRECT_ACTION_PASS_THROUGH: return "pass-through";
        case HG_REDIRECT_ACTION_BLOCK_EMERGENCY: return "block-emergency";
        default: return "unknown";
    }
}
