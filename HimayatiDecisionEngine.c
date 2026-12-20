#include "HimayatiDecisionEngine.h"

static const unsigned int HG_DECISION_SENSITIVE_FLAGS =
    HG_ENDPOINT_DATA_CREDENTIALS |
    HG_ENDPOINT_DATA_PERSONAL_IDENTIFIERS |
    HG_ENDPOINT_DATA_SENSITIVE_HEADERS |
    HG_ENDPOINT_DATA_SENSITIVE_QUERY;

static HGDecisionEngineResult hg_decision_result(HGPolicyDecision decision,
                                                  HGPolicyRisk risk,
                                                  HGDecisionReason reason,
                                                  HGDecisionAction action) {
    HGDecisionEngineResult result = {0};
    result.decision = decision;
    result.risk = risk;
    result.reason = reason;
    result.webhook_class = HG_WEBHOOK_CLASS_NONE;
    result.action = action;
    result.global_policy_decision = HG_POLICY_REVIEW;
    result.global_policy_reason = HG_POLICY_REASON_INVALID_INPUT;
    result.global_policy_risk = HG_POLICY_RISK_MEDIUM;
    result.endpoint_decision = HG_ENDPOINT_REVIEW;
    result.endpoint_reason = HG_ENDPOINT_REASON_INVALID_INPUT;
    result.adapter_reason = HG_ADAPTER_REASON_INVALID_INPUT;
    result.inspector_reason = HG_INSPECTOR_REASON_INVALID_INPUT;
    result.inspection_complete = 0;
    result.matched_rule_index = -1;
    return result;
}

static HGPolicyRisk hg_risk_for_flags(unsigned int flags) {
    if ((flags & (HG_ENDPOINT_DATA_CREDENTIALS |
                  HG_ENDPOINT_DATA_SENSITIVE_HEADERS |
                  HG_ENDPOINT_DATA_SENSITIVE_QUERY)) != 0u) {
        return HG_POLICY_RISK_CRITICAL;
    }
    if ((flags & HG_ENDPOINT_DATA_PERSONAL_IDENTIFIERS) != 0u) {
        return HG_POLICY_RISK_HIGH;
    }
    return HG_POLICY_RISK_MEDIUM;
}

static int hg_is_valid_mode(HGDecisionMode mode) {
    return mode == HG_DECISION_MODE_SHADOW ||
           mode == HG_DECISION_MODE_BALANCED ||
           mode == HG_DECISION_MODE_STRICT;
}

HGDecisionEngineResult HGDecisionEngineEvaluate(const HGDecisionEngineInput *input) {
    HGDecisionEngineResult result;
    HGRequestAdapterResult adapted;
    HGPolicyInput global_input = {0};
    HGPolicyResult global_policy;
    unsigned int detected_flags;
    HGWebhookClass webhook_class;
    int has_sensitive_data;
    int emergency_block;

    if (input == NULL || input->request == NULL || !hg_is_valid_mode(input->mode)) {
        return hg_decision_result(HG_POLICY_REVIEW,
                                  HG_POLICY_RISK_HIGH,
                                  HG_DECISION_REASON_INVALID_INPUT,
                                  HG_DECISION_ACTION_BLOCK);
    }

    adapted = HGRequestAdapterEvaluate(input->request, input->rules, input->rule_count);

    result = hg_decision_result(HG_POLICY_REVIEW,
                                HG_POLICY_RISK_MEDIUM,
                                HG_DECISION_REASON_UNSUPPORTED_REQUEST,
                                HG_DECISION_ACTION_PASS_THROUGH);
    result.endpoint_decision = adapted.shadow.policy_decision;
    result.endpoint_reason = adapted.shadow.policy_reason;
    result.adapter_reason = adapted.adapter_reason;
    result.inspector_reason = adapted.inspector_reason;
    result.effective_data_flags = adapted.data_flags;
    result.uncertain_data_flags = adapted.uncertain_data_flags;
    result.header_data_flags = adapted.header_data_flags;
    result.query_data_flags = adapted.query_data_flags;
    result.body_data_flags = adapted.body_data_flags;
    result.inspection_complete = adapted.inspection_complete;
    result.matched_rule_index = adapted.shadow.matched_rule_index;

    /*
     * Do not mistake conservative flags added after a failed/partial inspection
     * for confirmed findings. Strict mode still denies incomplete requests.
     */
    detected_flags = adapted.detected_data_flags & HG_DECISION_SENSITIVE_FLAGS;
    result.detected_data_flags = detected_flags;
    has_sensitive_data = detected_flags != 0u;

    /*
     * First run the general policy evaluator for global signals, then apply
     * the exact endpoint authorization. A general first-party REVIEW is not
     * an authorization; only the exact-route evaluator may grant ALLOW.
     */
    global_input.scheme = input->request->scheme;
    global_input.host = input->request->host;
    global_input.method = input->request->method;
    global_input.strict_mode = input->mode == HG_DECISION_MODE_STRICT;
    global_input.panic_mode = input->request->panic_mode;
    global_input.host_class = input->request->host != NULL
        ? HGHostClassify(input->request->host)
        : HG_HOST_INVALID;
    global_input.quarantined_host = input->request->quarantined_host;
    webhook_class = HGWebhookPolicyClassify(input->request->host,
                                               input->request->method,
                                               input->request->path);
    result.webhook_class = webhook_class;
    global_input.known_webhook = webhook_class != HG_WEBHOOK_CLASS_NONE;
    global_input.has_sensitive_header =
        (detected_flags & HG_ENDPOINT_DATA_SENSITIVE_HEADERS) != 0u;
    global_input.has_sensitive_query =
        (detected_flags & HG_ENDPOINT_DATA_SENSITIVE_QUERY) != 0u;
    global_input.body_has_credentials =
        (detected_flags & HG_ENDPOINT_DATA_CREDENTIALS) != 0u;
    global_input.body_has_personal_identifiers =
        (detected_flags & HG_ENDPOINT_DATA_PERSONAL_IDENTIFIERS) != 0u;
    global_input.body_inspection_incomplete = result.inspection_complete == 0;
    global_policy = HGPolicyEvaluate(&global_input);
    result.global_policy_decision = global_policy.decision;
    result.global_policy_reason = global_policy.reason;
    result.global_policy_risk = global_policy.risk;

    emergency_block =
        adapted.shadow.action == HG_SHADOW_ACTION_BLOCK_EMERGENCY ||
        adapted.shadow.event == HG_SHADOW_EVENT_EMERGENCY_BLOCK;

    if (emergency_block ||
        global_policy.reason == HG_POLICY_REASON_PANIC_LOCK ||
        global_policy.reason == HG_POLICY_REASON_QUARANTINED_HOST) {
        if (adapted.shadow.policy_reason == HG_ENDPOINT_REASON_PANIC_LOCK ||
            global_policy.reason == HG_POLICY_REASON_PANIC_LOCK) {
            result.decision = HG_POLICY_BLOCK;
            result.reason = HG_DECISION_REASON_PANIC_LOCK;
        } else {
            result.decision = HG_POLICY_BLOCK;
            result.reason = HG_DECISION_REASON_QUARANTINED_HOST;
        }
        result.risk = HG_POLICY_RISK_CRITICAL;
        result.action = HG_DECISION_ACTION_BLOCK;
        return result;
    }

    /* Global BLOCK rules cannot be relaxed by a later route allow rule. */
    if (global_policy.decision == HG_POLICY_BLOCK) {
        result.decision = HG_POLICY_BLOCK;
        result.risk = global_policy.risk;
        if (global_policy.reason == HG_POLICY_REASON_STRICT_EXTERNAL) {
            result.reason = HG_DECISION_REASON_STRICT_DEFAULT_DENY;
        } else if (global_policy.reason == HG_POLICY_REASON_SENSITIVE_HEADER ||
                   global_policy.reason == HG_POLICY_REASON_SENSITIVE_QUERY ||
                   global_policy.reason == HG_POLICY_REASON_CREDENTIAL_BODY ||
                   global_policy.reason == HG_POLICY_REASON_PERSONAL_IDENTIFIER_WRITE) {
            result.reason = HG_DECISION_REASON_SENSITIVE_DATA_EXTERNAL;
        } else if (global_policy.reason == HG_POLICY_REASON_KNOWN_WEBHOOK) {
            result.reason = HG_DECISION_REASON_KNOWN_WEBHOOK;
        } else {
            result.reason = HG_DECISION_REASON_POLICY_BLOCK;
        }
        result.action = input->mode == HG_DECISION_MODE_SHADOW
            ? HG_DECISION_ACTION_PASS_THROUGH
            : HG_DECISION_ACTION_BLOCK;
        return result;
    }

    if (adapted.shadow.policy_decision == HG_ENDPOINT_ALLOW) {
        result.decision = HG_POLICY_ALLOW;
        result.reason = HG_DECISION_REASON_EXACT_ROUTE_ALLOWED;
        result.risk = has_sensitive_data ? HG_POLICY_RISK_LOW : HG_POLICY_RISK_NONE;
    } else if (adapted.shadow.policy_decision == HG_ENDPOINT_BLOCK) {
        result.decision = HG_POLICY_BLOCK;
        result.reason = HG_DECISION_REASON_POLICY_BLOCK;
        result.risk = HG_POLICY_RISK_HIGH;
    } else if (has_sensitive_data &&
               !(adapted.shadow.policy_reason == HG_ENDPOINT_REASON_UNINSPECTABLE_BODY &&
                 adapted.shadow.matched_rule_index >= 0)) {
        result.decision = HG_POLICY_BLOCK;
        result.risk = hg_risk_for_flags(detected_flags);
        result.reason = adapted.shadow.policy_reason == HG_ENDPOINT_REASON_NON_ROBLOX_HOST
            ? HG_DECISION_REASON_SENSITIVE_DATA_EXTERNAL
            : HG_DECISION_REASON_SENSITIVE_DATA_UNAUTHORIZED;
    } else if (adapted.shadow.policy_reason == HG_ENDPOINT_REASON_WRITE_NOT_AUTHORIZED) {
        result.decision = HG_POLICY_BLOCK;
        result.reason = HG_DECISION_REASON_WRITE_NOT_AUTHORIZED;
        result.risk = HG_POLICY_RISK_HIGH;
    } else if (adapted.shadow.policy_reason == HG_ENDPOINT_REASON_UNINSPECTABLE_BODY ||
               result.inspection_complete == 0) {
        result.decision = HG_POLICY_REVIEW;
        result.reason = HG_DECISION_REASON_UNINSPECTABLE_REQUEST;
        result.risk = HG_POLICY_RISK_MEDIUM;
    } else if (adapted.shadow.policy_reason == HG_ENDPOINT_REASON_NON_ROBLOX_HOST) {
        result.decision = HG_POLICY_WARN;
        result.reason = HG_DECISION_REASON_UNVERIFIED_DESTINATION;
        result.risk = HG_POLICY_RISK_MEDIUM;
    } else if (adapted.shadow.policy_reason == HG_ENDPOINT_REASON_ROUTE_NOT_FOUND ||
               adapted.shadow.policy_reason == HG_ENDPOINT_REASON_AMBIGUOUS_ROUTE ||
               adapted.shadow.policy_reason == HG_ENDPOINT_REASON_INVALID_RULESET) {
        result.decision = HG_POLICY_REVIEW;
        result.reason = adapted.shadow.policy_reason == HG_ENDPOINT_REASON_AMBIGUOUS_ROUTE
            ? HG_DECISION_REASON_AMBIGUOUS_ROUTE
            : HG_DECISION_REASON_ROUTE_NOT_AUTHORIZED;
        result.risk = HG_POLICY_RISK_MEDIUM;
    } else {
        result.decision = HG_POLICY_REVIEW;
        result.reason = HG_DECISION_REASON_UNSUPPORTED_REQUEST;
        result.risk = HG_POLICY_RISK_MEDIUM;
    }

    /*
     * Strict is deny-by-default: only an exact, explicitly authorized route
     * reaches ALLOW. This is intentionally not enabled in the live tweak.
     */
    if (input->mode == HG_DECISION_MODE_STRICT &&
        result.decision != HG_POLICY_ALLOW) {
        result.decision = HG_POLICY_BLOCK;
        result.reason = HG_DECISION_REASON_STRICT_DEFAULT_DENY;
        if (result.risk < HG_POLICY_RISK_HIGH) {
            result.risk = HG_POLICY_RISK_HIGH;
        }
    }

    if (input->mode == HG_DECISION_MODE_SHADOW) {
        /* Preserve the predicted policy outcome; ordinary traffic still passes. */
        result.action = HG_DECISION_ACTION_PASS_THROUGH;
    } else {
        result.action = result.decision == HG_POLICY_BLOCK
            ? HG_DECISION_ACTION_BLOCK
            : HG_DECISION_ACTION_PASS_THROUGH;
    }

    return result;
}

const char *HGDecisionModeName(HGDecisionMode mode) {
    switch (mode) {
        case HG_DECISION_MODE_SHADOW: return "SHADOW";
        case HG_DECISION_MODE_BALANCED: return "BALANCED";
        case HG_DECISION_MODE_STRICT: return "STRICT";
        default: return "UNKNOWN";
    }
}

const char *HGDecisionReasonName(HGDecisionReason reason) {
    switch (reason) {
        case HG_DECISION_REASON_NONE: return "none";
        case HG_DECISION_REASON_INVALID_INPUT: return "invalid-input";
        case HG_DECISION_REASON_PANIC_LOCK: return "panic-lock";
        case HG_DECISION_REASON_QUARANTINED_HOST: return "quarantined-host";
        case HG_DECISION_REASON_EXACT_ROUTE_ALLOWED: return "exact-route-allowed";
        case HG_DECISION_REASON_SENSITIVE_DATA_UNAUTHORIZED: return "sensitive-data-unauthorized";
        case HG_DECISION_REASON_SENSITIVE_DATA_EXTERNAL: return "sensitive-data-external";
        case HG_DECISION_REASON_UNINSPECTABLE_REQUEST: return "uninspectable-request";
        case HG_DECISION_REASON_ROUTE_NOT_AUTHORIZED: return "route-not-authorized";
        case HG_DECISION_REASON_AMBIGUOUS_ROUTE: return "ambiguous-route";
        case HG_DECISION_REASON_WRITE_NOT_AUTHORIZED: return "write-not-authorized";
        case HG_DECISION_REASON_UNVERIFIED_DESTINATION: return "unverified-destination";
        case HG_DECISION_REASON_UNSUPPORTED_REQUEST: return "unsupported-request";
        case HG_DECISION_REASON_STRICT_DEFAULT_DENY: return "strict-default-deny";
        case HG_DECISION_REASON_POLICY_BLOCK: return "policy-block";
        case HG_DECISION_REASON_KNOWN_WEBHOOK: return "known-webhook";
        default: return "unknown";
    }
}

const char *HGDecisionActionName(HGDecisionAction action) {
    switch (action) {
        case HG_DECISION_ACTION_PASS_THROUGH: return "pass-through";
        case HG_DECISION_ACTION_BLOCK: return "block";
        default: return "unknown";
    }
}
