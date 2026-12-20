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
    result.action = action;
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
    HGRequestInspectorResult inspected;
    unsigned int detected_flags;
    int has_sensitive_data;
    int emergency_block;

    if (input == NULL || input->request == NULL || !hg_is_valid_mode(input->mode)) {
        return hg_decision_result(HG_POLICY_REVIEW,
                                  HG_POLICY_RISK_HIGH,
                                  HG_DECISION_REASON_INVALID_INPUT,
                                  HG_DECISION_ACTION_BLOCK);
    }

    adapted = HGRequestAdapterEvaluate(input->request, input->rules, input->rule_count);
    inspected = HGRequestInspect(input->request->inspection);

    result = hg_decision_result(HG_POLICY_REVIEW,
                                HG_POLICY_RISK_MEDIUM,
                                HG_DECISION_REASON_UNSUPPORTED_REQUEST,
                                HG_DECISION_ACTION_PASS_THROUGH);
    result.endpoint_decision = adapted.shadow.policy_decision;
    result.endpoint_reason = adapted.shadow.policy_reason;
    result.adapter_reason = adapted.adapter_reason;
    result.inspector_reason = adapted.inspector_reason;
    result.effective_data_flags = adapted.data_flags;
    result.inspection_complete =
        (adapted.inspection_complete != 0 && inspected.inspection_complete != 0) ? 1 : 0;
    result.matched_rule_index = adapted.shadow.matched_rule_index;

    /*
     * Do not mistake conservative flags added after a failed/partial inspection
     * for confirmed findings. Strict mode still denies incomplete requests.
     */
    detected_flags = result.inspection_complete
        ? (inspected.data_flags & HG_DECISION_SENSITIVE_FLAGS)
        : 0u;
    result.detected_data_flags = detected_flags;
    has_sensitive_data = detected_flags != 0u;

    emergency_block =
        adapted.shadow.action == HG_SHADOW_ACTION_BLOCK_EMERGENCY ||
        adapted.shadow.event == HG_SHADOW_EVENT_EMERGENCY_BLOCK;

    if (emergency_block) {
        if (adapted.shadow.policy_reason == HG_ENDPOINT_REASON_PANIC_LOCK) {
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

    if (adapted.shadow.policy_decision == HG_ENDPOINT_ALLOW) {
        result.decision = HG_POLICY_ALLOW;
        result.reason = HG_DECISION_REASON_EXACT_ROUTE_ALLOWED;
        result.risk = has_sensitive_data ? HG_POLICY_RISK_LOW : HG_POLICY_RISK_NONE;
    } else if (adapted.shadow.policy_decision == HG_ENDPOINT_BLOCK) {
        result.decision = HG_POLICY_BLOCK;
        result.reason = HG_DECISION_REASON_POLICY_BLOCK;
        result.risk = HG_POLICY_RISK_HIGH;
    } else if (has_sensitive_data) {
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
    } else if (adapted.shadow.policy_reason == HG_ENDPOINT_REASON_WRITE_NOT_AUTHORIZED) {
        result.decision = HG_POLICY_BLOCK;
        result.reason = HG_DECISION_REASON_WRITE_NOT_AUTHORIZED;
        result.risk = HG_POLICY_RISK_HIGH;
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
