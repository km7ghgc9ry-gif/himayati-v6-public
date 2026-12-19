#include "HimayatiShadowPolicy.h"

static HGShadowResult hg_shadow_result(HGEndpointDecision policy_decision,
                                       HGEndpointReason policy_reason,
                                       HGShadowEvent event,
                                       HGShadowAction action,
                                       int matched_rule_index) {
    HGShadowResult result;
    result.policy_decision = policy_decision;
    result.policy_reason = policy_reason;
    result.event = event;
    result.action = action;
    result.matched_rule_index = matched_rule_index;
    return result;
}

HGShadowResult HGShadowPolicyEvaluate(const HGEndpointInput *input,
                                      const HGEndpointRule *rules,
                                      size_t rule_count) {
    HGEndpointResult policy_result;
    int emergency_control_active;

    policy_result = HGEndpointPolicyEvaluate(input, rules, rule_count);
    emergency_control_active =
        input != NULL && (input->panic_mode != 0 || input->quarantined_host != 0);

    /*
     * Emergency controls are intentionally not shadowed. Even while ordinary
     * route outcomes are observe-only, explicit panic/quarantine state wins.
     */
    if (emergency_control_active) {
        return hg_shadow_result(policy_result.decision,
                                policy_result.reason,
                                HG_SHADOW_EVENT_EMERGENCY_BLOCK,
                                HG_SHADOW_ACTION_BLOCK_EMERGENCY,
                                policy_result.matched_rule_index);
    }

    /*
     * For ordinary requests, preserve the network operation unchanged. These
     * values describe what the endpoint policy would decide, not what happens
     * to the request in Shadow mode.
     */
    switch (policy_result.decision) {
        case HG_ENDPOINT_ALLOW:
            return hg_shadow_result(policy_result.decision,
                                    policy_result.reason,
                                    HG_SHADOW_EVENT_WOULD_ALLOW,
                                    HG_SHADOW_ACTION_PASS_THROUGH,
                                    policy_result.matched_rule_index);

        case HG_ENDPOINT_BLOCK:
            return hg_shadow_result(policy_result.decision,
                                    policy_result.reason,
                                    HG_SHADOW_EVENT_WOULD_BLOCK,
                                    HG_SHADOW_ACTION_PASS_THROUGH,
                                    policy_result.matched_rule_index);

        case HG_ENDPOINT_REVIEW:
        default:
            return hg_shadow_result(HG_ENDPOINT_REVIEW,
                                    policy_result.reason,
                                    HG_SHADOW_EVENT_NEEDS_REVIEW,
                                    HG_SHADOW_ACTION_PASS_THROUGH,
                                    policy_result.matched_rule_index);
    }
}

const char *HGShadowEventName(HGShadowEvent event) {
    switch (event) {
        case HG_SHADOW_EVENT_WOULD_ALLOW: return "would-allow";
        case HG_SHADOW_EVENT_WOULD_BLOCK: return "would-block";
        case HG_SHADOW_EVENT_NEEDS_REVIEW: return "needs-review";
        case HG_SHADOW_EVENT_EMERGENCY_BLOCK: return "emergency-block";
        default: return "unknown";
    }
}

const char *HGShadowActionName(HGShadowAction action) {
    switch (action) {
        case HG_SHADOW_ACTION_PASS_THROUGH: return "pass-through";
        case HG_SHADOW_ACTION_BLOCK_EMERGENCY: return "block-emergency";
        default: return "unknown";
    }
}
