#ifndef HIMAYATI_SHADOW_POLICY_H
#define HIMAYATI_SHADOW_POLICY_H

#include "HimayatiEndpointPolicy.h"
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    HG_SHADOW_EVENT_WOULD_ALLOW = 0,
    HG_SHADOW_EVENT_WOULD_BLOCK,
    HG_SHADOW_EVENT_NEEDS_REVIEW,
    HG_SHADOW_EVENT_EMERGENCY_BLOCK
} HGShadowEvent;

typedef enum {
    HG_SHADOW_ACTION_PASS_THROUGH = 0,
    HG_SHADOW_ACTION_BLOCK_EMERGENCY = 1
} HGShadowAction;

/*
 * Deliberately metadata-only: no URL, host, path, query, header, body,
 * cookie, token, username, device ID, or other caller-provided string.
 */
typedef struct {
    HGEndpointDecision policy_decision;
    HGEndpointReason policy_reason;
    HGShadowEvent event;
    HGShadowAction action;
    int matched_rule_index;
} HGShadowResult;

/*
 * Evaluates the endpoint policy without enforcing ordinary ALLOW/BLOCK/REVIEW
 * outcomes. Normal requests always PASS_THROUGH so Shadow mode cannot break
 * game traffic. Panic lock and host quarantine remain explicit emergency
 * enforcement exceptions.
 *
 * This function performs no I/O, logging, allocation, persistence, networking,
 * or request mutation. The caller must separately decide whether and how to
 * display the enum-only result. Never attach raw request data to this result.
 */
HGShadowResult HGShadowPolicyEvaluate(const HGEndpointInput *input,
                                      const HGEndpointRule *rules,
                                      size_t rule_count);

const char *HGShadowEventName(HGShadowEvent event);
const char *HGShadowActionName(HGShadowAction action);

#ifdef __cplusplus
}
#endif

#endif
