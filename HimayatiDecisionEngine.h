#ifndef HIMAYATI_DECISION_ENGINE_H
#define HIMAYATI_DECISION_ENGINE_H

#include "HimayatiPolicy.h"
#include "HimayatiRequestAdapter.h"
#include "HimayatiWebhookPolicy.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    HG_DECISION_MODE_SHADOW = 0,
    HG_DECISION_MODE_BALANCED = 1,
    HG_DECISION_MODE_STRICT = 2
} HGDecisionMode;

typedef enum {
    HG_DECISION_ACTION_PASS_THROUGH = 0,
    HG_DECISION_ACTION_BLOCK = 1
} HGDecisionAction;

typedef enum {
    HG_DECISION_REASON_NONE = 0,
    HG_DECISION_REASON_INVALID_INPUT,
    HG_DECISION_REASON_PANIC_LOCK,
    HG_DECISION_REASON_QUARANTINED_HOST,
    HG_DECISION_REASON_EXACT_ROUTE_ALLOWED,
    HG_DECISION_REASON_SENSITIVE_DATA_UNAUTHORIZED,
    HG_DECISION_REASON_SENSITIVE_DATA_EXTERNAL,
    HG_DECISION_REASON_UNINSPECTABLE_REQUEST,
    HG_DECISION_REASON_ROUTE_NOT_AUTHORIZED,
    HG_DECISION_REASON_AMBIGUOUS_ROUTE,
    HG_DECISION_REASON_WRITE_NOT_AUTHORIZED,
    HG_DECISION_REASON_UNVERIFIED_DESTINATION,
    HG_DECISION_REASON_UNSUPPORTED_REQUEST,
    HG_DECISION_REASON_STRICT_DEFAULT_DENY,
    HG_DECISION_REASON_POLICY_BLOCK,
    HG_DECISION_REASON_KNOWN_WEBHOOK
} HGDecisionReason;

typedef struct {
    HGDecisionMode mode;
    const HGRequestAdapterInput *request;
    const HGEndpointRule *rules;
    size_t rule_count;
} HGDecisionEngineInput;

/*
 * Unified, metadata-only decision result.
 *
 * decision is the policy outcome. action is what the caller should do.
 * In SHADOW mode, ordinary decisions are reported but action remains
 * PASS_THROUGH. Panic lock and explicit host quarantine remain emergency
 * blocks in every mode.
 *
 * detected_data_flags are signals actually returned by the inspector.
 * effective_data_flags include conservative flags added by the adapter when
 * parsing or inspection is incomplete. Neither field contains raw values.
 *
 * This engine performs no I/O, logging, allocation, persistence, networking,
 * request mutation, or Objective-C calls. It is not wired into the live tweak.
 */
typedef struct {
    HGPolicyDecision decision;
    HGPolicyRisk risk;
    HGDecisionReason reason;
    HGWebhookClass webhook_class;
    HGDecisionAction action;

    HGPolicyDecision global_policy_decision;
    HGPolicyReason global_policy_reason;
    HGPolicyRisk global_policy_risk;

    HGEndpointDecision endpoint_decision;
    HGEndpointReason endpoint_reason;
    HGRequestAdapterReason adapter_reason;
    HGInspectorReason inspector_reason;

    unsigned int detected_data_flags;
    unsigned int effective_data_flags;
    unsigned int uncertain_data_flags;
    unsigned int header_data_flags;
    unsigned int query_data_flags;
    unsigned int body_data_flags;
    int inspection_complete;
    int matched_rule_index;
} HGDecisionEngineResult;

/*
 * BALANCED:
 * - Explicitly detected sensitive data not authorized by the exact route is
 *   BLOCK.
 * - An exact route explicitly authorizing the observed data may ALLOW.
 * - Incomplete or unclassified requests remain REVIEW/PASS_THROUGH.
 * - An otherwise inspectable, unverified external destination is WARN.
 *
 * STRICT:
 * - Only an explicitly authorized exact route is ALLOW.
 * - Every other ordinary outcome, including REVIEW, is BLOCK.
 *
 * SHADOW:
 * - Reports the BALANCED policy outcome but passes ordinary requests through.
 * - Emergency panic/quarantine blocks remain active.
 *
 * No production Roblox route is authorized by this module. Do not enable
 * STRICT in a live game until a reviewed route table and device compatibility
 * matrix exist.
 */
HGDecisionEngineResult HGDecisionEngineEvaluate(const HGDecisionEngineInput *input);

const char *HGDecisionModeName(HGDecisionMode mode);
const char *HGDecisionReasonName(HGDecisionReason reason);
const char *HGDecisionActionName(HGDecisionAction action);

#ifdef __cplusplus
}
#endif

#endif
