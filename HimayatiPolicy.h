#ifndef HIMAYATI_POLICY_H
#define HIMAYATI_POLICY_H

#include "HimayatiHostPolicy.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    HG_POLICY_ALLOW = 0,
    HG_POLICY_WARN = 1,
    HG_POLICY_BLOCK = 2,
    HG_POLICY_REVIEW = 3
} HGPolicyDecision;

typedef enum {
    HG_POLICY_REASON_NONE = 0,
    HG_POLICY_REASON_INVALID_INPUT,
    HG_POLICY_REASON_UNSUPPORTED_SCHEME,
    HG_POLICY_REASON_PANIC_LOCK,
    HG_POLICY_REASON_QUARANTINED_HOST,
    HG_POLICY_REASON_KNOWN_WEBHOOK,
    HG_POLICY_REASON_SENSITIVE_HEADER,
    HG_POLICY_REASON_SENSITIVE_QUERY,
    HG_POLICY_REASON_CREDENTIAL_BODY,
    HG_POLICY_REASON_PERSONAL_IDENTIFIER_WRITE,
    HG_POLICY_REASON_UNINSPECTABLE_BODY,
    HG_POLICY_REASON_STRICT_EXTERNAL,
    HG_POLICY_REASON_UNVERIFIED_EXTERNAL_WRITE,
    HG_POLICY_REASON_ALLOWED_FIRST_PARTY,
    HG_POLICY_REASON_ALLOWED_EXTERNAL_READ,
    HG_POLICY_REASON_HOST_CLASS_INVALID,
    HG_POLICY_REASON_HOST_CLASS_MISMATCH,
    HG_POLICY_REASON_UNSUPPORTED_METHOD,
    HG_POLICY_REASON_FIRST_PARTY_SENSITIVE_REVIEW,
    HG_POLICY_REASON_FIRST_PARTY_WRITE_REVIEW
} HGPolicyReason;

typedef enum {
    HG_POLICY_RISK_NONE = 0,
    HG_POLICY_RISK_LOW,
    HG_POLICY_RISK_MEDIUM,
    HG_POLICY_RISK_HIGH,
    HG_POLICY_RISK_CRITICAL
} HGPolicyRisk;

typedef struct {
    const char *scheme;
    const char *host;
    const char *method;

    int strict_mode;
    int panic_mode;
    HGHostClass host_class;
    int quarantined_host;
    int known_webhook;

    int has_sensitive_header;
    int has_sensitive_query;
    int body_has_credentials;
    int body_has_personal_identifiers;
    int body_inspection_incomplete;
} HGPolicyInput;

typedef struct {
    HGPolicyDecision decision;
    HGPolicyReason reason;
    HGPolicyRisk risk;
    int quarantine_host;
} HGPolicyResult;

/*
 * Pure policy evaluation. This function performs no I/O, logging, allocation,
 * networking, or Objective-C calls. The caller must provide a DNS hostname
 * parsed from the URL and a host_class produced by HGHostClassify().
 *
 * The engine independently reclassifies the hostname and rejects a mismatch,
 * so a caller cannot mark an arbitrary host as first-party by supplying a
 * forged enum value.
 *
 * REVIEW means the request could not be safely classified or lacks
 * endpoint-specific authorization. It is not an implicit ALLOW or BLOCK.
 * A runtime adapter must choose and document how REVIEW is handled before
 * this engine is integrated into the live tweak.
 */
HGPolicyResult HGPolicyEvaluate(const HGPolicyInput *input);

const char *HGPolicyDecisionName(HGPolicyDecision decision);
const char *HGPolicyReasonName(HGPolicyReason reason);
const char *HGPolicyRiskName(HGPolicyRisk risk);

#ifdef __cplusplus
}
#endif

#endif
