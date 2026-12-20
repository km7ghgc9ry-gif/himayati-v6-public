#ifndef HIMAYATI_ENDPOINT_POLICY_H
#define HIMAYATI_ENDPOINT_POLICY_H

#include "HimayatiHostPolicy.h"
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define HG_ENDPOINT_MAX_RULES 32u
#define HG_ENDPOINT_MAX_PATH_LENGTH 2048u
#define HG_ENDPOINT_MAX_METADATA_LENGTH 128u

typedef enum {
    HG_ENDPOINT_ALLOW = 0,
    HG_ENDPOINT_BLOCK = 1,
    HG_ENDPOINT_REVIEW = 2
} HGEndpointDecision;

typedef enum {
    HG_ENDPOINT_REASON_NONE = 0,
    HG_ENDPOINT_REASON_INVALID_INPUT,
    HG_ENDPOINT_REASON_PANIC_LOCK,
    HG_ENDPOINT_REASON_QUARANTINED_HOST,
    HG_ENDPOINT_REASON_INVALID_HOST,
    HG_ENDPOINT_REASON_NON_ROBLOX_HOST,
    HG_ENDPOINT_REASON_INVALID_PATH,
    HG_ENDPOINT_REASON_UNSUPPORTED_METHOD,
    HG_ENDPOINT_REASON_UNINSPECTABLE_BODY,
    HG_ENDPOINT_REASON_INVALID_RULESET,
    HG_ENDPOINT_REASON_ROUTE_NOT_FOUND,
    HG_ENDPOINT_REASON_AMBIGUOUS_ROUTE,
    HG_ENDPOINT_REASON_WRITE_NOT_AUTHORIZED,
    HG_ENDPOINT_REASON_DATA_NOT_AUTHORIZED,
    HG_ENDPOINT_REASON_ALLOWED_EXACT_ROUTE,
    HG_ENDPOINT_REASON_UNSUPPORTED_SCHEME
} HGEndpointReason;

typedef enum {
    HG_ENDPOINT_DATA_NONE = 0u,
    HG_ENDPOINT_DATA_CREDENTIALS = 1u << 0,
    HG_ENDPOINT_DATA_PERSONAL_IDENTIFIERS = 1u << 1,
    HG_ENDPOINT_DATA_SENSITIVE_HEADERS = 1u << 2,
    HG_ENDPOINT_DATA_SENSITIVE_QUERY = 1u << 3
} HGEndpointDataFlags;

typedef struct {
    const char *host;
    const char *method;
    const char *path;
    const char *purpose;
    const char *evidence_ref;
    unsigned int allowed_data_flags;
    int allow_write;
} HGEndpointRule;

typedef struct {
    const char *scheme;
    const char *host;
    const char *method;
    const char *path;
    /* Confirmed findings only. Uncertain flags must never authorize a route. */
    unsigned int observed_data_flags;
    unsigned int uncertain_data_flags;
    int body_inspection_complete;
    int panic_mode;
    int quarantined_host;
} HGEndpointInput;

typedef struct {
    HGEndpointDecision decision;
    HGEndpointReason reason;
    int matched_rule_index;
} HGEndpointResult;

/*
 * Pure exact-route evaluator. It performs no I/O, logging, allocation, URL
 * parsing, or mutation. The caller must supply a DNS hostname and a path from
 * a trusted URL parser. Paths containing percent-escapes or ambiguous path
 * syntax are rejected rather than normalized heuristically.
 *
 * Rules must be immutable, reviewed application data. Do not load them from
 * remote configuration or an untrusted script. purpose/evidence_ref are
 * audit metadata only; this function does not authenticate those claims.
 * No Roblox production routes are pre-authorized by this module.
 */
HGEndpointResult HGEndpointPolicyEvaluate(const HGEndpointInput *input,
                                          const HGEndpointRule *rules,
                                          size_t rule_count);

const char *HGEndpointDecisionName(HGEndpointDecision decision);
const char *HGEndpointReasonName(HGEndpointReason reason);

#ifdef __cplusplus
}
#endif

#endif
