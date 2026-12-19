#ifndef HIMAYATI_REDIRECT_POLICY_H
#define HIMAYATI_REDIRECT_POLICY_H

#include "HimayatiShadowPolicy.h"

#ifdef __cplusplus
extern "C" {
#endif

#define HG_REDIRECT_MAX_OBSERVED_HOPS 10u

typedef enum {
    HG_REDIRECT_EVENT_INVALID_INPUT = 0,
    HG_REDIRECT_EVENT_NOT_A_REDIRECT,
    HG_REDIRECT_EVENT_HOP_LIMIT_REVIEW,
    HG_REDIRECT_EVENT_WOULD_ALLOW,
    HG_REDIRECT_EVENT_WOULD_BLOCK,
    HG_REDIRECT_EVENT_NEEDS_REVIEW,
    HG_REDIRECT_EVENT_EMERGENCY_BLOCK
} HGRedirectEvent;

typedef enum {
    HG_REDIRECT_REASON_NONE = 0,
    HG_REDIRECT_REASON_INVALID_INPUT,
    HG_REDIRECT_REASON_NON_REDIRECT_STATUS,
    HG_REDIRECT_REASON_HOP_LIMIT_EXCEEDED,
    HG_REDIRECT_REASON_INVALID_SOURCE_ORIGIN,
    HG_REDIRECT_REASON_DESTINATION_PORT_NOT_443
} HGRedirectReason;

typedef enum {
    HG_REDIRECT_ACTION_PASS_THROUGH = 0,
    HG_REDIRECT_ACTION_BLOCK_EMERGENCY = 1
} HGRedirectAction;

/*
 * The adapter must pass the actual URLRequest supplied by
 * URLSession:task:willPerformHTTPRedirection:newRequest:completionHandler:.
 * Do not reconstruct the destination from the Location header or infer its
 * method from the status code.
 *
 * Ports are effective ports after URL parsing (80/443 when the URL omitted an
 * explicit port). Source may be HTTP or HTTPS; the destination is authorized
 * only on HTTPS port 443.
 *
 * hop_number is one-based and maintained by the caller per task. This module
 * is stateless and stores no task IDs or URL data.
 */
typedef struct {
    int response_status;
    unsigned int hop_number;

    const char *source_scheme;
    const char *source_host;
    unsigned int source_port;

    HGEndpointInput destination;
    unsigned int destination_port;
} HGRedirectInput;

/*
 * The result is privacy-minimal: enums, numeric status/hop data, a same-origin
 * flag, and a matched rule index. It contains no host, URL, path, query,
 * headers, body, cookie, token, task ID, account name, or device identifier.
 */
typedef struct {
    HGRedirectEvent event;
    HGRedirectReason reason;
    HGRedirectAction action;

    HGEndpointDecision destination_decision;
    HGEndpointReason destination_reason;

    int response_status;
    unsigned int hop_number;
    int origin_changed;
    int matched_rule_index;
} HGRedirectResult;

/*
 * Shadow-only redirect observer.
 *
 * Ordinary redirect outcomes always use PASS_THROUGH. Panic lock and host
 * quarantine remain emergency exceptions and use BLOCK_EMERGENCY.
 * This function performs no I/O, logging, allocation, persistence, networking,
 * URL parsing, or request mutation.
 */
HGRedirectResult HGRedirectPolicyEvaluate(const HGRedirectInput *input,
                                          const HGEndpointRule *rules,
                                          size_t rule_count);

const char *HGRedirectEventName(HGRedirectEvent event);
const char *HGRedirectReasonName(HGRedirectReason reason);
const char *HGRedirectActionName(HGRedirectAction action);

#ifdef __cplusplus
}
#endif

#endif
