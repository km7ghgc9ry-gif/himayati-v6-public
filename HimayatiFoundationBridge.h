#ifndef HIMAYATI_FOUNDATION_BRIDGE_H
#define HIMAYATI_FOUNDATION_BRIDGE_H

#import <Foundation/Foundation.h>
#include "HimayatiRequestAdapter.h"

NS_ASSUME_NONNULL_BEGIN

/*
 * Adapts an existing NSURLRequest into the C Request Adapter.
 *
 * - Reads URLComponents.percentEncodedPath / percentEncodedQuery.
 * - Supplies header names only; it never passes header values to the inspector.
 * - Reads Content-Type and Content-Encoding only to select a bounded parser
 *   or an explicit unsupported-body classification; neither value is kept.
 * - Reads NSData in httpBody when present and bounded by the C inspector.
 * - Never opens, reads, copies, or consumes httpBodyStream.
 * - Returns only metadata/enums from HGRequestAdapterResult.
 *
 * This function does not install hooks, mutate the request, perform network
 * operations, or retain the request after returning.
 */
FOUNDATION_EXPORT HGRequestAdapterResult
HGFoundationBridgeEvaluateURLRequest(NSURLRequest * _Nullable request,
                                     const HGEndpointRule * _Nullable rules,
                                     size_t rule_count,
                                     int panic_mode,
                                     int quarantined_host);

NS_ASSUME_NONNULL_END

#endif
