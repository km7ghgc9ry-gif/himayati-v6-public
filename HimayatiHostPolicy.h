#ifndef HIMAYATI_HOST_POLICY_H
#define HIMAYATI_HOST_POLICY_H

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    HG_HOST_INVALID = 0,
    HG_HOST_UNTRUSTED = 1,
    HG_HOST_ROBLOX_DOCUMENTED_EXACT = 2,
    HG_HOST_REQUIRED_CHALLENGE_VENDOR_EXACT = 3
} HGHostClass;

/*
 * Classifies a DNS hostname only. The caller must extract the host component
 * using a platform URL parser before calling this function.
 *
 * Matching is exact after ASCII case-folding and removal of one terminal dot.
 * No wildcard, parent-domain, or suffix matching is performed.
 *
 * This classification is metadata, not an ALLOW decision. In particular,
 * challenge-vendor hosts remain third-party and must still pass policy checks.
 */
HGHostClass HGHostClassify(const char *hostname);
const char *HGHostClassName(HGHostClass host_class);

#ifdef __cplusplus
}
#endif

#endif
