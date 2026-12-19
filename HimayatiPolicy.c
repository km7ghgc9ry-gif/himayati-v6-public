#include "HimayatiPolicy.h"

#include <stddef.h>
#include <string.h>

typedef enum {
    HG_METHOD_INVALID = 0,
    HG_METHOD_SAFE_READ,
    HG_METHOD_WRITE,
    HG_METHOD_UNSUPPORTED
} HGMethodClass;

static int hg_has_text(const char *value) {
    return value != NULL && value[0] != '\0';
}

static int hg_ascii_equal_ignore_case(const char *left, const char *right) {
    size_t index = 0;

    if (left == NULL || right == NULL) {
        return 0;
    }

    while (left[index] != '\0' && right[index] != '\0') {
        unsigned char a = (unsigned char)left[index];
        unsigned char b = (unsigned char)right[index];

        if (a >= 'A' && a <= 'Z') a = (unsigned char)(a + ('a' - 'A'));
        if (b >= 'A' && b <= 'Z') b = (unsigned char)(b + ('a' - 'A'));

        if (a != b) return 0;
        index++;
    }

    return left[index] == '\0' && right[index] == '\0';
}

static int hg_is_http_scheme(const char *scheme) {
    return hg_ascii_equal_ignore_case(scheme, "http") ||
           hg_ascii_equal_ignore_case(scheme, "https");
}

static HGMethodClass hg_classify_method(const char *method) {
    if (!hg_has_text(method)) {
        return HG_METHOD_INVALID;
    }

    /*
     * Only methods with deliberately supported policy semantics are accepted
     * here. TRACE is defined as safe by HTTP semantics, but is intentionally
     * not auto-allowed by this application policy.
     */
    if (hg_ascii_equal_ignore_case(method, "GET") ||
        hg_ascii_equal_ignore_case(method, "HEAD") ||
        hg_ascii_equal_ignore_case(method, "OPTIONS")) {
        return HG_METHOD_SAFE_READ;
    }

    if (hg_ascii_equal_ignore_case(method, "POST") ||
        hg_ascii_equal_ignore_case(method, "PUT") ||
        hg_ascii_equal_ignore_case(method, "PATCH") ||
        hg_ascii_equal_ignore_case(method, "DELETE")) {
        return HG_METHOD_WRITE;
    }

    return HG_METHOD_UNSUPPORTED;
}

static HGPolicyResult hg_result(HGPolicyDecision decision,
                                HGPolicyReason reason,
                                HGPolicyRisk risk,
                                int quarantine_host) {
    HGPolicyResult result;
    result.decision = decision;
    result.reason = reason;
    result.risk = risk;
    result.quarantine_host = quarantine_host ? 1 : 0;
    return result;
}

HGPolicyResult HGPolicyEvaluate(const HGPolicyInput *input) {
    HGHostClass actual_host_class;
    HGMethodClass method_class;

    if (input == NULL || !hg_has_text(input->scheme) || !hg_has_text(input->host)) {
        return hg_result(HG_POLICY_REVIEW,
                         HG_POLICY_REASON_INVALID_INPUT,
                         HG_POLICY_RISK_MEDIUM,
                         0);
    }

    if (!hg_is_http_scheme(input->scheme)) {
        return hg_result(HG_POLICY_REVIEW,
                         HG_POLICY_REASON_UNSUPPORTED_SCHEME,
                         HG_POLICY_RISK_MEDIUM,
                         0);
    }

    /* Emergency lock takes precedence over trust classification and allow rules. */
    if (input->panic_mode) {
        return hg_result(HG_POLICY_BLOCK,
                         HG_POLICY_REASON_PANIC_LOCK,
                         HG_POLICY_RISK_HIGH,
                         0);
    }

    /*
     * Never trust host_class by itself. Recompute it from the supplied DNS
     * hostname and reject any disagreement between the caller and this engine.
     */
    actual_host_class = HGHostClassify(input->host);
    if (actual_host_class == HG_HOST_INVALID) {
        return hg_result(HG_POLICY_REVIEW,
                         HG_POLICY_REASON_INVALID_INPUT,
                         HG_POLICY_RISK_MEDIUM,
                         0);
    }

    if (input->host_class < HG_HOST_UNTRUSTED ||
        input->host_class > HG_HOST_REQUIRED_CHALLENGE_VENDOR_EXACT) {
        return hg_result(HG_POLICY_REVIEW,
                         HG_POLICY_REASON_HOST_CLASS_INVALID,
                         HG_POLICY_RISK_MEDIUM,
                         0);
    }

    if (input->host_class != actual_host_class) {
        return hg_result(HG_POLICY_REVIEW,
                         HG_POLICY_REASON_HOST_CLASS_MISMATCH,
                         HG_POLICY_RISK_HIGH,
                         0);
    }

    /* Quarantine now applies even to an otherwise documented first-party host. */
    if (input->quarantined_host) {
        return hg_result(HG_POLICY_BLOCK,
                         HG_POLICY_REASON_QUARANTINED_HOST,
                         HG_POLICY_RISK_HIGH,
                         0);
    }

    if (input->known_webhook) {
        return hg_result(HG_POLICY_BLOCK,
                         HG_POLICY_REASON_KNOWN_WEBHOOK,
                         HG_POLICY_RISK_CRITICAL,
                         1);
    }

    method_class = hg_classify_method(input->method);

    if (actual_host_class == HG_HOST_ROBLOX_DOCUMENTED_EXACT) {
        /*
         * A documented hostname is not blanket permission to send credentials
         * or personal data. Legitimate Roblox authentication may require some
         * of these signals, so this isolated engine returns REVIEW rather than
         * breaking login with a blanket BLOCK. A future route policy must
         * authorize exact host + method + path + data purpose.
         */
        if (input->has_sensitive_header ||
            input->has_sensitive_query ||
            input->body_has_credentials ||
            input->body_has_personal_identifiers) {
            return hg_result(HG_POLICY_REVIEW,
                             HG_POLICY_REASON_FIRST_PARTY_SENSITIVE_REVIEW,
                             HG_POLICY_RISK_HIGH,
                             0);
        }

        if (input->body_inspection_incomplete) {
            return hg_result(HG_POLICY_REVIEW,
                             HG_POLICY_REASON_UNINSPECTABLE_BODY,
                             HG_POLICY_RISK_MEDIUM,
                             0);
        }

        if (method_class == HG_METHOD_SAFE_READ) {
            return hg_result(HG_POLICY_ALLOW,
                             HG_POLICY_REASON_ALLOWED_FIRST_PARTY,
                             HG_POLICY_RISK_NONE,
                             0);
        }

        if (method_class == HG_METHOD_WRITE) {
            return hg_result(HG_POLICY_REVIEW,
                             HG_POLICY_REASON_FIRST_PARTY_WRITE_REVIEW,
                             HG_POLICY_RISK_HIGH,
                             0);
        }

        return hg_result(HG_POLICY_REVIEW,
                         HG_POLICY_REASON_UNSUPPORTED_METHOD,
                         HG_POLICY_RISK_MEDIUM,
                         0);
    }

    if (input->has_sensitive_header) {
        return hg_result(HG_POLICY_BLOCK,
                         HG_POLICY_REASON_SENSITIVE_HEADER,
                         HG_POLICY_RISK_CRITICAL,
                         1);
    }

    if (input->has_sensitive_query) {
        return hg_result(HG_POLICY_BLOCK,
                         HG_POLICY_REASON_SENSITIVE_QUERY,
                         HG_POLICY_RISK_CRITICAL,
                         1);
    }

    if (input->body_has_credentials) {
        return hg_result(HG_POLICY_BLOCK,
                         HG_POLICY_REASON_CREDENTIAL_BODY,
                         HG_POLICY_RISK_CRITICAL,
                         1);
    }

    if (input->strict_mode) {
        return hg_result(HG_POLICY_BLOCK,
                         HG_POLICY_REASON_STRICT_EXTERNAL,
                         HG_POLICY_RISK_HIGH,
                         0);
    }

    if (input->body_inspection_incomplete) {
        return hg_result(HG_POLICY_REVIEW,
                         HG_POLICY_REASON_UNINSPECTABLE_BODY,
                         HG_POLICY_RISK_MEDIUM,
                         0);
    }

    if (method_class == HG_METHOD_WRITE &&
        input->body_has_personal_identifiers) {
        return hg_result(HG_POLICY_BLOCK,
                         HG_POLICY_REASON_PERSONAL_IDENTIFIER_WRITE,
                         HG_POLICY_RISK_HIGH,
                         1);
    }

    if (method_class == HG_METHOD_WRITE) {
        return hg_result(HG_POLICY_WARN,
                         HG_POLICY_REASON_UNVERIFIED_EXTERNAL_WRITE,
                         HG_POLICY_RISK_MEDIUM,
                         0);
    }

    if (method_class == HG_METHOD_SAFE_READ) {
        return hg_result(HG_POLICY_ALLOW,
                         HG_POLICY_REASON_ALLOWED_EXTERNAL_READ,
                         HG_POLICY_RISK_LOW,
                         0);
    }

    return hg_result(HG_POLICY_REVIEW,
                     HG_POLICY_REASON_UNSUPPORTED_METHOD,
                     HG_POLICY_RISK_MEDIUM,
                     0);
}

const char *HGPolicyDecisionName(HGPolicyDecision decision) {
    switch (decision) {
        case HG_POLICY_ALLOW: return "ALLOW";
        case HG_POLICY_WARN: return "WARN";
        case HG_POLICY_BLOCK: return "BLOCK";
        case HG_POLICY_REVIEW: return "REVIEW";
        default: return "UNKNOWN";
    }
}

const char *HGPolicyReasonName(HGPolicyReason reason) {
    switch (reason) {
        case HG_POLICY_REASON_NONE: return "none";
        case HG_POLICY_REASON_INVALID_INPUT: return "invalid-input";
        case HG_POLICY_REASON_UNSUPPORTED_SCHEME: return "unsupported-scheme";
        case HG_POLICY_REASON_PANIC_LOCK: return "panic-lock";
        case HG_POLICY_REASON_QUARANTINED_HOST: return "quarantined-host";
        case HG_POLICY_REASON_KNOWN_WEBHOOK: return "known-webhook";
        case HG_POLICY_REASON_SENSITIVE_HEADER: return "sensitive-header";
        case HG_POLICY_REASON_SENSITIVE_QUERY: return "sensitive-query";
        case HG_POLICY_REASON_CREDENTIAL_BODY: return "credential-body";
        case HG_POLICY_REASON_PERSONAL_IDENTIFIER_WRITE: return "personal-identifier-write";
        case HG_POLICY_REASON_UNINSPECTABLE_BODY: return "uninspectable-body";
        case HG_POLICY_REASON_STRICT_EXTERNAL: return "strict-external";
        case HG_POLICY_REASON_UNVERIFIED_EXTERNAL_WRITE: return "unverified-external-write";
        case HG_POLICY_REASON_ALLOWED_FIRST_PARTY: return "allowed-first-party";
        case HG_POLICY_REASON_ALLOWED_EXTERNAL_READ: return "allowed-external-read";
        case HG_POLICY_REASON_HOST_CLASS_INVALID: return "host-class-invalid";
        case HG_POLICY_REASON_HOST_CLASS_MISMATCH: return "host-class-mismatch";
        case HG_POLICY_REASON_UNSUPPORTED_METHOD: return "unsupported-method";
        case HG_POLICY_REASON_FIRST_PARTY_SENSITIVE_REVIEW: return "first-party-sensitive-review";
        case HG_POLICY_REASON_FIRST_PARTY_WRITE_REVIEW: return "first-party-write-review";
        default: return "unknown";
    }
}

const char *HGPolicyRiskName(HGPolicyRisk risk) {
    switch (risk) {
        case HG_POLICY_RISK_NONE: return "NONE";
        case HG_POLICY_RISK_LOW: return "LOW";
        case HG_POLICY_RISK_MEDIUM: return "MEDIUM";
        case HG_POLICY_RISK_HIGH: return "HIGH";
        case HG_POLICY_RISK_CRITICAL: return "CRITICAL";
        default: return "UNKNOWN";
    }
}
