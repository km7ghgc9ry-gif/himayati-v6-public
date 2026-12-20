#include "HimayatiDecisionEngine.h"

#include <stdio.h>
#include <string.h>

static unsigned int g_checks = 0u;

#define CHECK(condition) do { \
    g_checks++; \
    if (!(condition)) { \
        fprintf(stderr, "FAIL at line %d: %s\n", __LINE__, #condition); \
        return 1; \
    } \
} while (0)

static HGRequestInspectorInput hg_empty_inspection(void) {
    HGRequestInspectorInput inspection = {0};
    inspection.body_kind = HG_INSPECTOR_BODY_NONE;
    inspection.body_capture_complete = 1;
    return inspection;
}

static HGRequestAdapterInput hg_base_request(const HGRequestInspectorInput *inspection) {
    HGRequestAdapterInput request = {0};
    request.url_components_valid = 1;
    request.path_is_percent_encoded = 1;
    request.query_is_percent_encoded = 1;
    request.url_has_userinfo = 0;
    request.effective_port = 443u;
    request.scheme = "https";
    request.host = "www.roblox.com";
    request.method = "GET";
    request.path = "/__himayati_decision_test__/read";
    request.inspection = inspection;
    request.panic_mode = 0;
    request.quarantined_host = 0;
    return request;
}

static HGEndpointRule hg_read_rule(unsigned int allowed_data_flags) {
    HGEndpointRule rule = {0};
    rule.host = "www.roblox.com";
    rule.method = "GET";
    rule.path = "/__himayati_decision_test__/read";
    rule.purpose = "unit-test-only";
    rule.evidence_ref = "synthetic-fixture-only";
    rule.allowed_data_flags = allowed_data_flags;
    rule.allow_write = 0;
    return rule;
}

static HGDecisionEngineResult hg_evaluate(HGDecisionMode mode,
                                           const HGRequestAdapterInput *request,
                                           const HGEndpointRule *rules,
                                           size_t rule_count) {
    HGDecisionEngineInput input = {0};
    input.mode = mode;
    input.request = request;
    input.rules = rules;
    input.rule_count = rule_count;
    return HGDecisionEngineEvaluate(&input);
}

static int hg_contains_bytes(const unsigned char *haystack, size_t haystack_length,
                             const unsigned char *needle, size_t needle_length) {
    size_t i, j;
    if (haystack == NULL || needle == NULL || needle_length == 0u ||
        haystack_length < needle_length) return 0;
    for (i = 0u; i <= haystack_length - needle_length; i++) {
        for (j = 0u; j < needle_length; j++) {
            if (haystack[i + j] != needle[j]) break;
        }
        if (j == needle_length) return 1;
    }
    return 0;
}

int main(void) {
    HGRequestInspectorInput inspection;
    HGRequestAdapterInput request;
    HGEndpointRule rule;
    HGDecisionEngineResult result;
    const char *cookie_header[] = {"Cookie"};
    const char query_canary[] = "access_token=HIMAYATI_CANARY_QUERY_NOT_REAL";
    const char json_canary[] = "{\"access_token\":\"HIMAYATI_CANARY_JSON_NOT_REAL\"}";
    const char personal_canary[] = "{\"device_id\":\"HIMAYATI_CANARY_DEVICE_NOT_REAL\"}";
    const unsigned char binary_body[] = {0x00u, 0x01u, 'H', 'I', 'M', 'A', 'Y', 'A', 'T', 'I'};
    static const unsigned char gzip_body[] = {0x1fu, 0x8bu, 0x08u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x03u};
    static const unsigned char multipart_body[] = "--fixture-boundary\r\nContent-Disposition: form-data; name=\"message\"\r\n\r\nhello\r\n--fixture-boundary--\r\n";

    /* A complete, exact, non-sensitive route may be allowed. */
    inspection = hg_empty_inspection();
    request = hg_base_request(&inspection);
    rule = hg_read_rule(0u);
    result = hg_evaluate(HG_DECISION_MODE_BALANCED, &request, &rule, 1u);
    CHECK(result.decision == HG_POLICY_ALLOW);
    CHECK(result.action == HG_DECISION_ACTION_PASS_THROUGH);
    CHECK(result.reason == HG_DECISION_REASON_EXACT_ROUTE_ALLOWED);
    CHECK(result.endpoint_decision == HG_ENDPOINT_ALLOW);
    CHECK(result.global_policy_decision == HG_POLICY_ALLOW);
    CHECK(result.global_policy_reason == HG_POLICY_REASON_ALLOWED_FIRST_PARTY);
    CHECK(result.inspection_complete == 1);

    /* SHADOW reports a sensitive-data block without enforcing ordinary traffic. */
    inspection = hg_empty_inspection();
    inspection.header_names = cookie_header;
    inspection.header_count = 1u;
    request = hg_base_request(&inspection);
    rule = hg_read_rule(0u);
    result = hg_evaluate(HG_DECISION_MODE_SHADOW, &request, &rule, 1u);
    CHECK(result.decision == HG_POLICY_BLOCK);
    CHECK(result.risk == HG_POLICY_RISK_CRITICAL);
    CHECK(result.reason == HG_DECISION_REASON_SENSITIVE_DATA_UNAUTHORIZED);
    CHECK(result.action == HG_DECISION_ACTION_PASS_THROUGH);
    CHECK(result.global_policy_decision == HG_POLICY_REVIEW);
    CHECK(result.global_policy_reason == HG_POLICY_REASON_FIRST_PARTY_SENSITIVE_REVIEW);
    CHECK(result.detected_data_flags ==
          (HG_ENDPOINT_DATA_CREDENTIALS | HG_ENDPOINT_DATA_SENSITIVE_HEADERS));

    /* BALANCED enforces confirmed credentials not authorized by the exact route. */
    result = hg_evaluate(HG_DECISION_MODE_BALANCED, &request, &rule, 1u);
    CHECK(result.decision == HG_POLICY_BLOCK);
    CHECK(result.action == HG_DECISION_ACTION_BLOCK);

    /* Explicitly authorized data on an exact route may be allowed. */
    rule = hg_read_rule(HG_ENDPOINT_DATA_CREDENTIALS |
                        HG_ENDPOINT_DATA_SENSITIVE_HEADERS);
    result = hg_evaluate(HG_DECISION_MODE_BALANCED, &request, &rule, 1u);
    CHECK(result.decision == HG_POLICY_ALLOW);
    CHECK(result.action == HG_DECISION_ACTION_PASS_THROUGH);
    CHECK(result.risk == HG_POLICY_RISK_LOW);

    /* A token-like Query sent to an external destination is blocked in BALANCED. */
    inspection = hg_empty_inspection();
    inspection.query = query_canary;
    inspection.query_length = strlen(query_canary);
    request = hg_base_request(&inspection);
    request.host = "collector.example";
    request.method = "POST";
    request.path = "/collect";
    result = hg_evaluate(HG_DECISION_MODE_BALANCED, &request, NULL, 0u);
    CHECK(result.decision == HG_POLICY_BLOCK);
    CHECK(result.action == HG_DECISION_ACTION_BLOCK);
    CHECK(result.reason == HG_DECISION_REASON_SENSITIVE_DATA_EXTERNAL);
    CHECK(result.global_policy_decision == HG_POLICY_BLOCK);
    CHECK(result.global_policy_reason == HG_POLICY_REASON_SENSITIVE_QUERY);
    CHECK((result.detected_data_flags & HG_ENDPOINT_DATA_SENSITIVE_QUERY) != 0u);

    /* A token-like JSON body on an unapproved first-party route is blocked. */
    inspection = hg_empty_inspection();
    inspection.body = (const unsigned char *)json_canary;
    inspection.body_length = strlen(json_canary);
    inspection.body_kind = HG_INSPECTOR_BODY_JSON;
    request = hg_base_request(&inspection);
    rule = hg_read_rule(0u);
    result = hg_evaluate(HG_DECISION_MODE_BALANCED, &request, &rule, 1u);
    CHECK(result.decision == HG_POLICY_BLOCK);
    CHECK(result.reason == HG_DECISION_REASON_SENSITIVE_DATA_UNAUTHORIZED);
    CHECK(result.action == HG_DECISION_ACTION_BLOCK);

    /* Explicit route authorization can permit the inspected credential field. */
    rule = hg_read_rule(HG_ENDPOINT_DATA_CREDENTIALS);
    result = hg_evaluate(HG_DECISION_MODE_STRICT, &request, &rule, 1u);
    CHECK(result.decision == HG_POLICY_ALLOW);
    CHECK(result.action == HG_DECISION_ACTION_PASS_THROUGH);

    /* Base64-shaped JSON values are opaque: BALANCED reviews, STRICT blocks. */
    {
        const char encoded_body[] =
            "\"eyJ0b2tlbiI6ImZha2VfY2FuYXJ5X3ZhbHVlIn0=\"";
        inspection = hg_empty_inspection();
        inspection.body = (const unsigned char *)encoded_body;
        inspection.body_length = strlen(encoded_body);
        inspection.body_kind = HG_INSPECTOR_BODY_JSON;
        request = hg_base_request(&inspection);
        rule = hg_read_rule(0u);
        result = hg_evaluate(HG_DECISION_MODE_SHADOW, &request, &rule, 1u);
        CHECK(result.decision == HG_POLICY_REVIEW);
        CHECK(result.action == HG_DECISION_ACTION_PASS_THROUGH);
        CHECK(result.inspector_reason == HG_INSPECTOR_REASON_OPAQUE_ENCODED_VALUE);
        CHECK(result.inspection_complete == 0);
        CHECK(result.detected_data_flags == 0u);
        CHECK((result.uncertain_data_flags &
               (HG_ENDPOINT_DATA_CREDENTIALS | HG_ENDPOINT_DATA_PERSONAL_IDENTIFIERS)) ==
              (HG_ENDPOINT_DATA_CREDENTIALS | HG_ENDPOINT_DATA_PERSONAL_IDENTIFIERS));
        CHECK(!hg_contains_bytes((const unsigned char *)&result, sizeof(result),
                                 (const unsigned char *)encoded_body,
                                 sizeof(encoded_body) - 1u));
        result = hg_evaluate(HG_DECISION_MODE_BALANCED, &request, &rule, 1u);
        CHECK(result.decision == HG_POLICY_REVIEW);
        CHECK(result.action == HG_DECISION_ACTION_PASS_THROUGH);
        result = hg_evaluate(HG_DECISION_MODE_STRICT, &request, &rule, 1u);
        CHECK(result.decision == HG_POLICY_BLOCK);
        CHECK(result.reason == HG_DECISION_REASON_STRICT_DEFAULT_DENY);
        CHECK(result.action == HG_DECISION_ACTION_BLOCK);
    }

    /* An incomplete stream remains REVIEW in BALANCED, not silently ALLOW. */
    inspection = hg_empty_inspection();
    inspection.body_kind = HG_INSPECTOR_BODY_FORM_URLENCODED;
    inspection.body_capture_complete = 0;
    inspection.body_streamed = 1;
    request = hg_base_request(&inspection);
    rule = hg_read_rule(0u);
    result = hg_evaluate(HG_DECISION_MODE_BALANCED, &request, &rule, 1u);
    CHECK(result.decision == HG_POLICY_REVIEW);
    CHECK(result.reason == HG_DECISION_REASON_UNINSPECTABLE_REQUEST);
    CHECK(result.action == HG_DECISION_ACTION_PASS_THROUGH);
    CHECK(result.inspection_complete == 0);
    CHECK(result.detected_data_flags == 0u);
    CHECK(result.effective_data_flags == (HG_ENDPOINT_DATA_CREDENTIALS | HG_ENDPOINT_DATA_PERSONAL_IDENTIFIERS |
                                   HG_ENDPOINT_DATA_SENSITIVE_HEADERS | HG_ENDPOINT_DATA_SENSITIVE_QUERY));

    /* STRICT fails closed for the same incomplete stream. */
    result = hg_evaluate(HG_DECISION_MODE_STRICT, &request, &rule, 1u);
    CHECK(result.decision == HG_POLICY_BLOCK);
    CHECK(result.reason == HG_DECISION_REASON_STRICT_DEFAULT_DENY);
    CHECK(result.action == HG_DECISION_ACTION_BLOCK);

    /* A route miss remains REVIEW in BALANCED and BLOCK in STRICT. */
    inspection = hg_empty_inspection();
    request = hg_base_request(&inspection);
    request.path = "/not-in-the-reviewed-route-table";
    result = hg_evaluate(HG_DECISION_MODE_BALANCED, &request, &rule, 1u);
    CHECK(result.decision == HG_POLICY_REVIEW);
    CHECK(result.reason == HG_DECISION_REASON_ROUTE_NOT_AUTHORIZED);
    CHECK(result.action == HG_DECISION_ACTION_PASS_THROUGH);
    result = hg_evaluate(HG_DECISION_MODE_STRICT, &request, &rule, 1u);
    CHECK(result.decision == HG_POLICY_BLOCK);
    CHECK(result.action == HG_DECISION_ACTION_BLOCK);

    /* An inspectable, non-sensitive external request is WARN in BALANCED. */
    request = hg_base_request(&inspection);
    request.host = "cdn.example";
    request.path = "/asset";
    result = hg_evaluate(HG_DECISION_MODE_BALANCED, &request, NULL, 0u);
    CHECK(result.decision == HG_POLICY_WARN);
    CHECK(result.reason == HG_DECISION_REASON_UNVERIFIED_DESTINATION);
    CHECK(result.global_policy_decision == HG_POLICY_ALLOW);
    CHECK(result.global_policy_reason == HG_POLICY_REASON_ALLOWED_EXTERNAL_READ);
    CHECK(result.action == HG_DECISION_ACTION_PASS_THROUGH);

    /* STRICT globally denies a safe but untrusted external destination. */
    request = hg_base_request(&inspection);
    request.host = "cdn.example";
    request.path = "/asset";
    result = hg_evaluate(HG_DECISION_MODE_STRICT, &request, NULL, 0u);
    CHECK(result.global_policy_decision == HG_POLICY_BLOCK);
    CHECK(result.global_policy_reason == HG_POLICY_REASON_STRICT_EXTERNAL);
    CHECK(result.decision == HG_POLICY_BLOCK);
    CHECK(result.reason == HG_DECISION_REASON_STRICT_DEFAULT_DENY);
    CHECK(result.action == HG_DECISION_ACTION_BLOCK);

    /* Unauthorized writes to an exact route are blocked in BALANCED. */
    request = hg_base_request(&inspection);
    request.method = "POST";
    rule = hg_read_rule(0u);
    rule.method = "POST";
    rule.path = "/__himayati_decision_test__/write";
    request.path = rule.path;
    result = hg_evaluate(HG_DECISION_MODE_BALANCED, &request, &rule, 1u);
    CHECK(result.decision == HG_POLICY_BLOCK);
    CHECK(result.reason == HG_DECISION_REASON_WRITE_NOT_AUTHORIZED);
    CHECK(result.action == HG_DECISION_ACTION_BLOCK);

    /* Personal identifier on an external write is treated as high-risk. */
    inspection = hg_empty_inspection();
    inspection.body = (const unsigned char *)personal_canary;
    inspection.body_length = strlen(personal_canary);
    inspection.body_kind = HG_INSPECTOR_BODY_JSON;
    request = hg_base_request(&inspection);
    request.host = "collector.example";
    request.method = "POST";
    request.path = "/collect";
    result = hg_evaluate(HG_DECISION_MODE_BALANCED, &request, NULL, 0u);
    CHECK(result.decision == HG_POLICY_BLOCK);
    CHECK(result.risk == HG_POLICY_RISK_HIGH);
    CHECK(result.global_policy_decision == HG_POLICY_BLOCK);
    CHECK(result.global_policy_reason == HG_POLICY_REASON_PERSONAL_IDENTIFIER_WRITE);
    CHECK(result.action == HG_DECISION_ACTION_BLOCK);

    /*
     * A confirmed Cookie header remains a confirmed finding when the body
     * stream is incomplete. An unauthorized route is BLOCK; a route explicitly
     * allowing that header remains REVIEW because the unseen body is unresolved.
     */
    inspection = hg_empty_inspection();
    inspection.header_names = cookie_header;
    inspection.header_count = 1u;
    inspection.body_kind = HG_INSPECTOR_BODY_FORM_URLENCODED;
    inspection.body_capture_complete = 0;
    inspection.body_streamed = 1;
    request = hg_base_request(&inspection);
    rule = hg_read_rule(0u);
    result = hg_evaluate(HG_DECISION_MODE_BALANCED, &request, &rule, 1u);
    CHECK(result.detected_data_flags == (HG_ENDPOINT_DATA_CREDENTIALS |
                                          HG_ENDPOINT_DATA_SENSITIVE_HEADERS));
    CHECK(result.header_data_flags == (HG_ENDPOINT_DATA_CREDENTIALS |
                                       HG_ENDPOINT_DATA_SENSITIVE_HEADERS));
    CHECK(result.query_data_flags == 0u);
    CHECK(result.body_data_flags == 0u);
    CHECK(result.uncertain_data_flags != 0u);
    CHECK(result.endpoint_reason == HG_ENDPOINT_REASON_DATA_NOT_AUTHORIZED);
    CHECK(result.decision == HG_POLICY_BLOCK);
    CHECK(result.action == HG_DECISION_ACTION_BLOCK);

    rule = hg_read_rule(HG_ENDPOINT_DATA_CREDENTIALS |
                        HG_ENDPOINT_DATA_SENSITIVE_HEADERS);
    result = hg_evaluate(HG_DECISION_MODE_BALANCED, &request, &rule, 1u);
    CHECK(result.detected_data_flags == (HG_ENDPOINT_DATA_CREDENTIALS |
                                          HG_ENDPOINT_DATA_SENSITIVE_HEADERS));
    CHECK(result.endpoint_reason == HG_ENDPOINT_REASON_UNINSPECTABLE_BODY);
    CHECK(result.matched_rule_index == 0);
    CHECK(result.decision == HG_POLICY_REVIEW);
    CHECK(result.action == HG_DECISION_ACTION_PASS_THROUGH);

    result = hg_evaluate(HG_DECISION_MODE_STRICT, &request, &rule, 1u);
    CHECK(result.decision == HG_POLICY_BLOCK);
    CHECK(result.action == HG_DECISION_ACTION_BLOCK);

    /* Unsupported binary data remains REVIEW in BALANCED. */
    inspection = hg_empty_inspection();
    inspection.body = binary_body;
    inspection.body_length = sizeof(binary_body);
    inspection.body_kind = HG_INSPECTOR_BODY_OTHER;
    request = hg_base_request(&inspection);
    rule = hg_read_rule(0u);
    result = hg_evaluate(HG_DECISION_MODE_BALANCED, &request, &rule, 1u);
    CHECK(result.decision == HG_POLICY_REVIEW);
    CHECK(result.reason == HG_DECISION_REASON_UNINSPECTABLE_REQUEST);
    CHECK(result.action == HG_DECISION_ACTION_PASS_THROUGH);

    /* Multipart and compressed bodies must never be considered inspected. */
    inspection = hg_empty_inspection();
    inspection.body = multipart_body;
    inspection.body_length = sizeof(multipart_body) - 1u;
    inspection.body_kind = HG_INSPECTOR_BODY_MULTIPART;
    request = hg_base_request(&inspection);
    rule = hg_read_rule(0u);
    result = hg_evaluate(HG_DECISION_MODE_SHADOW, &request, &rule, 1u);
    CHECK(result.inspector_reason == HG_INSPECTOR_REASON_UNSUPPORTED_MULTIPART);
    CHECK(result.inspection_complete == 0);
    CHECK(result.detected_data_flags == 0u);
    CHECK((result.uncertain_data_flags &
           (HG_ENDPOINT_DATA_CREDENTIALS | HG_ENDPOINT_DATA_PERSONAL_IDENTIFIERS)) ==
          (HG_ENDPOINT_DATA_CREDENTIALS | HG_ENDPOINT_DATA_PERSONAL_IDENTIFIERS));
    CHECK(result.decision == HG_POLICY_REVIEW);
    CHECK(result.action == HG_DECISION_ACTION_PASS_THROUGH);
    result = hg_evaluate(HG_DECISION_MODE_BALANCED, &request, &rule, 1u);
    CHECK(result.decision == HG_POLICY_REVIEW);
    CHECK(result.action == HG_DECISION_ACTION_PASS_THROUGH);
    result = hg_evaluate(HG_DECISION_MODE_STRICT, &request, &rule, 1u);
    CHECK(result.decision == HG_POLICY_BLOCK);
    CHECK(result.action == HG_DECISION_ACTION_BLOCK);

    inspection = hg_empty_inspection();
    inspection.body = gzip_body;
    inspection.body_length = sizeof(gzip_body);
    inspection.body_kind = HG_INSPECTOR_BODY_COMPRESSED;
    request = hg_base_request(&inspection);
    result = hg_evaluate(HG_DECISION_MODE_SHADOW, &request, &rule, 1u);
    CHECK(result.inspector_reason == HG_INSPECTOR_REASON_UNSUPPORTED_CONTENT_ENCODING);
    CHECK(result.inspection_complete == 0);
    CHECK(result.detected_data_flags == 0u);
    CHECK((result.uncertain_data_flags &
           (HG_ENDPOINT_DATA_CREDENTIALS | HG_ENDPOINT_DATA_PERSONAL_IDENTIFIERS)) ==
          (HG_ENDPOINT_DATA_CREDENTIALS | HG_ENDPOINT_DATA_PERSONAL_IDENTIFIERS));
    CHECK(result.decision == HG_POLICY_REVIEW);
    CHECK(result.action == HG_DECISION_ACTION_PASS_THROUGH);
    result = hg_evaluate(HG_DECISION_MODE_BALANCED, &request, &rule, 1u);
    CHECK(result.decision == HG_POLICY_REVIEW);
    CHECK(result.action == HG_DECISION_ACTION_PASS_THROUGH);
    result = hg_evaluate(HG_DECISION_MODE_STRICT, &request, &rule, 1u);
    CHECK(result.decision == HG_POLICY_BLOCK);
    CHECK(result.action == HG_DECISION_ACTION_BLOCK);

    inspection = hg_empty_inspection();
    inspection.body = binary_body;
    inspection.body_length = sizeof(binary_body);
    inspection.body_kind = HG_INSPECTOR_BODY_BINARY;
    request = hg_base_request(&inspection);
    result = hg_evaluate(HG_DECISION_MODE_BALANCED, &request, &rule, 1u);
    CHECK(result.inspector_reason == HG_INSPECTOR_REASON_UNSUPPORTED_BINARY_FORMAT);
    CHECK(result.decision == HG_POLICY_REVIEW);
    CHECK(result.action == HG_DECISION_ACTION_PASS_THROUGH);
    result = hg_evaluate(HG_DECISION_MODE_STRICT, &request, &rule, 1u);
    CHECK(result.decision == HG_POLICY_BLOCK);
    CHECK(result.action == HG_DECISION_ACTION_BLOCK);

    /* Emergency controls override Shadow and ordinary policy outcomes. */
    inspection = hg_empty_inspection();
    request = hg_base_request(&inspection);
    request.panic_mode = 1;
    result = hg_evaluate(HG_DECISION_MODE_SHADOW, &request, &rule, 1u);
    CHECK(result.decision == HG_POLICY_BLOCK);
    CHECK(result.reason == HG_DECISION_REASON_PANIC_LOCK);
    CHECK(result.action == HG_DECISION_ACTION_BLOCK);

    request.panic_mode = 0;
    request.quarantined_host = 1;
    result = hg_evaluate(HG_DECISION_MODE_BALANCED, &request, &rule, 1u);
    CHECK(result.decision == HG_POLICY_BLOCK);
    CHECK(result.reason == HG_DECISION_REASON_QUARANTINED_HOST);
    CHECK(result.action == HG_DECISION_ACTION_BLOCK);

    /* Result structs contain enums/flags only, never raw Canary content. */
    inspection = hg_empty_inspection();
    inspection.body = (const unsigned char *)json_canary;
    inspection.body_length = strlen(json_canary);
    inspection.body_kind = HG_INSPECTOR_BODY_JSON;
    request = hg_base_request(&inspection);
    rule = hg_read_rule(0u);
    result = hg_evaluate(HG_DECISION_MODE_SHADOW, &request, &rule, 1u);
    CHECK(hg_contains_bytes((const unsigned char *)&result, sizeof(result),
                            (const unsigned char *)"HIMAYATI_CANARY_JSON_NOT_REAL",
                            strlen("HIMAYATI_CANARY_JSON_NOT_REAL")) == 0);

    /* Known webhook destinations are derived from endpoint metadata, not a constant. */
    {
        const char discord_webhook_path[] =
            "/api/webhooks/123456789012345678/HIMAYATI_FAKE_DISCORD_TOKEN_000000000";
        const char fake_token[] = "HIMAYATI_FAKE_DISCORD_TOKEN_000000000";

        inspection = hg_empty_inspection();
        request = hg_base_request(&inspection);
        request.host = "discord.com";
        request.method = "POST";
        request.path = discord_webhook_path;
        result = hg_evaluate(HG_DECISION_MODE_BALANCED, &request, NULL, 0u);
        CHECK(result.webhook_class == HG_WEBHOOK_CLASS_DISCORD);
        CHECK(result.global_policy_reason == HG_POLICY_REASON_KNOWN_WEBHOOK);
        CHECK(result.reason == HG_DECISION_REASON_KNOWN_WEBHOOK);
        CHECK(result.decision == HG_POLICY_BLOCK);
        CHECK(result.risk == HG_POLICY_RISK_CRITICAL);
        CHECK(result.action == HG_DECISION_ACTION_BLOCK);
        CHECK(hg_contains_bytes((const unsigned char *)&result, sizeof(result),
                                (const unsigned char *)fake_token,
                                strlen(fake_token)) == 0);

        result = hg_evaluate(HG_DECISION_MODE_SHADOW, &request, NULL, 0u);
        CHECK(result.webhook_class == HG_WEBHOOK_CLASS_DISCORD);
        CHECK(result.decision == HG_POLICY_BLOCK);
        CHECK(result.action == HG_DECISION_ACTION_PASS_THROUGH);

        /* A normal Discord API request must not be classified as a webhook. */
        request.path = "/api/users/@me";
        result = hg_evaluate(HG_DECISION_MODE_BALANCED, &request, NULL, 0u);
        CHECK(result.webhook_class == HG_WEBHOOK_CLASS_NONE);
        CHECK(result.global_policy_reason != HG_POLICY_REASON_KNOWN_WEBHOOK);
        CHECK(result.reason != HG_DECISION_REASON_KNOWN_WEBHOOK);
    }

    /* Invalid API inputs fail closed. */
    result = HGDecisionEngineEvaluate(NULL);
    CHECK(result.decision == HG_POLICY_REVIEW);
    CHECK(result.reason == HG_DECISION_REASON_INVALID_INPUT);
    CHECK(result.global_policy_decision == HG_POLICY_REVIEW);
    CHECK(result.global_policy_reason == HG_POLICY_REASON_INVALID_INPUT);
    CHECK(result.action == HG_DECISION_ACTION_BLOCK);
    CHECK(HGDecisionModeName(HG_DECISION_MODE_SHADOW)[0] == 'S');
    CHECK(strcmp(HGDecisionActionName(HG_DECISION_ACTION_BLOCK), "block") == 0);

    printf("Unified decision engine tests: %u checks passed\n", g_checks);
    return 0;
}
