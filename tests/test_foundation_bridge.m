#import <Foundation/Foundation.h>
#import "../HimayatiFoundationBridge.h"

static unsigned int gTestsRun = 0u;
static unsigned int gFailures = 0u;

#define HG_CHECK(name, condition) do { \
    gTestsRun++; \
    if (!(condition)) { \
        gFailures++; \
        fprintf(stderr, "FAIL: %s\n", name); \
    } \
} while (0)

static HGEndpointRule HGReadRule(void) {
    HGEndpointRule rule;
    rule.host = "www.roblox.com";
    rule.method = "GET";
    rule.path = "/__himayati_foundation_test__/read";
    rule.purpose = "foundation-bridge-test";
    rule.evidence_ref = "synthetic-test-fixture";
    rule.allowed_data_flags = HG_ENDPOINT_DATA_NONE;
    rule.allow_write = 0;
    return rule;
}

static HGEndpointRule HGWriteRule(void) {
    HGEndpointRule rule;
    rule.host = "www.roblox.com";
    rule.method = "POST";
    rule.path = "/__himayati_foundation_test__/write";
    rule.purpose = "foundation-bridge-test";
    rule.evidence_ref = "synthetic-test-fixture";
    rule.allowed_data_flags = HG_ENDPOINT_DATA_NONE;
    rule.allow_write = 1;
    return rule;
}

static NSMutableURLRequest *HGRequest(NSString *urlString, NSString *method) {
    NSURL *url = [NSURL URLWithString:urlString];
    NSMutableURLRequest *request = [NSMutableURLRequest requestWithURL:url];
    request.HTTPMethod = method;
    return request;
}

static void HGTestExactRequestAllowsInShadow(void) {
    @autoreleasepool {
        HGEndpointRule rule = HGReadRule();
        NSMutableURLRequest *request =
            HGRequest(@"https://www.roblox.com/__himayati_foundation_test__/read", @"GET");
        HGRequestAdapterResult result =
            HGFoundationBridgeEvaluateURLRequest(request, &rule, 1u, 0, 0);
        HG_CHECK("exact request adapter ALLOW", result.shadow.policy_decision == HG_ENDPOINT_ALLOW);
        HG_CHECK("exact request shadow WOULD_ALLOW", result.shadow.event == HG_SHADOW_EVENT_WOULD_ALLOW);
        HG_CHECK("exact request pass-through", result.shadow.action == HG_SHADOW_ACTION_PASS_THROUGH);
        HG_CHECK("exact request inspector complete", result.inspection_complete == 1);
    }
}

static void HGTestAuthorizationHeaderIsClassifiedWithoutReturningValue(void) {
    @autoreleasepool {
        HGEndpointRule rule = HGReadRule();
        NSMutableURLRequest *request =
            HGRequest(@"https://www.roblox.com/__himayati_foundation_test__/read", @"GET");
        [request setValue:@"synthetic-fixture" forHTTPHeaderField:@"Authorization"];
        HGRequestAdapterResult result =
            HGFoundationBridgeEvaluateURLRequest(request, &rule, 1u, 0, 0);
        HG_CHECK("authorization header sets credential flag",
                 (result.data_flags & HG_ENDPOINT_DATA_CREDENTIALS) != 0u);
        HG_CHECK("authorization header sets sensitive header flag",
                 (result.data_flags & HG_ENDPOINT_DATA_SENSITIVE_HEADERS) != 0u);
        HG_CHECK("authorization header requires review",
                 result.shadow.policy_decision == HG_ENDPOINT_REVIEW);
    }
}

static void HGTestJSONBodyIsInspected(void) {
    @autoreleasepool {
        HGEndpointRule rule = HGReadRule();
        NSMutableURLRequest *request =
            HGRequest(@"https://www.roblox.com/__himayati_foundation_test__/read", @"GET");
        [request setValue:@"application/json; charset=utf-8" forHTTPHeaderField:@"Content-Type"];
        request.HTTPBody = [@"{\"access_token\":\"synthetic-fixture\"}"
            dataUsingEncoding:NSUTF8StringEncoding];
        HGRequestAdapterResult result =
            HGFoundationBridgeEvaluateURLRequest(request, &rule, 1u, 0, 0);
        HG_CHECK("JSON body credential field detected",
                 (result.data_flags & HG_ENDPOINT_DATA_CREDENTIALS) != 0u);
        HG_CHECK("JSON body not mislabeled as query",
                 (result.data_flags & HG_ENDPOINT_DATA_SENSITIVE_QUERY) == 0u);
        HG_CHECK("JSON body forces review",
                 result.shadow.policy_decision == HG_ENDPOINT_REVIEW);
    }
}

static void HGTestFormBodyIsInspected(void) {
    @autoreleasepool {
        HGEndpointRule rule = HGReadRule();
        NSMutableURLRequest *request =
            HGRequest(@"https://www.roblox.com/__himayati_foundation_test__/read", @"GET");
        [request setValue:@"application/x-www-form-urlencoded" forHTTPHeaderField:@"Content-Type"];
        request.HTTPBody = [@"password=synthetic-fixture"
            dataUsingEncoding:NSUTF8StringEncoding];
        HGRequestAdapterResult result =
            HGFoundationBridgeEvaluateURLRequest(request, &rule, 1u, 0, 0);
        HG_CHECK("form body credential detected",
                 (result.data_flags & HG_ENDPOINT_DATA_CREDENTIALS) != 0u);
        HG_CHECK("form body not mislabeled as query",
                 (result.data_flags & HG_ENDPOINT_DATA_SENSITIVE_QUERY) == 0u);
        HG_CHECK("form body forces review",
                 result.shadow.policy_decision == HG_ENDPOINT_REVIEW);
    }
}

static void HGTestBodyStreamIsNotConsumed(void) {
    @autoreleasepool {
        HGEndpointRule rule = HGReadRule();
        NSMutableURLRequest *request =
            HGRequest(@"https://www.roblox.com/__himayati_foundation_test__/read", @"GET");
        NSInputStream *stream =
            [NSInputStream inputStreamWithData:[@"token=synthetic-fixture"
                dataUsingEncoding:NSUTF8StringEncoding]];
        request.HTTPBodyStream = stream;

        HGRequestAdapterResult result =
            HGFoundationBridgeEvaluateURLRequest(request, &rule, 1u, 0, 0);

        HG_CHECK("stream body is incomplete",
                 result.inspection_complete == 0);
        HG_CHECK("stream body receives streamed reason",
                 result.inspector_reason == HG_INSPECTOR_REASON_STREAMED_BODY);
        HG_CHECK("stream remains unopened",
                 stream.streamStatus == NSStreamStatusNotOpen);
        HG_CHECK("stream body is reviewed",
                 result.shadow.policy_decision == HG_ENDPOINT_REVIEW);
    }
}

static void HGTestUnsupportedBodyTypeIsNotAssumedSafe(void) {
    @autoreleasepool {
        HGEndpointRule rule = HGReadRule();
        NSMutableURLRequest *request =
            HGRequest(@"https://www.roblox.com/__himayati_foundation_test__/read", @"GET");
        [request setValue:@"application/octet-stream" forHTTPHeaderField:@"Content-Type"];
        request.HTTPBody = [NSData dataWithBytes:"\x01\x02" length:2u];
        HGRequestAdapterResult result =
            HGFoundationBridgeEvaluateURLRequest(request, &rule, 1u, 0, 0);
        HG_CHECK("unsupported body incomplete", result.inspection_complete == 0);
        HG_CHECK("unsupported body reason",
                 result.inspector_reason == HG_INSPECTOR_REASON_UNSUPPORTED_BODY_KIND);
        HG_CHECK("unsupported body review", result.shadow.policy_decision == HG_ENDPOINT_REVIEW);
    }
}

static void HGTestHTTPAndUserInfoAreReviewed(void) {
    @autoreleasepool {
        HGEndpointRule rule = HGReadRule();
        NSMutableURLRequest *httpRequest =
            HGRequest(@"http://www.roblox.com/__himayati_foundation_test__/read", @"GET");
        HGRequestAdapterResult httpResult =
            HGFoundationBridgeEvaluateURLRequest(httpRequest, &rule, 1u, 0, 0);

        NSMutableURLRequest *userinfoRequest =
            HGRequest(@"https://fixture-user:fixture-password@www.roblox.com/__himayati_foundation_test__/read",
                      @"GET");
        HGRequestAdapterResult userinfoResult =
            HGFoundationBridgeEvaluateURLRequest(userinfoRequest, &rule, 1u, 0, 0);

        HG_CHECK("HTTP scheme rejected",
                 httpResult.adapter_reason == HG_ADAPTER_REASON_UNSUPPORTED_SCHEME);
        HG_CHECK("userinfo rejected",
                 userinfoResult.adapter_reason == HG_ADAPTER_REASON_URL_USERINFO_PRESENT);
        HG_CHECK("userinfo marked as credentials",
                 (userinfoResult.data_flags & HG_ENDPOINT_DATA_CREDENTIALS) != 0u);
    }
}

static void HGTestPercentEncodedPathIsPreserved(void) {
    @autoreleasepool {
        HGEndpointRule rule = HGReadRule();
        NSMutableURLRequest *request =
            HGRequest(@"https://www.roblox.com/__himayati_foundation_test__/a%2Fb", @"GET");
        HGRequestAdapterResult result =
            HGFoundationBridgeEvaluateURLRequest(request, &rule, 1u, 0, 0);
        HG_CHECK("encoded path is rejected for exact route policy",
                 result.shadow.policy_decision == HG_ENDPOINT_REVIEW);
        HG_CHECK("encoded path is not normalized into another route",
                 result.shadow.policy_reason == HG_ENDPOINT_REASON_INVALID_PATH);
    }
}

static void HGTestQueryKeyRemainsEncodedForInspection(void) {
    @autoreleasepool {
        HGEndpointRule rule = HGReadRule();
        NSMutableURLRequest *request =
            HGRequest(@"https://www.roblox.com/__himayati_foundation_test__/read?%61ccess_token=synthetic",
                      @"GET");
        HGRequestAdapterResult result =
            HGFoundationBridgeEvaluateURLRequest(request, &rule, 1u, 0, 0);
        HG_CHECK("encoded query key causes incomplete inspection",
                 result.inspection_complete == 0);
        HG_CHECK("encoded query key produces sensitive query flag",
                 (result.data_flags & HG_ENDPOINT_DATA_SENSITIVE_QUERY) != 0u);
        HG_CHECK("encoded query key reviewed",
                 result.shadow.policy_decision == HG_ENDPOINT_REVIEW);
    }
}

static void HGTestAuthorizedWriteRouteUsesFoundationBody(void) {
    @autoreleasepool {
        HGEndpointRule rule = HGWriteRule();
        NSMutableURLRequest *request =
            HGRequest(@"https://www.roblox.com/__himayati_foundation_test__/write", @"POST");
        [request setValue:@"application/json" forHTTPHeaderField:@"Content-Type"];
        request.HTTPBody = [@"{\"page\":2}" dataUsingEncoding:NSUTF8StringEncoding];
        HGRequestAdapterResult result =
            HGFoundationBridgeEvaluateURLRequest(request, &rule, 1u, 0, 0);
        HG_CHECK("authorized write body complete", result.inspection_complete == 1);
        HG_CHECK("authorized write would allow", result.shadow.event == HG_SHADOW_EVENT_WOULD_ALLOW);
        HG_CHECK("authorized write pass-through", result.shadow.action == HG_SHADOW_ACTION_PASS_THROUGH);
    }
}

int main(void) {
    @autoreleasepool {
        HGTestExactRequestAllowsInShadow();
        HGTestAuthorizationHeaderIsClassifiedWithoutReturningValue();
        HGTestJSONBodyIsInspected();
        HGTestFormBodyIsInspected();
        HGTestBodyStreamIsNotConsumed();
        HGTestUnsupportedBodyTypeIsNotAssumedSafe();
        HGTestHTTPAndUserInfoAreReviewed();
        HGTestPercentEncodedPathIsPreserved();
        HGTestQueryKeyRemainsEncodedForInspection();
        HGTestAuthorizedWriteRouteUsesFoundationBody();
    }

    printf("Foundation bridge tests: %u, failures: %u\n", gTestsRun, gFailures);
    return gFailures == 0u ? EXIT_SUCCESS : EXIT_FAILURE;
}
