#import <Foundation/Foundation.h>
#import "../HimayatiFoundationBridge.h"

#include <stdio.h>
#include <stdlib.h>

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
        HG_CHECK("binary body incomplete", result.inspection_complete == 0);
        HG_CHECK("binary body reason",
                 result.inspector_reason == HG_INSPECTOR_REASON_UNSUPPORTED_BINARY_FORMAT);
        HG_CHECK("binary body review", result.shadow.policy_decision == HG_ENDPOINT_REVIEW);
    }
}
static void HGTestMultipartBodyIsTypedAndReviewed(void) {
    @autoreleasepool {
        HGEndpointRule rule = HGReadRule();
        NSMutableURLRequest *request =
            HGRequest(@"https://www.roblox.com/__himayati_foundation_test__/read", @"GET");
        [request setValue:@"multipart/form-data; boundary=fixture-boundary"
            forHTTPHeaderField:@"Content-Type"];
        request.HTTPBody = [@"--fixture-boundary\r\nContent-Disposition: form-data; name=\"message\"\r\n\r\nhello\r\n--fixture-boundary--\r\n"
            dataUsingEncoding:NSUTF8StringEncoding];
        HGRequestAdapterResult result =
            HGFoundationBridgeEvaluateURLRequest(request, &rule, 1u, 0, 0);
        HG_CHECK("multipart body has typed unsupported reason",
                 result.inspector_reason == HG_INSPECTOR_REASON_UNSUPPORTED_MULTIPART);
        HG_CHECK("multipart body remains incomplete", result.inspection_complete == 0);
        HG_CHECK("multipart body is reviewed", result.shadow.policy_decision == HG_ENDPOINT_REVIEW);
    }
}

static void HGTestGzipContentEncodingIsTypedAndReviewed(void) {
    @autoreleasepool {
        HGEndpointRule rule = HGReadRule();
        NSMutableURLRequest *request =
            HGRequest(@"https://www.roblox.com/__himayati_foundation_test__/read", @"GET");
        const unsigned char gzipBytes[] =
            {0x1fu, 0x8bu, 0x08u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x03u};
        [request setValue:@"application/json" forHTTPHeaderField:@"Content-Type"];
        [request setValue:@"gzip" forHTTPHeaderField:@"Content-Encoding"];
        request.HTTPBody = [NSData dataWithBytes:gzipBytes length:sizeof(gzipBytes)];
        HGRequestAdapterResult result =
            HGFoundationBridgeEvaluateURLRequest(request, &rule, 1u, 0, 0);
        HG_CHECK("gzip content encoding has typed unsupported reason",
                 result.inspector_reason == HG_INSPECTOR_REASON_UNSUPPORTED_CONTENT_ENCODING);
        HG_CHECK("gzip body remains incomplete", result.inspection_complete == 0);
        HG_CHECK("gzip body is reviewed", result.shadow.policy_decision == HG_ENDPOINT_REVIEW);
    }
}

static void HGTestUnknownContentEncodingFailsClosed(void) {
    @autoreleasepool {
        HGEndpointRule rule = HGReadRule();
        NSMutableURLRequest *request =
            HGRequest(@"https://www.roblox.com/__himayati_foundation_test__/read", @"GET");
        [request setValue:@"application/json" forHTTPHeaderField:@"Content-Type"];
        [request setValue:@"x-fixture-transform" forHTTPHeaderField:@"Content-Encoding"];
        request.HTTPBody = [@"{\"page\":2}" dataUsingEncoding:NSUTF8StringEncoding];
        HGRequestAdapterResult result =
            HGFoundationBridgeEvaluateURLRequest(request, &rule, 1u, 0, 0);
        HG_CHECK("unknown content encoding is not parsed as plain JSON",
                 result.inspector_reason == HG_INSPECTOR_REASON_UNSUPPORTED_CONTENT_ENCODING);
        HG_CHECK("unknown content encoding is incomplete", result.inspection_complete == 0);
        HG_CHECK("unknown content encoding is reviewed",
                 result.shadow.policy_decision == HG_ENDPOINT_REVIEW);
    }
}

static void HGTestIdentityContentEncodingDoesNotBreakJSON(void) {
    @autoreleasepool {
        HGEndpointRule rule = HGReadRule();
        NSMutableURLRequest *request =
            HGRequest(@"https://www.roblox.com/__himayati_foundation_test__/read", @"GET");
        [request setValue:@"application/json; charset=utf-8" forHTTPHeaderField:@"Content-Type"];
        [request setValue:@"identity" forHTTPHeaderField:@"Content-Encoding"];
        request.HTTPBody = [@"{\"page\":2}" dataUsingEncoding:NSUTF8StringEncoding];
        HGRequestAdapterResult result =
            HGFoundationBridgeEvaluateURLRequest(request, &rule, 1u, 0, 0);
        HG_CHECK("identity coding keeps JSON inspector complete",
                 result.inspection_complete == 1);
        HG_CHECK("identity coding preserves exact-route eligibility",
                 result.shadow.policy_decision == HG_ENDPOINT_ALLOW);
    }
}

static void HGTestUnknownMediaTypeRemainsGenericUnsupported(void) {
    @autoreleasepool {
        HGEndpointRule rule = HGReadRule();
        NSMutableURLRequest *request =
            HGRequest(@"https://www.roblox.com/__himayati_foundation_test__/read", @"GET");
        [request setValue:@"application/x-fixture-unknown" forHTTPHeaderField:@"Content-Type"];
        request.HTTPBody = [@"opaque" dataUsingEncoding:NSUTF8StringEncoding];
        HGRequestAdapterResult result =
            HGFoundationBridgeEvaluateURLRequest(request, &rule, 1u, 0, 0);
        HG_CHECK("unknown media type stays generic unsupported",
                 result.inspector_reason == HG_INSPECTOR_REASON_UNSUPPORTED_BODY_KIND);
        HG_CHECK("unknown media type stays incomplete", result.inspection_complete == 0);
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


int HGRunFoundationBridgeTests(unsigned int *tests_run,
                               unsigned int *failures) {
    @autoreleasepool {
        HGTestExactRequestAllowsInShadow();
        HGTestAuthorizationHeaderIsClassifiedWithoutReturningValue();
        HGTestJSONBodyIsInspected();
        HGTestFormBodyIsInspected();
        HGTestBodyStreamIsNotConsumed();
        HGTestUnsupportedBodyTypeIsNotAssumedSafe();
        HGTestMultipartBodyIsTypedAndReviewed();
        HGTestGzipContentEncodingIsTypedAndReviewed();
        HGTestUnknownContentEncodingFailsClosed();
        HGTestIdentityContentEncodingDoesNotBreakJSON();
        HGTestUnknownMediaTypeRemainsGenericUnsupported();
        HGTestHTTPAndUserInfoAreReviewed();
        HGTestPercentEncodedPathIsPreserved();
        HGTestQueryKeyRemainsEncodedForInspection();
        HGTestAuthorizedWriteRouteUsesFoundationBody();
    }

    if (tests_run != NULL) {
        *tests_run = gTestsRun;
    }
    if (failures != NULL) {
        *failures = gFailures;
    }
    return gFailures == 0u ? EXIT_SUCCESS : EXIT_FAILURE;
}

#if !defined(HG_FOUNDATION_BRIDGE_EMBEDDED_TEST_RUNNER)
int main(void) {
    unsigned int tests_run = 0u;
    unsigned int failures = 0u;
    int status = HGRunFoundationBridgeTests(&tests_run, &failures);

    printf("Foundation bridge tests: %u, failures: %u\n",
           tests_run, failures);
    return status;
}
#endif
