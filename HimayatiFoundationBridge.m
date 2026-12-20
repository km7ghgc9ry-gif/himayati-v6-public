#import "HimayatiFoundationBridge.h"

static const char *HGUTF8String(NSString * _Nullable value) {
    return value == nil ? NULL : [value UTF8String];
}

static BOOL HGHasUnsupportedContentEncoding(NSString * _Nullable value) {
    NSString *trimmed;
    NSArray<NSString *> *codings;
    NSString *coding;

    if (value == nil) {
        return NO;
    }

    trimmed = [value stringByTrimmingCharactersInSet:
        [NSCharacterSet whitespaceAndNewlineCharacterSet]];
    if (trimmed.length == 0u) {
        return YES;
    }

    codings = [trimmed componentsSeparatedByString:@","];
    if (codings.count == 0u) {
        return YES;
    }

    for (coding in codings) {
        NSString *normalized = [[coding
            stringByTrimmingCharactersInSet:
                [NSCharacterSet whitespaceAndNewlineCharacterSet]]
            lowercaseString];
        if (normalized.length == 0u ||
            ![normalized isEqualToString:@"identity"]) {
            return YES;
        }
    }
    return NO;
}

static HGInspectorBodyKind HGBodyKindForRequest(NSURLRequest *request,
                                                 BOOL hasBody,
                                                 BOOL hasBodyStream) {
    NSString *contentType;
    NSString *contentEncoding;
    NSString *mimeType;

    if (!hasBody && !hasBodyStream) {
        return HG_INSPECTOR_BODY_NONE;
    }
    if (hasBodyStream) {
        return HG_INSPECTOR_BODY_OTHER;
    }

    /* Any non-identity coding is unsupported until a bounded decoder exists. */
    contentEncoding = [request valueForHTTPHeaderField:@"Content-Encoding"];
    if (HGHasUnsupportedContentEncoding(contentEncoding)) {
        return HG_INSPECTOR_BODY_COMPRESSED;
    }

    contentType = [request valueForHTTPHeaderField:@"Content-Type"];
    if (contentType == nil) {
        return HG_INSPECTOR_BODY_OTHER;
    }

    mimeType = [[[[contentType componentsSeparatedByString:@";"] firstObject]
        stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]]
        lowercaseString];

    if ([mimeType hasPrefix:@"multipart/"]) {
        return HG_INSPECTOR_BODY_MULTIPART;
    }
    if ([mimeType isEqualToString:@"application/json"] ||
        [mimeType hasSuffix:@"+json"]) {
        return HG_INSPECTOR_BODY_JSON;
    }
    if ([mimeType isEqualToString:@"application/x-www-form-urlencoded"]) {
        return HG_INSPECTOR_BODY_FORM_URLENCODED;
    }
    if ([mimeType isEqualToString:@"application/octet-stream"] ||
        [mimeType isEqualToString:@"application/protobuf"] ||
        [mimeType isEqualToString:@"application/x-protobuf"] ||
        [mimeType isEqualToString:@"application/cbor"] ||
        [mimeType isEqualToString:@"application/msgpack"] ||
        [mimeType isEqualToString:@"application/x-msgpack"] ||
        [mimeType hasPrefix:@"image/"] ||
        [mimeType hasPrefix:@"audio/"] ||
        [mimeType hasPrefix:@"video/"]) {
        return HG_INSPECTOR_BODY_BINARY;
    }
    return HG_INSPECTOR_BODY_OTHER;
}

static unsigned int HGEffectivePort(NSURLComponents *components) {
    NSNumber *explicitPort = components.port;
    NSString *scheme = components.scheme;

    if (explicitPort != nil) {
        NSInteger value = explicitPort.integerValue;
        return (unsigned int)value;
    }
    if ([scheme caseInsensitiveCompare:@"https"] == NSOrderedSame) {
        return 443u;
    }
    if ([scheme caseInsensitiveCompare:@"http"] == NSOrderedSame) {
        return 80u;
    }
    return 0u;
}

HGRequestAdapterResult
HGFoundationBridgeEvaluateURLRequest(NSURLRequest * _Nullable request,
                                     const HGEndpointRule * _Nullable rules,
                                     size_t rule_count,
                                     int panic_mode,
                                     int quarantined_host) {
    NSURLComponents *components = nil;
    NSURL *url = request.URL;
    NSString *scheme = nil;
    NSString *host = nil;
    NSString *encodedPath = nil;
    NSString *encodedQuery = nil;
    NSString *method = request.HTTPMethod;

    NSArray *headerNames = request.allHTTPHeaderFields.allKeys;
    const char *headerPointers[HG_INSPECTOR_MAX_HEADERS] = {0};
    NSUInteger headerCount = headerNames.count;
    NSUInteger headerIndex;

    NSData *bodyData = request.HTTPBody;
    NSInputStream *bodyStream = request.HTTPBodyStream;
    BOOL hasBodyStream = bodyStream != nil;
    BOOL hasBody = bodyData != nil && !hasBodyStream;

    const char *schemeUTF8;
    const char *hostUTF8;
    const char *pathUTF8;
    const char *queryUTF8;
    const char *methodUTF8;
    NSUInteger queryByteLength = 0u;
    const unsigned char *bodyBytes = NULL;
    size_t bodyLength = 0u;

    HGInspectorBodyKind bodyKind;
    HGRequestInspectorInput inspection = {0};
    HGRequestAdapterInput adapter = {0};

    if (url != nil) {
        components = [NSURLComponents componentsWithURL:url
                                resolvingAgainstBaseURL:NO];
    }

    if (components != nil) {
        scheme = components.scheme;
        host = components.host;
        encodedPath = components.percentEncodedPath;
        encodedQuery = components.percentEncodedQuery;
    }

    schemeUTF8 = HGUTF8String(scheme);
    hostUTF8 = HGUTF8String(host);
    pathUTF8 = HGUTF8String(encodedPath);
    queryUTF8 = HGUTF8String(encodedQuery);
    methodUTF8 = HGUTF8String(method);

    if (encodedQuery != nil) {
        queryByteLength = [encodedQuery lengthOfBytesUsingEncoding:NSUTF8StringEncoding];
    }

    /*
     * allHTTPHeaderFields is used only to enumerate names. Content-Type and
     * Content-Encoding are read transiently to choose a body-kind enum; their
     * values, including multipart boundaries, never enter the C input/result.
     */
    for (headerIndex = 0u;
         headerIndex < headerCount && headerIndex < HG_INSPECTOR_MAX_HEADERS;
         headerIndex++) {
        id candidate = headerNames[headerIndex];
        if ([candidate isKindOfClass:[NSString class]]) {
            headerPointers[headerIndex] = HGUTF8String((NSString *)candidate);
        } else {
            headerPointers[headerIndex] = NULL;
        }
    }

    bodyKind = HGBodyKindForRequest(request,
                                    hasBody,
                                    hasBodyStream);

    if (hasBody && bodyData.length > 0u) {
        bodyBytes = (const unsigned char *)bodyData.bytes;
        bodyLength = (size_t)bodyData.length;
    }

    inspection.header_names = headerPointers;
    inspection.header_count = (size_t)headerCount;
    inspection.query = queryUTF8;
    inspection.query_length = (size_t)queryByteLength;
    inspection.body = bodyBytes;
    inspection.body_length = bodyLength;
    inspection.body_kind = bodyKind;
    inspection.body_capture_complete = hasBodyStream ? 0 : 1;
    inspection.body_streamed = hasBodyStream ? 1 : 0;

    adapter.url_components_valid = components != nil ? 1 : 0;
    adapter.path_is_percent_encoded =
        (encodedPath != nil && pathUTF8 != NULL) ? 1 : 0;
    adapter.query_is_percent_encoded =
        (components != nil && (encodedQuery == nil || queryUTF8 != NULL)) ? 1 : 0;
    adapter.url_has_userinfo =
        (components.user != nil || components.password != nil) ? 1 : 0;

    adapter.effective_port = components != nil ? HGEffectivePort(components) : 0u;
    adapter.scheme = schemeUTF8;
    adapter.host = hostUTF8;
    adapter.method = methodUTF8;
    adapter.path = pathUTF8;
    adapter.inspection = &inspection;
    adapter.panic_mode = panic_mode;
    adapter.quarantined_host = quarantined_host;

    return HGRequestAdapterEvaluate(&adapter, rules, rule_count);
}
