#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <stdatomic.h>
#import <Network/Network.h>
#import <CFNetwork/CFNetwork.h>

typedef NS_ENUM(NSInteger, HGDecision) {
    HGDecisionAllow = 0,
    HGDecisionWarn = 1,
    HGDecisionBlock = 2
};

static atomic_bool HG_StrictMode = true; // strict-on by default
static atomic_bool HG_PanicMode = false;
static atomic_int HG_Blocked = 0;
static atomic_int HG_Warned = 0;
static atomic_int HG_Observed = 0;
static atomic_int HG_NWObserved = 0;
static atomic_int HG_CFObserved = 0;

static NSHashTable<NSURLSessionTask *> *HG_ExternalTasks;
static dispatch_once_t HG_TaskOnce;
static NSMutableSet<NSString *> *HG_QuarantinedHosts;
static dispatch_once_t HG_QuarantineOnce;

static UIWindow *HG_Window;
static UIView *HG_Panel, *HG_Header, *HG_Body;
static UILabel *HG_Status, *HG_Stats, *HG_LastEvent, *HG_ModeLabel;
static UIButton *HG_Min, *HG_Close, *HG_Restore, *HG_StrictButton, *HG_PanicButton, *HG_ResetButton;
static BOOL HG_Minimized = NO;

static void HG_InitState(void) {
    dispatch_once(&HG_TaskOnce, ^{
        HG_ExternalTasks = [NSHashTable weakObjectsHashTable];
    });
    dispatch_once(&HG_QuarantineOnce, ^{
        HG_QuarantinedHosts = [NSMutableSet set];
    });
}

static BOOL HG_IsFirstPartyRobloxHost(NSString *host) {
    if (!host.length) return NO;
    NSString *h = host.lowercaseString;
    while ([h hasSuffix:@"."]) h = [h substringToIndex:h.length - 1];

    // Conservative known Roblox-owned parent domains. This is intentionally
    // not advertised as a complete official endpoint inventory.
    static NSArray<NSString *> *roots;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        roots = @[@"roblox.com", @"rbxcdn.com", @"robloxusercontent.com", @"rbx.com"];
    });
    for (NSString *root in roots) {
        if ([h isEqualToString:root] ||
            [h hasSuffix:[@"." stringByAppendingString:root]]) return YES;
    }
    return NO;
}

static BOOL HG_IsWriteMethod(NSString *method) {
    NSString *m = (method ?: @"GET").uppercaseString;
    return [@[@"POST", @"PUT", @"PATCH", @"DELETE"] containsObject:m];
}

static BOOL HG_IsKnownWebhook(NSString *host, NSString *path) {
    NSString *h = host.lowercaseString ?: @"";
    NSString *p = path.lowercaseString ?: @"";

    if ([h isEqualToString:@"webhook.site"] ||
        [h isEqualToString:@"hooks.slack.com"]) return YES;
    if (([h isEqualToString:@"discord.com"] || [h isEqualToString:@"discordapp.com"]) &&
        [p containsString:@"/api/webhooks/"]) return YES;
    if ([h isEqualToString:@"api.telegram.org"] &&
        [p hasPrefix:@"/bot"] &&
        ([p containsString:@"/sendmessage"] ||
         [p containsString:@"/senddocument"] ||
         [p containsString:@"/sendphoto"])) return YES;
    return NO;
}

static BOOL HG_IsSensitiveHeaderName(NSString *name) {
    NSString *n = name.lowercaseString;
    static NSSet<NSString *> *keys;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        keys = [NSSet setWithArray:@[
            @"cookie", @"authorization", @"proxy-authorization",
            @"x-csrf-token", @"x-api-key", @"api-key",
            @"x-user-id", @"x-player-id", @"x-account-id",
            @"x-device-id", @"x-session-id", @"x-executor",
            @"x-profile-id", @"x-forwarded-for"
        ]];
    });
    return [keys containsObject:n];
}

static BOOL HG_IsSensitiveQueryName(NSString *name) {
    NSString *n = name.lowercaseString;
    static NSSet<NSString *> *keys;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        keys = [NSSet setWithArray:@[
            @"roblosecurity", @".roblosecurity", @"cookie", @"authorization",
            @"access_token", @"refresh_token", @"auth_token", @"session",
            @"sessionid", @"csrf", @"x-csrf-token", @"password",
            @"api_key", @"apikey", @"x-api-key", @"secret",
            @"userid", @"user_id", @"username", @"displayname", @"display_name",
            @"playername", @"player_name", @"deviceid", @"device_id",
            @"executor", @"jobid", @"job_id", @"placeid", @"place_id",
            @"ipaddress", @"ip_address", @"email", @"phone"
        ]];
    });
    return [keys containsObject:n];
}

static NSString *HG_BodyTextForInspection(NSData *body) {
    // Do not drain HTTPBodyStream or inspect arbitrary binary/large uploads.
    if (!body.length || body.length > 128 * 1024) return nil;
    NSString *raw = [[NSString alloc] initWithData:body encoding:NSUTF8StringEncoding];
    if (!raw.length) return nil;

    NSMutableArray<NSString *> *views = [NSMutableArray arrayWithObject:raw];
    NSString *percentDecoded = [raw stringByRemovingPercentEncoding];
    if (percentDecoded.length && ![percentDecoded isEqualToString:raw]) {
        [views addObject:percentDecoded];
    }

    // Decode bounded Base64-looking string values for marker inspection only.
    // This is static decoding, never execution.
    NSRegularExpression *base64 = [NSRegularExpression
        regularExpressionWithPattern:@"[A-Za-z0-9+/]{40,}={0,2}"
        options:0 error:nil];
    NSArray<NSTextCheckingResult *> *matches =
        [base64 matchesInString:raw options:0 range:NSMakeRange(0, raw.length)];
    NSUInteger inspected = 0;
    for (NSTextCheckingResult *match in matches) {
        if (inspected++ >= 24) break;
        NSString *candidate = [raw substringWithRange:match.range];
        if (candidate.length > 8192) continue;
        NSData *decoded = [[NSData alloc] initWithBase64EncodedString:candidate
                                                              options:NSDataBase64DecodingIgnoreUnknownCharacters];
        if (!decoded.length || decoded.length > 8192) continue;
        NSString *decodedText = [[NSString alloc] initWithData:decoded encoding:NSUTF8StringEncoding];
        if (decodedText.length) [views addObject:decodedText];
    }
    return [[views componentsJoinedByString:@"\n"] lowercaseString];
}

static BOOL HG_BodyHasCredentialMaterial(NSData *body) {
    NSString *v = HG_BodyTextForInspection(body);
    if (!v.length) return NO;
    NSArray<NSString *> *markers = @[
        @".roblosecurity", @"roblosecurity", @"x-csrf-token",
        @"proxy-authorization", @"authorization: bearer ",
        @"\"authorization\"", @"\"cookie\"", @"\"password\"",
        @"bearer ", @"access_token", @"refresh_token"
    ];
    for (NSString *marker in markers) {
        if ([v containsString:marker]) return YES;
    }
    return NO;
}

static BOOL HG_BodyHasPersonalIdentifiers(NSData *body) {
    NSString *s = HG_BodyTextForInspection(body);
    if (!s.length) return NO;

    // Match structured field names, not ordinary mentions in prose.
    NSRegularExpression *regex = [NSRegularExpression
        regularExpressionWithPattern:@"(?i)[\"']?(userid|user_id|username|displayname|display_name|playername|player_name|jobid|job_id|placeid|place_id|executor|deviceid|device_id|email|phone|ipaddress|ip_address)[\"']?\\s*[:=]"
        options:0 error:nil];
    return [regex firstMatchInString:s options:0 range:NSMakeRange(0, s.length)] != nil;
}

static BOOL HG_RequestHasSensitiveHeaders(NSURLRequest *request) {
    NSDictionary *headers = request.allHTTPHeaderFields ?: @{};
    for (NSString *key in headers) {
        if (HG_IsSensitiveHeaderName(key)) return YES;
    }
    return NO;
}

static BOOL HG_RequestHasSensitiveQuery(NSURL *url) {
    NSURLComponents *parts = [NSURLComponents componentsWithURL:url resolvingAgainstBaseURL:NO];
    for (NSURLQueryItem *item in parts.queryItems) {
        if (HG_IsSensitiveQueryName(item.name ?: @"")) return YES;
    }
    return NO;
}

static HGDecision HG_EvaluateRequest(NSURLRequest *request, NSString **reason) {
    NSURL *url = request.URL;
    NSString *scheme = url.scheme.lowercaseString ?: @"";
    if (!url.host.length ||
        (![scheme isEqualToString:@"http"] && ![scheme isEqualToString:@"https"])) {
        return HGDecisionAllow;
    }

    NSString *host = url.host.lowercaseString;
    NSString *path = url.path.lowercaseString ?: @"";
    NSString *method = (request.HTTPMethod ?: @"GET").uppercaseString;
    BOOL firstParty = HG_IsFirstPartyRobloxHost(host);

    // Roblox's own endpoints must remain usable for the game to authenticate
    // and operate. Third-party destinations are evaluated below.
    if (firstParty) return HGDecisionAllow;

    HG_InitState();
    @synchronized (HG_QuarantinedHosts) {
        if ([HG_QuarantinedHosts containsObject:host]) {
            if (reason) *reason = @"quarantined-host";
            return HGDecisionBlock;
        }
    }

    if (atomic_load(&HG_PanicMode)) {
        if (reason) *reason = @"emergency-external-lock";
        return HGDecisionBlock;
    }

    if (HG_IsKnownWebhook(host, path)) {
        if (reason) *reason = @"known-webhook-endpoint";
        return HGDecisionBlock;
    }

    if (HG_RequestHasSensitiveHeaders(request)) {
        if (reason) *reason = @"credential-header-to-third-party";
        return HGDecisionBlock;
    }

    if (HG_RequestHasSensitiveQuery(url)) {
        if (reason) *reason = @"credential-query-to-third-party";
        return HGDecisionBlock;
    }

    if (HG_BodyHasCredentialMaterial(request.HTTPBody)) {
        if (reason) *reason = @"credential-material-in-body";
        return HGDecisionBlock;
    }

    if (HG_IsWriteMethod(method) && HG_BodyHasPersonalIdentifiers(request.HTTPBody)) {
        if (reason) *reason = @"personal-identifiers-in-third-party-write";
        return HGDecisionBlock;
    }

    // Automatic strict isolation: deny every non-Roblox HTTP(S) destination,
    // including GET requests that may carry identifiers in query strings.
    // This can break legitimate third-party game and analytics services.
    if (atomic_load(&HG_StrictMode)) {
        if (reason) *reason = @"strict-mode-third-party-host";
        return HGDecisionBlock;
    }

    if (HG_IsWriteMethod(method)) {
        if (reason) *reason = @"unverified-third-party-write";
        return HGDecisionWarn;
    }

    return HGDecisionAllow;
}

static BOOL HG_ShouldQuarantineBlockedReason(NSString *reason) {
    // Persistent host quarantine is reserved for specific suspicious indicators.
    // Generic strict-mode and panic-mode blocks must not poison hosts after a mode change.
    static NSSet<NSString *> *reasons;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        reasons = [NSSet setWithArray:@[
            @"known-webhook-endpoint",
            @"credential-header-to-third-party",
            @"credential-query-to-third-party",
            @"credential-material-in-body",
            @"personal-identifiers-in-third-party-write"
        ]];
    });
    return [reasons containsObject:reason ?: @""];
}

static NSString *HG_SafeHost(NSURLRequest *request) {
    // A hostname only; never record path, query, userinfo, headers, or body.
    NSString *host = request.URL.host.lowercaseString ?: @"unknown";
    if (host.length > 120) host = [host substringToIndex:120];
    return host;
}

static void HG_SetLastEvent(NSString *host, NSString *reason, NSString *kind) {
    NSString *cleanHost = host.length ? host : @"unknown";
    NSString *cleanReason = reason.length ? reason : @"none";
    NSString *line = [NSString stringWithFormat:@"%@ · %@ · %@", kind, cleanHost, cleanReason];
    dispatch_async(dispatch_get_main_queue(), ^{
        HG_LastEvent.text = line;
    });
}

static void HG_UpdateUI(void) {
    dispatch_async(dispatch_get_main_queue(), ^{
        HG_Stats.text = [NSString stringWithFormat:@"ح:%d ت:%d URL:%d NW:%d CF:%d",
                         atomic_load(&HG_Blocked), atomic_load(&HG_Warned),
                         atomic_load(&HG_Observed), atomic_load(&HG_NWObserved),
                         atomic_load(&HG_CFObserved)];
        HG_ModeLabel.text = atomic_load(&HG_StrictMode) ? @"الوضع: صارم" : @"الوضع: متوازن";
        HG_PanicButton.backgroundColor = atomic_load(&HG_PanicMode)
            ? [UIColor colorWithRed:0.65 green:0.08 blue:0.08 alpha:1]
            : [UIColor colorWithWhite:1 alpha:0.14];
        [HG_PanicButton setTitle:(atomic_load(&HG_PanicMode) ? @"فك القفل" : @"قفل الطوارئ")
                        forState:UIControlStateNormal];
        [HG_StrictButton setTitle:(atomic_load(&HG_StrictMode) ? @"إيقاف الصارم" : @"تفعيل الصارم")
                         forState:UIControlStateNormal];
    });
}

static void HG_LogSanitized(NSString *kind, NSString *host, NSString *reason) {
    // Privacy-first: host and rule only. No full URL, query, header, token, or body.
    NSLog(@"[Himayati] %@ host=%@ rule=%@", kind, host ?: @"unknown", reason ?: @"none");
}

static void HG_RecordFrameworkObservation(NSString *kind, NSString *host, BOOL cfNetwork) {
    if (!host.length) return;
    NSString *cleanHost = host.lowercaseString;
    if (![cleanHost hasPrefix:@"<"] && HG_IsFirstPartyRobloxHost(cleanHost)) return;

    if (cfNetwork) atomic_fetch_add(&HG_CFObserved, 1);
    else atomic_fetch_add(&HG_NWObserved, 1);

    // Keep only a bounded hostname or a generic endpoint type.
    if (cleanHost.length > 120) cleanHost = [cleanHost substringToIndex:120];
    HG_SetLastEvent(cleanHost, @"endpoint-observed-no-payload", kind);
    HG_LogSanitized(kind, cleanHost, @"endpoint-observed-no-payload");
    HG_UpdateUI();
}

static NSString *HG_NWHostForEndpoint(nw_endpoint_t endpoint) {
    if (!endpoint) return @"<unknown-endpoint>";

    nw_endpoint_type_t type = nw_endpoint_get_type(endpoint);
    if (type == nw_endpoint_type_host) {
        const char *host = nw_endpoint_get_hostname(endpoint);
        return (host && host[0]) ? [NSString stringWithUTF8String:host] : @"<unknown-host>";
    }
    if (type == nw_endpoint_type_url) {
        const char *rawURL = nw_endpoint_get_url(endpoint);
        if (rawURL && rawURL[0]) {
            NSString *urlText = [NSString stringWithUTF8String:rawURL];
            NSURLComponents *parts = [NSURLComponents componentsWithString:urlText];
            if (parts.host.length) return parts.host;
        }
        return @"<url-endpoint-unresolved>";
    }
    if (type == nw_endpoint_type_address) return @"<ip-endpoint-unclassified>";
    if (type == nw_endpoint_type_bonjour_service) return @"<bonjour-endpoint-unclassified>";
    return @"<endpoint-unclassified>";
}

static void HG_RecordNWEndpoint(nw_endpoint_t endpoint) {
    HG_RecordFrameworkObservation(@"NW_CREATE", HG_NWHostForEndpoint(endpoint), NO);
}

static void HG_RecordCFNetworkURL(CFURLRef url, NSString *kind) {
    if (!url) return;
    CFStringRef schemeRef = CFURLCopyScheme(url);
    NSString *scheme = schemeRef ? CFBridgingRelease(schemeRef) : nil;
    if (!([scheme.lowercaseString isEqualToString:@"http"] ||
          [scheme.lowercaseString isEqualToString:@"https"])) return;

    CFStringRef hostRef = CFURLCopyHostName(url);
    NSString *host = hostRef ? CFBridgingRelease(hostRef) : nil;
    HG_RecordFrameworkObservation(kind, host, YES);
}

static void HG_RecordCFNetworkMessage(CFHTTPMessageRef request, NSString *kind) {
    if (!request || !CFHTTPMessageIsRequest(request)) return;
    CFURLRef url = CFHTTPMessageCopyRequestURL(request);
    if (url) {
        HG_RecordCFNetworkURL(url, kind);
        CFRelease(url);
    }
}

static void HG_TrackExternalTask(NSURLSessionTask *task) {
    NSURLRequest *r = task.currentRequest ?: task.originalRequest;
    if (!r.URL.host.length || HG_IsFirstPartyRobloxHost(r.URL.host)) return;
    HG_InitState();
    @synchronized (HG_ExternalTasks) {
        [HG_ExternalTasks addObject:task];
    }
    atomic_fetch_add(&HG_Observed, 1);
}

static void HG_CancelTrackedTasksForHost(NSString *hostOrNil) {
    HG_InitState();
    NSArray<NSURLSessionTask *> *tasks;
    @synchronized (HG_ExternalTasks) {
        tasks = HG_ExternalTasks.allObjects;
    }
    for (NSURLSessionTask *task in tasks) {
        NSURLRequest *r = task.currentRequest ?: task.originalRequest;
        NSString *host = r.URL.host.lowercaseString ?: @"";
        if (!hostOrNil || [host isEqualToString:hostOrNil]) [task cancel];
    }
}

static void HG_RecordBlocked(NSURLRequest *request, NSString *reason, BOOL quarantineHost) {
    NSString *host = HG_SafeHost(request);
    atomic_fetch_add(&HG_Blocked, 1);

    if (quarantineHost && host.length) {
        HG_InitState();
        @synchronized (HG_QuarantinedHosts) {
            [HG_QuarantinedHosts addObject:host];
        }
        HG_CancelTrackedTasksForHost(host);
    }

    HG_SetLastEvent(host, reason, @"BLOCK");
    HG_LogSanitized(@"BLOCK", host, reason);
    HG_UpdateUI();
}

static void HG_RecordWarning(NSURLRequest *request, NSString *reason) {
    atomic_fetch_add(&HG_Warned, 1);
    NSString *host = HG_SafeHost(request);
    HG_SetLastEvent(host, reason, @"WARN");
    HG_LogSanitized(@"WARN", host, reason);
    HG_UpdateUI();
}

@interface HGPanelActions : NSObject
- (void)minimize;
- (void)hide;
- (void)restore;
- (void)toggleStrict;
- (void)togglePanic;
- (void)resetCounters;
- (void)drag:(UIPanGestureRecognizer *)gesture;
@end

@implementation HGPanelActions
- (void)minimize {
    HG_Minimized = !HG_Minimized;
    HG_Body.hidden = HG_Minimized;
    HG_Panel.frame = CGRectMake(HG_Panel.frame.origin.x, HG_Panel.frame.origin.y,
                                252, HG_Minimized ? 38 : 174);
    [HG_Min setTitle:(HG_Minimized ? @"＋" : @"−") forState:UIControlStateNormal];
}
- (void)hide {
    // Hide the dashboard only. Logos hooks remain installed and active.
    HG_Header.hidden = YES;
    HG_Body.hidden = YES;
    HG_Restore.hidden = NO;
    HG_Panel.frame = CGRectMake(HG_Panel.frame.origin.x, HG_Panel.frame.origin.y, 44, 44);
    HG_SetLastEvent(@"local", @"dashboard-hidden-monitoring-active", @"MODE");
    HG_LogSanitized(@"MODE", @"local", @"Dashboard hidden; monitoring remains active");
}
- (void)restore {
    HG_Minimized = NO;
    HG_Restore.hidden = YES;
    HG_Header.hidden = NO;
    HG_Body.hidden = NO;
    HG_Panel.frame = CGRectMake(HG_Panel.frame.origin.x, HG_Panel.frame.origin.y, 252, 174);
    [HG_Min setTitle:@"−" forState:UIControlStateNormal];
    HG_UpdateUI();
}
- (void)toggleStrict {
    atomic_store(&HG_StrictMode, !atomic_load(&HG_StrictMode));
    HG_Status.text = atomic_load(&HG_StrictMode)
        ? @"الصارم: حظر خارجي عبر المسارات المدعومة فقط"
        : @"المتوازن: حظر المؤشرات المحددة وتحذير من الكتابة الخارجية";
    HG_UpdateUI();
}
- (void)togglePanic {
    BOOL next = !atomic_load(&HG_PanicMode);
    atomic_store(&HG_PanicMode, next);
    if (next) HG_CancelTrackedTasksForHost(nil);
    HG_Status.text = next ? @"قفل الطوارئ: HTTP عبر المسارات المدعومة فقط" : @"عاد الوضع السابق";
    HG_SetLastEvent(@"local", next ? @"manual-emergency-lock" : @"manual-unlock", @"MODE");
    HG_UpdateUI();
}
- (void)resetCounters {
    atomic_store(&HG_Blocked, 0);
    atomic_store(&HG_Warned, 0);
    atomic_store(&HG_Observed, 0);
    atomic_store(&HG_NWObserved, 0);
    atomic_store(&HG_CFObserved, 0);
    HG_InitState();
    @synchronized (HG_QuarantinedHosts) { [HG_QuarantinedHosts removeAllObjects]; }
    HG_LastEvent.text = @"لا توجد أحداث مسجلة";
    HG_Status.text = @"تم تصفير العدادات والحجر المؤقت";
    HG_UpdateUI();
}
- (void)drag:(UIPanGestureRecognizer *)gesture {
    CGPoint delta = [gesture translationInView:HG_Panel.superview];
    CGPoint center = HG_Panel.center;
    center.x += delta.x;
    center.y += delta.y;
    HG_Panel.center = center;
    [gesture setTranslation:CGPointZero inView:HG_Panel.superview];

    CGRect frame = HG_Panel.frame;
    CGRect bounds = HG_Panel.superview.bounds;
    frame.origin.x = MAX(3, MIN(frame.origin.x, bounds.size.width - frame.size.width - 3));
    frame.origin.y = MAX(3, MIN(frame.origin.y, bounds.size.height - frame.size.height - 3));
    HG_Panel.frame = frame;
}
@end

static HGPanelActions *HG_Actions(void) {
    static HGPanelActions *actions;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ actions = [HGPanelActions new]; });
    return actions;
}

static UIButton *HG_Button(NSString *title, CGRect frame, SEL action) {
    UIButton *button = [UIButton buttonWithType:UIButtonTypeSystem];
    button.frame = frame;
    [button setTitle:title forState:UIControlStateNormal];
    [button setTitleColor:UIColor.whiteColor forState:UIControlStateNormal];
    button.titleLabel.font = [UIFont boldSystemFontOfSize:11];
    button.backgroundColor = [UIColor colorWithWhite:1 alpha:0.14];
    button.layer.cornerRadius = 7;
    [button addTarget:HG_Actions() action:action forControlEvents:UIControlEventTouchUpInside];
    return button;
}

static UILabel *HG_Label(CGRect frame, CGFloat fontSize, UIColor *color) {
    UILabel *label = [[UILabel alloc] initWithFrame:frame];
    label.font = [UIFont systemFontOfSize:fontSize weight:UIFontWeightMedium];
    label.textColor = color;
    label.numberOfLines = 1;
    label.adjustsFontSizeToFitWidth = YES;
    label.minimumScaleFactor = 0.75;
    return label;
}

static void HG_ShowPanel(void) {
    UIApplication *app = UIApplication.sharedApplication;
    UIWindow *window = nil;

    if (@available(iOS 13.0, *)) {
        for (UIScene *scene in app.connectedScenes) {
            if (![scene isKindOfClass:UIWindowScene.class]) continue;
            UIWindowScene *windowScene = (UIWindowScene *)scene;
            if (windowScene.activationState != UISceneActivationStateForegroundActive &&
                windowScene.activationState != UISceneActivationStateForegroundInactive) continue;

            for (UIWindow *candidate in windowScene.windows) {
                if (candidate.isKeyWindow) { window = candidate; break; }
            }
            if (!window) {
                for (UIWindow *candidate in windowScene.windows) {
                    if (!candidate.hidden && candidate.alpha > 0.01) { window = candidate; break; }
                }
            }
            if (window) break;
        }
    }

#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
    if (!window) window = app.keyWindow;
    if (!window) {
        for (UIWindow *candidate in app.windows) {
            if (!candidate.hidden && candidate.alpha > 0.01) { window = candidate; break; }
        }
    }
#pragma clang diagnostic pop

    if (!window) return;
    if (HG_Panel && HG_Window == window) {
        if (HG_Panel.superview != window) [window addSubview:HG_Panel];
        [window bringSubviewToFront:HG_Panel];
        return;
    }

    [HG_Panel removeFromSuperview];
    HG_Window = window;

    HG_Panel = [[UIView alloc] initWithFrame:CGRectMake(12, window.safeAreaInsets.top + 10, 252, 174)];
    HG_Panel.backgroundColor = [UIColor colorWithRed:0.035 green:0.05 blue:0.07 alpha:0.97];
    HG_Panel.layer.cornerRadius = 12;
    HG_Panel.layer.borderWidth = 1;
    HG_Panel.layer.borderColor = [UIColor colorWithWhite:1 alpha:0.20].CGColor;
    HG_Panel.clipsToBounds = YES;

    HG_Header = [[UIView alloc] initWithFrame:CGRectMake(0, 0, 252, 38)];
    HG_Header.backgroundColor = [UIColor colorWithWhite:1 alpha:0.08];
    [HG_Panel addSubview:HG_Header];

    UILabel *title = HG_Label(CGRectMake(10, 0, 165, 38), 13, UIColor.whiteColor);
    title.text = @"🛡 حمايتي V6";
    title.font = [UIFont boldSystemFontOfSize:13];
    [HG_Header addSubview:title];

    HG_Min = HG_Button(@"−", CGRectMake(205, 6, 20, 26), @selector(minimize));
    HG_Close = HG_Button(@"×", CGRectMake(228, 6, 20, 26), @selector(hide));
    HG_Min.titleLabel.font = [UIFont boldSystemFontOfSize:18];
    HG_Close.titleLabel.font = [UIFont boldSystemFontOfSize:18];
    [HG_Header addSubview:HG_Min];
    [HG_Header addSubview:HG_Close];

    UIPanGestureRecognizer *pan = [[UIPanGestureRecognizer alloc] initWithTarget:HG_Actions()
                                                                           action:@selector(drag:)];
    pan.cancelsTouchesInView = NO;
    [HG_Header addGestureRecognizer:pan];

    HG_Body = [[UIView alloc] initWithFrame:CGRectMake(0, 38, 252, 136)];
    [HG_Panel addSubview:HG_Body];

    HG_Status = HG_Label(CGRectMake(10, 4, 232, 19), 11, UIColor.whiteColor);
    HG_Status.text = @"المراقبة نشطة · تغطية HTTP جزئية";
    [HG_Body addSubview:HG_Status];

    HG_Stats = HG_Label(CGRectMake(10, 25, 232, 19), 10,
                        [UIColor colorWithWhite:0.88 alpha:1]);
    HG_Stats.text = @"ح:0 ت:0 URL:0 NW:0 CF:0";
    [HG_Body addSubview:HG_Stats];

    HG_LastEvent = HG_Label(CGRectMake(10, 46, 232, 26), 9,
                            [UIColor colorWithWhite:0.70 alpha:1]);
    HG_LastEvent.text = @"لا توجد أحداث مسجلة";
    [HG_Body addSubview:HG_LastEvent];

    HG_ModeLabel = HG_Label(CGRectMake(10, 72, 232, 16), 9,
                             [UIColor colorWithWhite:0.72 alpha:1]);
    HG_ModeLabel.text = @"الوضع: صارم · تغطية جزئية";
    [HG_Body addSubview:HG_ModeLabel];

    HG_StrictButton = HG_Button(@"إيقاف الصارم", CGRectMake(10, 92, 110, 28), @selector(toggleStrict));
    HG_PanicButton = HG_Button(@"قفل الطوارئ", CGRectMake(128, 92, 114, 28), @selector(togglePanic));
    HG_ResetButton = HG_Button(@"تصفير العدادات والحجر", CGRectMake(10, 116, 232, 18), @selector(resetCounters));
    [HG_Body addSubview:HG_StrictButton];
    [HG_Body addSubview:HG_PanicButton];
    [HG_Body addSubview:HG_ResetButton];

    HG_Restore = HG_Button(@"🛡", CGRectMake(0, 0, 44, 44), @selector(restore));
    HG_Restore.hidden = YES;
    HG_Restore.titleLabel.font = [UIFont boldSystemFontOfSize:20];
    [HG_Panel addSubview:HG_Restore];

    [window addSubview:HG_Panel];
    HG_UpdateUI();
}

static void HG_TryShowPanel(NSUInteger remaining) {
    dispatch_async(dispatch_get_main_queue(), ^{
        HG_ShowPanel();
        if (!HG_Panel && remaining > 0) {
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.5 * NSEC_PER_SEC)),
                           dispatch_get_main_queue(), ^{
                HG_TryShowPanel(remaining - 1);
            });
        }
    });
}

%group HimayatiHooks

%hook NSURLSessionTask
- (void)resume {
    NSURLRequest *request = self.currentRequest ?: self.originalRequest;
    if (request) {
        NSString *reason = nil;
        HGDecision decision = HG_EvaluateRequest(request, &reason);

        if (decision == HGDecisionBlock) {
            [self cancel];
            BOOL quarantine = HG_ShouldQuarantineBlockedReason(reason);
            HG_RecordBlocked(request, reason, quarantine);
            return;
        }

        if (decision == HGDecisionWarn) HG_RecordWarning(request, reason);
        HG_TrackExternalTask(self);
    }
    %orig;
}
%end

%hook NSURLConnection
+ (NSData *)sendSynchronousRequest:(NSURLRequest *)request
                 returningResponse:(NSURLResponse **)response
                             error:(NSError **)error {
    NSString *reason = nil;
    HGDecision decision = HG_EvaluateRequest(request, &reason);
    if (decision == HGDecisionBlock) {
        BOOL quarantine = HG_ShouldQuarantineBlockedReason(reason);
        HG_RecordBlocked(request, reason, quarantine);
        if (error) *error = [NSError errorWithDomain:@"Himayati" code:-999 userInfo:nil];
        return nil;
    }
    if (decision == HGDecisionWarn) HG_RecordWarning(request, reason);
    return %orig;
}

+ (void)sendAsynchronousRequest:(NSURLRequest *)request
                          queue:(NSOperationQueue *)queue
              completionHandler:(void (^)(NSURLResponse *, NSData *, NSError *))handler {
    NSString *reason = nil;
    HGDecision decision = HG_EvaluateRequest(request, &reason);
    if (decision == HGDecisionBlock) {
        BOOL quarantine = HG_ShouldQuarantineBlockedReason(reason);
        HG_RecordBlocked(request, reason, quarantine);
        if (handler) {
            NSError *error = [NSError errorWithDomain:@"Himayati" code:-999 userInfo:nil];
            [(queue ?: [NSOperationQueue mainQueue]) addOperationWithBlock:^{
                handler(nil, nil, error);
            }];
        }
        return;
    }
    if (decision == HGDecisionWarn) HG_RecordWarning(request, reason);
    %orig;
}
%end

%hookf(nw_connection_t, nw_connection_create,
       nw_endpoint_t endpoint, nw_parameters_t parameters) {
    // Creation-time observation only. Do not cancel or alter the connection.
    HG_RecordNWEndpoint(endpoint);
    return %orig;
}

%hookf(CFHTTPMessageRef, CFHTTPMessageCreateRequest,
       CFAllocatorRef alloc, CFStringRef requestMethod,
       CFURLRef url, CFStringRef httpVersion) {
    // Record only the host. The request method, headers, query, and body are not retained.
    HG_RecordCFNetworkURL(url, @"CFHTTPMessageCreateRequest");
    return %orig;
}

%hookf(CFReadStreamRef, CFReadStreamCreateForHTTPRequest,
       CFAllocatorRef alloc, CFHTTPMessageRef request) {
    HG_RecordCFNetworkMessage(request, @"CFReadStreamCreateForHTTPRequest");
    return %orig;
}

%hookf(CFReadStreamRef, CFReadStreamCreateForStreamedHTTPRequest,
       CFAllocatorRef alloc, CFHTTPMessageRef requestHeaders, CFReadStreamRef body) {
    HG_RecordCFNetworkMessage(requestHeaders, @"CFReadStreamCreateForStreamedHTTPRequest");
    return %orig;
}

%end

%ctor {
    @autoreleasepool {
        HG_InitState();
        %init(HimayatiHooks);

        dispatch_async(dispatch_get_main_queue(), ^{
            NSNotificationCenter *center = [NSNotificationCenter defaultCenter];
            [center addObserverForName:UIApplicationDidBecomeActiveNotification
                                object:nil queue:[NSOperationQueue mainQueue]
                           usingBlock:^(__unused NSNotification *note) {
                HG_TryShowPanel(20);
            }];
            [center addObserverForName:UIWindowDidBecomeKeyNotification
                                object:nil queue:[NSOperationQueue mainQueue]
                           usingBlock:^(__unused NSNotification *note) {
                HG_TryShowPanel(8);
            }];
            [center addObserverForName:UIWindowDidBecomeVisibleNotification
                                object:nil queue:[NSOperationQueue mainQueue]
                           usingBlock:^(__unused NSNotification *note) {
                HG_TryShowPanel(8);
            }];
            HG_TryShowPanel(40);
        });

        HG_LogSanitized(@"START", @"local", @"Himayati V6 initialized");
    }
}
