#import <UIKit/UIKit.h>

#include <stdlib.h>

int HGRunFoundationBridgeTests(unsigned int *tests_run,
                               unsigned int *failures);

@interface HGFoundationDeviceTestAppDelegate : UIResponder <UIApplicationDelegate>
@property(nonatomic, strong) UIWindow *window;
@property(nonatomic, copy) NSString *reportText;
@end

@implementation HGFoundationDeviceTestAppDelegate

- (void)copyReport {
    UIPasteboard.generalPasteboard.string = self.reportText ?: @"";
}

- (BOOL)application:(UIApplication *)application
    didFinishLaunchingWithOptions:(NSDictionary *)launchOptions {
    (void)application;
    (void)launchOptions;

    unsigned int testsRun = 0u;
    unsigned int failures = 0u;
    int exitCode = HGRunFoundationBridgeTests(&testsRun, &failures);

    NSString *status = exitCode == 0 ? @"PASS" : @"FAIL";
    NSString *systemVersion = UIDevice.currentDevice.systemVersion ?: @"unknown";
    self.reportText = [NSString stringWithFormat:
        @"Himayati Foundation Bridge\n"
         "Device: iPhone\n"
         "iOS: %@\n"
         "Result: %@\n"
         "Assertions: %u\n"
         "Failures: %u\n"
         "Scope: Foundation helper only; no Roblox hooks or network traffic.\n",
        systemVersion, status, testsRun, failures];

    UIViewController *controller = [[UIViewController alloc] init];
    controller.view.backgroundColor = UIColor.systemBackgroundColor;

    UILabel *label = [[UILabel alloc] init];
    label.translatesAutoresizingMaskIntoConstraints = NO;
    label.numberOfLines = 0;
    label.textAlignment = NSTextAlignmentCenter;
    label.font = [UIFont monospacedSystemFontOfSize:16.0
                                           weight:UIFontWeightMedium];
    label.textColor = exitCode == 0 ? UIColor.systemGreenColor
                                    : UIColor.systemRedColor;
    label.text = self.reportText;
    [controller.view addSubview:label];

    UIButton *copyButton = [UIButton buttonWithType:UIButtonTypeSystem];
    copyButton.translatesAutoresizingMaskIntoConstraints = NO;
    [copyButton setTitle:@"Copy test report" forState:UIControlStateNormal];
    [copyButton addTarget:self
                   action:@selector(copyReport)
         forControlEvents:UIControlEventTouchUpInside];
    [controller.view addSubview:copyButton];

    [NSLayoutConstraint activateConstraints:@[
        [label.leadingAnchor constraintEqualToAnchor:
            controller.view.safeAreaLayoutGuide.leadingAnchor constant:20.0],
        [label.trailingAnchor constraintEqualToAnchor:
            controller.view.safeAreaLayoutGuide.trailingAnchor constant:-20.0],
        [label.centerYAnchor constraintEqualToAnchor:controller.view.centerYAnchor
                                          constant:-24.0],
        [copyButton.topAnchor constraintEqualToAnchor:label.bottomAnchor
                                             constant:28.0],
        [copyButton.centerXAnchor constraintEqualToAnchor:controller.view.centerXAnchor]
    ]];

    self.window = [[UIWindow alloc] initWithFrame:UIScreen.mainScreen.bounds];
    self.window.rootViewController = controller;
    [self.window makeKeyAndVisible];
    return YES;
}

@end

int main(int argc, char *argv[]) {
    @autoreleasepool {
        return UIApplicationMain(argc,
                                 argv,
                                 nil,
                                 NSStringFromClass(
                                     [HGFoundationDeviceTestAppDelegate class]));
    }
}
