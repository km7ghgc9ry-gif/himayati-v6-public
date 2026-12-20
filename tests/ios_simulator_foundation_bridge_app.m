#import <UIKit/UIKit.h>
#import <dispatch/dispatch.h>

#include <stdlib.h>

int HGRunFoundationBridgeTests(unsigned int *tests_run,
                               unsigned int *failures);

@interface HGFoundationBridgeTestAppDelegate : UIResponder <UIApplicationDelegate>
@end

@implementation HGFoundationBridgeTestAppDelegate

- (BOOL)application:(UIApplication *)application
    didFinishLaunchingWithOptions:(NSDictionary *)launchOptions {
    (void)application;
    (void)launchOptions;

    unsigned int testsRun = 0u;
    unsigned int failures = 0u;
    int exitCode = HGRunFoundationBridgeTests(&testsRun, &failures);

    NSArray<NSString *> *directories =
        NSSearchPathForDirectoriesInDomains(NSDocumentDirectory,
                                             NSUserDomainMask,
                                             YES);
    NSString *documents = directories.firstObject;
    if (documents == nil) {
        exit(2);
    }

    NSString *result = [NSString stringWithFormat:
        @"status=%@\\ntests=%u\\nfailures=%u\\n",
        exitCode == 0 ? @"PASS" : @"FAIL",
        testsRun,
        failures];
    NSString *resultPath =
        [documents stringByAppendingPathComponent:@"bridge-result.txt"];

    NSError *writeError = nil;
    if (![result writeToFile:resultPath
                  atomically:YES
                    encoding:NSUTF8StringEncoding
                       error:&writeError]) {
        exit(2);
    }

    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 300 * NSEC_PER_MSEC),
                   dispatch_get_main_queue(), ^{
        exit(exitCode);
    });
    return YES;
}

@end

int main(int argc, char *argv[]) {
    @autoreleasepool {
        return UIApplicationMain(argc,
                                 argv,
                                 nil,
                                 NSStringFromClass(
                                     [HGFoundationBridgeTestAppDelegate class]));
    }
}
