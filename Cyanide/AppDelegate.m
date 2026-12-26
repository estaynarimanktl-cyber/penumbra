//
//  AppDelegate.m
//  Cyanide
//
//  Created by seo on 3/24/26.
//

#import "AppDelegate.h"
#import "SceneDelegate.h"
#import "SettingsViewController.h"
#import "TaskRop/Exception.h"   // round 21: excport lifecycle gate
#import "DSKeepAlive.h"
#import "tweaks/darksword_layout.h"
#import "LogTextView.h"
#import "kexploit/terminus_bridge.h"
#import <ImageIO/ImageIO.h>
#import <signal.h>
#import <sys/stat.h>
#import <sys/utsname.h>
#import <fcntl.h>
#import <time.h>
#import <unistd.h>

// Round 31: see AppDelegate.h. One self-contained line per call, appended
// with O_APPEND so it interleaves safely with LogTextView's FILE* writer.
// Deliberately shares NOTHING with the log machinery (no log_mutex, no
// live_log_file, no rotation): it must work from main() and from a process
// whose logging state is wedged.
void cyanide_launch_trace(const char *point)
{
    @autoreleasepool {
        NSURL *docs = [[[NSFileManager defaultManager]
                        URLsForDirectory:NSDocumentDirectory
                               inDomains:NSUserDomainMask] firstObject];
        if (!docs) return;
        const char *path = [docs URLByAppendingPathComponent:@"live.log"]
            .path.fileSystemRepresentation;
        if (!path) return;
        int bg = -1, term = -1;
        excport_gate_snapshot(&bg, &term);
        time_t t = time(NULL); struct tm tm; localtime_r(&t, &tm);
        char line[512];
        int n = snprintf(line, sizeof(line),
            "[LAUNCH] %02d:%02d:%02d trace: %s pid=%d gate(bg=%d,term=%d) (round54)\n",
            tm.tm_hour, tm.tm_min, tm.tm_sec,
            point ?: "?", (int)getpid(), bg, term);
        if (n <= 0) return;
        if (n > (int)sizeof(line)) n = (int)sizeof(line);
        int fd = open(path, O_WRONLY | O_APPEND | O_CREAT, 0644);
        if (fd < 0) return;
        (void)write(fd, line, (size_t)n);
        fsync(fd);
        close(fd);
    }
}


#pragma mark - Smoke test window (Terminus + RemoteCall)

static UIWindow *gSmokeWindow;
static UITextView *gSmokeLog;
static BOOL gSmokeRunning;

@interface CYSmokeActions : NSObject
@end

static void CYSmokeAppend(NSString *line) {
    dispatch_async(dispatch_get_main_queue(), ^{
        if (!gSmokeLog) return;
        gSmokeLog.text = [gSmokeLog.text stringByAppendingFormat:@"%@\n", line];
        [gSmokeLog scrollRangeToVisible:NSMakeRange(gSmokeLog.text.length, 0)];
    });
}

static void CYSmokeRun(void);

@implementation CYSmokeActions
- (void)testTapped { CYSmokeRun(); }
- (void)copyTapped {
    [UIPasteboard generalPasteboard].string = gSmokeLog.text ?: @"";
}
- (void)hideTapped { gSmokeWindow.hidden = YES; }
@end

static void CYSmokeRun(void) {
    if (gSmokeRunning) return;
    gSmokeRunning = YES;
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        terminus_smoke_test(^(NSString *line) { CYSmokeAppend(line); });
        dispatch_async(dispatch_get_main_queue(), ^{ gSmokeRunning = NO; });
    });
}

static void CYSmokeInstall(void) {
    if (gSmokeWindow) return;
    UIWindowScene *scene = nil;
    for (UIScene *s in UIApplication.sharedApplication.connectedScenes) {
        if ([s isKindOfClass:UIWindowScene.class]) { scene = (UIWindowScene *)s; break; }
    }
    if (!scene) return;
    CGFloat W = UIScreen.mainScreen.bounds.size.width;
    CGFloat H = UIScreen.mainScreen.bounds.size.height;
    CGFloat winH = H * 0.42;
    UIWindow *w = [[UIWindow alloc] initWithWindowScene:scene];
    w.frame = CGRectMake(0, H - winH, W, winH);
    w.windowLevel = UIWindowLevelAlert + 100;
    UIViewController *vc = [UIViewController new];
    vc.view.backgroundColor = UIColor.secondarySystemBackgroundColor;
    UITextView *tv = [[UITextView alloc] initWithFrame:CGRectMake(0, 0, W, winH - 52)];
    tv.font = [UIFont monospacedSystemFontOfSize:11 weight:UIFontWeightRegular];
    tv.editable = NO;
    tv.text = @"Penumbra smoke test\n";
    [vc.view addSubview:tv];
    CYSmokeActions *acts = [CYSmokeActions new];
    NSArray<NSString *> *titles = @[@"Test Terminus + RemoteCall", @"Copy log", @"Hide"];
    SEL sels[3] = {@selector(testTapped), @selector(copyTapped), @selector(hideTapped)};
    CGFloat bw = W / 3.0;
    for (NSUInteger i = 0; i < titles.count; ++i) {
        UIButton *b = [UIButton buttonWithType:UIButtonTypeSystem];
        b.frame = CGRectMake(bw * (CGFloat)i, winH - 48, bw, 44);
        b.autoresizingMask = UIViewAutoresizingFlexibleTopMargin | UIViewAutoresizingFlexibleLeftMargin | UIViewAutoresizingFlexibleRightMargin;
        [b setTitle:titles[i] forState:UIControlStateNormal];
        b.titleLabel.font = [UIFont systemFontOfSize:13 weight:UIFontWeightSemibold];
        [b addTarget:acts action:sels[i] forControlEvents:UIControlEventTouchUpInside];
        [vc.view addSubview:b];
    }
    tv.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
    w.rootViewController = vc;
    w.hidden = NO;
    gSmokeWindow = w;
    gSmokeLog = tv;
    (void)acts;
    NSArray<NSString *> *args = NSProcessInfo.processInfo.arguments;
    if ([args containsObject:@"-primtest"] || [args containsObject:@"-autorun"]) {
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 1 * NSEC_PER_SEC),
                       dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
            CYSmokeRun();
        });
    }
}


#pragma mark - Floating dancing GIF overlay (gravity physics)

static UIWindow *gGifWindow;
static UIDynamicAnimator *gGifAnimator;

static void CYFloatingGifInstall(void) {
    if (gGifWindow) return;
    NSString *path = [[NSBundle mainBundle] pathForResource:@"dance" ofType:@"gif"];
    if (!path.length) return;
    NSData *data = [NSData dataWithContentsOfFile:path];
    if (!data.length) return;
    CGImageSourceRef src = CGImageSourceCreateWithData((__bridge CFDataRef)data, NULL);
    if (!src) return;
    size_t count = CGImageSourceGetCount(src);
    NSMutableArray<UIImage *> *frames = [NSMutableArray array];
    for (size_t i = 0; i < count; ++i) {
        CGImageRef cg = CGImageSourceCreateImageAtIndex(src, i, NULL);
        if (cg) { [frames addObject:[UIImage imageWithCGImage:cg]]; CGImageRelease(cg); }
    }
    CFRelease(src);
    if (!frames.count) return;
    UIWindowScene *scene = nil;
    for (UIScene *sc in UIApplication.sharedApplication.connectedScenes) {
        if ([sc isKindOfClass:UIWindowScene.class]) { scene = (UIWindowScene *)sc; break; }
    }
    if (!scene) return;
    UIWindow *w = [[UIWindow alloc] initWithWindowScene:scene];
    w.frame = UIScreen.mainScreen.bounds;
    w.windowLevel = UIWindowLevelAlert + 90;
    w.backgroundColor = UIColor.clearColor;
    w.userInteractionEnabled = NO;
    UIImageView *iv = [[UIImageView alloc] initWithFrame:CGRectMake(30, 90, 150, 172)];
    iv.contentMode = UIViewContentModeScaleAspectFit;
    iv.animationImages = frames;
    iv.animationDuration = (NSTimeInterval)frames.count * 0.07;
    iv.animationRepeatCount = 0;
    [iv startAnimating];
    [w addSubview:iv];
    w.hidden = NO;
    UIDynamicAnimator *anim = [[UIDynamicAnimator alloc] initWithReferenceView:w];
    UIGravityBehavior *gravity = [[UIGravityBehavior alloc] initWithItems:@[iv]];
    UICollisionBehavior *collision = [[UICollisionBehavior alloc] initWithItems:@[iv]];
    collision.translatesReferenceBoundsIntoBoundary = YES;
    UIDynamicItemBehavior *physics = [[UIDynamicItemBehavior alloc] initWithItems:@[iv]];
    physics.elasticity = 0.85;
    physics.friction = 0.02;
    physics.resistance = 0.02;
    UIPushBehavior *push = [[UIPushBehavior alloc] initWithItems:@[iv]
        mode:UIPushBehaviorModeInstantaneous];
    push.pushDirection = CGVectorMake(1.6, -4.0);
    [anim addBehavior:gravity];
    [anim addBehavior:collision];
    [anim addBehavior:physics];
    [anim addBehavior:push];
    gGifWindow = w;
    gGifAnimator = anim;
}

@interface AppDelegate ()

@end

static dispatch_source_t g_sigterm_source;

@implementation AppDelegate


- (BOOL)application:(UIApplication *)application didFinishLaunchingWithOptions:(NSDictionary *)launchOptions {
    cyanide_launch_trace("didFinishLaunching: entry");
    [self logBootIdentity];
    settings_register_defaults();
    darksword_layout_prepare_device_info();   // UIKit, so here on main
    log_set_verbose(YES);
    ds_keepalive_apply_enabled([[NSUserDefaults standardUserDefaults] boolForKey:kSettingsKeepAlive]);
    [self installTerminationHandlers];
    [self installBarAppearances];
    cyanide_launch_trace("didFinishLaunching: exit");
    CYSmokeInstall();
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 1.5 * NSEC_PER_SEC),
                   dispatch_get_main_queue(), ^{ CYFloatingGifInstall(); });
    return YES;
}

- (void)logBootIdentity {
    NSBundle *b = [NSBundle mainBundle];
    NSDictionary *info = b.infoDictionary;
    NSString *shortVer = info[@"CFBundleShortVersionString"] ?: @"?";
    NSString *build    = info[@"CFBundleVersion"] ?: @"?";

    struct utsname u = {0};
    const char *machine = "device";
    if (uname(&u) == 0 && u.machine[0])
        machine = u.machine;
    NSString *ios = UIDevice.currentDevice.systemVersion ?: @"?";

    fprintf(stdout,
        "\n"
        "     ╭───────────╮\n"
        "     │ ▄▄▄▄▄▄▄▄▄ │\n"
        "     ├───────────┤\n"
        "     │ ░░░░░░░░░ │   C Y A N I D E\n"
        "     │ ░░░ C ░░░ │   %s (%s)\n"
        "     │ ░░░░░░░░░ │   %s • iOS %s\n"
        "     │ ░░░░░░░░░ │\n"
        "     ╰───────────╯\n"
        "\n",
        shortVer.UTF8String, build.UTF8String,
        machine, ios.UTF8String);

    // Build stamp: every live log must self-identify the exact binary that
    // wrote it (a stale install once produced a "new build" panic report from
    // the previous binary). log_user bypasses the verbose gate — verbose is
    // only enabled after this — and mirrors straight into live.log.
    log_user("[BUILD] Penumbra %s (%s) built %s (round54)\n",
             shortVer.UTF8String, build.UTF8String, cyanide_build_stamp());
}

- (void)installTerminationHandlers {
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        [[NSNotificationCenter defaultCenter] addObserver:self
                                                 selector:@selector(applicationWillTerminateNotification:)
                                                     name:UIApplicationWillTerminateNotification
                                                   object:nil];

        signal(SIGTERM, SIG_IGN);
        g_sigterm_source = dispatch_source_create(DISPATCH_SOURCE_TYPE_SIGNAL,
                                                  SIGTERM,
                                                  0,
                                                  dispatch_get_main_queue());
        dispatch_source_set_event_handler(g_sigterm_source, ^{
            log_user("[CLEANUP] SIGTERM received; starting best-effort termination cleanup.\n");
            dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
                settings_best_effort_termination_cleanup("SIGTERM");
                _Exit(0);
            });
        });
        dispatch_resume(g_sigterm_source);
    });
}

- (void)applicationWillTerminateNotification:(NSNotification *)note {
    settings_best_effort_termination_cleanup("UIApplicationWillTerminateNotification");
}

- (void)installBarAppearances {
    // Use the system's default glass material for ALL appearance states so the
    // bar never crossfades between transparent and blurred when content
    // scrolls past the edge. This is what UIKit's own apps do post-iOS 15.
    UINavigationBarAppearance *nav = [[UINavigationBarAppearance alloc] init];
    [nav configureWithDefaultBackground];
    UINavigationBar.appearance.standardAppearance = nav;
    UINavigationBar.appearance.scrollEdgeAppearance = nav;
    UINavigationBar.appearance.compactAppearance = nav;
    UINavigationBar.appearance.compactScrollEdgeAppearance = nav;

    UITabBarAppearance *tab = [[UITabBarAppearance alloc] init];
    [tab configureWithDefaultBackground];
    UITabBar.appearance.standardAppearance = tab;
    UITabBar.appearance.scrollEdgeAppearance = tab;
}


#pragma mark - UISceneSession lifecycle


- (UISceneConfiguration *)application:(UIApplication *)application configurationForConnectingSceneSession:(UISceneSession *)connectingSceneSession options:(UISceneConnectionOptions *)options {
    // Called when a new scene session is being created.
    // Use this method to select a configuration to create the new scene with.
    return [[UISceneConfiguration alloc] initWithName:@"Default Configuration" sessionRole:connectingSceneSession.role];
}


- (void)application:(UIApplication *)application didDiscardSceneSessions:(NSSet<UISceneSession *> *)sceneSessions {
    // Called when the user discards a scene session.
    // If any sessions were discarded while the application was not running, this will be called shortly after application:didFinishLaunchingWithOptions.
    // Use this method to release any resources that were specific to the discarded scenes, as they will not return.
    for (UISceneSession *session in sceneSessions)
        scene_forget_switcher_card(session.persistentIdentifier ?: @"", "scene session discarded");
}

- (void)applicationWillTerminate:(UIApplication *)application {
    cyanide_launch_trace("applicationWillTerminate: entry");
    terminus_bridge_deinit();
    // Called when the user swipes away a running Cyanide, or Cyanide removes
    // its own card -- the card is gone either way. First, so it lands even if
    // the cleanup below hangs.
    scene_forget_switcher_card(nil, "app terminated");
    settings_best_effort_termination_cleanup("applicationWillTerminate");
    // Round 31: if this line is missing from the log while the entry line is
    // present, the cleanup hung AFTER its own last log line — the wedge that
    // leaves the process un-reaped and every relaunch foregrounding a corpse.
    cyanide_launch_trace("applicationWillTerminate: exit");
}

- (void)applicationWillResignActive:(UIApplication *)application {
    cyanide_launch_trace("applicationWillResignActive");
    // Round 30: non-UIScene pair of sceneWillResignActive: — close the
    // exception-port gate at the START of resignation so in-flight traps clear
    // before runningboardd policy-sets this task (184716). Re-opened by
    // didBecomeActive / willEnterForeground.
    excport_gate_set_backgrounded(true);
}

- (void)applicationDidEnterBackground:(UIApplication *)application {
    cyanide_launch_trace("applicationDidEnterBackground: entry");
    // Round 21: refuse new own-process exception-port traps immediately
    // (non-UIScene path; the scene path sets the same gate in
    // settings_application_did_enter_background).
    excport_gate_set_backgrounded(true);
    // iOS frequently kills a backgrounded app without ever calling
    // applicationWillTerminate, so secure the KRW primitive here too. Detach the
    // sockets to launchd's anchored fileports so the primitive survives device
    // sleep (a live session held by a suspended app dies across sleep); this
    // also parks the filter. Falls back to a plain filter park when detach isn't
    // available. Reversed by settings_reattach_krw_for_foreground() on return.
    settings_detach_krw_for_background();
}

@end
