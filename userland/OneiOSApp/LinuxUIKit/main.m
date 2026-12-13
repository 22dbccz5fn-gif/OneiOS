/* SPDX-License-Identifier: MIT */
/*
 * OneiOS Companion App (org.oneios.ControlCenter)
 * Native arm64e iOS 27 UIKit + Liquid Glass system app compiled cleanly on Linux
 * against standard iOS frameworks only (UIKit, Foundation, CoreFoundation,
 * CoreGraphics, QuartzCore). Zero Apple private headers.
 */

#import <CoreFoundation/CoreFoundation.h>
#import <CoreGraphics/CoreGraphics.h>
#import <Foundation/Foundation.h>
#import <QuartzCore/QuartzCore.h>
#import <UIKit/UIKit.h>
#import <notify.h>
#import <objc/message.h>
#import <objc/runtime.h>

#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/un.h>
#include <unistd.h>

/* -------------------------------------------------------------------------- */
/* Canonical OneiOS host IPC & Ultra Island preference paths                  */
/* -------------------------------------------------------------------------- */

static NSString *const kOneiOSRunDir = @"/private/var/run/oneios";
static NSString *const kOneiOSTelemetryPath = @"/private/var/run/oneios/telemetry.json";
static NSString *const kOneiOSControlSockPath = @"/private/var/run/oneios/control.sock";
static NSString *const kOneiOSReturnReqPath = @"/private/var/run/oneios/return.request";
static NSString *const kOneiOSImportWifiReqPath = @"/private/var/run/oneios/import_wifi.request";
static NSString *const kOneiOSImportWifiRespPath = @"/private/var/run/oneios/import_wifi.response.json";
static NSString *const kOneiOSRecentLogPath = @"/private/var/run/oneios/recent.log";

/* Exact path, keys, and Darwin notification read by userland/ultra-island/UltraIslandTweak.m */
static NSString *const kOneiOSIslandPlistPath = @"/private/var/mobile/Library/Preferences/com.oneios.island.plist";
static const char *const kOneiOSIslandNotifyName = "org.oneios.island.changed";
static NSString *const kOneiOSTelemetryUpdatedNotification = @"org.oneios.TelemetryUpdated";

static const double kUltraDefaultTopOffset = -5.5;
static const double kUltraDefaultCompactScale = 0.50;
static const NSUInteger kSparklineMaxSamples = 120;

/* -------------------------------------------------------------------------- */
/* Safe JSON accessors & Liquid Glass helpers                                 */
/* -------------------------------------------------------------------------- */

static NSDictionary *as_dict(id obj) {
    return [obj isKindOfClass:[NSDictionary class]] ? (NSDictionary *)obj : nil;
}

static NSArray *as_array(id obj) {
    return [obj isKindOfClass:[NSArray class]] ? (NSArray *)obj : nil;
}

static NSString *as_string(id obj) {
    return [obj isKindOfClass:[NSString class]] ? (NSString *)obj : nil;
}

static NSNumber *as_number(id obj) {
    return [obj isKindOfClass:[NSNumber class]] ? (NSNumber *)obj : nil;
}

static BOOL get_double(NSDictionary *dict, NSString *key, double *outVal) {
    NSNumber *n = as_number(dict[key]);
    if (!n) return NO;
    double v = n.doubleValue;
    if (!isfinite(v)) return NO;
    if (outVal) *outVal = v;
    return YES;
}

static BOOL get_bool(NSDictionary *dict, NSString *key, BOOL *outVal) {
    NSNumber *n = as_number(dict[key]);
    if (!n) return NO;
    if (outVal) *outVal = n.boolValue;
    return YES;
}

static UIVisualEffect *oneios_make_glass_effect(NSInteger glassStyle, UIColor *tint, BOOL interactive) {
    Class glassCls = NSClassFromString(@"UIGlassEffect");
    SEL factorySel = @selector(effectWithStyle:);
    if (glassCls && [glassCls respondsToSelector:factorySel]) {
        typedef UIVisualEffect *(*GlassFactoryFn)(id, SEL, NSInteger);
        GlassFactoryFn fn = (GlassFactoryFn)objc_msgSend;
        UIVisualEffect *fx = fn(glassCls, factorySel, glassStyle);
        if (fx) {
            SEL interSel = @selector(setInteractive:);
            if (interactive && [fx respondsToSelector:interSel]) {
                typedef void (*SetBoolFn)(id, SEL, BOOL);
                ((SetBoolFn)objc_msgSend)(fx, interSel, YES);
            }
            SEL tintSel = @selector(setTintColor:);
            if (tint && [fx respondsToSelector:tintSel]) {
                typedef void (*SetColorFn)(id, SEL, UIColor *);
                ((SetColorFn)objc_msgSend)(fx, tintSel, tint);
            }
            return fx;
        }
    }
    /* Graceful fallback: UIBlurEffectStyleSystemChromeMaterialDark (19) */
    return [UIBlurEffect effectWithStyle:(UIBlurEffectStyle)19];
}

static UIVisualEffectView *oneios_glass_card(UIColor *tint, BOOL interactive) {
    UIVisualEffect *fx = oneios_make_glass_effect(0, tint, interactive);
    UIVisualEffectView *card = [[UIVisualEffectView alloc] initWithEffect:fx];
    card.translatesAutoresizingMaskIntoConstraints = NO;
    card.layer.cornerRadius = 18.0;
    card.layer.masksToBounds = YES;
    card.layer.borderWidth = 0.75;
    card.layer.borderColor = [UIColor colorWithWhite:1.0 alpha:0.14].CGColor;
    return card;
}

static UILabel *oneios_label(NSString *text, CGFloat size, UIFontWeight weight, UIColor *color) {
    UILabel *l = [[UILabel alloc] init];
    l.translatesAutoresizingMaskIntoConstraints = NO;
    l.text = text;
    l.font = [UIFont systemFontOfSize:size weight:weight];
    l.textColor = color ?: UIColor.whiteColor;
    l.numberOfLines = 0;
    return l;
}

static UILabel *oneios_mono_label(NSString *text, CGFloat size, UIFontWeight weight, UIColor *color) {
    UILabel *l = [[UILabel alloc] init];
    l.translatesAutoresizingMaskIntoConstraints = NO;
    l.text = text;
    l.font = [UIFont monospacedDigitSystemFontOfSize:size weight:weight];
    l.textColor = color ?: UIColor.whiteColor;
    l.numberOfLines = 1;
    return l;
}

static UIView *oneios_card_stack_in(UIVisualEffectView *card, UIStackView **outStack) {
    UIStackView *stack = [[UIStackView alloc] init];
    stack.translatesAutoresizingMaskIntoConstraints = NO;
    stack.axis = UILayoutConstraintAxisVertical;
    stack.spacing = 10.0;
    [card.contentView addSubview:stack];
    [NSLayoutConstraint activateConstraints:@[
        [stack.topAnchor constraintEqualToAnchor:card.contentView.topAnchor constant:16.0],
        [stack.bottomAnchor constraintEqualToAnchor:card.contentView.bottomAnchor constant:-16.0],
        [stack.leadingAnchor constraintEqualToAnchor:card.contentView.leadingAnchor constant:16.0],
        [stack.trailingAnchor constraintEqualToAnchor:card.contentView.trailingAnchor constant:-16.0],
    ]];
    if (outStack) *outStack = stack;
    return card;
}

static UIColor *oneios_color_accent(void) {
    return [UIColor colorWithRed:0.22 green:0.74 blue:0.97 alpha:1.0];
}

static UIColor *oneios_color_indigo(void) {
    return [UIColor colorWithRed:0.39 green:0.40 blue:0.95 alpha:1.0];
}

static UIColor *oneios_color_secondary(void) {
    return [UIColor colorWithWhite:0.74 alpha:1.0];
}

static UIColor *oneios_color_for_thermal_state(NSString *state) {
    NSString *s = state.lowercaseString;
    if ([s isEqualToString:@"critical"] || [s isEqualToString:@"emergency"]) {
        return [UIColor colorWithRed:0.96 green:0.26 blue:0.24 alpha:1.0];
    }
    if ([s isEqualToString:@"serious"] || [s isEqualToString:@"hot"] || [s isEqualToString:@"severe"]) {
        return [UIColor colorWithRed:0.98 green:0.57 blue:0.15 alpha:1.0];
    }
    if ([s isEqualToString:@"fair"] || [s isEqualToString:@"warm"]) {
        return [UIColor colorWithRed:0.96 green:0.78 blue:0.18 alpha:1.0];
    }
    if ([s isEqualToString:@"nominal"] || [s isEqualToString:@"cool"] || [s isEqualToString:@"normal"]) {
        return [UIColor colorWithRed:0.20 green:0.84 blue:0.48 alpha:1.0];
    }
    return [UIColor colorWithWhite:0.55 alpha:1.0];
}

static UIColor *oneios_color_for_bridge_state(NSString *state) {
    NSString *s = state.lowercaseString;
    if ([s isEqualToString:@"ready"] || [s isEqualToString:@"online"]) {
        return [UIColor colorWithRed:0.20 green:0.84 blue:0.48 alpha:1.0];
    }
    if ([s isEqualToString:@"idle"] || [s isEqualToString:@"standby"]) {
        return [UIColor colorWithRed:0.22 green:0.74 blue:0.97 alpha:1.0];
    }
    if ([s isEqualToString:@"disabled"]) {
        return [UIColor colorWithWhite:0.50 alpha:1.0];
    }
    if ([s isEqualToString:@"unavailable"] || [s isEqualToString:@"degraded"]) {
        return [UIColor colorWithRed:0.98 green:0.57 blue:0.15 alpha:1.0];
    }
    return [UIColor colorWithWhite:0.42 alpha:1.0];
}

/* -------------------------------------------------------------------------- */
/* Host Control IPC: atomic file writes + AF_UNIX control.sock                */
/* -------------------------------------------------------------------------- */

static BOOL oneios_atomic_write_data(NSString *path, NSData *data, NSString **errorOut) {
    if (!path.length || !data) {
        if (errorOut) *errorOut = @"Invalid path or payload";
        return NO;
    }
    NSString *dir = [path stringByDeletingLastPathComponent];
    NSFileManager *fm = [NSFileManager defaultManager];
    if (![fm fileExistsAtPath:dir]) {
        if (errorOut) *errorOut = [NSString stringWithFormat:@"%@ does not exist", dir];
        return NO;
    }
    NSString *tmpName = [NSString stringWithFormat:@".%@.oneios.%d.%u.tmp",
                                                   path.lastPathComponent,
                                                   getpid(),
                                                   arc4random()];
    NSString *tmpPath = [dir stringByAppendingPathComponent:tmpName];
    const char *cTmp = tmpPath.fileSystemRepresentation;
    const char *cDst = path.fileSystemRepresentation;

    int fd = open(cTmp, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0644);
    if (fd < 0) {
        if (errorOut) *errorOut = [NSString stringWithFormat:@"open temp failed: %s", strerror(errno)];
        return NO;
    }
    const uint8_t *bytes = (const uint8_t *)data.bytes;
    size_t remaining = data.length;
    size_t offset = 0;
    while (remaining > 0) {
        ssize_t n = write(fd, bytes + offset, remaining);
        if (n < 0) {
            if (errno == EINTR) continue;
            int saved = errno;
            close(fd);
            unlink(cTmp);
            if (errorOut) *errorOut = [NSString stringWithFormat:@"write failed: %s", strerror(saved)];
            return NO;
        }
        offset += (size_t)n;
        remaining -= (size_t)n;
    }
    close(fd);
    if (rename(cTmp, cDst) != 0) {
        int saved = errno;
        unlink(cTmp);
        if (errorOut) *errorOut = [NSString stringWithFormat:@"rename failed: %s", strerror(saved)];
        return NO;
    }
    return YES;
}

static BOOL oneios_send_control_socket(NSData *jsonLine, NSString **replyOut) {
    if (![[NSFileManager defaultManager] fileExistsAtPath:kOneiOSControlSockPath]) {
        return NO;
    }
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return NO;

    int nosig = 1;
    (void)setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &nosig, sizeof(nosig));
    struct timeval tv;
    tv.tv_sec = 2;
    tv.tv_usec = 0;
    (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    const char *sockPath = kOneiOSControlSockPath.fileSystemRepresentation;
    if (strlen(sockPath) >= sizeof(addr.sun_path)) {
        close(fd);
        return NO;
    }
    strncpy(addr.sun_path, sockPath, sizeof(addr.sun_path) - 1);

    if (connect(fd, (struct sockaddr *)&addr, (socklen_t)sizeof(addr)) != 0) {
        close(fd);
        return NO;
    }

    const uint8_t *bytes = (const uint8_t *)jsonLine.bytes;
    size_t remaining = jsonLine.length;
    size_t offset = 0;
    while (remaining > 0) {
        ssize_t n = send(fd, bytes + offset, remaining, 0);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) {
            close(fd);
            return NO;
        }
        offset += (size_t)n;
        remaining -= (size_t)n;
    }

    char buf[4096];
    ssize_t r = recv(fd, buf, sizeof(buf) - 1, 0);
    close(fd);
    if (r > 0) {
        buf[r] = '\0';
        if (replyOut) {
            *replyOut = [[NSString stringWithUTF8String:buf]
                stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
        }
    }
    return YES;
}

static NSString *oneios_trigger_return_to_oneui(void) {
    NSString *json = @"{\"action\":\"return_to_android\",\"reason\":\"user requested return from OneiOS app\",\"source\":\"org.oneios.ControlCenter\",\"version\":1}\n";
    NSString *sockReply = nil;
    BOOL sentSock = oneios_send_control_socket([json dataUsingEncoding:NSUTF8StringEncoding], &sockReply);

    NSString *marker = [NSString stringWithFormat:@"app: org.oneios.ControlCenter user requested return at %.0f\n",
                                                  [[NSDate date] timeIntervalSince1970]];
    NSString *fileErr = nil;
    BOOL wroteFile = oneios_atomic_write_data(kOneiOSReturnReqPath,
                                              [marker dataUsingEncoding:NSUTF8StringEncoding],
                                              &fileErr);
    if (sentSock && wroteFile) {
        return @"Return signal sent over control.sock and return.request.";
    }
    if (wroteFile) {
        return @"Wrote /private/var/run/oneios/return.request. Returning to One UI.";
    }
    if (sentSock) {
        return sockReply.length ? sockReply : @"Return request accepted by control.sock.";
    }
    return [NSString stringWithFormat:@"Host control bridge unavailable (%@).",
                                      fileErr ?: @"no active OneiOS session"];
}

static NSString *oneios_trigger_import_wifi(void) {
    NSString *json = @"{\"action\":\"import_wifi\",\"reason\":\"user opted in to import saved Wi-Fi networks\",\"source\":\"org.oneios.ControlCenter\",\"version\":1}\n";
    NSData *payload = [json dataUsingEncoding:NSUTF8StringEncoding];
    NSString *sockReply = nil;
    if (oneios_send_control_socket(payload, &sockReply)) {
        return sockReply.length ? sockReply : @"Wi-Fi import request sent over control.sock.";
    }
    NSString *fileErr = nil;
    if (oneios_atomic_write_data(kOneiOSImportWifiReqPath, payload, &fileErr)) {
        return @"Wrote /private/var/run/oneios/import_wifi.request (opt-in queued).";
    }
    return [NSString stringWithFormat:@"Host control bridge unavailable (%@).",
                                      fileErr ?: @"no active OneiOS session"];
}

/* -------------------------------------------------------------------------- */
/* Telemetry Store (1s NSTimer polling /private/var/run/oneios/telemetry.json)*/
/* -------------------------------------------------------------------------- */

@interface OneiOSTelemetryStore : NSObject
@property(nonatomic, strong, readonly) NSDictionary *snapshot;
@property(nonatomic, assign, readonly) BOOL hostConnected;
@property(nonatomic, strong, readonly) NSArray<NSNumber *> *socHistory;
@property(nonatomic, strong, readonly) NSArray<NSNumber *> *caseHistory;
@property(nonatomic, strong, readonly) NSArray<NSNumber *> *batteryHistory;
+ (instancetype)sharedStore;
- (void)start;
- (void)refreshNow;
@end

@implementation OneiOSTelemetryStore {
    dispatch_queue_t _ioQueue;
    NSTimer *_timer;
    NSDictionary *_snapshot;
    BOOL _hostConnected;
    NSMutableArray<NSNumber *> *_socHist;
    NSMutableArray<NSNumber *> *_caseHist;
    NSMutableArray<NSNumber *> *_battHist;
}

+ (instancetype)sharedStore {
    static OneiOSTelemetryStore *shared = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        shared = [[OneiOSTelemetryStore alloc] init];
    });
    return shared;
}

- (instancetype)init {
    self = [super init];
    if (self) {
        _ioQueue = dispatch_queue_create("org.oneios.telemetry.io", DISPATCH_QUEUE_SERIAL);
        _socHist = [NSMutableArray arrayWithCapacity:kSparklineMaxSamples];
        _caseHist = [NSMutableArray arrayWithCapacity:kSparklineMaxSamples];
        _battHist = [NSMutableArray arrayWithCapacity:kSparklineMaxSamples];
    }
    return self;
}

- (NSDictionary *)snapshot {
    return _snapshot;
}

- (BOOL)hostConnected {
    return _hostConnected;
}

- (NSArray<NSNumber *> *)socHistory {
    return [_socHist copy];
}

- (NSArray<NSNumber *> *)caseHistory {
    return [_caseHist copy];
}

- (NSArray<NSNumber *> *)batteryHistory {
    return [_battHist copy];
}

- (void)start {
    if (_timer) return;
    [self refreshNow];
    _timer = [NSTimer scheduledTimerWithTimeInterval:1.0
                                              target:self
                                            selector:@selector(refreshNow)
                                            userInfo:nil
                                             repeats:YES];
}

- (void)appendSample:(double)value toArray:(NSMutableArray<NSNumber *> *)arr {
    [arr addObject:@(value)];
    if (arr.count > kSparklineMaxSamples) {
        [arr removeObjectAtIndex:0];
    }
}

- (void)refreshNow {
    dispatch_async(_ioQueue, ^{
        NSData *data = [NSData dataWithContentsOfFile:kOneiOSTelemetryPath];
        NSDictionary *parsed = nil;
        if (data.length > 0) {
            id obj = [NSJSONSerialization JSONObjectWithData:data options:0 error:nil];
            parsed = as_dict(obj);
        }
        dispatch_async(dispatch_get_main_queue(), ^{
            if (parsed) {
                self->_snapshot = parsed;
                self->_hostConnected = YES;
                NSDictionary *th = as_dict(parsed[@"thermal"]);
                double soc = 0.0, kase = 0.0, batt = 0.0;
                if (get_double(th, @"soc_c", &soc)) {
                    [self appendSample:soc toArray:self->_socHist];
                }
                if (get_double(th, @"case_c", &kase)) {
                    [self appendSample:kase toArray:self->_caseHist];
                }
                if (get_double(th, @"battery_c", &batt)) {
                    [self appendSample:batt toArray:self->_battHist];
                }
            } else {
                self->_hostConnected = NO;
            }
            [[NSNotificationCenter defaultCenter] postNotificationName:kOneiOSTelemetryUpdatedNotification
                                                                object:self];
        });
    });
}

@end

/* -------------------------------------------------------------------------- */
/* Base Scrollable Glass View Controller                                      */
/* -------------------------------------------------------------------------- */

@interface OneiOSBaseTabViewController : UIViewController
@property(nonatomic, strong) UIScrollView *scrollView;
@property(nonatomic, strong) UIStackView *contentStack;
@property(nonatomic, strong) CAGradientLayer *bgGradient;
@end

@implementation OneiOSBaseTabViewController

- (void)viewDidLoad {
    [super viewDidLoad];
    self.view.backgroundColor = [UIColor colorWithRed:0.04 green:0.06 blue:0.11 alpha:1.0];

    CAGradientLayer *grad = [CAGradientLayer layer];
    grad.colors = @[
        (id)[UIColor colorWithRed:0.06 green:0.09 blue:0.18 alpha:1.0].CGColor,
        (id)[UIColor colorWithRed:0.04 green:0.07 blue:0.14 alpha:1.0].CGColor,
        (id)[UIColor colorWithRed:0.03 green:0.04 blue:0.08 alpha:1.0].CGColor,
    ];
    grad.locations = @[ @0.0, @0.5, @1.0 ];
    grad.startPoint = CGPointMake(0.1, 0.0);
    grad.endPoint = CGPointMake(0.9, 1.0);
    grad.frame = self.view.bounds;
    [self.view.layer insertSublayer:grad atIndex:0];
    self.bgGradient = grad;

    UIScrollView *scroll = [[UIScrollView alloc] init];
    scroll.translatesAutoresizingMaskIntoConstraints = NO;
    scroll.alwaysBounceVertical = YES;
    scroll.showsVerticalScrollIndicator = YES;
    [self.view addSubview:scroll];
    self.scrollView = scroll;

    UIStackView *stack = [[UIStackView alloc] init];
    stack.translatesAutoresizingMaskIntoConstraints = NO;
    stack.axis = UILayoutConstraintAxisVertical;
    stack.spacing = 14.0;
    [scroll addSubview:stack];
    self.contentStack = stack;

    UILayoutGuide *safe = self.view.safeAreaLayoutGuide;
    [NSLayoutConstraint activateConstraints:@[
        [scroll.topAnchor constraintEqualToAnchor:safe.topAnchor],
        [scroll.bottomAnchor constraintEqualToAnchor:safe.bottomAnchor],
        [scroll.leadingAnchor constraintEqualToAnchor:self.view.leadingAnchor],
        [scroll.trailingAnchor constraintEqualToAnchor:self.view.trailingAnchor],

        [stack.topAnchor constraintEqualToAnchor:scroll.contentLayoutGuide.topAnchor constant:16.0],
        [stack.bottomAnchor constraintEqualToAnchor:scroll.contentLayoutGuide.bottomAnchor constant:-20.0],
        [stack.leadingAnchor constraintEqualToAnchor:scroll.frameLayoutGuide.leadingAnchor constant:16.0],
        [stack.trailingAnchor constraintEqualToAnchor:scroll.frameLayoutGuide.trailingAnchor constant:-16.0],
    ]];
}

- (void)viewDidLayoutSubviews {
    [super viewDidLayoutSubviews];
    self.bgGradient.frame = self.view.bounds;
}

- (UIStatusBarStyle)preferredStatusBarStyle {
    return UIStatusBarStyleLightContent;
}

@end

/* -------------------------------------------------------------------------- */
/* Tab 1: Overview                                                            */
/* -------------------------------------------------------------------------- */

@interface OneiOSOverviewViewController : OneiOSBaseTabViewController
@end

@implementation OneiOSOverviewViewController {
    UILabel *_subtitleLabel;
    UILabel *_fpsValueLabel;
    UILabel *_displayDetailLabel;
    UILabel *_displayFlagsLabel;
    UILabel *_thermalBadgeLabel;
    UILabel *_thermalDetailLabel;
    UILabel *_computeDetailLabel;
    UILabel *_memoryDetailLabel;
    NSMutableDictionary<NSString *, UILabel *> *_bridgeLabels;
    NSMutableDictionary<NSString *, UIView *> *_bridgeDots;
    UILabel *_actionStatusLabel;
}

- (void)viewDidLoad {
    [super viewDidLoad];
    _bridgeLabels = [NSMutableDictionary dictionary];
    _bridgeDots = [NSMutableDictionary dictionary];

    /* Header */
    UILabel *title = oneios_label(@"OneiOS", 30.0, UIFontWeightBold, UIColor.whiteColor);
    _subtitleLabel = oneios_label(@"Connecting to /private/var/run/oneios/telemetry.json...",
                                  13.0, UIFontWeightMedium, oneios_color_secondary());
    [self.contentStack addArrangedSubview:title];
    [self.contentStack addArrangedSubview:_subtitleLabel];

    /* Display & FPS Card */
    UIStackView *dispStack = nil;
    UIVisualEffectView *dispCard = oneios_glass_card([oneios_color_accent() colorWithAlphaComponent:0.08], NO);
    oneios_card_stack_in(dispCard, &dispStack);
    [dispStack addArrangedSubview:oneios_label(@"DISPLAY & SCANOUT", 11.0, UIFontWeightSemibold, oneios_color_accent())];
    _fpsValueLabel = oneios_mono_label(@"-- FPS", 32.0, UIFontWeightBold, UIColor.whiteColor);
    _displayDetailLabel = oneios_mono_label(@"Resolution: --   Target: -- Hz", 13.0, UIFontWeightMedium, oneios_color_secondary());
    _displayFlagsLabel = oneios_label(@"VRR: --   AOD: --   DT2W: --", 13.0, UIFontWeightMedium, oneios_color_secondary());
    [dispStack addArrangedSubview:_fpsValueLabel];
    [dispStack addArrangedSubview:_displayDetailLabel];
    [dispStack addArrangedSubview:_displayFlagsLabel];
    [self.contentStack addArrangedSubview:dispCard];

    /* Thermal & Compute Card */
    UIStackView *sysStack = nil;
    UIVisualEffectView *sysCard = oneios_glass_card(nil, NO);
    oneios_card_stack_in(sysCard, &sysStack);
    UIStackView *thHead = [[UIStackView alloc] init];
    thHead.axis = UILayoutConstraintAxisHorizontal;
    thHead.distribution = UIStackViewDistributionEqualSpacing;
    [thHead addArrangedSubview:oneios_label(@"THERMAL, COMPUTE & MEMORY", 11.0, UIFontWeightSemibold, oneios_color_accent())];
    _thermalBadgeLabel = oneios_label(@"UNKNOWN", 11.0, UIFontWeightBold, UIColor.whiteColor);
    _thermalBadgeLabel.textAlignment = NSTextAlignmentCenter;
    [thHead addArrangedSubview:_thermalBadgeLabel];
    [sysStack addArrangedSubview:thHead];

    _thermalDetailLabel = oneios_mono_label(@"SoC -- C   Case -- C   Batt -- C (--%)", 13.5, UIFontWeightSemibold, UIColor.whiteColor);
    _thermalDetailLabel.numberOfLines = 0;
    _computeDetailLabel = oneios_mono_label(@"CPU --%   GPU -- MHz (--%)", 13.0, UIFontWeightMedium, oneios_color_secondary());
    _computeDetailLabel.numberOfLines = 0;
    _memoryDetailLabel = oneios_mono_label(@"RAM -- / -- MiB   Swap Out: 0 KiB/s", 13.0, UIFontWeightMedium, oneios_color_secondary());
    _memoryDetailLabel.numberOfLines = 0;
    [sysStack addArrangedSubview:_thermalDetailLabel];
    [sysStack addArrangedSubview:_computeDetailLabel];
    [sysStack addArrangedSubview:_memoryDetailLabel];
    [self.contentStack addArrangedSubview:sysCard];

    /* Hardware Bridges Card */
    UIStackView *brStack = nil;
    UIVisualEffectView *brCard = oneios_glass_card(nil, NO);
    oneios_card_stack_in(brCard, &brStack);
    [brStack addArrangedSubview:oneios_label(@"HARDWARE BRIDGES", 11.0, UIFontWeightSemibold, oneios_color_accent())];

    NSArray<NSArray<NSString *> *> *bridgeDefs = @[
        @[ @"wifi", @"Wi-Fi" ],
        @[ @"bt", @"Bluetooth" ],
        @[ @"camera", @"Camera" ],
        @[ @"audio", @"Audio" ],
        @[ @"gnss", @"GNSS / GPS" ],
        @[ @"baseband", @"Baseband" ],
        @[ @"brightness", @"Brightness" ],
        @[ @"haptics", @"Haptics" ],
    ];
    for (NSUInteger i = 0; i < bridgeDefs.count; i += 2) {
        UIStackView *row = [[UIStackView alloc] init];
        row.axis = UILayoutConstraintAxisHorizontal;
        row.distribution = UIStackViewDistributionFillEqually;
        row.spacing = 10.0;
        for (NSUInteger j = 0; j < 2 && (i + j) < bridgeDefs.count; j++) {
            NSString *key = bridgeDefs[i + j][0];
            NSString *labelText = bridgeDefs[i + j][1];
            UIView *pill = [[UIView alloc] init];
            pill.backgroundColor = [UIColor colorWithWhite:1.0 alpha:0.06];
            pill.layer.cornerRadius = 10.0;

            UIView *dot = [[UIView alloc] init];
            dot.translatesAutoresizingMaskIntoConstraints = NO;
            dot.layer.cornerRadius = 4.5;
            dot.backgroundColor = oneios_color_for_bridge_state(@"unknown");
            _bridgeDots[key] = dot;

            UILabel *nameL = oneios_label(labelText, 12.5, UIFontWeightSemibold, UIColor.whiteColor);
            UILabel *stateL = oneios_label(@"unknown", 11.5, UIFontWeightMedium, oneios_color_secondary());
            stateL.textAlignment = NSTextAlignmentRight;
            _bridgeLabels[key] = stateL;

            [pill addSubview:dot];
            [pill addSubview:nameL];
            [pill addSubview:stateL];
            [NSLayoutConstraint activateConstraints:@[
                [dot.leadingAnchor constraintEqualToAnchor:pill.leadingAnchor constant:10.0],
                [dot.centerYAnchor constraintEqualToAnchor:pill.centerYAnchor],
                [dot.widthAnchor constraintEqualToConstant:9.0],
                [dot.heightAnchor constraintEqualToConstant:9.0],

                [nameL.leadingAnchor constraintEqualToAnchor:dot.trailingAnchor constant:7.0],
                [nameL.topAnchor constraintEqualToAnchor:pill.topAnchor constant:8.0],
                [nameL.bottomAnchor constraintEqualToAnchor:pill.bottomAnchor constant:-8.0],

                [stateL.leadingAnchor constraintGreaterThanOrEqualToAnchor:nameL.trailingAnchor constant:4.0],
                [stateL.trailingAnchor constraintEqualToAnchor:pill.trailingAnchor constant:-10.0],
                [stateL.centerYAnchor constraintEqualToAnchor:pill.centerYAnchor],
            ]];
            [row addArrangedSubview:pill];
        }
        [brStack addArrangedSubview:row];
    }
    [self.contentStack addArrangedSubview:brCard];

    /* Actions Card */
    UIStackView *actStack = nil;
    UIVisualEffectView *actCard = oneios_glass_card(nil, YES);
    oneios_card_stack_in(actCard, &actStack);
    [actStack addArrangedSubview:oneios_label(@"SESSION ACTIONS", 11.0, UIFontWeightSemibold, oneios_color_accent())];

    UIButton *returnBtn = [UIButton buttonWithType:UIButtonTypeSystem];
    returnBtn.translatesAutoresizingMaskIntoConstraints = NO;
    [returnBtn setTitle:@"Return to One UI" forState:UIControlStateNormal];
    [returnBtn setTitleColor:UIColor.whiteColor forState:UIControlStateNormal];
    returnBtn.titleLabel.font = [UIFont systemFontOfSize:16.0 weight:UIFontWeightBold];
    returnBtn.backgroundColor = [UIColor colorWithRed:0.86 green:0.18 blue:0.20 alpha:0.92];
    returnBtn.layer.cornerRadius = 13.0;
    [returnBtn.heightAnchor constraintEqualToConstant:48.0].active = YES;
    [returnBtn addTarget:self action:@selector(onReturnTapped) forControlEvents:UIControlEventTouchUpInside];
    [actStack addArrangedSubview:returnBtn];

    UIButton *wifiBtn = [UIButton buttonWithType:UIButtonTypeSystem];
    wifiBtn.translatesAutoresizingMaskIntoConstraints = NO;
    [wifiBtn setTitle:@"Import Saved Wi-Fi (Opt-In)" forState:UIControlStateNormal];
    [wifiBtn setTitleColor:UIColor.whiteColor forState:UIControlStateNormal];
    wifiBtn.titleLabel.font = [UIFont systemFontOfSize:15.0 weight:UIFontWeightSemibold];
    wifiBtn.backgroundColor = [oneios_color_indigo() colorWithAlphaComponent:0.82];
    wifiBtn.layer.cornerRadius = 13.0;
    [wifiBtn.heightAnchor constraintEqualToConstant:44.0].active = YES;
    [wifiBtn addTarget:self action:@selector(onImportWifiTapped) forControlEvents:UIControlEventTouchUpInside];
    [actStack addArrangedSubview:wifiBtn];

    _actionStatusLabel = oneios_label(@"Ready. Saved Wi-Fi import is strictly opt-in.",
                                      12.0, UIFontWeightRegular, oneios_color_secondary());
    [actStack addArrangedSubview:_actionStatusLabel];
    [self.contentStack addArrangedSubview:actCard];

    [[NSNotificationCenter defaultCenter] addObserver:self
                                             selector:@selector(updateUI)
                                                 name:kOneiOSTelemetryUpdatedNotification
                                               object:nil];
    [self updateUI];
}

- (void)dealloc {
    [[NSNotificationCenter defaultCenter] removeObserver:self];
}

- (void)updateUI {
    OneiOSTelemetryStore *store = [OneiOSTelemetryStore sharedStore];
    NSDictionary *snap = store.snapshot;
    if (!store.hostConnected || !snap) {
        _subtitleLabel.text = @"Standalone mode (waiting for /private/var/run/oneios/telemetry.json)";
        return;
    }

    NSString *device = as_string(snap[@"device"]) ?: @"SM-S928";
    NSString *engine = as_string(snap[@"engine"]) ?: @"ikernel";
    double uptime = 0.0;
    get_double(snap, @"uptime_s", &uptime);
    unsigned long up = (unsigned long)llround(uptime);
    _subtitleLabel.text = [NSString stringWithFormat:@"%@  |  %@  |  up %lum %02lus",
                                                     device, engine, up / 60, up % 60];

    NSDictionary *disp = as_dict(snap[@"display"]);
    double fps = 0.0, targetHz = 0.0, width = 0.0, height = 0.0;
    BOOL hasFps = get_double(disp, @"fps", &fps);
    BOOL hasHz = get_double(disp, @"target_hz", &targetHz);
    BOOL hasW = get_double(disp, @"width", &width);
    BOOL hasH = get_double(disp, @"height", &height);
    BOOL vrr = NO, aod = NO, dt2w = NO;
    BOOL hasVrr = get_bool(disp, @"vrr", &vrr);
    BOOL hasAod = get_bool(disp, @"aod", &aod);
    BOOL hasDt2w = get_bool(disp, @"dt2w", &dt2w);

    _fpsValueLabel.text = hasFps ? [NSString stringWithFormat:@"%.1f FPS", fps] : @"-- FPS";
    _displayDetailLabel.text = [NSString stringWithFormat:@"Resolution: %@   Target: %@",
                                                          (hasW && hasH) ? [NSString stringWithFormat:@"%.0fx%.0f", width, height] : @"--",
                                                          hasHz ? [NSString stringWithFormat:@"%.0f Hz", targetHz] : @"--"];
    _displayFlagsLabel.text = [NSString stringWithFormat:@"VRR: %@   AOD: %@   DT2W: %@",
                                                         hasVrr ? (vrr ? @"On" : @"Off") : @"--",
                                                         hasAod ? (aod ? @"On" : @"Off") : @"--",
                                                         hasDt2w ? (dt2w ? @"On" : @"Off") : @"--"];

    NSDictionary *th = as_dict(snap[@"thermal"]);
    NSString *thState = as_string(th[@"state"]) ?: @"unknown";
    _thermalBadgeLabel.text = thState.uppercaseString;
    _thermalBadgeLabel.textColor = oneios_color_for_thermal_state(thState);

    double socC = 0.0, caseC = 0.0, battC = 0.0, battPct = 0.0, battMa = 0.0;
    BOOL hasSoc = get_double(th, @"soc_c", &socC);
    BOOL hasCase = get_double(th, @"case_c", &caseC);
    BOOL hasBatt = get_double(th, @"battery_c", &battC);
    BOOL hasPct = get_double(th, @"battery_pct", &battPct);
    BOOL hasMa = get_double(th, @"battery_ma", &battMa);
    _thermalDetailLabel.text = [NSString stringWithFormat:@"SoC %@   Case %@   Batt %@ (%@%@)",
                                                          hasSoc ? [NSString stringWithFormat:@"%.1f C", socC] : @"--",
                                                          hasCase ? [NSString stringWithFormat:@"%.1f C", caseC] : @"--",
                                                          hasBatt ? [NSString stringWithFormat:@"%.1f C", battC] : @"--",
                                                          hasPct ? [NSString stringWithFormat:@"%.0f%%", battPct] : @"--",
                                                          hasMa ? [NSString stringWithFormat:@", %.0f mA", battMa] : @""];

    NSDictionary *cpu = as_dict(snap[@"cpu"]);
    NSDictionary *gpu = as_dict(snap[@"gpu"]);
    double cpuPct = 0.0, gpuMhz = 0.0, gpuMax = 0.0, gpuPct = 0.0;
    BOOL hasCpu = get_double(cpu, @"total_pct", &cpuPct);
    BOOL hasGpuMhz = get_double(gpu, @"freq_mhz", &gpuMhz);
    BOOL hasGpuMax = get_double(gpu, @"max_mhz", &gpuMax);
    BOOL hasGpuPct = get_double(gpu, @"busy_pct", &gpuPct);
    _computeDetailLabel.text = [NSString stringWithFormat:@"CPU %@   GPU %@%@ (%@)",
                                                          hasCpu ? [NSString stringWithFormat:@"%.1f%%", cpuPct] : @"--",
                                                          hasGpuMhz ? [NSString stringWithFormat:@"%.0f", gpuMhz] : @"--",
                                                          hasGpuMax ? [NSString stringWithFormat:@"/%.0f MHz", gpuMax] : @" MHz",
                                                          hasGpuPct ? [NSString stringWithFormat:@"%.0f%%", gpuPct] : @"--"];

    NSDictionary *mem = as_dict(snap[@"memory"]);
    double usedMib = 0.0, totalMib = 0.0, swapKib = 0.0;
    BOOL hasUsed = get_double(mem, @"used_mib", &usedMib);
    BOOL hasTotal = get_double(mem, @"total_mib", &totalMib);
    BOOL hasSwap = get_double(mem, @"swap_out_kib_s", &swapKib);
    _memoryDetailLabel.text = [NSString stringWithFormat:@"RAM %@ / %@ MiB   Swap Out: %@ KiB/s",
                                                         hasUsed ? [NSString stringWithFormat:@"%.0f", usedMib] : @"--",
                                                         hasTotal ? [NSString stringWithFormat:@"%.0f", totalMib] : @"--",
                                                         hasSwap ? [NSString stringWithFormat:@"%.0f", swapKib] : @"0"];

    NSDictionary *bridges = as_dict(snap[@"bridges"]);
    for (NSString *key in _bridgeLabels) {
        NSString *st = as_string(bridges[key]) ?: @"unknown";
        _bridgeLabels[key].text = st;
        _bridgeDots[key].backgroundColor = oneios_color_for_bridge_state(st);
    }
}

- (void)onReturnTapped {
    UIAlertController *alert = [UIAlertController alertControllerWithTitle:@"Return to One UI"
                                                                   message:@"End the active iOS display takeover and return cleanly to Android (One UI)?"
                                                            preferredStyle:UIAlertControllerStyleAlert];
    [alert addAction:[UIAlertAction actionWithTitle:@"Cancel" style:UIAlertActionStyleCancel handler:nil]];
    __weak typeof(self) weakSelf = self;
    [alert addAction:[UIAlertAction actionWithTitle:@"Return to One UI"
                                              style:UIAlertActionStyleDestructive
                                            handler:^(UIAlertAction *action) {
                                                (void)action;
                                                dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
                                                    NSString *msg = oneios_trigger_return_to_oneui();
                                                    dispatch_async(dispatch_get_main_queue(), ^{
                                                        __strong typeof(weakSelf) strongSelf = weakSelf;
                                                        if (strongSelf) {
                                                            strongSelf->_actionStatusLabel.text = msg;
                                                        }
                                                    });
                                                });
                                            }]];
    [self presentViewController:alert animated:YES completion:nil];
}

- (void)onImportWifiTapped {
    UIAlertController *alert = [UIAlertController alertControllerWithTitle:@"Import Saved Wi-Fi (Opt-In)"
                                                                   message:@"Request the OneiOS host bridge to import saved Android Wi-Fi networks into iOS? This is optional and only runs when you confirm."
                                                            preferredStyle:UIAlertControllerStyleAlert];
    [alert addAction:[UIAlertAction actionWithTitle:@"Cancel" style:UIAlertActionStyleCancel handler:nil]];
    __weak typeof(self) weakSelf = self;
    [alert addAction:[UIAlertAction actionWithTitle:@"Import"
                                              style:UIAlertActionStyleDefault
                                            handler:^(UIAlertAction *action) {
                                                (void)action;
                                                dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
                                                    NSString *msg = oneios_trigger_import_wifi();
                                                    dispatch_async(dispatch_get_main_queue(), ^{
                                                        __strong typeof(weakSelf) strongSelf = weakSelf;
                                                        if (strongSelf) {
                                                            strongSelf->_actionStatusLabel.text = msg;
                                                        }
                                                    });
                                                    /* Check host response file once shortly after if written. */
                                                    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(300 * NSEC_PER_MSEC)),
                                                                   dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
                                                                       NSData *resp = [NSData dataWithContentsOfFile:kOneiOSImportWifiRespPath];
                                                                       if (resp.length > 0) {
                                                                           NSDictionary *d = as_dict([NSJSONSerialization JSONObjectWithData:resp options:0 error:nil]);
                                                                           NSString *hostMsg = as_string(d[@"message"]);
                                                                           if (hostMsg.length > 0) {
                                                                               dispatch_async(dispatch_get_main_queue(), ^{
                                                                                   __strong typeof(weakSelf) strongSelf2 = weakSelf;
                                                                                   if (strongSelf2) {
                                                                                       strongSelf2->_actionStatusLabel.text = hostMsg;
                                                                                   }
                                                                               });
                                                                           }
                                                                       }
                                                                   });
                                                });
                                            }]];
    [self presentViewController:alert animated:YES completion:nil];
}

@end

/* -------------------------------------------------------------------------- */
/* CoreGraphics Sparkline View (Thermals Tab)                                 */
/* -------------------------------------------------------------------------- */

@interface OneiOSSparklineView : UIView
@property(nonatomic, copy) NSArray<NSNumber *> *socSamples;
@property(nonatomic, copy) NSArray<NSNumber *> *caseSamples;
@property(nonatomic, copy) NSArray<NSNumber *> *batterySamples;
@end

@implementation OneiOSSparklineView

- (instancetype)initWithFrame:(CGRect)frame {
    self = [super initWithFrame:frame];
    if (self) {
        self.backgroundColor = [UIColor colorWithWhite:0.0 alpha:0.22];
        self.layer.cornerRadius = 12.0;
        self.layer.masksToBounds = YES;
    }
    return self;
}

- (void)drawSeries:(NSArray<NSNumber *> *)samples
         inContext:(CGContextRef)ctx
              rect:(CGRect)plot
              minV:(double)minV
              maxV:(double)maxV
             color:(UIColor *)color {
    if (samples.count < 2) return;
    CGContextSaveGState(ctx);
    CGContextSetStrokeColorWithColor(ctx, color.CGColor);
    CGContextSetLineWidth(ctx, 2.0);
    CGContextSetLineJoin(ctx, kCGLineJoinRound);
    CGContextSetLineCap(ctx, kCGLineCapRound);

    double span = fmax(maxV - minV, 1.0);
    NSUInteger count = samples.count;
    for (NSUInteger i = 0; i < count; i++) {
        double v = samples[i].doubleValue;
        CGFloat x = plot.origin.x + (CGFloat)i / (CGFloat)(count - 1) * plot.size.width;
        double norm = fmin(fmax((v - minV) / span, 0.0), 1.0);
        CGFloat y = CGRectGetMaxY(plot) - (CGFloat)norm * plot.size.height;
        if (i == 0) {
            CGContextMoveToPoint(ctx, x, y);
        } else {
            CGContextAddLineToPoint(ctx, x, y);
        }
    }
    CGContextStrokePath(ctx);
    CGContextRestoreGState(ctx);
}

- (void)drawRect:(CGRect)rect {
    CGContextRef ctx = UIGraphicsGetCurrentContext();
    if (!ctx) return;

    CGRect plot = CGRectInset(rect, 10.0, 14.0);
    if (plot.size.width <= 4.0 || plot.size.height <= 4.0) return;

    double minV = 25.0;
    double maxV = 65.0;
    NSArray<NSArray<NSNumber *> *> *all = @[
        self.socSamples ?: @[],
        self.caseSamples ?: @[],
        self.batterySamples ?: @[],
    ];
    for (NSArray<NSNumber *> *series in all) {
        for (NSNumber *n in series) {
            double v = n.doubleValue;
            if (isfinite(v)) {
                if (v < minV) minV = floor(v - 2.0);
                if (v > maxV) maxV = ceil(v + 4.0);
            }
        }
    }

    /* Dashed thermal guide lines (43 C Warm, 46 C Hot, 49 C Critical) */
    const double guides[3] = { 43.0, 46.0, 49.0 };
    UIColor *guideColors[3] = {
        [UIColor colorWithRed:0.96 green:0.78 blue:0.18 alpha:0.35],
        [UIColor colorWithRed:0.98 green:0.57 blue:0.15 alpha:0.40],
        [UIColor colorWithRed:0.96 green:0.26 blue:0.24 alpha:0.45],
    };
    double span = fmax(maxV - minV, 1.0);
    CGFloat dash[2] = { 4.0, 4.0 };
    for (int i = 0; i < 3; i++) {
        double norm = (guides[i] - minV) / span;
        if (norm < 0.0 || norm > 1.0) continue;
        CGFloat y = CGRectGetMaxY(plot) - (CGFloat)norm * plot.size.height;
        CGContextSaveGState(ctx);
        CGContextSetStrokeColorWithColor(ctx, guideColors[i].CGColor);
        CGContextSetLineWidth(ctx, 1.0);
        CGContextSetLineDash(ctx, 0.0, dash, 2);
        CGContextMoveToPoint(ctx, plot.origin.x, y);
        CGContextAddLineToPoint(ctx, CGRectGetMaxX(plot), y);
        CGContextStrokePath(ctx);
        CGContextRestoreGState(ctx);
    }

    [self drawSeries:self.socSamples
           inContext:ctx
                rect:plot
                minV:minV
                maxV:maxV
               color:oneios_color_accent()];
    [self drawSeries:self.caseSamples
           inContext:ctx
                rect:plot
                minV:minV
                maxV:maxV
               color:[UIColor colorWithRed:0.98 green:0.57 blue:0.15 alpha:1.0]];
    [self drawSeries:self.batterySamples
           inContext:ctx
                rect:plot
                minV:minV
                maxV:maxV
               color:[UIColor colorWithRed:0.20 green:0.84 blue:0.48 alpha:1.0]];
}

@end

/* -------------------------------------------------------------------------- */
/* Tab 2: Thermals                                                            */
/* -------------------------------------------------------------------------- */

@interface OneiOSThermalsViewController : OneiOSBaseTabViewController
@end

@implementation OneiOSThermalsViewController {
    UILabel *_stateLabel;
    UILabel *_socLabel;
    UILabel *_caseLabel;
    UILabel *_battLabel;
    OneiOSSparklineView *_sparkline;
    UILabel *_cpuTotalLabel;
    UIStackView *_clustersStack;
    UILabel *_gpuLabel;
    UIProgressView *_gpuBar;
    UILabel *_ramLabel;
    UIProgressView *_ramBar;
    UILabel *_swapLabel;
}

- (void)viewDidLoad {
    [super viewDidLoad];
    [self.contentStack addArrangedSubview:oneios_label(@"Thermals & Compute", 28.0, UIFontWeightBold, UIColor.whiteColor)];

    /* Temperature & Sparkline Card */
    UIStackView *tempStack = nil;
    UIVisualEffectView *tempCard = oneios_glass_card(nil, NO);
    oneios_card_stack_in(tempCard, &tempStack);

    UIStackView *head = [[UIStackView alloc] init];
    head.axis = UILayoutConstraintAxisHorizontal;
    head.distribution = UIStackViewDistributionEqualSpacing;
    [head addArrangedSubview:oneios_label(@"TEMPERATURE SENSORS", 11.0, UIFontWeightSemibold, oneios_color_accent())];
    _stateLabel = oneios_label(@"UNKNOWN", 11.0, UIFontWeightBold, UIColor.whiteColor);
    [head addArrangedSubview:_stateLabel];
    [tempStack addArrangedSubview:head];

    UIStackView *trio = [[UIStackView alloc] init];
    trio.axis = UILayoutConstraintAxisHorizontal;
    trio.distribution = UIStackViewDistributionFillEqually;
    trio.spacing = 8.0;
    _socLabel = oneios_mono_label(@"SoC\n-- C", 14.0, UIFontWeightBold, oneios_color_accent());
    _socLabel.numberOfLines = 2;
    _caseLabel = oneios_mono_label(@"Case\n-- C", 14.0, UIFontWeightBold, [UIColor colorWithRed:0.98 green:0.57 blue:0.15 alpha:1.0]);
    _caseLabel.numberOfLines = 2;
    _battLabel = oneios_mono_label(@"Battery\n-- C", 14.0, UIFontWeightBold, [UIColor colorWithRed:0.20 green:0.84 blue:0.48 alpha:1.0]);
    _battLabel.numberOfLines = 2;
    [trio addArrangedSubview:_socLabel];
    [trio addArrangedSubview:_caseLabel];
    [trio addArrangedSubview:_battLabel];
    [tempStack addArrangedSubview:trio];

    _sparkline = [[OneiOSSparklineView alloc] initWithFrame:CGRectZero];
    _sparkline.translatesAutoresizingMaskIntoConstraints = NO;
    [_sparkline.heightAnchor constraintEqualToConstant:130.0].active = YES;
    [tempStack addArrangedSubview:_sparkline];
    [tempStack addArrangedSubview:oneios_label(@"Cyan: SoC   Orange: Case   Green: Battery   Guides: 43 / 46 / 49 C",
                                               11.0, UIFontWeightRegular, oneios_color_secondary())];
    [self.contentStack addArrangedSubview:tempCard];

    /* CPU Per-Cluster Card */
    UIStackView *cpuCardStack = nil;
    UIVisualEffectView *cpuCard = oneios_glass_card(nil, NO);
    oneios_card_stack_in(cpuCard, &cpuCardStack);
    UIStackView *cpuHead = [[UIStackView alloc] init];
    cpuHead.axis = UILayoutConstraintAxisHorizontal;
    cpuHead.distribution = UIStackViewDistributionEqualSpacing;
    [cpuHead addArrangedSubview:oneios_label(@"CPU CLUSTERS", 11.0, UIFontWeightSemibold, oneios_color_accent())];
    _cpuTotalLabel = oneios_mono_label(@"Total --%", 12.0, UIFontWeightBold, UIColor.whiteColor);
    [cpuHead addArrangedSubview:_cpuTotalLabel];
    [cpuCardStack addArrangedSubview:cpuHead];

    _clustersStack = [[UIStackView alloc] init];
    _clustersStack.axis = UILayoutConstraintAxisVertical;
    _clustersStack.spacing = 8.0;
    [cpuCardStack addArrangedSubview:_clustersStack];
    [self.contentStack addArrangedSubview:cpuCard];

    /* GPU & Memory Card */
    UIStackView *gmStack = nil;
    UIVisualEffectView *gmCard = oneios_glass_card(nil, NO);
    oneios_card_stack_in(gmCard, &gmStack);
    [gmStack addArrangedSubview:oneios_label(@"GPU & MEMORY (ZERO SWAP)", 11.0, UIFontWeightSemibold, oneios_color_accent())];

    _gpuLabel = oneios_mono_label(@"GPU: -- / -- MHz  (--%)", 13.0, UIFontWeightSemibold, UIColor.whiteColor);
    _gpuBar = [[UIProgressView alloc] initWithProgressViewStyle:UIProgressViewStyleDefault];
    _gpuBar.tintColor = oneios_color_indigo();
    _gpuBar.trackTintColor = [UIColor colorWithWhite:1.0 alpha:0.12];

    _ramLabel = oneios_mono_label(@"RAM: -- / -- MiB", 13.0, UIFontWeightSemibold, UIColor.whiteColor);
    _ramBar = [[UIProgressView alloc] initWithProgressViewStyle:UIProgressViewStyleDefault];
    _ramBar.tintColor = oneios_color_accent();
    _ramBar.trackTintColor = [UIColor colorWithWhite:1.0 alpha:0.12];

    _swapLabel = oneios_mono_label(@"Swap Out: 0 KiB/s (locked RAM)", 12.5, UIFontWeightMedium,
                                   [UIColor colorWithRed:0.20 green:0.84 blue:0.48 alpha:1.0]);

    [gmStack addArrangedSubview:_gpuLabel];
    [gmStack addArrangedSubview:_gpuBar];
    [gmStack addArrangedSubview:_ramLabel];
    [gmStack addArrangedSubview:_ramBar];
    [gmStack addArrangedSubview:_swapLabel];
    [self.contentStack addArrangedSubview:gmCard];

    [[NSNotificationCenter defaultCenter] addObserver:self
                                             selector:@selector(updateUI)
                                                 name:kOneiOSTelemetryUpdatedNotification
                                               object:nil];
    [self updateUI];
}

- (void)dealloc {
    [[NSNotificationCenter defaultCenter] removeObserver:self];
}

- (void)updateUI {
    OneiOSTelemetryStore *store = [OneiOSTelemetryStore sharedStore];
    _sparkline.socSamples = store.socHistory;
    _sparkline.caseSamples = store.caseHistory;
    _sparkline.batterySamples = store.batteryHistory;
    [_sparkline setNeedsDisplay];

    NSDictionary *snap = store.snapshot;
    if (!store.hostConnected || !snap) return;

    NSDictionary *th = as_dict(snap[@"thermal"]);
    NSString *st = as_string(th[@"state"]) ?: @"unknown";
    _stateLabel.text = st.uppercaseString;
    _stateLabel.textColor = oneios_color_for_thermal_state(st);

    double soc = 0.0, kase = 0.0, batt = 0.0, battPct = 0.0, battMa = 0.0;
    BOOL hasSoc = get_double(th, @"soc_c", &soc);
    BOOL hasCase = get_double(th, @"case_c", &kase);
    BOOL hasBatt = get_double(th, @"battery_c", &batt);
    BOOL hasPct = get_double(th, @"battery_pct", &battPct);
    BOOL hasMa = get_double(th, @"battery_ma", &battMa);
    _socLabel.text = [NSString stringWithFormat:@"SoC\n%@", hasSoc ? [NSString stringWithFormat:@"%.1f C", soc] : @"-- C"];
    _caseLabel.text = [NSString stringWithFormat:@"Case\n%@", hasCase ? [NSString stringWithFormat:@"%.1f C", kase] : @"-- C"];
    _battLabel.text = [NSString stringWithFormat:@"Battery%@\n%@%@",
                                                 hasPct ? [NSString stringWithFormat:@" %.0f%%", battPct] : @"",
                                                 hasBatt ? [NSString stringWithFormat:@"%.1f C", batt] : @"-- C",
                                                 hasMa ? [NSString stringWithFormat:@" (%.0fmA)", battMa] : @""];

    NSDictionary *cpu = as_dict(snap[@"cpu"]);
    double cpuTotal = 0.0;
    if (get_double(cpu, @"total_pct", &cpuTotal)) {
        _cpuTotalLabel.text = [NSString stringWithFormat:@"Total %.1f%%", cpuTotal];
    }

    for (UIView *sub in [_clustersStack.arrangedSubviews copy]) {
        [_clustersStack removeArrangedSubview:sub];
        [sub removeFromSuperview];
    }
    NSArray *clusters = as_array(cpu[@"clusters"]);
    if (clusters.count == 0) {
        [_clustersStack addArrangedSubview:oneios_label(@"No per-cluster data reported yet.", 12.0,
                                                        UIFontWeightRegular, oneios_color_secondary())];
    } else {
        for (id raw in clusters) {
            NSDictionary *c = as_dict(raw);
            if (!c) continue;
            NSString *cname = as_string(c[@"name"]) ?: @"cpu";
            double busy = 0.0, freq = 0.0, maxF = 0.0;
            BOOL hasBusy = get_double(c, @"busy_pct", &busy);
            BOOL hasFreq = get_double(c, @"freq_mhz", &freq);
            BOOL hasMax = get_double(c, @"max_mhz", &maxF);

            UIStackView *row = [[UIStackView alloc] init];
            row.axis = UILayoutConstraintAxisVertical;
            row.spacing = 4.0;
            NSString *line = [NSString stringWithFormat:@"%@   %@   %@%@",
                                                        cname,
                                                        hasBusy ? [NSString stringWithFormat:@"%.1f%%", busy] : @"--%",
                                                        hasFreq ? [NSString stringWithFormat:@"%.0f", freq] : @"--",
                                                        hasMax ? [NSString stringWithFormat:@"/%.0f MHz", maxF] : @" MHz"];
            [row addArrangedSubview:oneios_mono_label(line, 12.5, UIFontWeightMedium, UIColor.whiteColor)];
            UIProgressView *bar = [[UIProgressView alloc] initWithProgressViewStyle:UIProgressViewStyleDefault];
            bar.progress = hasBusy ? (float)fmin(fmax(busy / 100.0, 0.0), 1.0) : 0.0f;
            bar.tintColor = oneios_color_accent();
            bar.trackTintColor = [UIColor colorWithWhite:1.0 alpha:0.12];
            [row addArrangedSubview:bar];
            [_clustersStack addArrangedSubview:row];
        }
    }

    NSDictionary *gpu = as_dict(snap[@"gpu"]);
    double gFreq = 0.0, gMax = 0.0, gBusy = 0.0;
    BOOL hasGF = get_double(gpu, @"freq_mhz", &gFreq);
    BOOL hasGM = get_double(gpu, @"max_mhz", &gMax);
    BOOL hasGB = get_double(gpu, @"busy_pct", &gBusy);
    _gpuLabel.text = [NSString stringWithFormat:@"GPU: %@%@  (%@)",
                                                hasGF ? [NSString stringWithFormat:@"%.0f", gFreq] : @"--",
                                                hasGM ? [NSString stringWithFormat:@" / %.0f MHz", gMax] : @" MHz",
                                                hasGB ? [NSString stringWithFormat:@"%.0f%%", gBusy] : @"--%"];
    _gpuBar.progress = hasGB ? (float)fmin(fmax(gBusy / 100.0, 0.0), 1.0) : 0.0f;

    NSDictionary *mem = as_dict(snap[@"memory"]);
    double used = 0.0, total = 0.0, swap = 0.0;
    BOOL hasU = get_double(mem, @"used_mib", &used);
    BOOL hasT = get_double(mem, @"total_mib", &total);
    BOOL hasS = get_double(mem, @"swap_out_kib_s", &swap);
    _ramLabel.text = [NSString stringWithFormat:@"RAM: %@ / %@ MiB",
                                                hasU ? [NSString stringWithFormat:@"%.0f", used] : @"--",
                                                hasT ? [NSString stringWithFormat:@"%.0f", total] : @"--"];
    _ramBar.progress = (hasU && hasT && total > 0.0) ? (float)fmin(fmax(used / total, 0.0), 1.0) : 0.0f;
    double swapVal = hasS ? swap : 0.0;
    _swapLabel.text = [NSString stringWithFormat:@"Swap Out: %.0f KiB/s%@",
                                                 swapVal,
                                                 swapVal <= 0.1 ? @" (zero swap)" : @" (swap active)"];
    _swapLabel.textColor = swapVal <= 0.1
        ? [UIColor colorWithRed:0.20 green:0.84 blue:0.48 alpha:1.0]
        : [UIColor colorWithRed:0.98 green:0.57 blue:0.15 alpha:1.0];
}

@end

/* -------------------------------------------------------------------------- */
/* Ultra Island Geometry Preview View (Island Tab)                            */
/* -------------------------------------------------------------------------- */

@interface OneiOSIslandPreviewView : UIView
@property(nonatomic, copy) NSString *mode;
@property(nonatomic, assign) double topOffsetPt;
@property(nonatomic, assign) double compactScale;
@end

@implementation OneiOSIslandPreviewView

- (instancetype)initWithFrame:(CGRect)frame {
    self = [super initWithFrame:frame];
    if (self) {
        self.backgroundColor = [UIColor colorWithRed:0.08 green:0.12 blue:0.24 alpha:1.0];
        self.layer.cornerRadius = 14.0;
        self.layer.masksToBounds = YES;
        self.layer.borderWidth = 1.0;
        self.layer.borderColor = [UIColor colorWithWhite:1.0 alpha:0.16].CGColor;
        _mode = @"punch_dot";
        _topOffsetPt = kUltraDefaultTopOffset;
        _compactScale = kUltraDefaultCompactScale;
    }
    return self;
}

- (void)drawRect:(CGRect)rect {
    CGContextRef ctx = UIGraphicsGetCurrentContext();
    if (!ctx) return;

    CGFloat cx = CGRectGetMidX(rect);
    /* Reference S24 Ultra physical camera punch-hole ring */
    CGFloat holeDia = 23.0;
    CGFloat holeTop = 6.7;
    CGRect holeRect = CGRectMake(cx - holeDia * 0.5, holeTop + 10.0, holeDia, holeDia);

    /* Compute island pill matching ultra_island_geometry.c */
    double w = 126.0;
    double h = 37.0;
    double top = 11.0;
    BOOL visible = ![self.mode isEqualToString:@"off"];
    if ([self.mode isEqualToString:@"punch_dot"]) {
        double scale = fmin(fmax(self.compactScale, 0.30), 1.0);
        h = fmin(fmax(h * scale, 24.0), 1040.0);
        w = fmin(fmax(w * scale, h), 480.0);
        double minTop = fmax(0.0, 6.7 + 23.0 - h);
        top = fmin(fmax(top + self.topOffsetPt, minTop), 6.7);
    }

    if (visible) {
        CGRect pill = CGRectMake(cx - (CGFloat)w * 0.5, (CGFloat)top + 10.0, (CGFloat)w, (CGFloat)h);
        UIBezierPath *path = [UIBezierPath bezierPathWithRoundedRect:pill cornerRadius:(CGFloat)(h * 0.5)];
        [[UIColor blackColor] setFill];
        [path fill];
        [[UIColor colorWithRed:0.22 green:0.74 blue:0.97 alpha:0.65] setStroke];
        path.lineWidth = 1.25;
        [path stroke];
    }

    /* Draw punch-hole reference outline */
    UIBezierPath *hole = [UIBezierPath bezierPathWithOvalInRect:holeRect];
    [[UIColor colorWithWhite:1.0 alpha:0.45] setStroke];
    hole.lineWidth = 1.0;
    CGFloat dash[2] = { 3.0, 2.0 };
    [hole setLineDash:dash count:2 phase:0.0];
    [hole stroke];
}

@end

/* -------------------------------------------------------------------------- */
/* Tab 3: Island (Ultra Punch-Hole Dynamic Island)                            */
/* -------------------------------------------------------------------------- */

@interface OneiOSIslandViewController : OneiOSBaseTabViewController
@end

@implementation OneiOSIslandViewController {
    OneiOSIslandPreviewView *_preview;
    UISegmentedControl *_modeControl;
    UISwitch *_expandSwitch;
    UISlider *_offsetSlider;
    UILabel *_offsetValueLabel;
    UISlider *_scaleSlider;
    UILabel *_scaleValueLabel;
    UILabel *_statusLabel;
}

- (void)viewDidLoad {
    [super viewDidLoad];
    [self.contentStack addArrangedSubview:oneios_label(@"Ultra Dynamic Island", 28.0, UIFontWeightBold, UIColor.whiteColor)];
    [self.contentStack addArrangedSubview:oneios_label(@"Live SpringBoard punch-hole geometry for Galaxy S24/S25/S26 Ultra.",
                                                       13.0, UIFontWeightRegular, oneios_color_secondary())];

    /* Preview Card */
    UIStackView *prevStack = nil;
    UIVisualEffectView *prevCard = oneios_glass_card(nil, NO);
    oneios_card_stack_in(prevCard, &prevStack);
    [prevStack addArrangedSubview:oneios_label(@"PUNCH-HOLE ALIGNMENT PREVIEW", 11.0, UIFontWeightSemibold, oneios_color_accent())];
    _preview = [[OneiOSIslandPreviewView alloc] initWithFrame:CGRectZero];
    _preview.translatesAutoresizingMaskIntoConstraints = NO;
    [_preview.heightAnchor constraintEqualToConstant:76.0].active = YES;
    [prevStack addArrangedSubview:_preview];
    [prevStack addArrangedSubview:oneios_label(@"Dashed circle: S24 Ultra front camera cutout. Solid pill: compact island.",
                                               11.0, UIFontWeightRegular, oneios_color_secondary())];
    [self.contentStack addArrangedSubview:prevCard];

    /* Controls Card */
    UIStackView *ctrlStack = nil;
    UIVisualEffectView *ctrlCard = oneios_glass_card(nil, YES);
    oneios_card_stack_in(ctrlCard, &ctrlStack);
    [ctrlStack addArrangedSubview:oneios_label(@"MODE & GEOMETRY", 11.0, UIFontWeightSemibold, oneios_color_accent())];

    _modeControl = [[UISegmentedControl alloc] initWithItems:@[ @"Punch Dot", @"Off", @"Standard" ]];
    _modeControl.selectedSegmentIndex = 0;
    [_modeControl addTarget:self action:@selector(onPrefsChanged) forControlEvents:UIControlEventValueChanged];
    [ctrlStack addArrangedSubview:_modeControl];

    /* Expand on Live Activity toggle (maps to hideActive = !on in UltraIslandTweak.m) */
    UIStackView *swRow = [[UIStackView alloc] init];
    swRow.axis = UILayoutConstraintAxisHorizontal;
    swRow.alignment = UIStackViewAlignmentCenter;
    swRow.distribution = UIStackViewDistributionEqualSpacing;
    [swRow addArrangedSubview:oneios_label(@"Show Active Live Activities", 14.0, UIFontWeightMedium, UIColor.whiteColor)];
    _expandSwitch = [[UISwitch alloc] init];
    _expandSwitch.on = YES;
    _expandSwitch.onTintColor = oneios_color_accent();
    [_expandSwitch addTarget:self action:@selector(onPrefsChanged) forControlEvents:UIControlEventValueChanged];
    [swRow addArrangedSubview:_expandSwitch];
    [ctrlStack addArrangedSubview:swRow];

    /* Top Offset slider (-10.0 .. +8.0 pt) */
    UIStackView *offHead = [[UIStackView alloc] init];
    offHead.axis = UILayoutConstraintAxisHorizontal;
    offHead.distribution = UIStackViewDistributionEqualSpacing;
    [offHead addArrangedSubview:oneios_label(@"Top Offset (topOffsetPt)", 13.5, UIFontWeightMedium, UIColor.whiteColor)];
    _offsetValueLabel = oneios_mono_label(@"-5.5 pt", 13.5, UIFontWeightSemibold, oneios_color_accent());
    [offHead addArrangedSubview:_offsetValueLabel];
    [ctrlStack addArrangedSubview:offHead];

    _offsetSlider = [[UISlider alloc] init];
    _offsetSlider.minimumValue = -10.0f;
    _offsetSlider.maximumValue = 8.0f;
    _offsetSlider.value = (float)kUltraDefaultTopOffset;
    _offsetSlider.minimumTrackTintColor = oneios_color_accent();
    [_offsetSlider addTarget:self action:@selector(onSliderLive) forControlEvents:UIControlEventValueChanged];
    [_offsetSlider addTarget:self action:@selector(onPrefsChanged) forControlEvents:UIControlEventTouchUpInside | UIControlEventTouchUpOutside];
    [ctrlStack addArrangedSubview:_offsetSlider];

    /* Compact Scale slider (0.30 .. 1.00x) */
    UIStackView *scHead = [[UIStackView alloc] init];
    scHead.axis = UILayoutConstraintAxisHorizontal;
    scHead.distribution = UIStackViewDistributionEqualSpacing;
    [scHead addArrangedSubview:oneios_label(@"Compact Scale (compactScale)", 13.5, UIFontWeightMedium, UIColor.whiteColor)];
    _scaleValueLabel = oneios_mono_label(@"0.50x", 13.5, UIFontWeightSemibold, oneios_color_accent());
    [scHead addArrangedSubview:_scaleValueLabel];
    [ctrlStack addArrangedSubview:scHead];

    _scaleSlider = [[UISlider alloc] init];
    _scaleSlider.minimumValue = 0.30f;
    _scaleSlider.maximumValue = 1.00f;
    _scaleSlider.value = (float)kUltraDefaultCompactScale;
    _scaleSlider.minimumTrackTintColor = oneios_color_accent();
    [_scaleSlider addTarget:self action:@selector(onSliderLive) forControlEvents:UIControlEventValueChanged];
    [_scaleSlider addTarget:self action:@selector(onPrefsChanged) forControlEvents:UIControlEventTouchUpInside | UIControlEventTouchUpOutside];
    [ctrlStack addArrangedSubview:_scaleSlider];

    /* Preset Buttons */
    UIStackView *btnRow = [[UIStackView alloc] init];
    btnRow.axis = UILayoutConstraintAxisHorizontal;
    btnRow.distribution = UIStackViewDistributionFillEqually;
    btnRow.spacing = 10.0;

    UIButton *resetBtn = [UIButton buttonWithType:UIButtonTypeSystem];
    [resetBtn setTitle:@"Reset S24 Ultra Default" forState:UIControlStateNormal];
    [resetBtn setTitleColor:UIColor.whiteColor forState:UIControlStateNormal];
    resetBtn.titleLabel.font = [UIFont systemFontOfSize:13.5 weight:UIFontWeightSemibold];
    resetBtn.backgroundColor = [oneios_color_indigo() colorWithAlphaComponent:0.85];
    resetBtn.layer.cornerRadius = 11.0;
    [resetBtn.heightAnchor constraintEqualToConstant:42.0].active = YES;
    [resetBtn addTarget:self action:@selector(onResetS24Ultra) forControlEvents:UIControlEventTouchUpInside];

    UIButton *stockBtn = [UIButton buttonWithType:UIButtonTypeSystem];
    [stockBtn setTitle:@"Stock iPhone" forState:UIControlStateNormal];
    [stockBtn setTitleColor:UIColor.whiteColor forState:UIControlStateNormal];
    stockBtn.titleLabel.font = [UIFont systemFontOfSize:13.5 weight:UIFontWeightSemibold];
    stockBtn.backgroundColor = [UIColor colorWithWhite:1.0 alpha:0.14];
    stockBtn.layer.cornerRadius = 11.0;
    [stockBtn.heightAnchor constraintEqualToConstant:42.0].active = YES;
    [stockBtn addTarget:self action:@selector(onStockPreset) forControlEvents:UIControlEventTouchUpInside];

    [btnRow addArrangedSubview:resetBtn];
    [btnRow addArrangedSubview:stockBtn];
    [ctrlStack addArrangedSubview:btnRow];

    _statusLabel = oneios_label(@"Loaded com.oneios.island.plist", 11.5, UIFontWeightRegular, oneios_color_secondary());
    [ctrlStack addArrangedSubview:_statusLabel];
    [self.contentStack addArrangedSubview:ctrlCard];

    [self loadPreferences];
}

- (NSString *)selectedModeString {
    switch (_modeControl.selectedSegmentIndex) {
        case 1: return @"off";
        case 2: return @"standard";
        default: return @"punch_dot";
    }
}

- (void)syncPreviewAndLabels {
    double offset = round((double)_offsetSlider.value * 2.0) / 2.0;
    double scale = round((double)_scaleSlider.value * 100.0) / 100.0;
    _offsetValueLabel.text = [NSString stringWithFormat:@"%+.1f pt", offset];
    _scaleValueLabel.text = [NSString stringWithFormat:@"%.2fx", scale];
    _preview.mode = [self selectedModeString];
    _preview.topOffsetPt = offset;
    _preview.compactScale = scale;
    [_preview setNeedsDisplay];
}

- (void)loadPreferences {
    NSDictionary *plist = [NSDictionary dictionaryWithContentsOfFile:kOneiOSIslandPlistPath];
    NSString *mode = as_string(plist[@"mode"]) ?: @"punch_dot";
    if ([mode isEqualToString:@"off"]) {
        _modeControl.selectedSegmentIndex = 1;
    } else if ([mode isEqualToString:@"standard"]) {
        _modeControl.selectedSegmentIndex = 2;
    } else {
        _modeControl.selectedSegmentIndex = 0;
    }
    double offset = kUltraDefaultTopOffset;
    double scale = kUltraDefaultCompactScale;
    BOOL hideActive = NO;
    get_double(plist, @"topOffsetPt", &offset);
    get_double(plist, @"compactScale", &scale);
    get_bool(plist, @"hideActive", &hideActive);

    _offsetSlider.value = (float)fmin(fmax(offset, -10.0), 8.0);
    _scaleSlider.value = (float)fmin(fmax(scale, 0.30), 1.00);
    _expandSwitch.on = !hideActive;
    [self syncPreviewAndLabels];
    _statusLabel.text = plist ? @"Loaded /private/var/mobile/Library/Preferences/com.oneios.island.plist"
                              : @"Using S24 Ultra defaults (plist will be created on save)";
}

- (void)onSliderLive {
    [self syncPreviewAndLabels];
}

- (void)onPrefsChanged {
    [self syncPreviewAndLabels];
    [self savePreferences];
}

- (void)onResetS24Ultra {
    _modeControl.selectedSegmentIndex = 0;
    _offsetSlider.value = (float)kUltraDefaultTopOffset;
    _scaleSlider.value = (float)kUltraDefaultCompactScale;
    _expandSwitch.on = YES;
    [self syncPreviewAndLabels];
    [self savePreferences];
}

- (void)onStockPreset {
    _modeControl.selectedSegmentIndex = 2;
    _offsetSlider.value = 0.0f;
    _scaleSlider.value = 1.0f;
    _expandSwitch.on = YES;
    [self syncPreviewAndLabels];
    [self savePreferences];
}

- (void)savePreferences {
    double offset = round((double)_offsetSlider.value * 2.0) / 2.0;
    double scale = round((double)_scaleSlider.value * 100.0) / 100.0;
    BOOL expand = _expandSwitch.on;
    NSString *mode = [self selectedModeString];
    int64_t nowMs = (int64_t)llround([[NSDate date] timeIntervalSince1970] * 1000.0);

    NSDictionary *dict = @{
        @"schemaVersion" : @1,
        @"mode" : mode,
        @"topOffsetPt" : @(offset),
        @"compactScale" : @(scale),
        @"hideActive" : @(!expand),
        @"expandOnLiveActivity" : @(expand),
        @"deviceProfile" : [mode isEqualToString:@"standard"] ? @"iphone18_2" : @"samsung_ultra",
        @"updatedAtMs" : @(nowMs),
    };

    NSError *err = nil;
    NSData *xmlData = [NSPropertyListSerialization dataWithPropertyList:dict
                                                                 format:NSPropertyListXMLFormat_v1_0
                                                                options:0
                                                                  error:&err];
    if (!xmlData) {
        _statusLabel.text = [NSString stringWithFormat:@"Plist serialize error: %@", err.localizedDescription];
        return;
    }

    NSString *parent = [kOneiOSIslandPlistPath stringByDeletingLastPathComponent];
    [[NSFileManager defaultManager] createDirectoryAtPath:parent
                              withIntermediateDirectories:YES
                                               attributes:nil
                                                    error:nil];

    NSString *writeErr = nil;
    BOOL wrote = oneios_atomic_write_data(kOneiOSIslandPlistPath, xmlData, &writeErr);
    uint32_t notifyStatus = notify_post(kOneiOSIslandNotifyName);
    if (wrote) {
        _statusLabel.text = [NSString stringWithFormat:@"Saved com.oneios.island.plist & notified SpringBoard (%s, status=%u)",
                                                       kOneiOSIslandNotifyName, notifyStatus];
    } else {
        _statusLabel.text = [NSString stringWithFormat:@"Save failed: %@ (notify=%u)",
                                                       writeErr ?: @"unknown error", notifyStatus];
    }
}

@end

/* -------------------------------------------------------------------------- */
/* Tab 4: Logs                                                                */
/* -------------------------------------------------------------------------- */

@interface OneiOSLogsViewController : UIViewController
@end

@implementation OneiOSLogsViewController {
    CAGradientLayer *_bgGradient;
    UITextView *_textView;
    UILabel *_metaLabel;
    NSString *_lastLogText;
}

- (void)viewDidLoad {
    [super viewDidLoad];
    self.view.backgroundColor = [UIColor colorWithRed:0.04 green:0.06 blue:0.11 alpha:1.0];

    CAGradientLayer *grad = [CAGradientLayer layer];
    grad.colors = @[
        (id)[UIColor colorWithRed:0.06 green:0.09 blue:0.18 alpha:1.0].CGColor,
        (id)[UIColor colorWithRed:0.03 green:0.04 blue:0.08 alpha:1.0].CGColor,
    ];
    grad.frame = self.view.bounds;
    [self.view.layer insertSublayer:grad atIndex:0];
    _bgGradient = grad;

    UILabel *title = oneios_label(@"Session Logs", 28.0, UIFontWeightBold, UIColor.whiteColor);
    _metaLabel = oneios_label(@"/private/var/run/oneios/recent.log", 12.0, UIFontWeightRegular, oneios_color_secondary());

    UIButton *refreshBtn = [UIButton buttonWithType:UIButtonTypeSystem];
    refreshBtn.translatesAutoresizingMaskIntoConstraints = NO;
    [refreshBtn setTitle:@"Refresh" forState:UIControlStateNormal];
    [refreshBtn setTitleColor:UIColor.whiteColor forState:UIControlStateNormal];
    refreshBtn.titleLabel.font = [UIFont systemFontOfSize:14.0 weight:UIFontWeightSemibold];
    refreshBtn.backgroundColor = [oneios_color_indigo() colorWithAlphaComponent:0.85];
    refreshBtn.layer.cornerRadius = 10.0;
    [refreshBtn.heightAnchor constraintEqualToConstant:36.0].active = YES;
    [refreshBtn addTarget:self action:@selector(reloadLogs) forControlEvents:UIControlEventTouchUpInside];

    UIButton *copyBtn = [UIButton buttonWithType:UIButtonTypeSystem];
    copyBtn.translatesAutoresizingMaskIntoConstraints = NO;
    [copyBtn setTitle:@"Copy" forState:UIControlStateNormal];
    [copyBtn setTitleColor:UIColor.whiteColor forState:UIControlStateNormal];
    copyBtn.titleLabel.font = [UIFont systemFontOfSize:14.0 weight:UIFontWeightSemibold];
    copyBtn.backgroundColor = [UIColor colorWithWhite:1.0 alpha:0.16];
    copyBtn.layer.cornerRadius = 10.0;
    [copyBtn.heightAnchor constraintEqualToConstant:36.0].active = YES;
    [copyBtn addTarget:self action:@selector(copyLogs) forControlEvents:UIControlEventTouchUpInside];

    UIStackView *buttons = [[UIStackView alloc] initWithArrangedSubviews:@[ refreshBtn, copyBtn ]];
    buttons.translatesAutoresizingMaskIntoConstraints = NO;
    buttons.axis = UILayoutConstraintAxisHorizontal;
    buttons.distribution = UIStackViewDistributionFillEqually;
    buttons.spacing = 10.0;

    UIVisualEffectView *logCard = oneios_glass_card(nil, NO);
    _textView = [[UITextView alloc] init];
    _textView.translatesAutoresizingMaskIntoConstraints = NO;
    _textView.editable = NO;
    _textView.selectable = YES;
    _textView.backgroundColor = UIColor.clearColor;
    _textView.textColor = [UIColor colorWithWhite:0.93 alpha:1.0];
    _textView.font = [UIFont monospacedSystemFontOfSize:11.5 weight:UIFontWeightRegular];
    _textView.textContainerInset = UIEdgeInsetsMake(12.0, 10.0, 12.0, 10.0);
    [logCard.contentView addSubview:_textView];

    [self.view addSubview:title];
    [self.view addSubview:_metaLabel];
    [self.view addSubview:buttons];
    [self.view addSubview:logCard];

    UILayoutGuide *safe = self.view.safeAreaLayoutGuide;
    [NSLayoutConstraint activateConstraints:@[
        [title.topAnchor constraintEqualToAnchor:safe.topAnchor constant:16.0],
        [title.leadingAnchor constraintEqualToAnchor:self.view.leadingAnchor constant:16.0],
        [title.trailingAnchor constraintEqualToAnchor:self.view.trailingAnchor constant:-16.0],

        [_metaLabel.topAnchor constraintEqualToAnchor:title.bottomAnchor constant:4.0],
        [_metaLabel.leadingAnchor constraintEqualToAnchor:self.view.leadingAnchor constant:16.0],
        [_metaLabel.trailingAnchor constraintEqualToAnchor:self.view.trailingAnchor constant:-16.0],

        [buttons.topAnchor constraintEqualToAnchor:_metaLabel.bottomAnchor constant:12.0],
        [buttons.leadingAnchor constraintEqualToAnchor:self.view.leadingAnchor constant:16.0],
        [buttons.trailingAnchor constraintEqualToAnchor:self.view.trailingAnchor constant:-16.0],

        [logCard.topAnchor constraintEqualToAnchor:buttons.bottomAnchor constant:12.0],
        [logCard.leadingAnchor constraintEqualToAnchor:self.view.leadingAnchor constant:16.0],
        [logCard.trailingAnchor constraintEqualToAnchor:self.view.trailingAnchor constant:-16.0],
        [logCard.bottomAnchor constraintEqualToAnchor:safe.bottomAnchor constant:-14.0],

        [_textView.topAnchor constraintEqualToAnchor:logCard.contentView.topAnchor],
        [_textView.bottomAnchor constraintEqualToAnchor:logCard.contentView.bottomAnchor],
        [_textView.leadingAnchor constraintEqualToAnchor:logCard.contentView.leadingAnchor],
        [_textView.trailingAnchor constraintEqualToAnchor:logCard.contentView.trailingAnchor],
    ]];

    [self reloadLogs];
}

- (void)viewWillAppear:(BOOL)animated {
    [super viewWillAppear:animated];
    [self reloadLogs];
}

- (void)viewDidLayoutSubviews {
    [super viewDidLayoutSubviews];
    _bgGradient.frame = self.view.bounds;
}

- (UIStatusBarStyle)preferredStatusBarStyle {
    return UIStatusBarStyleLightContent;
}

- (void)reloadLogs {
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
        NSFileHandle *fh = [NSFileHandle fileHandleForReadingAtPath:kOneiOSRecentLogPath];
        NSString *text = nil;
        if (fh) {
            unsigned long long size = [fh seekToEndOfFile];
            const unsigned long long maxBytes = 65536ULL;
            [fh seekToFileOffset:(size > maxBytes) ? (size - maxBytes) : 0ULL];
            NSData *data = [fh readDataToEndOfFile];
            [fh closeFile];
            if (data.length > 0) {
                text = [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding];
                if (!text) {
                    text = [[NSString alloc] initWithData:data encoding:NSISOLatin1StringEncoding];
                }
            }
        }
        dispatch_async(dispatch_get_main_queue(), ^{
            if (text.length > 0) {
                self->_lastLogText = text;
                self->_textView.text = text;
                NSUInteger lines = [text componentsSeparatedByCharactersInSet:[NSCharacterSet newlineCharacterSet]].count;
                self->_metaLabel.text = [NSString stringWithFormat:@"%@  (%lu lines)", kOneiOSRecentLogPath, (unsigned long)lines];
                if (self->_textView.text.length > 0) {
                    [self->_textView scrollRangeToVisible:NSMakeRange(self->_textView.text.length - 1, 1)];
                }
            } else {
                self->_lastLogText = @"";
                self->_textView.text = @"No log entries yet.\n\nWaiting for /private/var/run/oneios/recent.log from the OneiOS host bridge.";
                self->_metaLabel.text = [NSString stringWithFormat:@"%@  (empty)", kOneiOSRecentLogPath];
            }
        });
    });
}

- (void)copyLogs {
    if (_lastLogText.length > 0) {
        UIPasteboard.generalPasteboard.string = _lastLogText;
        _metaLabel.text = @"Copied recent.log to clipboard.";
    } else {
        _metaLabel.text = @"Nothing to copy.";
    }
}

@end

/* -------------------------------------------------------------------------- */
/* AppDelegate & Main Entry Point                                             */
/* -------------------------------------------------------------------------- */

@interface OneiOSAppDelegate : UIResponder <UIApplicationDelegate>
@property(nonatomic, strong) UIWindow *window;
@end

@implementation OneiOSAppDelegate

- (UITabBarItem *)makeTabItem:(NSString *)title symbol:(NSString *)symbol tag:(NSInteger)tag {
    UIImage *img = [UIImage systemImageNamed:symbol];
    return [[UITabBarItem alloc] initWithTitle:title image:img tag:tag];
}

- (BOOL)application:(UIApplication *)application didFinishLaunchingWithOptions:(NSDictionary *)launchOptions {
    (void)application;
    (void)launchOptions;
    signal(SIGPIPE, SIG_IGN);

    [[OneiOSTelemetryStore sharedStore] start];

    OneiOSOverviewViewController *overviewVC = [[OneiOSOverviewViewController alloc] init];
    overviewVC.tabBarItem = [self makeTabItem:@"Overview" symbol:@"gauge.with.dots.needle.67percent" tag:0];

    OneiOSThermalsViewController *thermalsVC = [[OneiOSThermalsViewController alloc] init];
    thermalsVC.tabBarItem = [self makeTabItem:@"Thermals" symbol:@"thermometer.medium" tag:1];

    OneiOSIslandViewController *islandVC = [[OneiOSIslandViewController alloc] init];
    islandVC.tabBarItem = [self makeTabItem:@"Island" symbol:@"capsule.fill" tag:2];

    OneiOSLogsViewController *logsVC = [[OneiOSLogsViewController alloc] init];
    logsVC.tabBarItem = [self makeTabItem:@"Logs" symbol:@"doc.text.magnifyingglass" tag:3];

    UITabBarController *tabs = [[UITabBarController alloc] init];
    tabs.viewControllers = @[ overviewVC, thermalsVC, islandVC, logsVC ];
    tabs.tabBar.tintColor = oneios_color_accent();
    tabs.tabBar.unselectedItemTintColor = [UIColor colorWithWhite:0.65 alpha:1.0];

    UITabBarAppearance *appearance = [[UITabBarAppearance alloc] init];
    [appearance configureWithDefaultBackground];
    appearance.backgroundColor = [UIColor colorWithRed:0.05 green:0.07 blue:0.14 alpha:0.86];
    tabs.tabBar.standardAppearance = appearance;
    if ([tabs.tabBar respondsToSelector:@selector(setScrollEdgeAppearance:)]) {
        tabs.tabBar.scrollEdgeAppearance = appearance;
    }

    UIWindowScene *activeScene = nil;
    for (UIScene *scene in application.connectedScenes) {
        if ([scene isKindOfClass:[UIWindowScene class]]) {
            activeScene = (UIWindowScene *)scene;
            break;
        }
    }
    if (activeScene) {
        self.window = [[UIWindow alloc] initWithWindowScene:activeScene];
    } else {
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
        CGRect bounds = UIScreen.mainScreen.bounds;
        self.window = [[UIWindow alloc] initWithFrame:bounds];
#pragma clang diagnostic pop
    }
    self.window.overrideUserInterfaceStyle = UIUserInterfaceStyleDark;
    self.window.tintColor = oneios_color_accent();
    self.window.rootViewController = tabs;
    [self.window makeKeyAndVisible];
    return YES;
}

@end

int main(int argc, char *argv[]) {
    @autoreleasepool {
        return UIApplicationMain(argc, argv, nil, NSStringFromClass([OneiOSAppDelegate class]));
    }
}
