/* SPDX-License-Identifier: MIT */
#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <notify.h>
#import <objc/runtime.h>

#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#include "ultra_island_geometry.h"

static NSString *const kOneiOSIslandPrefsPath = @"/private/var/mobile/Library/Preferences/com.oneios.island.plist";
static const struct sockaddr_un kIslandWake = {
    .sun_len = sizeof(struct sockaddr_un), .sun_family = AF_UNIX,
    .sun_path = "/private/var/mobile/Library/Preferences/.oneios-island.sock",
};
static const char *const kOneiOSIslandNotifyName = "org.oneios.island.changed";

typedef void (*RectSetter)(UIView *, SEL, CGRect);
typedef void (*AlphaSetter)(UIView *, SEL, CGFloat);
typedef void (*ObjectSetter)(UIView *, SEL, id);
typedef id (*ObjectGetter)(id, SEL);
typedef void (*LayoutMethod)(id, SEL);

@interface OneiOSIslandState : NSObject
@property(nonatomic) CGRect stockFrame;
@property(nonatomic) CGFloat stockAlpha;
@property(nonatomic) NSUInteger settingFrame;
@property(nonatomic) BOOL compactFrame;
@property(nonatomic) BOOL hiddenAlpha;
@property(nonatomic) BOOL curtain;
@property(nonatomic, weak) UIViewController *controller;
@end

@implementation OneiOSIslandState
@end

static RectSetter originalFrame;
static RectSetter originalCurtainFrame;
static AlphaSetter originalCurtainAlpha;
static RectSetter originalBounds;
static AlphaSetter originalAlpha;
static ObjectSetter originalElement;
static LayoutMethod originalLayout;
static ObjectGetter primaryView;
static ObjectGetter currentElement;
static ObjectGetter outgoingElement;
static NSHashTable<UIView *> *trackedViews;
static UIViewController *layoutController;
static Class containerClass;
static BOOL reportedCompact;
static ultra_island_preferences preferences;
static char stateKey;
static int notifyToken = NOTIFY_TOKEN_INVALID;
static dispatch_source_t wakeSource;
static struct timespec lastPlistMtime;
static ino_t lastPlistIno;
static off_t lastPlistSize;
static BOOL hasLastPlistStat;

static OneiOSIslandState *stateFor(UIView *view)
{
    return view ? objc_getAssociatedObject(view, &stateKey) : nil;
}

static OneiOSIslandState *track(UIView *view, UIViewController *controller, BOOL curtain)
{
    OneiOSIslandState *state = stateFor(view);
    if (!state) {
        state = [OneiOSIslandState new];
        state.stockFrame = view.frame;
        state.stockAlpha = view.alpha;
        state.curtain = curtain;
        objc_setAssociatedObject(view, &stateKey, state, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
        [trackedViews addObject:view];
    }
    if (state.controller != controller)
        state.controller = controller;
    return state;
}

static UIView *primaryFor(UIViewController *controller)
{
    UIView *view = controller ? primaryView(controller, sel_registerName("_primaryContainerView")) : nil;
    return [view isKindOfClass:containerClass] ? view : nil;
}

static ultra_island_layout layoutFor(UIView *view, OneiOSIslandState *state)
{
    CGRect stock = state.stockFrame;
    ultra_island_rect local = {stock.origin.x, stock.origin.y, stock.size.width, stock.size.height};
    ultra_island_layout stockLayout = {local, state.stockAlpha};
    if (preferences.mode == ULTRA_ISLAND_STANDARD)
        return stockLayout;

    // Both curtains belong to the controller, even when its ordered container list is empty.
    UIView *primary = state.curtain ? primaryFor(state.controller) : view;
    BOOL active = primary && (currentElement(primary, @selector(elementViewController)) != nil ||
        outgoingElement(primary, @selector(outgoingElementViewController)) != nil);
    if (active && !preferences.hide_active)
        return stockLayout;

    UIView *parent = view.superview;
    id<UICoordinateSpace> space = view.window.windowScene.screen.coordinateSpace;
    if (!space || !parent || !CGAffineTransformIsIdentity(view.transform))
        return stockLayout;

    CGRect viewport = space.bounds;
    if (preferences.mode == ULTRA_ISLAND_OFF)
        return ultra_island_compute(viewport.size.width, viewport.size.height,
            local, state.stockAlpha, active, preferences);
    CGRect inWindow = CGRectOffset([parent convertRect:stock toCoordinateSpace:space],
        -CGRectGetMinX(viewport), -CGRectGetMinY(viewport));
    ultra_island_rect input = {inWindow.origin.x, inWindow.origin.y, inWindow.size.width, inWindow.size.height};
    ultra_island_layout result = ultra_island_compute(viewport.size.width, viewport.size.height,
        input, state.stockAlpha, active, preferences);
    CGRect modified = CGRectMake(result.frame.x, result.frame.y, result.frame.width, result.frame.height);
    if (CGRectEqualToRect(inWindow, modified))
        return (ultra_island_layout){local, result.alpha};
    modified = CGRectOffset(modified, CGRectGetMinX(viewport), CGRectGetMinY(viewport));
    CGRect inParent = [parent convertRect:modified fromCoordinateSpace:space];
    result.frame = (ultra_island_rect){inParent.origin.x, inParent.origin.y,
        inParent.size.width, inParent.size.height};
    return result;
}

static CGRect layoutFrame(ultra_island_layout layout)
{
    return CGRectMake(layout.frame.x, layout.frame.y, layout.frame.width, layout.frame.height);
}

static void reportFrame(UIView *view, OneiOSIslandState *state)
{
    if (reportedCompact || !state.compactFrame || CGRectEqualToRect(view.frame, state.stockFrame))
        return;
    id<UICoordinateSpace> space = view.window.windowScene.screen.coordinateSpace;
    if (!space)
        return;
    CGRect actual = [view.superview convertRect:view.frame toCoordinateSpace:space];
    reportedCompact = YES;
    NSLog(@"oneios-island: compact %@ %.1fx%.1f pt at y=%.1f on %.0fx%.0f pt", NSStringFromClass(view.class),
        actual.size.width, actual.size.height, CGRectGetMinY(actual) - CGRectGetMinY(space.bounds),
        space.bounds.size.width, space.bounds.size.height);
}

static void apply(UIView *view, OneiOSIslandState *state)
{
    if (!state || state.settingFrame)
        return;
    ultra_island_layout layout = layoutFor(view, state);
    CGRect frame = layoutFrame(layout);
    BOOL compact = !CGRectEqualToRect(frame, state.stockFrame);
    BOOL hidden = layout.alpha != state.stockAlpha;
    BOOL changed = NO;
    state.settingFrame++;
    if ((compact || state.compactFrame) && !CGRectEqualToRect(view.frame, frame)) {
        (state.curtain ? originalCurtainFrame : originalFrame)(view, @selector(setFrame:), frame);
        changed = YES;
    }
    if ((hidden || state.hiddenAlpha) && view.alpha != layout.alpha) {
        (state.curtain ? originalCurtainAlpha : originalAlpha)(view, @selector(setAlpha:), layout.alpha);
        changed = YES;
    }
    state.compactFrame = compact;
    state.hiddenAlpha = hidden;
    if (changed) {
        [view setNeedsLayout];
    }
    reportFrame(view, state);
    state.settingFrame--;
}

static void adjustFrame(UIView *view, SEL cmd, CGRect frame, RectSetter setter, OneiOSIslandState *state)
{
    if (!state || state.settingFrame) {
        setter(view, cmd, frame);
        return;
    }
    state.stockFrame = frame;
    CGRect adjusted = layoutFrame(layoutFor(view, state));
    state.settingFrame++;
    setter(view, cmd, adjusted);
    state.compactFrame = !CGRectEqualToRect(frame, adjusted);
    reportFrame(view, state);
    state.settingFrame--;
}

static void setFrame(UIView *view, SEL cmd, CGRect frame)
{
    adjustFrame(view, cmd, frame, originalFrame, stateFor(view));
}

static void setCurtainFrame(UIView *view, SEL cmd, CGRect frame)
{
    // 24B156 sets the regular and high-level curtain frames during host layout.
    // Neither is a container, and the high-level curtain can live in a second window.
    OneiOSIslandState *state = layoutController ? track(view, layoutController, YES) : stateFor(view);
    adjustFrame(view, cmd, frame, originalCurtainFrame, state);
    if (state && (preferences.mode == ULTRA_ISLAND_OFF || state.hiddenAlpha))
        apply(view, state);
}

static void setBounds(UIView *view, SEL cmd, CGRect bounds)
{
    OneiOSIslandState *state = stateFor(view);
    if (!state || state.settingFrame || !CGAffineTransformIsIdentity(view.transform)) {
        originalBounds(view, cmd, bounds);
        return;
    }

    if (CGSizeEqualToSize(view.bounds.size, bounds.size)) {
        originalBounds(view, cmd, bounds);
        return;
    }

    // UIKit holds the view's center fixed when a caller changes its bounds.
    CGRect stock = state.stockFrame;
    stock.origin.x += (stock.size.width - bounds.size.width) * 0.5;
    stock.origin.y += (stock.size.height - bounds.size.height) * 0.5;
    stock.size = bounds.size;
    state.stockFrame = stock;
    ultra_island_layout layout = layoutFor(view, state);
    state.settingFrame++;
    bounds.size = CGSizeMake(layout.frame.width, layout.frame.height);
    originalBounds(view, cmd, bounds);
    CGRect frame = layoutFrame(layout);
    BOOL compact = !CGRectEqualToRect(frame, stock);
    if (compact || state.compactFrame) {
        if (!CGRectEqualToRect(view.frame, frame))
            originalFrame(view, @selector(setFrame:), frame);
    } else {
        state.stockFrame = view.frame;
    }
    state.compactFrame = compact;
    reportFrame(view, state);
    state.settingFrame--;
}

static void adjustAlpha(UIView *view, SEL cmd, CGFloat alpha, AlphaSetter setter)
{
    OneiOSIslandState *state = stateFor(view);
    if (state && !state.settingFrame) {
        state.stockAlpha = alpha;
        if (preferences.mode == ULTRA_ISLAND_OFF)
            alpha = layoutFor(view, state).alpha;
        state.hiddenAlpha = alpha != state.stockAlpha;
    }
    setter(view, cmd, alpha);
}

static void setAlpha(UIView *view, SEL cmd, CGFloat alpha)
{
    adjustAlpha(view, cmd, alpha, originalAlpha);
}

static void setCurtainAlpha(UIView *view, SEL cmd, CGFloat alpha)
{
    adjustAlpha(view, cmd, alpha, originalCurtainAlpha);
}

static void setElement(UIView *view, SEL cmd, id element)
{
    OneiOSIslandState *state = stateFor(view);
    BOOL changed = state && currentElement(view, @selector(elementViewController)) != element;
    originalElement(view, cmd, element);
    apply(view, state);
    if (changed && !layoutController)
        [state.controller.viewIfLoaded setNeedsLayout];
}

static void willLayout(id controller, SEL cmd)
{
    UIViewController *previous = layoutController;
    layoutController = controller;
    originalLayout(controller, cmd);
    layoutController = previous;
    // hostWillPerformLayout can create or replace the primary during the original call.
    UIView *view = primaryFor(controller);
    if (view)
        apply(view, track(view, controller, NO));
}

static BOOL recordPlistStat(void)
{
    struct stat st;
    if (stat(kOneiOSIslandPrefsPath.fileSystemRepresentation, &st) != 0) {
        BOOL changed = hasLastPlistStat;
        hasLastPlistStat = NO;
        return changed;
    }
    BOOL changed = !hasLastPlistStat ||
        st.st_ino != lastPlistIno ||
        st.st_size != lastPlistSize ||
        st.st_mtimespec.tv_sec != lastPlistMtime.tv_sec ||
        st.st_mtimespec.tv_nsec != lastPlistMtime.tv_nsec;
    lastPlistIno = st.st_ino;
    lastPlistSize = st.st_size;
    lastPlistMtime = st.st_mtimespec;
    hasLastPlistStat = YES;
    return changed;
}

static void reloadPreferences(NSString *source)
{
    if (![NSThread isMainThread]) {
        dispatch_async(dispatch_get_main_queue(), ^{ reloadPreferences(source); });
        return;
    }

    if (!recordPlistStat() && ![source isEqualToString:@"init"])
        return;
    NSURL *url = [NSURL fileURLWithPath:kOneiOSIslandPrefsPath];
    NSError *readErr = nil;
    NSDictionary *plist = [NSDictionary dictionaryWithContentsOfURL:url error:&readErr];
    preferences = (ultra_island_preferences){
        ULTRA_ISLAND_PUNCH_DOT, ULTRA_ISLAND_DEFAULT_OFFSET, ULTRA_ISLAND_DEFAULT_SCALE, false,
    };
    id mode = plist[@"mode"];
    if ([mode isEqual:@"off"])
        preferences.mode = ULTRA_ISLAND_OFF;
    else if ([mode isEqual:@"standard"])
        preferences.mode = ULTRA_ISLAND_STANDARD;
    NSNumber *offset = plist[@"topOffsetPt"];
    NSNumber *scale = plist[@"compactScale"];
    NSNumber *hideActive = plist[@"hideActive"];
    if ([offset isKindOfClass:[NSNumber class]])
        preferences.top_offset_pt = offset.doubleValue;
    if ([scale isKindOfClass:[NSNumber class]])
        preferences.compact_scale = scale.doubleValue;
    if ([hideActive isKindOfClass:[NSNumber class]])
        preferences.hide_active = hideActive.boolValue;
    else if ([plist[@"expandOnLiveActivity"] isKindOfClass:[NSNumber class]])
        preferences.hide_active = ![plist[@"expandOnLiveActivity"] boolValue];

    reportedCompact = NO;
    NSArray<UIView *> *views = trackedViews.allObjects;
    for (UIView *view in views) {
        OneiOSIslandState *state = stateFor(view);
        apply(view, state);
        [state.controller.viewIfLoaded setNeedsLayout];
    }

    NSLog(@"oneios-island: preferences reloaded (%@) mode=%@ offset=%.2f scale=%.2f hideActive=%d views=%lu plist=%@",
        source ?: @"unknown",
        preferences.mode == ULTRA_ISLAND_STANDARD ? @"standard" :
            (preferences.mode == ULTRA_ISLAND_OFF ? @"off" : @"punch_dot"),
        preferences.top_offset_pt, preferences.compact_scale, preferences.hide_active,
        (unsigned long)views.count,
        plist ? @"ok" : (readErr ? readErr.localizedDescription : @"defaults"));
}

static void installWakeSocket(void)
{
    // iKernel implements socket readability but does not deliver EVFILT_VNODE.
    // The datagram is only a wakeup. Never accept settings from the sender.
    int fd = socket(AF_UNIX, SOCK_DGRAM, 0);
    if (fd < 0)
        return;
    struct stat st;
    if (lstat(kIslandWake.sun_path, &st) == 0 && S_ISSOCK(st.st_mode) && st.st_uid == geteuid())
        unlink(kIslandWake.sun_path);
    if (fcntl(fd, F_SETFL, O_NONBLOCK) < 0 || fcntl(fd, F_SETFD, FD_CLOEXEC) < 0 ||
        bind(fd, (const struct sockaddr *)&kIslandWake, sizeof(kIslandWake)) < 0) {
        close(fd);
        return;
    }
    chmod(kIslandWake.sun_path, 0600);
    dispatch_source_t src = dispatch_source_create(DISPATCH_SOURCE_TYPE_READ, (uintptr_t)fd, 0,
        dispatch_get_main_queue());
    if (!src) {
        unlink(kIslandWake.sun_path);
        close(fd);
        return;
    }
    dispatch_source_set_event_handler(src, ^{
        char byte;
        while (recv(fd, &byte, sizeof(byte), MSG_DONTWAIT) >= 0) {}
        reloadPreferences(@"socket");
    });
    dispatch_source_set_cancel_handler(src, ^{ close(fd); });
    wakeSource = src;
    dispatch_resume(src);
}

static Method checkedMethod(Class cls, SEL selector, const char *result, const char *argument)
{
    if (!cls)
        return NULL;
    Method method = class_getInstanceMethod(cls, selector);
    if (!method || method_getNumberOfArguments(method) != (argument ? 3 : 2))
        return NULL;
    char returnType[128];
    method_getReturnType(method, returnType, sizeof returnType);
    if (strcmp(returnType, result) != 0)
        return NULL;
    if (argument) {
        char argumentType[128];
        method_getArgumentType(method, 2, argumentType, sizeof argumentType);
        if (strcmp(argumentType, argument) != 0)
            return NULL;
    }
    return method;
}

/* Replace on the named class even when UIKit supplies the original method. */
static void installMethod(Class cls, SEL selector, Method method, IMP replacement)
{
    class_replaceMethod(cls, selector, replacement, method_getTypeEncoding(method));
}

static void installHooks(void)
{
    Class container = objc_getClass("SBSystemApertureContainerView");
    Class curtain = objc_getClass("_SBSystemApertureMagiciansCurtainView");
    Class controller = objc_getClass("SBSystemApertureViewController");
    SEL primarySelector = sel_registerName("_primaryContainerView");
    SEL layoutSelector = @selector(viewWillLayoutSubviews);
    SEL frameSelector = @selector(setFrame:);
    SEL boundsSelector = @selector(setBounds:);
    SEL alphaSelector = @selector(setAlpha:);
    SEL elementSelector = @selector(setElementViewController:);
    Method primary = checkedMethod(controller, primarySelector, @encode(id), NULL);
    Method layout = checkedMethod(controller, layoutSelector, @encode(void), NULL);
    Method frame = checkedMethod(container, frameSelector, @encode(void), @encode(CGRect));
    Method curtainFrame = checkedMethod(curtain, frameSelector, @encode(void), @encode(CGRect));
    Method curtainAlpha = checkedMethod(curtain, alphaSelector, @encode(void), @encode(CGFloat));
    Method bounds = checkedMethod(container, boundsSelector, @encode(void), @encode(CGRect));
    Method alpha = checkedMethod(container, alphaSelector, @encode(void), @encode(CGFloat));
    Method element = checkedMethod(container, elementSelector, @encode(void), @encode(id));
    Method current = checkedMethod(container, @selector(elementViewController), @encode(id), NULL);
    Method outgoing = checkedMethod(container, @selector(outgoingElementViewController), @encode(id), NULL);
    if (!primary || !layout || !frame || !bounds || !alpha || !element || !current || !outgoing) {
        NSLog(@"oneios-island: SpringBoard aperture ABI unavailable (container=%d controller=%d "
              @"primary=%d layout=%d frame=%d bounds=%d alpha=%d element=%d current=%d outgoing=%d)",
            container != Nil, controller != Nil, primary != NULL, layout != NULL, frame != NULL,
            bounds != NULL, alpha != NULL, element != NULL, current != NULL, outgoing != NULL);
        return;
    }

    containerClass = container;
    primaryView = (ObjectGetter)method_getImplementation(primary);
    currentElement = (ObjectGetter)method_getImplementation(current);
    outgoingElement = (ObjectGetter)method_getImplementation(outgoing);
    originalLayout = (LayoutMethod)method_getImplementation(layout);
    originalFrame = (RectSetter)method_getImplementation(frame);
    originalBounds = (RectSetter)method_getImplementation(bounds);
    originalAlpha = (AlphaSetter)method_getImplementation(alpha);
    originalElement = (ObjectSetter)method_getImplementation(element);
    trackedViews = [NSHashTable weakObjectsHashTable];
    if (curtainFrame && curtainAlpha && [curtain isSubclassOfClass:UIView.class]) {
        originalCurtainFrame = (RectSetter)method_getImplementation(curtainFrame);
        originalCurtainAlpha = (AlphaSetter)method_getImplementation(curtainAlpha);
        installMethod(curtain, frameSelector, curtainFrame, (IMP)setCurtainFrame);
        installMethod(curtain, alphaSelector, curtainAlpha, (IMP)setCurtainAlpha);
    }
    installMethod(controller, layoutSelector, layout, (IMP)willLayout);
    installMethod(container, frameSelector, frame, (IMP)setFrame);
    installMethod(container, boundsSelector, bounds, (IMP)setBounds);
    installMethod(container, alphaSelector, alpha, (IMP)setAlpha);
    installMethod(container, elementSelector, element, (IMP)setElement);

    uint32_t status = notify_register_dispatch(kOneiOSIslandNotifyName, &notifyToken,
        dispatch_get_main_queue(), ^(int unused) {
            (void)unused;
            reloadPreferences(@"notify");
        });
    installWakeSocket();
    reloadPreferences(@"init");
    NSLog(@"oneios-island: SpringBoard aperture installed (curtain=%d notify=%u socket=%d)",
        originalCurtainFrame != NULL, status, wakeSource != nil);
}

__attribute__((constructor))
static void initialize(void)
{
    @autoreleasepool {
        NSString *bundleId = [NSBundle mainBundle].bundleIdentifier;
        if (!bundleId || [bundleId caseInsensitiveCompare:@"com.apple.springboard"] != NSOrderedSame)
            return;
        const char *model = getenv("ONEIOS_ULTRA_MODEL");
        if (!ultra_island_supported_model(model)) {
            NSLog(@"oneios-island: skipped in %@ (unsupported ONEIOS_ULTRA_MODEL=%s)",
                bundleId, model ? model : "(unset)");
            return;
        }
        NSLog(@"oneios-island: loaded in %@ (model=%s)", bundleId, model);
        dispatch_async(dispatch_get_main_queue(), ^{ installHooks(); });
    }
}
