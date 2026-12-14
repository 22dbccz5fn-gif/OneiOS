/* SPDX-License-Identifier: MIT */
#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <notify.h>
#import <objc/runtime.h>

#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include "ultra_island_geometry.h"

static NSString *const kOneiOSIslandPrefsPath = @"/private/var/mobile/Library/Preferences/com.oneios.island.plist";
static const char *const kOneiOSIslandPrefsDir = "/private/var/mobile/Library/Preferences";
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
@end

@implementation OneiOSIslandState
@end

static RectSetter originalFrame;
static RectSetter originalBounds;
static AlphaSetter originalAlpha;
static ObjectSetter originalElement;
static LayoutMethod originalLayout;
static ObjectGetter primaryView;
static ObjectGetter currentElement;
static ObjectGetter outgoingElement;
static NSHashTable<UIView *> *primaryViews;
static Class containerClass;
static BOOL reportedCompact;
static ultra_island_preferences preferences;
static char stateKey;
static int notifyToken = NOTIFY_TOKEN_INVALID;
static dispatch_source_t prefsDirSource;
static struct timespec lastPlistMtime;
static ino_t lastPlistIno;
static off_t lastPlistSize;
static BOOL hasLastPlistStat;

static OneiOSIslandState *stateFor(UIView *view)
{
    return objc_getAssociatedObject(view, &stateKey);
}

static ultra_island_layout layoutFor(UIView *view, OneiOSIslandState *state)
{
    CGRect stock = state.stockFrame;
    ultra_island_rect local = {stock.origin.x, stock.origin.y, stock.size.width, stock.size.height};
    ultra_island_layout stockLayout = {local, state.stockAlpha};
    if (preferences.mode == ULTRA_ISLAND_STANDARD)
        return stockLayout;

    BOOL active = currentElement(view, @selector(elementViewController)) != nil ||
        outgoingElement(view, @selector(outgoingElementViewController)) != nil;
    if (active && !preferences.hide_active)
        return stockLayout;

    UIView *parent = view.superview;
    id<UICoordinateSpace> space = view.window.windowScene.effectiveGeometry.coordinateSpace;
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
    id<UICoordinateSpace> space = view.window.windowScene.effectiveGeometry.coordinateSpace;
    if (!space)
        return;
    CGRect actual = [view.superview convertRect:view.frame toCoordinateSpace:space];
    reportedCompact = YES;
    NSLog(@"oneios-island: idle compact %.1fx%.1f pt at y=%.1f on %.0fx%.0f pt",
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
        originalFrame(view, @selector(setFrame:), frame);
        changed = YES;
    }
    if ((hidden || state.hiddenAlpha) && view.alpha != layout.alpha) {
        originalAlpha(view, @selector(setAlpha:), layout.alpha);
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

static void setFrame(UIView *view, SEL cmd, CGRect frame)
{
    OneiOSIslandState *state = stateFor(view);
    if (!state || state.settingFrame) {
        originalFrame(view, cmd, frame);
        return;
    }
    state.stockFrame = frame;
    CGRect adjusted = layoutFrame(layoutFor(view, state));
    state.settingFrame++;
    originalFrame(view, cmd, adjusted);
    state.compactFrame = !CGRectEqualToRect(frame, adjusted);
    reportFrame(view, state);
    state.settingFrame--;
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

static void setAlpha(UIView *view, SEL cmd, CGFloat alpha)
{
    OneiOSIslandState *state = stateFor(view);
    if (state) {
        state.stockAlpha = alpha;
        if (preferences.mode == ULTRA_ISLAND_OFF)
            alpha = layoutFor(view, state).alpha;
        state.hiddenAlpha = alpha != state.stockAlpha;
    }
    originalAlpha(view, cmd, alpha);
}

static void setElement(UIView *view, SEL cmd, id element)
{
    originalElement(view, cmd, element);
    apply(view, stateFor(view));
}

static void willLayout(id controller, SEL cmd)
{
    UIView *view = primaryView(controller, sel_registerName("_primaryContainerView"));
    if (![view isKindOfClass:containerClass])
        view = nil;
    OneiOSIslandState *state = stateFor(view);
    if (view && !state) {
        state = [OneiOSIslandState new];
        state.stockFrame = view.frame;
        state.stockAlpha = view.alpha;
        objc_setAssociatedObject(view, &stateKey, state, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
        [primaryViews addObject:view];
    }
    originalLayout(controller, cmd);
    apply(view, state);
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

    (void)recordPlistStat();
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

    reportedCompact = NO;
    NSArray<UIView *> *views = primaryViews.allObjects;
    for (UIView *view in views) {
        apply(view, stateFor(view));
        [view.superview setNeedsLayout];
    }

    NSLog(@"oneios-island: preferences reloaded (%@) mode=%@ offset=%.2f scale=%.2f hideActive=%d views=%lu plist=%@",
        source ?: @"unknown",
        preferences.mode == ULTRA_ISLAND_STANDARD ? @"standard" :
            (preferences.mode == ULTRA_ISLAND_OFF ? @"off" : @"punch_dot"),
        preferences.top_offset_pt, preferences.compact_scale, preferences.hide_active,
        (unsigned long)views.count,
        plist ? @"ok" : (readErr ? readErr.localizedDescription : @"defaults"));
}

static void installPrefsWatcher(void)
{
    int fd = open(kOneiOSIslandPrefsDir, O_EVTONLY | O_CLOEXEC);
    if (fd < 0)
        fd = open(kOneiOSIslandPrefsDir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (fd < 0)
        return;

    dispatch_source_t src = dispatch_source_create(DISPATCH_SOURCE_TYPE_VNODE, (uintptr_t)fd,
        DISPATCH_VNODE_WRITE | DISPATCH_VNODE_RENAME | DISPATCH_VNODE_ATTRIB,
        dispatch_get_main_queue());
    if (!src) {
        close(fd);
        return;
    }
    dispatch_source_set_event_handler(src, ^{
        if (recordPlistStat())
            reloadPreferences(@"vnode");
    });
    dispatch_source_set_cancel_handler(src, ^{ close(fd); });
    prefsDirSource = src;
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
    primaryViews = [NSHashTable weakObjectsHashTable];
    installMethod(controller, layoutSelector, layout, (IMP)willLayout);
    installMethod(container, frameSelector, frame, (IMP)setFrame);
    installMethod(container, boundsSelector, bounds, (IMP)setBounds);
    installMethod(container, alphaSelector, alpha, (IMP)setAlpha);
    installMethod(container, elementSelector, element, (IMP)setElement);

    uint32_t status = notify_register_dispatch(kOneiOSIslandNotifyName, &notifyToken,
        dispatch_get_main_queue(), ^(int unused) {
            (void)unused;
            if (recordPlistStat())
                reloadPreferences(@"notify");
        });
    installPrefsWatcher();
    reloadPreferences(@"init");
    NSLog(@"oneios-island: SpringBoard aperture installed (notify=%u vnode=%d)", status, prefsDirSource != nil);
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
