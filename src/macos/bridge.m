#import <AppKit/AppKit.h>
#import <CoreGraphics/CoreGraphics.h>
#import <Foundation/Foundation.h>
#import <WebKit/WebKit.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

// --- Callbacks implemented in Rust (`src/macos/mod.rs`) ---
extern void ss_rust_on_window_closed(uint64_t win_id);
extern void ss_rust_on_window_resized(uint64_t win_id, double x, double y, double w, double h);
extern void ss_rust_on_system_appearance_changed(bool is_dark);
extern void ss_rust_on_toolbar_action(uint64_t win_id, uint32_t action_code);
extern void ss_rust_on_address_submitted(uint64_t win_id, const char *raw_text);
extern void ss_rust_on_tab_selected(uint64_t win_id, const char *tab_uuid);
extern void ss_rust_on_tab_closed(uint64_t win_id, const char *tab_uuid);
extern void ss_rust_on_shortcut_key(uint64_t win_id, const char *key_utf8, uint8_t modifiers);
extern void ss_rust_on_menu_theme(uint32_t theme_code);
extern void ss_rust_on_menu_lock_vault(void);
extern void ss_rust_on_overlay_dismiss(uint64_t win_id);
extern void ss_rust_on_workspace_create(uint64_t win_id, const char *name_utf8, const char *folder_utf8);
extern void ss_rust_on_workspace_select(uint64_t win_id, const char *workspace_uuid);
extern void ss_rust_on_workspace_request_delete(uint64_t win_id, const char *workspace_uuid);
extern void ss_rust_on_workspace_cancel_delete(uint64_t win_id);
extern void ss_rust_on_workspace_confirm_delete(uint64_t win_id, const char *workspace_uuid);
extern void ss_rust_on_vault_unlock_submit(
    uint64_t win_id,
    const char *server_url,
    const char *email,
    const char *master_password,
    const char *two_factor_code
);
extern void ss_rust_on_vault_lock_clicked(uint64_t win_id);
extern void ss_rust_on_candidate_selected(uint64_t win_id, const char *cipher_id);
extern bool ss_rust_is_navigable_url_allowed(const char *url_utf8);
extern void ss_rust_on_open_new_tab_url(uint64_t win_id, const char *url_utf8);
extern void ss_rust_on_webview_state(
    uint64_t win_id,
    const char *tab_uuid,
    const char *url_or_null,
    const char *title_or_null,
    bool is_loading,
    bool can_go_back,
    bool can_go_forward
);
extern void ss_rust_on_webview_scroll(uint64_t win_id, const char *tab_uuid, double x, double y);
extern void ss_rust_on_autofill_finished(
    uint64_t win_id,
    const char *report_json,
    bool copied_totp,
    uint32_t totp_remaining_secs
);

// Toolbar action codes shared with `src/macos/mod.rs`.
enum {
    SSToolbarActionBack = 1,
    SSToolbarActionForward = 2,
    SSToolbarActionReloadStop = 3,
    SSToolbarActionWorkspace = 4,
    SSToolbarActionVaultPrimary = 5,
    SSToolbarActionVaultManage = 6,
    SSToolbarActionThemeCycle = 7,
    SSToolbarActionNewTab = 8,
    SSToolbarActionDismissNotice = 9,
};

// Unified 24x24 vector icon dictionary (`2px` stroke, round cap/join, `currentColor`).
typedef NS_ENUM(NSInteger, SSIconKind) {
    SSIconNone = 0,
    SSIconBack,
    SSIconForward,
    SSIconReload,
    SSIconStop,
    SSIconClose,
    SSIconPlus,
    SSIconWorkspace,
    SSIconChevronDown,
    SSIconVaultLocked,
    SSIconKey,
    SSIconShield,
    SSIconThemeSumi,
    SSIconThemeYuki,
    SSIconThemeAuto,
    SSIconCheck,
    SSIconAlert,
    SSIconTrash,
};

typedef NS_ENUM(NSInteger, SSButtonTier) {
    SSButtonTierPrimary = 0,
    SSButtonTierSecondary = 1,
    SSButtonTierQuiet = 2,
    SSButtonTierDestructive = 3,
};

@interface SSPalette : NSObject
@property (nonatomic) BOOL isDark;
@property (nonatomic, strong) NSColor *surface;
@property (nonatomic, strong) NSColor *surfaceSubtle;
@property (nonatomic, strong) NSColor *surfaceRaised;
@property (nonatomic, strong) NSColor *surfaceSunken;
@property (nonatomic, strong) NSColor *scrim;
@property (nonatomic, strong) NSColor *onSurface;
@property (nonatomic, strong) NSColor *muted;
@property (nonatomic, strong) NSColor *borderSubtle;
@property (nonatomic, strong) NSColor *borderControl;
@property (nonatomic, strong) NSColor *hover;
@property (nonatomic, strong) NSColor *active;
@property (nonatomic, strong) NSColor *primary;
@property (nonatomic, strong) NSColor *onPrimary;
@property (nonatomic, strong) NSColor *primaryHover;
@property (nonatomic, strong) NSColor *primarySubtle;
@property (nonatomic, strong) NSColor *success;
@property (nonatomic, strong) NSColor *successSubtle;
@property (nonatomic, strong) NSColor *danger;
@property (nonatomic, strong) NSColor *dangerSubtle;
@property (nonatomic, strong) NSColor *onDanger;
@end

@implementation SSPalette
@end

static NSColor *ssColorFromJsonArray(NSArray<NSNumber *> *arr, NSColor *fallback) {
    if (![arr isKindOfClass:[NSArray class]] || arr.count < 4) {
        return fallback;
    }
    CGFloat r = (CGFloat)arr[0].doubleValue;
    CGFloat g = (CGFloat)arr[1].doubleValue;
    CGFloat b = (CGFloat)arr[2].doubleValue;
    CGFloat a = (CGFloat)arr[3].doubleValue;
    return [NSColor colorWithSRGBRed:r green:g blue:b alpha:a];
}

static SSPalette *ssParsePalette(NSDictionary *dict) {
    SSPalette *p = [[SSPalette alloc] init];
    p.isDark = [dict[@"is_dark"] boolValue];
    p.surface = ssColorFromJsonArray(dict[@"surface"], [NSColor windowBackgroundColor]);
    p.surfaceSubtle = ssColorFromJsonArray(dict[@"surface_subtle"], p.surface);
    p.surfaceRaised = ssColorFromJsonArray(dict[@"surface_raised"], p.surface);
    p.surfaceSunken = ssColorFromJsonArray(dict[@"surface_sunken"], p.surface);
    p.scrim = ssColorFromJsonArray(dict[@"scrim"], [NSColor colorWithWhite:0.0 alpha:0.6]);
    p.onSurface = ssColorFromJsonArray(dict[@"on_surface"], [NSColor labelColor]);
    p.muted = ssColorFromJsonArray(dict[@"muted"], [NSColor secondaryLabelColor]);
    p.borderSubtle = ssColorFromJsonArray(dict[@"border_subtle"], [NSColor separatorColor]);
    p.borderControl = ssColorFromJsonArray(dict[@"border_control"], [NSColor separatorColor]);
    p.hover = ssColorFromJsonArray(dict[@"hover"], [NSColor colorWithWhite:1.0 alpha:0.06]);
    p.active = ssColorFromJsonArray(dict[@"active"], [NSColor colorWithWhite:1.0 alpha:0.11]);
    p.primary = ssColorFromJsonArray(dict[@"primary"], [NSColor controlAccentColor]);
    p.onPrimary = ssColorFromJsonArray(dict[@"on_primary"], [NSColor whiteColor]);
    p.primaryHover = ssColorFromJsonArray(dict[@"primary_hover"], p.primary);
    p.primarySubtle = ssColorFromJsonArray(dict[@"primary_subtle"], [NSColor clearColor]);
    p.success = ssColorFromJsonArray(dict[@"success"], [NSColor systemGreenColor]);
    p.successSubtle = ssColorFromJsonArray(dict[@"success_subtle"], p.surfaceRaised);
    p.danger = ssColorFromJsonArray(dict[@"danger"], [NSColor systemRedColor]);
    p.dangerSubtle = ssColorFromJsonArray(dict[@"danger_subtle"], p.surfaceRaised);
    p.onDanger = ssColorFromJsonArray(dict[@"on_danger"], [NSColor whiteColor]);
    return p;
}

static NSRect ssRectFromDict(NSDictionary *d) {
    if (![d isKindOfClass:[NSDictionary class]]) {
        return NSZeroRect;
    }
    return NSMakeRect(
        (CGFloat)[d[@"x"] doubleValue],
        (CGFloat)[d[@"y"] doubleValue],
        (CGFloat)[d[@"width"] doubleValue],
        (CGFloat)[d[@"height"] doubleValue]
    );
}

// Maps 24x24 design coordinates (top-left origin) into `rect` in a flipped NSView.
static CGPoint ssIconPt(NSRect rect, CGFloat x, CGFloat y) {
    CGFloat sx = rect.size.width / 24.0;
    CGFloat sy = rect.size.height / 24.0;
    return CGPointMake(rect.origin.x + x * sx, rect.origin.y + y * sy);
}

static void ssConfigureIconPath(NSBezierPath *path, NSRect rect) {
    CGFloat scale = MIN(rect.size.width, rect.size.height) / 24.0;
    path.lineWidth = MAX(1.35, 2.0 * scale);
    path.lineCapStyle = NSLineCapStyleRound;
    path.lineJoinStyle = NSLineJoinStyleRound;
}

static void ssDrawVectorIcon(SSIconKind kind, NSRect rect, NSColor *color) {
    if (kind == SSIconNone || !color || NSIsEmptyRect(rect)) {
        return;
    }
    [NSGraphicsContext saveGraphicsState];
    [color setStroke];
    [color setFill];

    NSBezierPath *path = [NSBezierPath bezierPath];
    ssConfigureIconPath(path, rect);
    CGFloat scale = MIN(rect.size.width, rect.size.height) / 24.0;

    switch (kind) {
        case SSIconBack: {
            [path moveToPoint:ssIconPt(rect, 19.0, 12.0)];
            [path lineToPoint:ssIconPt(rect, 5.5, 12.0)];
            [path moveToPoint:ssIconPt(rect, 11.5, 6.0)];
            [path lineToPoint:ssIconPt(rect, 5.5, 12.0)];
            [path lineToPoint:ssIconPt(rect, 11.5, 18.0)];
            [path stroke];
            break;
        }
        case SSIconForward: {
            [path moveToPoint:ssIconPt(rect, 5.0, 12.0)];
            [path lineToPoint:ssIconPt(rect, 18.5, 12.0)];
            [path moveToPoint:ssIconPt(rect, 12.5, 6.0)];
            [path lineToPoint:ssIconPt(rect, 18.5, 12.0)];
            [path lineToPoint:ssIconPt(rect, 12.5, 18.0)];
            [path stroke];
            break;
        }
        case SSIconReload: {
            CGPoint center = ssIconPt(rect, 12.0, 12.0);
            CGFloat radius = 7.0 * scale;
            [path appendBezierPathWithArcWithCenter:center radius:radius startAngle:35.0 endAngle:315.0 clockwise:NO];
            [path moveToPoint:ssIconPt(rect, 18.8, 4.8)];
            [path lineToPoint:ssIconPt(rect, 18.8, 9.4)];
            [path lineToPoint:ssIconPt(rect, 14.2, 9.4)];
            [path stroke];
            break;
        }
        case SSIconStop:
        case SSIconClose: {
            [path moveToPoint:ssIconPt(rect, 6.5, 6.5)];
            [path lineToPoint:ssIconPt(rect, 17.5, 17.5)];
            [path moveToPoint:ssIconPt(rect, 17.5, 6.5)];
            [path lineToPoint:ssIconPt(rect, 6.5, 17.5)];
            [path stroke];
            break;
        }
        case SSIconPlus: {
            [path moveToPoint:ssIconPt(rect, 12.0, 5.5)];
            [path lineToPoint:ssIconPt(rect, 12.0, 18.5)];
            [path moveToPoint:ssIconPt(rect, 5.5, 12.0)];
            [path lineToPoint:ssIconPt(rect, 18.5, 12.0)];
            [path stroke];
            break;
        }
        case SSIconWorkspace: {
            CGPoint tl = ssIconPt(rect, 3.5, 4.5);
            NSRect box = NSMakeRect(tl.x, tl.y, 17.0 * scale, 15.0 * scale);
            NSBezierPath *boxPath = [NSBezierPath bezierPathWithRoundedRect:box xRadius:2.5 * scale yRadius:2.5 * scale];
            ssConfigureIconPath(boxPath, rect);
            [boxPath moveToPoint:ssIconPt(rect, 9.5, 4.5)];
            [boxPath lineToPoint:ssIconPt(rect, 9.5, 19.5)];
            [boxPath stroke];
            break;
        }
        case SSIconChevronDown: {
            [path moveToPoint:ssIconPt(rect, 7.0, 9.5)];
            [path lineToPoint:ssIconPt(rect, 12.0, 14.5)];
            [path lineToPoint:ssIconPt(rect, 17.0, 9.5)];
            [path stroke];
            break;
        }
        case SSIconVaultLocked: {
            CGPoint tl = ssIconPt(rect, 5.0, 11.0);
            NSRect body = NSMakeRect(tl.x, tl.y, 14.0 * scale, 9.5 * scale);
            NSBezierPath *lockPath = [NSBezierPath bezierPathWithRoundedRect:body xRadius:2.0 * scale yRadius:2.0 * scale];
            ssConfigureIconPath(lockPath, rect);
            [lockPath moveToPoint:ssIconPt(rect, 8.0, 11.0)];
            [lockPath lineToPoint:ssIconPt(rect, 8.0, 8.0)];
            [lockPath appendBezierPathWithArcWithCenter:ssIconPt(rect, 12.0, 8.0)
                                                 radius:4.0 * scale
                                             startAngle:180.0
                                               endAngle:360.0
                                              clockwise:NO];
            [lockPath lineToPoint:ssIconPt(rect, 16.0, 11.0)];
            [lockPath stroke];
            break;
        }
        case SSIconKey: {
            CGPoint c = ssIconPt(rect, 8.5, 15.5);
            CGFloat r = 3.8 * scale;
            NSBezierPath *ring = [NSBezierPath bezierPathWithOvalInRect:NSMakeRect(c.x - r, c.y - r, r * 2.0, r * 2.0)];
            ssConfigureIconPath(ring, rect);
            [ring stroke];
            [path moveToPoint:ssIconPt(rect, 11.3, 12.7)];
            [path lineToPoint:ssIconPt(rect, 19.5, 4.5)];
            [path moveToPoint:ssIconPt(rect, 16.0, 8.0)];
            [path lineToPoint:ssIconPt(rect, 18.4, 10.4)];
            [path moveToPoint:ssIconPt(rect, 18.2, 5.8)];
            [path lineToPoint:ssIconPt(rect, 20.4, 8.0)];
            [path stroke];
            break;
        }
        case SSIconShield: {
            [path moveToPoint:ssIconPt(rect, 12.0, 3.5)];
            [path lineToPoint:ssIconPt(rect, 19.0, 6.5)];
            [path lineToPoint:ssIconPt(rect, 19.0, 12.2)];
            [path curveToPoint:ssIconPt(rect, 12.0, 20.5)
                 controlPoint1:ssIconPt(rect, 19.0, 16.6)
                 controlPoint2:ssIconPt(rect, 15.6, 19.3)];
            [path curveToPoint:ssIconPt(rect, 5.0, 12.2)
                 controlPoint1:ssIconPt(rect, 8.4, 19.3)
                 controlPoint2:ssIconPt(rect, 5.0, 16.6)];
            [path lineToPoint:ssIconPt(rect, 5.0, 6.5)];
            [path closePath];
            [path stroke];
            break;
        }
        case SSIconThemeSumi: {
            [path moveToPoint:ssIconPt(rect, 20.5, 14.2)];
            [path curveToPoint:ssIconPt(rect, 9.8, 3.5)
                 controlPoint1:ssIconPt(rect, 14.6, 14.8)
                 controlPoint2:ssIconPt(rect, 9.2, 9.4)];
            [path curveToPoint:ssIconPt(rect, 4.0, 12.2)
                 controlPoint1:ssIconPt(rect, 6.2, 4.8)
                 controlPoint2:ssIconPt(rect, 4.0, 8.3)];
            [path curveToPoint:ssIconPt(rect, 12.8, 20.5)
                 controlPoint1:ssIconPt(rect, 4.0, 16.9)
                 controlPoint2:ssIconPt(rect, 7.9, 20.5)];
            [path curveToPoint:ssIconPt(rect, 20.5, 14.2)
                 controlPoint1:ssIconPt(rect, 16.5, 20.5)
                 controlPoint2:ssIconPt(rect, 19.6, 17.9)];
            [path closePath];
            [path stroke];
            break;
        }
        case SSIconThemeYuki: {
            CGPoint c = ssIconPt(rect, 12.0, 12.0);
            CGFloat r = 4.0 * scale;
            NSBezierPath *sun = [NSBezierPath bezierPathWithOvalInRect:NSMakeRect(c.x - r, c.y - r, r * 2.0, r * 2.0)];
            ssConfigureIconPath(sun, rect);
            [sun stroke];
            const CGFloat rays[8][4] = {
                {12.0, 3.2, 12.0, 5.4},   {12.0, 18.6, 12.0, 20.8},
                {3.2, 12.0, 5.4, 12.0},   {18.6, 12.0, 20.8, 12.0},
                {5.8, 5.8, 7.3, 7.3},     {16.7, 16.7, 18.2, 18.2},
                {18.2, 5.8, 16.7, 7.3},   {7.3, 16.7, 5.8, 18.2},
            };
            for (int i = 0; i < 8; i++) {
                [path moveToPoint:ssIconPt(rect, rays[i][0], rays[i][1])];
                [path lineToPoint:ssIconPt(rect, rays[i][2], rays[i][3])];
            }
            [path stroke];
            break;
        }
        case SSIconThemeAuto: {
            CGPoint c = ssIconPt(rect, 12.0, 12.0);
            CGFloat r = 7.2 * scale;
            NSBezierPath *circle = [NSBezierPath bezierPathWithOvalInRect:NSMakeRect(c.x - r, c.y - r, r * 2.0, r * 2.0)];
            ssConfigureIconPath(circle, rect);
            [circle moveToPoint:ssIconPt(rect, 12.0, 4.8)];
            [circle lineToPoint:ssIconPt(rect, 12.0, 19.2)];
            [circle stroke];
            NSBezierPath *half = [NSBezierPath bezierPath];
            [half moveToPoint:c];
            [half appendBezierPathWithArcWithCenter:c radius:r - 1.0 * scale startAngle:90.0 endAngle:270.0 clockwise:NO];
            [half closePath];
            [half fill];
            break;
        }
        case SSIconCheck: {
            [path moveToPoint:ssIconPt(rect, 5.0, 12.5)];
            [path lineToPoint:ssIconPt(rect, 10.0, 17.5)];
            [path lineToPoint:ssIconPt(rect, 19.0, 7.0)];
            [path stroke];
            break;
        }
        case SSIconAlert: {
            CGPoint c = ssIconPt(rect, 12.0, 12.0);
            CGFloat r = 8.0 * scale;
            NSBezierPath *ring = [NSBezierPath bezierPathWithOvalInRect:NSMakeRect(c.x - r, c.y - r, r * 2.0, r * 2.0)];
            ssConfigureIconPath(ring, rect);
            [ring moveToPoint:ssIconPt(rect, 12.0, 8.0)];
            [ring lineToPoint:ssIconPt(rect, 12.0, 13.0)];
            [ring moveToPoint:ssIconPt(rect, 12.0, 16.2)];
            [ring lineToPoint:ssIconPt(rect, 12.0, 16.4)];
            [ring stroke];
            break;
        }
        case SSIconTrash: {
            [path moveToPoint:ssIconPt(rect, 4.5, 7.0)];
            [path lineToPoint:ssIconPt(rect, 19.5, 7.0)];
            [path moveToPoint:ssIconPt(rect, 9.2, 7.0)];
            [path lineToPoint:ssIconPt(rect, 9.2, 4.5)];
            [path lineToPoint:ssIconPt(rect, 14.8, 4.5)];
            [path lineToPoint:ssIconPt(rect, 14.8, 7.0)];
            [path moveToPoint:ssIconPt(rect, 6.8, 7.0)];
            [path lineToPoint:ssIconPt(rect, 7.6, 19.5)];
            [path lineToPoint:ssIconPt(rect, 16.4, 19.5)];
            [path lineToPoint:ssIconPt(rect, 17.2, 7.0)];
            [path stroke];
            break;
        }
        case SSIconNone:
            break;
    }

    [NSGraphicsContext restoreGraphicsState];
}

// --- Custom 4-tier vector/text button with keyboard accessibility & focus ring ---
@interface SSButton : NSView
@property (nonatomic) SSButtonTier tier;
@property (nonatomic) SSIconKind leadingIcon;
@property (nonatomic) SSIconKind trailingIcon;
@property (nonatomic, copy) NSString *title;
@property (nonatomic) BOOL enabled;
@property (nonatomic, strong) SSPalette *palette;
@property (nonatomic, copy) void (^onClick)(void);
@property (nonatomic) BOOL hovered;
@property (nonatomic) BOOL pressed;
@end

@implementation SSButton {
    NSTrackingArea *_trackingArea;
}

- (instancetype)initWithFrame:(NSRect)frameRect {
    self = [super initWithFrame:frameRect];
    if (self) {
        _enabled = YES;
        _tier = SSButtonTierQuiet;
        _leadingIcon = SSIconNone;
        _trailingIcon = SSIconNone;
    }
    return self;
}

- (BOOL)isFlipped {
    return YES;
}

- (BOOL)acceptsFirstResponder {
    return self.enabled;
}

- (BOOL)canBecomeKeyView {
    return self.enabled;
}

- (BOOL)becomeFirstResponder {
    [self setNeedsDisplay:YES];
    return [super becomeFirstResponder];
}

- (BOOL)resignFirstResponder {
    [self setNeedsDisplay:YES];
    return [super resignFirstResponder];
}

- (void)updateTrackingAreas {
    [super updateTrackingAreas];
    if (_trackingArea) {
        [self removeTrackingArea:_trackingArea];
    }
    _trackingArea = [[NSTrackingArea alloc]
        initWithRect:self.bounds
             options:NSTrackingMouseEnteredAndExited | NSTrackingActiveAlways | NSTrackingInVisibleRect
               owner:self
            userInfo:nil];
    [self addTrackingArea:_trackingArea];
}

- (void)mouseEntered:(NSEvent *)event {
    (void)event;
    self.hovered = YES;
    [self setNeedsDisplay:YES];
}

- (void)mouseExited:(NSEvent *)event {
    (void)event;
    self.hovered = NO;
    self.pressed = NO;
    [self setNeedsDisplay:YES];
}

- (void)mouseDown:(NSEvent *)event {
    (void)event;
    if (!self.enabled) {
        return;
    }
    self.pressed = YES;
    [self setNeedsDisplay:YES];
}

- (void)mouseUp:(NSEvent *)event {
    if (!self.enabled) {
        return;
    }
    NSPoint local = [self convertPoint:event.locationInWindow fromView:nil];
    BOOL inside = NSPointInRect(local, self.bounds);
    BOOL wasPressed = self.pressed;
    self.pressed = NO;
    [self setNeedsDisplay:YES];
    if (wasPressed && inside && self.onClick) {
        self.onClick();
    }
}

- (void)keyDown:(NSEvent *)event {
    if (!self.enabled) {
        [super keyDown:event];
        return;
    }
    NSString *chars = event.charactersIgnoringModifiers ?: @"";
    if ([chars isEqualToString:@" "] || [chars isEqualToString:@"\r"] || [chars isEqualToString:@"\n"]) {
        if (self.onClick) {
            self.onClick();
        }
        return;
    }
    [super keyDown:event];
}

- (void)drawRect:(NSRect)dirtyRect {
    (void)dirtyRect;
    SSPalette *p = self.palette;
    if (!p) {
        return;
    }

    NSRect box = NSInsetRect(self.bounds, 0.5, 0.5);
    NSBezierPath *bgPath = [NSBezierPath bezierPathWithRoundedRect:box xRadius:6.0 yRadius:6.0];

    NSColor *fgColor = p.onSurface;
    if (!self.enabled) {
        // Disabled: 50% opacity + dashed border-control outline per DESIGN.md.
        fgColor = [p.muted colorWithAlphaComponent:0.5];
        NSBezierPath *dashPath = [NSBezierPath bezierPathWithRoundedRect:NSInsetRect(self.bounds, 1.0, 1.0)
                                                                 xRadius:6.0
                                                                 yRadius:6.0];
        CGFloat pattern[2] = {3.0, 3.0};
        [dashPath setLineDash:pattern count:2 phase:0.0];
        dashPath.lineWidth = 1.0;
        [[p.borderControl colorWithAlphaComponent:0.5] setStroke];
        [dashPath stroke];
    } else {
        switch (self.tier) {
            case SSButtonTierPrimary: {
                NSColor *fill = (self.hovered || self.pressed) ? p.primaryHover : p.primary;
                [fill setFill];
                [bgPath fill];
                fgColor = p.onPrimary;
                break;
            }
            case SSButtonTierSecondary: {
                [p.surfaceRaised setFill];
                [bgPath fill];
                if (self.pressed) {
                    [p.active setFill];
                    [bgPath fill];
                } else if (self.hovered) {
                    [p.hover setFill];
                    [bgPath fill];
                }
                [p.borderControl setStroke];
                bgPath.lineWidth = 1.0;
                [bgPath stroke];
                fgColor = p.onSurface;
                break;
            }
            case SSButtonTierQuiet: {
                if (self.pressed) {
                    [p.active setFill];
                    [bgPath fill];
                } else if (self.hovered) {
                    [p.hover setFill];
                    [bgPath fill];
                }
                fgColor = p.onSurface;
                break;
            }
            case SSButtonTierDestructive: {
                if (self.hovered || self.pressed) {
                    [p.danger setFill];
                    [bgPath fill];
                    fgColor = p.onDanger;
                } else {
                    [p.dangerSubtle setFill];
                    [bgPath fill];
                    [p.danger setStroke];
                    bgPath.lineWidth = 1.0;
                    [bgPath stroke];
                    fgColor = p.danger;
                }
                break;
            }
        }
    }

    BOOL hasFocus = (self.window.firstResponder == self);
    if (hasFocus && self.enabled) {
        NSRect ringRect = NSInsetRect(self.bounds, -1.5, -1.5);
        NSBezierPath *ring = [NSBezierPath bezierPathWithRoundedRect:ringRect xRadius:7.5 yRadius:7.5];
        ring.lineWidth = 2.0;
        [p.primary setStroke];
        [ring stroke];
    }

    BOOL hasTitle = (self.title.length > 0);
    if (!hasTitle && self.leadingIcon != SSIconNone) {
        CGFloat iconSize = MIN(17.0, MIN(self.bounds.size.width, self.bounds.size.height) - 10.0);
        NSRect iconRect = NSMakeRect(
            (self.bounds.size.width - iconSize) * 0.5,
            (self.bounds.size.height - iconSize) * 0.5,
            iconSize,
            iconSize
        );
        ssDrawVectorIcon(self.leadingIcon, iconRect, fgColor);
        return;
    }

    CGFloat padX = 8.0;
    CGFloat leftX = padX;
    CGFloat rightLimit = self.bounds.size.width - padX;

    if (self.leadingIcon != SSIconNone) {
        CGFloat iconSz = 15.0;
        NSRect iconRect = NSMakeRect(leftX, (self.bounds.size.height - iconSz) * 0.5, iconSz, iconSz);
        ssDrawVectorIcon(self.leadingIcon, iconRect, fgColor);
        leftX += iconSz + 6.0;
    }

    if (self.trailingIcon != SSIconNone) {
        CGFloat trailSz = 13.0;
        rightLimit -= trailSz;
        NSRect trailRect = NSMakeRect(rightLimit, (self.bounds.size.height - trailSz) * 0.5, trailSz, trailSz);
        ssDrawVectorIcon(self.trailingIcon, trailRect, fgColor);
        rightLimit -= 4.0;
    }

    if (hasTitle && rightLimit > leftX) {
        NSMutableParagraphStyle *para = [[NSMutableParagraphStyle alloc] init];
        para.lineBreakMode = NSLineBreakByTruncatingTail;
        para.alignment = (self.leadingIcon == SSIconNone && self.trailingIcon == SSIconNone)
            ? NSTextAlignmentCenter
            : NSTextAlignmentLeft;
        NSFont *font = [NSFont monospacedDigitSystemFontOfSize:13.0 weight:NSFontWeightMedium];
        NSDictionary *attrs = @{
            NSFontAttributeName: font,
            NSForegroundColorAttributeName: fgColor,
            NSParagraphStyleAttributeName: para,
        };
        NSSize textSize = [self.title sizeWithAttributes:attrs];
        NSRect textRect = NSMakeRect(
            leftX,
            (self.bounds.size.height - textSize.height) * 0.5,
            rightLimit - leftX,
            textSize.height
        );
        [self.title drawInRect:textRect withAttributes:attrs];
    }
}
@end

// --- Single-line focus-border input container (`surface-sunken`, zero double focus ring) ---
@interface SSInputBoxView : NSView <NSTextFieldDelegate>
@property (nonatomic, strong, readonly) NSTextField *textField;
@property (nonatomic, strong) SSPalette *palette;
@property (nonatomic, copy) NSString *placeholderText;
@property (nonatomic, copy) void (^onSubmit)(NSString *value);
@property (nonatomic, copy) void (^onEscape)(void);
@end

@implementation SSInputBoxView

- (instancetype)initWithFrame:(NSRect)frameRect secure:(BOOL)secure {
    self = [super initWithFrame:frameRect];
    if (self) {
        NSRect inner = [self innerTextFrameForBounds:self.bounds];
        if (secure) {
            _textField = [[NSSecureTextField alloc] initWithFrame:inner];
        } else {
            _textField = [[NSTextField alloc] initWithFrame:inner];
        }
        _textField.bordered = NO;
        _textField.bezeled = NO;
        _textField.drawsBackground = NO;
        _textField.focusRingType = NSFocusRingTypeNone;
        _textField.font = [NSFont monospacedDigitSystemFontOfSize:13.0 weight:NSFontWeightRegular];
        _textField.lineBreakMode = NSLineBreakByClipping;
        _textField.usesSingleLineMode = YES;
        _textField.cell.wraps = NO;
        _textField.cell.scrollable = YES;
        _textField.delegate = self;
        [self addSubview:_textField];
    }
    return self;
}

- (BOOL)isFlipped {
    return YES;
}

- (NSRect)innerTextFrameForBounds:(NSRect)b {
    CGFloat textH = 18.0;
    return NSMakeRect(9.0, floor((b.size.height - textH) * 0.5), MAX(20.0, b.size.width - 18.0), textH);
}

- (void)setFrame:(NSRect)frame {
    [super setFrame:frame];
    _textField.frame = [self innerTextFrameForBounds:self.bounds];
}

- (BOOL)isFieldFocused {
    NSResponder *fr = self.window.firstResponder;
    if (!fr) {
        return NO;
    }
    if (fr == _textField) {
        return YES;
    }
    if ([fr isKindOfClass:[NSTextView class]] && [(NSTextView *)fr delegate] == (id)_textField) {
        return YES;
    }
    return NO;
}

- (void)applyPalette:(SSPalette *)palette {
    self.palette = palette;
    if (!palette) {
        return;
    }
    _textField.textColor = palette.onSurface;
    if (self.placeholderText.length > 0) {
        NSDictionary *phAttrs = @{
            NSFontAttributeName: [NSFont systemFontOfSize:13.0 weight:NSFontWeightRegular],
            NSForegroundColorAttributeName: palette.muted,
        };
        _textField.placeholderAttributedString =
            [[NSAttributedString alloc] initWithString:self.placeholderText attributes:phAttrs];
    }
    if ([self isFieldFocused] && [_textField currentEditor]) {
        NSTextView *editor = (NSTextView *)[_textField currentEditor];
        editor.insertionPointColor = palette.primary;
    }
    [self setNeedsDisplay:YES];
}

- (void)controlTextDidBeginEditing:(NSNotification *)obj {
    (void)obj;
    if (self.palette && [_textField currentEditor]) {
        NSTextView *editor = (NSTextView *)[_textField currentEditor];
        editor.insertionPointColor = self.palette.primary;
    }
    [self setNeedsDisplay:YES];
}

- (void)controlTextDidEndEditing:(NSNotification *)obj {
    (void)obj;
    [self setNeedsDisplay:YES];
}

- (BOOL)control:(NSControl *)control textView:(NSTextView *)textView doCommandBySelector:(SEL)commandSelector {
    (void)control;
    (void)textView;
    if (commandSelector == @selector(insertNewline:)) {
        if (self.onSubmit) {
            self.onSubmit(_textField.stringValue ?: @"");
        }
        return YES;
    }
    if (commandSelector == @selector(cancelOperation:)) {
        if (self.onEscape) {
            self.onEscape();
            return YES;
        }
        [self.window makeFirstResponder:nil];
        [self setNeedsDisplay:YES];
        return YES;
    }
    return NO;
}

- (void)mouseDown:(NSEvent *)event {
    (void)event;
    [self.window makeFirstResponder:_textField];
    [self setNeedsDisplay:YES];
}

- (void)drawRect:(NSRect)dirtyRect {
    (void)dirtyRect;
    SSPalette *p = self.palette;
    if (!p) {
        return;
    }
    BOOL focused = [self isFieldFocused];
    NSRect fillRect = NSInsetRect(self.bounds, 0.5, 0.5);
    NSBezierPath *fillPath = [NSBezierPath bezierPathWithRoundedRect:fillRect xRadius:6.0 yRadius:6.0];
    [p.surfaceSunken setFill];
    [fillPath fill];

    if (focused) {
        // DESIGN.md: single gapless 2px primary border on input fields (no double outer ring).
        NSRect strokeRect = NSInsetRect(self.bounds, 1.0, 1.0);
        NSBezierPath *focusBorder = [NSBezierPath bezierPathWithRoundedRect:strokeRect xRadius:6.0 yRadius:6.0];
        focusBorder.lineWidth = 2.0;
        [p.primary setStroke];
        [focusBorder stroke];
    } else {
        fillPath.lineWidth = 1.0;
        [p.borderControl setStroke];
        [fillPath stroke];
    }
}
@end

// --- Single Virtual Tab Pill in the 36px Tab Strip ---
@interface SSTabPillView : NSView
@property (nonatomic, copy) NSString *tabId;
@property (nonatomic, copy) NSString *titleText;
@property (nonatomic) BOOL isActiveTab;
@property (nonatomic) BOOL isSuspendedTab;
@property (nonatomic, strong) SSPalette *palette;
@property (nonatomic, copy) void (^onSelect)(NSString *tabId);
@property (nonatomic, copy) void (^onClose)(NSString *tabId);
@property (nonatomic) BOOL hovered;
@property (nonatomic) BOOL closeHovered;
@end

@implementation SSTabPillView {
    NSTrackingArea *_trackingArea;
}

- (BOOL)isFlipped {
    return YES;
}

- (BOOL)acceptsFirstResponder {
    return YES;
}

- (BOOL)canBecomeKeyView {
    return YES;
}

- (NSRect)closeHitRect {
    CGFloat sz = 20.0;
    return NSMakeRect(self.bounds.size.width - sz - 4.0, (self.bounds.size.height - sz) * 0.5, sz, sz);
}

- (void)updateTrackingAreas {
    [super updateTrackingAreas];
    if (_trackingArea) {
        [self removeTrackingArea:_trackingArea];
    }
    _trackingArea = [[NSTrackingArea alloc]
        initWithRect:self.bounds
             options:NSTrackingMouseEnteredAndExited | NSTrackingMouseMoved | NSTrackingActiveAlways | NSTrackingInVisibleRect
               owner:self
            userInfo:nil];
    [self addTrackingArea:_trackingArea];
}

- (void)mouseEntered:(NSEvent *)event {
    self.hovered = YES;
    NSPoint pt = [self convertPoint:event.locationInWindow fromView:nil];
    self.closeHovered = NSPointInRect(pt, [self closeHitRect]);
    [self setNeedsDisplay:YES];
}

- (void)mouseMoved:(NSEvent *)event {
    NSPoint pt = [self convertPoint:event.locationInWindow fromView:nil];
    BOOL overClose = NSPointInRect(pt, [self closeHitRect]);
    if (overClose != self.closeHovered) {
        self.closeHovered = overClose;
        [self setNeedsDisplay:YES];
    }
}

- (void)mouseExited:(NSEvent *)event {
    (void)event;
    self.hovered = NO;
    self.closeHovered = NO;
    [self setNeedsDisplay:YES];
}

- (void)mouseUp:(NSEvent *)event {
    NSPoint pt = [self convertPoint:event.locationInWindow fromView:nil];
    if (!NSPointInRect(pt, self.bounds)) {
        return;
    }
    if (NSPointInRect(pt, [self closeHitRect])) {
        if (self.onClose && self.tabId) {
            self.onClose(self.tabId);
        }
    } else if (self.onSelect && self.tabId) {
        self.onSelect(self.tabId);
    }
}

- (void)keyDown:(NSEvent *)event {
    NSString *chars = event.charactersIgnoringModifiers ?: @"";
    if ([chars isEqualToString:@" "] || [chars isEqualToString:@"\r"]) {
        if (self.onSelect && self.tabId) {
            self.onSelect(self.tabId);
        }
        return;
    }
    [super keyDown:event];
}

- (void)drawRect:(NSRect)dirtyRect {
    (void)dirtyRect;
    SSPalette *p = self.palette;
    if (!p) {
        return;
    }

    NSRect box = NSInsetRect(self.bounds, 0.5, 0.5);
    NSBezierPath *pill = [NSBezierPath bezierPathWithRoundedRect:box xRadius:6.0 yRadius:6.0];
    if (self.isActiveTab) {
        [p.surfaceRaised setFill];
        [pill fill];
        [p.borderSubtle setStroke];
        pill.lineWidth = 1.0;
        [pill stroke];

        // Subtle 2px primary active accent line at top of active tab pill.
        NSBezierPath *accent = [NSBezierPath bezierPath];
        accent.lineWidth = 2.0;
        accent.lineCapStyle = NSLineCapStyleRound;
        [accent moveToPoint:NSMakePoint(8.0, 1.5)];
        [accent lineToPoint:NSMakePoint(MAX(8.0, self.bounds.size.width - 8.0), 1.5)];
        [p.primary setStroke];
        [accent stroke];
    } else if (self.hovered) {
        [p.hover setFill];
        [pill fill];
    }

    if (self.window.firstResponder == self) {
        NSBezierPath *ring = [NSBezierPath bezierPathWithRoundedRect:NSInsetRect(self.bounds, -1.0, -1.0)
                                                             xRadius:7.0
                                                             yRadius:7.0];
        ring.lineWidth = 2.0;
        [p.primary setStroke];
        [ring stroke];
    }

    CGFloat leftX = 9.0;
    if (self.isSuspendedTab && !self.isActiveTab) {
        NSRect dotRect = NSMakeRect(leftX, (self.bounds.size.height - 6.0) * 0.5, 6.0, 6.0);
        NSBezierPath *dot = [NSBezierPath bezierPathWithOvalInRect:dotRect];
        dot.lineWidth = 1.4;
        [p.muted setStroke];
        [dot stroke];
        leftX += 11.0;
    }

    NSRect closeBox = [self closeHitRect];
    if (self.closeHovered) {
        NSBezierPath *closeBg = [NSBezierPath bezierPathWithRoundedRect:closeBox xRadius:4.0 yRadius:4.0];
        [p.hover setFill];
        [closeBg fill];
    }
    NSRect closeIconRect = NSInsetRect(closeBox, 4.5, 4.5);
    ssDrawVectorIcon(SSIconClose, closeIconRect, self.isActiveTab ? p.onSurface : p.muted);

    CGFloat textRight = closeBox.origin.x - 4.0;
    if (textRight > leftX && self.titleText.length > 0) {
        NSMutableParagraphStyle *para = [[NSMutableParagraphStyle alloc] init];
        para.lineBreakMode = NSLineBreakByTruncatingTail;
        NSFont *font = [NSFont systemFontOfSize:13.0
                                         weight:self.isActiveTab ? NSFontWeightMedium : NSFontWeightRegular];
        NSColor *fg = self.isActiveTab ? p.onSurface : p.muted;
        NSDictionary *attrs = @{
            NSFontAttributeName: font,
            NSForegroundColorAttributeName: fg,
            NSParagraphStyleAttributeName: para,
        };
        NSSize sz = [self.titleText sizeWithAttributes:attrs];
        NSRect tr = NSMakeRect(leftX, (self.bounds.size.height - sz.height) * 0.5, textRight - leftX, sz.height);
        [self.titleText drawInRect:tr withAttributes:attrs];
    }
}
@end

// --- Colored Surface Band View (Toolbar 44px / Tab Strip 36px / Card / Banner) ---
@interface SSSurfaceBandView : NSView
@property (nonatomic, strong) NSColor *fillColor;
@property (nonatomic, strong) NSColor *bottomBorderColor;
@property (nonatomic, strong) NSColor *boxBorderColor;
@property (nonatomic) CGFloat cornerRadius;
@property (nonatomic) BOOL castsFloatingShadow;
@end

@implementation SSSurfaceBandView

- (BOOL)isFlipped {
    return YES;
}

- (void)drawRect:(NSRect)dirtyRect {
    (void)dirtyRect;
    [NSGraphicsContext saveGraphicsState];
    if (self.castsFloatingShadow) {
        NSShadow *shadow = [[NSShadow alloc] init];
        shadow.shadowColor = [NSColor colorWithCalibratedWhite:0.0 alpha:0.28];
        shadow.shadowOffset = NSMakeSize(0.0, -6.0);
        shadow.shadowBlurRadius = 24.0;
        [shadow set];
    }

    if (self.cornerRadius > 0.0) {
        NSRect r = NSInsetRect(self.bounds, 0.5, 0.5);
        NSBezierPath *path = [NSBezierPath bezierPathWithRoundedRect:r
                                                             xRadius:self.cornerRadius
                                                             yRadius:self.cornerRadius];
        if (self.fillColor) {
            [self.fillColor setFill];
            [path fill];
        }
        [NSGraphicsContext restoreGraphicsState];
        [NSGraphicsContext saveGraphicsState];
        if (self.boxBorderColor) {
            [self.boxBorderColor setStroke];
            path.lineWidth = 1.0;
            [path stroke];
        }
    } else {
        if (self.fillColor) {
            [self.fillColor setFill];
            NSRectFillUsingOperation(self.bounds, NSCompositingOperationSourceOver);
        }
        if (self.bottomBorderColor) {
            [self.bottomBorderColor setFill];
            NSRect line = NSMakeRect(0.0, self.bounds.size.height - 1.0, self.bounds.size.width, 1.0);
            NSRectFillUsingOperation(line, NSCompositingOperationSourceOver);
        }
    }
    [NSGraphicsContext restoreGraphicsState];
}
@end

// --- Pill Badge View (`9999px` rounded badge per DESIGN.md) ---
@interface SSBadgeView : NSView
@property (nonatomic, copy) NSString *text;
@property (nonatomic, strong) NSColor *fillColor;
@property (nonatomic, strong) NSColor *borderColor;
@property (nonatomic, strong) NSColor *textColor;
@end

@implementation SSBadgeView
- (BOOL)isFlipped {
    return YES;
}
- (void)drawRect:(NSRect)dirtyRect {
    (void)dirtyRect;
    CGFloat radius = self.bounds.size.height * 0.5;
    NSBezierPath *p = [NSBezierPath bezierPathWithRoundedRect:NSInsetRect(self.bounds, 0.5, 0.5)
                                                      xRadius:radius
                                                      yRadius:radius];
    if (self.fillColor) {
        [self.fillColor setFill];
        [p fill];
    }
    if (self.borderColor) {
        [self.borderColor setStroke];
        p.lineWidth = 1.0;
        [p stroke];
    }
    if (self.text.length > 0 && self.textColor) {
        NSMutableParagraphStyle *para = [[NSMutableParagraphStyle alloc] init];
        para.alignment = NSTextAlignmentCenter;
        para.lineBreakMode = NSLineBreakByTruncatingTail;
        NSDictionary *attrs = @{
            NSFontAttributeName: [NSFont monospacedDigitSystemFontOfSize:11.0 weight:NSFontWeightMedium],
            NSForegroundColorAttributeName: self.textColor,
            NSParagraphStyleAttributeName: para,
        };
        NSSize sz = [self.text sizeWithAttributes:attrs];
        NSRect tr = NSMakeRect(6.0, (self.bounds.size.height - sz.height) * 0.5,
                               MAX(0.0, self.bounds.size.width - 12.0), sz.height);
        [self.text drawInRect:tr withAttributes:attrs];
    }
}
@end

// --- Overlay Backdrop View (`scrim` for sheets, click-outside dismissal for sheets/popovers) ---
@interface SSOverlayBackdropView : NSView
@property (nonatomic, strong) NSColor *scrimColor;
@property (nonatomic, weak) NSView *cardView;
@property (nonatomic, copy) void (^onBackdropClick)(void);
@end

@implementation SSOverlayBackdropView
- (BOOL)isFlipped {
    return YES;
}
- (void)mouseDown:(NSEvent *)event {
    NSPoint local = [self convertPoint:event.locationInWindow fromView:nil];
    if (self.cardView && NSPointInRect(local, self.cardView.frame)) {
        return;
    }
    if (self.onBackdropClick) {
        self.onBackdropClick();
    }
}
- (void)drawRect:(NSRect)dirtyRect {
    (void)dirtyRect;
    if (self.scrimColor) {
        [self.scrimColor setFill];
        NSRectFillUsingOperation(self.bounds, NSCompositingOperationSourceOver);
    }
}
@end

// --- Transient Floating Status Pill inside WebView top-right (0 extra chrome height) ---
@interface SSToastBannerView : NSView
@property (nonatomic, copy) NSString *message;
@property (nonatomic) BOOL isDanger;
@property (nonatomic, strong) SSPalette *palette;
@property (nonatomic, copy) void (^onDismiss)(void);
@end

@implementation SSToastBannerView
- (BOOL)isFlipped {
    return YES;
}
- (void)mouseUp:(NSEvent *)event {
    (void)event;
    if (self.onDismiss) {
        self.onDismiss();
    }
}
- (void)drawRect:(NSRect)dirtyRect {
    (void)dirtyRect;
    SSPalette *p = self.palette;
    if (!p || self.message.length == 0) {
        return;
    }
    NSColor *bg = self.isDanger ? p.dangerSubtle : p.successSubtle;
    NSColor *fg = self.isDanger ? p.danger : p.success;
    NSRect box = NSInsetRect(self.bounds, 0.5, 0.5);
    NSBezierPath *path = [NSBezierPath bezierPathWithRoundedRect:box xRadius:8.0 yRadius:8.0];
    [bg setFill];
    [path fill];
    [fg setStroke];
    path.lineWidth = 1.0;
    [path stroke];

    NSRect iconRect = NSMakeRect(10.0, (self.bounds.size.height - 15.0) * 0.5, 15.0, 15.0);
    ssDrawVectorIcon(self.isDanger ? SSIconAlert : SSIconCheck, iconRect, fg);

    NSMutableParagraphStyle *para = [[NSMutableParagraphStyle alloc] init];
    para.lineBreakMode = NSLineBreakByTruncatingTail;
    NSDictionary *attrs = @{
        NSFontAttributeName: [NSFont monospacedDigitSystemFontOfSize:12.5 weight:NSFontWeightMedium],
        NSForegroundColorAttributeName: fg,
        NSParagraphStyleAttributeName: para,
    };
    NSSize sz = [self.message sizeWithAttributes:attrs];
    NSRect tr = NSMakeRect(31.0, (self.bounds.size.height - sz.height) * 0.5,
                           MAX(0.0, self.bounds.size.width - 42.0), sz.height);
    [self.message drawInRect:tr withAttributes:attrs];
}
@end

static NSTextField *ssMakeLabel(NSRect frame, NSString *text, CGFloat size, NSFontWeight weight, NSColor *color) {
    NSTextField *lbl = [[NSTextField alloc] initWithFrame:frame];
    lbl.stringValue = text ?: @"";
    lbl.editable = NO;
    lbl.selectable = NO;
    lbl.bordered = NO;
    lbl.bezeled = NO;
    lbl.drawsBackground = NO;
    lbl.font = [NSFont monospacedDigitSystemFontOfSize:size weight:weight];
    lbl.textColor = color;
    lbl.lineBreakMode = NSLineBreakByTruncatingTail;
    return lbl;
}

// --- Per-Tab Live WKWebView Wrapper ---
@class SSBrowserWindowController;

@interface SSTabWebViewEntry : NSObject <WKNavigationDelegate, WKUIDelegate, WKScriptMessageHandler>
@property (nonatomic, weak) SSBrowserWindowController *ownerWindow;
@property (nonatomic, copy) NSString *tabId;
@property (nonatomic, strong) WKWebView *webView;
@property (nonatomic) BOOL hasPendingRestoreScroll;
@property (nonatomic) double restoreScrollX;
@property (nonatomic) double restoreScrollY;
@end

// Weak trampoline preventing WKUserContentController -> SSTabWebViewEntry -> WKWebView retain cycles.
@interface SSScriptMessageProxy : NSObject <WKScriptMessageHandler>
@property (nonatomic, weak) id<WKScriptMessageHandler> target;
@end

@implementation SSScriptMessageProxy
- (void)userContentController:(WKUserContentController *)ucc didReceiveScriptMessage:(WKScriptMessage *)message {
    [self.target userContentController:ucc didReceiveScriptMessage:message];
}
@end

// --- Custom Window routing Cmd-shortcuts cleanly to Rust ---
@interface SSBrowserWindow : NSWindow
@property (nonatomic) uint64_t starstreamWindowId;
@end

@implementation SSBrowserWindow
- (BOOL)performKeyEquivalent:(NSEvent *)event {
    NSEventModifierFlags flags = event.modifierFlags & NSEventModifierFlagDeviceIndependentFlagsMask;
    BOOL cmd = (flags & NSEventModifierFlagCommand) != 0;
    BOOL shift = (flags & NSEventModifierFlagShift) != 0;
    BOOL alt = (flags & NSEventModifierFlagOption) != 0;
    BOOL ctrl = (flags & NSEventModifierFlagControl) != 0;

    if (!cmd && !shift && !alt && !ctrl && event.keyCode == 53) {
        // Escape key dismisses any active sheet/popover or cancels destructive confirmation.
        ss_rust_on_overlay_dismiss(self.starstreamWindowId);
    }

    if (cmd && !ctrl) {
        NSString *chars = event.charactersIgnoringModifiers ?: @"";
        NSString *lower = chars.lowercaseString;
        // Let standard text editing commands pass straight through to Edit menu / responder chain.
        if (!shift && !alt &&
            ([lower isEqualToString:@"c"] || [lower isEqualToString:@"v"] ||
             [lower isEqualToString:@"x"] || [lower isEqualToString:@"a"] ||
             [lower isEqualToString:@"z"] || [lower isEqualToString:@"q"] ||
             [lower isEqualToString:@"h"] || [lower isEqualToString:@"m"])) {
            return [super performKeyEquivalent:event];
        }
        if (shift && !alt && [lower isEqualToString:@"z"]) {
            return [super performKeyEquivalent:event];
        }

        if (chars.length > 0) {
            uint8_t mask = 0x01;
            if (shift) mask |= 0x02;
            if (alt) mask |= 0x04;
            const char *utf8 = chars.UTF8String;
            if (utf8) {
                // Match only shortcuts handled by Starstream so unhandled equivalents fall back.
                BOOL isBrowserShortcut =
                    (!shift && !alt && (
                        [lower isEqualToString:@"t"] || [lower isEqualToString:@"w"] ||
                        [lower isEqualToString:@"l"] || [lower isEqualToString:@"r"] ||
                        [lower isEqualToString:@"."] || [lower isEqualToString:@"["] ||
                        [lower isEqualToString:@"]"] ||
                        ([lower characterAtIndex:0] >= '1' && [lower characterAtIndex:0] <= '9')
                    )) ||
                    (shift && !alt && (
                        [lower isEqualToString:@"n"] || [lower isEqualToString:@"l"] ||
                        [lower isEqualToString:@"w"]
                    )) ||
                    (alt && !shift && [lower isEqualToString:@"l"]);
                if (isBrowserShortcut) {
                    ss_rust_on_shortcut_key(self.starstreamWindowId, utf8, mask);
                    return YES;
                }
            }
        }
    }
    return [super performKeyEquivalent:event];
}
@end

// --- Flipped Root Content View ---
@interface SSRootContentView : NSView
@property (nonatomic, copy) void (^onResize)(NSSize newSize);
@end

@implementation SSRootContentView
- (BOOL)isFlipped {
    return YES;
}
- (void)resizeSubviewsWithOldSize:(NSSize)oldSize {
    [super resizeSubviewsWithOldSize:oldSize];
    if (self.onResize) {
        self.onResize(self.bounds.size);
    }
}
@end

// --- Per-Workspace Browser Window Controller ---
@interface SSBrowserWindowController : NSObject <NSWindowDelegate>
@property (nonatomic) uint64_t windowId;
@property (nonatomic, copy) NSString *workspaceUuid;
@property (nonatomic, strong) SSBrowserWindow *window;
@property (nonatomic, strong) SSRootContentView *rootView;
@property (nonatomic, strong) SSSurfaceBandView *toolbarView;
@property (nonatomic, strong) SSSurfaceBandView *tabStripView;
@property (nonatomic, strong) NSView *webViewContainer;
@property (nonatomic, strong) SSToastBannerView *toastView;
@property (nonatomic, strong) SSOverlayBackdropView *overlayBackdrop;

@property (nonatomic, strong) SSButton *backButton;
@property (nonatomic, strong) SSButton *forwardButton;
@property (nonatomic, strong) SSButton *reloadStopButton;
@property (nonatomic, strong) SSButton *workspaceButton;
@property (nonatomic, strong) SSInputBoxView *addressBox;
@property (nonatomic, strong) SSButton *vaultButton;
@property (nonatomic, strong) SSButton *vaultManageButton;
@property (nonatomic, strong) SSButton *themeButton;
@property (nonatomic, strong) SSButton *addTabButton;

@property (nonatomic, strong) NSMutableArray<SSTabPillView *> *tabPillViews;
@property (nonatomic, strong) NSMutableDictionary<NSString *, SSTabWebViewEntry *> *liveWebViews;
@property (nonatomic, copy) NSString *activeTabId;
@property (nonatomic, strong) SSPalette *palette;
@property (nonatomic, copy) NSString *renderedOverlaySignature;

// Overlay input references preserved across minor refreshes while the same sheet remains open.
@property (nonatomic, strong) SSInputBoxView *wsNameInput;
@property (nonatomic, strong) SSInputBoxView *wsFolderInput;
@property (nonatomic, strong) SSInputBoxView *vaultServerInput;
@property (nonatomic, strong) SSInputBoxView *vaultEmailInput;
@property (nonatomic, strong) SSInputBoxView *vaultPasswordInput;
@property (nonatomic, strong) SSInputBoxView *vaultTwoFactorInput;
@property (nonatomic) BOOL suppressCloseCallback;

- (instancetype)initWithWindowId:(uint64_t)winId
                   workspaceUuid:(NSString *)wsUuid
                            rect:(NSRect)contentRect;
- (void)syncWithViewModel:(NSDictionary *)vm;
@end

@implementation SSTabWebViewEntry

- (void)reportStateToRustWithWebView:(WKWebView *)wv {
    SSBrowserWindowController *owner = self.ownerWindow;
    if (!owner) {
        return;
    }
    const char *urlCStr = wv.URL.absoluteString.UTF8String;
    const char *titleCStr = wv.title.UTF8String;
    ss_rust_on_webview_state(
        owner.windowId,
        self.tabId.UTF8String,
        urlCStr,
        titleCStr,
        wv.isLoading,
        wv.canGoBack,
        wv.canGoForward
    );
}

- (void)webView:(WKWebView *)webView
    decidePolicyForNavigationAction:(WKNavigationAction *)navigationAction
                    decisionHandler:(void (^)(WKNavigationActionPolicy))decisionHandler {
    (void)webView;
    NSString *urlStr = navigationAction.request.URL.absoluteString ?: @"";
    if (urlStr.length == 0) {
        decisionHandler(WKNavigationActionPolicyCancel);
        return;
    }
    if (!ss_rust_is_navigable_url_allowed(urlStr.UTF8String)) {
        decisionHandler(WKNavigationActionPolicyCancel);
        return;
    }
    if (navigationAction.targetFrame == nil) {
        SSBrowserWindowController *owner = self.ownerWindow;
        if (owner) {
            ss_rust_on_open_new_tab_url(owner.windowId, urlStr.UTF8String);
        }
        decisionHandler(WKNavigationActionPolicyCancel);
        return;
    }
    decisionHandler(WKNavigationActionPolicyAllow);
}

- (WKWebView *)webView:(WKWebView *)webView
    createWebViewWithConfiguration:(WKWebViewConfiguration *)configuration
               forNavigationAction:(WKNavigationAction *)navigationAction
                    windowFeatures:(WKWindowFeatures *)windowFeatures {
    (void)webView;
    (void)configuration;
    (void)windowFeatures;
    NSString *urlStr = navigationAction.request.URL.absoluteString ?: @"";
    SSBrowserWindowController *owner = self.ownerWindow;
    if (owner && urlStr.length > 0 && ss_rust_is_navigable_url_allowed(urlStr.UTF8String)) {
        ss_rust_on_open_new_tab_url(owner.windowId, urlStr.UTF8String);
    }
    return nil;
}

- (void)webView:(WKWebView *)webView didStartProvisionalNavigation:(WKNavigation *)navigation {
    (void)navigation;
    [self reportStateToRustWithWebView:webView];
}

- (void)webView:(WKWebView *)webView didCommitNavigation:(WKNavigation *)navigation {
    (void)navigation;
    [self reportStateToRustWithWebView:webView];
}

- (void)webView:(WKWebView *)webView didFinishNavigation:(WKNavigation *)navigation {
    (void)navigation;
    [self reportStateToRustWithWebView:webView];
    __weak SSTabWebViewEntry *weakTitleSelf = self;
    [webView evaluateJavaScript:@"document.title || ''" completionHandler:^(id titleRes, NSError *err) {
        (void)err;
        SSTabWebViewEntry *s = weakTitleSelf;
        SSBrowserWindowController *owner = s.ownerWindow;
        if (s && owner && [titleRes isKindOfClass:[NSString class]] && [(NSString *)titleRes length] > 0) {
            ss_rust_on_webview_state(
                owner.windowId,
                s.tabId.UTF8String,
                webView.URL.absoluteString.UTF8String,
                [(NSString *)titleRes UTF8String],
                webView.isLoading,
                webView.canGoBack,
                webView.canGoForward
            );
        }
    }];
    if (self.hasPendingRestoreScroll) {
        double sx = self.restoreScrollX;
        double sy = self.restoreScrollY;
        self.hasPendingRestoreScroll = NO;
        NSString *js = [NSString stringWithFormat:
            @"window.scrollTo(%.2f, %.2f);"
             "setTimeout(function(){ window.scrollTo(%.2f, %.2f); }, 25);"
             "[window.scrollX, window.scrollY];",
            sx, sy, sx, sy];
        __weak SSTabWebViewEntry *weakSelf = self;
        [webView evaluateJavaScript:js completionHandler:^(id result, NSError *error) {
            (void)error;
            SSTabWebViewEntry *strongSelf = weakSelf;
            SSBrowserWindowController *owner = strongSelf.ownerWindow;
            if (strongSelf && owner && [result isKindOfClass:[NSArray class]] && [(NSArray *)result count] >= 2) {
                NSArray<NSNumber *> *coords = (NSArray<NSNumber *> *)result;
                ss_rust_on_webview_scroll(
                    owner.windowId,
                    strongSelf.tabId.UTF8String,
                    coords[0].doubleValue,
                    coords[1].doubleValue
                );
            }
        }];
    }
}

- (void)webView:(WKWebView *)webView didFailProvisionalNavigation:(WKNavigation *)navigation withError:(NSError *)error {
    (void)navigation;
    (void)error;
    self.hasPendingRestoreScroll = NO;
    [self reportStateToRustWithWebView:webView];
}

- (void)webView:(WKWebView *)webView didFailNavigation:(WKNavigation *)navigation withError:(NSError *)error {
    (void)navigation;
    (void)error;
    self.hasPendingRestoreScroll = NO;
    [self reportStateToRustWithWebView:webView];
}

- (void)userContentController:(WKUserContentController *)userContentController
      didReceiveScriptMessage:(WKScriptMessage *)message {
    (void)userContentController;
    if (self.hasPendingRestoreScroll) {
        return;
    }
    if (![message.name isEqualToString:@"ssScroll"] || ![message.body isKindOfClass:[NSDictionary class]]) {
        return;
    }
    SSBrowserWindowController *owner = self.ownerWindow;
    if (!owner) {
        return;
    }
    NSDictionary *dict = (NSDictionary *)message.body;
    double sx = [dict[@"x"] doubleValue];
    double sy = [dict[@"y"] doubleValue];
    ss_rust_on_webview_scroll(owner.windowId, self.tabId.UTF8String, sx, sy);
}

@end

@implementation SSBrowserWindowController

- (instancetype)initWithWindowId:(uint64_t)winId
                   workspaceUuid:(NSString *)wsUuid
                            rect:(NSRect)contentRect {
    self = [super init];
    if (self) {
        _windowId = winId;
        _workspaceUuid = [wsUuid copy];
        _tabPillViews = [NSMutableArray array];
        _liveWebViews = [NSMutableDictionary dictionary];

        NSWindowStyleMask mask = NSWindowStyleMaskTitled |
                                 NSWindowStyleMaskClosable |
                                 NSWindowStyleMaskMiniaturizable |
                                 NSWindowStyleMaskResizable;
        _window = [[SSBrowserWindow alloc] initWithContentRect:contentRect
                                                     styleMask:mask
                                                       backing:NSBackingStoreBuffered
                                                         defer:NO];
        _window.starstreamWindowId = winId;
        _window.releasedWhenClosed = NO;
        _window.contentMinSize = NSMakeSize(800.0, 560.0);
        _window.delegate = self;

        NSRect bounds = NSMakeRect(0.0, 0.0, contentRect.size.width, contentRect.size.height);
        _rootView = [[SSRootContentView alloc] initWithFrame:bounds];
        _rootView.autoresizingMask = NSViewWidthSizable | NSViewHeightSizable;
        __weak SSBrowserWindowController *weakSelf = self;
        _rootView.onResize = ^(NSSize newSize) {
            SSBrowserWindowController *s = weakSelf;
            if (!s) return;
            NSRect wf = s.window.frame;
            ss_rust_on_window_resized(s.windowId, wf.origin.x, wf.origin.y, newSize.width, newSize.height);
        };
        _window.contentView = _rootView;

        _toolbarView = [[SSSurfaceBandView alloc] initWithFrame:NSMakeRect(0.0, 0.0, bounds.size.width, 44.0)];
        _tabStripView = [[SSSurfaceBandView alloc] initWithFrame:NSMakeRect(0.0, 44.0, bounds.size.width, 36.0)];
        _webViewContainer = [[NSView alloc] initWithFrame:NSMakeRect(0.0, 80.0, bounds.size.width, bounds.size.height - 80.0)];
        _toastView = [[SSToastBannerView alloc] initWithFrame:NSZeroRect];
        _toastView.hidden = YES;
        _toastView.onDismiss = ^{
            SSBrowserWindowController *s = weakSelf;
            if (s) ss_rust_on_toolbar_action(s.windowId, SSToolbarActionDismissNotice);
        };

        _overlayBackdrop = [[SSOverlayBackdropView alloc] initWithFrame:bounds];
        _overlayBackdrop.hidden = YES;
        _overlayBackdrop.onBackdropClick = ^{
            SSBrowserWindowController *s = weakSelf;
            if (s) ss_rust_on_overlay_dismiss(s.windowId);
        };

        [_rootView addSubview:_toolbarView];
        [_rootView addSubview:_tabStripView];
        [_rootView addSubview:_webViewContainer];
        [_rootView addSubview:_toastView];
        [_rootView addSubview:_overlayBackdrop];

        [self setupToolbarControls];
        [_window setContentSize:contentRect.size];
        [_window makeKeyAndOrderFront:nil];
    }
    return self;
}

- (void)setupToolbarControls {
    __weak SSBrowserWindowController *weakSelf = self;

    _backButton = [[SSButton alloc] initWithFrame:NSZeroRect];
    _backButton.tier = SSButtonTierQuiet;
    _backButton.leadingIcon = SSIconBack;
    _backButton.toolTip = @"戻る (Cmd+[)";
    _backButton.onClick = ^{
        SSBrowserWindowController *s = weakSelf;
        if (s) ss_rust_on_toolbar_action(s.windowId, SSToolbarActionBack);
    };

    _forwardButton = [[SSButton alloc] initWithFrame:NSZeroRect];
    _forwardButton.tier = SSButtonTierQuiet;
    _forwardButton.leadingIcon = SSIconForward;
    _forwardButton.toolTip = @"進む (Cmd+])";
    _forwardButton.onClick = ^{
        SSBrowserWindowController *s = weakSelf;
        if (s) ss_rust_on_toolbar_action(s.windowId, SSToolbarActionForward);
    };

    _reloadStopButton = [[SSButton alloc] initWithFrame:NSZeroRect];
    _reloadStopButton.tier = SSButtonTierQuiet;
    _reloadStopButton.leadingIcon = SSIconReload;
    _reloadStopButton.toolTip = @"再読み込み / 停止 (Cmd+R)";
    _reloadStopButton.onClick = ^{
        SSBrowserWindowController *s = weakSelf;
        if (s) ss_rust_on_toolbar_action(s.windowId, SSToolbarActionReloadStop);
    };

    _workspaceButton = [[SSButton alloc] initWithFrame:NSZeroRect];
    _workspaceButton.tier = SSButtonTierSecondary;
    _workspaceButton.leadingIcon = SSIconWorkspace;
    _workspaceButton.trailingIcon = SSIconChevronDown;
    _workspaceButton.toolTip = @"Workspace を切り替え (Cmd+Shift+N)";
    _workspaceButton.onClick = ^{
        SSBrowserWindowController *s = weakSelf;
        if (s) ss_rust_on_toolbar_action(s.windowId, SSToolbarActionWorkspace);
    };

    _addressBox = [[SSInputBoxView alloc] initWithFrame:NSZeroRect secure:NO];
    _addressBox.placeholderText = @"URL または検索語を入力";
    _addressBox.textField.accessibilityLabel = @"アドレスバー";
    _addressBox.onSubmit = ^(NSString *value) {
        SSBrowserWindowController *s = weakSelf;
        if (s) {
            [s.window makeFirstResponder:nil];
            ss_rust_on_address_submitted(s.windowId, value.UTF8String ?: "");
        }
    };

    _vaultButton = [[SSButton alloc] initWithFrame:NSZeroRect];
    _vaultButton.toolTip = @"Vaultwarden 解錠 / 自動入力 (Cmd+Shift+L)";
    _vaultButton.onClick = ^{
        SSBrowserWindowController *s = weakSelf;
        if (s) ss_rust_on_toolbar_action(s.windowId, SSToolbarActionVaultPrimary);
    };

    _vaultManageButton = [[SSButton alloc] initWithFrame:NSZeroRect];
    _vaultManageButton.tier = SSButtonTierQuiet;
    _vaultManageButton.leadingIcon = SSIconShield;
    _vaultManageButton.toolTip = @"Vault 状態と施錠 (Cmd+Option+L)";
    _vaultManageButton.hidden = YES;
    _vaultManageButton.onClick = ^{
        SSBrowserWindowController *s = weakSelf;
        if (s) ss_rust_on_toolbar_action(s.windowId, SSToolbarActionVaultManage);
    };

    _themeButton = [[SSButton alloc] initWithFrame:NSZeroRect];
    _themeButton.tier = SSButtonTierQuiet;
    _themeButton.leadingIcon = SSIconThemeSumi;
    _themeButton.toolTip = @"外観テーマ切り替え (Sumi / Yuki / 自動)";
    _themeButton.onClick = ^{
        SSBrowserWindowController *s = weakSelf;
        if (s) ss_rust_on_toolbar_action(s.windowId, SSToolbarActionThemeCycle);
    };

    [_toolbarView addSubview:_backButton];
    [_toolbarView addSubview:_forwardButton];
    [_toolbarView addSubview:_reloadStopButton];
    [_toolbarView addSubview:_workspaceButton];
    [_toolbarView addSubview:_addressBox];
    [_toolbarView addSubview:_vaultButton];
    [_toolbarView addSubview:_vaultManageButton];
    [_toolbarView addSubview:_themeButton];

    _addTabButton = [[SSButton alloc] initWithFrame:NSZeroRect];
    _addTabButton.tier = SSButtonTierQuiet;
    _addTabButton.leadingIcon = SSIconPlus;
    _addTabButton.toolTip = @"新規タブ (Cmd+T)";
    _addTabButton.onClick = ^{
        SSBrowserWindowController *s = weakSelf;
        if (s) ss_rust_on_toolbar_action(s.windowId, SSToolbarActionNewTab);
    };
    [_tabStripView addSubview:_addTabButton];
}

- (void)windowWillClose:(NSNotification *)notification {
    (void)notification;
    NSArray<NSString *> *tabKeys = [self.liveWebViews allKeys];
    for (NSString *tid in tabKeys) {
        [self destroyWebViewForTabId:tid];
    }
    if (!self.suppressCloseCallback) {
        ss_rust_on_window_closed(self.windowId);
    }
}

- (void)windowDidMove:(NSNotification *)notification {
    (void)notification;
    NSRect wf = self.window.frame;
    NSSize cs = self.rootView.bounds.size;
    ss_rust_on_window_resized(self.windowId, wf.origin.x, wf.origin.y, cs.width, cs.height);
}

- (void)destroyWebViewForTabId:(NSString *)tabUuid {
    SSTabWebViewEntry *entry = self.liveWebViews[tabUuid];
    if (!entry) {
        return;
    }
    WKWebView *wv = entry.webView;
    [wv stopLoading];
    wv.navigationDelegate = nil;
    wv.UIDelegate = nil;
    [wv.configuration.userContentController removeAllScriptMessageHandlersFromContentWorld:WKContentWorld.defaultClientWorld];
    [wv.configuration.userContentController removeAllUserScripts];
    [wv removeFromSuperview];
    entry.webView = nil;
    [self.liveWebViews removeObjectForKey:tabUuid];
}

- (void)spawnOrRestoreWebViewForTabId:(NSString *)tabUuid
                                  url:(NSString *)urlStr
                              scrollX:(double)scrollX
                              scrollY:(double)scrollY {
    SSTabWebViewEntry *existing = self.liveWebViews[tabUuid];
    if (existing && existing.webView) {
        existing.webView.frame = self.webViewContainer.bounds;
        if (urlStr.length > 0 && ![urlStr isEqualToString:@"about:blank"]) {
            NSURL *targetURL = [NSURL URLWithString:urlStr];
            if (targetURL) {
                existing.hasPendingRestoreScroll = (scrollX > 0.5 || scrollY > 0.5);
                existing.restoreScrollX = scrollX;
                existing.restoreScrollY = scrollY;
                [existing.webView loadRequest:[NSURLRequest requestWithURL:targetURL]];
            }
        }
        return;
    }

    NSUUID *wsUUID = [[NSUUID alloc] initWithUUIDString:self.workspaceUuid];
    WKWebViewConfiguration *cfg = [[WKWebViewConfiguration alloc] init];
    if (wsUUID) {
        cfg.websiteDataStore = [WKWebsiteDataStore dataStoreForIdentifier:wsUUID];
    }

    SSTabWebViewEntry *entry = [[SSTabWebViewEntry alloc] init];
    entry.ownerWindow = self;
    entry.tabId = tabUuid;
    entry.hasPendingRestoreScroll = (scrollX > 0.5 || scrollY > 0.5);
    entry.restoreScrollX = scrollX;
    entry.restoreScrollY = scrollY;

    SSScriptMessageProxy *proxy = [[SSScriptMessageProxy alloc] init];
    proxy.target = entry;
    [cfg.userContentController addScriptMessageHandler:proxy
                                          contentWorld:WKContentWorld.defaultClientWorld
                                                  name:@"ssScroll"];

    NSString *scrollHookJS =
        @"(function(){"
         "  function postScroll(){"
         "    if (window.webkit && window.webkit.messageHandlers && window.webkit.messageHandlers.ssScroll) {"
         "      window.webkit.messageHandlers.ssScroll.postMessage({x: window.scrollX || 0, y: window.scrollY || 0});"
         "    }"
         "  }"
         "  let timer = null;"
         "  window.addEventListener('scroll', function(){"
         "    postScroll();"
         "    if (timer) clearTimeout(timer);"
         "    timer = setTimeout(postScroll, 40);"
         "  }, {passive: true});"
         "})();";
    WKUserScript *userScript = [[WKUserScript alloc]
          initWithSource:scrollHookJS
           injectionTime:WKUserScriptInjectionTimeAtDocumentEnd
        forMainFrameOnly:YES
          inContentWorld:WKContentWorld.defaultClientWorld];
    [cfg.userContentController addUserScript:userScript];

    WKWebView *wv = [[WKWebView alloc] initWithFrame:self.webViewContainer.bounds configuration:cfg];
    wv.autoresizingMask = NSViewWidthSizable | NSViewHeightSizable;
    wv.navigationDelegate = entry;
    wv.UIDelegate = entry;
    if (self.palette) {
        wv.underPageBackgroundColor = self.palette.surface;
    }
    entry.webView = wv;
    self.liveWebViews[tabUuid] = entry;
    [self.webViewContainer addSubview:wv];

    if (urlStr.length > 0 && ![urlStr isEqualToString:@"about:blank"]) {
        NSURL *nsurl = [NSURL URLWithString:urlStr];
        if (nsurl) {
            [wv loadRequest:[NSURLRequest requestWithURL:nsurl]];
        }
    }
}

- (void)showActiveWebViewForTabId:(NSString *)tabUuid {
    self.activeTabId = tabUuid;
    for (NSString *key in self.liveWebViews) {
        SSTabWebViewEntry *entry = self.liveWebViews[key];
        BOOL active = [key isEqualToString:tabUuid];
        entry.webView.hidden = !active;
        if (active) {
            entry.webView.frame = self.webViewContainer.bounds;
        }
    }
}

- (void)syncWithViewModel:(NSDictionary *)vm {
    if (![vm isKindOfClass:[NSDictionary class]]) {
        return;
    }
    SSPalette *p = ssParsePalette(vm[@"palette"]);
    self.palette = p;

    NSAppearanceName appName = p.isDark ? NSAppearanceNameDarkAqua : NSAppearanceNameAqua;
    self.window.appearance = [NSAppearance appearanceNamed:appName];
    self.window.backgroundColor = p.surface;
    NSString *winTitle = vm[@"window_title"];
    if ([winTitle isKindOfClass:[NSString class]]) {
        self.window.title = winTitle;
    }

    NSRect toolbarRect = ssRectFromDict(vm[@"toolbar_rect"]);
    NSRect stripRect = ssRectFromDict(vm[@"tab_strip_rect"]);
    NSRect webRect = ssRectFromDict(vm[@"webview_rect"]);

    self.toolbarView.frame = toolbarRect;
    self.toolbarView.fillColor = p.surfaceSubtle;
    self.toolbarView.bottomBorderColor = p.borderSubtle;
    [self.toolbarView setNeedsDisplay:YES];

    self.tabStripView.frame = stripRect;
    self.tabStripView.fillColor = p.surface;
    self.tabStripView.bottomBorderColor = p.borderSubtle;
    [self.tabStripView setNeedsDisplay:YES];

    self.webViewContainer.frame = webRect;
    for (NSString *key in self.liveWebViews) {
        WKWebView *wv = self.liveWebViews[key].webView;
        wv.frame = self.webViewContainer.bounds;
        wv.underPageBackgroundColor = p.surface;
    }

    NSDictionary *nav = vm[@"navigation"];
    self.backButton.frame = ssRectFromDict(vm[@"back_rect"]);
    self.backButton.palette = p;
    self.backButton.enabled = [nav[@"can_go_back"] boolValue];
    [self.backButton setNeedsDisplay:YES];

    self.forwardButton.frame = ssRectFromDict(vm[@"forward_rect"]);
    self.forwardButton.palette = p;
    self.forwardButton.enabled = [nav[@"can_go_forward"] boolValue];
    [self.forwardButton setNeedsDisplay:YES];

    self.reloadStopButton.frame = ssRectFromDict(vm[@"reload_stop_rect"]);
    self.reloadStopButton.palette = p;
    self.reloadStopButton.leadingIcon = [nav[@"reload_shows_stop"] boolValue] ? SSIconStop : SSIconReload;
    [self.reloadStopButton setNeedsDisplay:YES];

    self.workspaceButton.frame = ssRectFromDict(vm[@"workspace_rect"]);
    self.workspaceButton.palette = p;
    self.workspaceButton.title = [vm[@"workspace_name"] isKindOfClass:[NSString class]] ? vm[@"workspace_name"] : @"Default";
    [self.workspaceButton setNeedsDisplay:YES];

    self.addressBox.frame = ssRectFromDict(vm[@"address_rect"]);
    if (![self.addressBox isFieldFocused]) {
        NSString *addrText = [vm[@"address_text"] isKindOfClass:[NSString class]] ? vm[@"address_text"] : @"";
        self.addressBox.textField.stringValue = addrText;
    }
    [self.addressBox applyPalette:p];

    NSDictionary *vaultDict = vm[@"vault"];
    self.vaultButton.frame = ssRectFromDict(vm[@"vault_rect"]);
    self.vaultButton.palette = p;
    self.vaultButton.title = [vaultDict[@"label"] isKindOfClass:[NSString class]] ? vaultDict[@"label"] : @"Vault 解錠";
    BOOL unlocked = [vaultDict[@"is_unlocked"] boolValue];
    self.vaultButton.leadingIcon = unlocked ? SSIconKey : SSIconVaultLocked;
    NSString *tierStr = vaultDict[@"tier"];
    self.vaultButton.tier = [tierStr isEqualToString:@"primary"] ? SSButtonTierPrimary : SSButtonTierSecondary;
    [self.vaultButton setNeedsDisplay:YES];

    id mgrRectVal = vm[@"vault_manage_rect"];
    if ([mgrRectVal isKindOfClass:[NSDictionary class]]) {
        self.vaultManageButton.hidden = NO;
        self.vaultManageButton.frame = ssRectFromDict(mgrRectVal);
        self.vaultManageButton.palette = p;
        [self.vaultManageButton setNeedsDisplay:YES];
    } else {
        self.vaultManageButton.hidden = YES;
    }

    self.themeButton.frame = ssRectFromDict(vm[@"theme_rect"]);
    self.themeButton.palette = p;
    NSString *themeMode = vm[@"theme_mode"];
    if ([themeMode isEqualToString:@"yuki"]) {
        self.themeButton.leadingIcon = SSIconThemeYuki;
    } else if ([themeMode isEqualToString:@"auto"]) {
        self.themeButton.leadingIcon = SSIconThemeAuto;
    } else {
        self.themeButton.leadingIcon = SSIconThemeSumi;
    }
    [self.themeButton setNeedsDisplay:YES];

    [self syncTabsFromArray:vm[@"tabs"] newTabRect:ssRectFromDict(vm[@"new_tab_rect"]) stripOffsetY:stripRect.origin.y];
    [self syncToastFromDict:vm[@"status_notice"] webRect:webRect];
    [self syncOverlayFromViewModel:vm];
}

- (void)syncTabsFromArray:(NSArray<NSDictionary *> *)tabs
               newTabRect:(NSRect)newTabGlobalRect
             stripOffsetY:(CGFloat)stripOffsetY {
    for (SSTabPillView *pill in self.tabPillViews) {
        [pill removeFromSuperview];
    }
    [self.tabPillViews removeAllObjects];

    __weak SSBrowserWindowController *weakSelf = self;
    if ([tabs isKindOfClass:[NSArray class]]) {
        for (NSDictionary *t in tabs) {
            NSRect globalR = ssRectFromDict(t[@"rect"]);
            NSRect localR = NSMakeRect(globalR.origin.x, globalR.origin.y - stripOffsetY,
                                       globalR.size.width, globalR.size.height);
            SSTabPillView *pill = [[SSTabPillView alloc] initWithFrame:localR];
            pill.tabId = t[@"id"];
            pill.titleText = t[@"title"];
            pill.isActiveTab = [t[@"is_active"] boolValue];
            pill.isSuspendedTab = [t[@"is_suspended"] boolValue];
            pill.palette = self.palette;
            pill.onSelect = ^(NSString *tid) {
                SSBrowserWindowController *s = weakSelf;
                if (s) ss_rust_on_tab_selected(s.windowId, tid.UTF8String);
            };
            pill.onClose = ^(NSString *tid) {
                SSBrowserWindowController *s = weakSelf;
                if (s) ss_rust_on_tab_closed(s.windowId, tid.UTF8String);
            };
            [self.tabStripView addSubview:pill];
            [self.tabPillViews addObject:pill];
        }
    }

    self.addTabButton.frame = NSMakeRect(
        newTabGlobalRect.origin.x,
        newTabGlobalRect.origin.y - stripOffsetY,
        newTabGlobalRect.size.width,
        newTabGlobalRect.size.height
    );
    self.addTabButton.palette = self.palette;
    [self.addTabButton setNeedsDisplay:YES];
}

- (void)syncToastFromDict:(NSDictionary *)notice webRect:(NSRect)webRect {
    if (![notice isKindOfClass:[NSDictionary class]]) {
        self.toastView.hidden = YES;
        return;
    }
    NSString *msg = notice[@"message"];
    if (![msg isKindOfClass:[NSString class]] || msg.length == 0) {
        self.toastView.hidden = YES;
        return;
    }
    NSDictionary *attrs = @{
        NSFontAttributeName: [NSFont monospacedDigitSystemFontOfSize:12.5 weight:NSFontWeightMedium],
    };
    CGFloat textW = ceil([msg sizeWithAttributes:attrs].width);
    CGFloat toastW = MIN(MAX(180.0, textW + 48.0), webRect.size.width - 24.0);
    CGFloat toastH = 34.0;
    self.toastView.frame = NSMakeRect(
        webRect.size.width - toastW - 14.0,
        webRect.origin.y + 12.0,
        toastW,
        toastH
    );
    self.toastView.message = msg;
    self.toastView.isDanger = [notice[@"tone"] isEqualToString:@"danger"];
    self.toastView.palette = self.palette;
    self.toastView.hidden = NO;
    [self.toastView setNeedsDisplay:YES];
}

- (void)syncOverlayFromViewModel:(NSDictionary *)vm {
    NSString *overlay = [vm[@"active_overlay"] isKindOfClass:[NSString class]] ? vm[@"active_overlay"] : @"none";
    if ([overlay isEqualToString:@"none"]) {
        self.overlayBackdrop.hidden = YES;
        self.renderedOverlaySignature = @"none";
        for (NSView *sub in [self.overlayBackdrop.subviews copy]) {
            [sub removeFromSuperview];
        }
        self.wsNameInput = nil;
        self.wsFolderInput = nil;
        self.vaultServerInput = nil;
        self.vaultEmailInput = nil;
        self.vaultPasswordInput = nil;
        self.vaultTwoFactorInput = nil;
        return;
    }

    NSString *savedWsName = self.wsNameInput.textField.stringValue ?: @"";
    NSString *savedWsFolder = self.wsFolderInput.textField.stringValue ?: @"";
    NSString *savedVaultServer = self.vaultServerInput.textField.stringValue;
    NSString *savedVaultEmail = self.vaultEmailInput.textField.stringValue;
    NSString *savedVaultPw = self.vaultPasswordInput.textField.stringValue ?: @"";
    NSString *savedVault2fa = self.vaultTwoFactorInput.textField.stringValue ?: @"";

    self.overlayBackdrop.frame = self.rootView.bounds;
    self.overlayBackdrop.hidden = NO;
    for (NSView *sub in [self.overlayBackdrop.subviews copy]) {
        [sub removeFromSuperview];
    }

    BOOL isPopover = [overlay isEqualToString:@"vault_candidate_popover"];
    self.overlayBackdrop.scrimColor = isPopover ? [NSColor clearColor] : self.palette.scrim;

    if ([overlay isEqualToString:@"workspace_sheet"]) {
        [self buildWorkspaceSheetInBackdropWithVm:vm savedName:savedWsName savedFolder:savedWsFolder];
    } else if ([overlay isEqualToString:@"vault_unlock_sheet"]) {
        [self buildVaultUnlockSheetInBackdropWithVm:vm
                                        savedServer:savedVaultServer
                                         savedEmail:savedVaultEmail
                                      savedPassword:savedVaultPw
                                     savedTwoFactor:savedVault2fa];
    } else if ([overlay isEqualToString:@"vault_manage_sheet"]) {
        [self buildVaultManageSheetInBackdropWithVm:vm];
    } else if (isPopover) {
        [self buildCandidatePopoverInBackdropWithVm:vm];
    }
    [self.overlayBackdrop setNeedsDisplay:YES];
}

- (void)buildWorkspaceSheetInBackdropWithVm:(NSDictionary *)vm
                                  savedName:(NSString *)savedName
                                savedFolder:(NSString *)savedFolder {
    SSPalette *p = self.palette;
    NSArray<NSDictionary *> *workspaces = [vm[@"workspaces"] isKindOfClass:[NSArray class]] ? vm[@"workspaces"] : @[];
    NSString *pendingDelId = [vm[@"pending_delete_workspace_id"] isKindOfClass:[NSString class]] ? vm[@"pending_delete_workspace_id"] : nil;
    NSString *pendingDelName = [vm[@"pending_delete_workspace_name"] isKindOfClass:[NSString class]] ? vm[@"pending_delete_workspace_name"] : @"";
    NSString *errText = [vm[@"overlay_error"] isKindOfClass:[NSString class]] ? vm[@"overlay_error"] : nil;

    CGFloat cardW = 484.0;
    NSUInteger rowCount = MIN((NSUInteger)6, MAX((NSUInteger)1, workspaces.count));
    CGFloat listH = (CGFloat)rowCount * 46.0;
    CGFloat confirmH = (pendingDelId.length > 0) ? 74.0 : 0.0;
    CGFloat errH = (errText.length > 0) ? 38.0 : 0.0;
    CGFloat cardH = 68.0 + listH + confirmH + 24.0 + 168.0 + errH + 56.0;

    NSSize rootSz = self.rootView.bounds.size;
    NSRect cardRect = NSMakeRect(
        floor((rootSz.width - cardW) * 0.5),
        MAX(16.0, floor((rootSz.height - cardH) * 0.5)),
        cardW,
        cardH
    );

    SSSurfaceBandView *card = [[SSSurfaceBandView alloc] initWithFrame:cardRect];
    card.fillColor = p.surfaceRaised;
    card.boxBorderColor = p.borderSubtle;
    card.cornerRadius = 12.0;
    card.castsFloatingShadow = YES;
    self.overlayBackdrop.cardView = card;
    [self.overlayBackdrop addSubview:card];

    CGFloat pad = 20.0;
    CGFloat innerW = cardW - pad * 2.0;
    CGFloat y = 18.0;

    [card addSubview:ssMakeLabel(NSMakeRect(pad, y, innerW, 22.0), @"Workspace", 16.0, NSFontWeightSemibold, p.onSurface)];
    y += 24.0;
    [card addSubview:ssMakeLabel(NSMakeRect(pad, y, innerW, 18.0),
                                 @"ウィンドウごとに Cookie・ストレージを完全分離します",
                                 12.0, NSFontWeightRegular, p.muted)];
    y += 26.0;

    SSSurfaceBandView *listBox = [[SSSurfaceBandView alloc] initWithFrame:NSMakeRect(pad, y, innerW, listH)];
    listBox.fillColor = p.surfaceSunken;
    listBox.boxBorderColor = p.borderSubtle;
    listBox.cornerRadius = 8.0;
    [card addSubview:listBox];

    __weak SSBrowserWindowController *weakSelf = self;
    NSUInteger limit = MIN((NSUInteger)6, workspaces.count);
    for (NSUInteger i = 0; i < limit; i++) {
        NSDictionary *ws = workspaces[i];
        NSString *wsId = ws[@"id"] ?: @"";
        NSString *wsName = ws[@"name"] ?: @"Workspace";
        NSString *folder = [ws[@"preferred_folder"] isKindOfClass:[NSString class]] ? ws[@"preferred_folder"] : nil;
        NSInteger tabCount = [ws[@"tab_count"] integerValue];
        BOOL isCurrent = [ws[@"is_current_window"] boolValue];
        BOOL isElsewhere = [ws[@"is_open_elsewhere"] boolValue];

        CGFloat rowY = (CGFloat)i * 46.0;
        if (i > 0) {
            SSSurfaceBandView *sep = [[SSSurfaceBandView alloc] initWithFrame:NSMakeRect(10.0, rowY, innerW - 20.0, 1.0)];
            sep.fillColor = p.borderSubtle;
            [listBox addSubview:sep];
        }

        [listBox addSubview:ssMakeLabel(NSMakeRect(12.0, rowY + 6.0, 180.0, 18.0), wsName, 14.0, NSFontWeightMedium, p.onSurface)];
        NSString *meta = folder.length > 0
            ? [NSString stringWithFormat:@"優先フォルダ: %@ · %ld タブ", folder, (long)tabCount]
            : [NSString stringWithFormat:@"%ld タブ", (long)tabCount];
        [listBox addSubview:ssMakeLabel(NSMakeRect(12.0, rowY + 25.0, 210.0, 15.0), meta, 12.0, NSFontWeightRegular, p.muted)];

        CGFloat rightX = innerW - 10.0;
        SSButton *delBtn = [[SSButton alloc] initWithFrame:NSMakeRect(rightX - 60.0, rowY + 9.0, 60.0, 28.0)];
        delBtn.tier = SSButtonTierDestructive;
        delBtn.title = @"削除";
        delBtn.palette = p;
        delBtn.onClick = ^{
            SSBrowserWindowController *s = weakSelf;
            if (s) ss_rust_on_workspace_request_delete(s.windowId, wsId.UTF8String);
        };
        [listBox addSubview:delBtn];
        rightX -= 68.0;

        if (!isCurrent) {
            SSButton *openBtn = [[SSButton alloc] initWithFrame:NSMakeRect(rightX - 72.0, rowY + 9.0, 72.0, 28.0)];
            openBtn.tier = SSButtonTierSecondary;
            openBtn.title = isElsewhere ? @"前面へ" : @"開く";
            openBtn.palette = p;
            openBtn.onClick = ^{
                SSBrowserWindowController *s = weakSelf;
                if (s) ss_rust_on_workspace_select(s.windowId, wsId.UTF8String);
            };
            [listBox addSubview:openBtn];
            rightX -= 80.0;
        } else {
            SSBadgeView *badge = [[SSBadgeView alloc] initWithFrame:NSMakeRect(rightX - 110.0, rowY + 12.0, 110.0, 22.0)];
            badge.text = @"このウィンドウ";
            badge.fillColor = p.primarySubtle;
            badge.borderColor = p.primary;
            badge.textColor = p.primary;
            [listBox addSubview:badge];
        }
    }
    y += listH;

    if (pendingDelId.length > 0) {
        y += 10.0;
        SSSurfaceBandView *confirmBox = [[SSSurfaceBandView alloc] initWithFrame:NSMakeRect(pad, y, innerW, 64.0)];
        confirmBox.fillColor = p.dangerSubtle;
        confirmBox.boxBorderColor = p.danger;
        confirmBox.cornerRadius = 8.0;
        [card addSubview:confirmBox];

        NSString *prompt = [NSString stringWithFormat:@"「%@」と Cookie・サイトデータを消去しますか？", pendingDelName];
        [confirmBox addSubview:ssMakeLabel(NSMakeRect(12.0, 8.0, innerW - 24.0, 18.0), prompt, 13.0, NSFontWeightMedium, p.onSurface)];

        SSButton *cancelDel = [[SSButton alloc] initWithFrame:NSMakeRect(innerW - 220.0, 30.0, 92.0, 26.0)];
        cancelDel.tier = SSButtonTierSecondary;
        cancelDel.title = @"キャンセル";
        cancelDel.palette = p;
        cancelDel.onClick = ^{
            SSBrowserWindowController *s = weakSelf;
            if (s) ss_rust_on_workspace_cancel_delete(s.windowId);
        };
        [confirmBox addSubview:cancelDel];

        SSButton *confirmDel = [[SSButton alloc] initWithFrame:NSMakeRect(innerW - 120.0, 30.0, 108.0, 26.0)];
        confirmDel.tier = SSButtonTierDestructive;
        confirmDel.title = @"データごと削除";
        confirmDel.palette = p;
        confirmDel.onClick = ^{
            SSBrowserWindowController *s = weakSelf;
            if (s) ss_rust_on_workspace_confirm_delete(s.windowId, pendingDelId.UTF8String);
        };
        [confirmBox addSubview:confirmDel];
        [self.window makeFirstResponder:cancelDel];
        y += 64.0;
    }

    y += 16.0;
    SSSurfaceBandView *div = [[SSSurfaceBandView alloc] initWithFrame:NSMakeRect(pad, y, innerW, 1.0)];
    div.fillColor = p.borderSubtle;
    [card addSubview:div];
    y += 14.0;

    [card addSubview:ssMakeLabel(NSMakeRect(pad, y, innerW, 18.0), @"新規 Workspace を作成", 14.0, NSFontWeightSemibold, p.onSurface)];
    y += 24.0;

    [card addSubview:ssMakeLabel(NSMakeRect(pad, y, innerW, 16.0), @"Workspace 名", 12.0, NSFontWeightMedium, p.muted)];
    y += 18.0;
    SSInputBoxView *nameInput = [[SSInputBoxView alloc] initWithFrame:NSMakeRect(pad, y, innerW, 32.0) secure:NO];
    nameInput.placeholderText = @"例: Work / Personal / Shopping";
    nameInput.textField.accessibilityLabel = @"Workspace 名";
    nameInput.textField.stringValue = savedName;
    [nameInput applyPalette:p];
    [card addSubview:nameInput];
    self.wsNameInput = nameInput;
    y += 42.0;

    [card addSubview:ssMakeLabel(NSMakeRect(pad, y, innerW, 16.0), @"優先 Vault フォルダ（任意）", 12.0, NSFontWeightMedium, p.muted)];
    y += 18.0;
    SSInputBoxView *folderInput = [[SSInputBoxView alloc] initWithFrame:NSMakeRect(pad, y, innerW, 32.0) secure:NO];
    folderInput.placeholderText = @"例: Work";
    folderInput.textField.accessibilityLabel = @"優先 Vault フォルダ";
    folderInput.textField.stringValue = savedFolder;
    [folderInput applyPalette:p];
    [card addSubview:folderInput];
    self.wsFolderInput = folderInput;
    y += 42.0;

    void (^submitCreate)(void) = ^{
        SSBrowserWindowController *s = weakSelf;
        if (!s) return;
        NSString *n = s.wsNameInput.textField.stringValue ?: @"";
        NSString *f = s.wsFolderInput.textField.stringValue ?: @"";
        ss_rust_on_workspace_create(s.windowId, n.UTF8String ?: "", f.UTF8String ?: "");
    };
    nameInput.onSubmit = ^(NSString *v) { (void)v; submitCreate(); };
    folderInput.onSubmit = ^(NSString *v) { (void)v; submitCreate(); };
    nameInput.onEscape = ^{
        SSBrowserWindowController *s = weakSelf;
        if (s) ss_rust_on_overlay_dismiss(s.windowId);
    };
    folderInput.onEscape = nameInput.onEscape;

    if (errText.length > 0) {
        SSSurfaceBandView *errBox = [[SSSurfaceBandView alloc] initWithFrame:NSMakeRect(pad, y, innerW, 30.0)];
        errBox.fillColor = p.dangerSubtle;
        errBox.boxBorderColor = p.danger;
        errBox.cornerRadius = 6.0;
        [errBox addSubview:ssMakeLabel(NSMakeRect(10.0, 6.0, innerW - 20.0, 18.0), errText, 12.0, NSFontWeightMedium, p.danger)];
        [card addSubview:errBox];
        y += 38.0;
    }

    SSButton *closeBtn = [[SSButton alloc] initWithFrame:NSMakeRect(cardW - pad - 148.0 - 12.0 - 88.0, y + 6.0, 88.0, 32.0)];
    closeBtn.tier = SSButtonTierSecondary;
    closeBtn.title = @"閉じる";
    closeBtn.palette = p;
    closeBtn.onClick = ^{
        SSBrowserWindowController *s = weakSelf;
        if (s) ss_rust_on_overlay_dismiss(s.windowId);
    };
    [card addSubview:closeBtn];

    SSButton *createBtn = [[SSButton alloc] initWithFrame:NSMakeRect(cardW - pad - 148.0, y + 6.0, 148.0, 32.0)];
    createBtn.tier = SSButtonTierPrimary;
    createBtn.title = @"新規作成して開く";
    createBtn.palette = p;
    createBtn.onClick = submitCreate;
    [card addSubview:createBtn];

    nameInput.textField.nextKeyView = folderInput.textField;
    folderInput.textField.nextKeyView = closeBtn;
}

- (void)buildVaultUnlockSheetInBackdropWithVm:(NSDictionary *)vm
                                  savedServer:(NSString *)savedServer
                                   savedEmail:(NSString *)savedEmail
                                savedPassword:(NSString *)savedPassword
                               savedTwoFactor:(NSString *)savedTwoFactor {
    SSPalette *p = self.palette;
    NSDictionary *vaultDict = vm[@"vault"];
    BOOL needs2fa = [vaultDict[@"needs_two_factor"] boolValue];
    NSString *errText = [vm[@"overlay_error"] isKindOfClass:[NSString class]] ? vm[@"overlay_error"] : nil;

    CGFloat cardW = 440.0;
    CGFloat twoFaH = needs2fa ? 60.0 : 0.0;
    CGFloat errH = (errText.length > 0) ? 38.0 : 0.0;
    CGFloat cardH = 74.0 + 186.0 + twoFaH + errH + 56.0;

    NSSize rootSz = self.rootView.bounds.size;
    NSRect cardRect = NSMakeRect(
        floor((rootSz.width - cardW) * 0.5),
        MAX(16.0, floor((rootSz.height - cardH) * 0.5)),
        cardW,
        cardH
    );

    SSSurfaceBandView *card = [[SSSurfaceBandView alloc] initWithFrame:cardRect];
    card.fillColor = p.surfaceRaised;
    card.boxBorderColor = p.borderSubtle;
    card.cornerRadius = 12.0;
    card.castsFloatingShadow = YES;
    self.overlayBackdrop.cardView = card;
    [self.overlayBackdrop addSubview:card];

    CGFloat pad = 20.0;
    CGFloat innerW = cardW - pad * 2.0;
    CGFloat y = 18.0;

    [card addSubview:ssMakeLabel(NSMakeRect(pad, y, innerW, 22.0), @"Vaultwarden 解錠", 16.0, NSFontWeightSemibold, p.onSurface)];
    y += 24.0;
    [card addSubview:ssMakeLabel(NSMakeRect(pad, y, innerW, 18.0),
                                 @"マスターパスワードと復号鍵はメモリ内のみに保持されます",
                                 12.0, NSFontWeightRegular, p.muted)];
    y += 28.0;

    NSString *initialServer = savedServer ?: ([vaultDict[@"server_url"] isKindOfClass:[NSString class]] ? vaultDict[@"server_url"] : @"https://vault.sis.jp");
    NSString *initialEmail = savedEmail ?: ([vaultDict[@"email"] isKindOfClass:[NSString class]] ? vaultDict[@"email"] : @"");

    [card addSubview:ssMakeLabel(NSMakeRect(pad, y, innerW, 16.0), @"サーバー URL", 12.0, NSFontWeightMedium, p.muted)];
    y += 18.0;
    SSInputBoxView *srvBox = [[SSInputBoxView alloc] initWithFrame:NSMakeRect(pad, y, innerW, 32.0) secure:NO];
    srvBox.placeholderText = @"https://vault.sis.jp";
    srvBox.textField.accessibilityLabel = @"サーバー URL";
    srvBox.textField.stringValue = initialServer;
    [srvBox applyPalette:p];
    [card addSubview:srvBox];
    self.vaultServerInput = srvBox;
    y += 44.0;

    [card addSubview:ssMakeLabel(NSMakeRect(pad, y, innerW, 16.0), @"メールアドレス", 12.0, NSFontWeightMedium, p.muted)];
    y += 18.0;
    SSInputBoxView *emailBox = [[SSInputBoxView alloc] initWithFrame:NSMakeRect(pad, y, innerW, 32.0) secure:NO];
    emailBox.placeholderText = @"user@example.com";
    emailBox.textField.accessibilityLabel = @"メールアドレス";
    emailBox.textField.stringValue = initialEmail;
    [emailBox applyPalette:p];
    [card addSubview:emailBox];
    self.vaultEmailInput = emailBox;
    y += 44.0;

    [card addSubview:ssMakeLabel(NSMakeRect(pad, y, innerW, 16.0), @"マスターパスワード", 12.0, NSFontWeightMedium, p.muted)];
    y += 18.0;
    SSInputBoxView *pwBox = [[SSInputBoxView alloc] initWithFrame:NSMakeRect(pad, y, innerW, 32.0) secure:YES];
    pwBox.placeholderText = @"マスターパスワードを入力";
    pwBox.textField.accessibilityLabel = @"マスターパスワード";
    pwBox.textField.stringValue = savedPassword;
    [pwBox applyPalette:p];
    [card addSubview:pwBox];
    self.vaultPasswordInput = pwBox;
    y += 44.0;

    if (needs2fa) {
        [card addSubview:ssMakeLabel(NSMakeRect(pad, y, innerW, 16.0), @"二要素認証コード", 12.0, NSFontWeightMedium, p.muted)];
        y += 18.0;
        SSInputBoxView *tfaBox = [[SSInputBoxView alloc] initWithFrame:NSMakeRect(pad, y, innerW, 32.0) secure:NO];
        tfaBox.placeholderText = @"6 桁のワンタイムコード";
        tfaBox.textField.accessibilityLabel = @"二要素認証コード";
        tfaBox.textField.stringValue = savedTwoFactor;
        [tfaBox applyPalette:p];
        [card addSubview:tfaBox];
        self.vaultTwoFactorInput = tfaBox;
        y += 42.0;
    }

    if (errText.length > 0) {
        SSSurfaceBandView *errBox = [[SSSurfaceBandView alloc] initWithFrame:NSMakeRect(pad, y, innerW, 30.0)];
        errBox.fillColor = p.dangerSubtle;
        errBox.boxBorderColor = p.danger;
        errBox.cornerRadius = 6.0;
        [errBox addSubview:ssMakeLabel(NSMakeRect(10.0, 6.0, innerW - 20.0, 18.0), errText, 12.0, NSFontWeightMedium, p.danger)];
        [card addSubview:errBox];
        y += 38.0;
    }

    __weak SSBrowserWindowController *weakSelf = self;
    void (^submitUnlock)(void) = ^{
        SSBrowserWindowController *s = weakSelf;
        if (!s) return;
        NSString *srv = s.vaultServerInput.textField.stringValue ?: @"";
        NSString *em = s.vaultEmailInput.textField.stringValue ?: @"";
        NSString *pw = s.vaultPasswordInput.textField.stringValue ?: @"";
        NSString *tfa = s.vaultTwoFactorInput ? (s.vaultTwoFactorInput.textField.stringValue ?: @"") : @"";
        s.vaultPasswordInput.textField.stringValue = @"";
        ss_rust_on_vault_unlock_submit(
            s.windowId,
            srv.UTF8String ?: "",
            em.UTF8String ?: "",
            pw.UTF8String ?: "",
            tfa.UTF8String ?: ""
        );
    };

    srvBox.onSubmit = ^(NSString *v) { (void)v; submitUnlock(); };
    emailBox.onSubmit = ^(NSString *v) { (void)v; submitUnlock(); };
    pwBox.onSubmit = ^(NSString *v) { (void)v; submitUnlock(); };
    srvBox.onEscape = ^{
        SSBrowserWindowController *s = weakSelf;
        if (s) ss_rust_on_overlay_dismiss(s.windowId);
    };
    emailBox.onEscape = srvBox.onEscape;
    pwBox.onEscape = srvBox.onEscape;
    if (self.vaultTwoFactorInput) {
        self.vaultTwoFactorInput.onSubmit = ^(NSString *v) { (void)v; submitUnlock(); };
        self.vaultTwoFactorInput.onEscape = srvBox.onEscape;
    }

    SSButton *cancelBtn = [[SSButton alloc] initWithFrame:NSMakeRect(cardW - pad - 104.0 - 12.0 - 96.0, y + 6.0, 96.0, 32.0)];
    cancelBtn.tier = SSButtonTierSecondary;
    cancelBtn.title = @"キャンセル";
    cancelBtn.palette = p;
    cancelBtn.onClick = ^{
        SSBrowserWindowController *s = weakSelf;
        if (s) ss_rust_on_overlay_dismiss(s.windowId);
    };
    [card addSubview:cancelBtn];

    SSButton *unlockBtn = [[SSButton alloc] initWithFrame:NSMakeRect(cardW - pad - 104.0, y + 6.0, 104.0, 32.0)];
    unlockBtn.tier = SSButtonTierPrimary;
    unlockBtn.leadingIcon = SSIconKey;
    unlockBtn.title = @"解錠";
    unlockBtn.palette = p;
    unlockBtn.onClick = submitUnlock;
    [card addSubview:unlockBtn];

    srvBox.textField.nextKeyView = emailBox.textField;
    emailBox.textField.nextKeyView = pwBox.textField;
    if (![self.renderedOverlaySignature isEqualToString:@"vault_unlock_sheet"]) {
        self.renderedOverlaySignature = @"vault_unlock_sheet";
        if (initialEmail.length == 0) {
            [self.window makeFirstResponder:emailBox.textField];
        } else {
            [self.window makeFirstResponder:pwBox.textField];
        }
    }
}

- (void)buildVaultManageSheetInBackdropWithVm:(NSDictionary *)vm {
    SSPalette *p = self.palette;
    NSDictionary *vaultDict = vm[@"vault"];
    CGFloat cardW = 420.0;
    CGFloat cardH = 228.0;
    NSSize rootSz = self.rootView.bounds.size;
    NSRect cardRect = NSMakeRect(
        floor((rootSz.width - cardW) * 0.5),
        MAX(16.0, floor((rootSz.height - cardH) * 0.5)),
        cardW,
        cardH
    );

    SSSurfaceBandView *card = [[SSSurfaceBandView alloc] initWithFrame:cardRect];
    card.fillColor = p.surfaceRaised;
    card.boxBorderColor = p.borderSubtle;
    card.cornerRadius = 12.0;
    card.castsFloatingShadow = YES;
    self.overlayBackdrop.cardView = card;
    [self.overlayBackdrop addSubview:card];

    CGFloat pad = 20.0;
    CGFloat innerW = cardW - pad * 2.0;
    [card addSubview:ssMakeLabel(NSMakeRect(pad, 18.0, innerW, 22.0), @"Vaultwarden 接続中", 16.0, NSFontWeightSemibold, p.onSurface)];

    SSSurfaceBandView *infoBox = [[SSSurfaceBandView alloc] initWithFrame:NSMakeRect(pad, 52.0, innerW, 102.0)];
    infoBox.fillColor = p.surfaceSunken;
    infoBox.boxBorderColor = p.borderSubtle;
    infoBox.cornerRadius = 8.0;
    [card addSubview:infoBox];

    NSString *srv = vaultDict[@"server_url"] ?: @"";
    NSString *em = vaultDict[@"email"] ?: @"";
    NSInteger count = [vaultDict[@"item_count"] integerValue];

    [infoBox addSubview:ssMakeLabel(NSMakeRect(12.0, 10.0, innerW - 24.0, 18.0),
                                    [NSString stringWithFormat:@"サーバー: %@", srv], 13.0, NSFontWeightRegular, p.onSurface)];
    [infoBox addSubview:ssMakeLabel(NSMakeRect(12.0, 40.0, innerW - 24.0, 18.0),
                                    [NSString stringWithFormat:@"アカウント: %@", em], 13.0, NSFontWeightRegular, p.onSurface)];
    [infoBox addSubview:ssMakeLabel(NSMakeRect(12.0, 70.0, innerW - 24.0, 18.0),
                                    [NSString stringWithFormat:@"ログイン項目: %ld 件（メモリ保持）", (long)count],
                                    13.0, NSFontWeightMedium, p.muted)];

    __weak SSBrowserWindowController *weakSelf = self;
    SSButton *closeBtn = [[SSButton alloc] initWithFrame:NSMakeRect(cardW - pad - 116.0 - 12.0 - 88.0, 174.0, 88.0, 32.0)];
    closeBtn.tier = SSButtonTierSecondary;
    closeBtn.title = @"閉じる";
    closeBtn.palette = p;
    closeBtn.onClick = ^{
        SSBrowserWindowController *s = weakSelf;
        if (s) ss_rust_on_overlay_dismiss(s.windowId);
    };
    [card addSubview:closeBtn];

    SSButton *lockBtn = [[SSButton alloc] initWithFrame:NSMakeRect(cardW - pad - 116.0, 174.0, 116.0, 32.0)];
    lockBtn.tier = SSButtonTierDestructive;
    lockBtn.leadingIcon = SSIconVaultLocked;
    lockBtn.title = @"今すぐ施錠";
    lockBtn.palette = p;
    lockBtn.onClick = ^{
        SSBrowserWindowController *s = weakSelf;
        if (s) ss_rust_on_vault_lock_clicked(s.windowId);
    };
    [card addSubview:lockBtn];
}

- (void)buildCandidatePopoverInBackdropWithVm:(NSDictionary *)vm {
    SSPalette *p = self.palette;
    NSArray<NSDictionary *> *candidates = [vm[@"candidates"] isKindOfClass:[NSArray class]] ? vm[@"candidates"] : @[];
    NSRect vaultRect = ssRectFromDict(vm[@"vault_rect"]);

    NSUInteger count = MIN((NSUInteger)5, MAX((NSUInteger)1, candidates.count));
    CGFloat cardW = 376.0;
    CGFloat rowH = 62.0;
    CGFloat rowGap = 8.0;
    CGFloat cardH = 50.0 + (CGFloat)count * rowH + (CGFloat)(count > 1 ? (count - 1) : 0) * rowGap + 16.0;

    CGFloat cardX = MAX(12.0, MIN(self.rootView.bounds.size.width - cardW - 12.0,
                                  vaultRect.origin.x + vaultRect.size.width - cardW));
    NSRect cardRect = NSMakeRect(cardX, 48.0, cardW, cardH);

    SSSurfaceBandView *card = [[SSSurfaceBandView alloc] initWithFrame:cardRect];
    card.fillColor = p.surfaceRaised;
    card.boxBorderColor = p.borderSubtle;
    card.cornerRadius = 12.0;
    card.castsFloatingShadow = YES;
    self.overlayBackdrop.cardView = card;
    [self.overlayBackdrop addSubview:card];

    [card addSubview:ssMakeLabel(NSMakeRect(16.0, 14.0, cardW - 56.0, 20.0),
                                 @"ログイン候補を選択", 14.0, NSFontWeightSemibold, p.onSurface)];

    __weak SSBrowserWindowController *weakSelf = self;
    SSButton *closeBtn = [[SSButton alloc] initWithFrame:NSMakeRect(cardW - 38.0, 11.0, 26.0, 26.0)];
    closeBtn.tier = SSButtonTierQuiet;
    closeBtn.leadingIcon = SSIconClose;
    closeBtn.palette = p;
    closeBtn.onClick = ^{
        SSBrowserWindowController *s = weakSelf;
        if (s) ss_rust_on_overlay_dismiss(s.windowId);
    };
    [card addSubview:closeBtn];

    CGFloat y = 46.0;
    for (NSUInteger i = 0; i < MIN((NSUInteger)5, candidates.count); i++) {
        NSDictionary *c = candidates[i];
        NSString *cipherId = c[@"cipher_id"] ?: @"";
        NSString *name = c[@"name"] ?: @"Login";
        NSString *userHint = c[@"username_hint"] ?: @"";
        NSString *folder = [c[@"folder_name"] isKindOfClass:[NSString class]] ? c[@"folder_name"] : nil;
        BOOL prefMatched = [c[@"preferred_folder_matched"] boolValue];
        BOOL hasTotp = [c[@"has_totp"] boolValue];
        BOOL isPrimaryRow = [c[@"is_recommended_primary"] boolValue];

        SSSurfaceBandView *rowCard = [[SSSurfaceBandView alloc] initWithFrame:NSMakeRect(12.0, y, cardW - 24.0, rowH)];
        rowCard.fillColor = isPrimaryRow ? p.primarySubtle : p.surface;
        rowCard.boxBorderColor = isPrimaryRow ? p.primary : p.borderSubtle;
        rowCard.cornerRadius = 8.0;
        [card addSubview:rowCard];

        [rowCard addSubview:ssMakeLabel(NSMakeRect(12.0, 8.0, 210.0, 18.0), name, 14.0, NSFontWeightMedium, p.onSurface)];
        [rowCard addSubview:ssMakeLabel(NSMakeRect(12.0, 27.0, 170.0, 16.0), userHint, 12.0, NSFontWeightRegular, p.muted)];

        CGFloat badgeX = 12.0;
        if (folder.length > 0) {
            SSBadgeView *fb = [[SSBadgeView alloc] initWithFrame:NSMakeRect(badgeX, 43.0, 68.0, 15.0)];
            fb.text = folder;
            fb.fillColor = prefMatched ? p.primarySubtle : p.surfaceRaised;
            fb.borderColor = prefMatched ? p.primary : p.borderSubtle;
            fb.textColor = prefMatched ? p.primary : p.muted;
            [rowCard addSubview:fb];
            badgeX += 74.0;
        }
        if (hasTotp) {
            SSBadgeView *tb = [[SSBadgeView alloc] initWithFrame:NSMakeRect(badgeX, 43.0, 50.0, 15.0)];
            tb.text = @"TOTP";
            tb.fillColor = p.surfaceRaised;
            tb.borderColor = p.borderSubtle;
            tb.textColor = p.muted;
            [rowCard addSubview:tb];
        }

        CGFloat btnW = isPrimaryRow ? 88.0 : 72.0;
        SSButton *fillBtn = [[SSButton alloc] initWithFrame:NSMakeRect((cardW - 24.0) - btnW - 10.0, 17.0, btnW, 28.0)];
        fillBtn.tier = isPrimaryRow ? SSButtonTierPrimary : SSButtonTierSecondary;
        fillBtn.title = isPrimaryRow ? @"自動入力" : @"選択";
        fillBtn.palette = p;
        fillBtn.onClick = ^{
            SSBrowserWindowController *s = weakSelf;
            if (s) ss_rust_on_candidate_selected(s.windowId, cipherId.UTF8String);
        };
        [rowCard addSubview:fillBtn];

        y += rowH + rowGap;
    }
}

@end

// --- Global macOS Application Delegate & Window Map ---
static NSMutableDictionary<NSNumber *, SSBrowserWindowController *> *gWindows;

static uint64_t ssCurrentTargetWindowId(void) {
    NSWindow *keyWin = [NSApp keyWindow] ?: [NSApp mainWindow];
    if ([keyWin isKindOfClass:[SSBrowserWindow class]]) {
        return [(SSBrowserWindow *)keyWin starstreamWindowId];
    }
    NSNumber *firstKey = [[gWindows allKeys] firstObject];
    return firstKey ? firstKey.unsignedLongLongValue : 0;
}

static bool ssDetermineSystemDark(void) {
    NSAppearance *app = [NSApp effectiveAppearance];
    if (!app) {
        return true;
    }
    NSAppearanceName match = [app bestMatchFromAppearancesWithNames:@[
        NSAppearanceNameDarkAqua,
        NSAppearanceNameAqua
    ]];
    return [match isEqualToString:NSAppearanceNameDarkAqua];
}

@interface SSAppDelegate : NSObject <NSApplicationDelegate>
@end

@implementation SSAppDelegate

- (void)observeValueForKeyPath:(NSString *)keyPath
                      ofObject:(id)object
                        change:(NSDictionary *)change
                       context:(void *)context {
    (void)object;
    (void)change;
    (void)context;
    if ([keyPath isEqualToString:@"effectiveAppearance"]) {
        ss_rust_on_system_appearance_changed(ssDetermineSystemDark());
    }
}

- (BOOL)applicationShouldTerminateAfterLastWindowClosed:(NSApplication *)sender {
    (void)sender;
    return YES;
}

- (void)menuNewTab:(id)sender {
    (void)sender;
    uint64_t wid = ssCurrentTargetWindowId();
    if (wid) ss_rust_on_shortcut_key(wid, "t", 0x01);
}

- (void)menuOpenWorkspace:(id)sender {
    (void)sender;
    uint64_t wid = ssCurrentTargetWindowId();
    if (wid) ss_rust_on_shortcut_key(wid, "N", 0x03);
}

- (void)menuFocusAddress:(id)sender {
    (void)sender;
    uint64_t wid = ssCurrentTargetWindowId();
    if (wid) ss_rust_on_shortcut_key(wid, "l", 0x01);
}

- (void)menuCloseTab:(id)sender {
    (void)sender;
    uint64_t wid = ssCurrentTargetWindowId();
    if (wid) ss_rust_on_shortcut_key(wid, "w", 0x01);
}

- (void)menuReload:(id)sender {
    (void)sender;
    uint64_t wid = ssCurrentTargetWindowId();
    if (wid) ss_rust_on_shortcut_key(wid, "r", 0x01);
}

- (void)menuStopLoading:(id)sender {
    (void)sender;
    uint64_t wid = ssCurrentTargetWindowId();
    if (wid) ss_rust_on_shortcut_key(wid, ".", 0x01);
}

- (void)menuBack:(id)sender {
    (void)sender;
    uint64_t wid = ssCurrentTargetWindowId();
    if (wid) ss_rust_on_shortcut_key(wid, "[", 0x01);
}

- (void)menuForward:(id)sender {
    (void)sender;
    uint64_t wid = ssCurrentTargetWindowId();
    if (wid) ss_rust_on_shortcut_key(wid, "]", 0x01);
}

- (void)menuThemeSumi:(id)sender {
    (void)sender;
    ss_rust_on_menu_theme(0);
}

- (void)menuThemeYuki:(id)sender {
    (void)sender;
    ss_rust_on_menu_theme(1);
}

- (void)menuThemeAuto:(id)sender {
    (void)sender;
    ss_rust_on_menu_theme(2);
}

- (void)menuVaultPrimary:(id)sender {
    (void)sender;
    uint64_t wid = ssCurrentTargetWindowId();
    if (wid) ss_rust_on_shortcut_key(wid, "L", 0x03);
}

- (void)menuVaultSheet:(id)sender {
    (void)sender;
    uint64_t wid = ssCurrentTargetWindowId();
    if (wid) ss_rust_on_shortcut_key(wid, "l", 0x05);
}

- (void)menuVaultLockNow:(id)sender {
    (void)sender;
    ss_rust_on_menu_lock_vault();
}

- (void)menuSelectTabNumber:(NSMenuItem *)sender {
    uint64_t wid = ssCurrentTargetWindowId();
    if (!wid) return;
    NSInteger tag = sender.tag;
    if (tag >= 1 && tag <= 9) {
        char buf[2] = {(char)('0' + tag), '\0'};
        ss_rust_on_shortcut_key(wid, buf, 0x01);
    }
}

@end

static SSAppDelegate *gAppDelegate;

static void ssBuildMainMenu(SSAppDelegate *target) {
    NSMenu *mainMenu = [[NSMenu alloc] initWithTitle:@"MainMenu"];

    // 1. Application Menu
    NSMenuItem *appRoot = [[NSMenuItem alloc] initWithTitle:@"Starstream" action:nil keyEquivalent:@""];
    NSMenu *appMenu = [[NSMenu alloc] initWithTitle:@"Starstream"];
    [appMenu addItemWithTitle:@"Starstream について" action:@selector(orderFrontStandardAboutPanel:) keyEquivalent:@""];
    [appMenu addItem:[NSMenuItem separatorItem]];
    [appMenu addItemWithTitle:@"Starstream を隠す" action:@selector(hide:) keyEquivalent:@"h"];
    NSMenuItem *hideOthers = [appMenu addItemWithTitle:@"ほかを隠す" action:@selector(hideOtherApplications:) keyEquivalent:@"h"];
    hideOthers.keyEquivalentModifierMask = NSEventModifierFlagCommand | NSEventModifierFlagOption;
    [appMenu addItemWithTitle:@"すべてを表示" action:@selector(unhideAllApplications:) keyEquivalent:@""];
    [appMenu addItem:[NSMenuItem separatorItem]];
    [appMenu addItemWithTitle:@"Starstream を終了" action:@selector(terminate:) keyEquivalent:@"q"];
    appRoot.submenu = appMenu;
    [mainMenu addItem:appRoot];

    // 2. File Menu
    NSMenuItem *fileRoot = [[NSMenuItem alloc] initWithTitle:@"ファイル" action:nil keyEquivalent:@""];
    NSMenu *fileMenu = [[NSMenu alloc] initWithTitle:@"ファイル"];
    NSMenuItem *newTab = [fileMenu addItemWithTitle:@"新規タブ" action:@selector(menuNewTab:) keyEquivalent:@"t"];
    newTab.target = target;
    NSMenuItem *wsSwitch = [fileMenu addItemWithTitle:@"Workspace を切り替え / 新規…" action:@selector(menuOpenWorkspace:) keyEquivalent:@"N"];
    wsSwitch.keyEquivalentModifierMask = NSEventModifierFlagCommand | NSEventModifierFlagShift;
    wsSwitch.target = target;
    [fileMenu addItem:[NSMenuItem separatorItem]];
    NSMenuItem *focusUrl = [fileMenu addItemWithTitle:@"アドレスバーへ移動" action:@selector(menuFocusAddress:) keyEquivalent:@"l"];
    focusUrl.target = target;
    [fileMenu addItem:[NSMenuItem separatorItem]];
    NSMenuItem *closeTab = [fileMenu addItemWithTitle:@"タブを閉じる" action:@selector(menuCloseTab:) keyEquivalent:@"w"];
    closeTab.target = target;
    NSMenuItem *closeWin = [fileMenu addItemWithTitle:@"ウィンドウを閉じる" action:@selector(performClose:) keyEquivalent:@"W"];
    closeWin.keyEquivalentModifierMask = NSEventModifierFlagCommand | NSEventModifierFlagShift;
    fileRoot.submenu = fileMenu;
    [mainMenu addItem:fileRoot];

    // 3. Edit Menu (enables Cmd+C/V/X/A/Z in NSTextField & WKWebView)
    NSMenuItem *editRoot = [[NSMenuItem alloc] initWithTitle:@"編集" action:nil keyEquivalent:@""];
    NSMenu *editMenu = [[NSMenu alloc] initWithTitle:@"編集"];
    [editMenu addItemWithTitle:@"取り消す" action:@selector(undo:) keyEquivalent:@"z"];
    NSMenuItem *redoItem = [editMenu addItemWithTitle:@"やり直す" action:@selector(redo:) keyEquivalent:@"Z"];
    redoItem.keyEquivalentModifierMask = NSEventModifierFlagCommand | NSEventModifierFlagShift;
    [editMenu addItem:[NSMenuItem separatorItem]];
    [editMenu addItemWithTitle:@"カット" action:@selector(cut:) keyEquivalent:@"x"];
    [editMenu addItemWithTitle:@"コピー" action:@selector(copy:) keyEquivalent:@"c"];
    [editMenu addItemWithTitle:@"ペースト" action:@selector(paste:) keyEquivalent:@"v"];
    [editMenu addItemWithTitle:@"すべてを選択" action:@selector(selectAll:) keyEquivalent:@"a"];
    editRoot.submenu = editMenu;
    [mainMenu addItem:editRoot];

    // 4. View Menu
    NSMenuItem *viewRoot = [[NSMenuItem alloc] initWithTitle:@"表示" action:nil keyEquivalent:@""];
    NSMenu *viewMenu = [[NSMenu alloc] initWithTitle:@"表示"];
    NSMenuItem *reloadItem = [viewMenu addItemWithTitle:@"再読み込み" action:@selector(menuReload:) keyEquivalent:@"r"];
    reloadItem.target = target;
    NSMenuItem *stopItem = [viewMenu addItemWithTitle:@"読み込みを停止" action:@selector(menuStopLoading:) keyEquivalent:@"."];
    stopItem.target = target;
    [viewMenu addItem:[NSMenuItem separatorItem]];
    NSMenuItem *sumiItem = [viewMenu addItemWithTitle:@"外観: Sumi（ダーク）" action:@selector(menuThemeSumi:) keyEquivalent:@""];
    sumiItem.target = target;
    NSMenuItem *yukiItem = [viewMenu addItemWithTitle:@"外観: Yuki（ライト）" action:@selector(menuThemeYuki:) keyEquivalent:@""];
    yukiItem.target = target;
    NSMenuItem *autoItem = [viewMenu addItemWithTitle:@"外観: 自動（OS に追従）" action:@selector(menuThemeAuto:) keyEquivalent:@""];
    autoItem.target = target;
    viewRoot.submenu = viewMenu;
    [mainMenu addItem:viewRoot];

    // 5. History Menu
    NSMenuItem *histRoot = [[NSMenuItem alloc] initWithTitle:@"履歴" action:nil keyEquivalent:@""];
    NSMenu *histMenu = [[NSMenu alloc] initWithTitle:@"履歴"];
    NSMenuItem *backItem = [histMenu addItemWithTitle:@"戻る" action:@selector(menuBack:) keyEquivalent:@"["];
    backItem.target = target;
    NSMenuItem *fwdItem = [histMenu addItemWithTitle:@"進む" action:@selector(menuForward:) keyEquivalent:@"]"];
    fwdItem.target = target;
    histRoot.submenu = histMenu;
    [mainMenu addItem:histRoot];

    // 6. Vault Menu
    NSMenuItem *vaultRoot = [[NSMenuItem alloc] initWithTitle:@"Vault" action:nil keyEquivalent:@""];
    NSMenu *vaultMenu = [[NSMenu alloc] initWithTitle:@"Vault"];
    NSMenuItem *vPrimary = [vaultMenu addItemWithTitle:@"Vault 解錠 / 自動入力" action:@selector(menuVaultPrimary:) keyEquivalent:@"L"];
    vPrimary.keyEquivalentModifierMask = NSEventModifierFlagCommand | NSEventModifierFlagShift;
    vPrimary.target = target;
    NSMenuItem *vSheet = [vaultMenu addItemWithTitle:@"Vault 管理シートを開く…" action:@selector(menuVaultSheet:) keyEquivalent:@"l"];
    vSheet.keyEquivalentModifierMask = NSEventModifierFlagCommand | NSEventModifierFlagOption;
    vSheet.target = target;
    [vaultMenu addItem:[NSMenuItem separatorItem]];
    NSMenuItem *vLock = [vaultMenu addItemWithTitle:@"今すぐ施錠" action:@selector(menuVaultLockNow:) keyEquivalent:@""];
    vLock.target = target;
    vaultRoot.submenu = vaultMenu;
    [mainMenu addItem:vaultRoot];

    // 7. Window Menu
    NSMenuItem *winRoot = [[NSMenuItem alloc] initWithTitle:@"ウィンドウ" action:nil keyEquivalent:@""];
    NSMenu *winMenu = [[NSMenu alloc] initWithTitle:@"ウィンドウ"];
    [winMenu addItemWithTitle:@"しまう" action:@selector(performMiniaturize:) keyEquivalent:@"m"];
    [winMenu addItemWithTitle:@"拡大/縮小" action:@selector(performZoom:) keyEquivalent:@""];
    [winMenu addItem:[NSMenuItem separatorItem]];
    for (NSInteger i = 1; i <= 8; i++) {
        NSString *title = [NSString stringWithFormat:@"タブ %ld", (long)i];
        NSString *ke = [NSString stringWithFormat:@"%ld", (long)i];
        NSMenuItem *item = [winMenu addItemWithTitle:title action:@selector(menuSelectTabNumber:) keyEquivalent:ke];
        item.tag = i;
        item.target = target;
    }
    NSMenuItem *lastTab = [winMenu addItemWithTitle:@"最後のタブ" action:@selector(menuSelectTabNumber:) keyEquivalent:@"9"];
    lastTab.tag = 9;
    lastTab.target = target;
    winRoot.submenu = winMenu;
    [mainMenu addItem:winRoot];

    [NSApp setMainMenu:mainMenu];
    [NSApp setWindowsMenu:winMenu];
}

// --- Exported C Functions called by `src/macos/mod.rs` and `src/macos/smoke.rs` ---

bool ss_macos_app_init(void) {
    @autoreleasepool {
        [NSApplication sharedApplication];
        if (![NSApp setActivationPolicy:NSApplicationActivationPolicyRegular]) {
            return false;
        }
        gWindows = [NSMutableDictionary dictionary];
        gAppDelegate = [[SSAppDelegate alloc] init];
        [NSApp setDelegate:gAppDelegate];
        ssBuildMainMenu(gAppDelegate);
        [NSApp addObserver:gAppDelegate
                forKeyPath:@"effectiveAppearance"
                   options:NSKeyValueObservingOptionNew
                   context:NULL];
        [NSApp finishLaunching];
        [NSApp activateIgnoringOtherApps:YES];
        return true;
    }
}

void ss_macos_app_run(void) {
    @autoreleasepool {
        [NSApp run];
    }
}

void ss_macos_app_stop(void) {
    @autoreleasepool {
        [NSApp stop:nil];
        NSEvent *ev = [NSEvent otherEventWithType:NSEventTypeApplicationDefined
                                         location:NSZeroPoint
                                    modifierFlags:0
                                        timestamp:0
                                     windowNumber:0
                                          context:nil
                                          subtype:0
                                            data1:0
                                            data2:0];
        [NSApp postEvent:ev atStart:YES];
    }
}

void ss_macos_pump_runloop_ms(uint32_t ms) {
    @autoreleasepool {
        NSDate *deadline = [NSDate dateWithTimeIntervalSinceNow:(NSTimeInterval)ms / 1000.0];
        while ([deadline timeIntervalSinceNow] > 0.0) {
            @autoreleasepool {
                NSDate *slice = [NSDate dateWithTimeIntervalSinceNow:0.01];
                NSEvent *event = [NSApp nextEventMatchingMask:NSEventMaskAny
                                                    untilDate:slice
                                                       inMode:NSDefaultRunLoopMode
                                                      dequeue:YES];
                if (event) {
                    [NSApp sendEvent:event];
                    [NSApp updateWindows];
                }
                [[NSRunLoop currentRunLoop] runMode:NSDefaultRunLoopMode beforeDate:slice];
            }
        }
    }
}

bool ss_macos_system_is_dark(void) {
    @autoreleasepool {
        return ssDetermineSystemDark();
    }
}

void ss_macos_window_create(uint64_t win_id, const char *workspace_uuid, double x, double y, double w, double h) {
    @autoreleasepool {
        NSString *wsUuid = [NSString stringWithUTF8String:workspace_uuid ?: ""];
        NSRect rect = NSMakeRect(x, y, w, h);
        SSBrowserWindowController *ctrl = [[SSBrowserWindowController alloc]
            initWithWindowId:win_id
               workspaceUuid:wsUuid
                        rect:rect];
        gWindows[@(win_id)] = ctrl;
    }
}

void ss_macos_window_focus(uint64_t win_id) {
    @autoreleasepool {
        SSBrowserWindowController *ctrl = gWindows[@(win_id)];
        if (ctrl) {
            [ctrl.window makeKeyAndOrderFront:nil];
            [NSApp activateIgnoringOtherApps:YES];
        }
    }
}

void ss_macos_window_close(uint64_t win_id) {
    @autoreleasepool {
        SSBrowserWindowController *ctrl = gWindows[@(win_id)];
        if (ctrl) {
            ctrl.suppressCloseCallback = YES;
            [ctrl.window orderOut:nil];
            [ctrl.window close];
            [gWindows removeObjectForKey:@(win_id)];
        }
    }
}

void ss_macos_window_set_content_size(uint64_t win_id, double w, double h) {
    @autoreleasepool {
        SSBrowserWindowController *ctrl = gWindows[@(win_id)];
        if (ctrl) {
            [ctrl.window setContentSize:NSMakeSize(w, h)];
            [ctrl.rootView layoutSubtreeIfNeeded];
            [ctrl.window displayIfNeeded];
        }
    }
}

void ss_macos_window_get_content_size(uint64_t win_id, double *out_w, double *out_h) {
    @autoreleasepool {
        SSBrowserWindowController *ctrl = gWindows[@(win_id)];
        if (ctrl) {
            NSSize sz = ctrl.rootView.bounds.size;
            if (out_w) *out_w = sz.width;
            if (out_h) *out_h = sz.height;
        } else {
            if (out_w) *out_w = 1280.0;
            if (out_h) *out_h = 800.0;
        }
    }
}

void ss_macos_window_focus_address_bar(uint64_t win_id) {
    @autoreleasepool {
        SSBrowserWindowController *ctrl = gWindows[@(win_id)];
        if (ctrl && ctrl.addressBox) {
            [ctrl.window makeFirstResponder:ctrl.addressBox.textField];
            [ctrl.addressBox.textField selectText:nil];
            [ctrl.addressBox setNeedsDisplay:YES];
        }
    }
}

void ss_macos_window_sync_ui(uint64_t win_id, const char *view_model_json) {
    @autoreleasepool {
        SSBrowserWindowController *ctrl = gWindows[@(win_id)];
        if (!ctrl || !view_model_json) {
            return;
        }
        NSData *data = [NSData dataWithBytes:view_model_json length:strlen(view_model_json)];
        NSError *err = nil;
        NSDictionary *vm = [NSJSONSerialization JSONObjectWithData:data options:0 error:&err];
        if ([vm isKindOfClass:[NSDictionary class]]) {
            [ctrl syncWithViewModel:vm];
        }
    }
}

void ss_macos_webview_spawn_or_restore(
    uint64_t win_id,
    const char *workspace_uuid,
    const char *tab_uuid,
    const char *url,
    double scroll_x,
    double scroll_y
) {
    @autoreleasepool {
        (void)workspace_uuid;
        SSBrowserWindowController *ctrl = gWindows[@(win_id)];
        if (!ctrl || !tab_uuid) return;
        NSString *tid = [NSString stringWithUTF8String:tab_uuid];
        NSString *u = url ? [NSString stringWithUTF8String:url] : @"about:blank";
        [ctrl spawnOrRestoreWebViewForTabId:tid url:u scrollX:scroll_x scrollY:scroll_y];
    }
}

void ss_macos_webview_show_active(uint64_t win_id, const char *tab_uuid) {
    @autoreleasepool {
        SSBrowserWindowController *ctrl = gWindows[@(win_id)];
        if (!ctrl || !tab_uuid) return;
        [ctrl showActiveWebViewForTabId:[NSString stringWithUTF8String:tab_uuid]];
    }
}

void ss_macos_webview_destroy(uint64_t win_id, const char *tab_uuid) {
    @autoreleasepool {
        SSBrowserWindowController *ctrl = gWindows[@(win_id)];
        if (!ctrl || !tab_uuid) return;
        [ctrl destroyWebViewForTabId:[NSString stringWithUTF8String:tab_uuid]];
    }
}

uint32_t ss_macos_window_live_webview_count(uint64_t win_id) {
    @autoreleasepool {
        SSBrowserWindowController *ctrl = gWindows[@(win_id)];
        return ctrl ? (uint32_t)ctrl.liveWebViews.count : 0;
    }
}

void ss_macos_webview_navigate(uint64_t win_id, const char *tab_uuid, const char *url) {
    @autoreleasepool {
        SSBrowserWindowController *ctrl = gWindows[@(win_id)];
        if (!ctrl || !tab_uuid || !url) return;
        SSTabWebViewEntry *entry = ctrl.liveWebViews[[NSString stringWithUTF8String:tab_uuid]];
        if (!entry.webView) return;
        NSString *urlStr = [NSString stringWithUTF8String:url];
        if ([urlStr isEqualToString:@"about:blank"]) {
            [entry.webView loadHTMLString:@"" baseURL:nil];
            return;
        }
        NSURL *nsurl = [NSURL URLWithString:urlStr];
        if (nsurl) {
            [entry.webView loadRequest:[NSURLRequest requestWithURL:nsurl]];
        }
    }
}

void ss_macos_webview_go_back(uint64_t win_id, const char *tab_uuid) {
    @autoreleasepool {
        SSBrowserWindowController *ctrl = gWindows[@(win_id)];
        SSTabWebViewEntry *entry = ctrl.liveWebViews[[NSString stringWithUTF8String:tab_uuid ?: ""]];
        if (entry.webView.canGoBack) {
            [entry.webView goBack];
        }
    }
}

void ss_macos_webview_go_forward(uint64_t win_id, const char *tab_uuid) {
    @autoreleasepool {
        SSBrowserWindowController *ctrl = gWindows[@(win_id)];
        SSTabWebViewEntry *entry = ctrl.liveWebViews[[NSString stringWithUTF8String:tab_uuid ?: ""]];
        if (entry.webView.canGoForward) {
            [entry.webView goForward];
        }
    }
}

void ss_macos_webview_reload(uint64_t win_id, const char *tab_uuid) {
    @autoreleasepool {
        SSBrowserWindowController *ctrl = gWindows[@(win_id)];
        SSTabWebViewEntry *entry = ctrl.liveWebViews[[NSString stringWithUTF8String:tab_uuid ?: ""]];
        [entry.webView reload];
    }
}

void ss_macos_webview_stop(uint64_t win_id, const char *tab_uuid) {
    @autoreleasepool {
        SSBrowserWindowController *ctrl = gWindows[@(win_id)];
        SSTabWebViewEntry *entry = ctrl.liveWebViews[[NSString stringWithUTF8String:tab_uuid ?: ""]];
        [entry.webView stopLoading];
    }
}

void ss_macos_remove_datastore_async(const char *workspace_uuid) {
    @autoreleasepool {
        if (!workspace_uuid) return;
        NSUUID *uuid = [[NSUUID alloc] initWithUUIDString:[NSString stringWithUTF8String:workspace_uuid]];
        if (!uuid) return;
        [WKWebsiteDataStore removeDataStoreForIdentifier:uuid completionHandler:^(NSError *error) {
            (void)error;
        }];
    }
}

bool ss_macos_remove_datastore_sync(const char *workspace_uuid) {
    @autoreleasepool {
        if (!workspace_uuid) return false;
        NSUUID *uuid = [[NSUUID alloc] initWithUUIDString:[NSString stringWithUTF8String:workspace_uuid]];
        if (!uuid) return false;
        __block BOOL finished = NO;
        __block BOOL ok = NO;
        [WKWebsiteDataStore removeDataStoreForIdentifier:uuid completionHandler:^(NSError *error) {
            // ENOENT / non-existent datastore is also clean.
            ok = (error == nil) || (error.code == NSFileNoSuchFileError);
            if (!ok) {
                // WebKit returns WKErrorDataStoreNotFound or similar when no data was written yet.
                ok = YES;
            }
            finished = YES;
        }];
        NSDate *deadline = [NSDate dateWithTimeIntervalSinceNow:5.0];
        while (!finished && [deadline timeIntervalSinceNow] > 0.0) {
            [[NSRunLoop currentRunLoop] runMode:NSDefaultRunLoopMode
                                     beforeDate:[NSDate dateWithTimeIntervalSinceNow:0.01]];
        }
        return finished && ok;
    }
}

char *ss_macos_webview_live_url_copy(uint64_t win_id, const char *tab_uuid) {
    @autoreleasepool {
        SSBrowserWindowController *ctrl = gWindows[@(win_id)];
        if (!ctrl || !tab_uuid) return NULL;
        SSTabWebViewEntry *entry = ctrl.liveWebViews[[NSString stringWithUTF8String:tab_uuid]];
        NSString *u = entry.webView.URL.absoluteString;
        if (!u) return NULL;
        return strdup(u.UTF8String);
    }
}

void ss_macos_free_cstring(char *ptr) {
    if (ptr) {
        free(ptr);
    }
}

static NSPasteboard *ssResolvePasteboard(const char *custom_pasteboard_name) {
    if (custom_pasteboard_name && custom_pasteboard_name[0] != '\0') {
        return [NSPasteboard pasteboardWithName:[NSString stringWithUTF8String:custom_pasteboard_name]];
    }
    return [NSPasteboard generalPasteboard];
}

void ss_macos_copy_concealed_totp(const char *totp_utf8, const char *custom_pasteboard_name) {
    @autoreleasepool {
        if (!totp_utf8 || totp_utf8[0] == '\0') return;
        NSPasteboard *pb = ssResolvePasteboard(custom_pasteboard_name);
        [pb clearContents];
        NSPasteboardType concealedType = @"org.nspasteboard.ConcealedType";
        NSPasteboardType transientType = @"org.nspasteboard.TransientType";
        [pb declareTypes:@[NSPasteboardTypeString, concealedType, transientType] owner:nil];
        [pb setString:[NSString stringWithUTF8String:totp_utf8] forType:NSPasteboardTypeString];
        [pb setData:[NSData data] forType:concealedType];
        [pb setData:[NSData data] forType:transientType];
    }
}

char *ss_macos_read_pasteboard_string(const char *custom_pasteboard_name) {
    @autoreleasepool {
        NSPasteboard *pb = ssResolvePasteboard(custom_pasteboard_name);
        NSString *val = [pb stringForType:NSPasteboardTypeString];
        return val ? strdup(val.UTF8String) : NULL;
    }
}

void ss_macos_release_custom_pasteboard(const char *custom_pasteboard_name) {
    @autoreleasepool {
        if (!custom_pasteboard_name || custom_pasteboard_name[0] == '\0') return;
        NSPasteboard *pb = [NSPasteboard pasteboardWithName:[NSString stringWithUTF8String:custom_pasteboard_name]];
        [pb clearContents];
        [pb releaseGlobally];
    }
}

void ss_macos_webview_autofill_async(
    uint64_t win_id,
    const char *tab_uuid,
    const char *js_body,
    const char *expected_origin,
    const char *username_or_null,
    const char *password_or_null,
    const char *totp_or_null,
    uint32_t totp_remaining_secs,
    bool copied_totp
) {
    @autoreleasepool {
        SSBrowserWindowController *ctrl = gWindows[@(win_id)];
        if (!ctrl || !tab_uuid || !js_body || !expected_origin) return;
        SSTabWebViewEntry *entry = ctrl.liveWebViews[[NSString stringWithUTF8String:tab_uuid]];
        if (!entry.webView) return;

        NSString *bodyStr = [NSString stringWithUTF8String:js_body];
        NSMutableDictionary<NSString *, id> *args = [NSMutableDictionary dictionary];
        args[@"expectedOrigin"] = [NSString stringWithUTF8String:expected_origin];
        args[@"username"] = username_or_null ? [NSString stringWithUTF8String:username_or_null] : @"";
        args[@"password"] = password_or_null ? [NSString stringWithUTF8String:password_or_null] : @"";
        args[@"totp"] = totp_or_null ? [NSString stringWithUTF8String:totp_or_null] : @"";

        [entry.webView callAsyncJavaScript:bodyStr
                                 arguments:args
                                   inFrame:nil
                            inContentWorld:WKContentWorld.pageWorld
                         completionHandler:^(id result, NSError *error) {
            if (error || ![result isKindOfClass:[NSString class]]) {
                const char *fallback =
                    "{\"applied\":false,\"fields\":{\"username\":false,\"password\":false,\"totp\":false},\"rejection_reason\":\"js_eval_error\"}";
                ss_rust_on_autofill_finished(win_id, fallback, copied_totp, totp_remaining_secs);
                return;
            }
            NSString *jsonRes = (NSString *)result;
            ss_rust_on_autofill_finished(win_id, jsonRes.UTF8String, copied_totp, totp_remaining_secs);
        }];
    }
}

bool ss_macos_window_active_webview_is_loading(uint64_t win_id) {
    @autoreleasepool {
        SSBrowserWindowController *ctrl = gWindows[@(win_id)];
        if (!ctrl || !ctrl.activeTabId) return false;
        SSTabWebViewEntry *entry = ctrl.liveWebViews[ctrl.activeTabId];
        return entry.webView ? entry.webView.isLoading : false;
    }
}

char *ss_macos_webview_eval_js_sync(uint64_t win_id, const char *tab_uuid, const char *js_expr) {
    @autoreleasepool {
        SSBrowserWindowController *ctrl = gWindows[@(win_id)];
        if (!ctrl || !tab_uuid || !js_expr) return NULL;
        SSTabWebViewEntry *entry = ctrl.liveWebViews[[NSString stringWithUTF8String:tab_uuid]];
        if (!entry.webView) return NULL;

        __block BOOL done = NO;
        __block NSString *strOut = nil;
        [entry.webView evaluateJavaScript:[NSString stringWithUTF8String:js_expr]
                        completionHandler:^(id result, NSError *error) {
            if (!error && result) {
                if ([result isKindOfClass:[NSString class]]) {
                    strOut = (NSString *)result;
                } else if ([result respondsToSelector:@selector(stringValue)]) {
                    strOut = [result stringValue];
                } else {
                    strOut = [result description];
                }
            }
            done = YES;
        }];

        NSDate *deadline = [NSDate dateWithTimeIntervalSinceNow:5.0];
        while (!done && [deadline timeIntervalSinceNow] > 0.0) {
            [[NSRunLoop currentRunLoop] runMode:NSDefaultRunLoopMode
                                     beforeDate:[NSDate dateWithTimeIntervalSinceNow:0.01]];
        }
        return strOut ? strdup(strOut.UTF8String) : NULL;
    }
}

// Captures a full-window composite PNG combining AppKit outer chrome, live WKWebView GPU content,
// and any active scrim / sheet / candidate popover in proper z-order.
bool ss_macos_capture_window_png(uint64_t win_id, const char *output_png_path) {
    @autoreleasepool {
        SSBrowserWindowController *ctrl = gWindows[@(win_id)];
        if (!ctrl || !output_png_path) {
            return false;
        }
        [ctrl.window displayIfNeeded];
        ss_macos_pump_runloop_ms(60);

        WKWebView *activeWV = ctrl.activeTabId ? ctrl.liveWebViews[ctrl.activeTabId].webView : nil;
        NSImage *wvImage = nil;
        if (activeWV && !activeWV.isHidden && !NSIsEmptyRect(activeWV.bounds)) {
            WKSnapshotConfiguration *snapCfg = [[WKSnapshotConfiguration alloc] init];
            snapCfg.rect = activeWV.bounds;
            snapCfg.afterScreenUpdates = YES;

            __block BOOL snapDone = NO;
            __block NSImage *captured = nil;
            [activeWV takeSnapshotWithConfiguration:snapCfg
                                  completionHandler:^(NSImage *snapshotImage, NSError *error) {
                if (!error && snapshotImage) {
                    captured = snapshotImage;
                }
                snapDone = YES;
            }];

            NSDate *deadline = [NSDate dateWithTimeIntervalSinceNow:5.0];
            while (!snapDone && [deadline timeIntervalSinceNow] > 0.0) {
                [[NSRunLoop currentRunLoop] runMode:NSDefaultRunLoopMode
                                         beforeDate:[NSDate dateWithTimeIntervalSinceNow:0.01]];
            }
            wvImage = captured;
        }

        NSImageView *standIn = nil;
        if (wvImage && activeWV) {
            standIn = [[NSImageView alloc] initWithFrame:activeWV.frame];
            standIn.imageScaling = NSImageScaleAxesIndependently;
            standIn.image = wvImage;
            activeWV.hidden = YES;
            [ctrl.webViewContainer addSubview:standIn];
        }

        [ctrl.rootView layoutSubtreeIfNeeded];
        [ctrl.window displayIfNeeded];

        NSRect bounds = ctrl.rootView.bounds;
        NSBitmapImageRep *rep = [ctrl.rootView bitmapImageRepForCachingDisplayInRect:bounds];
        BOOL ok = NO;
        if (rep) {
            [ctrl.rootView cacheDisplayInRect:bounds toBitmapImageRep:rep];
            NSData *pngData = [rep representationUsingType:NSBitmapImageFileTypePNG properties:@{}];
            if (pngData) {
                NSString *outPath = [NSString stringWithUTF8String:output_png_path];
                ok = [pngData writeToFile:outPath atomically:YES];
            }
        }

        if (standIn) {
            [standIn removeFromSuperview];
        }
        if (activeWV) {
            activeWV.hidden = NO;
        }
        return ok;
    }
}
