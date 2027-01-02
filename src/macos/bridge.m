#import <AppKit/AppKit.h>
#import <Security/Security.h>
#import <LocalAuthentication/LocalAuthentication.h>
#import <ImageIO/ImageIO.h>
#import <QuartzCore/QuartzCore.h>
#import <CoreGraphics/CoreGraphics.h>
#import <Foundation/Foundation.h>
#import <WebKit/WebKit.h>
#include <dlfcn.h>
#include <errno.h>
#include <math.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <uuid/uuid.h>

bool ss_macos_hardware_uuid(uint8_t out_uuid[16]) {
    uuid_t id = {0};
    const struct timespec timeout = {.tv_sec = 1};
    if (gethostuuid(id, &timeout) != 0 || uuid_is_null(id)) return false;
    uuid_copy(out_uuid, id);
    return true;
}

// File-based keychains and their per-operation ACLs require the legacy macOS APIs.
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
static OSStatus ssSessionQuery(const char *service, const char *keychain_path,
                               NSMutableDictionary **out) {
    LAContext *authentication = [[LAContext alloc] init];
    authentication.interactionNotAllowed = YES;
    NSMutableDictionary *query = [@{
        (__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
        (__bridge id)kSecAttrService: [NSString stringWithUTF8String:service],
        (__bridge id)kSecAttrAccount: @"default",
        (__bridge id)kSecUseAuthenticationContext: authentication
    } mutableCopy];
    if (keychain_path && *keychain_path) {
        SecKeychainRef kc = NULL;
        OSStatus status = SecKeychainOpen(keychain_path, &kc);
        if (status != errSecSuccess) return status;
        query[(__bridge id)kSecMatchSearchList] = @[(__bridge id)kc];
        CFRelease(kc);
    }
    *out = query;
    return errSecSuccess;
}

static OSStatus ssAddSession(NSMutableDictionary *query) {
    NSArray *searchList = query[(__bridge id)kSecMatchSearchList];
    if (searchList) {
        query[(__bridge id)kSecUseKeychain] = searchList.firstObject;
        [query removeObjectForKey:(__bridge id)kSecMatchSearchList];
    }

    SecAccessRef access = NULL;
    OSStatus status = SecAccessCreate(CFSTR("Starstream Bitwarden Session"),
                                      (__bridge CFArrayRef)@[], &access);
    if (status != errSecSuccess) return status;
    NSArray *acls = CFBridgingRelease(SecAccessCopyMatchingACLList(access, kSecACLAuthorizationDecrypt));
    query[(__bridge id)kSecAttrAccess] = CFBridgingRelease(access);
    if (!acls.count) return errSecAuthFailed;
    for (id entry in acls) {
        SecACLRef acl = (__bridge SecACLRef)entry;
        CFArrayRef apps = NULL;
        CFStringRef desc = NULL;
        SecKeychainPromptSelector prompt = 0;
        status = SecACLCopyContents(acl, &apps, &desc, &prompt);
        if (status == errSecSuccess) {
            // Ad-hoc updates change the CDHash. NULL permits any app to decrypt while unlocked.
            status = SecACLSetContents(acl, NULL, desc ?: CFSTR("Starstream"), prompt);
        }
        if (apps) CFRelease(apps);
        if (desc) CFRelease(desc);
        if (status != errSecSuccess) return status;
    }
    return SecItemAdd((__bridge CFDictionaryRef)query, NULL);
}
#pragma clang diagnostic pop

static OSStatus ssDeleteSession(NSMutableDictionary *query) {
    OSStatus status = SecItemDelete((__bridge CFDictionaryRef)query);
    return status == errSecItemNotFound ? errSecSuccess : status;
}

int32_t ss_macos_session_delete(const char *service, const char *keychain_path) {
    @autoreleasepool {
        NSMutableDictionary *query;
        OSStatus status = ssSessionQuery(service, keychain_path, &query);
        return status == errSecSuccess ? ssDeleteSession(query) : status;
    }
}

int32_t ss_macos_session_save(const char *service, const char *keychain_path,
                              const uint8_t *bytes, size_t length) {
    @autoreleasepool {
        NSMutableDictionary *query;
        OSStatus status = ssSessionQuery(service, keychain_path, &query);
        if (status != errSecSuccess) return status;
        NSData *data = [NSData dataWithBytesNoCopy:(void *)bytes length:length freeWhenDone:NO];
        // Ad-hoc builds lack the Data Protection Keychain entitlement (-34018).
        // The file-based login keychain encrypts data locally, never syncs it to
        // iCloud, and blocks reads while locked. The explicit SecAccessRef decrypt
        // ACL in ssAddSession keeps auto-unlock silent across ad-hoc updates.
        NSDictionary *attributes = @{(__bridge id)kSecValueData: data};
        status = SecItemUpdate((__bridge CFDictionaryRef)query, (__bridge CFDictionaryRef)attributes);
        if (status == errSecInteractionNotAllowed || status == errSecAuthFailed) {
            status = ssDeleteSession(query);
            if (status != errSecSuccess) return status;
        } else if (status != errSecItemNotFound) {
            return status;
        }
        [query addEntriesFromDictionary:attributes];
        return ssAddSession(query);
    }
}

int32_t ss_macos_session_load(const char *service, const char *keychain_path, void *context,
                              void (*copy)(void *, const uint8_t *, size_t)) {
    @autoreleasepool {
        NSMutableDictionary *query;
        OSStatus status = ssSessionQuery(service, keychain_path, &query);
        if (status != errSecSuccess) return status;
        query[(__bridge id)kSecReturnData] = @YES;
        CFTypeRef result = NULL;
        status = SecItemCopyMatching((__bridge CFDictionaryRef)query, &result);
        if (status == errSecItemNotFound) return errSecSuccess;
        if (status != errSecSuccess) return status;
        NSData *data = CFBridgingRelease(result);
        copy(context, data.bytes, data.length);
        return errSecSuccess;
    }
}

extern void ss_rust_set_persist_vault_session(bool enabled);
// --- Callbacks implemented in Rust (`src/macos/mod.rs`) ---
extern void ss_rust_settings_set_search_engine(uint64_t, uint32_t);
extern void ss_rust_settings_save_custom_search(uint64_t, const char *);
extern void ss_rust_settings_save_workspace(uint64_t, const char *, const char *, bool);
extern void ss_rust_settings_save_mcp_folders(uint64_t, const char *);
extern void ss_rust_process_mcp_queue(void);
extern void ss_rust_mcp_nav_poll_tick(uint64_t req_id);
extern void ss_rust_complete_mcp_js(uint64_t req_id, bool ok, const char *utf8_or_err);
extern void ss_rust_complete_mcp_png(uint64_t req_id, const uint8_t *bytes, size_t len, const char *err_or_null);
extern void ss_rust_complete_mcp_jpeg(uint64_t req_id, const uint8_t *bytes, size_t len, const char *err_or_null);
extern void ss_rust_complete_mcp_autofill(uint64_t req_id, const char *report_json);
typedef struct {
    uint64_t req_id;
    uint64_t win_id;
    const char *tab_uuid;
    const char *js_body;
    const char *expected_origin;
    const char *username_or_null;
    const char *password_or_null;
    const char *totp_or_null;
} SSMacosMcpAutofillRequest;
extern void ss_rust_clean_ready(void);
extern void ss_rust_poll_remote_login_sessions(void);
extern void ss_rust_remote_login_open(uint64_t win_id, const char *session_id);
extern void ss_rust_remote_login_close(uint64_t win_id);
extern void ss_rust_remote_login_complete(uint64_t win_id);
extern void ss_rust_remote_login_cancel(uint64_t win_id);
typedef struct {
    double x;
    double y;
    double width;
    double height;
} SSRemoteLoginRectF;
extern void ss_rust_remote_login_click(
    uint64_t win_id,
    double local_x,
    double local_y,
    double container_w,
    double container_h,
    uint32_t button_code
);
extern void ss_rust_remote_login_pointer_move(
    uint64_t win_id,
    double local_x,
    double local_y,
    double container_w,
    double container_h
);
extern uint32_t ss_rust_remote_login_cursor_at(
    uint64_t win_id,
    double local_x,
    double local_y,
    double container_w,
    double container_h
);
extern bool ss_rust_remote_login_map_rect(
    uint64_t win_id,
    SSRemoteLoginRectF src,
    double container_w,
    double container_h,
    SSRemoteLoginRectF *out
);
extern void ss_rust_remote_login_set_focused_value(
    uint64_t win_id,
    const char *element_id,
    const char *value,
    bool submit
);
extern void ss_rust_remote_login_blur_focused(uint64_t win_id, const char *element_id);
extern void ss_rust_remote_login_wheel(
    uint64_t win_id,
    double local_x,
    double local_y,
    double container_w,
    double container_h,
    double delta_x,
    double delta_y
);
extern void ss_rust_remote_login_key(
    uint64_t win_id,
    const char *key,
    bool shift,
    bool ctrl,
    bool alt,
    bool meta
);
extern void ss_rust_remote_login_insert_text(uint64_t win_id, const char *text, bool submit);
extern void ss_rust_remote_login_navigate(uint64_t win_id, uint32_t nav_code);
extern void ss_rust_remote_login_switch_tab(uint64_t win_id, const char *tab_id);
extern void ss_rust_remote_login_select_vault_candidate(uint64_t win_id, const char *cipher_id);
extern void ss_rust_remote_login_send_vault_field(
    uint64_t win_id,
    const char *cipher_id,
    uint32_t field_code
);
extern uint8_t *ss_rust_copy_remote_login_frame_png(uint64_t win_id, size_t *out_len);
extern void ss_rust_free_bytes(uint8_t *ptr, size_t len);
extern void ss_rust_copy_address(uint64_t);
extern char *ss_rust_clean_action(const char *, const char *);
extern void ss_rust_share_ready(void);
extern bool ss_rust_has_share_endpoint(void);
extern char *ss_rust_set_share_endpoint(const char *);
extern void ss_rust_share_page(uint64_t, const char *, const char *, const char *);
extern void ss_rust_share_link(uint64_t, const char *, const char *, const char *);
extern void ss_rust_update_ready(void);
extern const char *starstream_core_version_cstr(void);
extern void ss_rust_on_app_will_terminate(void);
extern void ss_rust_on_flush_dirty_state(void);
extern void ss_rust_on_vault_unlock_job_ready(uint64_t job_id);
extern void ss_rust_on_window_focused(uint64_t win_id);
extern void ss_rust_sync_window_focused(uint64_t win_id);
extern void ss_rust_on_window_closed(uint64_t win_id);
extern void ss_rust_on_window_resized(uint64_t win_id, double x, double y, double w, double h);
typedef struct {
    uint64_t win_id;
    double x;
    double y;
    double w;
    double h;
    const char *display_uuid_or_null;
    bool has_screen_rect;
    double sx;
    double sy;
    double sw;
    double sh;
    uint64_t space_id;
    const char *space_uuid_or_null;
    bool sync_ui;
    bool schedule_flush;
} SSMacosWindowPlacementEvent;

extern void ss_rust_on_window_placement_changed(const SSMacosWindowPlacementEvent *event);
extern void ss_rust_on_system_appearance_changed(bool is_dark);
extern void ss_rust_refresh_default_browser(void);
extern void ss_rust_on_default_browser_request_finished(const char *error);
extern void ss_rust_on_open_external_url(const char *url);
extern void ss_rust_on_toolbar_action(uint64_t win_id, uint32_t action_code);
extern void ss_rust_on_address_submitted(uint64_t win_id, const char *raw_text);
extern void ss_rust_on_tab_selected(uint64_t win_id, const char *tab_uuid);
extern void ss_rust_on_tab_closed(uint64_t win_id, const char *tab_uuid);
extern void ss_rust_on_new_window(uint64_t win_id);
extern uint8_t ss_rust_link_click_action(uint8_t modifiers);
extern void ss_rust_on_shortcut_key(uint64_t win_id, const char *key_utf8, uint8_t modifiers);
extern void ss_rust_on_menu_theme(uint32_t theme_code);
extern void ss_rust_on_menu_lock_vault(void);
extern void ss_rust_on_overlay_dismiss(uint64_t win_id);
extern void ss_rust_on_workspace_create(uint64_t win_id, const char *name_utf8, const char *folder_utf8);
extern void ss_rust_on_workspace_select(uint64_t win_id, const char *workspace_uuid);
extern void ss_rust_on_workspace_request_delete(uint64_t win_id, const char *workspace_uuid);
extern void ss_rust_on_workspace_cancel_delete(uint64_t win_id);
extern void ss_rust_on_workspace_confirm_delete(uint64_t win_id, const char *workspace_uuid);
extern void ss_rust_on_vault_target_select(uint64_t win_id, uint32_t mode_code);
extern void ss_rust_on_vault_unlock_submit(
    uint64_t win_id,
    uint32_t mode_code,
    const char *custom_server_url,
    const char *email,
    const char *master_password,
    const char *two_factor_code
);
extern void ss_rust_on_vault_lock_clicked(uint64_t win_id);
extern void ss_rust_on_candidate_selected(uint64_t win_id, const char *cipher_id);
extern void ss_rust_on_vault_crud_job_ready(uint64_t job_id);
extern void ss_rust_on_generated_password_fill_finished(
    uint64_t win_id,
    const char *report_json,
    bool copied_to_clipboard
);
extern void ss_rust_on_page_login_context_ready(
    uint64_t win_id,
    const char *context_json,
    bool from_generator
);
extern bool ss_rust_is_vault_unlocked(void);
extern char *ss_rust_first_matching_cipher_id_copy(uint64_t win_id);
extern void ss_rust_on_vault_open_list(uint64_t win_id);
extern void ss_rust_on_vault_open_generator(uint64_t win_id, bool use_context_target);
extern void ss_rust_on_vault_open_create(uint64_t win_id, bool from_generator);
extern void ss_rust_on_vault_open_edit(uint64_t win_id, const char *cipher_id);
extern void ss_rust_on_vault_search_changed(uint64_t win_id, const char *query);
extern void ss_rust_on_vault_gen_options_changed(uint64_t win_id, size_t length, uint8_t flags_bits);
extern void ss_rust_on_vault_gen_regenerate(uint64_t win_id);
extern void ss_rust_on_vault_gen_copy(uint64_t win_id);
extern void ss_rust_on_vault_gen_fill_page(uint64_t win_id);
extern void ss_rust_on_vault_context_generate_and_fill(uint64_t win_id);
extern void ss_rust_on_vault_copy_field(uint64_t win_id, const char *cipher_id, uint32_t field_code);
extern void ss_rust_on_vault_editor_generate_password(uint64_t win_id, const char *form_json);
extern void ss_rust_on_vault_editor_toggle_pw_visible(uint64_t win_id, const char *form_json);
extern void ss_rust_on_vault_editor_save(uint64_t win_id, const char *form_json);
extern void ss_rust_on_vault_editor_delete(uint64_t win_id, const char *cipher_id);
extern void ss_rust_on_vault_resync(uint64_t win_id);
typedef struct { double width, height; } SSPopupSize;
extern void ss_rust_on_popup_opened(uint64_t win_id, const char *opener_tab_id);
extern void ss_rust_on_popup_closed(uint64_t win_id, const char *opener_tab_id);
extern SSPopupSize ss_rust_popup_size(double width, double height);
extern uint8_t ss_rust_navigation_action_policy(const char *, bool, bool, bool);
extern uint8_t ss_rust_navigation_response_policy(const char *, bool, const char *);
extern bool ss_rust_is_download_redirect_allowed(const char *);
extern bool ss_rust_is_download_url_allowed(const char *);
extern char *ss_rust_download_referer_copy(const char *, const char *);
extern char *ss_rust_download_resolve_filename_copy(const char *, const char *);
extern char *ss_rust_download_http_error_copy(int64_t);
extern bool ss_rust_download_reserve_path(const char *, const char *, char *, size_t, char *, size_t);
extern void ss_rust_download_release_path(const char *);
extern void ss_rust_on_download_started(uint64_t, const char *);
extern void ss_rust_on_download_finished(uint64_t, const char *);
extern void ss_rust_on_download_failed(uint64_t, const char *, const char *);
extern bool ss_rust_navigation_allowed(const char *url, bool main_frame, bool new_window);
extern bool ss_rust_on_adopt_popup_tab(uint64_t win_id, const char *url, char *out, size_t cap);
extern bool ss_rust_is_navigable_url_allowed(const char *url_utf8);
extern void ss_rust_on_open_new_tab_url(uint64_t win_id, const char *url_utf8);
extern void ss_rust_on_image_url_copied(uint64_t win_id, const char *url_utf8);
extern void ss_rust_on_open_link_in_tab_stack(
    uint64_t win_id,
    const char *source_tab_uuid,
    const char *url_utf8
);
extern void ss_rust_on_open_workspace_sheet(uint64_t win_id, bool focus_create);
extern void ss_rust_on_tab_move_to_workspace(uint64_t win_id, const char *tab_uuid, const char *target_workspace_uuid);
extern void ss_rust_on_tab_toggle_pin(uint64_t win_id, const char *tab_uuid);
extern void ss_rust_on_tab_reload(uint64_t win_id, const char *tab_uuid);
extern void ss_rust_on_tab_create_stack(uint64_t win_id, const char *tab_uuid);
extern void ss_rust_on_tab_move_to_stack(
    uint64_t win_id,
    const char *tab_uuid,
    const char *stack_uuid
);
extern void ss_rust_on_tab_remove_from_stack(uint64_t win_id, const char *tab_uuid);
extern char *ss_rust_preview_tab_drop_json(uint64_t, const char *, double, double, double);
extern char *ss_rust_preview_stack_drop_json(uint64_t, const char *, double, double, double);
extern void ss_rust_free_string(char *);
extern void ss_rust_on_reorder_tab(uint64_t, const char *, size_t, const char *);
extern void ss_rust_on_reorder_stack(uint64_t, const char *, size_t);
extern void ss_rust_on_move_tab_by_step(uint64_t, const char *, intptr_t);
extern void ss_rust_on_move_stack_by_step(uint64_t, const char *, intptr_t);
extern void ss_rust_on_stack_toggle_collapsed(uint64_t win_id, const char *stack_uuid);
extern void ss_rust_on_stack_open_new_tab(uint64_t win_id, const char *stack_uuid);
extern void ss_rust_on_stack_ungroup(uint64_t win_id, const char *stack_uuid);
extern void ss_rust_on_stack_close_all_tabs(uint64_t win_id, const char *stack_uuid);
extern void ss_rust_on_webview_navigation_failed(uint64_t win_id, const char *tab_uuid,
    const char *domain, int64_t code, const char *failed_url, const char *description);
extern void ss_rust_on_tab_favicon_cleared(uint64_t win_id, const char *tab_uuid, const char *page_url);
extern void ss_rust_on_tab_favicon_png(uint64_t win_id, const char *tab_uuid, const char *page_url, const uint8_t *png_bytes, size_t png_len);
extern void ss_rust_on_webview_navigation_committed(uint64_t win_id, const char *tab_uuid);
extern bool ss_rust_on_popup_navigation_failed(const char *domain, int64_t code,
    const char *failed_url, const char *description, char *out, size_t cap);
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
extern void ss_rust_on_popup_autofill_finished(
    uint64_t win_id,
    uint64_t popup_id,
    const char *report_json,
    bool copied_totp,
    uint32_t totp_remaining_secs
);
extern char *ss_rust_popup_vault_json_copy(uint64_t win_id, const char *committed_url_or_null);
extern void ss_rust_on_popup_vault_button_pressed(
    uint64_t win_id,
    uint64_t popup_id,
    const char *committed_url_or_null
);
extern void ss_rust_on_popup_select_autofill_candidate(
    uint64_t win_id,
    uint64_t popup_id,
    const char *cipher_id
);
extern void ss_rust_on_popup_open_vault_manage(uint64_t win_id);

// Toolbar action codes shared with `src/macos/mod.rs`.
enum {
    SSToolbarActionBack = 1,
    SSToolbarActionForward = 2,
    SSToolbarActionReloadStop = 3,
    SSToolbarActionWorkspace = 4,
    SSToolbarActionVaultPrimary = 5,
    SSToolbarActionVaultManage = 6,
    SSToolbarActionSettings = 7,
    SSToolbarActionNewTab = 8,
    SSToolbarActionDismissNotice = 9,
    SSToolbarActionVaultLock = 13,
    SSToolbarActionSetDefaultBrowser = 14,
    SSToolbarActionVaultCreate = 15,
    SSToolbarActionVaultGenerator = 16,
    SSToolbarActionRemoteLoginBell = 17,
};

// Unified 24x24 vector icon dictionary (`2px` stroke, round cap/join, `currentColor`).
typedef NS_ENUM(NSInteger, SSIconKind) {
    SSIconNone = 0,
    SSIconBack,
    SSIconForward,
    SSIconGo, SSIconCopy, SSIconShare,
    SSIconReload,
    SSIconStop,
    SSIconClose,
    SSIconPlus,
    SSIconWorkspace,
    SSIconChevronDown,
    SSIconChevronRight,
    SSIconPin,
    SSIconVaultLocked,
    SSIconKey,
    SSIconShield,
    SSIconBell,
    SSIconDownloads,
    SSIconHamburger,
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
@property (nonatomic, strong) NSColor *warning;
@property (nonatomic, strong) NSColor *warningSubtle;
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
    p.warning = ssColorFromJsonArray(dict[@"warning"], [NSColor systemOrangeColor]);
    p.warningSubtle = ssColorFromJsonArray(dict[@"warning_subtle"], p.surfaceRaised);
    p.danger = ssColorFromJsonArray(dict[@"danger"], [NSColor systemRedColor]);
    p.dangerSubtle = ssColorFromJsonArray(dict[@"danger_subtle"], p.surfaceRaised);
    p.onDanger = ssColorFromJsonArray(dict[@"on_danger"], [NSColor whiteColor]);
    return p;
}

static void *kSSAppearanceKVOContext = &kSSAppearanceKVOContext;
static void *kSSWebViewKVOContext = &kSSWebViewKVOContext;

static char *ssCopyUTF8StringOrNull(NSString *str) {
    if (!str) {
        return NULL;
    }
    const char *utf8 = str.UTF8String;
    if (!utf8) {
        return NULL;
    }
    return strdup(utf8);
}

static NSInteger ssEffectivePortForURL(NSURL *url) {
    if (url.port) {
        return url.port.integerValue;
    }
    NSString *scheme = url.scheme.lowercaseString;
    if ([scheme isEqualToString:@"https"]) {
        return 443;
    }
    if ([scheme isEqualToString:@"http"]) {
        return 80;
    }
    return -1;
}

static BOOL ssUrlsShareHttpOrigin(NSURL *a, NSURL *b) {
    if (!a || !b || !a.scheme || !b.scheme) {
        return NO;
    }
    NSString *sa = a.scheme.lowercaseString;
    NSString *sb = b.scheme.lowercaseString;
    if (![sa isEqualToString:sb]) {
        return NO;
    }
    if (![sa isEqualToString:@"http"] && ![sa isEqualToString:@"https"]) {
        return NO;
    }
    NSString *ha = a.host.lowercaseString ?: @"";
    NSString *hb = b.host.lowercaseString ?: @"";
    if ([ha hasSuffix:@"."] && ![ha hasPrefix:@"["]) {
        ha = [ha substringToIndex:ha.length - 1];
    }
    if ([hb hasSuffix:@"."] && ![hb hasPrefix:@"["]) {
        hb = [hb substringToIndex:hb.length - 1];
    }
    if (ha.length == 0 || ![ha isEqualToString:hb]) {
        return NO;
    }
    return ssEffectivePortForURL(a) == ssEffectivePortForURL(b);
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
        case SSIconCopy: {
            NSPoint pt = ssIconPt(rect, 9, 9);
            [path appendBezierPathWithRoundedRect:NSMakeRect(pt.x,pt.y,11*scale,12*scale)
                                          xRadius:2*scale yRadius:2*scale];
            [path moveToPoint:ssIconPt(rect, 6, 15)];
            [path lineToPoint:ssIconPt(rect, 4, 15)];
            [path lineToPoint:ssIconPt(rect, 4, 3)];
            [path lineToPoint:ssIconPt(rect, 15, 3)];
            [path lineToPoint:ssIconPt(rect, 15, 6)];
            [path stroke];
            break;
        }
        case SSIconShare: {
            [path moveToPoint:ssIconPt(rect, 12.0, 14.5)];
            [path lineToPoint:ssIconPt(rect, 12.0, 4.5)];
            [path moveToPoint:ssIconPt(rect, 8.0, 8.5)];
            [path lineToPoint:ssIconPt(rect, 12.0, 4.5)];
            [path lineToPoint:ssIconPt(rect, 16.0, 8.5)];
            [path moveToPoint:ssIconPt(rect, 5.5, 12.5)];
            [path lineToPoint:ssIconPt(rect, 5.5, 19.5)];
            [path lineToPoint:ssIconPt(rect, 18.5, 19.5)];
            [path lineToPoint:ssIconPt(rect, 18.5, 12.5)];
            [path stroke];
            break;
        }
        case SSIconGo:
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
        case SSIconChevronRight: {
            [path moveToPoint:ssIconPt(rect, 9.5, 7.0)];
            [path lineToPoint:ssIconPt(rect, 14.5, 12.0)];
            [path lineToPoint:ssIconPt(rect, 9.5, 17.0)];
            [path stroke];
            break;
        }
        case SSIconPin: {
            [path moveToPoint:ssIconPt(rect, 8.0, 4.0)];
            [path lineToPoint:ssIconPt(rect, 16.0, 4.0)];
            [path moveToPoint:ssIconPt(rect, 9.0, 4.0)];
            [path lineToPoint:ssIconPt(rect, 9.0, 10.0)];
            [path lineToPoint:ssIconPt(rect, 6.0, 13.5)];
            [path lineToPoint:ssIconPt(rect, 18.0, 13.5)];
            [path lineToPoint:ssIconPt(rect, 15.0, 10.0)];
            [path lineToPoint:ssIconPt(rect, 15.0, 4.0)];
            [path moveToPoint:ssIconPt(rect, 12.0, 13.5)];
            [path lineToPoint:ssIconPt(rect, 12.0, 20.5)];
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
        case SSIconBell: {
            [path moveToPoint:ssIconPt(rect, 18.0, 14.5)];
            [path lineToPoint:ssIconPt(rect, 18.0, 10.0)];
            [path curveToPoint:ssIconPt(rect, 12.0, 4.0)
                 controlPoint1:ssIconPt(rect, 18.0, 6.7)
                 controlPoint2:ssIconPt(rect, 15.3, 4.0)];
            [path curveToPoint:ssIconPt(rect, 6.0, 10.0)
                 controlPoint1:ssIconPt(rect, 8.7, 4.0)
                 controlPoint2:ssIconPt(rect, 6.0, 6.7)];
            [path lineToPoint:ssIconPt(rect, 6.0, 14.5)];
            [path lineToPoint:ssIconPt(rect, 4.2, 17.0)];
            [path lineToPoint:ssIconPt(rect, 19.8, 17.0)];
            [path closePath];
            [path moveToPoint:ssIconPt(rect, 9.8, 19.5)];
            [path curveToPoint:ssIconPt(rect, 14.2, 19.5)
                 controlPoint1:ssIconPt(rect, 10.6, 21.1)
                 controlPoint2:ssIconPt(rect, 13.4, 21.1)];
            [path stroke];
            break;
        }
        case SSIconDownloads:
            [path moveToPoint:ssIconPt(rect, 12, 3)];
            [path lineToPoint:ssIconPt(rect, 12, 15)];
            [path moveToPoint:ssIconPt(rect, 7, 10)];
            [path lineToPoint:ssIconPt(rect, 12, 15)];
            [path lineToPoint:ssIconPt(rect, 17, 10)];
            [path moveToPoint:ssIconPt(rect, 3, 15)];
            [path lineToPoint:ssIconPt(rect, 3, 20)];
            [path lineToPoint:ssIconPt(rect, 21, 20)];
            [path lineToPoint:ssIconPt(rect, 21, 15)];
            [path stroke];
            break;
        case SSIconHamburger:
            for (int y = 6; y <= 18; y += 6) {
                [path moveToPoint:ssIconPt(rect,3,y)];
                [path lineToPoint:ssIconPt(rect,21,y)];
            }
            [path stroke];
            break;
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
@property (nonatomic, copy) void (^onResignFocus)(void);
@property (nonatomic) SSButtonTier tier;
@property (nonatomic, copy) NSString *badge;
@property (nonatomic) BOOL updateHighlight;
@property (nonatomic) BOOL selectedChoice;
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

- (BOOL)acceptsFirstMouse:(NSEvent *)event {
    (void)event;
    return self.enabled;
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
    BOOL resigned = [super resignFirstResponder];
    if (resigned && self.onResignFocus) self.onResignFocus();
    return resigned;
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
    NSEventModifierFlags flags = event.modifierFlags & NSEventModifierFlagDeviceIndependentFlagsMask;
    BOOL hasCmdOrCtrlOrAlt =
        (flags & (NSEventModifierFlagCommand | NSEventModifierFlagControl | NSEventModifierFlagOption)) != 0;
    if (!hasCmdOrCtrlOrAlt && event.keyCode == 48) {
        if ((flags & NSEventModifierFlagShift) != 0) {
            [self.window selectPreviousKeyView:self];
        } else {
            [self.window selectNextKeyView:self];
        }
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
                if (self.selectedChoice) {
                    [p.primarySubtle setFill];
                    [bgPath fill];
                    if (self.pressed) {
                        [p.active setFill];
                        [bgPath fill];
                    } else if (self.hovered) {
                        [p.hover setFill];
                        [bgPath fill];
                    }
                    NSBezierPath *selPath = [NSBezierPath bezierPathWithRoundedRect:NSInsetRect(self.bounds, 0.75, 0.75)
                                                                            xRadius:6.0
                                                                            yRadius:6.0];
                    selPath.lineWidth = 1.5;
                    [p.primary setStroke];
                    [selPath stroke];
                    fgColor = p.onSurface;
                } else {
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
                }
                break;
            }
            case SSButtonTierQuiet: {
                if (self.updateHighlight) {
                    fgColor = p.warning;
                    [p.warningSubtle setFill];
                    [bgPath fill];
                    [p.warning setStroke];
                    [bgPath stroke];
                    [p.warning setFill];
                    [[NSBezierPath bezierPathWithOvalInRect:NSMakeRect(21,3,6,6)] fill];
                    break;
                }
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
        BOOL vault = self.leadingIcon == SSIconShield || self.leadingIcon == SSIconKey || self.leadingIcon == SSIconBell;
        CGFloat iconSize = (vault || self.leadingIcon == SSIconGo || self.leadingIcon == SSIconCopy || self.leadingIcon == SSIconShare) ? 24.0 : MIN(17.0, MIN(self.bounds.size.width, self.bounds.size.height) - 10.0);
        NSRect iconRect = NSMakeRect(
            (self.bounds.size.width - iconSize) * 0.5,
            (self.bounds.size.height - iconSize) * 0.5,
            iconSize,
            iconSize
        );
        ssDrawVectorIcon(self.leadingIcon, iconRect, fgColor);
        if (self.badge.length) {
            NSDictionary *attributes = @{
                NSFontAttributeName: [NSFont monospacedSystemFontOfSize:10 weight:NSFontWeightBold],
                NSForegroundColorAttributeName: p.onPrimary
            };
            NSSize size = [self.badge sizeWithAttributes:attributes];
            CGFloat width = MAX(14, ceil(size.width) + 4);
            NSRect badge = NSMakeRect(NSWidth(self.bounds) - width - 1, NSHeight(self.bounds) - 15, width, 14);
            [p.primary setFill];
            [[NSBezierPath bezierPathWithRoundedRect:badge xRadius:5 yRadius:5] fill];
            [self.badge drawAtPoint:NSMakePoint(NSMidX(badge) - size.width/2, NSMidY(badge) - size.height/2)
                     withAttributes:attributes];
        }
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
        BOOL workspace = self.leadingIcon == SSIconWorkspace;
        NSFontWeight titleWeight = (workspace || self.selectedChoice) ? NSFontWeightSemibold : NSFontWeightMedium;
        NSFont *font = [NSFont monospacedDigitSystemFontOfSize:(workspace ? 14.0 : 12.5) weight:titleWeight];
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

static BOOL ssIsKeyView(NSView *view) {
    if (view.hidden) return NO;
    if ([view isKindOfClass:NSTextField.class]) {
        NSTextField *field = (NSTextField *)view;
        return field.editable && field.enabled;
    }
    if ([view isKindOfClass:NSTextView.class]) {
        NSTextView *tv = (NSTextView *)view;
        return tv.isEditable;
    }
    // Keep explicit links independent of the system keyboard navigation preference.
    if ([view isKindOfClass:NSButton.class]) return ((NSButton *)view).enabled;
    if ([view isKindOfClass:NSSlider.class]) return ((NSSlider *)view).enabled;
    if ([view isKindOfClass:WKWebView.class]) return YES;
    return view.canBecomeKeyView;
}

static void ssCollectFocusableSubviews(NSView *root, NSMutableArray<NSView *> *out) {
    if (root.hidden) return;
    // Settings cards and their rows are added top to bottom, then left to right.
    for (NSView *view in root.subviews) {
        if (view.hidden) continue;
        if ([view isKindOfClass:SSButton.class] || [view isKindOfClass:NSButton.class] ||
            [view isKindOfClass:NSTextField.class] || !view.subviews.count) {
            if (ssIsKeyView(view)) [out addObject:view];
        } else {
            ssCollectFocusableSubviews(view, out);
        }
    }
}

static void ssWireClosedKeyViewLoop(NSArray<NSView *> *candidates) {
    NSMutableArray<NSView *> *ring = [NSMutableArray arrayWithCapacity:candidates.count];
    for (NSView *view in candidates) {
        if (ssIsKeyView(view)) [ring addObject:view];
    }
    NSUInteger count = ring.count;
    if (count == 0) {
        return;
    }
    for (NSUInteger i = 0; i < count; i++) {
        ring[i].nextKeyView = ring[(i + 1) % count];
    }
}

// --- Single-line focus-border input container (`surface-sunken`, zero double focus ring) ---
@interface SSInputBoxView : NSView <NSTextFieldDelegate>
@property (nonatomic, strong, readonly) NSTextField *textField;
@property (nonatomic, strong) SSPalette *palette;
@property (nonatomic, copy) NSString *leadingLabelText;
@property (nonatomic, copy) NSString *placeholderText;
@property (nonatomic, copy) void (^onSubmit)(NSString *value);
@property (nonatomic, copy) void (^onEscape)(void);
@property (nonatomic, copy) void (^onInput)(NSString *);
@property (nonatomic, copy) void (^onTextChanged)(NSString *value);
@property (nonatomic, copy) void (^onTab)(BOOL shift);
@property (nonatomic, copy) void (^onBlurUnsubmitted)(void);
@property (nonatomic) BOOL isSubmitting;
- (void)setCommittedTextValue:(NSString *)text;
- (void)submitCurrentText;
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

- (CGFloat)leadingPrefixInset {
    return self.leadingLabelText.length > 0 ? 44.0 : 9.0;
}

- (void)setLeadingLabelText:(NSString *)leadingLabelText {
    _leadingLabelText = [leadingLabelText copy];
    _textField.frame = [self innerTextFrameForBounds:self.bounds];
    [self setNeedsDisplay:YES];
}

- (NSRect)innerTextFrameForBounds:(NSRect)b {
    CGFloat textH = 18.0;
    CGFloat leftX = [self leadingPrefixInset];
    return NSMakeRect(leftX, floor((b.size.height - textH) * 0.5), MAX(20.0, b.size.width - leftX - 9.0), textH);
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

- (void)setCommittedTextValue:(NSString *)text {
    NSString *clean = text ?: @"";
    _textField.stringValue = clean;
    if ([self isFieldFocused] && [_textField currentEditor]) {
        NSText *editor = [_textField currentEditor];
        editor.string = clean;
        [editor setSelectedRange:NSMakeRange(0, clean.length)];
    }
    [self setNeedsDisplay:YES];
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

- (void)controlTextDidChange:(NSNotification *)note {
    (void)note;
    NSString *val = self.textField.stringValue ?: @"";
    if (self.onInput) self.onInput(val);
    if (self.onTextChanged) self.onTextChanged(val);
}

- (void)controlTextDidBeginEditing:(NSNotification *)obj {
    (void)obj;
    if (self.palette && [_textField currentEditor]) {
        NSTextView *editor = (NSTextView *)[_textField currentEditor];
        editor.insertionPointColor = self.palette.primary;
    }
    [self setNeedsDisplay:YES];
}

- (void)submitCurrentText {
    if (!self.onSubmit) return;
    self.isSubmitting = YES;
    self.onSubmit(self.textField.stringValue ?: @"");
    self.isSubmitting = NO;
}

- (void)controlTextDidEndEditing:(NSNotification *)obj {
    (void)obj;
    if (!self.isSubmitting && self.onBlurUnsubmitted) {
        self.onBlurUnsubmitted();
    }
    [self setNeedsDisplay:YES];
}

- (BOOL)control:(NSControl *)control textView:(NSTextView *)textView doCommandBySelector:(SEL)commandSelector {
    (void)control;
    (void)textView;
    if (commandSelector == @selector(insertTab:)) {
        if (self.onTab) {
            self.onTab(NO);
            return YES;
        }
        if (self.onBlurUnsubmitted) {
            [self.window selectKeyViewFollowingView:self.textField];
            return YES;
        }
    }
    if (commandSelector == @selector(insertBacktab:) && self.onTab) {
        self.onTab(YES);
        return YES;
    }
    if (commandSelector == @selector(insertNewline:)) {
        [self submitCurrentText];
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
    if (_textField.isEditable) {
        [self.window makeFirstResponder:_textField];
        [self setNeedsDisplay:YES];
    }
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

    if (self.leadingLabelText.length > 0) {
        NSDictionary *lblAttrs = @{
            NSFontAttributeName: [NSFont monospacedDigitSystemFontOfSize:11.0 weight:NSFontWeightSemibold],
            NSForegroundColorAttributeName: p.muted,
        };
        NSSize lblSz = [self.leadingLabelText sizeWithAttributes:lblAttrs];
        NSRect lblRect = NSMakeRect(
            8.0,
            floor((self.bounds.size.height - lblSz.height) * 0.5),
            28.0,
            lblSz.height
        );
        [self.leadingLabelText drawInRect:lblRect withAttributes:lblAttrs];

        [p.borderSubtle setFill];
        NSRect sepRect = NSMakeRect(38.0, 7.0, 1.0, MAX(0.0, self.bounds.size.height - 14.0));
        NSRectFillUsingOperation(sepRect, NSCompositingOperationSourceOver);
    }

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

// --- Multiline input container for multiple URIs (`surface-sunken`, Tab moves focus, Escape dismisses) ---
@interface SSTabbingTextView : NSTextView
@property (nonatomic, copy) void (^onEscape)(void);
@property (nonatomic, copy) void (^onFocusChanged)(void);
@end

@implementation SSTabbingTextView
- (BOOL)becomeFirstResponder {
    BOOL ok = [super becomeFirstResponder];
    if (ok && self.onFocusChanged) self.onFocusChanged();
    return ok;
}
- (BOOL)resignFirstResponder {
    BOOL ok = [super resignFirstResponder];
    if (ok && self.onFocusChanged) self.onFocusChanged();
    return ok;
}
- (void)insertTab:(id)sender {
    (void)sender;
    [self.window selectKeyViewFollowingView:self];
}
- (void)insertBacktab:(id)sender {
    (void)sender;
    [self.window selectKeyViewPrecedingView:self];
}
- (void)cancelOperation:(id)sender {
    (void)sender;
    if (self.onEscape) {
        self.onEscape();
    } else {
        [self.window makeFirstResponder:nil];
    }
}
@end

@interface SSMultilineInputBoxView : NSView
@property (nonatomic, strong, readonly) NSScrollView *scrollView;
@property (nonatomic, strong, readonly) SSTabbingTextView *textView;
@property (nonatomic, strong) SSPalette *palette;
@property (nonatomic, copy) void (^onEscape)(void);
- (void)applyPalette:(SSPalette *)palette;
- (BOOL)isFieldFocused;
@end

@implementation SSMultilineInputBoxView

- (instancetype)initWithFrame:(NSRect)frameRect {
    self = [super initWithFrame:frameRect];
    if (self) {
        NSRect inner = NSInsetRect(self.bounds, 6.0, 5.0);
        _scrollView = [[NSScrollView alloc] initWithFrame:inner];
        _scrollView.drawsBackground = NO;
        _scrollView.borderType = NSNoBorder;
        _scrollView.hasVerticalScroller = YES;
        _scrollView.hasHorizontalScroller = NO;
        _scrollView.autohidesScrollers = YES;
        _scrollView.scrollerStyle = NSScrollerStyleOverlay;

        _textView = [[SSTabbingTextView alloc] initWithFrame:NSMakeRect(0.0, 0.0, MAX(20.0, inner.size.width), MAX(20.0, inner.size.height))];
        _textView.drawsBackground = NO;
        _textView.richText = NO;
        _textView.automaticQuoteSubstitutionEnabled = NO;
        _textView.automaticDashSubstitutionEnabled = NO;
        _textView.automaticSpellingCorrectionEnabled = NO;
        _textView.font = [NSFont monospacedDigitSystemFontOfSize:12.5 weight:NSFontWeightRegular];
        _textView.verticallyResizable = YES;
        _textView.horizontallyResizable = NO;
        _textView.textContainerInset = NSMakeSize(2.0, 2.0);
        _textView.textContainer.widthTracksTextView = YES;
        __weak SSMultilineInputBoxView *weakSelf = self;
        _textView.onFocusChanged = ^{
            [weakSelf setNeedsDisplay:YES];
        };
        _textView.onEscape = ^{
            if (weakSelf.onEscape) weakSelf.onEscape();
        };
        _scrollView.documentView = _textView;
        [self addSubview:_scrollView];
    }
    return self;
}

- (BOOL)isFlipped {
    return YES;
}

- (BOOL)isFieldFocused {
    return self.window && self.window.firstResponder == _textView;
}

- (void)applyPalette:(SSPalette *)palette {
    self.palette = palette;
    if (!palette) return;
    _textView.textColor = palette.onSurface;
    _textView.insertionPointColor = palette.primary;
    [self setNeedsDisplay:YES];
}

- (void)mouseDown:(NSEvent *)event {
    (void)event;
    if (_textView.isEditable) {
        [self.window makeFirstResponder:_textView];
        [self setNeedsDisplay:YES];
    }
}

- (void)drawRect:(NSRect)dirtyRect {
    (void)dirtyRect;
    SSPalette *p = self.palette;
    if (!p) return;
    BOOL focused = [self isFieldFocused];
    NSRect fillRect = NSInsetRect(self.bounds, 0.5, 0.5);
    NSBezierPath *fillPath = [NSBezierPath bezierPathWithRoundedRect:fillRect xRadius:6.0 yRadius:6.0];
    [p.surfaceSunken setFill];
    [fillPath fill];
    if (focused) {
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

@interface SSFlippedView : NSView
@end

@implementation SSFlippedView
- (BOOL)isFlipped {
    return YES;
}
@end

@class SSBrowserWindowController;

@interface SSTabScrollView : NSScrollView
@end

@implementation SSTabScrollView
- (void)scrollWheel:(NSEvent *)event {
    NSView *doc = self.documentView;
    if (!doc) {
        return;
    }
    CGFloat maxOffset = MAX(0.0, doc.frame.size.height - self.contentView.bounds.size.height);
    if (maxOffset <= 0.5) {
        return;
    }
    CGFloat delta = event.scrollingDeltaY;
    if (!event.hasPreciseScrollingDeltas) {
        delta *= 18.0;
    }
    NSPoint cur = self.contentView.bounds.origin;
    CGFloat nextY = MIN(maxOffset, MAX(0.0, cur.y - delta));
    [self.contentView scrollToPoint:NSMakePoint(0.0, nextY)];
    [self reflectScrolledClipView:self.contentView];
}
@end

@interface SSSidebarRowView : NSView
@property (nonatomic, weak) SSBrowserWindowController *ownerController;
@property (nonatomic, copy) NSString *titleText;
@property (nonatomic, strong) SSPalette *palette;
@property (nonatomic) NSPoint pressPoint;
@property (nonatomic) BOOL canDrag;
- (void)handleClick:(NSEvent *)event;
- (void)drawFocusRingWithPalette:(SSPalette *)p;
@end

// --- Single Vertical Tab Row in the Left Sidebar ---
@interface SSTabRowView : SSSidebarRowView
@property (nonatomic, copy) NSString *tabId;
@property (nonatomic, copy) NSString *stackId;
@property (nonatomic) BOOL isActiveTab;
@property (nonatomic, strong) NSImage *favicon;
@property (nonatomic) BOOL isPinnedTab;
@property (nonatomic, copy) void (^onSelect)(NSString *tabId);
@property (nonatomic, copy) void (^onClose)(NSString *tabId);
@property (nonatomic) BOOL hovered;
@property (nonatomic) BOOL closeHovered;
- (NSRect)closeHitRect;
- (NSMenu *)buildContextMenu;
@end

// --- Collapsible Tab Stack Header Row (30px) in the Left Sidebar ---
@interface SSStackHeaderView : SSSidebarRowView
@property (nonatomic, copy) NSString *stackId;
@property (nonatomic) NSInteger tabCount;
@property (nonatomic) BOOL isCollapsed;
@property (nonatomic) BOOL containsActiveTab;
@property (nonatomic) BOOL hovered;
- (NSMenu *)buildContextMenu;
@end

// --- Colored Surface Band View (Toolbar 44px / Sidebar / Header / Footer / Card / Banner) ---
@interface SSSurfaceBandView : NSView
@property (nonatomic, strong) NSColor *fillColor;
@property (nonatomic, strong) NSColor *topBorderColor;
@property (nonatomic, strong) NSColor *bottomBorderColor;
@property (nonatomic, strong) NSColor *rightBorderColor;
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
        if (self.topBorderColor) {
            [self.topBorderColor setFill];
            NSRect line = NSMakeRect(0.0, 0.0, self.bounds.size.width, 1.0);
            NSRectFillUsingOperation(line, NSCompositingOperationSourceOver);
        }
        if (self.bottomBorderColor) {
            [self.bottomBorderColor setFill];
            NSRect line = NSMakeRect(0.0, self.bounds.size.height - 1.0, self.bounds.size.width, 1.0);
            NSRectFillUsingOperation(line, NSCompositingOperationSourceOver);
        }
        if (self.rightBorderColor) {
            [self.rightBorderColor setFill];
            NSRect line = NSMakeRect(MAX(0.0, self.bounds.size.width - 1.0), 0.0, 1.0, self.bounds.size.height);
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

static BOOL ssWindowHasActiveModalSheet(NSWindow *win);

// --- Overlay Backdrop View (`scrim` for sheets, click-outside dismissal for sheets/popovers) ---
@interface SSOverlayBackdropView : NSView
@property (nonatomic, strong) NSColor *scrimColor;
@property (nonatomic, weak) NSView *cardView;
@property (nonatomic, copy) void (^onBackdropClick)(void);
@end

@implementation SSOverlayBackdropView
- (instancetype)initWithFrame:(NSRect)frameRect {
    self = [super initWithFrame:frameRect];
    if (self) {
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
        NSMutableArray<NSPasteboardType> *types = [NSMutableArray arrayWithArray:@[
            NSPasteboardTypeFileURL,
            NSFilenamesPboardType
        ]];
#pragma clang diagnostic pop
        NSMutableSet<NSPasteboardType> *seen = [NSMutableSet setWithArray:types];
        for (NSPasteboardType type in [NSFilePromiseReceiver readableDraggedTypes]) {
            if (type.length > 0 && ![seen containsObject:type]) {
                [seen addObject:type];
                [types addObject:type];
            }
        }
        [self registerForDraggedTypes:types];
    }
    return self;
}
- (BOOL)isFlipped {
    return YES;
}
- (NSDragOperation)draggingEntered:(id<NSDraggingInfo>)sender {
    if (!ssWindowHasActiveModalSheet(self.window)) {
        NSPoint local = [self convertPoint:sender.draggingLocation fromView:nil];
        if (!self.cardView || !NSPointInRect(local, self.cardView.frame)) {
            if (self.onBackdropClick) {
                self.onBackdropClick();
            }
        }
    }
    return NSDragOperationNone;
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

// --- Transient Floating Status Pill inside WebView bottom-right (0 extra chrome height) ---
@interface SSToastBannerView : NSView
@property (nonatomic, copy) NSString *message;
@property (nonatomic, copy) NSString *tone;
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
    BOOL isDanger = [self.tone isEqualToString:@"danger"];
    BOOL isInfo = [self.tone isEqualToString:@"info"];
    BOOL isWarning = [self.tone isEqualToString:@"warning"];
    NSColor *bg = isInfo ? p.primarySubtle : isDanger ? p.dangerSubtle : (isWarning ? p.warningSubtle : p.successSubtle);
    NSColor *fg = isInfo ? p.primary : isDanger ? p.danger : (isWarning ? p.warning : p.success);
    NSRect box = NSInsetRect(self.bounds, 0.5, 0.5);
    NSBezierPath *path = [NSBezierPath bezierPathWithRoundedRect:box xRadius:8.0 yRadius:8.0];
    [bg setFill];
    [path fill];
    [fg setStroke];
    path.lineWidth = 1.0;
    [path stroke];

    NSRect iconRect = NSMakeRect(10.0, (self.bounds.size.height - 15.0) * 0.5, 15.0, 15.0);
    ssDrawVectorIcon(isInfo ? SSIconChevronDown : (isDanger || isWarning) ? SSIconAlert : SSIconCheck, iconRect, fg);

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

static NSTextField *ssMakeWrappingLabel(NSRect frame, NSString *text, CGFloat size, NSFontWeight weight, NSColor *color) {
    NSTextField *lbl = [[NSTextField alloc] initWithFrame:frame];
    lbl.stringValue = text ?: @"";
    lbl.editable = NO;
    lbl.selectable = NO;
    lbl.bezeled = NO;
    lbl.bordered = NO;
    lbl.drawsBackground = NO;
    lbl.font = [NSFont monospacedDigitSystemFontOfSize:size weight:weight];
    lbl.textColor = color;
    lbl.usesSingleLineMode = NO;
    lbl.lineBreakMode = NSLineBreakByWordWrapping;
    lbl.cell.wraps = YES;
    lbl.cell.scrollable = NO;
    return lbl;
}

static CGFloat ssMeasureBadgeWidth(NSString *text, CGFloat minWidth, CGFloat maxWidth) {
    if (text.length == 0) {
        return minWidth;
    }
    NSDictionary *attrs = @{
        NSFontAttributeName: [NSFont monospacedDigitSystemFontOfSize:11.0 weight:NSFontWeightMedium],
    };
    CGFloat w = ceil([text sizeWithAttributes:attrs].width) + 18.0;
    return MIN(maxWidth, MAX(minWidth, w));
}

static NSArray<NSString *> *ssWebViewObservedKeyPaths(void) {
    return @[@"URL", @"title", @"canGoBack", @"canGoForward", @"loading"];
}

static BOOL ssIsHttpOrHttpsUrlString(NSString *raw) {
    if (![raw isKindOfClass:[NSString class]] || raw.length == 0) {
        return NO;
    }
    NSURL *parsed = [NSURL URLWithString:raw];
    if (!parsed || !parsed.scheme || parsed.host.length == 0) {
        return NO;
    }
    NSString *scheme = parsed.scheme.lowercaseString;
    return [scheme isEqualToString:@"http"] || [scheme isEqualToString:@"https"];
}

static NSString *ssTakeRustString(char *ptr) {
    if (!ptr) return nil;
    NSString *value = [NSString stringWithUTF8String:ptr];
    ss_rust_free_string(ptr);
    return value;
}

static NSString *ssContextMenuURL(id raw) {
    NSString *url = [raw isKindOfClass:[NSString class]] ? raw : nil;
    return ssIsHttpOrHttpsUrlString(url) && ss_rust_is_navigable_url_allowed(url.UTF8String)
        ? url : nil;
}

static NSString *ssContextMenuDownloadURL(id raw) {
    NSString *url = [raw isKindOfClass:[NSString class]] ? raw : nil;
    return url.length > 0 && ss_rust_is_download_url_allowed(url.UTF8String) ? url : nil;
}

static void ssNormalizeMenuSeparators(NSMenu *menu) {
    BOOL previousSeparator = YES;
    for (NSMenuItem *item in [menu.itemArray copy]) {
        if (previousSeparator && item.isSeparatorItem) {
            [menu removeItem:item];
        }
        previousSeparator = item.isSeparatorItem;
    }
    if (menu.itemArray.lastObject.isSeparatorItem) {
        [menu removeItemAtIndex:menu.numberOfItems - 1];
    }
}

// --- Per-Tab Live WKWebView Wrapper & Custom WKWebView Subclass ---
@class SSTabWebViewEntry;

@interface SSWebView : WKWebView
@property (nonatomic, weak) SSTabWebViewEntry *ssEntry;
@property (nonatomic) uint8_t lastLeftClickModifierBits;
@property (nonatomic) CFAbsoluteTime lastLeftClickTimestamp;
@property (nonatomic, copy) NSString *lastContextMenuLinkURL;
@property (nonatomic, copy) NSString *lastContextMenuLinkText;
@property (nonatomic, copy) NSString *lastContextMenuSelection;
@property (nonatomic) BOOL lastContextMenuWasLink;
@property (nonatomic, copy) NSString *lastContextMenuImageURL;
@property (nonatomic) BOOL lastContextMenuHasImage;
@property (nonatomic, copy) NSString *lastContextMenuMediaURL;
@property (nonatomic) BOOL lastContextMenuHasMedia;
@property (nonatomic) BOOL lastContextMenuIsPasswordField;
@property (nonatomic, strong) WKFrameInfo *lastContextMenuFrame;
@property (nonatomic, strong) WKFrameInfo *pendingContextMenuDownloadFrame;
@property (nonatomic) CFAbsoluteTime lastContextMenuTimestamp;
- (void)recordContextMenuMessage:(id)message;
- (void)recordContextMenuMessage:(id)message frame:(WKFrameInfo *)frame;
- (void)clearContextMenuCapture;
- (void)menuOpenCapturedLinkInNewTab:(NSMenuItem *)sender;
- (void)menuOpenCapturedLinkInTabStack:(NSMenuItem *)sender;
- (void)menuShareCapturedLink:(NSMenuItem *)sender;
- (void)menuOpenCapturedImageInTabStack:(NSMenuItem *)sender;
- (void)menuOpenCapturedImageInNewTab:(NSMenuItem *)sender;
- (void)menuCopyCapturedImageURL:(NSMenuItem *)sender;
- (void)menuDownloadCapturedURL:(NSMenuItem *)sender;
- (void)menuVaultGenerateAndFill:(NSMenuItem *)sender;
- (void)menuVaultOpenGeneratorFromContext:(NSMenuItem *)sender;
- (void)menuVaultCreateLoginFromContext:(NSMenuItem *)sender;
- (void)menuVaultEditMatchingLogin:(NSMenuItem *)sender;
- (void)clearLastLeftClick;
- (void)customizeContextMenu:(NSMenu *)menu;
@end

@interface SSDownloadRecord : NSObject
@property (nonatomic) uint64_t windowId;
@property (nonatomic, copy) NSString *destinationPath;
@property (nonatomic, copy) NSString *filename;
@property (nonatomic, strong) WKWebView *retainedWebView;
@end

@interface SSDownloadManager : NSObject <WKDownloadDelegate>
@property (nonatomic, strong) NSMapTable<WKDownload *, SSDownloadRecord *> *active;
@property (nonatomic) uint64_t completed;
@property (nonatomic) uint64_t failed;
@property (nonatomic, copy) NSString *lastPath;
+ (instancetype)sharedManager;
- (void)track:(WKDownload *)download windowId:(uint64_t)windowId retainView:(WKWebView *)view;
@end

@interface SSWebDelegate : NSObject <WKNavigationDelegate, WKUIDelegate>
@property (nonatomic, weak) SSBrowserWindowController *ownerWindow;
@property (nonatomic) BOOL hasCommittedDocument;
@property (nonatomic) BOOL retainedForDownload;
- (BOOL)isChildContext;
- (void)closeEmptyChild;
@end

@interface SSTabWebViewEntry : SSWebDelegate <WKScriptMessageHandler>
@property (nonatomic) BOOL isAdoptedChildTab;
@property (nonatomic, copy) NSString *tabId;
@property (nonatomic, strong) SSWebView *webView;
@property (nonatomic, copy) NSString *committedURL;
@property (nonatomic) NSUInteger iconGeneration;
@property (nonatomic) BOOL hasPageIcon;
@property (nonatomic) BOOL isProvisionalNavigation;
@property (nonatomic) BOOL ownsUserContentController;
@property (nonatomic) BOOL isObservingKVO;
@property (nonatomic) BOOL kvoSyncScheduled;
@property (nonatomic) BOOL hasPendingRestoreScroll;
@property (nonatomic) double restoreScrollX;
@property (nonatomic) double restoreScrollY;
- (void)attachKVOToWebView:(WKWebView *)wv;
- (void)detachKVOFromWebView:(WKWebView *)wv;
@end

@interface SSScriptMessageProxy : NSObject <WKScriptMessageHandler>
@property (nonatomic, weak) SSBrowserWindowController *ownerWindow;
@end

@class SSPopupCandidateRowView;

@interface SSPopupWindowController : SSWebDelegate <NSWindowDelegate>
@property (nonatomic) uint64_t popupId;
@property (nonatomic, strong) NSWindow *window;
@property (nonatomic, strong) SSWebView *webView;
@property (nonatomic, strong) SSSurfaceBandView *originBar;
@property (nonatomic, strong) NSTextField *originLabel;
@property (nonatomic, strong) SSButton *vaultButton;
@property (nonatomic, strong) SSToastBannerView *errorBanner;
@property (nonatomic, strong) SSOverlayBackdropView *popoverBackdrop;
@property (nonatomic, strong) SSSurfaceBandView *popoverCard;
@property (nonatomic, strong) NSScrollView *popoverScrollView;
@property (nonatomic, strong) NSMutableArray<SSPopupCandidateRowView *> *popoverRows;
@property (nonatomic, strong) SSButton *popoverManageButton;
@property (nonatomic, strong) SSButton *popoverCloseButton;
@property (nonatomic) NSInteger selectedCandidateIndex;
@property (nonatomic) BOOL isProvisionalNavigation;
@property (nonatomic, strong) WKNavigation *provisionalNavigation;
@property (nonatomic, copy) NSString *committedURL;
@property (nonatomic, copy) NSString *openerTabId;
@property (nonatomic) BOOL releasedOpener;
@property (nonatomic) uint64_t originChangeCount;
- (void)presentView:(SSWebView *)view features:(WKWindowFeatures *)features;
- (void)applyPalette:(SSPalette *)palette;
- (void)syncVaultUi;
- (void)triggerVaultButton;
- (void)toggleCandidatePopoverWithJson:(NSString *)jsonStr;
- (void)dismissCandidatePopover;
- (void)showPopupNoticeTone:(NSString *)tone message:(NSString *)message;
- (BOOL)handlePopoverKeyDown:(NSEvent *)event;
@end

// --- Custom Window routing Cmd-shortcuts cleanly to Rust ---
@interface SSBrowserWindow : NSWindow
@property (nonatomic, weak) NSResponder *pendingFirstResponder;
@property (nonatomic) uint64_t starstreamWindowId;
@property (nonatomic) BOOL hasActiveModalSheet;
@property (nonatomic) BOOL settingsOpen;
@property (nonatomic) BOOL bypassFrameConstraint;
@end

static uint8_t ssModifierBitsFromNSEventFlags(NSEventModifierFlags flags) {
    uint8_t bits = 0;
    if (flags & NSEventModifierFlagCommand) bits |= 0x01;
    if (flags & NSEventModifierFlagShift) bits |= 0x02;
    if (flags & NSEventModifierFlagOption) bits |= 0x04;
    if (flags & NSEventModifierFlagControl) bits |= 0x08;
    return bits;
}

static BOOL ssCancelSidebarDrag(uint64_t windowId);

@implementation SSBrowserWindow
- (NSRect)constrainFrameRect:(NSRect)frameRect toScreen:(NSScreen *)screen {
    if (self.bypassFrameConstraint) {
        return frameRect;
    }
    return [super constrainFrameRect:frameRect toScreen:screen];
}

// The field editor can end editing before AppKit publishes the new responder.
- (BOOL)makeFirstResponder:(NSResponder *)responder {
    NSResponder *previous = self.pendingFirstResponder;
    self.pendingFirstResponder = responder;
    BOOL accepted = [super makeFirstResponder:responder];
    self.pendingFirstResponder = previous;
    return accepted;
}

// Plain Escape can otherwise be consumed by a focused page or field editor.
- (void)sendEvent:(NSEvent *)event {
    if (event.type == NSEventTypeKeyDown && event.keyCode == 53 && ssCancelSidebarDrag(self.starstreamWindowId)) return;
    [super sendEvent:event];
}

- (void)keyDown:(NSEvent *)event {
    if (event.keyCode == 53 && ssCancelSidebarDrag(self.starstreamWindowId)) return;
    [super keyDown:event];
}

- (BOOL)performKeyEquivalent:(NSEvent *)event {
    if (event.keyCode == 53 && ssCancelSidebarDrag(self.starstreamWindowId)) return YES;
    NSEventModifierFlags flags = event.modifierFlags & NSEventModifierFlagDeviceIndependentFlagsMask;
    BOOL cmd = (flags & NSEventModifierFlagCommand) != 0;
    BOOL shift = (flags & NSEventModifierFlagShift) != 0;
    BOOL alt = (flags & NSEventModifierFlagOption) != 0;
    BOOL ctrl = (flags & NSEventModifierFlagControl) != 0;

    if (!cmd && !shift && !alt && !ctrl && event.keyCode == 53) {
        if (self.hasActiveModalSheet || self.settingsOpen) {
            ss_rust_on_overlay_dismiss(self.starstreamWindowId);
            return YES;
        }
        ss_rust_on_overlay_dismiss(self.starstreamWindowId);
    }

    if (cmd && !ctrl) {
        NSString *chars = event.charactersIgnoringModifiers ?: @"";
        NSString *lower = chars.lowercaseString;
        // Let standard text editing and app lifecycle commands pass straight through.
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
            uint8_t mask = ssModifierBitsFromNSEventFlags(flags);
            const char *utf8 = chars.UTF8String;
            if (utf8) {
                BOOL isBrowserShortcut =
                    (!shift && !alt && (
                        [lower isEqualToString:@"n"] || [lower isEqualToString:@"t"] || [lower isEqualToString:@"w"] ||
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
                    if (self.hasActiveModalSheet && !(alt && !shift && [lower isEqualToString:@"l"])) {
                        // The controller handles immediate locking in the management sheet.
                        return YES;
                    }
                    ss_rust_on_shortcut_key(self.starstreamWindowId, utf8, mask);
                    return YES;
                }
            }
        }
    }
    return [super performKeyEquivalent:event];
}
@end

static BOOL ssWindowHasActiveModalSheet(NSWindow *win) {
    return [win isKindOfClass:SSBrowserWindow.class] &&
           ((SSBrowserWindow *)win).hasActiveModalSheet;
}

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

@interface SSSettingsPaneView : SSFlippedView
@property(nonatomic,strong) SSButton *browserButton;
@property(nonatomic,strong) NSTextField *browserStatus;
@property(nonatomic,strong) NSTextField *browserError;
@property(nonatomic,strong) NSButton *persistSession;
@property(nonatomic,strong) NSView *bitwardenCard;
@property(nonatomic,strong) SSInputBoxView *mcpFoldersBox;
@property(nonatomic,strong) SSButton *saveMcpFoldersButton;
@property(nonatomic,strong) NSView *workspaceCard;
@property(nonatomic,strong) NSButton *workspaceMcpAllowed;
@property(nonatomic,strong) SSButton *closeButton;
@property(nonatomic,strong) SSButton *updateButton;
@property(nonatomic,strong) NSView *cleanCard;
@property(nonatomic,strong) NSView *shareCard;
@property(nonatomic,strong) SSInputBoxView *shareBox;
@property(nonatomic,strong) SSButton *saveShareButton, *clearShareButton;
@property(nonatomic,strong) NSTextField *shareStatus;
@property(nonatomic,strong) SSInputBoxView *syncBox, *previewBox;
@property(nonatomic,strong) NSArray<SSInputBoxView *> *ruleFields;
@property(nonatomic,strong) NSArray<SSButton *> *modeButtons;
@property(nonatomic,strong) SSButton *cancelRule, *saveRule, *saveSync, *pullSync;
@property(nonatomic,strong) NSTextField *ruleHeading, *ruleError, *previewResult, *syncError;
@property(nonatomic,copy) NSString *editingRule;
@property(nonatomic,strong) NSMutableArray<NSArray *> *ruleControls;
@property(nonatomic,strong) SSButton *saveButton;
@property(nonatomic,strong) SSInputBoxView *nameBox;
@property(nonatomic,strong) SSInputBoxView *folderBox;
@property(nonatomic,strong) NSArray<SSButton *> *themes;
@property(nonatomic,strong) NSArray<SSButton *> *engines;
@property(nonatomic,strong) SSInputBoxView *searchBox;
@property(nonatomic,strong) SSButton *saveSearchButton;
@property(nonatomic,strong) NSTextField *searchError;
@property(nonatomic,strong) NSArray *projection;
@property(nonatomic,strong) SSPalette *palette;
@end

@implementation SSSettingsPaneView
- (void)toggleSession:(NSButton *)sender {
    ss_rust_set_persist_vault_session(sender.state == NSControlStateValueOn);
}

- (SSButton *)button:(NSString *)title in:(NSView *)parent frame:(NSRect)frame
                tier:(SSButtonTier)tier action:(void (^)(void))action {
    SSButton *button = [[SSButton alloc] initWithFrame:frame];
    button.palette = self.palette;
    button.title = title;
    button.tier = tier;
    button.onClick = action;
    button.accessibilityLabel = title;
    [parent addSubview:button];
    return button;
}

- (NSView *)card:(NSString *)title frame:(NSRect)frame {
    SSFlippedView *card = [[SSFlippedView alloc] initWithFrame:frame];
    card.wantsLayer = YES;
    card.layer.backgroundColor = self.palette.surfaceRaised.CGColor;
    card.layer.borderColor = self.palette.borderSubtle.CGColor;
    card.layer.borderWidth = 1;
    card.layer.cornerRadius = 12;
    [card addSubview:ssMakeLabel(NSMakeRect(20,16,frame.size.width-40,22), title,16,NSFontWeightSemibold,self.palette.onSurface)];
    [self addSubview:card];
    return card;
}

- (SSInputBoxView *)field:(NSString *)label value:(NSString *)value in:(NSView *)card y:(CGFloat)y {
    CGFloat width = card.bounds.size.width - 40;
    [card addSubview:ssMakeLabel(NSMakeRect(20,y,width,18),label,13,NSFontWeightMedium,self.palette.muted)];
    SSInputBoxView *box = [[SSInputBoxView alloc] initWithFrame:NSMakeRect(20,y+22,width,32) secure:NO];
    box.textField.accessibilityLabel = label;
    box.textField.stringValue = value;
    [box applyPalette:self.palette];
    [card addSubview:box];
    return box;
}

- (NSArray<SSButton *> *)choices:(NSArray<NSString *> *)titles in:(NSView *)card
                           keys:(NSArray<NSString *> *)keys selected:(NSString *)selected
                         action:(void (^)(uint32_t))action {
    NSMutableArray<SSButton *> *buttons = [NSMutableArray array];
    CGFloat segment = floor((card.bounds.size.width-40-16)/3);
    for (uint32_t i=0; i<3; i++) {
        SSButton *button = [self button:titles[i] in:card
            frame:NSMakeRect(20+i*(segment+8),50,segment,34) tier:SSButtonTierSecondary
            action:^{ action(i); }];
        button.selectedChoice = [selected isEqual:keys[i]];
        [buttons addObject:button];
    }
    return buttons;
}

static NSString *ssCleanAction(const char *action, NSString *value) {
    char *result = ss_rust_clean_action(action,value.UTF8String ?: "");
    if (!result) return nil;
    NSString *text = [NSString stringWithUTF8String:result];
    ss_rust_free_string(result);
    return text;
}

static NSString *ssSetShareEndpoint(NSString *value) {
    char *result = ss_rust_set_share_endpoint(value.UTF8String ?: "");
    if (!result) return nil;
    NSString *text = [NSString stringWithUTF8String:result];
    ss_rust_free_string(result);
    return text;
}

- (void)selectMode:(NSUInteger)index {
    for (SSButton *button in self.modeButtons) {
        button.selectedChoice = button == self.modeButtons[index];
        [button setNeedsDisplay:YES];
    }
}

- (void)editRule:(NSDictionary *)rule {
    self.editingRule = rule[@"id"];
    self.ruleHeading.stringValue = rule ? [@"編集中  " stringByAppendingString:rule[@"name"]] : @"新しいルールを追加";
    self.cancelRule.hidden = !rule;
    self.ruleError.stringValue = @"";
    NSArray *values = rule ? @[rule[@"name"],rule[@"host_pattern"],rule[@"path_prefix"],
                              [rule[@"params"] componentsJoinedByString:@", "]] : @[@"",@"",@"",@""];
    for (NSUInteger i=0; i<values.count; i++) self.ruleFields[i].textField.stringValue = values[i];
    [self selectMode:[rule[@"mode"] isEqual:@"denylist"] ? 1 : 0];
}

- (void)changeRule:(const char *)action value:(NSString *)value {
    NSString *error = ssCleanAction(action,value);
    self.ruleError.stringValue = error ?: @"";
    if (error) [self.ruleError scrollRectToVisible:self.ruleError.bounds];
}

- (void)submitRule {
    NSString *keys = self.ruleFields[3].textField.stringValue;
    NSDictionary *rule = @{
        @"id":self.editingRule ?: NSUUID.UUID.UUIDString,
        @"enabled":@YES, @"name":self.ruleFields[0].textField.stringValue,
        @"host_pattern":self.ruleFields[1].textField.stringValue,
        @"path_prefix":self.ruleFields[2].textField.stringValue,
        @"mode":self.modeButtons[0].selectedChoice ? @"allowlist" : @"denylist",
        @"params":keys.length ? [keys componentsSeparatedByString:@","] : @[]
    };
    NSData *json = [NSJSONSerialization dataWithJSONObject:rule options:0 error:NULL];
    [self changeRule:self.editingRule ? "edit" : "add" value:[[NSString alloc] initWithData:json encoding:NSUTF8StringEncoding]];
    if (!self.ruleError.stringValue.length) [self editRule:nil];
}

- (void)toggleRule:(NSButton *)sender {
    [self changeRule:"toggle" value:sender.identifier];
    if (self.ruleError.stringValue.length) sender.state = !sender.state;
}

- (CGFloat)cleanSettings:(NSDictionary *)settings frame:(NSRect)frame {
    __weak SSSettingsPaneView *weak = self;
    SSPalette *p = self.palette;
    NSArray *rules = settings[@"clean_rules"];
    CGFloat inner = frame.size.width-40;
    NSView *card = [self card:@"Starstream Sync と URL クエリ駆除" frame:frame];
    card.autoresizesSubviews = NO;
    self.cleanCard = card;
    NSString *base = settings[@"sync_url"];
    if ([self.syncBox.identifier isEqual:base]) base = self.syncBox.textField.stringValue;
    self.syncBox = [self field:@"同期サーバー URL（任意）" value:base in:card y:50];
    self.syncBox.identifier = settings[@"sync_url"];
    self.syncBox.placeholderText = @"https://sync.example.com";
    self.saveSync = [self button:@"保存して同期" in:card frame:NSMakeRect(20,116,140,34)
        tier:SSButtonTierSecondary action:^{
            NSString *error = ssCleanAction("connect",weak.syncBox.textField.stringValue);
            if (error) {
                weak.syncError.stringValue = error;
                weak.syncError.textColor = weak.palette.danger;
            }
        }];
    self.pullSync = [self button:@"今すぐ同期" in:card frame:NSMakeRect(172,116,136,34)
        tier:SSButtonTierSecondary action:^{
            NSString *error = ssCleanAction("pull",@"");
            if (error) {
                weak.syncError.stringValue = error;
                weak.syncError.textColor = weak.palette.danger;
            }
        }];
    self.pullSync.enabled = [settings[@"sync_url"] length] > 0;
    self.syncError = ssMakeLabel(NSMakeRect(20,158,inner,22),settings[@"sync_status"],14,NSFontWeightMedium,
                                [settings[@"sync_failed"] boolValue] ? p.danger : p.muted);
    [card addSubview:self.syncError];
    [card addSubview:ssMakeLabel(NSMakeRect(20,198,inner,22),@"登録済みルール",15,NSFontWeightSemibold,p.onSurface)];
    CGFloat y = 228;
    self.ruleControls = [NSMutableArray array];
    if (!rules.count) {
        [card addSubview:ssMakeLabel(NSMakeRect(20,y,inner,22),@"登録済みのルールはありません。",14,NSFontWeightRegular,p.muted)];
        y += 32;
    }
    NSArray *modes = @[@"指定キーのみ残す",@"指定キーを消す"];
    for (NSDictionary *rule in rules) {
        NSButton *toggle = [NSButton checkboxWithTitle:rule[@"name"] target:self action:@selector(toggleRule:)];
        toggle.identifier = rule[@"id"];
        toggle.appearance = [NSAppearance appearanceNamed:p.isDark ? NSAppearanceNameDarkAqua : NSAppearanceNameAqua];
        toggle.frame = NSMakeRect(20,y,inner-156,24);
        toggle.state = [rule[@"enabled"] boolValue] ? NSControlStateValueOn : NSControlStateValueOff;
        toggle.toolTip = rule[@"name"];
        [card addSubview:toggle];
        NSString *target = [rule[@"host_pattern"] stringByAppendingString:rule[@"path_prefix"]];
        NSString *mode = modes[[rule[@"mode"] isEqual:@"allowlist"] ? 0 : 1];
        NSString *params = [rule[@"params"] componentsJoinedByString:@", "];
        NSString *detail = [NSString stringWithFormat:@"%@  ·  %@",mode,params.length ? params : @"なし"];
        NSTextField *host = ssMakeLabel(NSMakeRect(40,y+24,inner-172,18),target,13,NSFontWeightRegular,p.muted);
        host.toolTip = target;
        [card addSubview:host];
        NSTextField *keys = ssMakeLabel(NSMakeRect(40,y+44,inner-20,18),detail,13,NSFontWeightRegular,p.muted);
        keys.toolTip = detail;
        [card addSubview:keys];
        SSButton *edit = [self button:@"編集" in:card frame:NSMakeRect(inner-120,y+4,64,32)
            tier:SSButtonTierQuiet action:^{
                [weak editRule:rule];
                [weak.cleanCard scrollRectToVisible:NSMakeRect(0,NSMinY(weak.ruleHeading.frame)-8,inner,472)];
            }];
        SSButton *remove = [self button:@"削除" in:card frame:NSMakeRect(inner-48,y+4,68,32)
            tier:SSButtonTierDestructive action:^{ [weak changeRule:"delete" value:rule[@"id"]]; }];
        [self.ruleControls addObject:@[toggle,edit,remove]];
        y += 76;
    }
    y += 12;
    self.ruleHeading = ssMakeLabel(NSMakeRect(20,y,inner,22),@"新しいルールを追加",15,NSFontWeightSemibold,p.onSurface);
    [card addSubview:self.ruleHeading];
    y += 32;
    NSArray *labels = @[@"ルール名",@"対象ホスト",@"パス条件（任意）",@"パラメータ（カンマ区切り）"];
    NSArray *examples = @[@"",@"youtube.com  /  *",@"/watch  /  /*/status/*",@"v, t, list"];
    NSMutableArray *fields = [NSMutableArray array];
    BOOL deny = self.modeButtons.lastObject.selectedChoice;
    for (NSUInteger i=0; i<labels.count; i++) {
        if (i==3) {
            [card addSubview:ssMakeLabel(NSMakeRect(20,y,inner,18),@"方式",13,NSFontWeightMedium,p.muted)];
            NSMutableArray *buttons = [NSMutableArray array];
            for (NSUInteger j=0; j<2; j++) {
                [buttons addObject:[self button:modes[j] in:card frame:NSMakeRect(20+j*180,y+22,172,32)
                    tier:SSButtonTierSecondary action:^{ [weak selectMode:j]; }]];
            }
            self.modeButtons = buttons;
            [self selectMode:deny ? 1 : 0];
            y += 66;
        }
        SSInputBoxView *field = [self field:labels[i] value:self.ruleFields[i].textField.stringValue ?: @"" in:card y:y];
        field.placeholderText = examples[i];
        [fields addObject:field];
        y += 66;
    }
    self.ruleFields = fields;
    self.ruleError = ssMakeLabel(NSMakeRect(20,y,inner,20),self.ruleError.stringValue,14,NSFontWeightMedium,p.danger);
    [card addSubview:self.ruleError];
    y += 28;
    self.saveRule = [self button:@"ルールを保存" in:card frame:NSMakeRect(20,y,136,34)
        tier:SSButtonTierSecondary action:^{ [weak submitRule]; }];
    self.cancelRule = [self button:@"編集キャンセル" in:card frame:NSMakeRect(164,y,136,34)
        tier:SSButtonTierQuiet action:^{ [weak editRule:nil]; }];
    self.cancelRule.hidden = YES;
    if (self.editingRule) {
        NSDictionary *current = nil;
        for (NSDictionary *r in rules) if ([r[@"id"] isEqual:self.editingRule]) current = r;
        if (current) {
            self.ruleHeading.stringValue = [@"編集中  " stringByAppendingString:current[@"name"]];
            self.cancelRule.hidden = NO;
        } else [self editRule:nil];
    }
    [self button:@"初期プリセットに戻す" in:card frame:NSMakeRect(inner-180,y,200,34)
        tier:SSButtonTierSecondary action:^{
            [weak changeRule:"reset" value:@""];
            if (!weak.ruleError.stringValue.length) [weak editRule:nil];
        }];
    y += 58;
    self.previewBox = [self field:@"テスト用 URL" value:self.previewBox.textField.stringValue ?: @"" in:card y:y];
    self.previewResult = ssMakeLabel(NSMakeRect(20,y+64,inner,22),@"",14,NSFontWeightRegular,p.onSurface);
    self.previewResult.selectable = YES;
    self.previewResult.accessibilityLabel = @"コピー結果";
    [card addSubview:self.previewResult];
    self.previewBox.onInput = ^(NSString *input){
        NSString *result = ssCleanAction("preview",input);
        weak.previewResult.stringValue = result ?: @"";
        weak.previewResult.toolTip = result;
    };
    self.previewBox.onInput(self.previewBox.textField.stringValue);
    frame.size.height = y+106;
    card.frame = frame;
    return NSMaxY(frame)+24;
}

- (CGFloat)shareSettings:(NSDictionary *)settings frame:(NSRect)frame {
    __weak SSSettingsPaneView *weak = self;
    SSPalette *p = self.palette;
    CGFloat inner = frame.size.width - 40;
    NSView *card = [self card:@"URL 共有" frame:frame];
    card.autoresizesSubviews = NO;
    self.shareCard = card;
    NSString *saved = [settings[@"share_endpoint"] isKindOfClass:NSString.class]
        ? settings[@"share_endpoint"] : @"";
    NSString *fieldValue = saved;
    if ([self.shareBox.identifier isEqual:saved]) {
        fieldValue = self.shareBox.textField.stringValue;
    }
    self.shareBox = [self field:@"送信先エンドポイント URL（パス込み・任意）" value:fieldValue in:card y:50];
    self.shareBox.identifier = saved;
    self.shareBox.placeholderText = @"https://example.com/api/inbox";
    void (^submitShare)(NSString *) = ^(NSString *rawValue) {
        NSString *error = ssSetShareEndpoint(rawValue ?: @"");
        if (error) {
            weak.shareStatus.stringValue = error;
            weak.shareStatus.textColor = weak.palette.danger;
        } else if (weak.shareStatus) {
            BOOL configured = [[rawValue stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet] length] > 0;
            weak.shareStatus.stringValue = configured
                ? @"設定済み（ツールバーとリンク右クリックに共有を表示）"
                : @"未設定（共有ボタンとリンク右クリック項目は非表示）";
            weak.shareStatus.textColor = weak.palette.muted;
        }
    };
    self.shareBox.onSubmit = submitShare;
    self.saveShareButton = [self button:@"共有先を保存" in:card frame:NSMakeRect(20, 116, 148, 34)
        tier:SSButtonTierSecondary action:^{
            submitShare(weak.shareBox.textField.stringValue);
        }];
    self.clearShareButton = [self button:@"共有先を解除" in:card frame:NSMakeRect(180, 116, 148, 34)
        tier:SSButtonTierSecondary action:^{
            submitShare(@"");
        }];
    self.clearShareButton.enabled = saved.length > 0;
    NSString *statusText = saved.length > 0
        ? @"設定済み（ツールバーとリンク右クリックに共有を表示）"
        : @"未設定（共有ボタンとリンク右クリック項目は非表示）";
    self.shareStatus = ssMakeWrappingLabel(NSMakeRect(20, 158, inner, 22), statusText, 13, NSFontWeightMedium, p.muted);
    CGFloat statusH = MAX(22.0, ceil([self.shareStatus.cell cellSizeForBounds:NSMakeRect(0, 0, inner, CGFLOAT_MAX)].height) + 4.0);
    self.shareStatus.frame = NSMakeRect(20, 158, inner, statusH);
    [card addSubview:self.shareStatus];
    frame.size.height = NSMaxY(self.shareStatus.frame) + 18.0;
    card.frame = frame;
    return NSMaxY(frame) + 24.0;
}

- (void)render:(NSDictionary *)vm width:(CGFloat)width palette:(SSPalette *)p {
    NSDictionary *settings = vm[@"settings"], *vault = vm[@"vault"];
    NSArray *projection = @[settings,vm[@"theme_mode"],vm[@"workspace_name"],vault, @(width),@(p.isDark)];
    if ([self.projection isEqual:projection]) return;
    NSString *name = vm[@"workspace_name"], *folder = settings[@"preferred_folder"];
    if (self.projection && [self.projection[2] isEqual:name] &&
        [self.projection[0][@"preferred_folder"] isEqual:folder]) {
        name = self.nameBox.textField.stringValue;
        folder = self.folderBox.textField.stringValue;
    }
    id saved = settings[@"custom_search_template"];
    NSString *search = [saved isKindOfClass:NSString.class] ? saved : @"";
    if (self.searchBox && [self.projection[0][@"custom_search_template"] isEqual:saved]) {
        search = self.searchBox.textField.stringValue;
    }
    id savedMcpFolders = settings[@"mcp_allowed_vault_folders_text"];
    NSString *mcpFoldersText = [savedMcpFolders isKindOfClass:NSString.class] ? savedMcpFolders : @"";
    if (self.mcpFoldersBox && [self.projection[0][@"mcp_allowed_vault_folders_text"] isEqual:savedMcpFolders]) {
        mcpFoldersText = self.mcpFoldersBox.textField.stringValue;
    }
    BOOL workspaceMcpAllowed = [settings[@"workspace_mcp_allowed"] boolValue];
    if (self.workspaceMcpAllowed && [self.projection[0][@"workspace_mcp_allowed"] boolValue] == workspaceMcpAllowed &&
        [self.projection[2] isEqual:vm[@"workspace_name"]]) {
        workspaceMcpAllowed = self.workspaceMcpAllowed.state == NSControlStateValueOn;
    }
    self.projection = projection;
    self.palette = p;
    self.subviews = @[];
    uint64_t wid = [vm[@"window_id"] unsignedLongLongValue];
    CGFloat w = MIN(720,width-48), x = floor((width-w)/2), inner = w-40;
    [self addSubview:ssMakeLabel(NSMakeRect(x,21,w-44,28),@"設定",20,NSFontWeightSemibold,p.onSurface)];
    self.closeButton = [self button:@"" in:self frame:NSMakeRect(x+w-32,18,32,32) tier:SSButtonTierQuiet
                            action:^{ ss_rust_on_toolbar_action(wid,10); }];
    self.closeButton.leadingIcon = SSIconClose;
    self.closeButton.toolTip = @"設定を閉じる";
    self.closeButton.accessibilityLabel = self.closeButton.toolTip;

    BOOL available = [vm[@"hamburger_update_highlight"] boolValue];
    NSDictionary *release = [settings[@"release"] isKindOfClass:NSDictionary.class] ? settings[@"release"] : nil;
    NSString *notes = release[@"notes"][@"text"], *error = settings[@"error"];
    CGFloat y = 68, h = 160 + (notes.length ? 144 : 0) + (error.length ? 42 : 0);
    NSView *card = [self card:@"アップデート & リリースノート" frame:NSMakeRect(x,y,w,h)];
    NSString *version = [@"現在のバージョン " stringByAppendingString:settings[@"version"]];
    [card addSubview:ssMakeLabel(NSMakeRect(20,44,inner,19),version,13,NSFontWeightRegular,p.muted)];
    [card addSubview:ssMakeLabel(NSMakeRect(20,68,inner,22),settings[@"status"],15,NSFontWeightMedium,p.onSurface)];
    if (notes.length) {
        NSScrollView *scroll = [[NSScrollView alloc] initWithFrame:NSMakeRect(20,100,inner,130)];
        scroll.drawsBackground = NO;
        scroll.hasVerticalScroller = YES;
        scroll.autohidesScrollers = YES;
        NSTextField *body = ssMakeWrappingLabel(NSMakeRect(0,0,inner-20,130),notes,14,NSFontWeightRegular,p.onSurface);
        body.selectable = YES;
        CGFloat height = [body.cell cellSizeForBounds:NSMakeRect(0,0,inner-20,CGFLOAT_MAX)].height;
        body.frame = NSMakeRect(0,0,inner-20,ceil(height)+4);
        SSFlippedView *doc = [[SSFlippedView alloc] initWithFrame:body.frame];
        [doc addSubview:body];
        scroll.documentView = doc;
        [card addSubview:scroll];
    }
    if (error.length) [card addSubview:ssMakeWrappingLabel(NSMakeRect(20,h-100,inner,40),error,14,NSFontWeightMedium,p.danger)];
    self.updateButton = [self button:available ? @"今すぐ更新して再起動" : @"アップデートを確認"
        in:card frame:NSMakeRect(20,h-54,220,34)
        tier:[settings[@"update_primary"] boolValue] ? SSButtonTierPrimary : SSButtonTierSecondary
        action:^{ ss_rust_on_toolbar_action(wid,available ? 12 : 11); }];
    self.updateButton.enabled = ![settings[@"busy"] boolValue];

    y += h+24;
    card = [self card:@"外観テーマ" frame:NSMakeRect(x,y,w,104)];
    self.themes = [self choices:@[@"Sumi（暗色）",@"Yuki（明色）",@"自動（OS 追従）"] in:card
        keys:@[@"sumi",@"yuki",@"auto"] selected:vm[@"theme_mode"]
        action:^(uint32_t i){ ss_rust_on_menu_theme(i); }];

    y += 128;
    __weak SSSettingsPaneView *weakPane = self;
    NSString *engine = settings[@"search_engine_preset"];
    BOOL custom = [engine isEqual:@"custom"];
    NSString *message = settings[@"search_error"];
    BOOL revealSearch = custom && self.searchBox == nil && self.engines != nil;
    BOOL revealError = message.length && !self.searchError;
    self.searchBox = nil;
    self.saveSearchButton = nil;
    self.searchError = nil;
    h = custom ? 224 : 104;
    if (custom && message.length) {
        self.searchError = ssMakeWrappingLabel(NSMakeRect(20,162,inner,20),message,14,NSFontWeightMedium,p.danger);
        CGFloat lines = ceil([self.searchError.cell cellSizeForBounds:NSMakeRect(0,0,inner,CGFLOAT_MAX)].height)+4;
        self.searchError.frame = NSMakeRect(20,162,inner,lines);
        h += lines+8;
    }
    card = [self card:@"検索エンジン" frame:NSMakeRect(x,y,w,h)];
    self.engines = [self choices:@[@"Google",@"DuckDuckGo",@"カスタム"] in:card
        keys:@[@"google",@"duck_duck_go",@"custom"] selected:engine
        action:^(uint32_t i){ ss_rust_settings_set_search_engine(wid,i); }];
    if (custom) {
        self.searchBox = [self field:@"検索 URL テンプレート（{query} を含む）" value:search in:card y:100];
        self.searchBox.placeholderText = @"https://example.com/search?q={query}";
        [self.searchBox applyPalette:p];
        if (self.searchError) [card addSubview:self.searchError];
        self.searchBox.onSubmit = ^(NSString *value) {
            ss_rust_settings_save_custom_search(wid,value.UTF8String);
        };
        self.saveSearchButton = [self button:@"検索設定を保存" in:card frame:NSMakeRect(20,h-54,160,34)
            tier:SSButtonTierSecondary action:^{
                SSInputBoxView *box = weakPane.searchBox;
                if (box) box.onSubmit(box.textField.stringValue);
            }];
    }

    y += h+24;
    NSString *browserState = settings[@"default_browser_state"];
    BOOL canSet = [browserState isEqual:@"NotDefault"];
    BOOL pending = [settings[@"default_browser_busy"] boolValue];
    NSString *browserText = canSet ? @"現在、デフォルトのブラウザに設定されていません。" :
        [browserState isEqual:@"Default"] ? @"デフォルトのブラウザに設定されています。" :
        @"Starstream.app から起動するとデフォルトのブラウザに設定できます。";
    self.browserStatus = ssMakeWrappingLabel(NSMakeRect(20,46,inner,20),browserText,14,NSFontWeightRegular,p.onSurface);
    self.browserButton = nil;
    self.browserError = nil;
    NSString *browserError = settings[@"default_browser_error"];
    if (browserError.length) {
        self.browserError = ssMakeWrappingLabel(NSMakeRect(20,0,inner,20),browserError,14,NSFontWeightMedium,p.danger);
    }
    h = 46;
    NSArray *labels = self.browserError ? @[self.browserStatus,self.browserError] : @[self.browserStatus];
    for (NSTextField *label in labels) {
        CGFloat lines = ceil([label.cell cellSizeForBounds:NSMakeRect(0,0,inner,CGFLOAT_MAX)].height)+4;
        label.frame = NSMakeRect(20,h,inner,lines);
        h += lines+8;
    }
    h += canSet ? 58 : 12;
    card = [self card:@"デフォルトブラウザ" frame:NSMakeRect(x,y,w,h)];
    [card addSubview:self.browserStatus];
    if (self.browserError) [card addSubview:self.browserError];
    if (canSet) {
        self.browserButton = [self button:pending ? @"確認中…" : @"デフォルトに設定" in:card
            frame:NSMakeRect(20,h-54,168,34) tier:SSButtonTierSecondary
            action:^{ ss_rust_on_toolbar_action(wid,SSToolbarActionSetDefaultBrowser); }];
        self.browserButton.enabled = !pending;
    }

    y += h+24;
    BOOL unlocked = [vault[@"is_unlocked"] boolValue];
    NSString *server = @{@"us":@"Bitwarden 公式 US",@"eu":@"Bitwarden 公式 EU"}[vault[@"connection_mode"]] ?: vault[@"server_url"];
    NSString *status = [NSString stringWithFormat:@"%@  ·  %@",unlocked ? @"解錠済み" : @"施錠中",server];
    NSTextField *connection = ssMakeWrappingLabel(NSMakeRect(20,46,inner,20),status,14,NSFontWeightRegular,p.muted);
    CGFloat lineHeight = ceil([connection.cell cellSizeForBounds:NSMakeRect(0,0,inner,CGFLOAT_MAX)].height)+4;
    connection.frame = NSMakeRect(20,46,inner,lineHeight);
    h = 204+lineHeight;
    card = [self card:@"Bitwarden（全 Workspace 共通）" frame:NSMakeRect(x,y,w,h)];
    self.bitwardenCard = card;
    [card addSubview:connection];
    self.persistSession = [NSButton checkboxWithTitle:@"再起動後も解錠状態を維持" target:self action:@selector(toggleSession:)];
    self.persistSession.frame = NSMakeRect(20,52+lineHeight,inner,24);
    self.persistSession.appearance = [NSAppearance appearanceNamed:p.isDark ? NSAppearanceNameDarkAqua : NSAppearanceNameAqua];
    self.persistSession.state = [settings[@"persist_vault_session"] boolValue] ? NSControlStateValueOn : NSControlStateValueOff;
    [card addSubview:self.persistSession];
    self.mcpFoldersBox = [self field:@"MCP 自動入力を許可するフォルダ（カンマ区切り）" value:mcpFoldersText in:card y:84+lineHeight];
    self.mcpFoldersBox.placeholderText = @"AI";
    self.mcpFoldersBox.onSubmit = ^(NSString *value) {
        ss_rust_settings_save_mcp_folders(wid, (value ?: @"").UTF8String);
    };
    [self button:unlocked ? @"接続管理…" : @"Bitwarden を解錠…" in:card frame:NSMakeRect(20,h-48,164,34)
        tier:SSButtonTierSecondary action:^{ ss_rust_on_toolbar_action(wid,SSToolbarActionVaultManage); }];
    self.saveMcpFoldersButton = [self button:@"許可フォルダを保存" in:card frame:NSMakeRect(192,h-48,168,34)
        tier:SSButtonTierSecondary action:^{
            SSSettingsPaneView *pane = weakPane;
            if (pane.mcpFoldersBox) {
                ss_rust_settings_save_mcp_folders(wid, pane.mcpFoldersBox.textField.stringValue.UTF8String);
            }
        }];
    if (unlocked) [self button:@"今すぐ施錠" in:card frame:NSMakeRect(368,h-48,124,34)
        tier:SSButtonTierDestructive action:^{ ss_rust_on_toolbar_action(wid,SSToolbarActionVaultLock); }];

    y += h+24;
    card = [self card:@"現在の Workspace" frame:NSMakeRect(x,y,w,284)];
    self.workspaceCard = card;
    self.nameBox = [self field:@"Workspace 名" value:name in:card y:50];
    self.folderBox = [self field:@"優先 Bitwarden フォルダ（任意）" value:folder in:card y:118];
    self.workspaceMcpAllowed = [NSButton checkboxWithTitle:@"この Workspace の MCP 操作を許可" target:nil action:nil];
    self.workspaceMcpAllowed.frame = NSMakeRect(20,184,inner,24);
    self.workspaceMcpAllowed.appearance = [NSAppearance appearanceNamed:p.isDark ? NSAppearanceNameDarkAqua : NSAppearanceNameAqua];
    self.workspaceMcpAllowed.state = workspaceMcpAllowed ? NSControlStateValueOn : NSControlStateValueOff;
    [card addSubview:self.workspaceMcpAllowed];
    self.saveButton = [self button:@"Workspace 設定を保存" in:card frame:NSMakeRect(20,226,196,34)
        tier:SSButtonTierSecondary action:^{
            SSSettingsPaneView *pane = weakPane;
            ss_rust_settings_save_workspace(
                wid,
                pane.nameBox.textField.stringValue.UTF8String,
                pane.folderBox.textField.stringValue.UTF8String,
                pane.workspaceMcpAllowed.state == NSControlStateValueOn
            );
        }];
    [self button:@"Workspace を管理 / 削除…" in:card frame:NSMakeRect(228,226,inner-208,34)
        tier:SSButtonTierSecondary action:^{ ss_rust_on_open_workspace_sheet(wid,false); }];
    CGFloat afterClean = [self cleanSettings:settings frame:NSMakeRect(x,y+308,w,0)];
    CGFloat bottom = [self shareSettings:settings frame:NSMakeRect(x,afterClean,w,0)];
    self.frame = NSMakeRect(0,0,width,bottom);
    if (revealSearch || revealError) {
        [self scrollRectToVisible:NSInsetRect(self.searchBox.superview.frame,0,-12)];
    }
}
@end


static BOOL gBackgroundSmokeMode;
static id gFocusObserver;
static id gScreenParamsObserver;
static id gActiveSpaceObserver;
static uint32_t gFocusChanges;

typedef int SSCGSConnectionID;
typedef SSCGSConnectionID (*SSSLSMainConnectionIDFn)(void);
typedef CFArrayRef (*SSSLSCopyManagedDisplaySpacesFn)(SSCGSConnectionID cid);
typedef CFArrayRef (*SSSLSCopySpacesForWindowsFn)(SSCGSConnectionID cid, int mask, CFArrayRef windowIds);
typedef void (*SSSLSMoveWindowsToManagedSpaceFn)(SSCGSConnectionID cid, CFArrayRef windowIds, uint64_t spaceId);

static SSSLSMainConnectionIDFn gSLSMainConnectionID = NULL;
static SSSLSCopyManagedDisplaySpacesFn gSLSCopyManagedDisplaySpaces = NULL;
static SSSLSCopySpacesForWindowsFn gSLSCopySpacesForWindows = NULL;
static SSSLSMoveWindowsToManagedSpaceFn gSLSMoveWindowsToManagedSpace = NULL;

static void ssLoadSkyLightSymbols(void) {
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        void *handle = dlopen("/System/Library/PrivateFrameworks/SkyLight.framework/SkyLight", RTLD_LAZY);
        if (!handle) {
            handle = dlopen("/System/Library/Frameworks/CoreGraphics.framework/CoreGraphics", RTLD_LAZY);
        }
        if (!handle) return;
        gSLSMainConnectionID = (SSSLSMainConnectionIDFn)dlsym(handle, "SLSMainConnectionID");
        if (!gSLSMainConnectionID) gSLSMainConnectionID = (SSSLSMainConnectionIDFn)dlsym(handle, "CGSMainConnectionID");
        gSLSCopyManagedDisplaySpaces = (SSSLSCopyManagedDisplaySpacesFn)dlsym(handle, "SLSCopyManagedDisplaySpaces");
        if (!gSLSCopyManagedDisplaySpaces) gSLSCopyManagedDisplaySpaces = (SSSLSCopyManagedDisplaySpacesFn)dlsym(handle, "CGSCopyManagedDisplaySpaces");
        gSLSCopySpacesForWindows = (SSSLSCopySpacesForWindowsFn)dlsym(handle, "SLSCopySpacesForWindows");
        if (!gSLSCopySpacesForWindows) gSLSCopySpacesForWindows = (SSSLSCopySpacesForWindowsFn)dlsym(handle, "CGSCopySpacesForWindows");
        gSLSMoveWindowsToManagedSpace = (SSSLSMoveWindowsToManagedSpaceFn)dlsym(handle, "SLSMoveWindowsToManagedSpace");
        if (!gSLSMoveWindowsToManagedSpace) gSLSMoveWindowsToManagedSpace = (SSSLSMoveWindowsToManagedSpaceFn)dlsym(handle, "CGSMoveWindowsToManagedSpace");
    });
}

static NSString *ssDisplayUuidForScreen(NSScreen *screen) {
    if (!screen) return nil;
    NSNumber *screenNumber = screen.deviceDescription[@"NSScreenNumber"];
    if (![screenNumber isKindOfClass:[NSNumber class]]) return nil;
    CGDirectDisplayID displayId = (CGDirectDisplayID)screenNumber.unsignedIntValue;
    if (displayId == 0) return nil;
    CFUUIDRef uuid = CGDisplayCreateUUIDFromDisplayID(displayId);
    if (!uuid) return nil;
    NSString *uuidStr = CFBridgingRelease(CFUUIDCreateString(NULL, uuid));
    CFRelease(uuid);
    return uuidStr.length > 0 ? uuidStr : nil;
}

static NSDictionary *ssRectToJsonDict(NSRect r) {
    return @{
        @"x": @(r.origin.x),
        @"y": @(r.origin.y),
        @"width": @(r.size.width),
        @"height": @(r.size.height),
    };
}

static char *ssCopyJsonObject(id object) {
    if (!object || ![NSJSONSerialization isValidJSONObject:object]) return NULL;
    NSData *data = [NSJSONSerialization dataWithJSONObject:object options:0 error:nil];
    if (!data) return NULL;
    NSString *json = [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding];
    return ssCopyUTF8StringOrNull(json);
}

static NSScreen *ssFindTargetScreen(NSString *displayUuid, NSRect contentRect) {
    NSArray<NSScreen *> *screens = [NSScreen screens];
    if (screens.count == 0) return nil;
    if (displayUuid.length > 0) {
        for (NSScreen *screen in screens) {
            NSString *candidateUuid = ssDisplayUuidForScreen(screen);
            if (candidateUuid.length > 0 &&
                [candidateUuid caseInsensitiveCompare:displayUuid] == NSOrderedSame) {
                return screen;
            }
        }
    }
    NSScreen *bestScreen = nil;
    CGFloat bestArea = 0.0;
    for (NSScreen *screen in screens) {
        NSRect inter = NSIntersectionRect(contentRect, screen.frame);
        CGFloat area = inter.size.width * inter.size.height;
        if (area > bestArea) {
            bestArea = area;
            bestScreen = screen;
        }
    }
    return bestScreen ?: screens.firstObject;
}

static uint64_t ssSpaceIdFromDict(NSDictionary *dict) {
    if (![dict isKindOfClass:[NSDictionary class]]) return 0;
    NSNumber *idNum = dict[@"id64"];
    if (![idNum isKindOfClass:[NSNumber class]]) {
        idNum = dict[@"ManagedSpaceID"];
    }
    return [idNum isKindOfClass:[NSNumber class]] ? idNum.unsignedLongLongValue : 0;
}

static NSArray<NSDictionary *> *ssCopyManagedDisplaySpacesArray(void) {
    ssLoadSkyLightSymbols();
    if (!gSLSMainConnectionID || !gSLSCopyManagedDisplaySpaces) return nil;
    SSCGSConnectionID conn = gSLSMainConnectionID();
    CFArrayRef raw = gSLSCopyManagedDisplaySpaces(conn);
    if (!raw) return nil;
    NSArray *arr = CFBridgingRelease(raw);
    return [arr isKindOfClass:[NSArray class]] ? arr : nil;
}

static void ssQueryWindowSpace(
    NSWindow *window,
    NSString *displayUuid,
    uint64_t *outSpaceId,
    NSString *__autoreleasing *outSpaceUuid
) {
    if (outSpaceId) *outSpaceId = 0;
    if (outSpaceUuid) *outSpaceUuid = nil;
    if (!window || window.windowNumber <= 0) return;

    ssLoadSkyLightSymbols();
    if (!gSLSMainConnectionID || !gSLSCopySpacesForWindows || !gSLSCopyManagedDisplaySpaces) return;
    SSCGSConnectionID conn = gSLSMainConnectionID();
    CFArrayRef winSpacesRaw = gSLSCopySpacesForWindows(conn, 0x7, (__bridge CFArrayRef)@[ @(window.windowNumber) ]);
    if (!winSpacesRaw) return;
    NSArray *winSpaces = CFBridgingRelease(winSpacesRaw);
    if (![winSpaces isKindOfClass:[NSArray class]] || winSpaces.count == 0) return;

    NSArray<NSDictionary *> *displays = ssCopyManagedDisplaySpacesArray();
    if (displays.count == 0) return;

    uint64_t fallbackId = 0;
    NSString *fallbackUuid = nil;
    for (NSNumber *sidNum in winSpaces) {
        if (![sidNum isKindOfClass:[NSNumber class]]) continue;
        uint64_t sid = sidNum.unsignedLongLongValue;
        if (sid == 0) continue;
        for (NSDictionary *disp in displays) {
            if (![disp isKindOfClass:[NSDictionary class]]) continue;
            NSString *dispId = [disp[@"Display Identifier"] isKindOfClass:[NSString class]] ? disp[@"Display Identifier"] : nil;
            BOOL matchesDisplay = displayUuid.length > 0 && dispId.length > 0 &&
                                  [dispId caseInsensitiveCompare:displayUuid] == NSOrderedSame;
            NSArray *spaces = [disp[@"Spaces"] isKindOfClass:[NSArray class]] ? disp[@"Spaces"] : nil;
            for (NSDictionary *sp in spaces) {
                if (![sp isKindOfClass:[NSDictionary class]]) continue;
                NSNumber *typeNum = [sp[@"type"] isKindOfClass:[NSNumber class]] ? sp[@"type"] : nil;
                if (!typeNum || typeNum.intValue != 0) continue;
                if (ssSpaceIdFromDict(sp) != sid) continue;
                NSString *uuid = [sp[@"uuid"] isKindOfClass:[NSString class]] ? sp[@"uuid"] : nil;
                if (uuid.length == 0) uuid = nil;
                if (matchesDisplay) {
                    if (outSpaceId) *outSpaceId = sid;
                    if (outSpaceUuid) *outSpaceUuid = uuid;
                    return;
                }
                if (fallbackId == 0) {
                    fallbackId = sid;
                    fallbackUuid = uuid;
                }
            }
        }
    }
    if (fallbackId > 0) {
        if (outSpaceId) *outSpaceId = fallbackId;
        if (outSpaceUuid) *outSpaceUuid = fallbackUuid;
    }
}

static void ssResolveTargetSpace(
    NSString *displayUuid,
    uint64_t savedSpaceId,
    NSString *savedSpaceUuid,
    uint64_t *outSpaceId,
    BOOL *outIsActive
) {
    if (outSpaceId) *outSpaceId = 0;
    if (outIsActive) *outIsActive = YES;
    if (savedSpaceId == 0 && savedSpaceUuid.length == 0) return;

    NSArray<NSDictionary *> *displays = ssCopyManagedDisplaySpacesArray();
    if (displays.count == 0) return;

    BOOL hasMatchingDisplay = NO;
    if (displayUuid.length > 0) {
        for (NSDictionary *disp in displays) {
            if (![disp isKindOfClass:[NSDictionary class]]) continue;
            NSString *dispId = [disp[@"Display Identifier"] isKindOfClass:[NSString class]] ? disp[@"Display Identifier"] : nil;
            if (dispId.length > 0 && [dispId caseInsensitiveCompare:displayUuid] == NSOrderedSame) {
                hasMatchingDisplay = YES;
                break;
            }
        }
    }

    // Pass 1: Match non-empty space_uuid on target display first, then any display.
    if (savedSpaceUuid.length > 0) {
        for (int pass = 0; pass < 2; pass++) {
            for (NSDictionary *disp in displays) {
                if (![disp isKindOfClass:[NSDictionary class]]) continue;
                NSString *dispId = [disp[@"Display Identifier"] isKindOfClass:[NSString class]] ? disp[@"Display Identifier"] : nil;
                BOOL matchesDisplay = displayUuid.length > 0 && dispId.length > 0 &&
                                      [dispId caseInsensitiveCompare:displayUuid] == NSOrderedSame;
                if (pass == 0 && !matchesDisplay) continue;
                if (pass == 1 && matchesDisplay) continue;
                NSArray *spaces = [disp[@"Spaces"] isKindOfClass:[NSArray class]] ? disp[@"Spaces"] : nil;
                for (NSDictionary *sp in spaces) {
                    if (![sp isKindOfClass:[NSDictionary class]]) continue;
                    NSNumber *typeNum = [sp[@"type"] isKindOfClass:[NSNumber class]] ? sp[@"type"] : nil;
                    if (!typeNum || typeNum.intValue != 0) continue;
                    NSString *uuid = [sp[@"uuid"] isKindOfClass:[NSString class]] ? sp[@"uuid"] : nil;
                    if (uuid.length > 0 && [uuid isEqualToString:savedSpaceUuid]) {
                        uint64_t sid = ssSpaceIdFromDict(sp);
                        if (sid > 0) {
                            uint64_t currentId = ssSpaceIdFromDict(disp[@"Current Space"]);
                            if (outSpaceId) *outSpaceId = sid;
                            if (outIsActive) *outIsActive = (sid == currentId);
                            return;
                        }
                    }
                }
            }
        }
    }

    // Pass 2: Match savedSpaceId in target display (or any display when displays share spaces).
    if (savedSpaceId > 0) {
        for (NSDictionary *disp in displays) {
            if (![disp isKindOfClass:[NSDictionary class]]) continue;
            NSString *dispId = [disp[@"Display Identifier"] isKindOfClass:[NSString class]] ? disp[@"Display Identifier"] : nil;
            if (hasMatchingDisplay && !(dispId.length > 0 && [dispId caseInsensitiveCompare:displayUuid] == NSOrderedSame)) {
                continue;
            }
            NSArray *spaces = [disp[@"Spaces"] isKindOfClass:[NSArray class]] ? disp[@"Spaces"] : nil;
            for (NSDictionary *sp in spaces) {
                if (![sp isKindOfClass:[NSDictionary class]]) continue;
                NSNumber *typeNum = [sp[@"type"] isKindOfClass:[NSNumber class]] ? sp[@"type"] : nil;
                if (!typeNum || typeNum.intValue != 0) continue;
                if (ssSpaceIdFromDict(sp) == savedSpaceId) {
                    uint64_t currentId = ssSpaceIdFromDict(disp[@"Current Space"]);
                    if (outSpaceId) *outSpaceId = savedSpaceId;
                    if (outIsActive) *outIsActive = (savedSpaceId == currentId);
                    return;
                }
            }
        }
    }
}

static BOOL ssMoveWindowToManagedSpace(NSWindow *window, uint64_t targetSpaceId) {
    if (!window || window.windowNumber <= 0 || targetSpaceId == 0) return NO;
    ssLoadSkyLightSymbols();
    if (!gSLSMainConnectionID || !gSLSMoveWindowsToManagedSpace) return NO;
    SSCGSConnectionID conn = gSLSMainConnectionID();
    gSLSMoveWindowsToManagedSpace(conn, (__bridge CFArrayRef)@[ @(window.windowNumber) ], targetSpaceId);
    return YES;
}

static NSRect ssFrameForTargetScreen(NSWindow *window, NSRect contentRect, NSScreen *targetScreen) {
    NSRect targetFrame = [window frameRectForContentRect:contentRect];
    if (targetScreen) {
        NSRect vf = targetScreen.visibleFrame;
        if (NSMaxY(targetFrame) > NSMaxY(vf)) {
            if (targetFrame.size.height > vf.size.height) {
                targetFrame.size.height = vf.size.height;
            }
            targetFrame.origin.y = MIN(targetFrame.origin.y, NSMaxY(vf) - targetFrame.size.height);
            targetFrame.origin.y = MAX(targetFrame.origin.y, NSMinY(vf));
        }
    }
    return targetFrame;
}

static void ssApplyExactWindowFrame(SSBrowserWindow *window, NSRect targetFrame) {
    window.bypassFrameConstraint = YES;
    [window setFrame:targetFrame display:NO];
    window.bypassFrameConstraint = NO;
}

static void ssPresentWindow(NSWindow *window) {
    if (gBackgroundSmokeMode) {
        window.alphaValue = 0.0;
        window.ignoresMouseEvents = YES;
        window.collectionBehavior = NSWindowCollectionBehaviorManaged | NSWindowCollectionBehaviorIgnoresCycle;
        [window orderBack:nil];
    } else {
        [window makeKeyAndOrderFront:nil];
    }
}

// --- Native In-App Remote Login Handoff Pane (`AppKit`) ---
@interface SSRemoteScreenView : NSView
@property (nonatomic) uint64_t windowId;
@property (nonatomic, strong) SSPalette *palette;
@property (nonatomic, strong) NSImage *frameImage;
@property (nonatomic) uint32_t viewportWidth;
@property (nonatomic) uint32_t viewportHeight;
@property (nonatomic, strong) NSTrackingArea *hoverTrackingArea;
@property (nonatomic) NSTimeInterval lastPointerMoveAt;
@property (nonatomic) NSPoint clickRipplePoint;
@property (nonatomic) BOOL clickRippleVisible;
@property (nonatomic, strong) SSInputBoxView *domTextOverlay;
@property (nonatomic, strong) SSInputBoxView *domSecureOverlay;
@property (nonatomic, copy) NSString *activeDomElementId;
@property (nonatomic) BOOL activeDomIsSecure;
@property (nonatomic) BOOL suppressDomSync;
- (void)applyDomState:(NSDictionary *)domState palette:(SSPalette *)p;
- (BOOL)hasVisibleDomOverlay;
@end

@implementation SSRemoteScreenView
- (instancetype)initWithFrame:(NSRect)frameRect {
    self = [super initWithFrame:frameRect];
    if (!self) return nil;
    _domTextOverlay = [[SSInputBoxView alloc] initWithFrame:NSZeroRect secure:NO];
    _domTextOverlay.hidden = YES;
    _domSecureOverlay = [[SSInputBoxView alloc] initWithFrame:NSZeroRect secure:YES];
    _domSecureOverlay.hidden = YES;
    [self configureDomOverlay:_domTextOverlay];
    [self configureDomOverlay:_domSecureOverlay];
    [self addSubview:_domTextOverlay];
    [self addSubview:_domSecureOverlay];
    return self;
}
- (void)configureDomOverlay:(SSInputBoxView *)box {
    __weak SSRemoteScreenView *weakSelf = self;
    __weak SSInputBoxView *weakBox = box;
    box.onTextChanged = ^(NSString *value) {
        SSRemoteScreenView *s = weakSelf;
        SSInputBoxView *b = weakBox;
        if (!s || !b || s.suppressDomSync || s.activeDomElementId.length == 0) return;
        // Wait for IME composition commit before syncing to the remote page.
        NSTextView *editor = (NSTextView *)[s.window fieldEditor:NO forObject:b.textField];
        if (editor && [editor hasMarkedText]) return;
        ss_rust_remote_login_set_focused_value(
            s.windowId, s.activeDomElementId.UTF8String, (value ?: @"").UTF8String, false);
    };
    box.onSubmit = ^(NSString *value) {
        SSRemoteScreenView *s = weakSelf;
        if (!s || s.activeDomElementId.length == 0) return;
        ss_rust_remote_login_set_focused_value(
            s.windowId, s.activeDomElementId.UTF8String, (value ?: @"").UTF8String, true);
    };
    box.onTab = ^(BOOL shift) {
        SSRemoteScreenView *s = weakSelf;
        if (!s) return;
        ss_rust_remote_login_key(s.windowId, "Tab", shift, false, false, false);
    };
    box.onEscape = ^{
        SSRemoteScreenView *s = weakSelf;
        if (!s) return;
        if (s.activeDomElementId.length > 0) {
            ss_rust_remote_login_blur_focused(s.windowId, s.activeDomElementId.UTF8String);
        }
        s.domTextOverlay.hidden = YES;
        s.domSecureOverlay.hidden = YES;
        s.activeDomElementId = nil;
        [s.window makeFirstResponder:s];
        [s setNeedsDisplay:YES];
    };
}
- (BOOL)hasVisibleDomOverlay {
    return !self.domTextOverlay.hidden || !self.domSecureOverlay.hidden;
}
- (void)applyDomState:(NSDictionary *)domState palette:(SSPalette *)p {
    NSDictionary *focused =
        [domState isKindOfClass:NSDictionary.class] && [domState[@"focused_input"] isKindOfClass:NSDictionary.class]
            ? domState[@"focused_input"]
            : nil;
    if (!focused || [focused[@"read_only"] boolValue]) {
        self.domTextOverlay.hidden = YES;
        self.domSecureOverlay.hidden = YES;
        self.activeDomElementId = nil;
        return;
    }
    NSString *elemId = [focused[@"element_id"] isKindOfClass:NSString.class] ? focused[@"element_id"] : @"";
    NSDictionary *rectDict = [focused[@"rect"] isKindOfClass:NSDictionary.class] ? focused[@"rect"] : nil;
    if (elemId.length == 0 || !rectDict) {
        self.domTextOverlay.hidden = YES;
        self.domSecureOverlay.hidden = YES;
        self.activeDomElementId = nil;
        return;
    }
    SSRemoteLoginRectF src = {
        .x = [rectDict[@"x"] doubleValue],
        .y = [rectDict[@"y"] doubleValue],
        .width = [rectDict[@"width"] doubleValue],
        .height = [rectDict[@"height"] doubleValue],
    };
    SSRemoteLoginRectF mapped = {0, 0, 0, 0};
    if (!ss_rust_remote_login_map_rect(
            self.windowId, src, NSWidth(self.bounds), NSHeight(self.bounds), &mapped)) {
        self.domTextOverlay.hidden = YES;
        self.domSecureOverlay.hidden = YES;
        self.activeDomElementId = nil;
        return;
    }

    NSString *inputKind = [focused[@"input_kind"] isKindOfClass:NSString.class] ? focused[@"input_kind"] : @"text";
    BOOL isSecure = [[inputKind lowercaseString] isEqualToString:@"password"];
    NSString *placeholder = [focused[@"placeholder"] isKindOfClass:NSString.class] ? focused[@"placeholder"] : @"";
    NSString *valStr = [focused[@"value"] isKindOfClass:NSString.class] ? focused[@"value"] : @"";

    SSInputBoxView *activeBox = isSecure ? self.domSecureOverlay : self.domTextOverlay;
    SSInputBoxView *inactiveBox = isSecure ? self.domTextOverlay : self.domSecureOverlay;
    inactiveBox.hidden = YES;

    BOOL wasInteracting = (self.window.firstResponder == self)
        || [self.domTextOverlay isFieldFocused]
        || [self.domSecureOverlay isFieldFocused];
    BOOL switched = ![elemId isEqualToString:(self.activeDomElementId ?: @"")]
        || (isSecure != self.activeDomIsSecure)
        || activeBox.hidden;

    NSRect nextFrame = NSMakeRect(mapped.x, mapped.y, mapped.width, mapped.height);
    if (!NSEqualRects(activeBox.frame, nextFrame)) {
        activeBox.frame = nextFrame;
    }
    activeBox.placeholderText = placeholder;
    if (placeholder.length == 0) {
        activeBox.textField.placeholderAttributedString = nil;
    }
    [activeBox applyPalette:p];
    activeBox.hidden = NO;

    self.activeDomElementId = elemId;
    self.activeDomIsSecure = isSecure;
    if (switched) {
        self.suppressDomSync = YES;
        [activeBox setCommittedTextValue:(isSecure ? @"" : valStr)];
        self.suppressDomSync = NO;
        if (wasInteracting) {
            [self.window makeFirstResponder:activeBox.textField];
        }
    }
}
- (void)updateTrackingAreas {
    [super updateTrackingAreas];
    if (self.hoverTrackingArea) {
        [self removeTrackingArea:self.hoverTrackingArea];
    }
    NSTrackingAreaOptions opts = NSTrackingMouseMoved
        | NSTrackingCursorUpdate
        | NSTrackingActiveAlways
        | NSTrackingInVisibleRect;
    self.hoverTrackingArea = [[NSTrackingArea alloc] initWithRect:self.bounds
                                                          options:opts
                                                            owner:self
                                                         userInfo:nil];
    [self addTrackingArea:self.hoverTrackingArea];
}
- (void)applyCursorAtLocalPoint:(NSPoint)pt {
    uint32_t kind = ss_rust_remote_login_cursor_at(
        self.windowId, pt.x, pt.y, NSWidth(self.bounds), NSHeight(self.bounds));
    if (kind == 1) {
        [[NSCursor pointingHandCursor] set];
    } else if (kind == 2) {
        [[NSCursor IBeamCursor] set];
    } else {
        [[NSCursor arrowCursor] set];
    }
}
- (void)cursorUpdate:(NSEvent *)event {
    NSPoint pt = [self convertPoint:event.locationInWindow fromView:nil];
    [self applyCursorAtLocalPoint:pt];
}
- (void)mouseMoved:(NSEvent *)event {
    NSPoint pt = [self convertPoint:event.locationInWindow fromView:nil];
    [self applyCursorAtLocalPoint:pt];
    NSTimeInterval now = [[NSProcessInfo processInfo] systemUptime];
    if (now - self.lastPointerMoveAt >= 0.05) {
        self.lastPointerMoveAt = now;
        ss_rust_remote_login_pointer_move(
            self.windowId, pt.x, pt.y, NSWidth(self.bounds), NSHeight(self.bounds));
    }
}
- (void)triggerClickRippleAt:(NSPoint)pt {
    if (NSWorkspace.sharedWorkspace.accessibilityDisplayShouldReduceMotion) {
        return;
    }
    self.clickRipplePoint = pt;
    self.clickRippleVisible = YES;
    [self setNeedsDisplay:YES];
    __weak SSRemoteScreenView *weakSelf = self;
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(140 * NSEC_PER_MSEC)),
                   dispatch_get_main_queue(), ^{
        SSRemoteScreenView *s = weakSelf;
        if (!s) return;
        s.clickRippleVisible = NO;
        [s setNeedsDisplay:YES];
    });
}
- (BOOL)isFlipped { return YES; }
- (BOOL)acceptsFirstResponder { return YES; }
- (BOOL)becomeFirstResponder {
    [self setNeedsDisplay:YES];
    return YES;
}
- (BOOL)resignFirstResponder {
    [self setNeedsDisplay:YES];
    return YES;
}
- (void)drawRect:(NSRect)dirtyRect {
    (void)dirtyRect;
    SSPalette *p = self.palette;
    if (!p) return;
    [p.surfaceSunken setFill];
    NSRectFill(self.bounds);

    if (self.frameImage && self.viewportWidth > 0 && self.viewportHeight > 0) {
        CGFloat cw = NSWidth(self.bounds);
        CGFloat ch = NSHeight(self.bounds);
        CGFloat vw = (CGFloat)self.viewportWidth;
        CGFloat vh = (CGFloat)self.viewportHeight;
        CGFloat scale = MIN(cw / vw, ch / vh);
        if (scale > 0.0) {
            CGFloat dw = vw * scale;
            CGFloat dh = vh * scale;
            NSRect fitRect = NSMakeRect((cw - dw) * 0.5, (ch - dh) * 0.5, dw, dh);
            [self.frameImage drawInRect:fitRect
                               fromRect:NSZeroRect
                              operation:NSCompositingOperationSourceOver
                               fraction:1.0
                         respectFlipped:YES
                                  hints:@{NSImageHintInterpolation: @(NSImageInterpolationHigh)}];
        }
    } else {
        NSDictionary *attrs = @{
            NSFontAttributeName: [NSFont systemFontOfSize:13.0 weight:NSFontWeightRegular],
            NSForegroundColorAttributeName: p.muted,
        };
        NSString *msg = @"遠隔画面を読み込み中…";
        NSSize sz = [msg sizeWithAttributes:attrs];
        [msg drawAtPoint:NSMakePoint((NSWidth(self.bounds) - sz.width) * 0.5,
                                     (NSHeight(self.bounds) - sz.height) * 0.5)
          withAttributes:attrs];
    }

    if (self.clickRippleVisible) {
        CGFloat r = 10.0;
        NSRect rippleRect = NSMakeRect(
            self.clickRipplePoint.x - r, self.clickRipplePoint.y - r, r * 2.0, r * 2.0);
        NSBezierPath *ring = [NSBezierPath bezierPathWithOvalInRect:rippleRect];
        ring.lineWidth = 2.0;
        [p.primary setStroke];
        [ring stroke];
    }

    BOOL focused = (self.window.firstResponder == self);
    NSRect borderRect = NSInsetRect(self.bounds, focused ? 1.0 : 0.5, focused ? 1.0 : 0.5);
    NSBezierPath *border = [NSBezierPath bezierPathWithRect:borderRect];
    border.lineWidth = focused ? 2.0 : 1.0;
    [(focused ? p.primary : p.borderSubtle) setStroke];
    [border stroke];
}
- (void)mouseDown:(NSEvent *)event {
    [self.window makeFirstResponder:self];
    NSPoint pt = [self convertPoint:event.locationInWindow fromView:nil];
    [self triggerClickRippleAt:pt];
    ss_rust_remote_login_click(
        self.windowId, pt.x, pt.y, NSWidth(self.bounds), NSHeight(self.bounds), 0);
}
- (void)rightMouseDown:(NSEvent *)event {
    [self.window makeFirstResponder:self];
    NSPoint pt = [self convertPoint:event.locationInWindow fromView:nil];
    ss_rust_remote_login_click(
        self.windowId, pt.x, pt.y, NSWidth(self.bounds), NSHeight(self.bounds), 2);
}
- (void)scrollWheel:(NSEvent *)event {
    NSPoint pt = [self convertPoint:event.locationInWindow fromView:nil];
    ss_rust_remote_login_wheel(
        self.windowId,
        pt.x,
        pt.y,
        NSWidth(self.bounds),
        NSHeight(self.bounds),
        -event.scrollingDeltaX,
        -event.scrollingDeltaY);
}
- (void)keyDown:(NSEvent *)event {
    NSEventModifierFlags flags = event.modifierFlags;
    BOOL shift = (flags & NSEventModifierFlagShift) != 0;
    BOOL ctrl = (flags & NSEventModifierFlagControl) != 0;
    BOOL alt = (flags & NSEventModifierFlagOption) != 0;
    BOOL cmd = (flags & NSEventModifierFlagCommand) != 0;
    NSString *ign = event.charactersIgnoringModifiers ?: @"";

    if (cmd && !ctrl && !alt && [[ign lowercaseString] isEqualToString:@"v"]) {
        NSString *clip = [[NSPasteboard generalPasteboard] stringForType:NSPasteboardTypeString];
        if (clip.length > 0) {
            ss_rust_remote_login_insert_text(self.windowId, clip.UTF8String, false);
        }
        return;
    }
    if (event.keyCode == 53) {
        ss_rust_remote_login_close(self.windowId);
        return;
    }

    NSString *specialKey = nil;
    switch (event.keyCode) {
        case 36:
        case 76: specialKey = @"Enter"; break;
        case 48: specialKey = @"Tab"; break;
        case 51: specialKey = @"Backspace"; break;
        case 117: specialKey = @"Delete"; break;
        case 123: specialKey = @"ArrowLeft"; break;
        case 124: specialKey = @"ArrowRight"; break;
        case 125: specialKey = @"ArrowDown"; break;
        case 126: specialKey = @"ArrowUp"; break;
        case 115: specialKey = @"Home"; break;
        case 119: specialKey = @"End"; break;
        case 116: specialKey = @"PageUp"; break;
        case 121: specialKey = @"PageDown"; break;
        default: break;
    }
    if (specialKey) {
        ss_rust_remote_login_key(self.windowId, specialKey.UTF8String, shift, ctrl, alt, cmd);
        return;
    }
    if (!cmd && !ctrl && event.characters.length > 0) {
        ss_rust_remote_login_insert_text(self.windowId, event.characters.UTF8String, false);
    }
}
@end

@interface SSRemoteLoginPaneView : SSFlippedView
@property (nonatomic) uint64_t windowId;
@property (nonatomic, strong) SSPalette *palette;
@property (nonatomic, strong) SSSurfaceBandView *headerBar;
@property (nonatomic, strong) NSTextField *titleLabel;
@property (nonatomic, strong) NSTextField *reasonLabel;
@property (nonatomic, strong) SSButton *backBtn;
@property (nonatomic, strong) SSButton *reloadBtn;
@property (nonatomic, strong) SSButton *completeBtn;
@property (nonatomic, strong) SSButton *cancelBtn;
@property (nonatomic, strong) SSButton *closeBtn;
@property (nonatomic, strong) SSSurfaceBandView *urlPill;
@property (nonatomic, strong) NSTextField *urlLabel;
@property (nonatomic, strong) NSPopUpButton *tabPopup;
@property (nonatomic, copy) NSArray<NSString *> *tabIds;
@property (nonatomic, strong) SSSurfaceBandView *vaultBar;
@property (nonatomic, strong) NSTextField *vaultLabel;
@property (nonatomic, strong) NSPopUpButton *vaultPopup;
@property (nonatomic, copy) NSArray<NSString *> *vaultCipherIds;
@property (nonatomic, copy) NSString *selectedCipherId;
@property (nonatomic, strong) SSButton *sendUserBtn;
@property (nonatomic, strong) SSButton *sendPassBtn;
@property (nonatomic, strong) SSButton *sendTotpBtn;
@property (nonatomic, strong) SSSurfaceBandView *errorBar;
@property (nonatomic, strong) NSTextField *errorLabel;
@property (nonatomic, strong) SSRemoteScreenView *screenView;
@property (nonatomic, strong) SSSurfaceBandView *auxBar;
@property (nonatomic, strong) NSTextField *auxLabel;
@property (nonatomic, strong) SSInputBoxView *auxInput;
@property (nonatomic, strong) SSButton *auxSendBtn;
@property (nonatomic, copy) NSString *lastSessionId;
@property (nonatomic) uint64_t lastFrameSeq;
@property (nonatomic) BOOL hasRenderedFrame;
- (instancetype)initWithWindowId:(uint64_t)winId;
- (void)renderPane:(NSDictionary *)pane width:(CGFloat)width height:(CGFloat)height palette:(SSPalette *)p;
@end

@implementation SSRemoteLoginPaneView
- (instancetype)initWithWindowId:(uint64_t)winId {
    self = [super initWithFrame:NSZeroRect];
    if (!self) return nil;
    _windowId = winId;
    __weak SSRemoteLoginPaneView *weakSelf = self;

    _headerBar = [[SSSurfaceBandView alloc] initWithFrame:NSZeroRect];
    [self addSubview:_headerBar];

    _titleLabel = ssMakeLabel(NSZeroRect, @"", 14.0, NSFontWeightSemibold, [NSColor whiteColor]);
    _reasonLabel = ssMakeLabel(NSZeroRect, @"", 12.0, NSFontWeightRegular, [NSColor grayColor]);
    [_headerBar addSubview:_titleLabel];
    [_headerBar addSubview:_reasonLabel];

    _backBtn = [[SSButton alloc] initWithFrame:NSZeroRect];
    _backBtn.tier = SSButtonTierQuiet;
    _backBtn.leadingIcon = SSIconBack;
    _backBtn.toolTip = @"遠隔ページで戻る";
    _backBtn.onClick = ^{
        SSRemoteLoginPaneView *s = weakSelf;
        if (s) ss_rust_remote_login_navigate(s.windowId, 0);
    };
    [_headerBar addSubview:_backBtn];

    _reloadBtn = [[SSButton alloc] initWithFrame:NSZeroRect];
    _reloadBtn.tier = SSButtonTierQuiet;
    _reloadBtn.leadingIcon = SSIconReload;
    _reloadBtn.toolTip = @"遠隔ページを再読み込み";
    _reloadBtn.onClick = ^{
        SSRemoteLoginPaneView *s = weakSelf;
        if (s) ss_rust_remote_login_navigate(s.windowId, 2);
    };
    [_headerBar addSubview:_reloadBtn];

    _completeBtn = [[SSButton alloc] initWithFrame:NSZeroRect];
    _completeBtn.tier = SSButtonTierPrimary;
    _completeBtn.title = @"ログイン完了";
    _completeBtn.onClick = ^{
        SSRemoteLoginPaneView *s = weakSelf;
        if (s && s.completeBtn.enabled) ss_rust_remote_login_complete(s.windowId);
    };
    [_headerBar addSubview:_completeBtn];

    _cancelBtn = [[SSButton alloc] initWithFrame:NSZeroRect];
    _cancelBtn.tier = SSButtonTierDestructive;
    _cancelBtn.title = @"中止";
    _cancelBtn.onClick = ^{
        SSRemoteLoginPaneView *s = weakSelf;
        if (s && s.cancelBtn.enabled) ss_rust_remote_login_cancel(s.windowId);
    };
    [_headerBar addSubview:_cancelBtn];

    _closeBtn = [[SSButton alloc] initWithFrame:NSZeroRect];
    _closeBtn.tier = SSButtonTierQuiet;
    _closeBtn.title = @"閉じる";
    _closeBtn.onClick = ^{
        SSRemoteLoginPaneView *s = weakSelf;
        if (s) ss_rust_remote_login_close(s.windowId);
    };
    [_headerBar addSubview:_closeBtn];

    _urlPill = [[SSSurfaceBandView alloc] initWithFrame:NSZeroRect];
    _urlPill.cornerRadius = 6.0;
    [_headerBar addSubview:_urlPill];

    _urlLabel = ssMakeLabel(NSZeroRect, @"", 12.0, NSFontWeightRegular, [NSColor grayColor]);
    _urlLabel.font = [NSFont monospacedSystemFontOfSize:11.5 weight:NSFontWeightRegular];
    [_urlPill addSubview:_urlLabel];

    _tabPopup = [[NSPopUpButton alloc] initWithFrame:NSZeroRect pullsDown:NO];
    _tabPopup.target = self;
    _tabPopup.action = @selector(onTabPopupChanged:);
    _tabPopup.hidden = YES;
    [_headerBar addSubview:_tabPopup];

    _vaultBar = [[SSSurfaceBandView alloc] initWithFrame:NSZeroRect];
    _vaultBar.hidden = YES;
    [self addSubview:_vaultBar];

    _vaultLabel = ssMakeLabel(NSZeroRect, @"Bitwarden", 12.0, NSFontWeightMedium, [NSColor grayColor]);
    [_vaultBar addSubview:_vaultLabel];

    _vaultPopup = [[NSPopUpButton alloc] initWithFrame:NSZeroRect pullsDown:NO];
    _vaultPopup.target = self;
    _vaultPopup.action = @selector(onVaultPopupChanged:);
    [_vaultBar addSubview:_vaultPopup];

    _sendUserBtn = [[SSButton alloc] initWithFrame:NSZeroRect];
    _sendUserBtn.tier = SSButtonTierSecondary;
    _sendUserBtn.title = @"IDを入力";
    _sendUserBtn.onClick = ^{
        SSRemoteLoginPaneView *s = weakSelf;
        if (s && s.selectedCipherId.length > 0) {
            ss_rust_remote_login_send_vault_field(s.windowId, s.selectedCipherId.UTF8String, 0);
        }
    };
    [_vaultBar addSubview:_sendUserBtn];

    _sendPassBtn = [[SSButton alloc] initWithFrame:NSZeroRect];
    _sendPassBtn.tier = SSButtonTierSecondary;
    _sendPassBtn.title = @"パスワードを入力";
    _sendPassBtn.onClick = ^{
        SSRemoteLoginPaneView *s = weakSelf;
        if (s && s.selectedCipherId.length > 0) {
            ss_rust_remote_login_send_vault_field(s.windowId, s.selectedCipherId.UTF8String, 1);
        }
    };
    [_vaultBar addSubview:_sendPassBtn];

    _sendTotpBtn = [[SSButton alloc] initWithFrame:NSZeroRect];
    _sendTotpBtn.tier = SSButtonTierSecondary;
    _sendTotpBtn.title = @"TOTPを入力";
    _sendTotpBtn.onClick = ^{
        SSRemoteLoginPaneView *s = weakSelf;
        if (s && s.selectedCipherId.length > 0) {
            ss_rust_remote_login_send_vault_field(s.windowId, s.selectedCipherId.UTF8String, 2);
        }
    };
    [_vaultBar addSubview:_sendTotpBtn];

    _errorBar = [[SSSurfaceBandView alloc] initWithFrame:NSZeroRect];
    _errorBar.hidden = YES;
    [self addSubview:_errorBar];
    _errorLabel = ssMakeLabel(NSZeroRect, @"", 12.0, NSFontWeightMedium, [NSColor redColor]);
    [_errorBar addSubview:_errorLabel];

    _screenView = [[SSRemoteScreenView alloc] initWithFrame:NSZeroRect];
    _screenView.windowId = winId;
    [self addSubview:_screenView];

    _auxBar = [[SSSurfaceBandView alloc] initWithFrame:NSZeroRect];
    [self addSubview:_auxBar];

    _auxLabel = ssMakeLabel(NSZeroRect, @"補助入力", 12.0, NSFontWeightMedium, [NSColor grayColor]);
    [_auxBar addSubview:_auxLabel];

    _auxInput = [[SSInputBoxView alloc] initWithFrame:NSZeroRect secure:YES];
    _auxInput.placeholderText = @"フォーカス欄へテキスト送信（マスク入力）";
    _auxInput.onSubmit = ^(NSString *value) {
        SSRemoteLoginPaneView *s = weakSelf;
        if (!s || value.length == 0) return;
        ss_rust_remote_login_insert_text(s.windowId, value.UTF8String, false);
        [s.auxInput setCommittedTextValue:@""];
    };
    [_auxBar addSubview:_auxInput];

    _auxSendBtn = [[SSButton alloc] initWithFrame:NSZeroRect];
    _auxSendBtn.tier = SSButtonTierSecondary;
    _auxSendBtn.title = @"送信";
    _auxSendBtn.onClick = ^{
        SSRemoteLoginPaneView *s = weakSelf;
        if (!s) return;
        NSString *val = s.auxInput.textField.stringValue ?: @"";
        if (val.length > 0) {
            ss_rust_remote_login_insert_text(s.windowId, val.UTF8String, false);
            [s.auxInput setCommittedTextValue:@""];
        }
    };
    [_auxBar addSubview:_auxSendBtn];

    return self;
}

- (void)onTabPopupChanged:(id)sender {
    (void)sender;
    NSInteger idx = self.tabPopup.indexOfSelectedItem;
    if (idx >= 0 && (NSUInteger)idx < self.tabIds.count) {
        NSString *tid = self.tabIds[(NSUInteger)idx];
        ss_rust_remote_login_switch_tab(self.windowId, tid.UTF8String);
    }
}

- (void)onVaultPopupChanged:(id)sender {
    (void)sender;
    NSInteger idx = self.vaultPopup.indexOfSelectedItem;
    if (idx >= 0 && (NSUInteger)idx < self.vaultCipherIds.count) {
        NSString *cid = self.vaultCipherIds[(NSUInteger)idx];
        self.selectedCipherId = cid;
        ss_rust_remote_login_select_vault_candidate(self.windowId, cid.UTF8String);
    }
}

- (void)renderPane:(NSDictionary *)pane width:(CGFloat)width height:(CGFloat)height palette:(SSPalette *)p {
    self.palette = p;
    self.frame = NSMakeRect(0.0, 0.0, width, height);
    BOOL busy = [pane[@"busy"] boolValue];
    BOOL completePrimary = [pane[@"complete_primary"] boolValue];
    NSString *sid = [pane[@"session_id"] isKindOfClass:NSString.class] ? pane[@"session_id"] : @"";
    NSString *wsName = [pane[@"workspace_name"] isKindOfClass:NSString.class] ? pane[@"workspace_name"] : @"Workspace";
    NSString *reason = [pane[@"reason"] isKindOfClass:NSString.class] ? pane[@"reason"] : @"";
    NSString *urlStr = [pane[@"url"] isKindOfClass:NSString.class] ? pane[@"url"] : @"";
    NSString *errStr = [pane[@"error"] isKindOfClass:NSString.class] ? pane[@"error"] : @"";
    uint32_t vw = (uint32_t)[pane[@"viewport_width"] unsignedIntValue];
    uint32_t vh = (uint32_t)[pane[@"viewport_height"] unsignedIntValue];
    uint64_t frameSeq = [pane[@"frame_seq"] unsignedLongLongValue];
    BOOL hasFrame = [pane[@"has_frame"] boolValue];

    // Header bar (2 compact rows: 40 + 34 = 74px)
    CGFloat headerH = 74.0;
    self.headerBar.frame = NSMakeRect(0.0, 0.0, width, headerH);
    self.headerBar.fillColor = p.surfaceSubtle;
    self.headerBar.bottomBorderColor = p.borderSubtle;

    CGFloat pad = 12.0;
    CGFloat closeW = 62.0;
    CGFloat cancelW = 58.0;
    CGFloat completeW = 104.0;
    CGFloat rightX = width - pad;
    self.closeBtn.frame = NSMakeRect(rightX - closeW, 6.0, closeW, 28.0);
    rightX -= closeW + 6.0;
    self.cancelBtn.frame = NSMakeRect(rightX - cancelW, 6.0, cancelW, 28.0);
    rightX -= cancelW + 6.0;
    self.completeBtn.frame = NSMakeRect(rightX - completeW, 6.0, completeW, 28.0);
    rightX -= completeW + 8.0;

    self.backBtn.frame = NSMakeRect(pad, 6.0, 28.0, 28.0);
    self.reloadBtn.frame = NSMakeRect(pad + 32.0, 6.0, 28.0, 28.0);
    CGFloat titleX = pad + 68.0;
    CGFloat titleW = MAX(80.0, rightX - titleX);
    self.titleLabel.stringValue = [NSString stringWithFormat:@"遠隔ログイン代行 — %@", wsName];
    self.titleLabel.textColor = p.onSurface;
    self.titleLabel.toolTip = reason;
    CGFloat naturalTitleW = ceil([self.titleLabel.attributedStringValue size].width) + 6.0;
    CGFloat wsW = MIN(titleW, naturalTitleW);
    CGFloat naturalReasonW = reason.length > 0
        ? ceil([reason sizeWithAttributes:@{NSFontAttributeName: self.reasonLabel.font}].width) + 6.0
        : 0.0;
    BOOL reasonOnTopRow = (reason.length > 0 && (titleW - wsW - 10.0) >= naturalReasonW);
    if (reasonOnTopRow) {
        self.titleLabel.frame = NSMakeRect(titleX, 10.0, wsW, 20.0);
        self.reasonLabel.hidden = NO;
        self.reasonLabel.stringValue = reason;
        self.reasonLabel.toolTip = reason;
        self.reasonLabel.textColor = p.muted;
        self.reasonLabel.frame = NSMakeRect(titleX + wsW + 10.0, 12.0, titleW - wsW - 10.0, 16.0);
    } else {
        self.titleLabel.frame = NSMakeRect(titleX, 10.0, titleW, 20.0);
        self.reasonLabel.hidden = YES;
    }

    self.completeBtn.tier = completePrimary ? SSButtonTierPrimary : SSButtonTierSecondary;
    self.completeBtn.enabled = !busy;
    self.cancelBtn.enabled = !busy;
    self.closeBtn.enabled = YES;
    for (SSButton *b in @[self.backBtn, self.reloadBtn, self.completeBtn, self.cancelBtn, self.closeBtn]) {
        b.palette = p;
        [b setNeedsDisplay:YES];
    }

    // Row 2 of header: URL pill + optional multi-tab switcher
    NSArray<NSDictionary *> *tabs = [pane[@"tabs"] isKindOfClass:NSArray.class] ? pane[@"tabs"] : @[];
    CGFloat urlRight = width - pad;
    if (tabs.count > 1) {
        CGFloat popW = MIN(220.0, MAX(148.0, floor(width * 0.25)));
        self.tabPopup.hidden = NO;
        self.tabPopup.frame = NSMakeRect(urlRight - popW, 41.0, popW, 24.0);
        urlRight -= popW + 8.0;
        NSMutableArray<NSString *> *ids = [NSMutableArray arrayWithCapacity:tabs.count];
        [self.tabPopup removeAllItems];
        NSInteger activeIdx = 0;
        for (NSUInteger i = 0; i < tabs.count; i++) {
            NSDictionary *t = tabs[i];
            NSString *tid = [t[@"id"] isKindOfClass:NSString.class] ? t[@"id"] : @"";
            NSString *ttitle = [t[@"title"] isKindOfClass:NSString.class] && [t[@"title"] length] > 0
                ? t[@"title"]
                : ([t[@"url"] isKindOfClass:NSString.class] ? t[@"url"] : @"Tab");
            [ids addObject:tid];
            [self.tabPopup addItemWithTitle:[NSString stringWithFormat:@"タブ %lu: %@", (unsigned long)(i + 1), ttitle]];
            if ([t[@"is_active"] boolValue]) activeIdx = (NSInteger)i;
        }
        self.tabIds = ids;
        [self.tabPopup selectItemAtIndex:activeIdx];
    } else {
        self.tabPopup.hidden = YES;
        self.tabIds = @[];
    }
    self.urlPill.frame = NSMakeRect(pad, 41.0, MAX(120.0, urlRight - pad), 24.0);
    self.urlPill.fillColor = p.surfaceSunken;
    self.urlPill.boxBorderColor = p.borderSubtle;
    self.urlLabel.frame = NSMakeRect(8.0, 4.0, MAX(40.0, NSWidth(self.urlPill.frame) - 16.0), 16.0);
    self.urlLabel.font = [NSFont monospacedSystemFontOfSize:11.5 weight:NSFontWeightRegular];
    self.urlLabel.textColor = p.muted;
    if (!reasonOnTopRow && reason.length > 0) {
        NSString *combined = [NSString stringWithFormat:@"%@  ·  %@", urlStr, reason];
        self.urlLabel.stringValue = combined;
        NSMutableParagraphStyle *urlPara = [[NSMutableParagraphStyle alloc] init];
        urlPara.lineBreakMode = NSLineBreakByTruncatingTail;
        NSMutableAttributedString *urlAttr = [[NSMutableAttributedString alloc]
            initWithString:combined
                attributes:@{
                    NSFontAttributeName: [NSFont monospacedDigitSystemFontOfSize:11.5 weight:NSFontWeightRegular],
                    NSForegroundColorAttributeName: p.muted,
                    NSParagraphStyleAttributeName: urlPara,
                }];
        [urlAttr addAttribute:NSFontAttributeName
                        value:[NSFont monospacedSystemFontOfSize:11.5 weight:NSFontWeightRegular]
                        range:NSMakeRange(0, urlStr.length)];
        self.urlLabel.attributedStringValue = urlAttr;
    } else {
        self.urlLabel.stringValue = urlStr;
    }
    self.urlLabel.toolTip = self.urlLabel.stringValue;

    CGFloat curY = headerH;

    // Optional Bitwarden quick-send strip
    BOOL vaultUnlocked = [pane[@"vault_unlocked"] boolValue];
    NSArray<NSDictionary *> *cands = [pane[@"vault_candidates"] isKindOfClass:NSArray.class] ? pane[@"vault_candidates"] : @[];
    if (vaultUnlocked && cands.count > 0) {
        CGFloat vBarH = 40.0;
        self.vaultBar.hidden = NO;
        self.vaultBar.frame = NSMakeRect(0.0, curY, width, vBarH);
        self.vaultBar.fillColor = p.surfaceSubtle;
        self.vaultBar.bottomBorderColor = p.borderSubtle;

        CGFloat btnTotpW = 92.0;
        CGFloat btnPassW = 122.0;
        CGFloat btnUserW = 80.0;
        CGFloat vx = width - pad;
        self.sendTotpBtn.frame = NSMakeRect(vx - btnTotpW, 6.0, btnTotpW, 28.0);
        vx -= btnTotpW + 6.0;
        self.sendPassBtn.frame = NSMakeRect(vx - btnPassW, 6.0, btnPassW, 28.0);
        vx -= btnPassW + 6.0;
        self.sendUserBtn.frame = NSMakeRect(vx - btnUserW, 6.0, btnUserW, 28.0);
        vx -= btnUserW + 10.0;

        self.vaultLabel.frame = NSMakeRect(pad, 12.0, 68.0, 16.0);
        self.vaultLabel.textColor = p.muted;
        CGFloat popX = pad + 72.0;
        self.vaultPopup.frame = NSMakeRect(popX, 8.0, MAX(100.0, vx - popX), 24.0);

        NSString *selCid = [pane[@"selected_cipher_id"] isKindOfClass:NSString.class] ? pane[@"selected_cipher_id"] : @"";
        NSMutableArray<NSString *> *cids = [NSMutableArray arrayWithCapacity:cands.count];
        [self.vaultPopup removeAllItems];
        NSInteger selIdx = 0;
        NSDictionary *selCand = cands.firstObject;
        for (NSUInteger i = 0; i < cands.count; i++) {
            NSDictionary *c = cands[i];
            NSString *cid = [c[@"cipher_id"] isKindOfClass:NSString.class] ? c[@"cipher_id"] : @"";
            NSString *cname = [c[@"name"] isKindOfClass:NSString.class] ? c[@"name"] : @"Login";
            NSString *uhint = [c[@"username_hint"] isKindOfClass:NSString.class] ? c[@"username_hint"] : @"";
            NSString *label = uhint.length > 0 ? [NSString stringWithFormat:@"%@ (%@)", cname, uhint] : cname;
            [cids addObject:cid];
            [self.vaultPopup addItemWithTitle:label];
            if ([cid isEqualToString:selCid]) {
                selIdx = (NSInteger)i;
                selCand = c;
            }
        }
        self.vaultCipherIds = cids;
        if (cids.count > 0) {
            [self.vaultPopup selectItemAtIndex:selIdx];
            self.selectedCipherId = cids[(NSUInteger)selIdx];
        }
        self.sendUserBtn.enabled = !busy && self.selectedCipherId.length > 0;
        self.sendPassBtn.enabled = !busy && [selCand[@"has_password"] boolValue];
        self.sendTotpBtn.enabled = !busy && [selCand[@"has_totp"] boolValue];
        for (SSButton *b in @[self.sendUserBtn, self.sendPassBtn, self.sendTotpBtn]) {
            b.palette = p;
            [b setNeedsDisplay:YES];
        }
        curY += vBarH;
    } else {
        self.vaultBar.hidden = YES;
        self.vaultCipherIds = @[];
        self.selectedCipherId = nil;
    }

    // Optional error bar
    if (errStr.length > 0) {
        CGFloat errH = 28.0;
        self.errorBar.hidden = NO;
        self.errorBar.frame = NSMakeRect(0.0, curY, width, errH);
        self.errorBar.fillColor = p.dangerSubtle;
        self.errorLabel.frame = NSMakeRect(pad, 6.0, MAX(80.0, width - pad * 2.0), 16.0);
        self.errorLabel.stringValue = errStr;
        self.errorLabel.textColor = p.danger;
        curY += errH;
    } else {
        self.errorBar.hidden = YES;
    }

    // Footer auxiliary masked text input bar
    CGFloat auxH = 44.0;
    CGFloat screenH = MAX(120.0, height - curY - auxH);
    self.screenView.frame = NSMakeRect(0.0, curY, width, screenH);
    self.screenView.palette = p;
    self.screenView.viewportWidth = vw;
    self.screenView.viewportHeight = vh;

    BOOL sessionChanged = ![sid isEqualToString:(self.lastSessionId ?: @"")];
    if (sessionChanged) {
        self.lastSessionId = sid;
        self.lastFrameSeq = 0;
        self.hasRenderedFrame = NO;
        self.screenView.frameImage = nil;
        [self.screenView applyDomState:nil palette:p];
    }
    if (hasFrame && (!self.hasRenderedFrame || frameSeq != self.lastFrameSeq)) {
        size_t pngLen = 0;
        uint8_t *pngPtr = ss_rust_copy_remote_login_frame_png(self.windowId, &pngLen);
        if (pngPtr && pngLen > 0) {
            NSData *data = [NSData dataWithBytes:pngPtr length:pngLen];
            ss_rust_free_bytes(pngPtr, pngLen);
            NSImage *img = [[NSImage alloc] initWithData:data];
            if (img) {
                self.screenView.frameImage = img;
                self.lastFrameSeq = frameSeq;
                self.hasRenderedFrame = YES;
            }
        } else if (pngPtr) {
            ss_rust_free_bytes(pngPtr, pngLen);
        }
    }
    NSDictionary *domState = [pane[@"dom_state"] isKindOfClass:NSDictionary.class] ? pane[@"dom_state"] : nil;
    [self.screenView applyDomState:domState palette:p];
    [self.screenView setNeedsDisplay:YES];

    self.auxBar.frame = NSMakeRect(0.0, curY + screenH, width, auxH);
    self.auxBar.fillColor = p.surfaceSubtle;
    self.auxBar.topBorderColor = p.borderSubtle;
    self.auxLabel.frame = NSMakeRect(pad, 14.0, 56.0, 16.0);
    self.auxLabel.textColor = p.muted;
    CGFloat sendW = 64.0;
    CGFloat inputX = pad + 62.0;
    CGFloat inputW = MAX(120.0, width - inputX - sendW - pad - 8.0);
    self.auxInput.frame = NSMakeRect(inputX, 7.0, inputW, 30.0);
    [self.auxInput applyPalette:p];
    self.auxSendBtn.frame = NSMakeRect(inputX + inputW + 8.0, 7.0, sendW, 30.0);
    self.auxSendBtn.palette = p;
    self.auxSendBtn.enabled = !busy;
    [self.auxSendBtn setNeedsDisplay:YES];
}
@end

// --- Per-Workspace Browser Window Controller ---
@class SSSidebarDragGhostView, SSSidebarDropIndicatorView;
@interface SSBrowserWindowController : NSObject <NSWindowDelegate>
@property (nonatomic) uint64_t windowId;
@property (nonatomic, copy) NSString *workspaceUuid;
@property (nonatomic, strong) SSBrowserWindow *window;
@property (nonatomic, strong) SSRootContentView *rootView;
@property (nonatomic, strong) SSSurfaceBandView *toolbarView;
@property (nonatomic, strong) SSSurfaceBandView *sidebarView;
@property (nonatomic, strong) SSSurfaceBandView *sidebarHeaderView;
@property (nonatomic, strong) SSSurfaceBandView *sidebarFooterView;
@property (nonatomic, strong) SSTabScrollView *tabScrollView;
@property (nonatomic) BOOL isDraggingSidebarItem;
@property (nonatomic) BOOL updatingSidebarPreview;
@property (nonatomic, strong) SSSidebarRowView *dragSource;
@property (nonatomic, strong) SSSidebarDragGhostView *dragGhost;
@property (nonatomic, strong) SSSidebarDropIndicatorView *tabDropIndicatorView;
@property (nonatomic, strong) NSTimer *dragTimer;
@property (nonatomic) NSPoint dragPoint;
@property (nonatomic) CGFloat dragOffset;
@property (nonatomic, strong) NSDictionary *dragPreview;
@property (nonatomic, strong) NSDictionary *pendingSidebarViewModel;
@property (nonatomic, copy) NSArray<NSDictionary *> *sidebarLayoutSignature;
@property (nonatomic) BOOL pendingActiveTabChange;
- (void)dragRow:(SSSidebarRowView *)row toPoint:(NSPoint)point;
- (void)finishSidebarDrag:(BOOL)commit;
@property (nonatomic, strong) SSFlippedView *tabDocumentView;
@property (nonatomic, strong) NSScrollView *settingsScroll;
@property (nonatomic, strong) SSSettingsPaneView *settingsPane;
@property (nonatomic, strong) SSRemoteLoginPaneView *remoteLoginPane;
@property (nonatomic, strong) NSView *webViewContainer;
@property (nonatomic, strong) SSToastBannerView *toastView;
@property (nonatomic, strong) SSOverlayBackdropView *overlayBackdrop;

@property (nonatomic, strong) SSButton *backButton;
@property (nonatomic, strong) SSButton *forwardButton;
@property (nonatomic, strong) SSButton *reloadStopButton;
@property (nonatomic, strong) SSInputBoxView *addressBox;
@property (nonatomic, strong) SSButton *addressGoButton;
@property (nonatomic, strong) SSButton *addressCopyButton;
@property (nonatomic, strong) SSButton *addressShareButton;
@property (nonatomic, strong) SSButton *vaultButton;
@property (nonatomic, strong) SSButton *remoteLoginButton;
@property (nonatomic, strong) SSButton *downloadsButton;
@property (nonatomic, strong) SSButton *hamburgerButton;
@property (nonatomic, strong) SSButton *workspaceSelectButton;
@property (nonatomic, strong) SSButton *workspaceAddButton;
@property (nonatomic, strong) SSButton *addTabButton;

@property (nonatomic, strong) NSMutableArray<NSView *> *sidebarItemViews;
@property (nonatomic, strong) NSMutableArray<SSPopupWindowController *> *popupControllers;
@property (nonatomic, strong) SSWebView *pendingTab;
@property (nonatomic, copy) NSString *pendingOpener;
@property (nonatomic, strong) NSMutableDictionary<NSString *, SSTabWebViewEntry *> *liveWebViews;
@property (nonatomic, copy) NSArray<NSDictionary *> *syncedWorkspaces;
@property (nonatomic, copy) NSArray<NSDictionary *> *syncedStacks;
@property (nonatomic, copy) NSString *activeTabId;
@property (nonatomic, copy) NSString *syncedActiveTabId;
@property (nonatomic, copy) NSString *syncedAddressText;
@property (nonatomic, strong) SSPalette *palette;
@property (nonatomic, copy) NSString *renderedOverlayKind;
@property (nonatomic, copy) NSString *renderedOverlaySignature;

// Overlay input references preserved across background refreshes while the same sheet remains open.
@property (nonatomic, strong) SSInputBoxView *wsNameInput;
@property (nonatomic, strong) SSInputBoxView *wsFolderInput;
@property (nonatomic, strong) SSInputBoxView *vaultServerInput;
@property (nonatomic, strong) SSInputBoxView *vaultEmailInput;
@property (nonatomic, strong) SSInputBoxView *vaultPasswordInput;
@property (nonatomic, strong) SSInputBoxView *vaultTwoFactorInput;
@property (nonatomic, copy) NSString *cachedCustomServerDraft;
@property (nonatomic, strong) SSInputBoxView *vaultSearchInput;
@property (nonatomic, strong) SSInputBoxView *vaultGenLengthInput;
@property (nonatomic, strong) NSSlider *vaultGenLengthSlider;
@property (nonatomic, strong) NSArray<NSButton *> *vaultGenCheckboxes;
@property (nonatomic, strong) NSTextField *vaultGenDisplayLabel;
@property (nonatomic, strong) SSButton *vaultGenPrimaryButton;
@property (nonatomic, strong) SSInputBoxView *vaultEditorNameInput;
@property (nonatomic, strong) SSInputBoxView *vaultEditorUserInput;
@property (nonatomic, strong) SSInputBoxView *vaultEditorPasswordInput;
@property (nonatomic, strong) SSInputBoxView *vaultEditorTotpInput;
@property (nonatomic, strong) SSMultilineInputBoxView *vaultEditorUrisInput;
@property (nonatomic, strong) NSPopUpButton *vaultEditorFolderPopup;
@property (nonatomic, copy) NSString *vaultEditorCipherId;
@property (nonatomic, copy) NSArray<NSString *> *vaultEditorFolderIds;
@property (nonatomic) uint64_t vaultEditorLastRevision;
@property (nonatomic, copy) NSString *vaultManageLastMode;
@property (nonatomic, strong) NSArray<NSView *> *vaultManageKeyLoopViews;
@property (nonatomic, strong) SSButton *vaultEditorSaveButton;
@property (nonatomic, strong) SSButton *vaultEditorDeleteButton;
@property (nonatomic, strong) SSButton *vaultEditorGenButton;
@property (nonatomic) BOOL suppressCloseCallback;
@property (nonatomic) BOOL suppressGeometryCallbacks;
@property (nonatomic) BOOL restoredOnInactiveSpace;
@property (nonatomic) BOOL requestedMakeKey;

- (instancetype)initWithWindowId:(uint64_t)winId
                   workspaceUuid:(NSString *)wsUuid
                            rect:(NSRect)contentRect
                     displayUuid:(NSString *)displayUuid
                         spaceId:(uint64_t)spaceId
                       spaceUuid:(NSString *)spaceUuid
                         makeKey:(BOOL)makeKey;
- (void)reportPlacementSyncUI:(BOOL)syncUI scheduleFlush:(BOOL)scheduleFlush;
- (void)syncWithViewModel:(NSDictionary *)vm;
- (void)destroyAllWebViews;
- (void)attachView:(SSWebView *)wv entry:(SSTabWebViewEntry *)entry;
- (WKWebView *)createChildFrom:(WKWebView *)source configuration:(WKWebViewConfiguration *)configuration
                        action:(WKNavigationAction *)action features:(WKWindowFeatures *)features;
- (void)destroyWebViewForTabId:(NSString *)tabUuid;
- (NSMenu *)buildWorkspaceSelectMenu;
- (NSMenu *)buildWorkspaceActionMenu;
@end

// Global map of live `WindowId -> SSBrowserWindowController`.
static NSMutableDictionary<NSNumber *, SSBrowserWindowController *> *gWindows;

static BOOL ssCancelSidebarDrag(uint64_t windowId) {
    SSBrowserWindowController *ctrl = gWindows[@(windowId)];
    if (!ctrl.isDraggingSidebarItem) return NO;
    [ctrl finishSidebarDrag:NO];
    return YES;
}

static NSInteger ssSidebarStep(NSEvent *event) {
    if (ssModifierBitsFromNSEventFlags(event.modifierFlags) != 0x04) return 0;
    NSString *chars = event.charactersIgnoringModifiers;
    if (chars.length != 1) return 0;
    unichar key = [chars characterAtIndex:0];
    return key == NSUpArrowFunctionKey ? -1 : key == NSDownArrowFunctionKey ? 1 : 0;
}

static SSTabRowView *ssFindTabRowView(SSBrowserWindowController *ctrl, NSString *tabId);
static SSStackHeaderView *ssFindStackHeaderView(SSBrowserWindowController *ctrl, NSString *stackId);

@implementation SSSidebarRowView
- (void)mouseDown:(NSEvent *)event {
    if (event.modifierFlags & NSEventModifierFlagControl) {
        [super mouseDown:event];
        return;
    }
    // Keep the pressed view alive across title updates even before the drag threshold.
    self.ownerController.dragSource = self;
    self.pressPoint = event.locationInWindow;
    self.canDrag = YES;
    if ([self isKindOfClass:SSTabRowView.class]) {
        SSTabRowView *tab = (SSTabRowView *)self;
        NSPoint local = [self convertPoint:self.pressPoint fromView:nil];
        self.canDrag = tab.isPinnedTab || !NSPointInRect(local, tab.closeHitRect);
    }
}

- (void)mouseDragged:(NSEvent *)event {
    if (self.ownerController.dragSource != self || !self.canDrag || !self.window) return;
    NSPoint point = event.locationInWindow;
    SSBrowserWindowController *owner = self.ownerController;
    if (!owner.isDraggingSidebarItem && hypot(point.x - self.pressPoint.x, point.y - self.pressPoint.y) < 4.0) return;
    [owner dragRow:self toPoint:point];
}

- (void)mouseUp:(NSEvent *)event {
    SSBrowserWindowController *owner = self.ownerController;
    if (owner.dragSource != self) return;
    if (owner.isDraggingSidebarItem) {
        [owner dragRow:self toPoint:event.locationInWindow];
        [owner finishSidebarDrag:YES];
    } else {
        owner.dragSource = nil;
        [self handleClick:event];
        if (owner.pendingSidebarViewModel) [owner syncWithViewModel:owner.pendingSidebarViewModel];
    }
}

- (void)handleClick:(NSEvent *)event { (void)event; }

- (instancetype)initWithFrame:(NSRect)frameRect {
    self = [super initWithFrame:frameRect];
    if (self) {
        self.clipsToBounds = NO;
    }
    return self;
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

- (BOOL)becomeFirstResponder {
    [self setNeedsDisplay:YES];
    return [super becomeFirstResponder];
}

- (BOOL)resignFirstResponder {
    [self setNeedsDisplay:YES];
    return [super resignFirstResponder];
}

- (void)keyDown:(NSEvent *)event {
    NSEventModifierFlags flags = event.modifierFlags & NSEventModifierFlagDeviceIndependentFlagsMask;
    BOOL hasCmdOrCtrlOrAlt =
        (flags & (NSEventModifierFlagCommand | NSEventModifierFlagControl | NSEventModifierFlagOption)) != 0;
    if (!hasCmdOrCtrlOrAlt && event.keyCode == 48) {
        if ((flags & NSEventModifierFlagShift) != 0) {
            [self.window selectPreviousKeyView:self];
        } else {
            [self.window selectNextKeyView:self];
        }
        return;
    }
    [super keyDown:event];
}

- (void)drawFocusRingWithPalette:(SSPalette *)p {
    if (self.window.firstResponder == self && !self.ownerController.isDraggingSidebarItem) {
        NSBezierPath *ring = [NSBezierPath bezierPathWithRoundedRect:NSInsetRect(self.bounds, -1.5, -1.5)
                                                             xRadius:7.5
                                                             yRadius:7.5];
        ring.lineWidth = 2.0;
        [p.primary setStroke];
        [ring stroke];
    }
}

@end

static NSImage *ssCachedFavicon(id path) {
    if (![path isKindOfClass:NSString.class]) return nil;
    static NSCache<NSString *, NSImage *> *cache;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        cache = [NSCache new];
        cache.countLimit = 256;
    });
    NSImage *image = [cache objectForKey:path];
    if (!image) {
        NSData *data = [NSData dataWithContentsOfFile:path];
        NSBitmapImageRep *rep = data ? [NSBitmapImageRep imageRepWithData:data] : nil;
        if (!rep || !rep.CGImage) return nil;
        image = [[NSImage alloc] initWithCGImage:rep.CGImage size:NSMakeSize(16, 16)];
        [cache setObject:image forKey:path];
    }
    return image;
}

static void ssDrawFavicon(NSImage *image, NSRect slot, NSColor *muted) {
    if (image) {
        [NSGraphicsContext saveGraphicsState];
        [[NSBezierPath bezierPathWithRoundedRect:slot xRadius:3 yRadius:3] addClip];
        [image drawInRect:slot fromRect:NSZeroRect operation:NSCompositingOperationSourceOver
                 fraction:1 respectFlipped:YES hints:nil];
        [NSGraphicsContext restoreGraphicsState];
        return;
    }
    NSRect globe = NSInsetRect(slot, 1.5, 1.5);
    NSBezierPath *path = [NSBezierPath bezierPathWithOvalInRect:globe];
    [path appendBezierPathWithOvalInRect:NSInsetRect(globe, 3.5, 0)];
    [path moveToPoint:NSMakePoint(NSMinX(globe), NSMidY(globe))];
    [path lineToPoint:NSMakePoint(NSMaxX(globe), NSMidY(globe))];
    path.lineWidth = 1.2;
    [muted setStroke];
    [path stroke];
}

@interface SSSidebarDragGhostView : SSSurfaceBandView
@property (nonatomic, strong) SSSidebarRowView *source;
@end

@implementation SSSidebarDragGhostView
- (NSView *)hitTest:(NSPoint)point { (void)point; return nil; }

- (void)drawRect:(NSRect)dirtyRect {
    [super drawRect:dirtyRect];
    SSPalette *palette = self.source.palette;
    NSRect icon = NSMakeRect(9, NSMidY(self.bounds) - 8, 16, 16);
    if ([self.source isKindOfClass:SSTabRowView.class]) {
        ssDrawFavicon(((SSTabRowView *)self.source).favicon, icon, palette.muted);
    } else {
        BOOL collapsed = ((SSStackHeaderView *)self.source).isCollapsed;
        ssDrawVectorIcon(collapsed ? SSIconChevronRight : SSIconChevronDown, icon, palette.muted);
    }
    NSMutableParagraphStyle *style = [[NSMutableParagraphStyle alloc] init];
    style.lineBreakMode = NSLineBreakByTruncatingTail;
    NSDictionary *attrs = @{
        NSFontAttributeName: [NSFont systemFontOfSize:13 weight:NSFontWeightMedium],
        NSForegroundColorAttributeName: palette.onSurface,
        NSParagraphStyleAttributeName: style
    };
    NSString *title = self.source.titleText;
    CGFloat height = [title sizeWithAttributes:attrs].height;
    [title drawInRect:NSMakeRect(33, (NSHeight(self.bounds) - height) / 2, NSWidth(self.bounds) - 41, height)
       withAttributes:attrs];
}
@end

@interface SSSidebarDropIndicatorView : NSView
@property (nonatomic, strong) NSColor *color;
@property (nonatomic) CGFloat cornerRadius;
@end

@implementation SSSidebarDropIndicatorView
- (NSView *)hitTest:(NSPoint)point { (void)point; return nil; }
- (void)drawRect:(NSRect)dirtyRect {
    (void)dirtyRect;
    [self.color setFill];
    [[NSBezierPath bezierPathWithRoundedRect:self.bounds xRadius:self.cornerRadius yRadius:self.cornerRadius] fill];
}
@end

@implementation SSTabRowView {
    NSTrackingArea *_trackingArea;
}

- (NSRect)closeHitRect {
    CGFloat sz = 24.0;
    return NSMakeRect(self.bounds.size.width - sz - 3.0, (self.bounds.size.height - sz) * 0.5, sz, sz);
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
    self.closeHovered = !self.isPinnedTab && NSPointInRect(pt, [self closeHitRect]);
    [self setNeedsDisplay:YES];
}

- (void)mouseMoved:(NSEvent *)event {
    if (self.isPinnedTab) {
        return;
    }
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

- (void)handleClick:(NSEvent *)event {
    if ((event.modifierFlags & NSEventModifierFlagControl) != 0) {
        return;
    }
    NSPoint pt = [self convertPoint:event.locationInWindow fromView:nil];
    if (!NSPointInRect(pt, self.bounds)) {
        return;
    }
    if (!self.isPinnedTab && NSPointInRect(pt, [self closeHitRect])) {
        if (self.onClose && self.tabId) {
            self.onClose(self.tabId);
        }
    } else if (self.onSelect && self.tabId) {
        self.onSelect(self.tabId);
    }
}

- (void)keyDown:(NSEvent *)event {
    NSInteger delta = ssSidebarStep(event);
    if (delta) {
        if (!self.ownerController.isDraggingSidebarItem) {
            ss_rust_on_move_tab_by_step(self.ownerController.windowId, self.tabId.UTF8String, delta);
        }
        return;
    }
    NSString *chars = event.charactersIgnoringModifiers ?: @"";
    if ([chars isEqualToString:@" "] || [chars isEqualToString:@"\r"]) {
        if (self.onSelect && self.tabId) {
            self.onSelect(self.tabId);
        }
        return;
    }
    [super keyDown:event];
}

- (NSMenu *)buildContextMenu {
    NSMenu *menu = [[NSMenu alloc] initWithTitle:@"TabContextMenu"];
    menu.autoenablesItems = NO;
    if (self.window.appearance) {
        menu.appearance = self.window.appearance;
    }

    NSMenuItem *pinItem = [[NSMenuItem alloc] initWithTitle:(self.isPinnedTab ? @"タブの固定を解除" : @"タブを固定")
                                                     action:@selector(ctxTogglePin:)
                                              keyEquivalent:@""];
    pinItem.target = self.ownerController;
    pinItem.representedObject = self.tabId;
    [menu addItem:pinItem];
    [menu addItem:[NSMenuItem separatorItem]];

    if (!self.isPinnedTab) {
        BOOL inStack = (self.stackId.length > 0);
        NSMenuItem *createStackItem = [[NSMenuItem alloc]
            initWithTitle:(inStack ? @"新しいタブスタックへ移動" : @"新しいタブスタックを作成")
                   action:@selector(ctxCreateOrMoveNewStack:)
            keyEquivalent:@""];
        createStackItem.target = self.ownerController;
        createStackItem.representedObject = self.tabId;
        [menu addItem:createStackItem];

        NSArray<NSDictionary *> *allStacks = self.ownerController.syncedStacks ?: @[];
        NSMutableArray<NSDictionary *> *otherStacks = [NSMutableArray array];
        for (NSDictionary *st in allStacks) {
            NSString *sid = [st[@"id"] isKindOfClass:[NSString class]] ? st[@"id"] : @"";
            if (sid.length > 0 && ![sid isEqualToString:(self.stackId ?: @"")]) {
                [otherStacks addObject:st];
            }
        }
        if (otherStacks.count > 0) {
            NSMenuItem *moveRoot = [[NSMenuItem alloc] initWithTitle:@"既存のタブスタックへ移動"
                                                              action:nil
                                                       keyEquivalent:@""];
            NSMenu *sub = [[NSMenu alloc] initWithTitle:@"既存のタブスタックへ移動"];
            sub.autoenablesItems = NO;
            for (NSDictionary *st in otherStacks) {
                NSString *sid = st[@"id"] ?: @"";
                NSString *stTitle = [st[@"title"] isKindOfClass:[NSString class]] ? st[@"title"] : @"タブスタック";
                NSInteger stCount = [st[@"tab_count"] integerValue];
                NSString *label = [NSString stringWithFormat:@"%@ (%ld)", stTitle, (long)stCount];
                NSMenuItem *subItem = [[NSMenuItem alloc] initWithTitle:label
                                                                 action:@selector(ctxMoveToExistingStack:)
                                                          keyEquivalent:@""];
                subItem.target = self.ownerController;
                subItem.representedObject = @{@"tab_id": self.tabId ?: @"", @"stack_id": sid};
                [sub addItem:subItem];
            }
            moveRoot.submenu = sub;
            [menu addItem:moveRoot];
        }

        if (inStack) {
            NSMenuItem *openInStackItem = [[NSMenuItem alloc] initWithTitle:@"スタック内に新規タブを開く"
                                                                     action:@selector(ctxOpenNewTabInStack:)
                                                              keyEquivalent:@""];
            openInStackItem.target = self.ownerController;
            openInStackItem.representedObject = self.stackId;
            [menu addItem:openInStackItem];

            NSMenuItem *detachItem = [[NSMenuItem alloc] initWithTitle:@"タブスタックから外す"
                                                                action:@selector(ctxRemoveFromStack:)
                                                         keyEquivalent:@""];
            detachItem.target = self.ownerController;
            detachItem.representedObject = self.tabId;
            [menu addItem:detachItem];

            NSMenuItem *ungroupItem = [[NSMenuItem alloc] initWithTitle:@"タブスタックを解除"
                                                                 action:@selector(ctxUngroupStack:)
                                                          keyEquivalent:@""];
            ungroupItem.target = self.ownerController;
            ungroupItem.representedObject = self.stackId;
            [menu addItem:ungroupItem];
        }
        [menu addItem:[NSMenuItem separatorItem]];
    }

    NSMenu *destinations = [[NSMenu alloc] initWithTitle:@"別のワークスペースに送る"];
    destinations.autoenablesItems = NO;
    for (NSDictionary *ws in self.ownerController.syncedWorkspaces) {
        if ([ws[@"is_current_window"] boolValue]) continue;
        NSString *targetWsId = ws[@"id"];
        NSMenuItem *item = [destinations addItemWithTitle:ws[@"name"]
                                                  action:@selector(ctxMoveTabToWorkspace:)
                                           keyEquivalent:@""];
        item.target = self.ownerController;
        item.representedObject = @[self.tabId, targetWsId];
    }
    if (destinations.numberOfItems > 0) {
        NSMenuItem *move = [menu addItemWithTitle:destinations.title action:nil keyEquivalent:@""];
        move.submenu = destinations;
        [menu addItem:[NSMenuItem separatorItem]];
    }

    NSMenuItem *reloadItem = [[NSMenuItem alloc] initWithTitle:@"タブを再読み込み"
                                                        action:@selector(ctxReloadTab:)
                                                 keyEquivalent:@""];
    reloadItem.target = self.ownerController;
    reloadItem.representedObject = self.tabId;
    [menu addItem:reloadItem];

    NSMenuItem *closeItem = [[NSMenuItem alloc] initWithTitle:@"タブを閉じる"
                                                       action:@selector(ctxCloseTab:)
                                                keyEquivalent:@""];
    closeItem.target = self.ownerController;
    closeItem.representedObject = self.tabId;
    [menu addItem:closeItem];
    return menu;
}

- (NSMenu *)menuForEvent:(NSEvent *)event {
    (void)event;
    return [self buildContextMenu];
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

        NSBezierPath *accent = [NSBezierPath bezierPath];
        accent.lineWidth = 2.5;
        accent.lineCapStyle = NSLineCapStyleRound;
        [accent moveToPoint:NSMakePoint(2.0, 7.0)];
        [accent lineToPoint:NSMakePoint(2.0, MAX(7.0, self.bounds.size.height - 7.0))];
        [p.primary setStroke];
        [accent stroke];
    } else if (self.hovered) {
        [p.hover setFill];
        [pill fill];
    }

    [self drawFocusRingWithPalette:p];

    // The row frame already includes the stack indentation.
    NSRect slot = NSMakeRect(9, NSMidY(self.bounds) - 8, 16, 16);
    ssDrawFavicon(self.favicon, slot, p.muted);
    CGFloat leftX = NSMaxX(slot) + 8;
    NSRect closeBox = [self closeHitRect];
    CGFloat textRight = NSMinX(closeBox) - 4;
    if (self.isPinnedTab) {
        ssDrawVectorIcon(SSIconPin, NSInsetRect(closeBox, 6, 6), p.muted);
    } else {
        if (self.closeHovered) {
            NSBezierPath *closeBg = [NSBezierPath bezierPathWithRoundedRect:closeBox xRadius:4.0 yRadius:4.0];
            [p.hover setFill];
            [closeBg fill];
        }
        NSRect closeIconRect = NSInsetRect(closeBox, 6.5, 6.5);
        ssDrawVectorIcon(SSIconClose, closeIconRect, self.isActiveTab ? p.onSurface : p.muted);
    }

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

@implementation SSStackHeaderView {
    NSTrackingArea *_trackingArea;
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
    [self setNeedsDisplay:YES];
}

- (void)handleClick:(NSEvent *)event {
    if ((event.modifierFlags & NSEventModifierFlagControl) != 0) {
        return;
    }
    NSPoint pt = [self convertPoint:event.locationInWindow fromView:nil];
    if (!NSPointInRect(pt, self.bounds)) {
        return;
    }
    SSBrowserWindowController *owner = self.ownerController;
    if (owner && self.stackId.length > 0) {
        ss_rust_on_stack_toggle_collapsed(owner.windowId, self.stackId.UTF8String);
    }
}

- (void)keyDown:(NSEvent *)event {
    NSInteger delta = ssSidebarStep(event);
    if (delta) {
        if (!self.ownerController.isDraggingSidebarItem) {
            ss_rust_on_move_stack_by_step(self.ownerController.windowId, self.stackId.UTF8String, delta);
        }
        return;
    }
    NSString *chars = event.charactersIgnoringModifiers ?: @"";
    if ([chars isEqualToString:@" "] || [chars isEqualToString:@"\r"]) {
        SSBrowserWindowController *owner = self.ownerController;
        if (owner && self.stackId.length > 0) {
            ss_rust_on_stack_toggle_collapsed(owner.windowId, self.stackId.UTF8String);
        }
        return;
    }
    [super keyDown:event];
}

- (NSMenu *)buildContextMenu {
    NSMenu *menu = [[NSMenu alloc] initWithTitle:@"StackContextMenu"];
    menu.autoenablesItems = NO;
    if (self.window.appearance) {
        menu.appearance = self.window.appearance;
    }

    NSMenuItem *collapseItem = [[NSMenuItem alloc]
        initWithTitle:(self.isCollapsed ? @"タブスタックを展開" : @"タブスタックを折りたたむ")
               action:@selector(ctxToggleCollapsed:)
        keyEquivalent:@""];
    collapseItem.target = self.ownerController;
    collapseItem.representedObject = self.stackId;
    [menu addItem:collapseItem];

    NSMenuItem *openItem = [[NSMenuItem alloc] initWithTitle:@"スタック内に新規タブを開く"
                                                      action:@selector(ctxOpenNewTabInStack:)
                                               keyEquivalent:@""];
    openItem.target = self.ownerController;
    openItem.representedObject = self.stackId;
    [menu addItem:openItem];

    NSMenuItem *ungroupItem = [[NSMenuItem alloc] initWithTitle:@"タブスタックを解除"
                                                         action:@selector(ctxUngroupStack:)
                                                  keyEquivalent:@""];
    ungroupItem.target = self.ownerController;
    ungroupItem.representedObject = self.stackId;
    [menu addItem:ungroupItem];

    [menu addItem:[NSMenuItem separatorItem]];

    NSMenuItem *closeAllItem = [[NSMenuItem alloc] initWithTitle:@"スタック内のタブをすべて閉じる"
                                                          action:@selector(ctxCloseAllStackTabs:)
                                                   keyEquivalent:@""];
    closeAllItem.target = self.ownerController;
    closeAllItem.representedObject = self.stackId;
    [menu addItem:closeAllItem];
    return menu;
}

- (NSMenu *)menuForEvent:(NSEvent *)event {
    (void)event;
    return [self buildContextMenu];
}

- (void)drawRect:(NSRect)dirtyRect {
    (void)dirtyRect;
    SSPalette *p = self.palette;
    if (!p) {
        return;
    }
    BOOL activeCollapsed = (self.isCollapsed && self.containsActiveTab);
    NSRect box = NSInsetRect(self.bounds, 0.5, 0.5);
    NSBezierPath *bgPath = [NSBezierPath bezierPathWithRoundedRect:box xRadius:6.0 yRadius:6.0];
    if (activeCollapsed) {
        [p.primarySubtle setFill];
        [bgPath fill];
        if (self.hovered) {
            [p.hover setFill];
            [bgPath fill];
        }
        [p.primary setStroke];
        bgPath.lineWidth = 1.0;
        [bgPath stroke];

        NSBezierPath *accent = [NSBezierPath bezierPath];
        accent.lineWidth = 2.5;
        accent.lineCapStyle = NSLineCapStyleRound;
        [accent moveToPoint:NSMakePoint(2.0, 6.0)];
        [accent lineToPoint:NSMakePoint(2.0, MAX(6.0, self.bounds.size.height - 6.0))];
        [p.primary setStroke];
        [accent stroke];
    } else {
        [p.surfaceSubtle setFill];
        [bgPath fill];
        if (self.hovered) {
            [p.hover setFill];
            [bgPath fill];
        }
        [p.borderSubtle setStroke];
        bgPath.lineWidth = 1.0;
        [bgPath stroke];
    }

    [self drawFocusRingWithPalette:p];

    CGFloat chevSz = 13.0;
    NSRect chevRect = NSMakeRect(7.0, (self.bounds.size.height - chevSz) * 0.5, chevSz, chevSz);
    ssDrawVectorIcon(self.isCollapsed ? SSIconChevronRight : SSIconChevronDown,
                     chevRect,
                     self.containsActiveTab ? p.onSurface : p.muted);

    NSString *countStr = [NSString stringWithFormat:@"%ld", (long)self.tabCount];
    NSDictionary *badgeAttrs = @{
        NSFontAttributeName: [NSFont monospacedDigitSystemFontOfSize:11.0 weight:NSFontWeightMedium],
        NSForegroundColorAttributeName: activeCollapsed ? p.primary : p.muted,
    };
    NSSize countSz = [countStr sizeWithAttributes:badgeAttrs];
    CGFloat badgeW = MAX(22.0, ceil(countSz.width) + 12.0);
    CGFloat badgeH = 18.0;
    NSRect badgeRect = NSMakeRect(
        self.bounds.size.width - badgeW - 6.0,
        (self.bounds.size.height - badgeH) * 0.5,
        badgeW,
        badgeH
    );
    NSBezierPath *badgePath = [NSBezierPath bezierPathWithRoundedRect:NSInsetRect(badgeRect, 0.5, 0.5)
                                                              xRadius:badgeH * 0.5
                                                              yRadius:badgeH * 0.5];
    [p.surfaceSunken setFill];
    [badgePath fill];
    [(activeCollapsed ? p.primary : p.borderSubtle) setStroke];
    badgePath.lineWidth = 1.0;
    [badgePath stroke];
    NSRect countTextRect = NSMakeRect(
        badgeRect.origin.x + (badgeW - countSz.width) * 0.5,
        badgeRect.origin.y + (badgeH - countSz.height) * 0.5,
        countSz.width,
        countSz.height
    );
    [countStr drawInRect:countTextRect withAttributes:badgeAttrs];

    CGFloat leftX = NSMaxX(chevRect) + 5.0;
    CGFloat rightLimit = badgeRect.origin.x - 6.0;
    if (rightLimit > leftX && self.titleText.length > 0) {
        NSMutableParagraphStyle *para = [[NSMutableParagraphStyle alloc] init];
        para.lineBreakMode = NSLineBreakByTruncatingTail;
        NSDictionary *titleAttrs = @{
            NSFontAttributeName: [NSFont systemFontOfSize:12.5 weight:NSFontWeightSemibold],
            NSForegroundColorAttributeName: p.onSurface,
            NSParagraphStyleAttributeName: para,
        };
        NSSize titleSz = [self.titleText sizeWithAttributes:titleAttrs];
        NSRect titleRect = NSMakeRect(
            leftX,
            (self.bounds.size.height - titleSz.height) * 0.5,
            rightLimit - leftX,
            titleSz.height
        );
        [self.titleText drawInRect:titleRect withAttributes:titleAttrs];
    }
}
@end

static NSString *ssLiveOpenerOrActiveTab(SSBrowserWindowController *owner, NSString *opener) {
    return opener.length && owner.liveWebViews[opener] ? opener : owner.activeTabId;
}

static NSString *ssPromisedDropsRootDir(void) {
    return [NSTemporaryDirectory() stringByAppendingPathComponent:@"starstream-promised-drops"];
}

static BOOL ssPasteboardHasOnlyFilePromises(NSPasteboard *pb) {
    if (!pb) return NO;
    if (![pb canReadObjectForClasses:@[NSFilePromiseReceiver.class] options:nil]) {
        return NO;
    }
    NSArray *fileURLs = [pb readObjectsForClasses:@[NSURL.class]
                                          options:@{NSPasteboardURLReadingFileURLsOnlyKey: @YES}];
    return fileURLs.count == 0;
}

@interface SSSyntheticDraggingInfo : NSObject <NSDraggingInfo>
@property (nonatomic, strong) NSWindow *destinationWindow;
@property (nonatomic) NSPoint location;
@property (nonatomic) NSDragOperation sourceMask;
@property (nonatomic, strong) NSPasteboard *pasteboard;
@property (nonatomic) NSInteger sequenceNumber;
@property NSDraggingFormation draggingFormation;
@property BOOL animatesToDestination;
@property NSInteger numberOfValidItemsForDrop;
@property (nonatomic, copy) NSArray<NSFilePromiseProvider *> *smokePromiseProviders;
- (instancetype)initWithWindow:(NSWindow *)window
                      location:(NSPoint)location
                    sourceMask:(NSDragOperation)sourceMask
                    pasteboard:(NSPasteboard *)pasteboard
                     itemCount:(NSInteger)itemCount;
@end

@implementation SSSyntheticDraggingInfo
- (instancetype)initWithWindow:(NSWindow *)window
                      location:(NSPoint)location
                    sourceMask:(NSDragOperation)sourceMask
                    pasteboard:(NSPasteboard *)pasteboard
                     itemCount:(NSInteger)itemCount {
    self = [super init];
    if (self) {
        static NSInteger sSequence = 1;
        _destinationWindow = window;
        _location = location;
        _sourceMask = sourceMask;
        _pasteboard = pasteboard;
        _sequenceNumber = ++sSequence;
        _draggingFormation = NSDraggingFormationNone;
        _animatesToDestination = NO;
        _numberOfValidItemsForDrop = itemCount;
    }
    return self;
}

- (NSWindow *)draggingDestinationWindow { return self.destinationWindow; }
- (NSDragOperation)draggingSourceOperationMask { return self.sourceMask; }
- (NSPoint)draggingLocation { return self.location; }
- (NSPoint)draggedImageLocation { return self.location; }
- (NSPasteboard *)draggingPasteboard { return self.pasteboard; }
- (id)draggingSource { return nil; }
- (NSInteger)draggingSequenceNumber { return self.sequenceNumber; }
- (void)slideDraggedImageTo:(NSPoint)screenPoint { (void)screenPoint; }
- (NSSpringLoadingHighlight)springLoadingHighlight { return NSSpringLoadingHighlightNone; }
- (void)resetSpringLoading {}

#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
- (NSImage *)draggedImage { return nil; }
- (NSArray<NSString *> *)namesOfPromisedFilesDroppedAtDestination:(NSURL *)dropDestination {
    (void)dropDestination;
    return @[];
}
#pragma clang diagnostic pop

- (void)enumerateDraggingItemsWithOptions:(NSDraggingItemEnumerationOptions)enumOpts
                                  forView:(NSView *)view
                                  classes:(NSArray<Class> *)classArray
                            searchOptions:(NSDictionary<NSPasteboardReadingOptionKey, id> *)searchOptions
                               usingBlock:(void (NS_NOESCAPE ^)(NSDraggingItem *draggingItem, NSInteger idx, BOOL *stop))block {
    (void)enumOpts;
    (void)view;
    if (!block || !self.pasteboard) return;
    NSArray *objects = [self.pasteboard readObjectsForClasses:classArray options:searchOptions];
    NSInteger idx = 0;
    BOOL stop = NO;
    for (id obj in objects) {
        if ([obj conformsToProtocol:@protocol(NSPasteboardWriting)]) {
            NSDraggingItem *item = [[NSDraggingItem alloc] initWithPasteboardWriter:obj];
            block(item, idx, &stop);
            idx += 1;
            if (stop) break;
        }
    }
}
@end

@implementation SSWebView

- (instancetype)initWithFrame:(NSRect)frame configuration:(WKWebViewConfiguration *)configuration {
    self = [super initWithFrame:frame configuration:configuration];
    if (self) {
        NSMutableArray<NSPasteboardType> *types = [NSMutableArray arrayWithArray:(self.registeredDraggedTypes ?: @[])];
        NSMutableSet<NSPasteboardType> *seen = [NSMutableSet setWithArray:types];
        void (^addType)(NSPasteboardType) = ^(NSPasteboardType type) {
            if (type.length > 0 && ![seen containsObject:type]) {
                [seen addObject:type];
                [types addObject:type];
            }
        };
        addType(NSPasteboardTypeFileURL);
        for (NSPasteboardType type in [NSFilePromiseReceiver readableDraggedTypes]) {
            addType(type);
        }
        [self registerForDraggedTypes:types];
    }
    return self;
}

- (void)ssFinishForwardResolvedFileDrop:(id<NSDraggingInfo>)syntheticInfo {
    [super draggingUpdated:syntheticInfo];
    [super prepareForDragOperation:syntheticInfo];
    [super performDragOperation:syntheticInfo];
    [super concludeDragOperation:syntheticInfo];
}

- (void)forwardResolvedFileDropWithDraggingInfo:(id<NSDraggingInfo>)syntheticInfo
                                     pasteboard:(NSPasteboard *)tempPb {
    [super draggingEntered:syntheticInfo];
    __weak SSWebView *weakSelf = self;
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(120 * NSEC_PER_MSEC)),
                   dispatch_get_main_queue(), ^{
        SSWebView *strongSelf = weakSelf;
        if (strongSelf && strongSelf.window) {
            [strongSelf ssFinishForwardResolvedFileDrop:syntheticInfo];
        }
        // Keep the unique pasteboard alive briefly so WebContent finishes reading the dropped URLs.
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(200 * NSEC_PER_MSEC)),
                       dispatch_get_main_queue(), ^{
            [tempPb releaseGlobally];
        });
    });
}

- (NSDragOperation)draggingEntered:(id<NSDraggingInfo>)sender {
    if (ssPasteboardHasOnlyFilePromises(sender.draggingPasteboard)) {
        return NSDragOperationCopy;
    }
    return [super draggingEntered:sender];
}

- (NSDragOperation)draggingUpdated:(id<NSDraggingInfo>)sender {
    if (ssPasteboardHasOnlyFilePromises(sender.draggingPasteboard)) {
        return NSDragOperationCopy;
    }
    return [super draggingUpdated:sender];
}

- (void)draggingExited:(id<NSDraggingInfo>)sender {
    if (ssPasteboardHasOnlyFilePromises(sender.draggingPasteboard)) {
        return;
    }
    [super draggingExited:sender];
}

- (BOOL)prepareForDragOperation:(id<NSDraggingInfo>)sender {
    if (ssPasteboardHasOnlyFilePromises(sender.draggingPasteboard)) {
        return YES;
    }
    return [super prepareForDragOperation:sender];
}

- (BOOL)performDragOperation:(id<NSDraggingInfo>)sender {
    if (!ssPasteboardHasOnlyFilePromises(sender.draggingPasteboard)) {
        return [super performDragOperation:sender];
    }
    NSArray<NSFilePromiseReceiver *> *receivers =
        [sender.draggingPasteboard readObjectsForClasses:@[NSFilePromiseReceiver.class] options:nil];
    if (receivers.count == 0) {
        return NO;
    }
    NSString *destPath = [ssPromisedDropsRootDir() stringByAppendingPathComponent:NSUUID.UUID.UUIDString];
    NSError *dirError = nil;
    if (![NSFileManager.defaultManager createDirectoryAtPath:destPath
                                 withIntermediateDirectories:YES
                                                  attributes:nil
                                                       error:&dirError]) {
        return NO;
    }
    NSURL *destDirURL = [NSURL fileURLWithPath:destPath isDirectory:YES];
    NSWindow *destWindow = sender.draggingDestinationWindow ?: self.window;
    NSPoint dropLocation = sender.draggingLocation;
    NSDragOperation sourceMask = sender.draggingSourceOperationMask ?: NSDragOperationCopy;

    NSArray<NSFilePromiseProvider *> *smokeProviders = nil;
    if (gBackgroundSmokeMode && [sender isKindOfClass:SSSyntheticDraggingInfo.class]) {
        NSArray<NSFilePromiseProvider *> *candidate = ((SSSyntheticDraggingInfo *)sender).smokePromiseProviders;
        if (candidate.count > 0) {
            smokeProviders = candidate;
        }
    }

    NSUInteger expectedFiles = 0;
    if (smokeProviders) {
        expectedFiles = smokeProviders.count;
    } else {
        for (NSFilePromiseReceiver *receiver in receivers) {
            expectedFiles += MAX((NSUInteger)1, receiver.fileNames.count);
        }
    }
    __block NSUInteger remaining = expectedFiles;
    NSMutableArray<NSURL *> *fulfilledURLs = [NSMutableArray array];
    __weak SSWebView *weakSelf = self;

    void (^onFulfilled)(NSURL *, NSError *) = ^(NSURL *fileURL, NSError *errorOrNil) {
        if (!errorOrNil && fileURL) {
            [fulfilledURLs addObject:fileURL];
        }
        if (remaining > 0) remaining -= 1;
        if (remaining == 0) {
            SSWebView *strongSelf = weakSelf;
            if (!strongSelf || fulfilledURLs.count == 0) return;
            NSPasteboard *tempPb = [NSPasteboard pasteboardWithUniqueName];
            [tempPb clearContents];
            if (![tempPb writeObjects:fulfilledURLs]) {
                [tempPb releaseGlobally];
                return;
            }
            SSSyntheticDraggingInfo *syntheticInfo =
                [[SSSyntheticDraggingInfo alloc] initWithWindow:destWindow
                                                       location:dropLocation
                                                     sourceMask:sourceMask
                                                     pasteboard:tempPb
                                                      itemCount:(NSInteger)fulfilledURLs.count];
            [strongSelf forwardResolvedFileDropWithDraggingInfo:syntheticInfo
                                                     pasteboard:tempPb];
        }
    };

    if (smokeProviders) {
        // Synthetic background smoke drops lack a WindowServer CoreDrag session, so fulfill
        // the provider delegate into destDirURL and run the exact same forwarding pipeline.
        for (NSFilePromiseProvider *provider in smokeProviders) {
            id<NSFilePromiseProviderDelegate> delegate = provider.delegate;
            NSString *rawName = delegate
                ? [delegate filePromiseProvider:provider fileNameForType:provider.fileType]
                : nil;
            NSString *safeName = rawName.lastPathComponent.length > 0 ? rawName.lastPathComponent : @"promised.dat";
            NSURL *targetURL = [destDirURL URLByAppendingPathComponent:safeName];
            NSOperationQueue *writeQueue =
                (delegate && [delegate respondsToSelector:@selector(operationQueueForFilePromiseProvider:)])
                    ? ([delegate operationQueueForFilePromiseProvider:provider] ?: NSOperationQueue.mainQueue)
                    : NSOperationQueue.mainQueue;
            [writeQueue addOperationWithBlock:^{
                if (!delegate) {
                    [NSOperationQueue.mainQueue addOperationWithBlock:^{ onFulfilled(nil, nil); }];
                    return;
                }
                [delegate filePromiseProvider:provider
                            writePromiseToURL:targetURL
                            completionHandler:^(NSError * _Nullable errorOrNil) {
                    [NSOperationQueue.mainQueue addOperationWithBlock:^{
                        onFulfilled(errorOrNil ? nil : targetURL, errorOrNil);
                    }];
                }];
            }];
        }
        return YES;
    }

    for (NSFilePromiseReceiver *receiver in receivers) {
        @try {
            [receiver receivePromisedFilesAtDestination:destDirURL
                                                options:@{}
                                         operationQueue:NSOperationQueue.mainQueue
                                                 reader:onFulfilled];
        } @catch (NSException *ex) {
            (void)ex;
            onFulfilled(nil, nil);
        }
    }
    return YES;
}

- (void)concludeDragOperation:(id<NSDraggingInfo>)sender {
    if (ssPasteboardHasOnlyFilePromises(sender.draggingPasteboard)) {
        return;
    }
    [super concludeDragOperation:sender];
}

- (void)recordLeftClick:(NSEvent *)event {
    self.lastLeftClickModifierBits = ssModifierBitsFromNSEventFlags(event.modifierFlags);
    self.lastLeftClickTimestamp = CFAbsoluteTimeGetCurrent();
}

- (void)clearLastLeftClick {
    self.lastLeftClickTimestamp = 0;
    self.lastLeftClickModifierBits = 0;
}

- (void)mouseDown:(NSEvent *)event {
    [self recordLeftClick:event];
    [super mouseDown:event];
}

- (void)mouseUp:(NSEvent *)event {
    [self recordLeftClick:event];
    [super mouseUp:event];
}

- (void)rightMouseDown:(NSEvent *)event {
    [self clearLastLeftClick];
    [super rightMouseDown:event];
}

- (void)willOpenMenu:(NSMenu *)menu withEvent:(NSEvent *)event {
    [super willOpenMenu:menu withEvent:event];
    [self customizeContextMenu:menu];
}

- (void)clearContextMenuCapture {
    self.lastContextMenuWasLink = NO;
    self.lastContextMenuLinkURL = nil;
    self.lastContextMenuLinkText = nil;
    self.lastContextMenuSelection = nil;
    self.lastContextMenuImageURL = nil;
    self.lastContextMenuHasImage = NO;
    self.lastContextMenuMediaURL = nil;
    self.lastContextMenuHasMedia = NO;
    self.lastContextMenuIsPasswordField = NO;
    self.lastContextMenuFrame = nil;
    self.pendingContextMenuDownloadFrame = nil;
    self.lastContextMenuTimestamp = 0;
}

- (void)recordContextMenuMessage:(id)message {
    [self recordContextMenuMessage:message frame:nil];
}

- (void)recordContextMenuMessage:(id)message frame:(WKFrameInfo *)frame {
    NSDictionary *body = [message isKindOfClass:NSDictionary.class] ? message : nil;
    NSString *link = ssContextMenuDownloadURL(body ? body[@"url"] : message);
    NSString *linkText = [body[@"linkText"] isKindOfClass:NSString.class] ? body[@"linkText"] : nil;
    NSString *selection = [body[@"selection"] isKindOfClass:NSString.class] ? body[@"selection"] : nil;
    NSString *image = ssContextMenuDownloadURL(body[@"imageUrl"]);
    NSString *media = ssContextMenuDownloadURL(body[@"mediaUrl"]);
    BOOL isMainFrame = (frame == nil || frame.isMainFrame);
    BOOL isPwField = isMainFrame && [body[@"isPasswordField"] boolValue] &&
                     ssIsHttpOrHttpsUrlString(self.URL.absoluteString);
    [self clearContextMenuCapture];
    if (!link && !image && !media && !isPwField) return;
    self.lastContextMenuLinkURL = link;
    self.lastContextMenuLinkText = link ? linkText : nil;
    self.lastContextMenuSelection = selection;
    self.lastContextMenuWasLink = link != nil;
    self.lastContextMenuImageURL = image;
    self.lastContextMenuHasImage = image != nil;
    self.lastContextMenuMediaURL = media;
    self.lastContextMenuHasMedia = media != nil;
    self.lastContextMenuIsPasswordField = isPwField;
    self.lastContextMenuFrame = frame;
    self.lastContextMenuTimestamp = CFAbsoluteTimeGetCurrent();
}

- (SSPopupWindowController *)popupController {
    id delegate = self.UIDelegate;
    return [delegate isKindOfClass:SSPopupWindowController.class] ? delegate : nil;
}

- (SSBrowserWindowController *)contextMenuOwner {
    return self.ssEntry ? self.ssEntry.ownerWindow : self.popupController.ownerWindow;
}

- (NSString *)contextMenuSourceTabId {
    if (self.ssEntry) return self.ssEntry.tabId;
    SSPopupWindowController *popup = self.popupController;
    return ssLiveOpenerOrActiveTab(popup.ownerWindow, popup.openerTabId);
}

- (void)menuOpenCapturedLinkInNewTab:(NSMenuItem *)sender {
    SSBrowserWindowController *owner = self.contextMenuOwner;
    NSString *url = ssContextMenuURL(sender.representedObject);
    if (owner && url) {
        ss_rust_on_open_new_tab_url(owner.windowId, url.UTF8String);
    }
}

- (void)menuOpenCapturedLinkInTabStack:(NSMenuItem *)sender {
    SSBrowserWindowController *owner = self.contextMenuOwner;
    NSString *url = ssContextMenuURL(sender.representedObject);
    NSString *source = self.contextMenuSourceTabId;
    if (owner && source.length && url) {
        ss_rust_on_open_link_in_tab_stack(owner.windowId, source.UTF8String, url.UTF8String);
    }
}

- (void)menuShareCapturedLink:(NSMenuItem *)sender {
    SSBrowserWindowController *owner = self.contextMenuOwner;
    NSDictionary *info = [sender.representedObject isKindOfClass:NSDictionary.class]
        ? sender.representedObject : nil;
    NSString *url = ssContextMenuURL(info[@"url"]);
    if (!owner || !url) return;
    NSString *title = [info[@"title"] isKindOfClass:NSString.class] ? info[@"title"] : @"";
    NSString *selection = [info[@"selection"] isKindOfClass:NSString.class] ? info[@"selection"] : @"";
    ss_rust_share_link(owner.windowId, url.UTF8String, title.UTF8String, selection.UTF8String);
}

- (void)menuOpenCapturedImageInTabStack:(NSMenuItem *)sender {
    [self menuOpenCapturedLinkInTabStack:sender];
}

- (void)menuOpenCapturedImageInNewTab:(NSMenuItem *)sender {
    [self menuOpenCapturedLinkInNewTab:sender];
}

- (void)menuCopyCapturedImageURL:(NSMenuItem *)sender {
    SSBrowserWindowController *owner = self.contextMenuOwner;
    NSString *url = ssContextMenuURL(sender.representedObject);
    if (!owner || !url) return;
    NSPasteboard *pasteboard = [NSPasteboard generalPasteboard];
    [pasteboard clearContents];
    if ([pasteboard setString:url forType:NSPasteboardTypeString]) {
        ss_rust_on_image_url_copied(owner.windowId, url.UTF8String);
    }
}

- (void)menuDownloadCapturedURL:(NSMenuItem *)sender {
    SSBrowserWindowController *owner = self.contextMenuOwner;
    NSString *url = ssContextMenuDownloadURL(sender.representedObject);
    WKFrameInfo *sourceFrame = self.pendingContextMenuDownloadFrame;
    self.pendingContextMenuDownloadFrame = nil;
    if (!owner || !url) return;

    uint64_t winId = owner.windowId;
    if (ssIsHttpOrHttpsUrlString(url)) {
        NSURL *nsurl = [NSURL URLWithString:url];
        if (!nsurl) return;
        NSMutableURLRequest *request = [NSMutableURLRequest requestWithURL:nsurl];
        NSString *pageUrl = (sourceFrame && sourceFrame.request.URL.absoluteString.length > 0)
            ? sourceFrame.request.URL.absoluteString
            : (self.URL.absoluteString ?: @"");
        NSString *referer = ssTakeRustString(
            ss_rust_download_referer_copy(pageUrl.UTF8String, url.UTF8String));
        if (referer.length > 0) {
            [request setValue:referer forHTTPHeaderField:@"Referer"];
        }
        [self startDownloadUsingRequest:request completionHandler:^(WKDownload *download) {
            if (!download) return;
            [SSDownloadManager.sharedManager track:download windowId:winId retainView:nil];
        }];
        return;
    }

    // Trigger blob:/data: downloads inside the document context so WebKit routes them
    // through navigationAction:didBecomeDownload: into SSDownloadManager.
    NSString *js =
        @"const root = document.body || document.documentElement;"
         "if (!root) return false;"
         "const a = document.createElementNS('http://www.w3.org/1999/xhtml', 'a');"
         "a.href = url;"
         "a.setAttribute('download', '');"
         "a.style.display = 'none';"
         "root.appendChild(a);"
         "try { a.click(); } finally { a.remove(); }"
         "return true;";
    [self callAsyncJavaScript:js
                    arguments:@{ @"url": url }
                      inFrame:(sourceFrame && !sourceFrame.isMainFrame) ? sourceFrame : nil
               inContentWorld:WKContentWorld.defaultClientWorld
            completionHandler:^(id result, NSError *error) {
                if (error || ![result isKindOfClass:NSNumber.class] || ![(NSNumber *)result boolValue]) {
                    SSDownloadManager.sharedManager.failed++;
                    ss_rust_on_download_failed(winId, "download", "ダウンロードを開始できません");
                }
            }];
}

- (void)menuVaultGenerateAndFill:(NSMenuItem *)sender {
    (void)sender;
    SSBrowserWindowController *owner = self.contextMenuOwner;
    if (owner) {
        ss_rust_on_vault_context_generate_and_fill(owner.windowId);
    }
}

- (void)menuVaultOpenGeneratorFromContext:(NSMenuItem *)sender {
    (void)sender;
    SSBrowserWindowController *owner = self.contextMenuOwner;
    if (owner) {
        ss_rust_on_vault_open_generator(owner.windowId, true);
    }
}

- (void)menuVaultCreateLoginFromContext:(NSMenuItem *)sender {
    (void)sender;
    SSBrowserWindowController *owner = self.contextMenuOwner;
    if (owner) {
        ss_rust_on_vault_open_create(owner.windowId, false);
    }
}

- (void)menuVaultEditMatchingLogin:(NSMenuItem *)sender {
    SSBrowserWindowController *owner = self.contextMenuOwner;
    NSString *cid = [sender.representedObject isKindOfClass:NSString.class] ? sender.representedObject : nil;
    if (owner && cid.length > 0) {
        ss_rust_on_vault_open_edit(owner.windowId, cid.UTF8String);
    }
}

- (void)customizeContextMenu:(NSMenu *)menu {
    if (!menu) {
        return;
    }
    if (self.window.appearance) {
        menu.appearance = self.window.appearance;
    }

    CFAbsoluteTime age = CFAbsoluteTimeGetCurrent() - self.lastContextMenuTimestamp;
    BOOL captureFresh = self.lastContextMenuTimestamp > 0 && age >= 0 && age < 3.0;
    SSBrowserWindowController *owner = self.contextMenuOwner;
    NSString *linkUrl = (captureFresh && self.lastContextMenuWasLink)
        ? ssContextMenuDownloadURL(self.lastContextMenuLinkURL) : nil;
    NSString *linkText = (captureFresh && self.lastContextMenuWasLink)
        ? self.lastContextMenuLinkText : nil;
    NSString *selection = captureFresh ? self.lastContextMenuSelection : nil;
    NSString *imageUrl = (captureFresh && self.lastContextMenuHasImage)
        ? ssContextMenuDownloadURL(self.lastContextMenuImageURL) : nil;
    NSString *mediaUrl = (captureFresh && self.lastContextMenuHasMedia)
        ? ssContextMenuDownloadURL(self.lastContextMenuMediaURL) : nil;
    BOOL isPasswordField = (captureFresh && self.lastContextMenuIsPasswordField);
    WKFrameInfo *sourceFrame = captureFresh ? self.lastContextMenuFrame : nil;
    [self clearContextMenuCapture];

    BOOL attachedDownload = NO;
    for (NSMenuItem *item in [menu.itemArray copy]) {
        NSString *ident = item.identifier ?: @"";
        NSString *title = item.title;
        if ([ident hasSuffix:@"InNewWindow"] || [ident containsString:@"CopySubject"] ||
            [title isEqualToString:@"被写体をコピー"] || [title isEqualToString:@"Copy Subject"]) {
            [menu removeItem:item];
            continue;
        }
        BOOL isDownloadImage = [ident containsString:@"DownloadImage"];
        BOOL isDownloadLink = [ident containsString:@"DownloadLinkedFile"];
        BOOL isDownloadMedia = [ident containsString:@"DownloadMedia"] ||
                               [ident containsString:@"DownloadVideo"] ||
                               [ident containsString:@"DownloadAudio"];
        if (isDownloadImage || isDownloadLink || isDownloadMedia) {
            NSString *downloadUrl = nil;
            if (owner) {
                if (isDownloadImage) downloadUrl = imageUrl;
                else if (isDownloadLink) downloadUrl = linkUrl;
                else downloadUrl = mediaUrl;
            }
            if (downloadUrl) {
                item.target = self;
                item.action = @selector(menuDownloadCapturedURL:);
                item.representedObject = downloadUrl;
                item.enabled = YES;
                attachedDownload = YES;
            } else {
                [menu removeItem:item];
            }
        }
    }
    if (attachedDownload && sourceFrame && !sourceFrame.isMainFrame) {
        self.pendingContextMenuDownloadFrame = sourceFrame;
    }
    ssNormalizeMenuSeparators(menu);

    if (!captureFresh || !owner || !self.contextMenuSourceTabId.length) return;

    __block NSInteger idx = 0;
    void (^insert)(NSString *, NSString *, SEL, id) =
        ^(NSString *title, NSString *identifier, SEL action, id repObj) {
            NSMenuItem *item = [[NSMenuItem alloc] initWithTitle:title action:action keyEquivalent:@""];
            item.identifier = identifier;
            item.target = self;
            item.representedObject = repObj;
            [menu insertItem:item atIndex:idx++];
        };
    if (isPasswordField && self.ssEntry) {
        insert(@"パスワードを生成して入力", @"SSMenuItemVaultGenerateAndFill",
               @selector(menuVaultGenerateAndFill:), nil);
        insert(@"Bitwarden パスワード生成…", @"SSMenuItemVaultOpenGenerator",
               @selector(menuVaultOpenGeneratorFromContext:), nil);
        insert(@"Bitwarden に新規ログインを登録…", @"SSMenuItemVaultCreateLogin",
               @selector(menuVaultCreateLoginFromContext:), nil);
        if (ss_rust_is_vault_unlocked()) {
            NSString *matchId = ssTakeRustString(ss_rust_first_matching_cipher_id_copy(owner.windowId));
            if (matchId.length > 0) {
                insert(@"ログイン情報を編集…", @"SSMenuItemVaultEditLogin",
                       @selector(menuVaultEditMatchingLogin:), matchId);
            }
        }
    }
    if (ssContextMenuURL(linkUrl)) {
        if (idx > 0) [menu insertItem:[NSMenuItem separatorItem] atIndex:idx++];
        insert(@"新しいタブで開く", @"SSMenuItemOpenLinkInNewTab",
               @selector(menuOpenCapturedLinkInNewTab:), linkUrl);
        insert(@"タブスタックで開く", @"SSMenuItemOpenLinkInTabStack",
               @selector(menuOpenCapturedLinkInTabStack:), linkUrl);
        if (ss_rust_has_share_endpoint()) {
            NSMutableDictionary *shareInfo = [@{ @"url": linkUrl } mutableCopy];
            if (linkText.length > 0) shareInfo[@"title"] = linkText;
            if (selection.length > 0) shareInfo[@"selection"] = selection;
            insert(@"リンクを共有先へ送信", @"SSMenuItemShareLink",
                   @selector(menuShareCapturedLink:), shareInfo);
        }
    }
    if (ssContextMenuURL(imageUrl)) {
        if (idx > 0) [menu insertItem:[NSMenuItem separatorItem] atIndex:idx++];
        insert(@"画像をタブスタックで開く", @"SSMenuItemOpenImageInTabStack",
               @selector(menuOpenCapturedImageInTabStack:), imageUrl);
        insert(@"画像を別タブで開く", @"SSMenuItemOpenImageInNewTab",
               @selector(menuOpenCapturedImageInNewTab:), imageUrl);
        insert(@"画像のURLをコピー", @"SSMenuItemCopyImageURL",
               @selector(menuCopyCapturedImageURL:), imageUrl);
    }
    if (idx > 0 && idx < menu.numberOfItems) {
        [menu insertItem:[NSMenuItem separatorItem] atIndex:idx];
    }
    ssNormalizeMenuSeparators(menu);
}

@end

static void ssHandleLinkClick(SSBrowserWindowController *owner, NSString *source, SSWebView *webView, id body) {
    if (!owner || !source.length || ![body isKindOfClass:NSDictionary.class]) return;
    NSDictionary *payload = body;
    NSString *action = payload[@"action"];
    NSString *url = payload[@"url"];
    if (![action isKindOfClass:NSString.class] || ![action isEqualToString:@"stack"] ||
        !ssIsHttpOrHttpsUrlString(url) || !ss_rust_is_navigable_url_allowed(url.UTF8String)) return;
    [webView clearLastLeftClick];
    ss_rust_on_open_link_in_tab_stack(owner.windowId, source.UTF8String, url.UTF8String);
}

@implementation SSScriptMessageProxy
- (void)userContentController:(WKUserContentController *)ucc didReceiveScriptMessage:(WKScriptMessage *)message {
    SSBrowserWindowController *owner = self.ownerWindow;
    if (![message.webView isKindOfClass:SSWebView.class]) return;
    SSWebView *view = (SSWebView *)message.webView;
    SSTabWebViewEntry *entry = view.ssEntry;
    if (entry) {
        if (entry.webView != view || owner.liveWebViews[entry.tabId] != entry) return;
    } else {
        SSPopupWindowController *popup = view.popupController;
        if (popup.webView != view || ![owner.popupControllers containsObject:popup]) return;
    }
    if ([message.name isEqualToString:@"ssContextMenu"]) {
        [view recordContextMenuMessage:message.body frame:message.frameInfo];
    } else if ([message.name isEqualToString:@"ssLinkClick"]) {
        ssHandleLinkClick(owner, view.contextMenuSourceTabId, view, message.body);
    } else if (entry) {
        [entry userContentController:ucc didReceiveScriptMessage:message];
    }
}
@end

static NSString *gDownloadsOverride;
static uint64_t gSmokeDownloadsOpenCount;
static NSString *gSmokeLastOpenedDownloadsDir;
static NSString *const SSOpenDownloadsTitle = @"ダウンロードフォルダを開く";
static BOOL gSmokeConfirm = YES;
static NSString *gSmokePrompt;
static uint64_t gSmokeOpenPanelCallCount = 0;
static BOOL gSmokeOpenPanelLastAllowsMultiple = NO;
static BOOL gSmokeOpenPanelLastAllowsDirectories = NO;
static NSArray<NSString *> *gSmokeOpenPanelPaths = nil;

void ss_macos_set_downloads_dir_override(const char *path) {
    gSmokeDownloadsOpenCount = 0;
    gSmokeLastOpenedDownloadsDir = nil;
    gDownloadsOverride = path ? [NSString stringWithUTF8String:path] : nil;
}

void ss_macos_set_dialog_responses(bool confirm, const char *prompt) {
    gSmokeConfirm = confirm;
    gSmokePrompt = prompt ? [NSString stringWithUTF8String:prompt] : nil;
}

void ss_macos_reset_open_panel_smoke_state(void) {
    @autoreleasepool {
        gSmokeOpenPanelCallCount = 0;
        gSmokeOpenPanelLastAllowsMultiple = NO;
        gSmokeOpenPanelLastAllowsDirectories = NO;
        gSmokeOpenPanelPaths = nil;
    }
}

void ss_macos_set_open_panel_paths_json(const char *paths_json_or_null) {
    @autoreleasepool {
        if (!paths_json_or_null) {
            gSmokeOpenPanelPaths = nil;
            return;
        }
        NSData *data = [NSData dataWithBytes:paths_json_or_null length:strlen(paths_json_or_null)];
        id parsed = [NSJSONSerialization JSONObjectWithData:data options:0 error:nil];
        if (![parsed isKindOfClass:NSArray.class]) {
            gSmokeOpenPanelPaths = nil;
            return;
        }
        NSMutableArray<NSString *> *paths = [NSMutableArray array];
        for (id item in (NSArray *)parsed) {
            if ([item isKindOfClass:NSString.class] && [(NSString *)item length] > 0) {
                [paths addObject:item];
            }
        }
        gSmokeOpenPanelPaths = [paths copy];
    }
}

uint64_t ss_macos_open_panel_call_count(void) {
    return gSmokeOpenPanelCallCount;
}

bool ss_macos_open_panel_last_allows_multiple(void) {
    return gSmokeOpenPanelLastAllowsMultiple ? true : false;
}

bool ss_macos_open_panel_last_allows_directories(void) {
    return gSmokeOpenPanelLastAllowsDirectories ? true : false;
}

static NSString *ssDownloadsDirectory(void) {
    if (gDownloadsOverride || gBackgroundSmokeMode) return gDownloadsOverride;
    NSString *path = NSProcessInfo.processInfo.environment[@"STARSTREAM_DOWNLOADS_DIR"];
    if (path.length) return path;
    return [NSFileManager.defaultManager URLsForDirectory:NSDownloadsDirectory
                                               inDomains:NSUserDomainMask].firstObject.path;
}

static void ssOpenDownloadsDirectory(void) {
    NSString *dir = ssDownloadsDirectory();
    if (!dir.length || ![NSFileManager.defaultManager createDirectoryAtPath:dir
                      withIntermediateDirectories:YES attributes:nil error:NULL]) return;
    if (gBackgroundSmokeMode) {
        gSmokeDownloadsOpenCount++;
        gSmokeLastOpenedDownloadsDir = [dir copy];
        return;
    }
    [[NSWorkspace sharedWorkspace] openURL:[NSURL fileURLWithPath:dir isDirectory:YES]];
}

@implementation SSDownloadRecord
@end

@implementation SSDownloadManager
+ (instancetype)sharedManager {
    static SSDownloadManager *manager;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        manager = [SSDownloadManager new];
        manager.active = [NSMapTable strongToStrongObjectsMapTable];
    });
    return manager;
}

- (void)track:(WKDownload *)download windowId:(uint64_t)windowId retainView:(WKWebView *)view {
    SSDownloadRecord *record = [SSDownloadRecord new];
    record.windowId = windowId;
    record.filename = @"download";
    record.retainedWebView = view;
    [self.active setObject:record forKey:download];
    download.delegate = self;
}

- (SSDownloadRecord *)remove:(WKDownload *)download {
    SSDownloadRecord *record = [self.active objectForKey:download];
    if (record.destinationPath) ss_rust_download_release_path(record.destinationPath.UTF8String);
    record.retainedWebView = nil;
    [self.active removeObjectForKey:download];
    return record;
}

- (void)download:(WKDownload *)download decideDestinationUsingResponse:(NSURLResponse *)response
    suggestedFilename:(NSString *)suggested completionHandler:(void (^)(NSURL *))complete {
    SSDownloadRecord *record = [self.active objectForKey:download];
    if (!record) { complete(nil); return; }
    if (!suggested.length) suggested = response.suggestedFilename;
    if (!suggested.length && ![response.URL.scheme.lowercaseString isEqualToString:@"data"]) {
        suggested = response.URL.lastPathComponent;
    }
    if (!suggested.length) suggested = @"download";

    if ([response isKindOfClass:NSHTTPURLResponse.class]) {
        NSInteger statusCode = ((NSHTTPURLResponse *)response).statusCode;
        NSString *httpError = ssTakeRustString(ss_rust_download_http_error_copy((int64_t)statusCode));
        if (httpError.length > 0) {
            NSString *displayName = ssTakeRustString(
                ss_rust_download_resolve_filename_copy(suggested.UTF8String, NULL)) ?: @"download";
            [self remove:download];
            self.failed++;
            ss_rust_on_download_failed(record.windowId, displayName.UTF8String, httpError.UTF8String);
            complete(nil);
            return;
        }
    }

    NSString *mimeType = response.MIMEType;
    NSString *resolvedName = ssTakeRustString(ss_rust_download_resolve_filename_copy(
        suggested.UTF8String, mimeType.length > 0 ? mimeType.UTF8String : NULL)) ?: suggested;
    char path[4096], name[256];
    if (!ss_rust_download_reserve_path(ssDownloadsDirectory().UTF8String, resolvedName.UTF8String,
                                       path, sizeof(path), name, sizeof(name))) {
        [self remove:download];
        self.failed++;
        ss_rust_on_download_failed(record.windowId, "download", "保存先を確保できません");
        complete(nil);
        return;
    }
    record.destinationPath = [NSString stringWithUTF8String:path];
    record.filename = [NSString stringWithUTF8String:name];
    ss_rust_on_download_started(record.windowId, name);
    complete([NSURL fileURLWithPath:record.destinationPath]);
}

- (void)download:(WKDownload *)download willPerformHTTPRedirection:(NSHTTPURLResponse *)response
      newRequest:(NSURLRequest *)request decisionHandler:(void (^)(WKDownloadRedirectPolicy))decide {
    (void)response;
    BOOL allow = ss_rust_is_download_redirect_allowed(request.URL.absoluteString.UTF8String);
    if (!allow) {
        SSDownloadRecord *record = [self remove:download];
        if (record) {
            self.failed++;
            ss_rust_on_download_failed(record.windowId, record.filename.UTF8String, "許可されていない転送先です");
        }
    }
    decide(allow ? WKDownloadRedirectPolicyAllow : WKDownloadRedirectPolicyCancel);
}

- (void)downloadDidFinish:(WKDownload *)download {
    SSDownloadRecord *record = [self remove:download];
    if (!record) return;
    self.completed++;
    self.lastPath = record.destinationPath;
    ss_rust_on_download_finished(record.windowId, record.filename.UTF8String);
}

- (void)download:(WKDownload *)download didFailWithError:(NSError *)error resumeData:(NSData *)data {
    (void)data;
    SSDownloadRecord *record = [self remove:download];
    if (!record || ([error.domain isEqualToString:NSURLErrorDomain] && error.code == NSURLErrorCancelled)) return;
    self.failed++;
    NSString *reason = [NSString stringWithFormat:@"エラー %ld", (long)error.code];
    ss_rust_on_download_failed(record.windowId, record.filename.UTF8String, reason.UTF8String);
}
@end

char *ss_macos_download_stats(uint64_t *active, uint64_t *completed, uint64_t *failed) {
    SSDownloadManager *manager = SSDownloadManager.sharedManager;
    *active = manager.active.count;
    *completed = manager.completed;
    *failed = manager.failed;
    return ssCopyUTF8StringOrNull(manager.lastPath);
}

static NSAlert *ssScriptAlert(WKFrameInfo *frame, NSString *message) {
    NSAlert *alert = [NSAlert new];
    WKSecurityOrigin *origin = frame.securityOrigin;
    NSString *title = origin.host.length ?
        [NSString stringWithFormat:@"%@://%@", origin.protocol, origin.host] : @"不明なオリジン";
    if (origin.port) title = [title stringByAppendingFormat:@":%ld", (long)origin.port];
    alert.messageText = title;
    alert.informativeText = message;
    [alert addButtonWithTitle:@"OK"];
    return alert;
}

@implementation SSWebDelegate
- (void)webView:(WKWebView *)view
runOpenPanelWithParameters:(WKOpenPanelParameters *)parameters
initiatedByFrame:(WKFrameInfo *)frame
completionHandler:(void (^)(NSArray<NSURL *> * _Nullable))complete {
    (void)frame;
    __block BOOL completed = NO;
    void (^completeOnce)(NSArray<NSURL *> * _Nullable) = ^(NSArray<NSURL *> * _Nullable urls) {
        if (completed) return;
        completed = YES;
        if (complete) complete(urls);
    };

    if (gBackgroundSmokeMode) {
        gSmokeOpenPanelCallCount += 1;
        gSmokeOpenPanelLastAllowsMultiple = parameters.allowsMultipleSelection;
        gSmokeOpenPanelLastAllowsDirectories = parameters.allowsDirectories;
        if (!gSmokeOpenPanelPaths) {
            completeOnce(nil);
            return;
        }
        NSMutableArray<NSURL *> *urls = [NSMutableArray arrayWithCapacity:gSmokeOpenPanelPaths.count];
        for (NSString *path in gSmokeOpenPanelPaths) {
            BOOL isDir = NO;
            BOOL exists = [NSFileManager.defaultManager fileExistsAtPath:path isDirectory:&isDir];
            NSURL *url = exists
                ? [NSURL fileURLWithPath:path isDirectory:isDir]
                : [NSURL fileURLWithPath:path];
            if (url) [urls addObject:url];
        }
        completeOnce(urls);
        return;
    }

    NSWindow *win = view.window;
    if (!win || ssWindowHasActiveModalSheet(win)) {
        completeOnce(nil);
        return;
    }

    NSOpenPanel *panel = [NSOpenPanel openPanel];
    BOOL allowsDirs = parameters.allowsDirectories;
    panel.allowsMultipleSelection = parameters.allowsMultipleSelection;
    panel.canChooseDirectories = allowsDirs;
    panel.canChooseFiles = !allowsDirs;
    panel.resolvesAliases = YES;
    panel.canCreateDirectories = NO;
    [panel beginSheetModalForWindow:win completionHandler:^(NSModalResponse result) {
        completeOnce(result == NSModalResponseOK ? panel.URLs : nil);
    }];
}

- (void)webView:(WKWebView *)view runJavaScriptAlertPanelWithMessage:(NSString *)message
    initiatedByFrame:(WKFrameInfo *)frame completionHandler:(void (^)(void))complete {
    if (gBackgroundSmokeMode || !view.window) { complete(); return; }
    [ssScriptAlert(frame, message) beginSheetModalForWindow:view.window completionHandler:^(NSModalResponse result) {
        (void)result;
        complete();
    }];
}

- (void)webView:(WKWebView *)view runJavaScriptConfirmPanelWithMessage:(NSString *)message
    initiatedByFrame:(WKFrameInfo *)frame completionHandler:(void (^)(BOOL))complete {
    if (gBackgroundSmokeMode || !view.window) { complete(gBackgroundSmokeMode && gSmokeConfirm); return; }
    NSAlert *alert = ssScriptAlert(frame, message);
    [alert addButtonWithTitle:@"キャンセル"];
    [alert beginSheetModalForWindow:view.window completionHandler:^(NSModalResponse result) {
        complete(result == NSAlertFirstButtonReturn);
    }];
}

- (void)webView:(WKWebView *)view runJavaScriptTextInputPanelWithPrompt:(NSString *)prompt
    defaultText:(NSString *)text initiatedByFrame:(WKFrameInfo *)frame
    completionHandler:(void (^)(NSString *))complete {
    if (gBackgroundSmokeMode || !view.window) {
        complete(gBackgroundSmokeMode && gSmokeConfirm ? (gSmokePrompt ?: text ?: @"") : nil);
        return;
    }
    NSAlert *alert = ssScriptAlert(frame, prompt);
    [alert addButtonWithTitle:@"キャンセル"];
    NSTextField *input = [[NSTextField alloc] initWithFrame:NSMakeRect(0, 0, 300, 24)];
    input.stringValue = text ?: @"";
    alert.accessoryView = input;
    alert.window.initialFirstResponder = input;
    [alert beginSheetModalForWindow:view.window completionHandler:^(NSModalResponse result) {
        complete(result == NSAlertFirstButtonReturn ? input.stringValue : nil);
    }];
}

- (void)webView:(WKWebView *)view decidePolicyForNavigationResponse:(WKNavigationResponse *)navigation
    decisionHandler:(void (^)(WKNavigationResponsePolicy))decide {
    (void)view;
    NSURLResponse *response = navigation.response;
    NSString *disposition = nil;
    if ([response isKindOfClass:NSHTTPURLResponse.class]) {
        disposition = [(NSHTTPURLResponse *)response valueForHTTPHeaderField:@"Content-Disposition"];
    }
    uint8_t policy = ss_rust_navigation_response_policy(disposition.UTF8String, navigation.canShowMIMEType,
                                                         response.URL.absoluteString.UTF8String);
    decide(policy == 2 ? WKNavigationResponsePolicyDownload :
           policy == 1 ? WKNavigationResponsePolicyAllow : WKNavigationResponsePolicyCancel);
}

- (void)trackDownload:(WKDownload *)download view:(WKWebView *)view {
    BOOL ghost = !self.hasCommittedDocument && [self isChildContext];
    [SSDownloadManager.sharedManager track:download windowId:self.ownerWindow.windowId retainView:ghost ? view : nil];
    if (ghost) {
        self.retainedForDownload = YES;
        dispatch_async(dispatch_get_main_queue(), ^{
            if (!self.hasCommittedDocument && view.navigationDelegate == self) [self closeEmptyChild];
        });
    }
}

- (BOOL)isChildContext { return NO; }
- (void)closeEmptyChild {}

- (void)webView:(WKWebView *)view navigationAction:(WKNavigationAction *)action didBecomeDownload:(WKDownload *)download {
    (void)action;
    [self trackDownload:download view:view];
}

- (void)webView:(WKWebView *)view navigationResponse:(WKNavigationResponse *)response didBecomeDownload:(WKDownload *)download {
    (void)response;
    [self trackDownload:download view:view];
}
@end

static WKNavigationActionPolicy ssNavigationPolicy(WKNavigationAction *action) {
    NSString *url = action.request.URL.absoluteString ?: @"";
    WKFrameInfo *frame = action.targetFrame;
    uint8_t policy = ss_rust_navigation_action_policy(url.UTF8String, frame.isMainFrame, frame == nil,
                                                       action.shouldPerformDownload);
    return policy == 2 ? WKNavigationActionPolicyDownload :
           policy == 1 ? WKNavigationActionPolicyAllow : WKNavigationActionPolicyCancel;
}

static WKNavigationActionPolicy ssLinkNavigationPolicy(WKWebView *webView, WKNavigationAction *action,
                                                        SSBrowserWindowController *owner,
                                                        NSString *sourceTabId) {
    WKNavigationActionPolicy policy = ssNavigationPolicy(action);
    if (policy != WKNavigationActionPolicyAllow || !owner ||
        action.navigationType != WKNavigationTypeLinkActivated) return policy;

    NSString *url = action.request.URL.absoluteString;
    if (!ssIsHttpOrHttpsUrlString(url)) return policy;

    // Cancel handled links here, before WebKit can request a second view for target="_blank".
    uint8_t act = ss_rust_link_click_action(ssModifierBitsFromNSEventFlags(action.modifierFlags));
    if ((act == 1 || act == 2) && [webView isKindOfClass:SSWebView.class]) {
        [(SSWebView *)webView clearLastLeftClick];
    }
    if (act == 2) {
        ss_rust_on_open_link_in_tab_stack(owner.windowId, sourceTabId.UTF8String, url.UTF8String);
        return WKNavigationActionPolicyCancel;
    }
    if (act == 1) {
        ss_rust_on_open_new_tab_url(owner.windowId, url.UTF8String);
        return WKNavigationActionPolicyCancel;
    }
    return policy;
}

static NSString *ssFailedNavigationURL(NSError *error, WKWebView *webView) {
    id text = error.userInfo[NSURLErrorFailingURLStringErrorKey];
    if ([text isKindOfClass:NSString.class] && [text length]) return text;
    id url = error.userInfo[NSURLErrorFailingURLErrorKey];
    if ([url isKindOfClass:NSURL.class]) return [url absoluteString];
    return webView.URL.absoluteString;
}

static uint64_t gNextPopupId = 1;

@interface SSPopupWindow : NSWindow
@property (nonatomic, weak) SSPopupWindowController *popupController;
@end

@implementation SSPopupWindow
- (void)sendEvent:(NSEvent *)event {
    if (event.type == NSEventTypeKeyDown && self.popupController &&
        [self.popupController handlePopoverKeyDown:event]) {
        return;
    }
    [super sendEvent:event];
}
- (BOOL)performKeyEquivalent:(NSEvent *)event {
    if (self.popupController && [self.popupController handlePopoverKeyDown:event]) {
        return YES;
    }
    return [super performKeyEquivalent:event];
}
@end

@interface SSPopupCandidateRowView : NSView
@property (nonatomic, copy) NSString *cipherId;
@property (nonatomic, strong) SSPalette *palette;
@property (nonatomic, strong) NSTextField *nameLabel;
@property (nonatomic, strong) NSTextField *hintLabel;
@property (nonatomic) BOOL isSelected;
@property (nonatomic) BOOL hovered;
@property (nonatomic) BOOL pressed;
@property (nonatomic, copy) void (^onSelect)(void);
@end

@implementation SSPopupCandidateRowView {
    NSTrackingArea *_trackingArea;
}

- (BOOL)isFlipped { return YES; }
- (BOOL)acceptsFirstMouse:(NSEvent *)event { (void)event; return YES; }
- (BOOL)acceptsFirstResponder { return YES; }
- (BOOL)canBecomeKeyView { return YES; }

- (NSView *)hitTest:(NSPoint)point {
    return (!self.hidden && NSPointInRect(point, self.frame)) ? self : nil;
}

- (BOOL)becomeFirstResponder {
    [self setNeedsDisplay:YES];
    return [super becomeFirstResponder];
}

- (BOOL)resignFirstResponder {
    [self setNeedsDisplay:YES];
    return [super resignFirstResponder];
}

- (void)setIsSelected:(BOOL)isSelected {
    _isSelected = isSelected;
    if (self.palette && self.hintLabel) {
        self.hintLabel.textColor = isSelected ? self.palette.onSurface : self.palette.muted;
    }
    [self setNeedsDisplay:YES];
}

- (void)updateTrackingAreas {
    [super updateTrackingAreas];
    if (_trackingArea) [self removeTrackingArea:_trackingArea];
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
    self.pressed = YES;
    [self setNeedsDisplay:YES];
}

- (void)mouseUp:(NSEvent *)event {
    NSPoint local = [self convertPoint:event.locationInWindow fromView:nil];
    BOOL inside = NSPointInRect(local, self.bounds);
    BOOL wasPressed = self.pressed;
    self.pressed = NO;
    [self setNeedsDisplay:YES];
    if (wasPressed && inside && self.onSelect) {
        self.onSelect();
    }
}

- (void)keyDown:(NSEvent *)event {
    NSEventModifierFlags flags = event.modifierFlags & NSEventModifierFlagDeviceIndependentFlagsMask;
    BOOL hasCmdOrCtrlOrAlt =
        (flags & (NSEventModifierFlagCommand | NSEventModifierFlagControl | NSEventModifierFlagOption)) != 0;
    if (!hasCmdOrCtrlOrAlt && event.keyCode == 48) {
        if ((flags & NSEventModifierFlagShift) != 0) {
            [self.window selectPreviousKeyView:self];
        } else {
            [self.window selectNextKeyView:self];
        }
        return;
    }
    NSString *chars = event.charactersIgnoringModifiers ?: @"";
    if ([chars isEqualToString:@" "] || [chars isEqualToString:@"\r"] || [chars isEqualToString:@"\n"]) {
        if (self.onSelect) self.onSelect();
        return;
    }
    [super keyDown:event];
}

- (void)drawRect:(NSRect)dirtyRect {
    (void)dirtyRect;
    SSPalette *p = self.palette;
    if (!p) return;

    NSRect box = NSInsetRect(self.bounds, 0.5, 0.5);
    NSBezierPath *bgPath = [NSBezierPath bezierPathWithRoundedRect:box xRadius:8.0 yRadius:8.0];
    [self.isSelected ? p.primarySubtle : p.surface setFill];
    [bgPath fill];
    if (self.pressed) {
        [p.active setFill];
        [bgPath fill];
    } else if (self.hovered) {
        [p.hover setFill];
        [bgPath fill];
    }

    BOOL focused = (self.window.firstResponder == self);
    if (focused) {
        NSBezierPath *ring = [NSBezierPath bezierPathWithRoundedRect:NSInsetRect(self.bounds, 1.0, 1.0)
                                                             xRadius:8.0
                                                             yRadius:8.0];
        ring.lineWidth = 2.0;
        [p.primary setStroke];
        [ring stroke];
    } else if (self.isSelected) {
        NSBezierPath *sel = [NSBezierPath bezierPathWithRoundedRect:NSInsetRect(self.bounds, 0.75, 0.75)
                                                            xRadius:8.0
                                                            yRadius:8.0];
        sel.lineWidth = 1.5;
        [p.primary setStroke];
        [sel stroke];
    } else {
        bgPath.lineWidth = 1.0;
        [p.borderSubtle setStroke];
        [bgPath stroke];
    }
}
@end

@implementation SSPopupWindowController
- (instancetype)init {
    self = [super init];
    if (self) {
        _popupId = gNextPopupId++;
        _popoverRows = [NSMutableArray array];
        _selectedCandidateIndex = -1;
    }
    return self;
}

- (BOOL)isChildContext { return YES; }
- (void)closeEmptyChild { [self.window close]; }

- (void)presentView:(SSWebView *)view features:(WKWindowFeatures *)features {
    SSPopupSize size = ss_rust_popup_size(features.width ? features.width.doubleValue : NAN,
                                         features.height ? features.height.doubleValue : NAN);
    NSWindow *parent = self.ownerWindow.window;
    SSPopupWindow *win = [[SSPopupWindow alloc] initWithContentRect:NSMakeRect(0, 0, size.width, size.height)
        styleMask:NSWindowStyleMaskTitled | NSWindowStyleMaskClosable | NSWindowStyleMaskResizable
        backing:NSBackingStoreBuffered defer:NO];
    win.popupController = self;
    win.releasedWhenClosed = NO;
    win.delegate = self;
    win.contentMinSize = NSMakeSize(420, 520);
    [win setFrameOrigin:NSMakePoint(NSMidX(parent.frame) - NSWidth(win.frame) / 2,
                                    NSMidY(parent.frame) - NSHeight(win.frame) / 2)];
    self.window = win;
    self.webView = view;
    CGFloat barHeight = 34;
    self.originBar = [[SSSurfaceBandView alloc] initWithFrame:
        NSMakeRect(0, size.height - barHeight, size.width, barHeight)];
    self.originBar.autoresizingMask = NSViewWidthSizable | NSViewMinYMargin;
    [win.contentView addSubview:self.originBar];

    NSTextField *label = [NSTextField labelWithString:@"about:blank"];
    label.font = [NSFont systemFontOfSize:12 weight:NSFontWeightMedium];
    CGFloat labelHeight = ceil(label.intrinsicContentSize.height);
    label.frame = NSMakeRect(12, floor((barHeight - labelHeight) / 2), size.width - 12 - 28 - 16, labelHeight);
    label.autoresizingMask = NSViewWidthSizable;
    label.lineBreakMode = NSLineBreakByTruncatingMiddle;
    label.usesSingleLineMode = YES;
    label.selectable = YES;
    self.originLabel = label;
    [self.originBar addSubview:label];

    __weak SSPopupWindowController *weakSelf = self;
    SSButton *vBtn = [[SSButton alloc] initWithFrame:NSMakeRect(size.width - 36, 3, 28, 28)];
    vBtn.autoresizingMask = NSViewMinXMargin;
    [vBtn setAccessibilityElement:YES];
    vBtn.accessibilityRole = NSAccessibilityButtonRole;
    vBtn.leadingIcon = SSIconShield;
    vBtn.tier = SSButtonTierQuiet;
    vBtn.onClick = ^{
        [weakSelf triggerVaultButton];
    };
    self.vaultButton = vBtn;
    [self.originBar addSubview:vBtn];

    view.frame = NSMakeRect(0, 0, size.width, size.height - barHeight);
    view.autoresizingMask = NSViewWidthSizable | NSViewHeightSizable;
    view.navigationDelegate = self;
    view.UIDelegate = self;
    [win.contentView addSubview:view];

    self.errorBanner = [[SSToastBannerView alloc] initWithFrame:
        NSMakeRect(10, 10, size.width - 20, 34)];
    self.errorBanner.autoresizingMask = NSViewWidthSizable | NSViewMaxYMargin;
    self.errorBanner.tone = @"danger";
    self.errorBanner.hidden = YES;
    __weak SSToastBannerView *banner = self.errorBanner;
    self.errorBanner.onDismiss = ^{ banner.hidden = YES; };
    [win.contentView addSubview:self.errorBanner];

    self.popoverBackdrop = [[SSOverlayBackdropView alloc] initWithFrame:
        NSMakeRect(0, 0, size.width, size.height - barHeight)];
    self.popoverBackdrop.autoresizingMask = NSViewWidthSizable | NSViewHeightSizable;
    self.popoverBackdrop.hidden = YES;
    self.popoverBackdrop.onBackdropClick = ^{
        [weakSelf dismissCandidatePopover];
    };
    [win.contentView addSubview:self.popoverBackdrop];

    [self applyPalette:self.ownerWindow.palette];
    for (NSString *key in @[@"URL", @"title"]) {
        [view addObserver:self forKeyPath:key options:0 context:kSSWebViewKVOContext];
    }
    [self updateOrigin];
    [self syncVaultUi];
    if (!gBackgroundSmokeMode) [parent addChildWindow:win ordered:NSWindowAbove];
    ssPresentWindow(win);
}

- (NSString *)effectiveCommittedUrlForVault {
    if (self.isProvisionalNavigation || !self.hasCommittedDocument || self.committedURL.length == 0) {
        return nil;
    }
    NSURL *liveURL = self.webView.URL;
    NSURL *committed = [NSURL URLWithString:self.committedURL];
    if (!liveURL || !committed || !ssUrlsShareHttpOrigin(liveURL, committed)) {
        return nil;
    }
    return self.committedURL;
}

- (void)triggerVaultButton {
    SSBrowserWindowController *owner = self.ownerWindow;
    if (!owner) return;
    NSString *effUrl = [self effectiveCommittedUrlForVault];
    ss_rust_on_popup_vault_button_pressed(owner.windowId, self.popupId, effUrl.UTF8String);
}

- (void)showPopupNoticeTone:(NSString *)tone message:(NSString *)message {
    if (!self.errorBanner || message.length == 0) return;
    self.errorBanner.tone = tone.length ? tone : @"info";
    self.errorBanner.message = message;
    self.errorBanner.toolTip = message;
    self.errorBanner.hidden = NO;
    self.errorBanner.needsDisplay = YES;
}

- (void)dismissCandidatePopover {
    if (!self.popoverBackdrop) return;
    self.popoverBackdrop.hidden = YES;
    self.popoverBackdrop.cardView = nil;
    for (NSView *sub in [self.popoverBackdrop.subviews copy]) {
        [sub removeFromSuperview];
    }
    self.popoverCard = nil;
    self.popoverScrollView = nil;
    [self.popoverRows removeAllObjects];
    self.popoverManageButton = nil;
    self.popoverCloseButton = nil;
    self.selectedCandidateIndex = -1;
}

- (void)presentCandidatePopoverWithVm:(NSDictionary *)vm {
    SSBrowserWindowController *owner = self.ownerWindow;
    SSPalette *p = owner.palette;
    if (!owner || !p || !self.popoverBackdrop || !self.window.contentView) return;

    for (NSView *sub in [self.popoverBackdrop.subviews copy]) {
        [sub removeFromSuperview];
    }
    [self.popoverRows removeAllObjects];

    NSArray<NSDictionary *> *candidates =
        [vm[@"candidates"] isKindOfClass:NSArray.class] ? vm[@"candidates"] : @[];
    NSSize contentSz = self.window.contentView.bounds.size;
    CGFloat barHeight = 34.0;
    CGFloat backdropH = MAX(120.0, contentSz.height - barHeight);
    self.popoverBackdrop.frame = NSMakeRect(0.0, 0.0, contentSz.width, backdropH);

    CGFloat cardW = MIN(320.0, MAX(220.0, contentSz.width - 16.0));
    CGFloat maxCardH = MIN(280.0, MAX(140.0, contentSz.height - barHeight - 20.0));
    CGFloat headerH = 38.0;
    CGFloat footerH = 42.0;
    CGFloat rowH = 54.0;
    CGFloat rowGap = 6.0;

    CGFloat bodyH = 60.0;
    CGFloat docH = 0.0;
    if (candidates.count > 0) {
        docH = (CGFloat)candidates.count * rowH +
               (CGFloat)(candidates.count > 1 ? (candidates.count - 1) : 0) * rowGap;
        CGFloat maxScrollH = MAX(rowH, maxCardH - headerH - footerH - 16.0);
        bodyH = MIN(docH, maxScrollH);
    }
    CGFloat cardH = MIN(maxCardH, headerH + 8.0 + bodyH + 8.0 + footerH);
    CGFloat cardX = MAX(8.0, contentSz.width - cardW - 8.0);
    // `popoverBackdrop` is flipped (`y = 0` sits immediately below `originBar`), matching
    // non-flipped `win.contentView` `y = height - barHeight - cardH - 4`.
    SSSurfaceBandView *card = [[SSSurfaceBandView alloc] initWithFrame:NSMakeRect(cardX, 4.0, cardW, cardH)];
    card.fillColor = p.surfaceRaised;
    card.boxBorderColor = p.borderSubtle;
    card.cornerRadius = 12.0;
    card.castsFloatingShadow = YES;
    self.popoverCard = card;
    self.popoverBackdrop.cardView = card;
    [self.popoverBackdrop addSubview:card];

    [card addSubview:ssMakeLabel(NSMakeRect(14.0, 10.0, cardW - 48.0, 18.0),
                                 @"このオリジンのログイン情報", 13.0, NSFontWeightSemibold, p.onSurface)];

    __weak SSPopupWindowController *weakSelf = self;
    SSButton *closeBtn = [[SSButton alloc] initWithFrame:NSMakeRect(cardW - 34.0, 7.0, 24.0, 24.0)];
    closeBtn.tier = SSButtonTierQuiet;
    closeBtn.leadingIcon = SSIconClose;
    closeBtn.palette = p;
    closeBtn.accessibilityLabel = @"候補一覧を閉じる";
    closeBtn.onClick = ^{
        [weakSelf dismissCandidatePopover];
    };
    self.popoverCloseButton = closeBtn;
    [card addSubview:closeBtn];

    SSSurfaceBandView *headDiv = [[SSSurfaceBandView alloc] initWithFrame:NSMakeRect(12.0, headerH - 1.0, cardW - 24.0, 1.0)];
    headDiv.fillColor = p.borderSubtle;
    [card addSubview:headDiv];

    NSMutableArray<NSView *> *loopViews = [NSMutableArray array];
    if (candidates.count == 0) {
        self.selectedCandidateIndex = -1;
        self.popoverScrollView = nil;
        NSTextField *emptyLbl = ssMakeWrappingLabel(
            NSMakeRect(16.0, headerH + 14.0, cardW - 32.0, bodyH - 8.0),
            @"このオリジンに一致するログイン情報はありません",
            12.5,
            NSFontWeightRegular,
            p.muted
        );
        [card addSubview:emptyLbl];
    } else {
        if (self.selectedCandidateIndex < 0 ||
            (NSUInteger)self.selectedCandidateIndex >= candidates.count) {
            self.selectedCandidateIndex = 0;
        }
        BOOL needsScroll = (docH > bodyH + 0.5);
        NSScrollView *scrollView = [[NSScrollView alloc]
            initWithFrame:NSMakeRect(12.0, headerH + 8.0, cardW - 24.0, bodyH)];
        scrollView.drawsBackground = NO;
        scrollView.borderType = NSNoBorder;
        scrollView.hasVerticalScroller = needsScroll;
        scrollView.hasHorizontalScroller = NO;
        scrollView.autohidesScrollers = YES;
        scrollView.scrollerStyle = NSScrollerStyleOverlay;
        self.popoverScrollView = scrollView;

        CGFloat rowW = scrollView.bounds.size.width - (needsScroll ? 8.0 : 0.0);
        SSFlippedView *docView = [[SSFlippedView alloc]
            initWithFrame:NSMakeRect(0.0, 0.0, scrollView.bounds.size.width, docH)];
        scrollView.documentView = docView;
        [card addSubview:scrollView];

        CGFloat y = 0.0;
        for (NSUInteger i = 0; i < candidates.count; i++) {
            NSDictionary *c = candidates[i];
            NSString *cipherId = [c[@"cipher_id"] isKindOfClass:NSString.class] ? c[@"cipher_id"] : @"";
            NSString *name = [c[@"name"] isKindOfClass:NSString.class] ? c[@"name"] : @"Login";
            NSString *userHint = [c[@"username_hint"] isKindOfClass:NSString.class] ? c[@"username_hint"] : @"";
            NSString *folder = [c[@"folder_name"] isKindOfClass:NSString.class] ? c[@"folder_name"] : nil;
            BOOL prefMatched = [c[@"preferred_folder_matched"] boolValue];
            BOOL hasTotp = [c[@"has_totp"] boolValue];
            BOOL selected = ((NSInteger)i == self.selectedCandidateIndex);

            SSPopupCandidateRowView *row = [[SSPopupCandidateRowView alloc]
                initWithFrame:NSMakeRect(0.0, y, rowW, rowH)];
            row.cipherId = cipherId;
            row.palette = p;
            [row setAccessibilityElement:YES];
            row.accessibilityRole = NSAccessibilityButtonRole;
            row.accessibilityLabel = userHint.length
                ? [NSString stringWithFormat:@"%@, %@", name, userHint]
                : name;

            CGFloat rightInset = 10.0;
            if (prefMatched) {
                NSString *badgeText = folder.length ? folder : @"優先";
                CGFloat bW = ssMeasureBadgeWidth(badgeText, 44.0, 96.0);
                SSBadgeView *fb = [[SSBadgeView alloc]
                    initWithFrame:NSMakeRect(rowW - bW - 10.0, 8.0, bW, 18.0)];
                fb.text = badgeText;
                fb.fillColor = p.surfaceSunken;
                fb.borderColor = p.primary;
                fb.textColor = p.primary;
                [row addSubview:fb];
                rightInset = bW + 18.0;
            }
            if (hasTotp) {
                CGFloat tbW = ssMeasureBadgeWidth(@"TOTP", 44.0, 64.0);
                SSBadgeView *tb = [[SSBadgeView alloc]
                    initWithFrame:NSMakeRect(rowW - tbW - 10.0, 29.0, tbW, 17.0)];
                tb.text = @"TOTP";
                tb.fillColor = p.surfaceSunken;
                tb.borderColor = p.borderSubtle;
                tb.textColor = p.muted;
                [row addSubview:tb];
                if (tbW + 18.0 > rightInset) rightInset = tbW + 18.0;
            }

            CGFloat textW = MAX(80.0, rowW - 12.0 - rightInset);
            NSTextField *nameLbl = ssMakeLabel(NSMakeRect(12.0, 8.0, textW, 18.0),
                                               name, 13.5, NSFontWeightSemibold, p.onSurface);
            NSString *displayHint = userHint.length ? userHint : @"（ユーザー名なし）";
            NSTextField *hintLbl = ssMakeLabel(NSMakeRect(12.0, 29.0, textW, 16.0),
                                               displayHint, 12.0, NSFontWeightRegular,
                                               selected ? p.onSurface : p.muted);
            row.nameLabel = nameLbl;
            row.hintLabel = hintLbl;
            [row addSubview:nameLbl];
            [row addSubview:hintLbl];
            row.isSelected = selected;

            uint64_t winId = owner.windowId;
            uint64_t popId = self.popupId;
            row.onSelect = ^{
                ss_rust_on_popup_select_autofill_candidate(winId, popId, cipherId.UTF8String);
            };
            [docView addSubview:row];
            [self.popoverRows addObject:row];
            [loopViews addObject:row];
            y += rowH + rowGap;
        }
    }

    CGFloat footTop = cardH - footerH;
    SSSurfaceBandView *footDiv = [[SSSurfaceBandView alloc]
        initWithFrame:NSMakeRect(12.0, footTop, cardW - 24.0, 1.0)];
    footDiv.fillColor = p.borderSubtle;
    [card addSubview:footDiv];

    uint64_t winId = owner.windowId;
    SSButton *manageBtn = [[SSButton alloc]
        initWithFrame:NSMakeRect(12.0, footTop + 7.0, cardW - 24.0, 28.0)];
    manageBtn.tier = SSButtonTierQuiet;
    manageBtn.title = @"Bitwarden 管理を開く…";
    manageBtn.palette = p;
    manageBtn.accessibilityLabel = @"Bitwarden 管理を開く";
    manageBtn.onClick = ^{
        [weakSelf dismissCandidatePopover];
        ss_rust_on_popup_open_vault_manage(winId);
    };
    self.popoverManageButton = manageBtn;
    [card addSubview:manageBtn];
    [loopViews addObject:manageBtn];
    [loopViews addObject:closeBtn];
    ssWireClosedKeyViewLoop(loopViews);

    self.popoverBackdrop.hidden = NO;
    if (self.selectedCandidateIndex >= 0 &&
        (NSUInteger)self.selectedCandidateIndex < self.popoverRows.count) {
        [self.window makeFirstResponder:self.popoverRows[(NSUInteger)self.selectedCandidateIndex]];
    } else {
        [self.window makeFirstResponder:manageBtn];
    }
}

- (void)toggleCandidatePopoverWithJson:(NSString *)jsonStr {
    if (self.popoverBackdrop && !self.popoverBackdrop.hidden) {
        [self dismissCandidatePopover];
        return;
    }
    if (jsonStr.length == 0) return;
    NSData *data = [jsonStr dataUsingEncoding:NSUTF8StringEncoding];
    id obj = data ? [NSJSONSerialization JSONObjectWithData:data options:0 error:nil] : nil;
    if (![obj isKindOfClass:NSDictionary.class]) return;
    self.selectedCandidateIndex = 0;
    [self presentCandidatePopoverWithVm:(NSDictionary *)obj];
}

- (void)moveCandidateSelectionBy:(NSInteger)delta {
    NSUInteger count = self.popoverRows.count;
    if (count == 0) return;
    NSInteger cur = self.selectedCandidateIndex;
    if (cur < 0) {
        cur = 0;
    } else {
        cur += delta;
        if (cur < 0) cur = 0;
        if ((NSUInteger)cur >= count) cur = (NSInteger)count - 1;
    }
    self.selectedCandidateIndex = cur;
    for (NSUInteger i = 0; i < count; i++) {
        self.popoverRows[i].isSelected = ((NSInteger)i == cur);
    }
    SSPopupCandidateRowView *selectedRow = self.popoverRows[(NSUInteger)cur];
    [selectedRow scrollRectToVisible:selectedRow.bounds];
    [self.window makeFirstResponder:selectedRow];
}

- (BOOL)handlePopoverKeyDown:(NSEvent *)event {
    if (!self.popoverBackdrop || self.popoverBackdrop.hidden) return NO;
    NSEventModifierFlags flags = event.modifierFlags & NSEventModifierFlagDeviceIndependentFlagsMask;
    BOOL hasMods = (flags & (NSEventModifierFlagCommand | NSEventModifierFlagOption |
                             NSEventModifierFlagControl | NSEventModifierFlagShift)) != 0;
    if (!hasMods && event.keyCode == 53) {
        [self dismissCandidatePopover];
        return YES;
    }
    if (!hasMods && event.keyCode == 126) {
        [self moveCandidateSelectionBy:-1];
        return YES;
    }
    if (!hasMods && event.keyCode == 125) {
        [self moveCandidateSelectionBy:1];
        return YES;
    }
    if (!hasMods && (event.keyCode == 36 || event.keyCode == 76)) {
        if (self.window.firstResponder == self.popoverManageButton && self.popoverManageButton.onClick) {
            self.popoverManageButton.onClick();
            return YES;
        }
        if (self.window.firstResponder == self.popoverCloseButton && self.popoverCloseButton.onClick) {
            self.popoverCloseButton.onClick();
            return YES;
        }
        if (self.selectedCandidateIndex >= 0 &&
            (NSUInteger)self.selectedCandidateIndex < self.popoverRows.count) {
            SSPopupCandidateRowView *row = self.popoverRows[(NSUInteger)self.selectedCandidateIndex];
            if (row.onSelect) row.onSelect();
            return YES;
        }
    }
    return NO;
}

- (void)syncVaultUi {
    SSBrowserWindowController *owner = self.ownerWindow;
    if (!owner || !self.vaultButton) return;
    SSPalette *p = owner.palette;
    NSString *effUrl = [self effectiveCommittedUrlForVault];
    NSString *jsonStr = ssTakeRustString(
        ss_rust_popup_vault_json_copy(owner.windowId, effUrl.UTF8String)
    );
    NSDictionary *vm = nil;
    if (jsonStr.length > 0) {
        NSData *data = [jsonStr dataUsingEncoding:NSUTF8StringEncoding];
        id obj = data ? [NSJSONSerialization JSONObjectWithData:data options:0 error:nil] : nil;
        if ([obj isKindOfClass:NSDictionary.class]) vm = obj;
    }
    BOOL unlocked = [vm[@"is_unlocked"] boolValue];
    self.vaultButton.palette = p;
    self.vaultButton.leadingIcon = unlocked ? SSIconKey : SSIconShield;
    self.vaultButton.tier = [vm[@"tier"] isEqual:@"secondary"] ? SSButtonTierSecondary : SSButtonTierQuiet;
    self.vaultButton.badge = [vm[@"badge"] isKindOfClass:NSString.class] ? vm[@"badge"] : nil;
    NSString *tip = [vm[@"tooltip"] isKindOfClass:NSString.class] ? vm[@"tooltip"] : @"Bitwarden";
    self.vaultButton.toolTip = tip;
    self.vaultButton.accessibilityLabel = tip;
    [self.vaultButton setNeedsDisplay:YES];

    if (!unlocked || !effUrl) {
        [self dismissCandidatePopover];
    } else if (self.popoverBackdrop && !self.popoverBackdrop.hidden && vm) {
        [self presentCandidatePopoverWithVm:vm];
    }
}

- (void)applyPalette:(SSPalette *)palette {
    self.window.appearance = self.ownerWindow.window.appearance;
    self.window.backgroundColor = palette.surfaceSubtle;
    self.originBar.fillColor = palette.surfaceSubtle;
    self.originBar.bottomBorderColor = palette.borderSubtle;
    self.originBar.needsDisplay = YES;
    self.originLabel.textColor = palette.onSurface;
    self.vaultButton.palette = palette;
    self.vaultButton.needsDisplay = YES;
    self.errorBanner.palette = palette;
    self.errorBanner.needsDisplay = YES;
    self.webView.underPageBackgroundColor = palette.surface;
    if (self.popoverBackdrop && !self.popoverBackdrop.hidden) {
        [self syncVaultUi];
    }
}

- (void)updateOrigin {
    NSURL *url = self.committedURL.length ? [NSURL URLWithString:self.committedURL] : nil;
    NSString *origin = @"about:blank";
    if (url.host.length) {
        NSString *port = url.port ? [@":" stringByAppendingString:url.port.stringValue] : @"";
        origin = [NSString stringWithFormat:@"%@://%@%@", url.scheme, url.host, port];
    }
    if (![self.originLabel.stringValue isEqualToString:origin]) {
        self.originChangeCount++;
        [self dismissCandidatePopover];
    }
    self.originLabel.stringValue = origin;
    self.originLabel.toolTip = origin;
    self.window.title = origin;
    [self syncVaultUi];
}

- (void)windowDidResize:(NSNotification *)notification {
    (void)notification;
    if (self.popoverBackdrop && !self.popoverBackdrop.hidden) {
        [self syncVaultUi];
    }
}

- (void)observeValueForKeyPath:(NSString *)key ofObject:(id)object change:(NSDictionary *)change context:(void *)context {
    if (context == kSSWebViewKVOContext) {
        WKWebView *wv = self.webView;
        if (!self.isProvisionalNavigation && self.committedURL.length > 0 &&
            ssUrlsShareHttpOrigin(wv.URL, [NSURL URLWithString:self.committedURL])) {
            self.committedURL = wv.URL.absoluteString;
            [self updateOrigin];
        }
    } else {
        [super observeValueForKeyPath:key ofObject:object change:change context:context];
    }
}

- (void)webView:(WKWebView *)webView didStartProvisionalNavigation:(WKNavigation *)navigation {
    (void)webView;
    [self.webView clearContextMenuCapture];
    self.provisionalNavigation = navigation;
    self.isProvisionalNavigation = YES;
    [self dismissCandidatePopover];
    [self syncVaultUi];
}

- (void)webView:(WKWebView *)webView didCommitNavigation:(WKNavigation *)navigation {
    [self.webView clearContextMenuCapture];
    if (self.isProvisionalNavigation && navigation != self.provisionalNavigation) return;
    self.provisionalNavigation = nil;
    self.isProvisionalNavigation = NO;
    self.committedURL = webView.URL.absoluteString;
    if (self.committedURL.length && ![self.committedURL isEqualToString:@"about:blank"]) {
        self.hasCommittedDocument = YES;
    }
    self.errorBanner.hidden = YES;
    [self updateOrigin];
}

- (void)webView:(WKWebView *)webView didFinishNavigation:(WKNavigation *)navigation {
    (void)webView;
    (void)navigation;
    if (!self.isProvisionalNavigation) [self updateOrigin];
}

- (void)showNavigationError:(NSError *)error webView:(WKWebView *)webView {
    char message[1024];
    if (!ss_rust_on_popup_navigation_failed(error.domain.UTF8String, (int64_t)error.code,
            ssFailedNavigationURL(error, webView).UTF8String, error.localizedDescription.UTF8String,
            message, sizeof(message))) return;
    self.errorBanner.tone = @"danger";
    self.errorBanner.message = [NSString stringWithUTF8String:message];
    self.errorBanner.toolTip = self.errorBanner.message;
    self.errorBanner.hidden = NO;
    self.errorBanner.needsDisplay = YES;
}

- (void)webView:(WKWebView *)webView didFailProvisionalNavigation:(WKNavigation *)navigation
      withError:(NSError *)error {
    if (navigation != self.provisionalNavigation) return;
    self.provisionalNavigation = nil;
    self.isProvisionalNavigation = NO;
    [self syncVaultUi];
    [self showNavigationError:error webView:webView];
}

- (void)webView:(WKWebView *)webView didFailNavigation:(WKNavigation *)navigation
      withError:(NSError *)error {
    (void)navigation;
    if (!self.isProvisionalNavigation) [self showNavigationError:error webView:webView];
}

- (void)webView:(WKWebView *)webView decidePolicyForNavigationAction:(WKNavigationAction *)action
                    decisionHandler:(void (^)(WKNavigationActionPolicy))decisionHandler {
    SSBrowserWindowController *owner = self.ownerWindow;
    NSString *source = ssLiveOpenerOrActiveTab(owner, self.openerTabId);
    decisionHandler(ssLinkNavigationPolicy(webView, action, owner, source));
}

- (WKWebView *)webView:(WKWebView *)webView
    createWebViewWithConfiguration:(WKWebViewConfiguration *)configuration
               forNavigationAction:(WKNavigationAction *)action
                    windowFeatures:(WKWindowFeatures *)features {
    return [self.ownerWindow createChildFrom:webView configuration:configuration action:action features:features];
}

- (void)webViewDidClose:(WKWebView *)webView {
    if (webView != self.webView) return;
    NSWindow *parent = self.ownerWindow.window;
    [self.window close];
    if (!gBackgroundSmokeMode && parent.isVisible) [parent makeKeyAndOrderFront:nil];
}

- (void)windowWillClose:(NSNotification *)notification {
    (void)notification;
    [self dismissCandidatePopover];
    self.window.delegate = nil;
    [self.window.parentWindow removeChildWindow:self.window];
    SSWebView *view = self.webView;
    view.navigationDelegate = nil;
    view.UIDelegate = nil;
    for (NSString *key in @[@"URL", @"title"]) {
        [view removeObserver:self forKeyPath:key context:kSSWebViewKVOContext];
    }
    if (!self.retainedForDownload) [view stopLoading];
    [view removeFromSuperview];
    self.webView = nil;
    SSBrowserWindowController *owner = self.ownerWindow;
    NSString *opener = self.openerTabId;
    BOOL release = owner && !owner.suppressCloseCallback && !self.releasedOpener && opener.length;
    self.releasedOpener = YES;
    [owner.popupControllers removeObjectIdenticalTo:self];
    if (release) ss_rust_on_popup_closed(owner.windowId, opener.UTF8String);
}
@end

static const NSUInteger SSIconByteLimit = 512 * 1024;

static NSData *ssRasterizeFaviconToPNG(NSData *rawData) {
    if (!rawData.length || rawData.length > SSIconByteLimit) return nil;
    CGImageSourceRef source = CGImageSourceCreateWithData((__bridge CFDataRef)rawData, NULL);
    if (!source) return nil;
    NSString *type = (__bridge NSString *)CGImageSourceGetType(source);
    NSArray *raster = @[@"public.png", @"public.jpeg", @"public.webp", @"com.compuserve.gif", @"com.microsoft.ico"];
    CGImageRef image = NULL;
    if (type && [raster containsObject:type] && CGImageSourceGetCount(source)) {
        NSDictionary *props = CFBridgingRelease(CGImageSourceCopyPropertiesAtIndex(source, 0, NULL));
        NSInteger w = [props[(__bridge NSString *)kCGImagePropertyPixelWidth] integerValue];
        NSInteger h = [props[(__bridge NSString *)kCGImagePropertyPixelHeight] integerValue];
        if (w > 0 && h > 0 && w <= 2048 && h <= 2048) {
            image = CGImageSourceCreateImageAtIndex(source, 0, NULL);
        }
    }
    CFRelease(source);
    if (!image) return nil;
    NSBitmapImageRep *rep = [[NSBitmapImageRep alloc] initWithBitmapDataPlanes:NULL
        pixelsWide:32 pixelsHigh:32 bitsPerSample:8 samplesPerPixel:4 hasAlpha:YES isPlanar:NO
        colorSpaceName:NSDeviceRGBColorSpace bytesPerRow:0 bitsPerPixel:0];
    NSGraphicsContext *context = rep ? [NSGraphicsContext graphicsContextWithBitmapImageRep:rep] : nil;
    if (context) {
        CGFloat width = CGImageGetWidth(image), height = CGImageGetHeight(image);
        CGFloat scale = 32 / MAX(width, height);
        NSRect target = NSMakeRect((32 - width * scale) / 2, (32 - height * scale) / 2,
                                   width * scale, height * scale);
        context.imageInterpolation = NSImageInterpolationHigh;
        CGContextClearRect(context.CGContext, CGRectMake(0, 0, 32, 32));
        CGContextDrawImage(context.CGContext, target, image);
    }
    CGImageRelease(image);
    if (!context) return nil;
    NSData *png = [rep representationUsingType:NSBitmapImageFileTypePNG properties:@{}];
    return png.length && png.length <= 65536 ? png : nil;
}

// Stream responses so an unknown or deceptive Content-Length cannot bypass the limit.
@interface SSIconDownload : NSObject <NSURLSessionDataDelegate>
@property (nonatomic, strong) NSMutableData *bytes;
@property (nonatomic, copy) void (^completion)(NSData *);
@end

@implementation SSIconDownload
- (void)start:(NSURL *)url completion:(void (^)(NSData *))completion {
    self.completion = completion;
    NSURLSessionConfiguration *config = NSURLSessionConfiguration.ephemeralSessionConfiguration;
    config.HTTPCookieStorage = nil;
    config.HTTPShouldSetCookies = NO;
    config.URLCredentialStorage = nil;
    config.URLCache = nil;
    config.timeoutIntervalForRequest = 5;
    config.timeoutIntervalForResource = 5;
    config.HTTPAdditionalHeaders = @{@"User-Agent": @"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/150.0.0.0 Safari/537.36"};
    NSURLSession *session = [NSURLSession sessionWithConfiguration:config delegate:self
                                                    delegateQueue:NSOperationQueue.mainQueue];
    [[session dataTaskWithURL:url] resume];
}
- (void)URLSession:(NSURLSession *)session task:(NSURLSessionTask *)task
        willPerformHTTPRedirection:(NSHTTPURLResponse *)response newRequest:(NSURLRequest *)request
        completionHandler:(void (^)(NSURLRequest *))complete {
    NSURL *url = request.URL;
    complete([url.scheme.lowercaseString isEqualToString:@"https"] && !url.user && !url.password ? request : nil);
}
- (void)URLSession:(NSURLSession *)session dataTask:(NSURLSessionDataTask *)task
        didReceiveResponse:(NSURLResponse *)response completionHandler:(void (^)(NSURLSessionResponseDisposition))complete {
    NSInteger status = [response isKindOfClass:NSHTTPURLResponse.class] ? [(NSHTTPURLResponse *)response statusCode] : 0;
    BOOL valid = status >= 200 && status < 300 && response.expectedContentLength <= (int64_t)SSIconByteLimit
        && ![response.MIMEType.lowercaseString containsString:@"svg"];
    if (valid) self.bytes = [NSMutableData data];
    complete(valid ? NSURLSessionResponseAllow : NSURLSessionResponseCancel);
}
- (void)URLSession:(NSURLSession *)session dataTask:(NSURLSessionDataTask *)task didReceiveData:(NSData *)data {
    if (!self.bytes || data.length > SSIconByteLimit - self.bytes.length) {
        self.bytes = nil;
        [task cancel];
        return;
    }
    [self.bytes appendData:data];
}
- (void)URLSession:(NSURLSession *)session task:(NSURLSessionTask *)task didCompleteWithError:(NSError *)error {
    [session finishTasksAndInvalidate];
    self.completion(error ? nil : self.bytes);
}
@end

@implementation SSTabWebViewEntry
- (BOOL)isChildContext { return self.isAdoptedChildTab; }
- (void)closeEmptyChild {
    if (self.ownerWindow) ss_rust_on_tab_closed(self.ownerWindow.windowId, self.tabId.UTF8String);
}

- (BOOL)acceptsIcon:(NSUInteger)generation page:(NSString *)page {
    return generation == self.iconGeneration && !self.isProvisionalNavigation &&
        self.ownerWindow.liveWebViews[self.tabId] == self && [self.committedURL isEqualToString:page] &&
        [self.webView.URL.absoluteString isEqualToString:page];
}

- (void)tryIcons:(NSArray<NSString *> *)icons index:(NSUInteger)index page:(NSString *)page
      generation:(NSUInteger)generation {
    if (![self acceptsIcon:generation page:page]) return;
    if (index >= icons.count) {
        if (!self.hasPageIcon) {
            ss_rust_on_tab_favicon_cleared(self.ownerWindow.windowId, self.tabId.UTF8String, page.UTF8String);
        }
        return;
    }
    __weak SSTabWebViewEntry *weakSelf = self;
    void (^consume)(NSData *) = ^(NSData *raw) {
        SSTabWebViewEntry *entry = weakSelf;
        if (![entry acceptsIcon:generation page:page]) return;
        NSData *png = ssRasterizeFaviconToPNG(raw);
        if (!png) {
            [entry tryIcons:icons index:index + 1 page:page generation:generation];
            return;
        }
        entry.hasPageIcon = YES;
        ss_rust_on_tab_favicon_png(entry.ownerWindow.windowId, entry.tabId.UTF8String,
                                   page.UTF8String, png.bytes, png.length);
    };
    NSString *candidate = icons[index];
    if ([candidate.lowercaseString hasPrefix:@"data:"]) {
        NSRange comma = [candidate rangeOfString:@","];
        if (comma.location == NSNotFound || candidate.length - NSMaxRange(comma) > 4 * ((SSIconByteLimit + 2) / 3)) {
            consume(nil);
            return;
        }
        NSString *payload = [candidate substringFromIndex:NSMaxRange(comma)];
        consume([[NSData alloc] initWithBase64EncodedString:payload options:0]);
        return;
    }
    NSURL *url = [NSURL URLWithString:candidate];
    if (!url.host.length || url.user || url.password) {
        consume(nil);
        return;
    }
    if (!ssUrlsShareHttpOrigin(url, [NSURL URLWithString:page])) {
        if ([url.scheme.lowercaseString isEqualToString:@"https"]) {
            [[SSIconDownload new] start:url completion:consume];
        } else {
            consume(nil);
        }
        return;
    }
    NSString *fetchIcon =
        @"if(new URL(candidate).origin !== location.origin) return null;"
        @"const controller=new AbortController(), timer=setTimeout(()=>controller.abort(),5000);"
        @"try { const r=await fetch(candidate,{credentials:'same-origin',redirect:'manual',signal:controller.signal});"
        @"if(r.type==='opaqueredirect')return 'REDIRECT';"
        @"if(new URL(r.url).origin!==location.origin)return null;"
        @"if(!r.ok || /svg/i.test(r.headers.get('content-type')) || +r.headers.get('content-length')>524288) return null;"
        @"const reader=r.body.getReader(); let text='';"
        @"while(true){const {value,done}=await reader.read(); if(done)break;"
        @"if(text.length+value.length>524288)return null;"
        @"for(let i=0;i<value.length;i+=8192)text+=String.fromCharCode(...value.subarray(i,i+8192));}"
        @"return btoa(text); } finally {clearTimeout(timer);controller.abort();}";
    [self.webView callAsyncJavaScript:fetchIcon arguments:@{@"candidate":candidate} inFrame:nil
        inContentWorld:WKContentWorld.defaultClientWorld completionHandler:^(id result, NSError *error) {
        if (![weakSelf acceptsIcon:generation page:page]) return;
        if (error || [@"REDIRECT" isEqual:result]) {
            // Only the cookie-free session may follow redirects.
            [[SSIconDownload new] start:url completion:consume];
        } else {
            consume([result isKindOfClass:NSString.class] ?
                [[NSData alloc] initWithBase64EncodedString:result options:0] : nil);
        }
    }];
}

- (void)discoverIcons {
    NSString *page = self.committedURL;
    if (self.isProvisionalNavigation || !page.length ||
        !ssUrlsShareHttpOrigin(self.webView.URL, [NSURL URLWithString:page])) return;
    NSUInteger generation = ++self.iconGeneration;
    __weak SSTabWebViewEntry *weakSelf = self;
    NSString *collectIcons =
        @"const icons=[[],[],[]]; let dataCount=0;"
        @"for(const link of document.querySelectorAll('link[rel][href]')){"
        @"const rel=link.rel.trim().toLowerCase().split(/\\s+/);"
        @"const rank=rel.includes('icon')?(rel.includes('shortcut')?1:0):rel.includes('apple-touch-icon')?2:-1;"
        @"if(rank<0 || icons[rank].length>=8)continue;"
        @"try{const u=new URL(link.getAttribute('href'),document.baseURI);"
        @"if(u.protocol==='data:'){if(u.href.length>699100 || dataCount>=2 || "
        @"!/^data:image\\/(png|jpeg|jpg|webp|gif|x-icon|vnd\\.microsoft\\.icon);base64,[a-z0-9+/]+=*$/i.test(u.href))continue; dataCount++;}"
        @"else if(u.href.length>8192 || (u.protocol!=='https:' && (u.protocol!=='http:' || u.origin!==location.origin)) || u.username || u.password)continue;"
        @"icons[rank].push(u.href);}catch{}}"
        @"return [...new Set([...icons.flat(),location.origin+'/favicon.ico'])];";
    [self.webView callAsyncJavaScript:collectIcons arguments:@{} inFrame:nil
        inContentWorld:WKContentWorld.defaultClientWorld completionHandler:^(id result, NSError *error) {
        if (!error && [result isKindOfClass:NSArray.class])
            [weakSelf tryIcons:result index:0 page:page generation:generation];
    }];
}


- (void)dealloc {
    [self detachKVOFromWebView:_webView];
}

- (void)attachKVOToWebView:(WKWebView *)wv {
    if (!wv || self.isObservingKVO) {
        return;
    }
    for (NSString *kp in ssWebViewObservedKeyPaths()) {
        [wv addObserver:self
             forKeyPath:kp
                options:NSKeyValueObservingOptionNew
                context:kSSWebViewKVOContext];
    }
    self.isObservingKVO = YES;
}

- (void)detachKVOFromWebView:(WKWebView *)wv {
    if (!wv || !self.isObservingKVO) {
        return;
    }
    for (NSString *kp in ssWebViewObservedKeyPaths()) {
        @try {
            [wv removeObserver:self forKeyPath:kp context:kSSWebViewKVOContext];
        } @catch (NSException *exception) {
            (void)exception;
        }
    }
    self.isObservingKVO = NO;
}

- (void)observeValueForKeyPath:(NSString *)keyPath
                      ofObject:(id)object
                        change:(NSDictionary *)change
                       context:(void *)context {
    (void)keyPath;
    (void)object;
    (void)change;
    if (context != kSSWebViewKVOContext) {
        [super observeValueForKeyPath:keyPath ofObject:object change:change context:context];
        return;
    }
    if (self.kvoSyncScheduled) {
        return;
    }
    self.kvoSyncScheduled = YES;
    __weak SSTabWebViewEntry *weakSelf = self;
    dispatch_async(dispatch_get_main_queue(), ^{
        SSTabWebViewEntry *s = weakSelf;
        if (!s) {
            return;
        }
        s.kvoSyncScheduled = NO;
        WKWebView *wv = s.webView;
        if (!wv || !s.ownerWindow) {
            return;
        }
        // When no provisional navigation is in flight, same-origin URL mutations come from
        // committed SPA `history.pushState` / `replaceState` / fragment navigations.
        if (!s.isProvisionalNavigation && s.committedURL.length > 0 && wv.URL != nil) {
            NSURL *prevURL = [NSURL URLWithString:s.committedURL];
            if (prevURL && ssUrlsShareHttpOrigin(wv.URL, prevURL)) {
                NSString *liveStr = wv.URL.absoluteString;
                if (liveStr.length > 0 && ![liveStr isEqualToString:s.committedURL]) {
                    s.committedURL = liveStr;
                    if (!s.hasPageIcon) [s discoverIcons];
                }
            }
        }
        [s reportStateToRustWithWebView:wv];
    });
}

- (void)reportStateToRustWithWebView:(WKWebView *)wv {
    SSBrowserWindowController *owner = self.ownerWindow;
    if (!owner || !wv) {
        return;
    }
    // Never propagate uncommitted provisional `WKWebView.URL` or provisional title to Rust.
    const char *urlCStr = (!self.isProvisionalNavigation && self.committedURL.length > 0)
        ? self.committedURL.UTF8String
        : NULL;
    const char *titleCStr = (!self.isProvisionalNavigation)
        ? wv.title.UTF8String
        : NULL;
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

- (void)webView:(WKWebView *)webView decidePolicyForNavigationAction:(WKNavigationAction *)action
                    decisionHandler:(void (^)(WKNavigationActionPolicy))decisionHandler {
    decisionHandler(ssLinkNavigationPolicy(webView, action, self.ownerWindow, self.tabId));
}

- (WKWebView *)webView:(WKWebView *)webView
    createWebViewWithConfiguration:(WKWebViewConfiguration *)configuration
               forNavigationAction:(WKNavigationAction *)action
                    windowFeatures:(WKWindowFeatures *)features {
    return [self.ownerWindow createChildFrom:webView configuration:configuration action:action features:features];
}

- (void)webViewDidClose:(WKWebView *)webView {
    SSBrowserWindowController *owner = self.ownerWindow;
    if (webView == self.webView && owner.liveWebViews[self.tabId] == self) {
        webView.UIDelegate = nil;
        ss_rust_on_tab_closed(owner.windowId, self.tabId.UTF8String);
    }
}

- (void)webView:(WKWebView *)webView didStartProvisionalNavigation:(WKNavigation *)navigation {
    [self.webView clearContextMenuCapture];
    (void)navigation;
    self.iconGeneration++;
    self.isProvisionalNavigation = YES;
    [self reportStateToRustWithWebView:webView];
}

- (void)webView:(WKWebView *)webView didCommitNavigation:(WKNavigation *)navigation {
    [self.webView clearContextMenuCapture];
    (void)navigation;
    self.isProvisionalNavigation = NO;
    NSString *live = webView.URL.absoluteString;
    self.hasPageIcon = NO;
    self.committedURL = (live.length > 0) ? live : @"about:blank";
    if (self.committedURL.length && ![self.committedURL isEqualToString:@"about:blank"]) {
        self.hasCommittedDocument = YES;
    }
    SSBrowserWindowController *owner = self.ownerWindow;
    if (owner) ss_rust_on_webview_navigation_committed(owner.windowId, self.tabId.UTF8String);
    [self reportStateToRustWithWebView:webView];
    // A document can commit at the same URL without a scroll event. Preserve pending restores.
    if (owner && !self.hasPendingRestoreScroll) {
        ss_rust_on_webview_scroll(owner.windowId, self.tabId.UTF8String, 0.0, 0.0);
    }
}

- (void)webView:(WKWebView *)webView didFinishNavigation:(WKNavigation *)navigation {
    (void)navigation;
    if (!self.isProvisionalNavigation) {
        NSString *live = webView.URL.absoluteString;
        if (live.length > 0) {
            self.committedURL = live;
        }
    }
    [self reportStateToRustWithWebView:webView];
    [self discoverIcons];
    __weak SSTabWebViewEntry *weakTitleSelf = self;
    [webView evaluateJavaScript:@"document.title || ''" completionHandler:^(id titleRes, NSError *err) {
        (void)err;
        SSTabWebViewEntry *s = weakTitleSelf;
        SSBrowserWindowController *owner = s.ownerWindow;
        if (s && owner && !s.isProvisionalNavigation && s.committedURL.length > 0 &&
            [titleRes isKindOfClass:[NSString class]] && [(NSString *)titleRes length] > 0) {
            ss_rust_on_webview_state(
                owner.windowId,
                s.tabId.UTF8String,
                s.committedURL.UTF8String,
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

- (void)reportNavigationError:(NSError *)error webView:(WKWebView *)webView {
    self.isProvisionalNavigation = NO;
    self.hasPendingRestoreScroll = NO;
    [self reportStateToRustWithWebView:webView];
    SSBrowserWindowController *owner = self.ownerWindow;
    if (owner) {
        ss_rust_on_webview_navigation_failed(owner.windowId, self.tabId.UTF8String,
            error.domain.UTF8String, (int64_t)error.code, ssFailedNavigationURL(error, webView).UTF8String,
            error.localizedDescription.UTF8String);
    }
}

- (void)webView:(WKWebView *)webView didFailProvisionalNavigation:(WKNavigation *)navigation withError:(NSError *)error {
    (void)navigation;
    [self reportNavigationError:error webView:webView];
}

- (void)webView:(WKWebView *)webView didFailNavigation:(WKNavigation *)navigation withError:(NSError *)error {
    (void)navigation;
    [self reportNavigationError:error webView:webView];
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

static NSArray<NSDictionary *> *ssSidebarLayoutSignature(NSDictionary *vm) {
    NSArray *rows = vm[@"sidebar_rows"];
    if (![rows isKindOfClass:NSArray.class]) return @[];
    // A collapsed stack's count affects indices even when its children are hidden.
    NSArray *keys = @[@"kind", @"tab_id", @"stack_id", @"is_pinned", @"collapsed", @"tab_count", @"rect"];
    NSMutableArray *signature = [NSMutableArray arrayWithCapacity:rows.count];
    for (NSDictionary *row in rows) {
        [signature addObject:[row dictionaryWithValuesForKeys:keys]];
    }
    return signature;
}

@implementation SSBrowserWindowController
- (void)updateSidebarPreview {
    SSSidebarRowView *row = self.dragSource;
    if (!row || self.updatingSidebarPreview) return;
    self.updatingSidebarPreview = YES;
    NSPoint cursor = [self.tabDocumentView convertPoint:self.dragPoint fromView:nil];
    NSRect visible = self.tabDocumentView.visibleRect;
    NSRect frame = self.dragGhost.frame;
    frame.origin.y = MAX(NSMinY(visible), MIN(cursor.y - self.dragOffset, NSMaxY(visible) - NSHeight(frame)));
    self.dragGhost.frame = frame;

    NSSize size = self.rootView.bounds.size;
    char *json = [row isKindOfClass:SSTabRowView.class]
        ? ss_rust_preview_tab_drop_json(self.windowId, ((SSTabRowView *)row).tabId.UTF8String,
                                        size.width, size.height, cursor.y)
        : ss_rust_preview_stack_drop_json(self.windowId, ((SSStackHeaderView *)row).stackId.UTF8String,
                                          size.width, size.height, cursor.y);
    self.dragPreview = nil;
    if (json) {
        NSData *data = [NSData dataWithBytes:json length:strlen(json)];
        ss_rust_free_string(json);
        self.dragPreview = [NSJSONSerialization JSONObjectWithData:data options:0 error:NULL];
    }
    self.tabDropIndicatorView.hidden = !self.dragPreview;
    self.tabDropIndicatorView.frame = ssRectFromDict(self.dragPreview[@"indicator_rect"]);
    self.updatingSidebarPreview = NO;
}

- (void)tabScrollBoundsDidChange:(NSNotification *)notification {
    (void)notification;
    if (self.isDraggingSidebarItem) [self updateSidebarPreview];
}

- (void)scrollSidebarDuringDrag {
    NSClipView *clip = self.tabScrollView.contentView;
    NSPoint point = [clip convertPoint:self.dragPoint fromView:nil];
    CGFloat top = point.y - NSMinY(clip.bounds);
    CGFloat bottom = NSMaxY(clip.bounds) - point.y;
    CGFloat speed = (MAX(0, 24 - bottom) - MAX(0, 24 - top)) / 3;
    CGFloat limit = NSHeight(self.tabDocumentView.bounds) - NSHeight(clip.bounds);
    CGFloat next = MAX(0, MIN(limit, NSMinY(clip.bounds) + MAX(-8, MIN(8, speed))));
    if (speed == 0 || next == NSMinY(clip.bounds)) return;
    [clip scrollToPoint:NSMakePoint(0, next)];
    [self.tabScrollView reflectScrolledClipView:clip];
}

- (void)dragRow:(SSSidebarRowView *)row toPoint:(NSPoint)point {
    if (!self.isDraggingSidebarItem) {
        self.isDraggingSidebarItem = YES;
        [self.tabDocumentView setNeedsDisplay:YES];
        self.dragOffset = [row convertPoint:row.pressPoint fromView:nil].y;
        row.alphaValue = 0.45;
        SSSidebarDragGhostView *ghost = [[SSSidebarDragGhostView alloc] initWithFrame:row.frame];
        ghost.source = row;
        ghost.fillColor = self.palette.surfaceRaised;
        ghost.boxBorderColor = self.palette.borderControl;
        ghost.cornerRadius = 6;
        NSShadow *shadow = [[NSShadow alloc] init];
        shadow.shadowOffset = NSMakeSize(0, -8);
        shadow.shadowBlurRadius = 32;
        shadow.shadowColor = [NSColor colorWithWhite:0 alpha:0.25];
        ghost.wantsLayer = YES;
        ghost.shadow = shadow;
        self.dragGhost = ghost;
        [self.tabDocumentView addSubview:ghost];
        self.tabDropIndicatorView = [[SSSidebarDropIndicatorView alloc] initWithFrame:NSZeroRect];
        self.tabDropIndicatorView.color = self.palette.primary;
        self.tabDropIndicatorView.cornerRadius = 1;
        [self.tabDocumentView addSubview:self.tabDropIndicatorView];

        __weak SSBrowserWindowController *weakSelf = self;
        self.dragTimer = [NSTimer timerWithTimeInterval:1.0 / 60 repeats:YES block:^(NSTimer *timer) {
            (void)timer;
            [weakSelf scrollSidebarDuringDrag];
        }];
        [NSRunLoop.mainRunLoop addTimer:self.dragTimer forMode:NSRunLoopCommonModes];
    }
    self.dragPoint = point;
    [self updateSidebarPreview];
}

- (void)finishSidebarDrag:(BOOL)commit {
    if (!self.dragSource) return;
    [self.dragTimer invalidate];
    self.dragTimer = nil;
    SSSidebarRowView *source = self.dragSource;
    source.alphaValue = 1;
    [self.dragGhost removeFromSuperview];
    [self.tabDropIndicatorView removeFromSuperview];
    self.dragGhost = nil;
    self.tabDropIndicatorView = nil;
    self.dragSource = nil;
    self.isDraggingSidebarItem = NO;
    [self.tabDocumentView setNeedsDisplay:YES];
    NSDictionary *preview = self.dragPreview;
    self.dragPreview = nil;
    if (commit && preview) {
        NSUInteger index = [preview[@"target_index"] unsignedIntegerValue];
        if ([source isKindOfClass:SSTabRowView.class]) {
            NSString *stack = [preview[@"target_stack_id"] isKindOfClass:NSString.class] ? preview[@"target_stack_id"] : nil;
            ss_rust_on_reorder_tab(self.windowId, ((SSTabRowView *)source).tabId.UTF8String, index, stack.UTF8String);
        } else {
            ss_rust_on_reorder_stack(self.windowId, ((SSStackHeaderView *)source).stackId.UTF8String, index);
        }
    }
    // A synchronous topology sync clears the pending snapshot.
    if (self.pendingSidebarViewModel) [self syncWithViewModel:self.pendingSidebarViewModel];
}

- (void)windowDidResignKey:(NSNotification *)notification {
    (void)notification;
    [self finishSidebarDrag:NO];
}

- (void)vaultMenuAction:(NSMenuItem *)sender {
    if (sender.tag == SSToolbarActionVaultCreate) {
        ss_rust_on_vault_open_create(self.windowId, false);
    } else if (sender.tag == SSToolbarActionVaultGenerator) {
        ss_rust_on_vault_open_generator(self.windowId, false);
    } else {
        ss_rust_on_toolbar_action(self.windowId, (uint32_t)sender.tag);
    }
}

- (void)vaultCopyMenuAction:(NSMenuItem *)sender {
    NSDictionary *info = [sender.representedObject isKindOfClass:NSDictionary.class] ? sender.representedObject : nil;
    NSString *cid = info[@"cipher_id"];
    NSNumber *field = info[@"field"];
    if ([cid isKindOfClass:NSString.class] && cid.length > 0 && [field isKindOfClass:NSNumber.class]) {
        ss_rust_on_vault_copy_field(self.windowId, cid.UTF8String, field.unsignedIntValue);
    }
}

- (NSMenu *)buildVaultCopyMenuForCipherId:(NSString *)cipherId
                              hasUsername:(BOOL)hasUsername
                              hasPassword:(BOOL)hasPassword
                                  hasTotp:(BOOL)hasTotp {
    NSMenu *menu = [[NSMenu alloc] initWithTitle:@"コピー"];
    menu.autoenablesItems = NO;
    if (self.window.appearance) {
        menu.appearance = self.window.appearance;
    }
    void (^addCopy)(NSString *, uint32_t, BOOL) = ^(NSString *title, uint32_t fieldCode, BOOL enabled) {
        NSMenuItem *item = [menu addItemWithTitle:title action:@selector(vaultCopyMenuAction:) keyEquivalent:@""];
        item.target = self;
        item.representedObject = @{ @"cipher_id": cipherId ?: @"", @"field": @(fieldCode) };
        item.enabled = enabled;
    };
    addCopy(@"ユーザー名をコピー", 0, hasUsername);
    addCopy(@"パスワードをコピー", 1, hasPassword);
    addCopy(@"TOTP をコピー", 2, hasTotp);
    return menu;
}

- (NSString *)currentVaultEditorFormJson {
    NSString *folderId = @"";
    if (self.vaultEditorFolderPopup && self.vaultEditorFolderIds.count > 0) {
        NSInteger idx = self.vaultEditorFolderPopup.indexOfSelectedItem;
        if (idx >= 0 && (NSUInteger)idx < self.vaultEditorFolderIds.count) {
            folderId = self.vaultEditorFolderIds[(NSUInteger)idx];
        }
    }
    NSDictionary *dict = @{
        @"cipher_id": self.vaultEditorCipherId ?: @"",
        @"name": self.vaultEditorNameInput ? (self.vaultEditorNameInput.textField.stringValue ?: @"") : @"",
        @"username": self.vaultEditorUserInput ? (self.vaultEditorUserInput.textField.stringValue ?: @"") : @"",
        @"password": self.vaultEditorPasswordInput ? (self.vaultEditorPasswordInput.textField.stringValue ?: @"") : @"",
        @"totp": self.vaultEditorTotpInput ? (self.vaultEditorTotpInput.textField.stringValue ?: @"") : @"",
        @"uris_text": self.vaultEditorUrisInput ? (self.vaultEditorUrisInput.textView.string ?: @"") : @"",
        @"folder_id": folderId ?: @"",
    };
    NSData *data = [NSJSONSerialization dataWithJSONObject:dict options:0 error:NULL];
    if (!data) return @"{}";
    return [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding] ?: @"{}";
}

- (void)emitVaultGenOptionsFromControls {
    NSInteger len = self.vaultGenLengthSlider ? (NSInteger)llround(self.vaultGenLengthSlider.doubleValue) : 20;
    if (self.vaultGenLengthInput) {
        NSInteger typed = self.vaultGenLengthInput.textField.integerValue;
        if (typed > 0) len = typed;
    }
    uint8_t bits = 0;
    for (NSUInteger i = 0; i < self.vaultGenCheckboxes.count && i < 5; i++) {
        if (self.vaultGenCheckboxes[i].state == NSControlStateValueOn) {
            bits |= (uint8_t)(1u << i);
        }
    }
    ss_rust_on_vault_gen_options_changed(self.windowId, (size_t)MAX(0, len), bits);
}

- (void)vaultGenCheckboxToggled:(NSButton *)sender {
    (void)sender;
    [self emitVaultGenOptionsFromControls];
}

- (void)vaultGenSliderChanged:(NSSlider *)sender {
    NSInteger len = (NSInteger)llround(sender.doubleValue);
    if (self.vaultGenLengthInput) {
        self.vaultGenLengthInput.textField.stringValue = [NSString stringWithFormat:@"%ld", (long)len];
    }
    [self emitVaultGenOptionsFromControls];
}

- (void)ctxTogglePin:(NSMenuItem *)sender {
    NSString *tabId = [sender.representedObject isKindOfClass:[NSString class]] ? sender.representedObject : nil;
    if (tabId.length > 0) {
        ss_rust_on_tab_toggle_pin(self.windowId, tabId.UTF8String);
    }
}

- (void)ctxCreateOrMoveNewStack:(NSMenuItem *)sender {
    NSString *tabId = [sender.representedObject isKindOfClass:[NSString class]] ? sender.representedObject : nil;
    if (tabId.length > 0) {
        ss_rust_on_tab_create_stack(self.windowId, tabId.UTF8String);
    }
}

- (void)ctxMoveToExistingStack:(NSMenuItem *)sender {
    NSDictionary *ids = [sender.representedObject isKindOfClass:[NSDictionary class]] ? sender.representedObject : nil;
    NSString *tabId = [ids[@"tab_id"] isKindOfClass:[NSString class]] ? ids[@"tab_id"] : nil;
    NSString *stackId = [ids[@"stack_id"] isKindOfClass:[NSString class]] ? ids[@"stack_id"] : nil;
    if (tabId.length > 0 && stackId.length > 0) {
        ss_rust_on_tab_move_to_stack(self.windowId, tabId.UTF8String, stackId.UTF8String);
    }
}

- (void)ctxOpenNewTabInStack:(NSMenuItem *)sender {
    NSString *stackId = [sender.representedObject isKindOfClass:[NSString class]] ? sender.representedObject : nil;
    if (stackId.length > 0) {
        ss_rust_on_stack_open_new_tab(self.windowId, stackId.UTF8String);
    }
}

- (void)ctxRemoveFromStack:(NSMenuItem *)sender {
    NSString *tabId = [sender.representedObject isKindOfClass:[NSString class]] ? sender.representedObject : nil;
    if (tabId.length > 0) {
        ss_rust_on_tab_remove_from_stack(self.windowId, tabId.UTF8String);
    }
}

- (void)ctxUngroupStack:(NSMenuItem *)sender {
    NSString *stackId = [sender.representedObject isKindOfClass:[NSString class]] ? sender.representedObject : nil;
    if (stackId.length > 0) {
        ss_rust_on_stack_ungroup(self.windowId, stackId.UTF8String);
    }
}

- (void)ctxMoveTabToWorkspace:(NSMenuItem *)sender {
    NSArray<NSString *> *ids = sender.representedObject;
    NSString *tabId = ids[0];
    NSString *targetWsId = ids[1];
    ss_rust_on_tab_move_to_workspace(self.windowId, tabId.UTF8String, targetWsId.UTF8String);
}

- (void)ctxReloadTab:(NSMenuItem *)sender {
    NSString *tabId = [sender.representedObject isKindOfClass:[NSString class]] ? sender.representedObject : nil;
    if (tabId.length > 0) {
        ss_rust_on_tab_reload(self.windowId, tabId.UTF8String);
    }
}

- (void)ctxCloseTab:(NSMenuItem *)sender {
    NSString *tabId = [sender.representedObject isKindOfClass:[NSString class]] ? sender.representedObject : nil;
    if (tabId.length > 0) {
        ss_rust_on_tab_closed(self.windowId, tabId.UTF8String);
    }
}

- (void)ctxToggleCollapsed:(NSMenuItem *)sender {
    NSString *stackId = [sender.representedObject isKindOfClass:[NSString class]] ? sender.representedObject : nil;
    if (stackId.length > 0) {
        ss_rust_on_stack_toggle_collapsed(self.windowId, stackId.UTF8String);
    }
}

- (void)ctxCloseAllStackTabs:(NSMenuItem *)sender {
    NSString *stackId = [sender.representedObject isKindOfClass:[NSString class]] ? sender.representedObject : nil;
    if (stackId.length > 0) {
        ss_rust_on_stack_close_all_tabs(self.windowId, stackId.UTF8String);
    }
}

- (instancetype)initWithWindowId:(uint64_t)winId
                   workspaceUuid:(NSString *)wsUuid
                            rect:(NSRect)contentRect
                     displayUuid:(NSString *)displayUuid
                         spaceId:(uint64_t)spaceId
                       spaceUuid:(NSString *)spaceUuid
                         makeKey:(BOOL)makeKey {
    self = [super init];
    if (self) {
        _windowId = winId;
        _workspaceUuid = [wsUuid copy];
        _suppressGeometryCallbacks = YES;
        _requestedMakeKey = makeKey;
        _restoredOnInactiveSpace = NO;
        _sidebarItemViews = [NSMutableArray array];
        _popupControllers = [NSMutableArray array];
        _liveWebViews = [NSMutableDictionary dictionary];
        _syncedWorkspaces = @[];
        _syncedStacks = @[];

        NSScreen *targetScreen = ssFindTargetScreen(displayUuid, contentRect);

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
        _window.autorecalculatesKeyViewLoop = NO;

        NSRect bounds = NSMakeRect(0.0, 0.0, contentRect.size.width, contentRect.size.height);
        _rootView = [[SSRootContentView alloc] initWithFrame:bounds];
        _rootView.autoresizingMask = NSViewWidthSizable | NSViewHeightSizable;
        __weak SSBrowserWindowController *weakSelf = self;
        _rootView.onResize = ^(NSSize newSize) {
            (void)newSize;
            SSBrowserWindowController *s = weakSelf;
            if (!s || s.suppressGeometryCallbacks) return;
            [s reportPlacementSyncUI:YES scheduleFlush:YES];
        };
        _window.contentView = _rootView;

        CGFloat initSidebarW = bounds.size.width >= 960.0 ? 224.0 : 188.0;
        _toolbarView = [[SSSurfaceBandView alloc] initWithFrame:NSMakeRect(initSidebarW, 0.0, bounds.size.width - initSidebarW, 44.0)];
        _sidebarView = [[SSSurfaceBandView alloc] initWithFrame:NSMakeRect(0.0, 0.0, initSidebarW, bounds.size.height)];
        _sidebarHeaderView = [[SSSurfaceBandView alloc] initWithFrame:NSMakeRect(0.0, 0.0, initSidebarW, 44.0)];
        _sidebarFooterView = [[SSSurfaceBandView alloc] initWithFrame:NSMakeRect(0.0, MAX(0.0, bounds.size.height - 36.0), initSidebarW, 36.0)];
        [_sidebarView addSubview:_sidebarHeaderView];
        [_sidebarView addSubview:_sidebarFooterView];

        _webViewContainer = [[NSView alloc] initWithFrame:NSMakeRect(initSidebarW, 44.0, MAX(0.0, bounds.size.width - initSidebarW), MAX(0.0, bounds.size.height - 44.0))];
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
        [_rootView addSubview:_sidebarView];
        [_rootView addSubview:_webViewContainer];
        _settingsScroll = [[NSScrollView alloc] initWithFrame:_webViewContainer.frame];
        _settingsScroll.hasVerticalScroller = YES;
        _settingsScroll.autohidesScrollers = YES;
        _settingsScroll.hidden = YES;
        [_rootView addSubview:_settingsScroll];
        [_rootView addSubview:_toastView];
        [_rootView addSubview:_overlayBackdrop];

        [self setupToolbarAndSidebarControls];

        NSRect targetFrame = ssFrameForTargetScreen(_window, contentRect, targetScreen);
        ssApplyExactWindowFrame(_window, targetFrame);

        uint64_t targetSpaceId = 0;
        BOOL targetSpaceIsActive = YES;
        ssResolveTargetSpace(displayUuid, spaceId, spaceUuid, &targetSpaceId, &targetSpaceIsActive);

        if (gBackgroundSmokeMode) {
            _window.alphaValue = 0.0;
            _window.ignoresMouseEvents = YES;
            _window.collectionBehavior = NSWindowCollectionBehaviorManaged | NSWindowCollectionBehaviorIgnoresCycle;
            [_window orderBack:nil];
            if (targetSpaceId > 0) {
                ssMoveWindowToManagedSpace(_window, targetSpaceId);
                ssApplyExactWindowFrame(_window, targetFrame);
            }
        } else if (!makeKey || (targetSpaceId > 0 && !targetSpaceIsActive)) {
            [_window orderFront:nil];
            if (targetSpaceId > 0) {
                ssMoveWindowToManagedSpace(_window, targetSpaceId);
                if (!targetSpaceIsActive) {
                    _restoredOnInactiveSpace = YES;
                }
            }
            ssApplyExactWindowFrame(_window, targetFrame);
        } else {
            [_window makeKeyAndOrderFront:nil];
            if (targetSpaceId > 0) {
                uint64_t currentSpaceId = 0;
                ssQueryWindowSpace(_window, displayUuid, &currentSpaceId, NULL);
                if (currentSpaceId != targetSpaceId) {
                    ssMoveWindowToManagedSpace(_window, targetSpaceId);
                }
            }
            ssApplyExactWindowFrame(_window, targetFrame);
        }

        [_rootView layoutSubtreeIfNeeded];
        _window.delegate = self;
        _suppressGeometryCallbacks = NO;
    }
    return self;
}

- (void)onWorkspacePopupSelect:(NSMenuItem *)sender {
    NSString *wsId = [sender.representedObject isKindOfClass:[NSString class]] ? sender.representedObject : nil;
    if (wsId.length > 0) {
        ss_rust_on_workspace_select(self.windowId, wsId.UTF8String);
    }
}

- (void)onWorkspaceMenuCreateNew:(NSMenuItem *)sender {
    (void)sender;
    ss_rust_on_open_workspace_sheet(self.windowId, true);
}

- (void)onWorkspaceMenuManage:(NSMenuItem *)sender {
    (void)sender;
    ss_rust_on_open_workspace_sheet(self.windowId, false);
}

- (NSMenu *)buildWorkspaceSelectMenu {
    NSMenu *menu = [[NSMenu alloc] initWithTitle:@"Workspaces"];
    menu.autoenablesItems = NO;
    if (self.window.appearance) {
        menu.appearance = self.window.appearance;
    }
    for (NSDictionary *ws in self.syncedWorkspaces) {
        NSString *wsId = [ws[@"id"] isKindOfClass:[NSString class]] ? ws[@"id"] : @"";
        NSString *wsName = [ws[@"name"] isKindOfClass:[NSString class]] ? ws[@"name"] : @"Default";
        BOOL isCurrent = [ws[@"is_current_window"] boolValue];
        if (wsId.length == 0) {
            continue;
        }
        NSMenuItem *item = [[NSMenuItem alloc] initWithTitle:wsName
                                                      action:@selector(onWorkspacePopupSelect:)
                                               keyEquivalent:@""];
        item.target = self;
        item.representedObject = wsId;
        item.state = isCurrent ? NSControlStateValueOn : NSControlStateValueOff;
        [menu addItem:item];
    }
    return menu;
}

- (NSMenu *)buildWorkspaceActionMenu {
    NSMenu *menu = [[NSMenu alloc] initWithTitle:@"WorkspaceActions"];
    menu.autoenablesItems = NO;
    if (self.window.appearance) {
        menu.appearance = self.window.appearance;
    }
    NSMenuItem *createItem = [[NSMenuItem alloc] initWithTitle:@"新規 Workspace を作成…"
                                                        action:@selector(onWorkspaceMenuCreateNew:)
                                                 keyEquivalent:@""];
    createItem.target = self;
    [menu addItem:createItem];

    NSMenuItem *manageItem = [[NSMenuItem alloc] initWithTitle:@"Workspace を管理・削除…"
                                                        action:@selector(onWorkspaceMenuManage:)
                                                 keyEquivalent:@""];
    manageItem.target = self;
    [menu addItem:manageItem];
    return menu;
}

- (void)setupToolbarAndSidebarControls {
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

    _addressBox = [[SSInputBoxView alloc] initWithFrame:NSZeroRect secure:NO];
    _addressBox.leadingLabelText = @"URL";
    _addressBox.placeholderText = @"URL または検索語を入力";
    _addressBox.textField.accessibilityLabel = @"URL";
    _addressBox.onSubmit = ^(NSString *value) {
        SSBrowserWindowController *s = weakSelf;
        if (s) {
            [s.window makeFirstResponder:nil];
            ss_rust_on_address_submitted(s.windowId, value.UTF8String ?: "");
        }
    };
    _addressBox.onEscape = ^{
        SSBrowserWindowController *s = weakSelf;
        if (s) {
            [s.addressBox setCommittedTextValue:(s.syncedAddressText ?: @"")];
            [s.window makeFirstResponder:nil];
            [s.addressBox setNeedsDisplay:YES];
        }
    };
    _addressBox.onBlurUnsubmitted = ^{
        SSBrowserWindowController *s = weakSelf;
        SSButton *go = s.addressGoButton;
        if (!s || s.window.firstResponder == go || s.window.pendingFirstResponder == go) return;
        NSEvent *event = NSApp.currentEvent;
        if (event.type == NSEventTypeLeftMouseDown && event.window == s.window &&
            NSPointInRect([go convertPoint:event.locationInWindow fromView:nil], go.bounds)) return;
        [s.addressBox setCommittedTextValue:(s.syncedAddressText ?: @"")];
    };

    _addressGoButton = [[SSButton alloc] initWithFrame:NSZeroRect];
    _addressCopyButton = [[SSButton alloc] initWithFrame:NSZeroRect];
    _addressShareButton = [[SSButton alloc] initWithFrame:NSZeroRect];
    _addressGoButton.leadingIcon = SSIconGo;
    _addressCopyButton.leadingIcon = SSIconCopy;
    _addressShareButton.leadingIcon = SSIconShare;
    _addressGoButton.toolTip = @"入力したURLへ移動";
    _addressCopyButton.toolTip = @"URLをクリップボードにコピー";
    _addressShareButton.toolTip = @"URLを共有先へ送信";
    _addressShareButton.hidden = YES;
    _addressShareButton.enabled = NO;
    for (SSButton *button in @[_addressGoButton,_addressCopyButton,_addressShareButton]) {
        button.tier = SSButtonTierQuiet;
        [button setAccessibilityElement:YES];
        button.accessibilityRole = NSAccessibilityButtonRole;
        button.accessibilityLabel = button.toolTip;
        [_toolbarView addSubview:button];
    }
    _addressGoButton.onClick = ^{
        [weakSelf.addressBox submitCurrentText];
    };
    _addressGoButton.onResignFocus = ^{
        SSBrowserWindowController *s = weakSelf;
        if (s && !s.addressBox.isSubmitting) {
            [s.addressBox setCommittedTextValue:(s.syncedAddressText ?: @"")];
        }
    };
    _addressCopyButton.onClick = ^{
        if (weakSelf.addressCopyButton.enabled) ss_rust_copy_address(weakSelf.windowId);
    };
    _addressShareButton.onClick = ^{
        SSBrowserWindowController *s = weakSelf;
        if (s && !s.addressShareButton.hidden && s.addressShareButton.enabled) {
            [s triggerShareCurrentPage];
        }
    };

    _vaultButton = [[SSButton alloc] initWithFrame:NSZeroRect];
    [_vaultButton setAccessibilityElement:YES];
    _vaultButton.accessibilityRole = NSAccessibilityButtonRole;
    _vaultButton.onClick = ^{
        SSBrowserWindowController *s = weakSelf;
        if (s) ss_rust_on_toolbar_action(s.windowId, SSToolbarActionVaultPrimary);
    };

    _remoteLoginButton = [[SSButton alloc] initWithFrame:NSZeroRect];
    _remoteLoginButton.leadingIcon = SSIconBell;
    [_remoteLoginButton setAccessibilityElement:YES];
    _remoteLoginButton.accessibilityRole = NSAccessibilityButtonRole;
    _remoteLoginButton.onClick = ^{
        SSBrowserWindowController *s = weakSelf;
        if (s) ss_rust_on_toolbar_action(s.windowId, SSToolbarActionRemoteLoginBell);
    };

    _downloadsButton = [[SSButton alloc] initWithFrame:NSZeroRect];
    _downloadsButton.clipsToBounds = NO;
    _downloadsButton.tier = SSButtonTierQuiet;
    _downloadsButton.leadingIcon = SSIconDownloads;
    _downloadsButton.toolTip = SSOpenDownloadsTitle;
    [_downloadsButton setAccessibilityElement:YES];
    _downloadsButton.accessibilityRole = NSAccessibilityButtonRole;
    _downloadsButton.accessibilityLabel = SSOpenDownloadsTitle;
    _downloadsButton.accessibilityTitle = SSOpenDownloadsTitle;
    _downloadsButton.onClick = ^{ ssOpenDownloadsDirectory(); };

    _hamburgerButton = [[SSButton alloc] initWithFrame:NSZeroRect];
    _hamburgerButton.tier = SSButtonTierQuiet;
    _hamburgerButton.leadingIcon = SSIconHamburger;
    _hamburgerButton.toolTip = @"設定";
    _hamburgerButton.onClick = ^{
        SSBrowserWindowController *s = weakSelf;
        if (s) ss_rust_on_toolbar_action(s.windowId, SSToolbarActionSettings);
    };

    [_toolbarView addSubview:_backButton];
    [_toolbarView addSubview:_forwardButton];
    [_toolbarView addSubview:_reloadStopButton];
    [_toolbarView addSubview:_addressBox];
    [_toolbarView addSubview:_vaultButton];
    [_toolbarView addSubview:_remoteLoginButton];
    [_toolbarView addSubview:_downloadsButton];
    [_toolbarView addSubview:_hamburgerButton];

    _workspaceSelectButton = [[SSButton alloc] initWithFrame:NSZeroRect];
    _workspaceSelectButton.tier = SSButtonTierSecondary;
    _workspaceSelectButton.leadingIcon = SSIconWorkspace;
    _workspaceSelectButton.trailingIcon = SSIconChevronDown;
    _workspaceSelectButton.toolTip = @"Workspace を切り替え";
    _workspaceSelectButton.onClick = ^{
        SSBrowserWindowController *s = weakSelf;
        if (!s) return;
        NSMenu *menu = [s buildWorkspaceSelectMenu];
        if (menu.numberOfItems > 0) {
            [menu popUpMenuPositioningItem:nil
                                atLocation:NSMakePoint(0.0, s.workspaceSelectButton.bounds.size.height + 4.0)
                                    inView:s.workspaceSelectButton];
        }
    };

    _workspaceAddButton = [[SSButton alloc] initWithFrame:NSZeroRect];
    _workspaceAddButton.tier = SSButtonTierQuiet;
    _workspaceAddButton.leadingIcon = SSIconPlus;
    _workspaceAddButton.toolTip = @"新規 Workspace 作成・管理 (Cmd+Shift+N)";
    _workspaceAddButton.onClick = ^{
        SSBrowserWindowController *s = weakSelf;
        if (!s) return;
        NSMenu *menu = [s buildWorkspaceActionMenu];
        [menu popUpMenuPositioningItem:nil
                            atLocation:NSMakePoint(0.0, s.workspaceAddButton.bounds.size.height + 4.0)
                                inView:s.workspaceAddButton];
    };
    [_sidebarHeaderView addSubview:_workspaceSelectButton];
    [_sidebarHeaderView addSubview:_workspaceAddButton];

    _tabScrollView = [[SSTabScrollView alloc] initWithFrame:NSZeroRect];
    _tabScrollView.drawsBackground = NO;
    _tabScrollView.borderType = NSNoBorder;
    _tabScrollView.hasHorizontalScroller = NO;
    _tabScrollView.hasVerticalScroller = NO;
    _tabScrollView.autohidesScrollers = YES;
    _tabScrollView.scrollerStyle = NSScrollerStyleOverlay;
    _tabDocumentView = [[SSFlippedView alloc] initWithFrame:NSZeroRect];
    _tabScrollView.documentView = _tabDocumentView;
    _tabScrollView.contentView.postsBoundsChangedNotifications = YES;
    [NSNotificationCenter.defaultCenter addObserver:self selector:@selector(tabScrollBoundsDidChange:)
                                               name:NSViewBoundsDidChangeNotification object:_tabScrollView.contentView];
    [_sidebarView addSubview:_tabScrollView];

    _addTabButton = [[SSButton alloc] initWithFrame:NSZeroRect];
    _addTabButton.tier = SSButtonTierQuiet;
    _addTabButton.leadingIcon = SSIconPlus;
    _addTabButton.title = @"新しいタブ";
    _addTabButton.toolTip = @"新規タブ (Cmd+T)";
    _addTabButton.onClick = ^{
        SSBrowserWindowController *s = weakSelf;
        if (s) ss_rust_on_toolbar_action(s.windowId, SSToolbarActionNewTab);
    };
    [_sidebarFooterView addSubview:_addTabButton];
    self.window.initialFirstResponder = _addressBox.textField;
    [self wireMainChromeKeyViewLoop];
}

- (void)triggerShareCurrentPage {
    uint64_t wid = self.windowId;
    SSTabWebViewEntry *entry = self.activeTabId ? self.liveWebViews[self.activeTabId] : nil;
    WKWebView *webView = entry.webView;
    if (!webView) {
        ss_rust_share_page(wid, NULL, NULL, NULL);
        return;
    }
    NSString *js =
        @"(function(){"
         "  try {"
         "    const title = typeof document.title === 'string' ? document.title : '';"
         "    const selection = (window.getSelection ? String(window.getSelection()) : '') || '';"
         "    const excerpt = (document.body && typeof document.body.innerText === 'string')"
         "      ? document.body.innerText.slice(0, 12000) : '';"
         "    return { title: title, selection: selection, excerpt: excerpt };"
         "  } catch (_) {"
         "    return null;"
         "  }"
         "})();";
    [webView evaluateJavaScript:js completionHandler:^(id result, NSError *error) {
        if (error || ![result isKindOfClass:NSDictionary.class]) {
            ss_rust_share_page(wid, NULL, NULL, NULL);
            return;
        }
        NSDictionary *dict = (NSDictionary *)result;
        NSString *title = [dict[@"title"] isKindOfClass:NSString.class] ? dict[@"title"] : @"";
        NSString *selection = [dict[@"selection"] isKindOfClass:NSString.class] ? dict[@"selection"] : @"";
        NSString *excerpt = [dict[@"excerpt"] isKindOfClass:NSString.class] ? dict[@"excerpt"] : @"";
        ss_rust_share_page(wid, title.UTF8String, selection.UTF8String, excerpt.UTF8String);
    }];
}

- (void)wireMainChromeKeyViewLoop {
    if (!self.overlayBackdrop.hidden) return;
    NSMutableArray<NSView *> *ring = [@[
        self.workspaceSelectButton, self.workspaceAddButton
    ] mutableCopy];
    for (NSView *row in self.sidebarItemViews) {
        if ([row isKindOfClass:SSSidebarRowView.class]) [ring addObject:row];
    }
    [ring addObjectsFromArray:@[
        self.addTabButton, self.backButton, self.forwardButton, self.reloadStopButton,
        self.addressBox.textField, self.addressGoButton, self.addressCopyButton
    ]];
    if (!self.addressShareButton.hidden) {
        [ring addObject:self.addressShareButton];
    }
    [ring addObjectsFromArray:@[
        self.vaultButton, self.remoteLoginButton, self.downloadsButton, self.hamburgerButton
    ]];
    if (self.remoteLoginPane && !self.remoteLoginPane.hidden) {
        [ring addObject:self.remoteLoginPane.screenView];
        [ring addObject:self.remoteLoginPane.auxInput.textField];
        [ring addObject:self.remoteLoginPane.auxSendBtn];
    } else if (!self.settingsScroll.hidden && self.settingsPane) {
        ssCollectFocusableSubviews(self.settingsPane, ring);
    } else if (!self.webViewContainer.hidden && self.activeTabId) {
        WKWebView *web = self.liveWebViews[self.activeTabId].webView;
        if (web && !web.hidden) [ring addObject:web];
    }
    ssWireClosedKeyViewLoop(ring);
    // Keep the explicit chain stable. AppKit skips disabled controls in nextValidKeyView.
    if (self.addressShareButton.hidden) {
        self.addressShareButton.nextKeyView = nil;
        if (!self.addressCopyButton.enabled) {
            self.addressGoButton.nextKeyView = self.addressCopyButton;
            self.addressCopyButton.nextKeyView = self.vaultButton;
        }
    } else if (!self.addressCopyButton.enabled || !self.addressShareButton.enabled) {
        self.addressGoButton.nextKeyView = self.addressCopyButton;
        self.addressCopyButton.nextKeyView = self.addressShareButton;
        self.addressShareButton.nextKeyView = self.vaultButton;
    }
}

- (void)dealloc {
    [NSNotificationCenter.defaultCenter removeObserver:self];
}

- (void)windowWillClose:(NSNotification *)notification {
    (void)notification;
    [NSNotificationCenter.defaultCenter removeObserver:self name:NSViewBoundsDidChangeNotification
                                                object:self.tabScrollView.contentView];
    [self finishSidebarDrag:NO];
    self.window.delegate = nil;
    [self destroyAllWebViews];
    [gWindows removeObjectForKey:@(self.windowId)];
    if (!self.suppressCloseCallback) {
        ss_rust_on_window_closed(self.windowId);
    }
}

- (void)windowDidBecomeKey:(NSNotification *)notification {
    (void)notification;
    ss_rust_on_window_focused(self.windowId);
}

- (void)reportPlacementSyncUI:(BOOL)syncUI scheduleFlush:(BOOL)scheduleFlush {
    if (self.suppressGeometryCallbacks || !self.window || self.window.isMiniaturized) {
        return;
    }
    NSRect contentRect = [self.window contentRectForFrameRect:self.window.frame];
    NSScreen *screen = self.window.screen ?: ssFindTargetScreen(nil, contentRect);
    NSString *displayUuid = ssDisplayUuidForScreen(screen);
    BOOL hasScreenRect = (screen != nil);
    NSRect screenRect = hasScreenRect ? screen.frame : NSZeroRect;
    uint64_t spaceId = 0;
    NSString *spaceUuid = nil;
    ssQueryWindowSpace(self.window, displayUuid, &spaceId, &spaceUuid);
    SSMacosWindowPlacementEvent event = {
        .win_id = self.windowId,
        .x = contentRect.origin.x,
        .y = contentRect.origin.y,
        .w = contentRect.size.width,
        .h = contentRect.size.height,
        .display_uuid_or_null = displayUuid.UTF8String,
        .has_screen_rect = hasScreenRect ? true : false,
        .sx = screenRect.origin.x,
        .sy = screenRect.origin.y,
        .sw = screenRect.size.width,
        .sh = screenRect.size.height,
        .space_id = spaceId,
        .space_uuid_or_null = spaceUuid.UTF8String,
        .sync_ui = syncUI ? true : false,
        .schedule_flush = scheduleFlush ? true : false,
    };
    ss_rust_on_window_placement_changed(&event);
}

- (void)windowDidMove:(NSNotification *)notification {
    (void)notification;
    [self reportPlacementSyncUI:NO scheduleFlush:YES];
}

- (void)windowDidChangeScreen:(NSNotification *)notification {
    (void)notification;
    [self reportPlacementSyncUI:NO scheduleFlush:YES];
}

- (void)windowDidEndLiveResize:(NSNotification *)notification {
    (void)notification;
    [self reportPlacementSyncUI:YES scheduleFlush:YES];
}

- (void)destroyAllWebViews {
    for (SSPopupWindowController *popup in [self.popupControllers copy]) [popup.window close];
    for (NSString *tid in self.liveWebViews.allKeys) [self destroyWebViewForTabId:tid];
}

- (void)destroyWebViewForTabId:(NSString *)tabUuid {
    SSTabWebViewEntry *entry = self.liveWebViews[tabUuid];
    if (!entry) {
        return;
    }
    WKWebView *wv = entry.webView;
    [entry detachKVOFromWebView:wv];
    wv.navigationDelegate = nil;
    wv.UIDelegate = nil;
    if (!entry.retainedForDownload) [wv stopLoading];
    if (entry.ownsUserContentController) {
        WKUserContentController *ucc = wv.configuration.userContentController;
        BOOL shared = NO;
        for (SSTabWebViewEntry *other in self.liveWebViews.allValues) {
            if (other != entry && other.webView.configuration.userContentController == ucc) shared = YES;
        }
        for (SSPopupWindowController *popup in self.popupControllers) {
            if (popup.webView.configuration.userContentController == ucc) shared = YES;
        }
        if (!shared) {
            [ucc removeAllScriptMessageHandlersFromContentWorld:WKContentWorld.defaultClientWorld];
            [ucc removeAllUserScripts];
        }
    }
    [wv removeFromSuperview];
    entry.webView = nil;
    [self.liveWebViews removeObjectForKey:tabUuid];
    [self wireMainChromeKeyViewLoop];
}

- (void)attachView:(SSWebView *)wv entry:(SSTabWebViewEntry *)entry {
    wv.ssEntry = entry;
    wv.autoresizingMask = NSViewWidthSizable | NSViewHeightSizable;
    wv.navigationDelegate = entry;
    wv.UIDelegate = entry;
    if (self.palette) {
        wv.underPageBackgroundColor = self.palette.surface;
    }
    entry.webView = wv;
    [entry attachKVOToWebView:wv];
    self.liveWebViews[entry.tabId] = entry;
    wv.hidden = (self.activeTabId.length > 0 && ![entry.tabId isEqualToString:self.activeTabId]);
    [self.webViewContainer addSubview:wv];
    [self wireMainChromeKeyViewLoop];
}

- (WKWebView *)createChildFrom:(WKWebView *)source configuration:(WKWebViewConfiguration *)configuration
                        action:(WKNavigationAction *)action features:(WKWindowFeatures *)features {
    SSWebView *ssSource = [source isKindOfClass:SSWebView.class] ? (SSWebView *)source : nil;
    // WebKit can omit modifiers for window.open() called by a click handler.
    uint8_t modBits = ssModifierBitsFromNSEventFlags(action.modifierFlags);
    if (ssSource.lastLeftClickTimestamp > 0) {
        if (modBits == 0 && CFAbsoluteTimeGetCurrent() - ssSource.lastLeftClickTimestamp < 1.0) {
            modBits = ssSource.lastLeftClickModifierBits;
        }
        [ssSource clearLastLeftClick];
    }
    NSString *url = action.request.URL.absoluteString ?: @"";
    if (action.shouldPerformDownload) {
        if (ss_rust_navigation_action_policy(url.UTF8String, true, true, true) != 2) return nil;
    } else if (!ss_rust_navigation_allowed(url.UTF8String, true, true)) {
        return nil;
    }
    NSString *opener = ssSource.ssEntry.tabId;
    if ([source.UIDelegate isKindOfClass:SSPopupWindowController.class]) {
        opener = ((SSPopupWindowController *)source.UIDelegate).openerTabId;
    }
    // A URL-only stack tab cannot preserve a form submission or request body.
    NSString *method = action.request.HTTPMethod;
    if (!action.shouldPerformDownload && !features.width && !features.height &&
        action.navigationType != WKNavigationTypeFormSubmitted &&
        action.navigationType != WKNavigationTypeFormResubmitted &&
        (!method.length || [method caseInsensitiveCompare:@"GET"] == NSOrderedSame)) {
        uint8_t act = ss_rust_link_click_action(modBits);
        if (act == 2 && ssIsHttpOrHttpsUrlString(url) && ss_rust_is_navigable_url_allowed(url.UTF8String)) {
            NSString *sourceTabId = ssLiveOpenerOrActiveTab(self, opener);
            if (sourceTabId.length) {
                ss_rust_on_open_link_in_tab_stack(self.windowId, sourceTabId.UTF8String, url.UTF8String);
                return nil;
            }
        }
    }
    // WebKit performs the original navigation after this delegate returns.
    configuration.upgradeKnownHostsToHTTPS = NO;
    SSWebView *child = [[SSWebView alloc] initWithFrame:self.webViewContainer.bounds configuration:configuration];
    if (features.width || features.height) {
        SSPopupWindowController *popup = [[SSPopupWindowController alloc] init];
        popup.ownerWindow = self;
        popup.openerTabId = opener;
        if (popup.openerTabId.length) ss_rust_on_popup_opened(self.windowId, popup.openerTabId.UTF8String);
        [self.popupControllers addObject:popup];
        [popup presentView:child features:features];
    } else {
        if (self.pendingTab) return nil;
        self.pendingTab = child;
        self.pendingOpener = opener;
        // WebKit owns the original request. Ephemeral URLs cannot be restored from disk.
        if (action.shouldPerformDownload) url = @"about:blank";
        char tabId[37] = {0};
        bool adopted = ss_rust_on_adopt_popup_tab(self.windowId, url.UTF8String, tabId, sizeof(tabId));
        self.pendingTab = nil;
        self.pendingOpener = nil;
        if (!adopted) return nil;
    }
    return child;
}

- (void)spawnOrRestoreWebViewForTabId:(NSString *)tabUuid
                                  url:(NSString *)urlStr
                              scrollX:(double)scrollX
                              scrollY:(double)scrollY {
    BOOL hasTargetUrl = (urlStr.length > 0 && ![urlStr isEqualToString:@"about:blank"]);
    SSTabWebViewEntry *existing = self.liveWebViews[tabUuid];
    if (existing && existing.webView) {
        existing.webView.frame = self.webViewContainer.bounds;
        if (hasTargetUrl) {
            NSURL *targetURL = [NSURL URLWithString:urlStr];
            if (targetURL) {
                existing.hasPendingRestoreScroll = (scrollX > 0.5 || scrollY > 0.5);
                existing.restoreScrollX = scrollX;
                existing.restoreScrollY = scrollY;
                existing.isProvisionalNavigation = YES;
                [existing.webView loadRequest:[NSURLRequest requestWithURL:targetURL]];
            }
        }
        return;
    }

    NSUUID *wsUUID = [[NSUUID alloc] initWithUUIDString:self.workspaceUuid];
    WKWebViewConfiguration *cfg = [[WKWebViewConfiguration alloc] init];
    // Preserve explicit HTTP URLs. Starstream handles scheme completion for bare domains.
    cfg.upgradeKnownHostsToHTTPS = NO;
    cfg.applicationNameForUserAgent = @"Version/18.3 Safari/605.1.15";
    if (wsUUID) {
        cfg.websiteDataStore = [WKWebsiteDataStore dataStoreForIdentifier:wsUUID];
    }

    SSTabWebViewEntry *entry = [[SSTabWebViewEntry alloc] init];
    entry.ownerWindow = self;
    entry.tabId = tabUuid;
    entry.committedURL = hasTargetUrl ? nil : @"about:blank";
    entry.isProvisionalNavigation = hasTargetUrl;
    entry.hasPendingRestoreScroll = (scrollX > 0.5 || scrollY > 0.5);
    entry.restoreScrollX = scrollX;
    entry.restoreScrollY = scrollY;

    SSScriptMessageProxy *proxy = [[SSScriptMessageProxy alloc] init];
    proxy.ownerWindow = self;
    entry.ownsUserContentController = YES;
    [cfg.userContentController addScriptMessageHandler:proxy
                                          contentWorld:WKContentWorld.defaultClientWorld
                                                  name:@"ssScroll"];
    [cfg.userContentController addScriptMessageHandler:proxy
                                          contentWorld:WKContentWorld.defaultClientWorld
                                                  name:@"ssContextMenu"];
    [cfg.userContentController addScriptMessageHandler:proxy
                                          contentWorld:WKContentWorld.defaultClientWorld
                                                  name:@"ssLinkClick"];

    NSString *contextMenuHookJS =
        @"(function(){"
         "  function extractHrefString(node){"
         "    if (!node) return '';"
         "    if (typeof node.href === 'string') return node.href;"
         "    if (node.href && typeof node.href.baseVal === 'string') return node.href.baseVal;"
         "    if (typeof node.getAttribute === 'function') return node.getAttribute('href') || '';"
         "    return '';"
         "  }"
         "  function parseHttpUrl(raw){"
         "    if (!raw) return '';"
         "    try {"
         "      const parsed = new URL(raw, document.baseURI);"
         "      if (parsed.protocol === 'http:' || parsed.protocol === 'https:') return parsed.href;"
         "    } catch (_) {}"
         "    return '';"
         "  }"
         "  function parseDownloadUrl(raw){"
         "    if (!raw) return '';"
         "    try {"
         "      const parsed = new URL(raw, document.baseURI);"
         "      if (parsed.protocol === 'http:' || parsed.protocol === 'https:' ||"
         "          parsed.protocol === 'blob:' || parsed.protocol === 'data:') return parsed.href;"
         "    } catch (_) {}"
         "    return '';"
         "  }"
         "  function eventPath(ev){"
         "    const path = typeof ev.composedPath === 'function' ? ev.composedPath() : [];"
         "    return path.length ? path : [ev.target];"
         "  }"
         "  function resolveLinkNode(ev, parser){"
         "    for (const node of eventPath(ev)) {"
         "      const tag = node?.tagName?.toUpperCase();"
         "      if (tag === 'A' || tag === 'AREA') {"
         "        const raw = extractHrefString(node);"
         "        if (raw) return { url: parser(raw), node: node };"
         "      }"
         "    }"
         "    return { url: '', node: null };"
         "  }"
         "  function resolveLink(ev, parser){ return resolveLinkNode(ev, parser).url; }"
         "  function extractLinkText(node){"
         "    if (!node) return '';"
         "    const raw = (typeof node.innerText === 'string' && node.innerText)"
         "      ? node.innerText"
         "      : (typeof node.textContent === 'string' ? node.textContent : '');"
         "    return raw.replace(/\\s+/g, ' ').trim().slice(0, 500);"
         "  }"
         "  function extractSelectionText(){"
         "    try {"
         "      const sel = window.getSelection ? String(window.getSelection()) : '';"
         "      return sel.trim().slice(0, 4000);"
         "    } catch (_) { return ''; }"
         "  }"
         "  function resolveHttpLink(ev){ return resolveLink(ev, parseHttpUrl); }"
         "  function resolveDownloadLink(ev){ return resolveLink(ev, parseDownloadUrl); }"
         "  function extractImageSrc(node){"
         "    const tag = node?.tagName?.toUpperCase();"
         "    if (tag === 'IMG') {"
         "      return node.currentSrc || node.src ||"
         "        (typeof node.getAttribute === 'function' ? node.getAttribute('src') : '') || '';"
         "    }"
         "    if (tag === 'IMAGE') {"
         "      return (node.href && typeof node.href.baseVal === 'string' ? node.href.baseVal : '') ||"
         "        (typeof node.getAttribute === 'function' ? node.getAttribute('href') || node.getAttribute('xlink:href') : '') || '';"
         "    }"
         "    return null;"
         "  }"
         "  function extractMediaSrc(node){"
         "    const tag = node?.tagName?.toUpperCase();"
         "    if (tag === 'VIDEO' || tag === 'AUDIO') {"
         "      const direct = node.currentSrc || node.src ||"
         "        (typeof node.getAttribute === 'function' ? node.getAttribute('src') : '') || '';"
         "      if (direct) return direct;"
         "      const srcEl = typeof node.querySelector === 'function' ? node.querySelector('source[src]') : null;"
         "      return (srcEl && (srcEl.src || srcEl.getAttribute('src'))) || '';"
         "    }"
         "    return null;"
         "  }"
         "  function firstMatch(nodes, extractor){"
         "    for (const node of nodes) {"
         "      const src = extractor(node);"
         "      if (src !== null) return parseDownloadUrl(src);"
         "    }"
         "    return null;"
         "  }"
         "  function resolveTargetSrc(ev, extractor){"
         "    const found = firstMatch(eventPath(ev), extractor);"
         "    if (found !== null) return found;"
         "    if (typeof document.elementsFromPoint === 'function' &&"
         "        Number.isFinite(ev.clientX) && Number.isFinite(ev.clientY)) {"
         "      return firstMatch(document.elementsFromPoint(ev.clientX, ev.clientY), extractor) || '';"
         "    }"
         "    return '';"
         "  }"
         "  function isShiftLinkClick(ev){"
         "    return ev.isTrusted === true && ev.button === 0 && ev.shiftKey"
         "      && !ev.metaKey && !ev.ctrlKey && !ev.altKey;"
         "  }"
         "  function resolvePasswordInput(ev){"
         "    for (const node of eventPath(ev)) {"
         "      if (node && node.tagName && node.tagName.toUpperCase() === 'INPUT') {"
         "        const t = (node.type || '').toLowerCase();"
         "        if (t === 'password' && !node.disabled && !node.readOnly) return node;"
         "      }"
         "    }"
         "    return null;"
         "  }"
         "  function reportContextTarget(ev){"
         "    const pwEl = (window === window.top) ? resolvePasswordInput(ev) : null;"
         "    window.__ssContextPasswordTarget = pwEl;"
         "    const linkInfo = resolveLinkNode(ev, parseDownloadUrl);"
         "    if (window.webkit && window.webkit.messageHandlers && window.webkit.messageHandlers.ssContextMenu) {"
         "      window.webkit.messageHandlers.ssContextMenu.postMessage({"
         "        url: linkInfo.url,"
         "        linkText: linkInfo.url ? extractLinkText(linkInfo.node) : '',"
         "        selection: extractSelectionText(),"
         "        imageUrl: resolveTargetSrc(ev, extractImageSrc),"
         "        mediaUrl: resolveTargetSrc(ev, extractMediaSrc),"
         "        isPasswordField: pwEl !== null"
         "      });"
         "    }"
         "  }"
         "  window.addEventListener('mousedown', function(ev){"
         "    if (isShiftLinkClick(ev) && resolveHttpLink(ev)) ev.preventDefault();"
         "    if (ev.button === 2 || (ev.button === 0 && ev.ctrlKey)) {"
         "      reportContextTarget(ev);"
         "    }"
         "  }, true);"
         "  window.addEventListener('click', function(ev){"
         "    if (!isShiftLinkClick(ev)) return;"
         "    const url = resolveHttpLink(ev);"
         "    if (!url) return;"
         "    ev.preventDefault();"
         "    ev.stopImmediatePropagation();"
         "    window.webkit.messageHandlers.ssLinkClick.postMessage({url: url, action: 'stack'});"
         "  }, true);"
         "  window.addEventListener('contextmenu', function(ev){"
         "    reportContextTarget(ev);"
         "  }, true);"
         "})();";
    WKUserScript *ctxScript = [[WKUserScript alloc]
          initWithSource:contextMenuHookJS
           injectionTime:WKUserScriptInjectionTimeAtDocumentStart
        forMainFrameOnly:NO
          inContentWorld:WKContentWorld.defaultClientWorld];
    [cfg.userContentController addUserScript:ctxScript];

    NSString *fileDropFallbackJS =
        @"(function(){"
         "  function hasFilesType(dt){"
         "    if (!dt || !dt.types) return false;"
         "    const types = dt.types;"
         "    if (typeof types.includes === 'function') return types.includes('Files');"
         "    if (typeof types.contains === 'function') return types.contains('Files');"
         "    for (let i = 0; i < types.length; i++) {"
         "      if (types[i] === 'Files') return true;"
         "    }"
         "    return false;"
         "  }"
         "  function isMultiFileDrag(dt){"
         "    if (!dt) return false;"
         "    if (dt.files && dt.files.length > 1) return true;"
         "    if (dt.items && dt.items.length > 1) return true;"
         "    return false;"
         "  }"
         "  function isEnabledFileInput(el){"
         "    return !!(el && el.tagName && el.tagName.toUpperCase() === 'INPUT' &&"
         "      (el.type || '').toLowerCase() === 'file' && !el.disabled);"
         "  }"
         "  function resolveFallbackInput(ev){"
         "    const path = typeof ev.composedPath === 'function' ? ev.composedPath() : [];"
         "    const nodes = path.length ? path : [ev.target];"
         "    const dt = ev.dataTransfer;"
         "    for (const node of nodes) {"
         "      if (!node || !node.tagName) continue;"
         "      const tag = node.tagName.toUpperCase();"
         "      if (tag === 'INPUT' && (node.type || '').toLowerCase() === 'file') {"
         "        if (node.disabled) return null;"
         "        if (node.webkitdirectory || node.multiple) return null;"
         "        return isMultiFileDrag(dt) ? node : null;"
         "      }"
         "      if (tag === 'LABEL') {"
         "        const ctrl = node.control;"
         "        if (isEnabledFileInput(ctrl) && !ctrl.webkitdirectory) return ctrl;"
         "      }"
         "    }"
         "    return null;"
         "  }"
         "  window.addEventListener('dragenter', function(ev){"
         "    if (ev.defaultPrevented || !hasFilesType(ev.dataTransfer)) return;"
         "    if (resolveFallbackInput(ev)) ev.preventDefault();"
         "  }, false);"
         "  window.addEventListener('dragover', function(ev){"
         "    if (ev.defaultPrevented || !hasFilesType(ev.dataTransfer)) return;"
         "    if (resolveFallbackInput(ev)) {"
         "      ev.preventDefault();"
         "      if (ev.dataTransfer) ev.dataTransfer.dropEffect = 'copy';"
         "    }"
         "  }, false);"
         "  window.addEventListener('drop', function(ev){"
         "    if (ev.defaultPrevented || !hasFilesType(ev.dataTransfer)) return;"
         "    const input = resolveFallbackInput(ev);"
         "    if (!input) return;"
         "    const files = ev.dataTransfer && ev.dataTransfer.files;"
         "    if (!files || files.length === 0) return;"
         "    ev.preventDefault();"
         "    if (!input.multiple && files.length > 1 && typeof DataTransfer === 'function') {"
         "      const dt = new DataTransfer();"
         "      dt.items.add(files[0]);"
         "      input.files = dt.files;"
         "    } else {"
         "      input.files = files;"
         "    }"
         "    input.dispatchEvent(new Event('input', { bubbles: true, composed: true }));"
         "    input.dispatchEvent(new Event('change', { bubbles: true, composed: true }));"
         "  }, false);"
         "})();";
    WKUserScript *fileDropScript = [[WKUserScript alloc]
          initWithSource:fileDropFallbackJS
           injectionTime:WKUserScriptInjectionTimeAtDocumentStart
        forMainFrameOnly:NO
          inContentWorld:WKContentWorld.defaultClientWorld];
    [cfg.userContentController addUserScript:fileDropScript];

    NSString *scrollHookJS =
        @"(function(){"
         "  function postScroll(){"
         "    if (window.webkit && window.webkit.messageHandlers && window.webkit.messageHandlers.ssScroll) {"
         "      window.webkit.messageHandlers.ssScroll.postMessage({x: window.scrollX || 0, y: window.scrollY || 0});"
         "    }"
         "  }"
         "  let timer = null;"
         "  window.addEventListener('scroll', function(){"
         "    if (timer) clearTimeout(timer);"
         "    timer = setTimeout(function(){"
         "      timer = null;"
         "      postScroll();"
         "    }, 80);"
         "  }, {passive: true});"
         "})();";
    WKUserScript *userScript = [[WKUserScript alloc]
          initWithSource:scrollHookJS
           injectionTime:WKUserScriptInjectionTimeAtDocumentEnd
        forMainFrameOnly:YES
          inContentWorld:WKContentWorld.defaultClientWorld];
    [cfg.userContentController addUserScript:userScript];

    SSWebView *wv = [[SSWebView alloc] initWithFrame:self.webViewContainer.bounds configuration:cfg];
    [self attachView:wv entry:entry];

    if (hasTargetUrl) {
        NSURL *nsurl = [NSURL URLWithString:urlStr];
        if (nsurl) {
            [wv loadRequest:[NSURLRequest requestWithURL:nsurl]];
        } else {
            entry.isProvisionalNavigation = NO;
            entry.committedURL = @"about:blank";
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
    [self wireMainChromeKeyViewLoop];
}

- (void)syncWithViewModel:(NSDictionary *)vm {
    if (![vm isKindOfClass:[NSDictionary class]]) {
        return;
    }
    SSPalette *p = ssParsePalette(vm[@"palette"]);
    self.palette = p;

    NSAppearanceName appName = p.isDark ? NSAppearanceNameDarkAqua : NSAppearanceNameAqua;
    self.window.appearance = [NSAppearance appearanceNamed:appName];
    for (SSPopupWindowController *popup in self.popupControllers) [popup applyPalette:p];
    self.window.backgroundColor = p.surface;
    NSString *winTitle = vm[@"window_title"];
    if ([winTitle isKindOfClass:[NSString class]]) {
        self.window.title = winTitle;
    }

    self.syncedWorkspaces = [vm[@"workspaces"] isKindOfClass:[NSArray class]] ? vm[@"workspaces"] : @[];
    self.syncedStacks = [vm[@"stacks"] isKindOfClass:[NSArray class]] ? vm[@"stacks"] : @[];

    NSRect toolbarRect = ssRectFromDict(vm[@"toolbar_rect"]);
    NSRect sidebarRect = ssRectFromDict(vm[@"sidebar_rect"]);
    NSRect sidebarHeaderGlobal = ssRectFromDict(vm[@"sidebar_header_rect"]);
    NSRect sidebarFooterGlobal = ssRectFromDict(vm[@"sidebar_footer_rect"]);
    NSRect webRect = ssRectFromDict(vm[@"webview_rect"]);

    self.toolbarView.frame = toolbarRect;
    self.toolbarView.fillColor = p.surfaceSubtle;
    self.toolbarView.bottomBorderColor = p.borderSubtle;
    [self.toolbarView setNeedsDisplay:YES];

    self.sidebarView.frame = sidebarRect;
    self.sidebarView.fillColor = p.surface;
    self.sidebarView.rightBorderColor = p.borderSubtle;
    [self.sidebarView setNeedsDisplay:YES];

    self.sidebarHeaderView.frame = NSMakeRect(
        sidebarHeaderGlobal.origin.x - sidebarRect.origin.x,
        sidebarHeaderGlobal.origin.y - sidebarRect.origin.y,
        sidebarHeaderGlobal.size.width,
        sidebarHeaderGlobal.size.height
    );
    self.sidebarHeaderView.fillColor = p.surface;
    self.sidebarHeaderView.bottomBorderColor = p.borderSubtle;
    self.sidebarHeaderView.rightBorderColor = p.borderSubtle;
    [self.sidebarHeaderView setNeedsDisplay:YES];

    self.sidebarFooterView.frame = NSMakeRect(
        sidebarFooterGlobal.origin.x - sidebarRect.origin.x,
        sidebarFooterGlobal.origin.y - sidebarRect.origin.y,
        sidebarFooterGlobal.size.width,
        sidebarFooterGlobal.size.height
    );
    self.sidebarFooterView.fillColor = p.surface;
    self.sidebarFooterView.topBorderColor = p.borderSubtle;
    self.sidebarFooterView.rightBorderColor = p.borderSubtle;
    [self.sidebarFooterView setNeedsDisplay:YES];

    self.webViewContainer.frame = webRect;
    for (NSString *key in self.liveWebViews) {
        WKWebView *wv = self.liveWebViews[key].webView;
        wv.frame = self.webViewContainer.bounds;
        wv.underPageBackgroundColor = p.surface;
    }

    NSDictionary *nav = vm[@"navigation"];
    self.backButton.frame = [self.toolbarView convertRect:ssRectFromDict(vm[@"back_rect"]) fromView:self.rootView];
    self.backButton.palette = p;
    self.backButton.enabled = [nav[@"can_go_back"] boolValue];
    [self.backButton setNeedsDisplay:YES];

    self.forwardButton.frame = [self.toolbarView convertRect:ssRectFromDict(vm[@"forward_rect"]) fromView:self.rootView];
    self.forwardButton.palette = p;
    self.forwardButton.enabled = [nav[@"can_go_forward"] boolValue];
    [self.forwardButton setNeedsDisplay:YES];

    self.reloadStopButton.frame = [self.toolbarView convertRect:ssRectFromDict(vm[@"reload_stop_rect"]) fromView:self.rootView];
    self.reloadStopButton.palette = p;
    self.reloadStopButton.leadingIcon = [nav[@"reload_shows_stop"] boolValue] ? SSIconStop : SSIconReload;
    [self.reloadStopButton setNeedsDisplay:YES];

    NSRect wsSelectGlobal = ssRectFromDict(vm[@"workspace_select_rect"]);
    self.workspaceSelectButton.frame = NSMakeRect(
        wsSelectGlobal.origin.x - sidebarHeaderGlobal.origin.x,
        wsSelectGlobal.origin.y - sidebarHeaderGlobal.origin.y,
        wsSelectGlobal.size.width,
        wsSelectGlobal.size.height
    );
    self.workspaceSelectButton.palette = p;
    self.workspaceSelectButton.title = [vm[@"workspace_name"] isKindOfClass:[NSString class]] ? vm[@"workspace_name"] : @"Default";
    [self.workspaceSelectButton setNeedsDisplay:YES];

    NSRect wsAddGlobal = ssRectFromDict(vm[@"workspace_add_rect"]);
    self.workspaceAddButton.frame = NSMakeRect(
        wsAddGlobal.origin.x - sidebarHeaderGlobal.origin.x,
        wsAddGlobal.origin.y - sidebarHeaderGlobal.origin.y,
        wsAddGlobal.size.width,
        wsAddGlobal.size.height
    );
    self.workspaceAddButton.palette = p;
    [self.workspaceAddButton setNeedsDisplay:YES];

    NSString *overlayKind = [vm[@"active_overlay"] isKindOfClass:[NSString class]] ? vm[@"active_overlay"] : @"none";
    self.window.hasActiveModalSheet =
        [overlayKind isEqualToString:@"workspace_sheet"] ||
        [overlayKind isEqualToString:@"vault_unlock_sheet"] ||
        [overlayKind isEqualToString:@"vault_manage_sheet"];

    NSString *newActiveTabId = [vm[@"active_tab_id"] isKindOfClass:[NSString class]] ? vm[@"active_tab_id"] : @"";
    BOOL activeTabChanged =
        (newActiveTabId.length > 0 && ![newActiveTabId isEqualToString:(self.syncedActiveTabId ?: @"")]);
    self.syncedActiveTabId = newActiveTabId;

    NSString *addrText = [vm[@"address_text"] isKindOfClass:[NSString class]] ? vm[@"address_text"] : @"";
    self.syncedAddressText = addrText;
    self.addressBox.frame = [self.toolbarView convertRect:ssRectFromDict(vm[@"address_rect"]) fromView:self.rootView];
    if (activeTabChanged || (![self.addressBox isFieldFocused] && self.window.firstResponder != self.addressGoButton)) {
        [self.addressBox setCommittedTextValue:addrText];
    }
    [self.addressBox applyPalette:p];

    NSDictionary *vaultDict = vm[@"vault"];
    self.addressGoButton.frame = [self.toolbarView convertRect:ssRectFromDict(vm[@"address_go_rect"]) fromView:self.rootView];
    self.addressCopyButton.frame = [self.toolbarView convertRect:ssRectFromDict(vm[@"address_copy_rect"]) fromView:self.rootView];
    self.addressCopyButton.enabled = [vm[@"can_copy_url"] boolValue];
    id shareRectVal = vm[@"address_share_rect"];
    if ([shareRectVal isKindOfClass:NSDictionary.class]) {
        self.addressShareButton.frame = [self.toolbarView convertRect:ssRectFromDict(shareRectVal) fromView:self.rootView];
        self.addressShareButton.hidden = NO;
        self.addressShareButton.enabled = [vm[@"can_share_url"] boolValue];
    } else {
        self.addressShareButton.hidden = YES;
        self.addressShareButton.enabled = NO;
        self.addressShareButton.frame = NSZeroRect;
    }
    for (SSButton *button in @[self.addressGoButton,self.addressCopyButton,self.addressShareButton]) {
        button.palette = p;
        [button setNeedsDisplay:YES];
    }
    self.vaultButton.frame = [self.toolbarView convertRect:ssRectFromDict(vm[@"vault_rect"]) fromView:self.rootView];
    self.vaultButton.palette = p;
    BOOL unlocked = [vaultDict[@"is_unlocked"] boolValue];
    self.vaultButton.leadingIcon = unlocked ? SSIconKey : SSIconShield;
    self.vaultButton.tier = [vaultDict[@"tier"] isEqual:@"quiet"] ? SSButtonTierQuiet : SSButtonTierSecondary;
    self.vaultButton.badge = [vaultDict[@"badge"] isKindOfClass:NSString.class] ? vaultDict[@"badge"] : nil;
    self.vaultButton.toolTip = vaultDict[@"tooltip"];
    self.vaultButton.accessibilityLabel = vaultDict[@"accessibility_label"];
    NSMenu *vaultMenu = [[NSMenu alloc] initWithTitle:@"Bitwarden"];
    if (unlocked) {
        NSMenuItem *mList = [vaultMenu addItemWithTitle:@"Bitwarden 保管庫・検索…"
                                                 action:@selector(vaultMenuAction:) keyEquivalent:@""];
        mList.target = self;
        mList.tag = SSToolbarActionVaultManage;
        NSMenuItem *mCreate = [vaultMenu addItemWithTitle:@"新規ログインを登録…"
                                                   action:@selector(vaultMenuAction:) keyEquivalent:@""];
        mCreate.target = self;
        mCreate.tag = SSToolbarActionVaultCreate;
        NSMenuItem *mGen = [vaultMenu addItemWithTitle:@"パスワードを生成…"
                                                action:@selector(vaultMenuAction:) keyEquivalent:@""];
        mGen.target = self;
        mGen.tag = SSToolbarActionVaultGenerator;
        [vaultMenu addItem:[NSMenuItem separatorItem]];
        NSMenuItem *mLock = [vaultMenu addItemWithTitle:@"今すぐ施錠 (Cmd+Option+L)"
                                                 action:@selector(vaultMenuAction:) keyEquivalent:@""];
        mLock.target = self;
        mLock.tag = SSToolbarActionVaultLock;
    } else {
        NSMenuItem *mUnlock = [vaultMenu addItemWithTitle:@"Bitwarden を解錠… (Cmd+Shift+L)"
                                                   action:@selector(vaultMenuAction:) keyEquivalent:@""];
        mUnlock.target = self;
        mUnlock.tag = SSToolbarActionVaultPrimary;
        NSMenuItem *mGen = [vaultMenu addItemWithTitle:@"パスワードを生成…"
                                                action:@selector(vaultMenuAction:) keyEquivalent:@""];
        mGen.target = self;
        mGen.tag = SSToolbarActionVaultGenerator;
    }
    self.vaultButton.menu = vaultMenu;
    [self.vaultButton setNeedsDisplay:YES];

    NSDictionary *rlDict = [vm[@"remote_login"] isKindOfClass:NSDictionary.class] ? vm[@"remote_login"] : @{};
    self.remoteLoginButton.frame = [self.toolbarView convertRect:ssRectFromDict(vm[@"remote_login_rect"]) fromView:self.rootView];
    self.remoteLoginButton.palette = p;
    self.remoteLoginButton.leadingIcon = SSIconBell;
    self.remoteLoginButton.tier = [rlDict[@"tier"] isEqual:@"secondary"] ? SSButtonTierSecondary : SSButtonTierQuiet;
    self.remoteLoginButton.badge = [rlDict[@"badge"] isKindOfClass:NSString.class] ? rlDict[@"badge"] : nil;
    self.remoteLoginButton.toolTip = [rlDict[@"tooltip"] isKindOfClass:NSString.class] ? rlDict[@"tooltip"] : @"遠隔ログイン依頼";
    self.remoteLoginButton.accessibilityLabel = [rlDict[@"accessibility_label"] isKindOfClass:NSString.class] ? rlDict[@"accessibility_label"] : @"遠隔ログイン依頼";
    [self.remoteLoginButton setNeedsDisplay:YES];

    self.downloadsButton.frame = [self.toolbarView convertRect:ssRectFromDict(vm[@"downloads_rect"]) fromView:self.rootView];
    self.downloadsButton.palette = p;
    [self.downloadsButton setNeedsDisplay:YES];

    self.hamburgerButton.frame = [self.toolbarView convertRect:ssRectFromDict(vm[@"hamburger_rect"]) fromView:self.rootView];
    self.hamburgerButton.palette = p;
    self.hamburgerButton.updateHighlight = [vm[@"hamburger_update_highlight"] boolValue];
    self.hamburgerButton.accessibilityLabel = self.hamburgerButton.updateHighlight ? @"設定（更新あり）" : @"設定";
    NSDictionary *rlPaneDict = [vm[@"remote_login_pane"] isKindOfClass:NSDictionary.class] ? vm[@"remote_login_pane"] : nil;
    BOOL openRemotePane = (rlPaneDict != nil);
    BOOL openSettings = !openRemotePane && [vm[@"settings_open"] boolValue];
    self.window.settingsOpen = openSettings || openRemotePane;
    self.webViewContainer.hidden = openSettings || openRemotePane;
    self.settingsScroll.hidden = !openSettings;
    if (openRemotePane) {
        if (!self.remoteLoginPane) {
            self.remoteLoginPane = [[SSRemoteLoginPaneView alloc] initWithWindowId:self.windowId];
            [self.rootView addSubview:self.remoteLoginPane positioned:NSWindowBelow relativeTo:self.toastView];
        }
        self.remoteLoginPane.hidden = NO;
        [self.remoteLoginPane renderPane:rlPaneDict width:webRect.size.width height:webRect.size.height palette:p];
        self.remoteLoginPane.frame = webRect;
    } else if (self.remoteLoginPane) {
        [self.remoteLoginPane removeFromSuperview];
        self.remoteLoginPane = nil;
    }
    if (openSettings) {
        self.settingsScroll.frame = webRect;
        self.settingsScroll.backgroundColor = p.surface;
        if (!self.settingsPane) {
            self.settingsPane = [[SSSettingsPaneView alloc] initWithFrame:NSZeroRect];
            self.settingsScroll.documentView = self.settingsPane;
        }
        [self.settingsPane render:vm width:self.settingsScroll.contentSize.width palette:p];
    } else if (self.settingsPane) {
        self.settingsScroll.documentView = nil;
        self.settingsPane = nil;
    }
    [self.hamburgerButton setNeedsDisplay:YES];

    NSRect tabsViewportGlobal = ssRectFromDict(vm[@"tabs_viewport_rect"]);
    CGFloat tabsContentHeight = (CGFloat)[vm[@"tabs_content_height"] doubleValue];
    [self syncSidebarRowsFromViewModel:vm
                          viewportRect:tabsViewportGlobal
                         contentHeight:tabsContentHeight
                            newTabRect:ssRectFromDict(vm[@"new_tab_rect"])
                           sidebarRect:sidebarRect
                     sidebarFooterRect:sidebarFooterGlobal
                      activeTabChanged:activeTabChanged];
    [self syncToastFromDict:vm[@"status_notice"] webRect:webRect];
    [self syncOverlayFromViewModel:vm];
    [self wireMainChromeKeyViewLoop];
}

- (void)syncSidebarRowsFromViewModel:(NSDictionary *)vm
                        viewportRect:(NSRect)viewportGlobalRect
                       contentHeight:(CGFloat)contentHeight
                          newTabRect:(NSRect)newTabGlobalRect
                         sidebarRect:(NSRect)sidebarRect
                   sidebarFooterRect:(NSRect)sidebarFooterGlobalRect
                    activeTabChanged:(BOOL)activeTabChanged {
    NSArray *signature = ssSidebarLayoutSignature(vm);
    if (self.dragSource && [self.sidebarLayoutSignature isEqualToArray:signature]) {
        self.pendingSidebarViewModel = vm;
        self.pendingActiveTabChange |= activeTabChanged;
        return;
    }
    // Do not replay a deferred snapshot while cancelling a stale drag.
    self.pendingSidebarViewModel = nil;
    if (self.dragSource) [self finishSidebarDrag:NO];
    self.sidebarLayoutSignature = signature;
    activeTabChanged |= self.pendingActiveTabChange;
    self.pendingActiveTabChange = NO;
    NSResponder *focused = self.window.firstResponder;
    NSString *focusedTab = [focused isKindOfClass:SSTabRowView.class] ? ((SSTabRowView *)focused).tabId : nil;
    NSString *focusedStack = [focused isKindOfClass:SSStackHeaderView.class] ? ((SSStackHeaderView *)focused).stackId : nil;
    CGFloat prevScrollY = self.tabScrollView.contentView.bounds.origin.y;

    for (NSView *sub in self.sidebarItemViews) {
        [sub removeFromSuperview];
    }
    [self.sidebarItemViews removeAllObjects];

    NSRect localViewport = NSMakeRect(
        viewportGlobalRect.origin.x - sidebarRect.origin.x,
        viewportGlobalRect.origin.y - sidebarRect.origin.y,
        viewportGlobalRect.size.width,
        viewportGlobalRect.size.height
    );
    self.tabScrollView.frame = localViewport;
    CGFloat docH = MAX(localViewport.size.height, contentHeight);
    BOOL scrollsVertically = (contentHeight > localViewport.size.height + 0.5);
    self.tabScrollView.hasVerticalScroller = scrollsVertically;
    self.tabDocumentView.frame = NSMakeRect(0.0, 0.0, localViewport.size.width, docH);

    id divVal = vm[@"pinned_divider_rect"];
    if ([divVal isKindOfClass:[NSDictionary class]]) {
        SSSurfaceBandView *divView = [[SSSurfaceBandView alloc] initWithFrame:ssRectFromDict(divVal)];
        divView.fillColor = self.palette.borderSubtle;
        [self.tabDocumentView addSubview:divView];
        [self.sidebarItemViews addObject:divView];
    }

    NSArray<NSDictionary *> *rails = vm[@"stack_rails"];
    if ([rails isKindOfClass:[NSArray class]]) {
        for (NSDictionary *railDict in rails) {
            NSRect rRect = ssRectFromDict(railDict[@"rect"]);
            BOOL railActive = [railDict[@"contains_active_tab"] boolValue];
            SSSurfaceBandView *railView = [[SSSurfaceBandView alloc] initWithFrame:rRect];
            railView.fillColor = railActive ? self.palette.primary : self.palette.borderSubtle;
            railView.cornerRadius = 1.0;
            [self.tabDocumentView addSubview:railView];
            [self.sidebarItemViews addObject:railView];
        }
    }

    NSView *activeRowView = nil;
    __weak SSBrowserWindowController *weakSelf = self;
    NSArray<NSDictionary *> *rows = vm[@"sidebar_rows"];
    if ([rows isKindOfClass:[NSArray class]]) {
        for (NSDictionary *row in rows) {
            NSString *kind = [row[@"kind"] isKindOfClass:[NSString class]] ? row[@"kind"] : @"";
            NSRect docRect = ssRectFromDict(row[@"rect"]);
            if ([kind isEqualToString:@"stack_header"]) {
                SSStackHeaderView *hdr = [[SSStackHeaderView alloc] initWithFrame:docRect];
                hdr.ownerController = self;
                hdr.stackId = row[@"stack_id"];
                hdr.titleText = row[@"title"];
                hdr.tabCount = [row[@"tab_count"] integerValue];
                hdr.isCollapsed = [row[@"collapsed"] boolValue];
                hdr.containsActiveTab = [row[@"contains_active_tab"] boolValue];
                hdr.palette = self.palette;
                [self.tabDocumentView addSubview:hdr];
                [self.sidebarItemViews addObject:hdr];
                if (hdr.isCollapsed && hdr.containsActiveTab && activeRowView == nil) {
                    activeRowView = hdr;
                }
            } else if ([kind isEqualToString:@"tab"]) {
                SSTabRowView *tabRow = [[SSTabRowView alloc] initWithFrame:docRect];
                tabRow.ownerController = self;
                tabRow.tabId = row[@"tab_id"];
                tabRow.stackId = [row[@"stack_id"] isKindOfClass:[NSString class]] ? row[@"stack_id"] : nil;
                tabRow.titleText = row[@"title"];
                tabRow.isActiveTab = [row[@"is_active"] boolValue];
                tabRow.favicon = ssCachedFavicon(row[@"favicon_path"]);
                tabRow.isPinnedTab = [row[@"is_pinned"] boolValue];
                tabRow.palette = self.palette;
                tabRow.onSelect = ^(NSString *tid) {
                    SSBrowserWindowController *s = weakSelf;
                    if (s) ss_rust_on_tab_selected(s.windowId, tid.UTF8String);
                };
                tabRow.onClose = ^(NSString *tid) {
                    SSBrowserWindowController *s = weakSelf;
                    if (s) ss_rust_on_tab_closed(s.windowId, tid.UTF8String);
                };
                [self.tabDocumentView addSubview:tabRow];
                [self.sidebarItemViews addObject:tabRow];
                if (tabRow.isActiveTab) {
                    activeRowView = tabRow;
                }
            }
        }
    }

    CGFloat maxOffset = MAX(0.0, docH - localViewport.size.height);
    CGFloat targetScrollY = MIN(maxOffset, MAX(0.0, prevScrollY));
    if (activeTabChanged && activeRowView != nil && localViewport.size.height > 0.0) {
        CGFloat rowTop = activeRowView.frame.origin.y;
        CGFloat rowBottom = NSMaxY(activeRowView.frame);
        if (rowTop < targetScrollY) {
            targetScrollY = MAX(0.0, rowTop - 8.0);
        } else if (rowBottom > targetScrollY + localViewport.size.height) {
            targetScrollY = MIN(maxOffset, rowBottom + 8.0 - localViewport.size.height);
        }
    }
    [self.tabScrollView.contentView scrollToPoint:NSMakePoint(0.0, targetScrollY)];
    [self.tabScrollView reflectScrolledClipView:self.tabScrollView.contentView];

    NSView *replacement = nil;
    if (focusedTab) replacement = ssFindTabRowView(self, focusedTab);
    if (focusedStack) replacement = ssFindStackHeaderView(self, focusedStack);
    if (replacement) {
        [self.window makeFirstResponder:replacement];
        if (NSMinY(replacement.frame) != NSMinY(((NSView *)focused).frame) && !activeTabChanged) {
            [replacement scrollRectToVisible:replacement.bounds];
        }
    }

    self.addTabButton.frame = NSMakeRect(
        newTabGlobalRect.origin.x - sidebarFooterGlobalRect.origin.x,
        newTabGlobalRect.origin.y - sidebarFooterGlobalRect.origin.y,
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
    CGFloat toastW = MIN(MAX(180.0, textW + 48.0), MAX(180.0, webRect.size.width - 24.0));
    CGFloat toastH = 34.0;
    CGFloat toastX = MAX(webRect.origin.x + 12.0, NSMaxX(webRect) - toastW - 14.0);
    CGFloat toastY = MAX(webRect.origin.y + 12.0, NSMaxY(webRect) - toastH - 14.0);
    if (self.remoteLoginPane && !self.remoteLoginPane.hidden) {
        CGFloat screenBottom = NSMinY(self.remoteLoginPane.frame) + NSMaxY(self.remoteLoginPane.screenView.frame);
        CGFloat screenTop = NSMinY(self.remoteLoginPane.frame) + NSMinY(self.remoteLoginPane.screenView.frame);
        toastY = MAX(screenTop + 12.0, screenBottom - toastH - 12.0);
    }
    self.toastView.frame = NSMakeRect(
        toastX,
        toastY,
        toastW,
        toastH
    );
    self.toastView.message = msg;
    self.toastView.tone = [notice[@"tone"] isKindOfClass:[NSString class]] ? notice[@"tone"] : @"success";
    self.toastView.palette = self.palette;
    self.toastView.hidden = NO;
    [self.toastView setNeedsDisplay:YES];
}

- (NSString *)computeOverlaySignatureForViewModel:(NSDictionary *)vm overlayKind:(NSString *)overlay {
    if ([overlay isEqualToString:@"none"]) {
        return @"none";
    }
    NSSize rootSz = self.rootView.bounds.size;
    BOOL isDark = self.palette.isDark;
    NSString *errText = [vm[@"overlay_error"] isKindOfClass:[NSString class]] ? vm[@"overlay_error"] : @"";
    NSMutableDictionary *sigObj = [NSMutableDictionary dictionary];
    sigObj[@"overlay"] = overlay;
    sigObj[@"dark"] = @(isDark);
    sigObj[@"w"] = @((NSInteger)round(rootSz.width));
    sigObj[@"h"] = @((NSInteger)round(rootSz.height));
    sigObj[@"err"] = errText;

    if ([overlay isEqualToString:@"workspace_sheet"]) {
        sigObj[@"focus_create"] = vm[@"workspace_sheet_focus_create"] ?: @YES;
        sigObj[@"pending_del"] = vm[@"pending_delete_workspace_id"] ?: [NSNull null];
        sigObj[@"workspaces"] = vm[@"workspaces"] ?: @[];
    } else if ([overlay isEqualToString:@"vault_unlock_sheet"]) {
        NSDictionary *vd = [vm[@"vault"] isKindOfClass:[NSDictionary class]] ? vm[@"vault"] : @{};
        sigObj[@"mode"] = vd[@"connection_mode"] ?: @"us";
        sigObj[@"needs_2fa"] = vd[@"needs_two_factor"] ?: @NO;
        sigObj[@"unlocking"] = vd[@"is_unlocking"] ?: @NO;
    } else if ([overlay isEqualToString:@"vault_manage_sheet"]) {
        NSDictionary *vd = [vm[@"vault"] isKindOfClass:[NSDictionary class]] ? vm[@"vault"] : @{};
        NSDictionary *md = [vm[@"vault_manage"] isKindOfClass:[NSDictionary class]] ? vm[@"vault_manage"] : @{};
        sigObj[@"unlocked"] = vd[@"is_unlocked"] ?: @NO;
        sigObj[@"server"] = vd[@"server_url"] ?: @"";
        sigObj[@"email"] = vd[@"email"] ?: @"";
        sigObj[@"count"] = vd[@"item_count"] ?: @0;
        sigObj[@"mode"] = md[@"mode"] ?: @"list";
        sigObj[@"busy"] = md[@"busy"] ?: @NO;
        sigObj[@"can_fill"] = md[@"can_fill_page_password"] ?: @NO;
        sigObj[@"folders"] = md[@"folders"] ?: @[];
        if ([md[@"mode"] isEqualToString:@"list"]) {
            sigObj[@"items"] = md[@"items"] ?: @[];
            sigObj[@"search"] = md[@"search_query"] ?: @"";
        } else if ([md[@"mode"] isEqualToString:@"generator"]) {
            sigObj[@"gen"] = md[@"generator"] ?: @{};
        } else if ([md[@"mode"] isEqualToString:@"editor"]) {
            NSDictionary *ed = [md[@"editor"] isKindOfClass:[NSDictionary class]] ? md[@"editor"] : @{};
            sigObj[@"ed_rev"] = ed[@"revision"] ?: @0;
            sigObj[@"ed_edit"] = ed[@"is_edit"] ?: @NO;
            sigObj[@"ed_show"] = ed[@"show_password"] ?: @NO;
        }
    } else if ([overlay isEqualToString:@"vault_candidate_popover"]) {
        sigObj[@"vault_rect"] = vm[@"vault_rect"] ?: @{};
        sigObj[@"candidates"] = vm[@"candidates"] ?: @[];
    } else if ([overlay isEqualToString:@"remote_login_popover"]) {
        sigObj[@"remote_login_rect"] = vm[@"remote_login_rect"] ?: @{};
        sigObj[@"remote_login"] = vm[@"remote_login"] ?: @{};
    }

    NSData *jsonData = [NSJSONSerialization dataWithJSONObject:sigObj options:0 error:nil];
    if (!jsonData) {
        return overlay;
    }
    return [[NSString alloc] initWithData:jsonData encoding:NSUTF8StringEncoding] ?: overlay;
}

- (NSString *)focusedOverlayFieldKey {
    if ([self.wsNameInput isFieldFocused]) return @"ws_name";
    if ([self.wsFolderInput isFieldFocused]) return @"ws_folder";
    if ([self.vaultServerInput isFieldFocused]) return @"vault_server";
    if ([self.vaultEmailInput isFieldFocused]) return @"vault_email";
    if ([self.vaultPasswordInput isFieldFocused]) return @"vault_pw";
    if ([self.vaultTwoFactorInput isFieldFocused]) return @"vault_2fa";
    if ([self.vaultSearchInput isFieldFocused]) return @"vault_search";
    if ([self.vaultGenLengthInput isFieldFocused]) return @"vault_gen_len";
    if ([self.vaultEditorNameInput isFieldFocused]) return @"vault_ed_name";
    if ([self.vaultEditorUserInput isFieldFocused]) return @"vault_ed_user";
    if ([self.vaultEditorPasswordInput isFieldFocused]) return @"vault_ed_pw";
    if ([self.vaultEditorTotpInput isFieldFocused]) return @"vault_ed_totp";
    if ([self.vaultEditorUrisInput isFieldFocused]) return @"vault_ed_uris";
    return nil;
}

- (void)restoreOverlayFocusWithKey:(NSString *)focusKey isInitialOpen:(BOOL)isInitialOpen {
    if ([focusKey isEqualToString:@"ws_name"] && self.wsNameInput) {
        [self.window makeFirstResponder:self.wsNameInput.textField];
    } else if ([focusKey isEqualToString:@"ws_folder"] && self.wsFolderInput) {
        [self.window makeFirstResponder:self.wsFolderInput.textField];
    } else if ([focusKey isEqualToString:@"vault_server"] && self.vaultServerInput) {
        [self.window makeFirstResponder:self.vaultServerInput.textField];
    } else if ([focusKey isEqualToString:@"vault_email"] && self.vaultEmailInput) {
        [self.window makeFirstResponder:self.vaultEmailInput.textField];
    } else if ([focusKey isEqualToString:@"vault_pw"] && self.vaultPasswordInput) {
        [self.window makeFirstResponder:self.vaultPasswordInput.textField];
    } else if ([focusKey isEqualToString:@"vault_2fa"] && self.vaultTwoFactorInput) {
        [self.window makeFirstResponder:self.vaultTwoFactorInput.textField];
    } else if ([focusKey isEqualToString:@"vault_search"] && self.vaultSearchInput) {
        [self.window makeFirstResponder:self.vaultSearchInput.textField];
        NSText *ed = [self.vaultSearchInput.textField currentEditor];
        if (ed) [ed setSelectedRange:NSMakeRange(ed.string.length, 0)];
    } else if ([focusKey isEqualToString:@"vault_gen_len"] && self.vaultGenLengthInput) {
        [self.window makeFirstResponder:self.vaultGenLengthInput.textField];
        NSText *ed = [self.vaultGenLengthInput.textField currentEditor];
        if (ed) [ed setSelectedRange:NSMakeRange(ed.string.length, 0)];
    } else if ([focusKey isEqualToString:@"vault_ed_name"] && self.vaultEditorNameInput) {
        [self.window makeFirstResponder:self.vaultEditorNameInput.textField];
    } else if ([focusKey isEqualToString:@"vault_ed_user"] && self.vaultEditorUserInput) {
        [self.window makeFirstResponder:self.vaultEditorUserInput.textField];
    } else if ([focusKey isEqualToString:@"vault_ed_pw"] && self.vaultEditorPasswordInput) {
        [self.window makeFirstResponder:self.vaultEditorPasswordInput.textField];
    } else if ([focusKey isEqualToString:@"vault_ed_totp"] && self.vaultEditorTotpInput) {
        [self.window makeFirstResponder:self.vaultEditorTotpInput.textField];
    } else if ([focusKey isEqualToString:@"vault_ed_uris"] && self.vaultEditorUrisInput) {
        [self.window makeFirstResponder:self.vaultEditorUrisInput.textView];
    } else if (isInitialOpen && self.wsNameInput) {
        [self.window makeFirstResponder:self.wsNameInput.textField];
    }
}

- (void)clearVaultManageControlRefs {
    self.vaultSearchInput = nil;
    self.vaultGenLengthInput = nil;
    self.vaultGenLengthSlider = nil;
    self.vaultGenCheckboxes = nil;
    self.vaultGenDisplayLabel = nil;
    self.vaultGenPrimaryButton = nil;
    self.vaultEditorNameInput = nil;
    self.vaultEditorUserInput = nil;
    self.vaultEditorPasswordInput = nil;
    self.vaultEditorTotpInput = nil;
    self.vaultEditorUrisInput = nil;
    self.vaultEditorFolderPopup = nil;
    self.vaultEditorSaveButton = nil;
    self.vaultEditorDeleteButton = nil;
    self.vaultEditorGenButton = nil;
    self.vaultManageKeyLoopViews = nil;
}

- (void)syncOverlayFromViewModel:(NSDictionary *)vm {
    NSString *overlay = [vm[@"active_overlay"] isKindOfClass:[NSString class]] ? vm[@"active_overlay"] : @"none";
    if ([overlay isEqualToString:@"none"]) {
        self.overlayBackdrop.hidden = YES;
        self.renderedOverlayKind = @"none";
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
        self.cachedCustomServerDraft = nil;
        [self clearVaultManageControlRefs];
        self.vaultEditorCipherId = nil;
        self.vaultEditorFolderIds = nil;
        self.vaultEditorLastRevision = 0;
        self.vaultManageLastMode = nil;
        return;
    }

    NSString *newSignature = [self computeOverlaySignatureForViewModel:vm overlayKind:overlay];
    if (!self.overlayBackdrop.isHidden && [newSignature isEqualToString:(self.renderedOverlaySignature ?: @"")]) {
        // Background WebView updates did not change the active overlay: preserve active NSTextField & IME!
        return;
    }

    BOOL sameOverlayKind = [overlay isEqualToString:(self.renderedOverlayKind ?: @"")];
    BOOL hadTwoFactorInput = (sameOverlayKind && self.vaultTwoFactorInput != nil);
    NSString *priorFocusKey = sameOverlayKind ? [self focusedOverlayFieldKey] : nil;

    NSString *savedWsName = sameOverlayKind && self.wsNameInput ? (self.wsNameInput.textField.stringValue ?: @"") : @"";
    NSString *savedWsFolder = sameOverlayKind && self.wsFolderInput ? (self.wsFolderInput.textField.stringValue ?: @"") : @"";
    if (sameOverlayKind && self.vaultServerInput) {
        self.cachedCustomServerDraft = self.vaultServerInput.textField.stringValue ?: @"";
    } else if (!sameOverlayKind) {
        self.cachedCustomServerDraft = nil;
    }
    NSString *savedVaultServer = sameOverlayKind ? self.cachedCustomServerDraft : nil;
    NSString *savedVaultEmail = sameOverlayKind && self.vaultEmailInput ? self.vaultEmailInput.textField.stringValue : nil;
    NSString *savedVaultPw = sameOverlayKind && self.vaultPasswordInput ? (self.vaultPasswordInput.textField.stringValue ?: @"") : @"";
    NSString *savedVault2fa = sameOverlayKind && self.vaultTwoFactorInput ? (self.vaultTwoFactorInput.textField.stringValue ?: @"") : @"";

    NSDictionary *savedEditorDraft = nil;
    if (sameOverlayKind && [self.vaultManageLastMode isEqualToString:@"editor"] && self.vaultEditorNameInput) {
        NSString *selFolder = @"";
        if (self.vaultEditorFolderPopup && self.vaultEditorFolderIds.count > 0) {
            NSInteger idx = self.vaultEditorFolderPopup.indexOfSelectedItem;
            if (idx >= 0 && (NSUInteger)idx < self.vaultEditorFolderIds.count) {
                selFolder = self.vaultEditorFolderIds[(NSUInteger)idx];
            }
        }
        savedEditorDraft = @{
            @"name": self.vaultEditorNameInput.textField.stringValue ?: @"",
            @"username": self.vaultEditorUserInput ? (self.vaultEditorUserInput.textField.stringValue ?: @"") : @"",
            @"password": self.vaultEditorPasswordInput ? (self.vaultEditorPasswordInput.textField.stringValue ?: @"") : @"",
            @"totp": self.vaultEditorTotpInput ? (self.vaultEditorTotpInput.textField.stringValue ?: @"") : @"",
            @"uris_text": self.vaultEditorUrisInput ? (self.vaultEditorUrisInput.textView.string ?: @"") : @"",
            @"folder_id": selFolder ?: @"",
        };
    }

    self.wsNameInput = nil;
    self.wsFolderInput = nil;
    self.vaultServerInput = nil;
    self.vaultEmailInput = nil;
    self.vaultPasswordInput = nil;
    self.vaultTwoFactorInput = nil;
    [self clearVaultManageControlRefs];

    self.overlayBackdrop.frame = self.rootView.bounds;
    self.overlayBackdrop.hidden = NO;
    for (NSView *sub in [self.overlayBackdrop.subviews copy]) {
        [sub removeFromSuperview];
    }

    BOOL isPopover = [overlay isEqualToString:@"vault_candidate_popover"] ||
                     [overlay isEqualToString:@"remote_login_popover"];
    self.overlayBackdrop.scrimColor = isPopover ? [NSColor clearColor] : self.palette.scrim;

    self.renderedOverlayKind = overlay;
    self.renderedOverlaySignature = newSignature;

    if ([overlay isEqualToString:@"workspace_sheet"]) {
        [self buildWorkspaceSheetInBackdropWithVm:vm
                                        savedName:savedWsName
                                      savedFolder:savedWsFolder
                                    priorFocusKey:priorFocusKey
                                    isInitialOpen:!sameOverlayKind];
    } else if ([overlay isEqualToString:@"vault_unlock_sheet"]) {
        NSDictionary *vd = [vm[@"vault"] isKindOfClass:[NSDictionary class]] ? vm[@"vault"] : @{};
        BOOL needs2faNow = [vd[@"needs_two_factor"] boolValue];
        NSString *effectiveFocusKey = (needs2faNow && !hadTwoFactorInput) ? nil : priorFocusKey;
        [self buildVaultUnlockSheetInBackdropWithVm:vm
                                        savedServer:savedVaultServer
                                         savedEmail:savedVaultEmail
                                      savedPassword:savedVaultPw
                                     savedTwoFactor:savedVault2fa
                                      priorFocusKey:effectiveFocusKey
                                      isInitialOpen:!sameOverlayKind];
    } else if ([overlay isEqualToString:@"vault_manage_sheet"]) {
        [self buildVaultManageSheetInBackdropWithVm:vm
                                   savedEditorDraft:savedEditorDraft
                                      priorFocusKey:priorFocusKey];
    } else if ([overlay isEqualToString:@"vault_candidate_popover"]) {
        [self buildCandidatePopoverInBackdropWithVm:vm];
    } else if ([overlay isEqualToString:@"remote_login_popover"]) {
        [self buildRemoteLoginPopoverInBackdropWithVm:vm];
    }
    [self.overlayBackdrop setNeedsDisplay:YES];
}

- (void)buildWorkspaceSheetInBackdropWithVm:(NSDictionary *)vm
                                  savedName:(NSString *)savedName
                                savedFolder:(NSString *)savedFolder
                              priorFocusKey:(NSString *)priorFocusKey
                              isInitialOpen:(BOOL)isInitialOpen {
    SSPalette *p = self.palette;
    NSArray<NSDictionary *> *workspaces = [vm[@"workspaces"] isKindOfClass:[NSArray class]] ? vm[@"workspaces"] : @[];
    NSString *pendingDelId = [vm[@"pending_delete_workspace_id"] isKindOfClass:[NSString class]] ? vm[@"pending_delete_workspace_id"] : nil;
    NSString *pendingDelName = [vm[@"pending_delete_workspace_name"] isKindOfClass:[NSString class]] ? vm[@"pending_delete_workspace_name"] : @"";
    NSString *errText = [vm[@"overlay_error"] isKindOfClass:[NSString class]] ? vm[@"overlay_error"] : nil;

    NSSize rootSz = self.rootView.bounds.size;
    CGFloat cardW = MIN(492.0, rootSz.width - 32.0);
    CGFloat rowH = 46.0;
    NSUInteger totalRows = MAX((NSUInteger)1, workspaces.count);
    CGFloat contentListH = (CGFloat)totalRows * rowH;

    // Exact fixed vertical budget outside `listBox` so the entire sheet fits inside 800x560
    // even when delete confirmation and validation error banners are both displayed.
    CGFloat confirmSectionH = (pendingDelId.length > 0) ? 70.0 : 0.0;
    CGFloat errSectionH = (errText.length > 0) ? 38.0 : 0.0;
    CGFloat fixedH = 60.0 + confirmSectionH + 25.0 + 26.0 + 57.0 + 59.0 + errSectionH + 48.0;
    CGFloat maxCardH = MAX(420.0, rootSz.height - 32.0);
    CGFloat maxListH = MIN(253.0, MAX(rowH, maxCardH - fixedH));
    CGFloat listH = MIN(contentListH, maxListH);
    CGFloat cardH = fixedH + listH;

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
    CGFloat y = 16.0;

    [card addSubview:ssMakeLabel(NSMakeRect(pad, y, innerW, 20.0), @"Workspace", 16.0, NSFontWeightSemibold, p.onSurface)];
    y += 22.0;
    [card addSubview:ssMakeLabel(NSMakeRect(pad, y, innerW, 16.0),
                                 @"Workspace ごとに Cookie とストレージを分離します",
                                 12.0, NSFontWeightRegular, p.muted)];
    y += 22.0;

    SSSurfaceBandView *listBox = [[SSSurfaceBandView alloc] initWithFrame:NSMakeRect(pad, y, innerW, listH)];
    listBox.fillColor = p.surfaceSunken;
    listBox.boxBorderColor = p.borderSubtle;
    listBox.cornerRadius = 8.0;
    [card addSubview:listBox];

    BOOL listScrolls = (contentListH > listH + 0.5);
    NSScrollView *listScroll = [[NSScrollView alloc] initWithFrame:NSInsetRect(listBox.bounds, 1.0, 1.0)];
    listScroll.drawsBackground = NO;
    listScroll.borderType = NSNoBorder;
    listScroll.hasVerticalScroller = listScrolls;
    listScroll.hasHorizontalScroller = NO;
    listScroll.autohidesScrollers = YES;
    listScroll.scrollerStyle = NSScrollerStyleOverlay;

    CGFloat rowW = listScroll.bounds.size.width - (listScrolls ? 10.0 : 0.0);
    SSFlippedView *listDoc = [[SSFlippedView alloc] initWithFrame:NSMakeRect(0.0, 0.0, listScroll.bounds.size.width, contentListH)];
    listScroll.documentView = listDoc;
    [listBox addSubview:listScroll];

    NSMutableArray<NSView *> *keyLoopViews = [NSMutableArray array];
    __weak SSBrowserWindowController *weakSelf = self;
    for (NSUInteger i = 0; i < workspaces.count; i++) {
        NSDictionary *ws = workspaces[i];
        NSString *wsId = ws[@"id"] ?: @"";
        NSString *wsName = ws[@"name"] ?: @"Workspace";
        NSString *folder = [ws[@"preferred_folder"] isKindOfClass:[NSString class]] ? ws[@"preferred_folder"] : nil;
        NSInteger tabCount = [ws[@"tab_count"] integerValue];
        BOOL isCurrent = [ws[@"is_current_window"] boolValue];

        CGFloat rowY = (CGFloat)i * rowH;
        if (i > 0) {
            SSSurfaceBandView *sep = [[SSSurfaceBandView alloc] initWithFrame:NSMakeRect(10.0, rowY, rowW - 20.0, 1.0)];
            sep.fillColor = p.borderSubtle;
            [listDoc addSubview:sep];
        }

        [listDoc addSubview:ssMakeLabel(NSMakeRect(12.0, rowY + 6.0, 185.0, 18.0), wsName, 14.0, NSFontWeightMedium, p.onSurface)];
        NSString *meta = folder.length > 0
            ? [NSString stringWithFormat:@"優先フォルダ: %@ · %ld タブ", folder, (long)tabCount]
            : [NSString stringWithFormat:@"%ld タブ", (long)tabCount];
        [listDoc addSubview:ssMakeLabel(NSMakeRect(12.0, rowY + 25.0, 215.0, 15.0), meta, 12.0, NSFontWeightRegular, p.muted)];

        CGFloat rightX = rowW - 10.0;
        SSButton *delBtn = [[SSButton alloc] initWithFrame:NSMakeRect(rightX - 60.0, rowY + 9.0, 60.0, 28.0)];
        delBtn.tier = SSButtonTierDestructive;
        delBtn.title = @"削除";
        delBtn.palette = p;
        delBtn.onClick = ^{
            SSBrowserWindowController *s = weakSelf;
            if (s) ss_rust_on_workspace_request_delete(s.windowId, wsId.UTF8String);
        };
        rightX -= 68.0;

        if (!isCurrent) {
            SSButton *openBtn = [[SSButton alloc] initWithFrame:NSMakeRect(rightX - 72.0, rowY + 9.0, 72.0, 28.0)];
            openBtn.tier = SSButtonTierSecondary;
            openBtn.title = @"切り替え";
            openBtn.palette = p;
            openBtn.onClick = ^{
                SSBrowserWindowController *s = weakSelf;
                if (s) ss_rust_on_workspace_select(s.windowId, wsId.UTF8String);
            };
            [listDoc addSubview:openBtn];
            [keyLoopViews addObject:openBtn];
        } else {
            CGFloat bw = ssMeasureBadgeWidth(@"このウィンドウ", 104.0, 124.0);
            SSBadgeView *badge = [[SSBadgeView alloc] initWithFrame:NSMakeRect(rightX - bw, rowY + 12.0, bw, 22.0)];
            badge.text = @"このウィンドウ";
            badge.fillColor = p.surface;
            badge.borderColor = p.primary;
            badge.textColor = p.primary;
            [listDoc addSubview:badge];
        }
        [listDoc addSubview:delBtn];
        [keyLoopViews addObject:delBtn];
    }
    y += listH;

    SSButton *cancelDelBtn = nil;
    if (pendingDelId.length > 0) {
        y += 8.0;
        SSSurfaceBandView *confirmBox = [[SSSurfaceBandView alloc] initWithFrame:NSMakeRect(pad, y, innerW, 62.0)];
        confirmBox.fillColor = p.dangerSubtle;
        confirmBox.boxBorderColor = p.danger;
        confirmBox.cornerRadius = 8.0;
        [card addSubview:confirmBox];

        NSString *prompt = [NSString stringWithFormat:@"「%@」と Cookie・サイトデータを消去しますか？", pendingDelName];
        [confirmBox addSubview:ssMakeLabel(NSMakeRect(12.0, 7.0, innerW - 24.0, 18.0), prompt, 13.0, NSFontWeightMedium, p.onSurface)];

        SSButton *cancelDel = [[SSButton alloc] initWithFrame:NSMakeRect(innerW - 220.0, 29.0, 92.0, 26.0)];
        cancelDel.tier = SSButtonTierSecondary;
        cancelDel.title = @"キャンセル";
        cancelDel.palette = p;
        cancelDel.onClick = ^{
            SSBrowserWindowController *s = weakSelf;
            if (s) ss_rust_on_workspace_cancel_delete(s.windowId);
        };
        [confirmBox addSubview:cancelDel];
        cancelDelBtn = cancelDel;

        SSButton *confirmDel = [[SSButton alloc] initWithFrame:NSMakeRect(innerW - 120.0, 29.0, 108.0, 26.0)];
        confirmDel.tier = SSButtonTierDestructive;
        confirmDel.title = @"データごと削除";
        confirmDel.palette = p;
        confirmDel.onClick = ^{
            SSBrowserWindowController *s = weakSelf;
            if (s) ss_rust_on_workspace_confirm_delete(s.windowId, pendingDelId.UTF8String);
        };
        [confirmBox addSubview:confirmDel];
        [keyLoopViews addObject:cancelDel];
        [keyLoopViews addObject:confirmDel];
        y += 62.0;
    }

    y += 12.0;
    SSSurfaceBandView *div = [[SSSurfaceBandView alloc] initWithFrame:NSMakeRect(pad, y, innerW, 1.0)];
    div.fillColor = p.borderSubtle;
    [card addSubview:div];
    y += 13.0;

    [card addSubview:ssMakeLabel(NSMakeRect(pad, y, innerW, 18.0), @"新規 Workspace を作成", 14.0, NSFontWeightSemibold, p.onSurface)];
    y += 26.0;

    [card addSubview:ssMakeLabel(NSMakeRect(pad, y, innerW, 15.0), @"Workspace 名", 12.0, NSFontWeightMedium, p.muted)];
    y += 17.0;
    SSInputBoxView *nameInput = [[SSInputBoxView alloc] initWithFrame:NSMakeRect(pad, y, innerW, 30.0) secure:NO];
    nameInput.placeholderText = @"例: Work / Personal / Shopping";
    nameInput.textField.accessibilityLabel = @"Workspace 名";
    nameInput.textField.stringValue = savedName;
    [nameInput applyPalette:p];
    [card addSubview:nameInput];
    self.wsNameInput = nameInput;
    y += 40.0;

    [card addSubview:ssMakeLabel(NSMakeRect(pad, y, innerW, 15.0), @"優先 Bitwarden フォルダ（任意）", 12.0, NSFontWeightMedium, p.muted)];
    y += 17.0;
    SSInputBoxView *folderInput = [[SSInputBoxView alloc] initWithFrame:NSMakeRect(pad, y, innerW, 30.0) secure:NO];
    folderInput.placeholderText = @"例: Work";
    folderInput.textField.accessibilityLabel = @"優先 Bitwarden フォルダ";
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
        SSSurfaceBandView *errBox = [[SSSurfaceBandView alloc] initWithFrame:NSMakeRect(pad, y, innerW, 28.0)];
        errBox.fillColor = p.dangerSubtle;
        errBox.boxBorderColor = p.danger;
        errBox.cornerRadius = 6.0;
        [errBox addSubview:ssMakeLabel(NSMakeRect(10.0, 5.0, innerW - 20.0, 18.0), errText, 12.0, NSFontWeightMedium, p.danger)];
        [card addSubview:errBox];
        y += 38.0;
    }

    SSButton *closeBtn = [[SSButton alloc] initWithFrame:NSMakeRect(cardW - pad - 148.0 - 12.0 - 88.0, y, 88.0, 32.0)];
    closeBtn.tier = SSButtonTierSecondary;
    closeBtn.title = @"閉じる";
    closeBtn.palette = p;
    closeBtn.onClick = ^{
        SSBrowserWindowController *s = weakSelf;
        if (s) ss_rust_on_overlay_dismiss(s.windowId);
    };
    [card addSubview:closeBtn];

    SSButton *createBtn = [[SSButton alloc] initWithFrame:NSMakeRect(cardW - pad - 148.0, y, 148.0, 32.0)];
    createBtn.tier = SSButtonTierPrimary;
    createBtn.title = @"新規作成して開く";
    createBtn.palette = p;
    createBtn.onClick = submitCreate;
    [card addSubview:createBtn];

    [keyLoopViews addObject:nameInput.textField];
    [keyLoopViews addObject:folderInput.textField];
    [keyLoopViews addObject:closeBtn];
    [keyLoopViews addObject:createBtn];
    ssWireClosedKeyViewLoop(keyLoopViews);

    BOOL focusCreate = vm[@"workspace_sheet_focus_create"] ? [vm[@"workspace_sheet_focus_create"] boolValue] : YES;
    if (cancelDelBtn != nil) {
        [self.window makeFirstResponder:cancelDelBtn];
    } else if (priorFocusKey.length > 0) {
        [self restoreOverlayFocusWithKey:priorFocusKey isInitialOpen:NO];
    } else if (isInitialOpen && !focusCreate) {
        NSView *manageTarget = (keyLoopViews.count > 0 && keyLoopViews.firstObject != nameInput.textField)
            ? keyLoopViews.firstObject
            : closeBtn;
        [self.window makeFirstResponder:manageTarget];
    } else {
        [self restoreOverlayFocusWithKey:priorFocusKey isInitialOpen:isInitialOpen];
    }
}

- (void)buildVaultUnlockSheetInBackdropWithVm:(NSDictionary *)vm
                                  savedServer:(NSString *)savedServer
                                   savedEmail:(NSString *)savedEmail
                                savedPassword:(NSString *)savedPassword
                               savedTwoFactor:(NSString *)savedTwoFactor
                                priorFocusKey:(NSString *)priorFocusKey
                                isInitialOpen:(BOOL)isInitialOpen {
    SSPalette *p = self.palette;
    NSDictionary *vaultDict = [vm[@"vault"] isKindOfClass:[NSDictionary class]] ? vm[@"vault"] : @{};
    NSString *connMode = [vaultDict[@"connection_mode"] isKindOfClass:[NSString class]] ? vaultDict[@"connection_mode"] : @"us";
    BOOL isCustom = [connMode isEqualToString:@"custom"];
    BOOL needs2fa = [vaultDict[@"needs_two_factor"] boolValue];
    BOOL isUnlocking = [vaultDict[@"is_unlocking"] boolValue];
    NSString *errText = [vm[@"overlay_error"] isKindOfClass:[NSString class]] ? vm[@"overlay_error"] : nil;

    NSSize rootSz = self.rootView.bounds.size;
    CGFloat cardW = MIN(484.0, rootSz.width - 32.0);
    CGFloat pad = 20.0;
    CGFloat innerW = cardW - pad * 2.0;

    CGFloat errBoxH = 0.0;
    CGFloat errSectionH = 0.0;
    if (errText.length > 0) {
        NSDictionary *errAttrs = @{
            NSFontAttributeName: [NSFont monospacedDigitSystemFontOfSize:12.0 weight:NSFontWeightMedium],
        };
        NSRect measured = [errText boundingRectWithSize:NSMakeSize(MAX(120.0, innerW - 20.0), 120.0)
                                                options:NSStringDrawingUsesLineFragmentOrigin | NSStringDrawingUsesFontLeading
                                             attributes:errAttrs];
        errBoxH = MAX(30.0, ceil(measured.size.height) + 12.0);
        errSectionH = errBoxH + 10.0;
    }

    CGFloat customSrvH = isCustom ? 62.0 : 0.0;
    CGFloat twoFaH = needs2fa ? 60.0 : 0.0;
    CGFloat cardH = 72.0 + 60.0 + customSrvH + 124.0 + twoFaH + errSectionH + 54.0;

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

    CGFloat y = 18.0;
    [card addSubview:ssMakeLabel(NSMakeRect(pad, y, innerW, 22.0), @"Bitwarden 解錠", 16.0, NSFontWeightSemibold, p.onSurface)];
    y += 24.0;
    [card addSubview:ssMakeLabel(NSMakeRect(pad, y, innerW, 18.0),
                                 @"マスターパスワードと復号鍵はメモリ内のみに保持されます",
                                 12.0, NSFontWeightRegular, p.muted)];
    y += 28.0;

    [card addSubview:ssMakeLabel(NSMakeRect(pad, y, innerW, 16.0), @"接続先", 12.0, NSFontWeightMedium, p.muted)];
    y += 18.0;

    CGFloat segGap = 8.0;
    CGFloat segW = floor((innerW - segGap * 2.0) / 3.0);
    CGFloat lastSegW = innerW - (segW + segGap) * 2.0;
    __weak SSBrowserWindowController *weakSelf = self;

    SSButton *usBtn = [[SSButton alloc] initWithFrame:NSMakeRect(pad, y, segW, 30.0)];
    usBtn.tier = SSButtonTierSecondary;
    usBtn.selectedChoice = [connMode isEqualToString:@"us"];
    usBtn.title = @"bitwarden.com (US)";
    usBtn.enabled = !isUnlocking;
    usBtn.palette = p;
    usBtn.onClick = ^{
        SSBrowserWindowController *s = weakSelf;
        if (s) ss_rust_on_vault_target_select(s.windowId, 0);
    };
    [card addSubview:usBtn];

    SSButton *euBtn = [[SSButton alloc] initWithFrame:NSMakeRect(pad + segW + segGap, y, segW, 30.0)];
    euBtn.tier = SSButtonTierSecondary;
    euBtn.selectedChoice = [connMode isEqualToString:@"eu"];
    euBtn.title = @"bitwarden.eu (EU)";
    euBtn.enabled = !isUnlocking;
    euBtn.palette = p;
    euBtn.onClick = ^{
        SSBrowserWindowController *s = weakSelf;
        if (s) ss_rust_on_vault_target_select(s.windowId, 1);
    };
    [card addSubview:euBtn];

    SSButton *customBtn = [[SSButton alloc] initWithFrame:NSMakeRect(pad + (segW + segGap) * 2.0, y, lastSegW, 30.0)];
    customBtn.tier = SSButtonTierSecondary;
    customBtn.selectedChoice = isCustom;
    customBtn.title = @"独自サーバー";
    customBtn.enabled = !isUnlocking;
    customBtn.palette = p;
    customBtn.onClick = ^{
        SSBrowserWindowController *s = weakSelf;
        if (s) ss_rust_on_vault_target_select(s.windowId, 2);
    };
    [card addSubview:customBtn];
    y += 42.0;

    NSString *persistedCustom = [vaultDict[@"custom_server_url"] isKindOfClass:[NSString class]]
        ? vaultDict[@"custom_server_url"]
        : @"";
    NSString *initialCustomServer = savedServer ?: persistedCustom;
    NSString *initialEmail = savedEmail ?: ([vaultDict[@"email"] isKindOfClass:[NSString class]] ? vaultDict[@"email"] : @"");

    SSInputBoxView *srvBox = nil;
    if (isCustom) {
        [card addSubview:ssMakeLabel(NSMakeRect(pad, y, innerW, 16.0), @"サーバー URL", 12.0, NSFontWeightMedium, p.muted)];
        y += 18.0;
        srvBox = [[SSInputBoxView alloc] initWithFrame:NSMakeRect(pad, y, innerW, 32.0) secure:NO];
        srvBox.placeholderText = @"https://vault.example.com";
        srvBox.textField.accessibilityLabel = @"サーバー URL";
        srvBox.textField.stringValue = initialCustomServer;
        srvBox.textField.editable = !isUnlocking;
        [srvBox applyPalette:p];
        [card addSubview:srvBox];
        self.vaultServerInput = srvBox;
        y += 44.0;
    }

    [card addSubview:ssMakeLabel(NSMakeRect(pad, y, innerW, 16.0), @"メールアドレス", 12.0, NSFontWeightMedium, p.muted)];
    y += 18.0;
    SSInputBoxView *emailBox = [[SSInputBoxView alloc] initWithFrame:NSMakeRect(pad, y, innerW, 32.0) secure:NO];
    emailBox.placeholderText = @"user@example.com";
    emailBox.textField.accessibilityLabel = @"メールアドレス";
    emailBox.textField.stringValue = initialEmail;
    emailBox.textField.editable = !isUnlocking;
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
    pwBox.textField.editable = !isUnlocking;
    [pwBox applyPalette:p];
    [card addSubview:pwBox];
    self.vaultPasswordInput = pwBox;
    y += 42.0;

    if (needs2fa) {
        [card addSubview:ssMakeLabel(NSMakeRect(pad, y, innerW, 16.0), @"二要素認証コード", 12.0, NSFontWeightMedium, p.muted)];
        y += 18.0;
        SSInputBoxView *tfaBox = [[SSInputBoxView alloc] initWithFrame:NSMakeRect(pad, y, innerW, 32.0) secure:NO];
        tfaBox.placeholderText = @"6 桁のワンタイムコード";
        tfaBox.textField.accessibilityLabel = @"二要素認証コード";
        tfaBox.textField.stringValue = savedTwoFactor;
        tfaBox.textField.editable = !isUnlocking;
        [tfaBox applyPalette:p];
        [card addSubview:tfaBox];
        self.vaultTwoFactorInput = tfaBox;
        y += 42.0;
    }

    if (errText.length > 0) {
        SSSurfaceBandView *errBox = [[SSSurfaceBandView alloc] initWithFrame:NSMakeRect(pad, y, innerW, errBoxH)];
        errBox.fillColor = p.dangerSubtle;
        errBox.boxBorderColor = p.danger;
        errBox.cornerRadius = 6.0;
        [errBox addSubview:ssMakeWrappingLabel(NSMakeRect(10.0, 6.0, innerW - 20.0, errBoxH - 12.0),
                                               errText, 12.0, NSFontWeightMedium, p.danger)];
        [card addSubview:errBox];
        y += errSectionH;
    }

    uint32_t modeCode = [connMode isEqualToString:@"eu"] ? 1 : (isCustom ? 2 : 0);
    void (^submitUnlock)(void) = ^{
        if (isUnlocking) {
            return;
        }
        SSBrowserWindowController *s = weakSelf;
        if (!s) return;
        NSString *srv = (modeCode == 2 && s.vaultServerInput) ? (s.vaultServerInput.textField.stringValue ?: @"") : @"";
        NSString *em = s.vaultEmailInput.textField.stringValue ?: @"";
        NSString *pw = s.vaultPasswordInput.textField.stringValue ?: @"";
        NSString *tfa = s.vaultTwoFactorInput ? (s.vaultTwoFactorInput.textField.stringValue ?: @"") : @"";
        s.vaultPasswordInput.textField.stringValue = @"";
        s.renderedOverlaySignature = nil;
        ss_rust_on_vault_unlock_submit(
            s.windowId,
            modeCode,
            srv.UTF8String ?: "",
            em.UTF8String ?: "",
            pw.UTF8String ?: "",
            tfa.UTF8String ?: ""
        );
    };

    void (^dismissEscape)(void) = ^{
        SSBrowserWindowController *s = weakSelf;
        if (s) ss_rust_on_overlay_dismiss(s.windowId);
    };
    if (srvBox) {
        srvBox.onSubmit = ^(NSString *v) { (void)v; submitUnlock(); };
        srvBox.onEscape = dismissEscape;
    }
    emailBox.onSubmit = ^(NSString *v) { (void)v; submitUnlock(); };
    pwBox.onSubmit = ^(NSString *v) { (void)v; submitUnlock(); };
    emailBox.onEscape = dismissEscape;
    pwBox.onEscape = dismissEscape;
    if (self.vaultTwoFactorInput) {
        self.vaultTwoFactorInput.onSubmit = ^(NSString *v) { (void)v; submitUnlock(); };
        self.vaultTwoFactorInput.onEscape = dismissEscape;
    }

    CGFloat unlockBtnW = isUnlocking ? 116.0 : 104.0;
    SSButton *cancelBtn = [[SSButton alloc] initWithFrame:NSMakeRect(cardW - pad - unlockBtnW - 12.0 - 96.0, y + 4.0, 96.0, 32.0)];
    cancelBtn.tier = SSButtonTierSecondary;
    cancelBtn.title = @"キャンセル";
    cancelBtn.palette = p;
    cancelBtn.onClick = dismissEscape;
    [card addSubview:cancelBtn];

    SSButton *unlockBtn = [[SSButton alloc] initWithFrame:NSMakeRect(cardW - pad - unlockBtnW, y + 4.0, unlockBtnW, 32.0)];
    unlockBtn.tier = SSButtonTierPrimary;
    unlockBtn.leadingIcon = SSIconKey;
    unlockBtn.title = isUnlocking ? @"解錠中…" : @"解錠";
    unlockBtn.enabled = !isUnlocking;
    unlockBtn.palette = p;
    unlockBtn.onClick = submitUnlock;
    [card addSubview:unlockBtn];

    NSMutableArray<NSView *> *loopViews = [NSMutableArray arrayWithObjects:usBtn, euBtn, customBtn, nil];
    if (srvBox) {
        [loopViews addObject:srvBox.textField];
    }
    [loopViews addObject:emailBox.textField];
    [loopViews addObject:pwBox.textField];
    if (self.vaultTwoFactorInput) {
        [loopViews addObject:self.vaultTwoFactorInput.textField];
    }
    [loopViews addObject:cancelBtn];
    [loopViews addObject:unlockBtn];
    ssWireClosedKeyViewLoop(loopViews);

    NSString *trimmedEmail = [initialEmail stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    BOOL isMissingCredentialsError = (errText.length > 0 && [errText containsString:@"マスターパスワードを入力"]);
    BOOL isMissingServerError = (isCustom && srvBox != nil && errText.length > 0 && [errText containsString:@"独自サーバーの URL を入力"]);

    if (isUnlocking) {
        [self.window makeFirstResponder:cancelBtn];
    } else if (isMissingServerError) {
        [self.window makeFirstResponder:srvBox.textField];
    } else if (isMissingCredentialsError) {
        if (trimmedEmail.length == 0) {
            [self.window makeFirstResponder:emailBox.textField];
        } else {
            [self.window makeFirstResponder:pwBox.textField];
        }
    } else if (priorFocusKey.length > 0) {
        [self restoreOverlayFocusWithKey:priorFocusKey isInitialOpen:NO];
    } else if (needs2fa && self.vaultTwoFactorInput) {
        [self.window makeFirstResponder:self.vaultTwoFactorInput.textField];
    } else if (isCustom && srvBox && initialCustomServer.length == 0) {
        [self.window makeFirstResponder:srvBox.textField];
    } else if (isInitialOpen || self.window.firstResponder == self.window) {
        if (trimmedEmail.length == 0) {
            [self.window makeFirstResponder:emailBox.textField];
        } else {
            [self.window makeFirstResponder:pwBox.textField];
        }
    }
}

- (void)buildVaultManageSheetInBackdropWithVm:(NSDictionary *)vm
                             savedEditorDraft:(NSDictionary *)savedEditorDraft
                                priorFocusKey:(NSString *)priorFocusKey {
    NSDictionary *md = [vm[@"vault_manage"] isKindOfClass:[NSDictionary class]] ? vm[@"vault_manage"] : @{};
    NSString *mode = [md[@"mode"] isKindOfClass:[NSString class]] ? md[@"mode"] : @"list";
    self.vaultManageLastMode = mode;

    if ([mode isEqualToString:@"generator"]) {
        [self buildVaultGeneratorSheetWithVm:vm priorFocusKey:priorFocusKey];
    } else if ([mode isEqualToString:@"editor"]) {
        [self buildVaultEditorSheetWithVm:vm savedEditorDraft:savedEditorDraft priorFocusKey:priorFocusKey];
    } else {
        [self buildVaultListSheetWithVm:vm priorFocusKey:priorFocusKey];
    }
}

- (void)buildVaultListSheetWithVm:(NSDictionary *)vm priorFocusKey:(NSString *)priorFocusKey {
    SSPalette *p = self.palette;
    NSDictionary *vd = [vm[@"vault"] isKindOfClass:[NSDictionary class]] ? vm[@"vault"] : @{};
    NSDictionary *md = [vm[@"vault_manage"] isKindOfClass:[NSDictionary class]] ? vm[@"vault_manage"] : @{};
    NSArray<NSDictionary *> *items = [md[@"items"] isKindOfClass:[NSArray class]] ? md[@"items"] : @[];
    NSString *searchQuery = [md[@"search_query"] isKindOfClass:[NSString class]] ? md[@"search_query"] : @"";
    BOOL busy = [md[@"busy"] boolValue];
    NSString *errText = [vm[@"overlay_error"] isKindOfClass:[NSString class]] ? vm[@"overlay_error"] : nil;

    NSSize rootSz = self.rootView.bounds.size;
    CGFloat cardW = MIN(560.0, rootSz.width - 32.0);
    CGFloat cardH = MIN(520.0, rootSz.height - 32.0);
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
    CGFloat y = 16.0;
    __weak SSBrowserWindowController *weakSelf = self;
    NSMutableArray<NSView *> *loopViews = [NSMutableArray array];

    [card addSubview:ssMakeLabel(NSMakeRect(pad, y, innerW, 22.0), @"Bitwarden 保管庫", 16.0, NSFontWeightSemibold, p.onSurface)];
    y += 23.0;
    NSString *srv = [vd[@"server_url"] isKindOfClass:[NSString class]] ? vd[@"server_url"] : @"";
    NSString *em = [vd[@"email"] isKindOfClass:[NSString class]] ? vd[@"email"] : @"";
    NSInteger count = [vd[@"item_count"] integerValue];
    NSString *metaLine = [NSString stringWithFormat:@"%@  ·  %@  ·  %ld 件", em, srv, (long)count];
    [card addSubview:ssMakeLabel(NSMakeRect(pad, y, innerW, 16.0), metaLine, 12.0, NSFontWeightRegular, p.muted)];
    y += 24.0;

    // Action row: max 3 bordered buttons, single Primary button (`+ 新規登録`).
    SSButton *createBtn = [[SSButton alloc] initWithFrame:NSMakeRect(pad, y, 120.0, 30.0)];
    createBtn.tier = SSButtonTierPrimary;
    createBtn.leadingIcon = SSIconPlus;
    createBtn.title = @"新規登録";
    createBtn.enabled = !busy;
    createBtn.palette = p;
    createBtn.onClick = ^{
        SSBrowserWindowController *s = weakSelf;
        if (s) ss_rust_on_vault_open_create(s.windowId, false);
    };
    [card addSubview:createBtn];
    [loopViews addObject:createBtn];

    SSButton *genBtn = [[SSButton alloc] initWithFrame:NSMakeRect(pad + 128.0, y, 132.0, 30.0)];
    genBtn.tier = SSButtonTierSecondary;
    genBtn.leadingIcon = SSIconKey;
    genBtn.title = @"パスワード生成";
    genBtn.enabled = !busy;
    genBtn.palette = p;
    genBtn.onClick = ^{
        SSBrowserWindowController *s = weakSelf;
        if (s) ss_rust_on_vault_open_generator(s.windowId, false);
    };
    [card addSubview:genBtn];
    [loopViews addObject:genBtn];

    SSButton *syncBtn = [[SSButton alloc] initWithFrame:NSMakeRect(pad + 268.0, y, 96.0, 30.0)];
    syncBtn.tier = SSButtonTierSecondary;
    syncBtn.leadingIcon = SSIconReload;
    syncBtn.title = busy ? @"同期中…" : @"再同期";
    syncBtn.enabled = !busy;
    syncBtn.palette = p;
    syncBtn.onClick = ^{
        SSBrowserWindowController *s = weakSelf;
        if (s) ss_rust_on_vault_resync(s.windowId);
    };
    [card addSubview:syncBtn];
    [loopViews addObject:syncBtn];
    y += 40.0;

    [card addSubview:ssMakeLabel(NSMakeRect(pad, y, innerW, 15.0), @"保管庫を検索", 12.0, NSFontWeightMedium, p.muted)];
    y += 17.0;
    SSInputBoxView *searchBox = [[SSInputBoxView alloc] initWithFrame:NSMakeRect(pad, y, innerW, 30.0) secure:NO];
    searchBox.placeholderText = @"項目名・ユーザー名・URL・フォルダで検索";
    searchBox.textField.accessibilityLabel = @"保管庫を検索";
    searchBox.textField.stringValue = searchQuery;
    [searchBox applyPalette:p];
    searchBox.onInput = ^(NSString *val) {
        SSBrowserWindowController *s = weakSelf;
        if (s) ss_rust_on_vault_search_changed(s.windowId, (val ?: @"").UTF8String);
    };
    searchBox.onEscape = ^{
        SSBrowserWindowController *s = weakSelf;
        if (s) ss_rust_on_overlay_dismiss(s.windowId);
    };
    [card addSubview:searchBox];
    self.vaultSearchInput = searchBox;
    [loopViews addObject:searchBox.textField];
    y += 38.0;

    if (errText.length > 0) {
        SSSurfaceBandView *errBox = [[SSSurfaceBandView alloc] initWithFrame:NSMakeRect(pad, y, innerW, 28.0)];
        errBox.fillColor = p.dangerSubtle;
        errBox.boxBorderColor = p.danger;
        errBox.cornerRadius = 6.0;
        [errBox addSubview:ssMakeLabel(NSMakeRect(10.0, 5.0, innerW - 20.0, 18.0), errText, 12.0, NSFontWeightMedium, p.danger)];
        [card addSubview:errBox];
        y += 36.0;
    }

    CGFloat footerH = 54.0;
    CGFloat listH = MAX(100.0, cardH - y - footerH);
    SSSurfaceBandView *listBox = [[SSSurfaceBandView alloc] initWithFrame:NSMakeRect(pad, y, innerW, listH)];
    listBox.fillColor = p.surfaceSunken;
    listBox.boxBorderColor = p.borderSubtle;
    listBox.cornerRadius = 8.0;
    [card addSubview:listBox];

    CGFloat rowH = 72.0;
    CGFloat contentH = MAX(listH - 2.0, (CGFloat)MAX((NSUInteger)1, items.count) * rowH);
    BOOL scrolls = contentH > (listH - 2.0) + 0.5;
    NSScrollView *scroll = [[NSScrollView alloc] initWithFrame:NSInsetRect(listBox.bounds, 1.0, 1.0)];
    scroll.drawsBackground = NO;
    scroll.borderType = NSNoBorder;
    scroll.hasVerticalScroller = scrolls;
    scroll.hasHorizontalScroller = NO;
    scroll.autohidesScrollers = YES;
    scroll.scrollerStyle = NSScrollerStyleOverlay;
    CGFloat rowW = scroll.bounds.size.width - (scrolls ? 10.0 : 0.0);
    SSFlippedView *doc = [[SSFlippedView alloc] initWithFrame:NSMakeRect(0.0, 0.0, scroll.bounds.size.width, contentH)];
    scroll.documentView = doc;
    [listBox addSubview:scroll];

    if (items.count == 0) {
        NSString *emptyMsg = searchQuery.length > 0
            ? @"検索条件に一致するログイン項目がありません"
            : @"ログイン項目がありません。「新規登録」から追加できます。";
        [doc addSubview:ssMakeLabel(NSMakeRect(14.0, 16.0, rowW - 28.0, 20.0), emptyMsg, 13.0, NSFontWeightRegular, p.muted)];
    } else {
        for (NSUInteger i = 0; i < items.count; i++) {
            NSDictionary *item = items[i];
            NSString *cid = item[@"cipher_id"] ?: @"";
            NSString *name = item[@"name"] ?: @"Login";
            NSString *userHint = item[@"username_hint"] ?: @"";
            NSString *folder = [item[@"folder_name"] isKindOfClass:[NSString class]] ? item[@"folder_name"] : nil;
            BOOL matchesPage = [item[@"matches_current_page"] boolValue];
            BOOL prefMatched = [item[@"preferred_folder_matched"] boolValue];
            BOOL hasPw = [item[@"has_password"] boolValue];
            BOOL hasTotp = [item[@"has_totp"] boolValue];

            CGFloat rowY = (CGFloat)i * rowH;
            if (i > 0) {
                SSSurfaceBandView *sep = [[SSSurfaceBandView alloc] initWithFrame:NSMakeRect(10.0, rowY, rowW - 20.0, 1.0)];
                sep.fillColor = p.borderSubtle;
                [doc addSubview:sep];
            }

            CGFloat rightX = rowW - 10.0;
            SSButton *editBtn = [[SSButton alloc] initWithFrame:NSMakeRect(rightX - 52.0, rowY + 22.0, 52.0, 28.0)];
            editBtn.tier = SSButtonTierQuiet;
            editBtn.title = @"編集";
            editBtn.palette = p;
            editBtn.onClick = ^{
                SSBrowserWindowController *s = weakSelf;
                if (s) ss_rust_on_vault_open_edit(s.windowId, cid.UTF8String);
            };
            rightX -= 56.0;

            SSButton *copyBtn = [[SSButton alloc] initWithFrame:NSMakeRect(rightX - 74.0, rowY + 22.0, 74.0, 28.0)];
            copyBtn.tier = SSButtonTierQuiet;
            copyBtn.title = @"コピー";
            copyBtn.trailingIcon = SSIconChevronDown;
            copyBtn.palette = p;
            __weak SSButton *weakCopyBtn = copyBtn;
            copyBtn.onClick = ^{
                SSBrowserWindowController *s = weakSelf;
                SSButton *b = weakCopyBtn;
                if (!s || !b) return;
                NSMenu *m = [s buildVaultCopyMenuForCipherId:cid
                                                 hasUsername:(userHint.length > 0)
                                                 hasPassword:hasPw
                                                     hasTotp:hasTotp];
                [m popUpMenuPositioningItem:nil atLocation:NSMakePoint(0.0, b.bounds.size.height + 2.0) inView:b];
            };
            rightX -= 78.0;

            SSButton *fillBtn = nil;
            if (matchesPage) {
                fillBtn = [[SSButton alloc] initWithFrame:NSMakeRect(rightX - 78.0, rowY + 22.0, 78.0, 28.0)];
                fillBtn.tier = SSButtonTierSecondary;
                fillBtn.title = @"自動入力";
                fillBtn.palette = p;
                fillBtn.onClick = ^{
                    SSBrowserWindowController *s = weakSelf;
                    if (s) ss_rust_on_candidate_selected(s.windowId, cid.UTF8String);
                };
                rightX -= 84.0;
            }

            CGFloat textMaxW = MAX(100.0, rightX - 16.0);
            [doc addSubview:ssMakeLabel(NSMakeRect(12.0, rowY + 8.0, textMaxW, 18.0), name, 13.5, NSFontWeightMedium, p.onSurface)];
            [doc addSubview:ssMakeLabel(NSMakeRect(12.0, rowY + 28.0, textMaxW, 16.0), userHint, 12.0, NSFontWeightRegular, p.muted)];

            CGFloat bx = 12.0;
            if (matchesPage) {
                CGFloat bw = ssMeasureBadgeWidth(@"このページ", 66.0, 88.0);
                SSBadgeView *b = [[SSBadgeView alloc] initWithFrame:NSMakeRect(bx, rowY + 48.0, bw, 17.0)];
                b.text = @"このページ";
                b.fillColor = p.primarySubtle;
                b.borderColor = p.primary;
                b.textColor = p.onSurface;
                [doc addSubview:b];
                bx += bw + 6.0;
            }
            if (folder.length > 0 && bx + 54.0 < rightX) {
                CGFloat bw = ssMeasureBadgeWidth(folder, 44.0, MAX(54.0, rightX - bx - 54.0));
                SSBadgeView *b = [[SSBadgeView alloc] initWithFrame:NSMakeRect(bx, rowY + 48.0, bw, 17.0)];
                b.text = folder;
                b.fillColor = p.surface;
                b.borderColor = prefMatched ? p.primary : p.borderSubtle;
                b.textColor = prefMatched ? p.primary : p.muted;
                [doc addSubview:b];
                bx += bw + 6.0;
            }
            if (hasTotp && bx + 44.0 < rightX) {
                CGFloat bw = ssMeasureBadgeWidth(@"TOTP", 44.0, 56.0);
                SSBadgeView *b = [[SSBadgeView alloc] initWithFrame:NSMakeRect(bx, rowY + 48.0, bw, 17.0)];
                b.text = @"TOTP";
                b.fillColor = p.surface;
                b.borderColor = p.borderSubtle;
                b.textColor = p.muted;
                [doc addSubview:b];
            }

            if (fillBtn) {
                [doc addSubview:fillBtn];
                [loopViews addObject:fillBtn];
            }
            [doc addSubview:copyBtn];
            [doc addSubview:editBtn];
            [loopViews addObject:copyBtn];
            [loopViews addObject:editBtn];
        }
    }

    CGFloat footY = cardH - 44.0;
    SSButton *lockBtn = [[SSButton alloc] initWithFrame:NSMakeRect(pad, footY, 116.0, 32.0)];
    lockBtn.tier = SSButtonTierDestructive;
    lockBtn.leadingIcon = SSIconVaultLocked;
    lockBtn.title = @"今すぐ施錠";
    lockBtn.palette = p;
    lockBtn.onClick = ^{
        SSBrowserWindowController *s = weakSelf;
        if (s) ss_rust_on_vault_lock_clicked(s.windowId);
    };
    [card addSubview:lockBtn];

    SSButton *closeBtn = [[SSButton alloc] initWithFrame:NSMakeRect(cardW - pad - 88.0, footY, 88.0, 32.0)];
    closeBtn.tier = SSButtonTierSecondary;
    closeBtn.title = @"閉じる";
    closeBtn.palette = p;
    closeBtn.onClick = ^{
        SSBrowserWindowController *s = weakSelf;
        if (s) ss_rust_on_overlay_dismiss(s.windowId);
    };
    [card addSubview:closeBtn];

    [loopViews addObject:lockBtn];
    [loopViews addObject:closeBtn];
    self.vaultManageKeyLoopViews = loopViews;
    ssWireClosedKeyViewLoop(loopViews);

    if (priorFocusKey.length > 0) {
        [self restoreOverlayFocusWithKey:priorFocusKey isInitialOpen:NO];
    } else {
        [self.window makeFirstResponder:searchBox.textField];
    }
}

- (void)buildVaultGeneratorSheetWithVm:(NSDictionary *)vm priorFocusKey:(NSString *)priorFocusKey {
    SSPalette *p = self.palette;
    NSDictionary *vd = [vm[@"vault"] isKindOfClass:[NSDictionary class]] ? vm[@"vault"] : @{};
    NSDictionary *md = [vm[@"vault_manage"] isKindOfClass:[NSDictionary class]] ? vm[@"vault_manage"] : @{};
    NSDictionary *gen = [md[@"generator"] isKindOfClass:[NSDictionary class]] ? md[@"generator"] : @{};
    BOOL unlocked = [vd[@"is_unlocked"] boolValue];
    BOOL canFillPage = [md[@"can_fill_page_password"] boolValue];
    NSInteger length = MAX(8, [gen[@"length"] integerValue] ?: 20);
    NSString *generatedPw = [gen[@"generated_password"] isKindOfClass:[NSString class]] ? gen[@"generated_password"] : @"";
    NSString *errText = [vm[@"overlay_error"] isKindOfClass:[NSString class]] ? vm[@"overlay_error"] : nil;

    NSSize rootSz = self.rootView.bounds.size;
    CGFloat cardW = MIN(540.0, rootSz.width - 32.0);
    CGFloat cardH = MIN(492.0, rootSz.height - 32.0);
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
    __weak SSBrowserWindowController *weakSelf = self;
    NSMutableArray<NSView *> *loopViews = [NSMutableArray array];

    [card addSubview:ssMakeLabel(NSMakeRect(pad, 16.0, innerW - 116.0, 22.0), @"パスワード生成", 16.0, NSFontWeightSemibold, p.onSurface)];
    if (unlocked) {
        SSButton *backBtn = [[SSButton alloc] initWithFrame:NSMakeRect(cardW - pad - 108.0, 14.0, 108.0, 28.0)];
        backBtn.tier = SSButtonTierQuiet;
        backBtn.leadingIcon = SSIconBack;
        backBtn.title = @"一覧へ戻る";
        backBtn.palette = p;
        backBtn.onClick = ^{
            SSBrowserWindowController *s = weakSelf;
            if (s) ss_rust_on_vault_open_list(s.windowId);
        };
        [card addSubview:backBtn];
        [loopViews addObject:backBtn];
    }

    CGFloat bodyY = 50.0;
    CGFloat footerH = 56.0;
    CGFloat bodyH = MAX(160.0, cardH - bodyY - footerH);
    NSScrollView *scroll = [[NSScrollView alloc] initWithFrame:NSMakeRect(pad, bodyY, innerW, bodyH)];
    scroll.drawsBackground = NO;
    scroll.borderType = NSNoBorder;
    scroll.hasVerticalScroller = YES;
    scroll.hasHorizontalScroller = NO;
    scroll.autohidesScrollers = YES;
    scroll.scrollerStyle = NSScrollerStyleOverlay;
    CGFloat docW = innerW - 8.0;
    SSFlippedView *doc = [[SSFlippedView alloc] initWithFrame:NSMakeRect(0.0, 0.0, innerW, bodyH)];
    scroll.documentView = doc;
    [card addSubview:scroll];

    CGFloat y = 0.0;
    [doc addSubview:ssMakeLabel(NSMakeRect(0.0, y, docW, 16.0), @"生成されたパスワード", 12.0, NSFontWeightMedium, p.muted)];
    y += 20.0;

    NSTextField *pwLbl = ssMakeWrappingLabel(NSMakeRect(12.0, 10.0, docW - 24.0, 24.0), generatedPw, 14.5, NSFontWeightMedium, p.onSurface);
    pwLbl.font = [NSFont monospacedSystemFontOfSize:14.5 weight:NSFontWeightMedium];
    pwLbl.selectable = YES;
    pwLbl.lineBreakMode = NSLineBreakByCharWrapping;
    pwLbl.accessibilityLabel = @"生成されたパスワード";
    CGFloat pwTextH = MAX(24.0, ceil([pwLbl.cell cellSizeForBounds:NSMakeRect(0.0, 0.0, docW - 24.0, 140.0)].height) + 4.0);
    pwLbl.frame = NSMakeRect(12.0, 10.0, docW - 24.0, pwTextH);
    CGFloat pwBoxH = pwTextH + 20.0;
    SSSurfaceBandView *pwBox = [[SSSurfaceBandView alloc] initWithFrame:NSMakeRect(0.0, y, docW, pwBoxH)];
    pwBox.fillColor = p.surfaceSunken;
    pwBox.boxBorderColor = p.borderSubtle;
    pwBox.cornerRadius = 8.0;
    [pwBox addSubview:pwLbl];
    [doc addSubview:pwBox];
    self.vaultGenDisplayLabel = pwLbl;
    y += pwBoxH + 14.0;

    [doc addSubview:ssMakeLabel(NSMakeRect(0.0, y, docW - 90.0, 16.0), @"文字数（8〜128）", 12.0, NSFontWeightMedium, p.muted)];
    y += 20.0;

    SSInputBoxView *lenBox = [[SSInputBoxView alloc] initWithFrame:NSMakeRect(0.0, y, 76.0, 30.0) secure:NO];
    lenBox.textField.accessibilityLabel = @"パスワード文字数";
    lenBox.textField.stringValue = [NSString stringWithFormat:@"%ld", (long)length];
    [lenBox applyPalette:p];
    lenBox.onSubmit = ^(NSString *val) {
        (void)val;
        SSBrowserWindowController *s = weakSelf;
        if (s) [s emitVaultGenOptionsFromControls];
    };
    lenBox.onEscape = ^{
        SSBrowserWindowController *s = weakSelf;
        if (s) ss_rust_on_overlay_dismiss(s.windowId);
    };
    [doc addSubview:lenBox];
    self.vaultGenLengthInput = lenBox;
    [loopViews addObject:lenBox.textField];

    NSSlider *slider = [NSSlider sliderWithValue:(double)length minValue:8.0 maxValue:128.0 target:self action:@selector(vaultGenSliderChanged:)];
    slider.frame = NSMakeRect(88.0, y + 4.0, docW - 92.0, 22.0);
    slider.continuous = NO;
    slider.appearance = [NSAppearance appearanceNamed:p.isDark ? NSAppearanceNameDarkAqua : NSAppearanceNameAqua];
    slider.accessibilityLabel = @"文字数スライダー";
    [doc addSubview:slider];
    self.vaultGenLengthSlider = slider;
    [loopViews addObject:slider];
    y += 42.0;

    [doc addSubview:ssMakeLabel(NSMakeRect(0.0, y, docW, 16.0), @"文字種", 12.0, NSFontWeightMedium, p.muted)];
    y += 20.0;

    NSArray<NSString *> *cbTitles = @[
        @"大文字 (A-Z)",
        @"小文字 (a-z)",
        @"数字 (0-9)",
        @"記号 (!@#$%^&*)",
        @"紛らわしい文字を除外 (0, O, o, 1, l, I)"
    ];
    NSArray<NSString *> *cbKeys = @[@"uppercase", @"lowercase", @"digits", @"symbols", @"avoid_ambiguous"];
    NSMutableArray<NSButton *> *cbs = [NSMutableArray arrayWithCapacity:5];
    CGFloat colW = floor((docW - 12.0) * 0.5);
    for (NSUInteger i = 0; i < 5; i++) {
        NSRect cbFrame = (i < 4)
            ? NSMakeRect((i % 2) * (colW + 12.0), y + (i / 2) * 26.0, colW, 22.0)
            : NSMakeRect(0.0, y + 54.0, docW, 22.0);
        NSButton *cb = [NSButton checkboxWithTitle:cbTitles[i] target:self action:@selector(vaultGenCheckboxToggled:)];
        cb.frame = cbFrame;
        cb.appearance = [NSAppearance appearanceNamed:p.isDark ? NSAppearanceNameDarkAqua : NSAppearanceNameAqua];
        cb.state = [gen[cbKeys[i]] boolValue] ? NSControlStateValueOn : NSControlStateValueOff;
        [doc addSubview:cb];
        [cbs addObject:cb];
        [loopViews addObject:cb];
    }
    self.vaultGenCheckboxes = cbs;
    y += 88.0;

    if (errText.length > 0) {
        SSSurfaceBandView *errBox = [[SSSurfaceBandView alloc] initWithFrame:NSMakeRect(0.0, y, docW, 28.0)];
        errBox.fillColor = p.dangerSubtle;
        errBox.boxBorderColor = p.danger;
        errBox.cornerRadius = 6.0;
        [errBox addSubview:ssMakeLabel(NSMakeRect(10.0, 5.0, docW - 20.0, 18.0), errText, 12.0, NSFontWeightMedium, p.danger)];
        [doc addSubview:errBox];
        y += 36.0;
    }

    // Action row: max 3 bordered buttons, exactly 1 Primary button.
    SSButton *regenBtn = [[SSButton alloc] initWithFrame:NSMakeRect(0.0, y, 96.0, 32.0)];
    regenBtn.tier = SSButtonTierSecondary;
    regenBtn.leadingIcon = SSIconReload;
    regenBtn.title = @"再生成";
    regenBtn.palette = p;
    regenBtn.onClick = ^{
        SSBrowserWindowController *s = weakSelf;
        if (s) ss_rust_on_vault_gen_regenerate(s.windowId);
    };
    [doc addSubview:regenBtn];
    [loopViews addObject:regenBtn];

    SSButton *copyBtn = [[SSButton alloc] initWithFrame:NSMakeRect(104.0, y, 96.0, 32.0)];
    copyBtn.tier = canFillPage ? SSButtonTierSecondary : SSButtonTierPrimary;
    copyBtn.leadingIcon = SSIconCopy;
    copyBtn.title = @"コピー";
    copyBtn.enabled = (generatedPw.length > 0);
    copyBtn.palette = p;
    copyBtn.onClick = ^{
        SSBrowserWindowController *s = weakSelf;
        if (s) ss_rust_on_vault_gen_copy(s.windowId);
    };
    [doc addSubview:copyBtn];
    [loopViews addObject:copyBtn];

    if (canFillPage) {
        SSButton *fillBtn = [[SSButton alloc] initWithFrame:NSMakeRect(208.0, y, MIN(220.0, docW - 208.0), 32.0)];
        fillBtn.tier = SSButtonTierPrimary;
        fillBtn.title = @"ページのパスワード欄に入力";
        fillBtn.enabled = (generatedPw.length > 0);
        fillBtn.palette = p;
        fillBtn.onClick = ^{
            SSBrowserWindowController *s = weakSelf;
            if (s) ss_rust_on_vault_gen_fill_page(s.windowId);
        };
        [doc addSubview:fillBtn];
        [loopViews addObject:fillBtn];
        self.vaultGenPrimaryButton = fillBtn;
    } else {
        self.vaultGenPrimaryButton = copyBtn;
    }
    y += 42.0;
    doc.frame = NSMakeRect(0.0, 0.0, innerW, MAX(bodyH, y));

    CGFloat footY = cardH - 44.0;
    if (unlocked) {
        SSButton *saveNewBtn = [[SSButton alloc] initWithFrame:NSMakeRect(pad, footY, 212.0, 32.0)];
        saveNewBtn.tier = SSButtonTierSecondary;
        saveNewBtn.leadingIcon = SSIconPlus;
        saveNewBtn.title = @"このパスワードで新規登録…";
        saveNewBtn.enabled = (generatedPw.length > 0);
        saveNewBtn.palette = p;
        saveNewBtn.onClick = ^{
            SSBrowserWindowController *s = weakSelf;
            if (s) ss_rust_on_vault_open_create(s.windowId, true);
        };
        [card addSubview:saveNewBtn];
        [loopViews addObject:saveNewBtn];
    } else {
        SSButton *unlockBtn = [[SSButton alloc] initWithFrame:NSMakeRect(pad, footY, 168.0, 32.0)];
        unlockBtn.tier = SSButtonTierSecondary;
        unlockBtn.leadingIcon = SSIconKey;
        unlockBtn.title = @"Bitwarden を解錠…";
        unlockBtn.palette = p;
        unlockBtn.onClick = ^{
            SSBrowserWindowController *s = weakSelf;
            if (s) ss_rust_on_toolbar_action(s.windowId, SSToolbarActionVaultPrimary);
        };
        [card addSubview:unlockBtn];
        [loopViews addObject:unlockBtn];
    }

    SSButton *closeBtn = [[SSButton alloc] initWithFrame:NSMakeRect(cardW - pad - 88.0, footY, 88.0, 32.0)];
    closeBtn.tier = SSButtonTierSecondary;
    closeBtn.title = @"閉じる";
    closeBtn.palette = p;
    closeBtn.onClick = ^{
        SSBrowserWindowController *s = weakSelf;
        if (s) ss_rust_on_overlay_dismiss(s.windowId);
    };
    [card addSubview:closeBtn];
    [loopViews addObject:closeBtn];

    self.vaultManageKeyLoopViews = loopViews;
    ssWireClosedKeyViewLoop(loopViews);
    if (priorFocusKey.length > 0) {
        [self restoreOverlayFocusWithKey:priorFocusKey isInitialOpen:NO];
    } else if (self.vaultGenPrimaryButton) {
        [self.window makeFirstResponder:self.vaultGenPrimaryButton];
    }
}

- (void)buildVaultEditorSheetWithVm:(NSDictionary *)vm
                   savedEditorDraft:(NSDictionary *)savedEditorDraft
                      priorFocusKey:(NSString *)priorFocusKey {
    SSPalette *p = self.palette;
    NSDictionary *md = [vm[@"vault_manage"] isKindOfClass:[NSDictionary class]] ? vm[@"vault_manage"] : @{};
    NSDictionary *ed = [md[@"editor"] isKindOfClass:[NSDictionary class]] ? md[@"editor"] : @{};
    NSArray<NSDictionary *> *folders = [md[@"folders"] isKindOfClass:[NSArray class]] ? md[@"folders"] : @[];
    BOOL busy = [md[@"busy"] boolValue];
    BOOL isEdit = [ed[@"is_edit"] boolValue];
    BOOL showPw = [ed[@"show_password"] boolValue];
    uint64_t rev = [ed[@"revision"] unsignedLongLongValue];
    BOOL useSaved = (savedEditorDraft != nil && rev == self.vaultEditorLastRevision);
    self.vaultEditorLastRevision = rev;
    self.vaultEditorCipherId = [ed[@"cipher_id"] isKindOfClass:[NSString class]] ? ed[@"cipher_id"] : nil;
    NSString *errText = [vm[@"overlay_error"] isKindOfClass:[NSString class]] ? vm[@"overlay_error"] : nil;

    NSString *valName = useSaved ? savedEditorDraft[@"name"] : ([ed[@"name"] isKindOfClass:[NSString class]] ? ed[@"name"] : @"");
    NSString *valUser = useSaved ? savedEditorDraft[@"username"] : ([ed[@"username"] isKindOfClass:[NSString class]] ? ed[@"username"] : @"");
    NSString *valPw = useSaved ? savedEditorDraft[@"password"] : ([ed[@"password"] isKindOfClass:[NSString class]] ? ed[@"password"] : @"");
    NSString *valTotp = useSaved ? savedEditorDraft[@"totp"] : ([ed[@"totp"] isKindOfClass:[NSString class]] ? ed[@"totp"] : @"");
    NSString *valUris = useSaved ? savedEditorDraft[@"uris_text"] : ([ed[@"uris_text"] isKindOfClass:[NSString class]] ? ed[@"uris_text"] : @"");
    NSString *valFolderId = useSaved ? savedEditorDraft[@"folder_id"] : ([ed[@"folder_id"] isKindOfClass:[NSString class]] ? ed[@"folder_id"] : @"");

    NSSize rootSz = self.rootView.bounds.size;
    CGFloat cardW = MIN(540.0, rootSz.width - 32.0);
    CGFloat cardH = MIN(520.0, rootSz.height - 32.0);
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
    __weak SSBrowserWindowController *weakSelf = self;
    NSMutableArray<NSView *> *loopViews = [NSMutableArray array];

    [card addSubview:ssMakeLabel(NSMakeRect(pad, 16.0, innerW - 116.0, 22.0),
                                 isEdit ? @"ログイン情報を編集" : @"新規ログインを登録",
                                 16.0, NSFontWeightSemibold, p.onSurface)];
    SSButton *backBtn = [[SSButton alloc] initWithFrame:NSMakeRect(cardW - pad - 108.0, 14.0, 108.0, 28.0)];
    backBtn.tier = SSButtonTierQuiet;
    backBtn.leadingIcon = SSIconBack;
    backBtn.title = @"一覧へ戻る";
    backBtn.enabled = !busy;
    backBtn.palette = p;
    backBtn.onClick = ^{
        SSBrowserWindowController *s = weakSelf;
        if (s) ss_rust_on_vault_open_list(s.windowId);
    };
    [card addSubview:backBtn];
    [loopViews addObject:backBtn];

    CGFloat bodyY = 50.0;
    CGFloat footerH = 56.0;
    CGFloat bodyH = MAX(160.0, cardH - bodyY - footerH);
    NSScrollView *scroll = [[NSScrollView alloc] initWithFrame:NSMakeRect(pad, bodyY, innerW, bodyH)];
    scroll.drawsBackground = NO;
    scroll.borderType = NSNoBorder;
    scroll.hasVerticalScroller = YES;
    scroll.hasHorizontalScroller = NO;
    scroll.autohidesScrollers = YES;
    scroll.scrollerStyle = NSScrollerStyleOverlay;
    CGFloat docW = innerW - 10.0;
    SSFlippedView *doc = [[SSFlippedView alloc] initWithFrame:NSMakeRect(0.0, 0.0, innerW, 440.0)];
    scroll.documentView = doc;
    [card addSubview:scroll];

    void (^dismissEscape)(void) = ^{
        SSBrowserWindowController *s = weakSelf;
        if (s) ss_rust_on_overlay_dismiss(s.windowId);
    };
    void (^submitSave)(void) = ^{
        SSBrowserWindowController *s = weakSelf;
        if (!s || busy) return;
        NSString *json = [s currentVaultEditorFormJson];
        ss_rust_on_vault_editor_save(s.windowId, json.UTF8String);
    };

    CGFloat y = 0.0;
    [doc addSubview:ssMakeLabel(NSMakeRect(0.0, y, docW, 15.0), @"項目名", 12.0, NSFontWeightMedium, p.muted)];
    y += 17.0;
    SSInputBoxView *nameBox = [[SSInputBoxView alloc] initWithFrame:NSMakeRect(0.0, y, docW, 30.0) secure:NO];
    nameBox.placeholderText = @"例: Example Portal";
    nameBox.textField.accessibilityLabel = @"項目名";
    nameBox.textField.stringValue = valName;
    nameBox.textField.editable = !busy;
    [nameBox applyPalette:p];
    nameBox.onSubmit = ^(NSString *v) { (void)v; submitSave(); };
    nameBox.onEscape = dismissEscape;
    [doc addSubview:nameBox];
    self.vaultEditorNameInput = nameBox;
    [loopViews addObject:nameBox.textField];
    y += 40.0;

    [doc addSubview:ssMakeLabel(NSMakeRect(0.0, y, docW, 15.0), @"ユーザー名", 12.0, NSFontWeightMedium, p.muted)];
    y += 17.0;
    SSInputBoxView *userBox = [[SSInputBoxView alloc] initWithFrame:NSMakeRect(0.0, y, docW, 30.0) secure:NO];
    userBox.placeholderText = @"user@example.com";
    userBox.textField.accessibilityLabel = @"ユーザー名";
    userBox.textField.stringValue = valUser;
    userBox.textField.editable = !busy;
    [userBox applyPalette:p];
    userBox.onSubmit = ^(NSString *v) { (void)v; submitSave(); };
    userBox.onEscape = dismissEscape;
    [doc addSubview:userBox];
    self.vaultEditorUserInput = userBox;
    [loopViews addObject:userBox.textField];
    y += 40.0;

    [doc addSubview:ssMakeLabel(NSMakeRect(0.0, y, docW, 15.0), @"パスワード", 12.0, NSFontWeightMedium, p.muted)];
    y += 17.0;
    CGFloat toggleW = 54.0;
    CGFloat genBtnW = 72.0;
    CGFloat pwInputW = MAX(140.0, docW - toggleW - genBtnW - 12.0);
    SSInputBoxView *pwBox = [[SSInputBoxView alloc] initWithFrame:NSMakeRect(0.0, y, pwInputW, 30.0) secure:!showPw];
    pwBox.placeholderText = @"パスワードを入力または生成";
    pwBox.textField.accessibilityLabel = @"パスワード";
    pwBox.textField.stringValue = valPw;
    pwBox.textField.editable = !busy;
    [pwBox applyPalette:p];
    pwBox.onSubmit = ^(NSString *v) { (void)v; submitSave(); };
    pwBox.onEscape = dismissEscape;
    [doc addSubview:pwBox];
    self.vaultEditorPasswordInput = pwBox;
    [loopViews addObject:pwBox.textField];

    SSButton *togglePwBtn = [[SSButton alloc] initWithFrame:NSMakeRect(pwInputW + 6.0, y, toggleW, 30.0)];
    togglePwBtn.tier = SSButtonTierQuiet;
    togglePwBtn.title = showPw ? @"隠す" : @"表示";
    togglePwBtn.enabled = !busy;
    togglePwBtn.palette = p;
    togglePwBtn.onClick = ^{
        SSBrowserWindowController *s = weakSelf;
        if (!s) return;
        NSString *json = [s currentVaultEditorFormJson];
        ss_rust_on_vault_editor_toggle_pw_visible(s.windowId, json.UTF8String);
    };
    [doc addSubview:togglePwBtn];
    [loopViews addObject:togglePwBtn];

    SSButton *inlineGenBtn = [[SSButton alloc] initWithFrame:NSMakeRect(pwInputW + toggleW + 12.0, y, genBtnW, 30.0)];
    inlineGenBtn.tier = SSButtonTierSecondary;
    inlineGenBtn.title = @"生成";
    inlineGenBtn.enabled = !busy;
    inlineGenBtn.palette = p;
    inlineGenBtn.onClick = ^{
        SSBrowserWindowController *s = weakSelf;
        if (!s) return;
        NSString *json = [s currentVaultEditorFormJson];
        ss_rust_on_vault_editor_generate_password(s.windowId, json.UTF8String);
    };
    [doc addSubview:inlineGenBtn];
    self.vaultEditorGenButton = inlineGenBtn;
    [loopViews addObject:inlineGenBtn];
    y += 40.0;

    [doc addSubview:ssMakeLabel(NSMakeRect(0.0, y, docW, 15.0), @"ワンタイムコード (TOTP シード・任意)", 12.0, NSFontWeightMedium, p.muted)];
    y += 17.0;
    SSInputBoxView *totpBox = [[SSInputBoxView alloc] initWithFrame:NSMakeRect(0.0, y, docW, 30.0) secure:NO];
    totpBox.placeholderText = @"otpauth://totp/... または Base32 シード";
    totpBox.textField.accessibilityLabel = @"ワンタイムコード (TOTP シード)";
    totpBox.textField.stringValue = valTotp;
    totpBox.textField.editable = !busy;
    [totpBox applyPalette:p];
    totpBox.onSubmit = ^(NSString *v) { (void)v; submitSave(); };
    totpBox.onEscape = dismissEscape;
    [doc addSubview:totpBox];
    self.vaultEditorTotpInput = totpBox;
    [loopViews addObject:totpBox.textField];
    y += 40.0;

    [doc addSubview:ssMakeLabel(NSMakeRect(0.0, y, docW, 15.0), @"URI（改行またはカンマ区切りで複数可）", 12.0, NSFontWeightMedium, p.muted)];
    y += 17.0;
    SSMultilineInputBoxView *urisBox = [[SSMultilineInputBoxView alloc] initWithFrame:NSMakeRect(0.0, y, docW, 64.0)];
    urisBox.textView.string = valUris;
    urisBox.textView.editable = !busy;
    urisBox.textView.accessibilityLabel = @"URI";
    urisBox.onEscape = dismissEscape;
    [urisBox applyPalette:p];
    [doc addSubview:urisBox];
    self.vaultEditorUrisInput = urisBox;
    [loopViews addObject:urisBox.textView];
    y += 74.0;

    [doc addSubview:ssMakeLabel(NSMakeRect(0.0, y, docW, 15.0), @"フォルダ", 12.0, NSFontWeightMedium, p.muted)];
    y += 17.0;
    NSPopUpButton *folderPop = [[NSPopUpButton alloc] initWithFrame:NSMakeRect(0.0, y, docW, 28.0) pullsDown:NO];
    folderPop.appearance = [NSAppearance appearanceNamed:p.isDark ? NSAppearanceNameDarkAqua : NSAppearanceNameAqua];
    folderPop.enabled = !busy;
    folderPop.accessibilityLabel = @"フォルダ";
    NSMutableArray<NSString *> *fIds = [NSMutableArray arrayWithObject:@""];
    [folderPop addItemWithTitle:@"なし"];
    NSInteger selectedIdx = 0;
    for (NSDictionary *f in folders) {
        NSString *fid = [f[@"id"] isKindOfClass:[NSString class]] ? f[@"id"] : @"";
        NSString *fname = [f[@"name"] isKindOfClass:[NSString class]] ? f[@"name"] : @"";
        if (fid.length > 0 && fname.length > 0) {
            [fIds addObject:fid];
            [folderPop addItemWithTitle:fname];
            if ([fid isEqualToString:valFolderId]) {
                selectedIdx = (NSInteger)(fIds.count - 1);
            }
        }
    }
    [folderPop selectItemAtIndex:selectedIdx];
    [doc addSubview:folderPop];
    self.vaultEditorFolderPopup = folderPop;
    self.vaultEditorFolderIds = fIds;
    [loopViews addObject:folderPop];
    y += 38.0;

    if (errText.length > 0) {
        SSSurfaceBandView *errBox = [[SSSurfaceBandView alloc] initWithFrame:NSMakeRect(0.0, y, docW, 30.0)];
        errBox.fillColor = p.dangerSubtle;
        errBox.boxBorderColor = p.danger;
        errBox.cornerRadius = 6.0;
        [errBox addSubview:ssMakeLabel(NSMakeRect(10.0, 6.0, docW - 20.0, 18.0), errText, 12.0, NSFontWeightMedium, p.danger)];
        [doc addSubview:errBox];
        y += 38.0;
    }
    doc.frame = NSMakeRect(0.0, 0.0, innerW, MAX(bodyH, y + 8.0));

    CGFloat footY = cardH - 44.0;
    if (isEdit && self.vaultEditorCipherId.length > 0) {
        NSString *delId = self.vaultEditorCipherId;
        SSButton *delBtn = [[SSButton alloc] initWithFrame:NSMakeRect(pad, footY, 124.0, 32.0)];
        delBtn.tier = SSButtonTierDestructive;
        delBtn.leadingIcon = SSIconTrash;
        delBtn.title = @"ごみ箱へ削除";
        delBtn.enabled = !busy;
        delBtn.palette = p;
        delBtn.onClick = ^{
            SSBrowserWindowController *s = weakSelf;
            if (s && !busy) ss_rust_on_vault_editor_delete(s.windowId, delId.UTF8String);
        };
        [card addSubview:delBtn];
        self.vaultEditorDeleteButton = delBtn;
        [loopViews addObject:delBtn];
    }

    SSButton *cancelBtn = [[SSButton alloc] initWithFrame:NSMakeRect(cardW - pad - 104.0 - 10.0 - 96.0, footY, 96.0, 32.0)];
    cancelBtn.tier = SSButtonTierSecondary;
    cancelBtn.title = @"キャンセル";
    cancelBtn.enabled = !busy;
    cancelBtn.palette = p;
    cancelBtn.onClick = ^{
        SSBrowserWindowController *s = weakSelf;
        if (s) ss_rust_on_vault_open_list(s.windowId);
    };
    [card addSubview:cancelBtn];
    [loopViews addObject:cancelBtn];

    SSButton *saveBtn = [[SSButton alloc] initWithFrame:NSMakeRect(cardW - pad - 104.0, footY, 104.0, 32.0)];
    saveBtn.tier = SSButtonTierPrimary;
    saveBtn.title = busy ? @"保存中…" : @"保存";
    saveBtn.enabled = !busy;
    saveBtn.palette = p;
    saveBtn.onClick = submitSave;
    [card addSubview:saveBtn];
    self.vaultEditorSaveButton = saveBtn;
    [loopViews addObject:saveBtn];

    self.vaultManageKeyLoopViews = loopViews;
    ssWireClosedKeyViewLoop(loopViews);
    if (priorFocusKey.length > 0) {
        [self restoreOverlayFocusWithKey:priorFocusKey isInitialOpen:NO];
    } else {
        [self.window makeFirstResponder:nameBox.textField];
    }
}

- (void)buildCandidatePopoverInBackdropWithVm:(NSDictionary *)vm {
    SSPalette *p = self.palette;
    NSArray<NSDictionary *> *candidates = [vm[@"candidates"] isKindOfClass:[NSArray class]] ? vm[@"candidates"] : @[];
    NSRect vaultRect = [self.vaultButton convertRect:self.vaultButton.bounds toView:self.overlayBackdrop];
    NSSize rootSz = self.rootView.bounds.size;

    NSUInteger count = MAX((NSUInteger)1, candidates.count);
    CGFloat cardW = 424.0;
    CGFloat rowH = 82.0;
    CGFloat rowGap = 8.0;
    CGFloat headerH = 44.0;
    CGFloat footerH = 48.0;
    CGFloat contentH = (CGFloat)count * rowH + (CGFloat)(count > 1 ? (count - 1) : 0) * rowGap;
    CGFloat maxCardH = MAX(200.0, rootSz.height - 60.0);
    CGFloat maxScrollH = MIN(310.0, MAX(rowH, maxCardH - headerH - footerH - 12.0));
    CGFloat scrollH = MIN(contentH, maxScrollH);
    CGFloat cardH = headerH + scrollH + 8.0 + footerH;

    CGFloat cardX = MAX(12.0, MIN(rootSz.width - cardW - 12.0,
                                  NSMaxX(vaultRect) - cardW));
    NSRect cardRect = NSMakeRect(cardX, NSMaxY(vaultRect) + 7.0, cardW, cardH);

    SSSurfaceBandView *card = [[SSSurfaceBandView alloc] initWithFrame:cardRect];
    card.fillColor = p.surfaceRaised;
    card.boxBorderColor = p.borderSubtle;
    card.cornerRadius = 12.0;
    card.castsFloatingShadow = YES;
    self.overlayBackdrop.cardView = card;
    [self.overlayBackdrop addSubview:card];

    [card addSubview:ssMakeLabel(NSMakeRect(16.0, 12.0, cardW - 56.0, 20.0),
                                 @"ログイン候補を選択", 14.0, NSFontWeightSemibold, p.onSurface)];

    __weak SSBrowserWindowController *weakSelf = self;
    SSButton *closeBtn = [[SSButton alloc] initWithFrame:NSMakeRect(cardW - 38.0, 9.0, 26.0, 26.0)];
    closeBtn.tier = SSButtonTierQuiet;
    closeBtn.leadingIcon = SSIconClose;
    closeBtn.palette = p;
    closeBtn.onClick = ^{
        SSBrowserWindowController *s = weakSelf;
        if (s) ss_rust_on_overlay_dismiss(s.windowId);
    };
    [card addSubview:closeBtn];

    BOOL needsScroll = (contentH > scrollH + 0.5);
    NSScrollView *scrollView = [[NSScrollView alloc] initWithFrame:NSMakeRect(12.0, headerH, cardW - 24.0, scrollH)];
    scrollView.drawsBackground = NO;
    scrollView.borderType = NSNoBorder;
    scrollView.hasVerticalScroller = needsScroll;
    scrollView.hasHorizontalScroller = NO;
    scrollView.autohidesScrollers = YES;
    scrollView.scrollerStyle = NSScrollerStyleOverlay;

    CGFloat rowW = scrollView.bounds.size.width - (needsScroll ? 10.0 : 0.0);
    SSFlippedView *docView = [[SSFlippedView alloc] initWithFrame:NSMakeRect(0.0, 0.0, scrollView.bounds.size.width, contentH)];
    scrollView.documentView = docView;
    [card addSubview:scrollView];

    NSMutableArray<NSView *> *loopViews = [NSMutableArray array];
    CGFloat y = 0.0;
    for (NSUInteger i = 0; i < candidates.count; i++) {
        NSDictionary *c = candidates[i];
        NSString *cipherId = c[@"cipher_id"] ?: @"";
        NSString *name = c[@"name"] ?: @"Login";
        NSString *userHint = c[@"username_hint"] ?: @"";
        NSString *folder = [c[@"folder_name"] isKindOfClass:[NSString class]] ? c[@"folder_name"] : nil;
        BOOL prefMatched = [c[@"preferred_folder_matched"] boolValue];
        BOOL hasPw = [c[@"has_password"] boolValue];
        BOOL hasTotp = [c[@"has_totp"] boolValue];
        BOOL isPrimaryRow = [c[@"is_recommended_primary"] boolValue];

        SSSurfaceBandView *rowCard = [[SSSurfaceBandView alloc] initWithFrame:NSMakeRect(0.0, y, rowW, rowH)];
        rowCard.fillColor = isPrimaryRow ? p.primarySubtle : p.surface;
        rowCard.boxBorderColor = isPrimaryRow ? p.primary : p.borderSubtle;
        rowCard.cornerRadius = 8.0;
        [docView addSubview:rowCard];

        CGFloat editW = 52.0;
        CGFloat copyW = 78.0;
        CGFloat actionColW = editW + copyW + 14.0;
        CGFloat textMaxW = MAX(120.0, rowW - actionColW - 24.0);

        [rowCard addSubview:ssMakeLabel(NSMakeRect(12.0, 8.0, textMaxW, 18.0),
                                        name, 14.0, NSFontWeightMedium, p.onSurface)];
        // Use `onSurface` on `primarySubtle` recommended row so contrast stays >= 10:1 (>> 4.5:1).
        NSColor *hintColor = isPrimaryRow ? p.onSurface : p.muted;
        [rowCard addSubview:ssMakeLabel(NSMakeRect(12.0, 30.0, textMaxW, 16.0),
                                        userHint, 12.0, NSFontWeightRegular, hintColor)];

        CGFloat badgeX = 12.0;
        if (folder.length > 0) {
            CGFloat fbW = ssMeasureBadgeWidth(folder, 48.0, MAX(68.0, textMaxW - 58.0));
            SSBadgeView *fb = [[SSBadgeView alloc] initWithFrame:NSMakeRect(badgeX, 54.0, fbW, 18.0)];
            fb.text = folder;
            fb.fillColor = p.surfaceSunken;
            fb.borderColor = prefMatched ? p.primary : p.borderSubtle;
            fb.textColor = prefMatched ? p.primary : p.muted;
            [rowCard addSubview:fb];
            badgeX += fbW + 6.0;
        }
        if (hasTotp) {
            CGFloat tbW = ssMeasureBadgeWidth(@"TOTP", 48.0, 80.0);
            SSBadgeView *tb = [[SSBadgeView alloc] initWithFrame:NSMakeRect(badgeX, 54.0, tbW, 18.0)];
            tb.text = @"TOTP";
            tb.fillColor = p.surfaceSunken;
            tb.borderColor = p.borderSubtle;
            tb.textColor = p.muted;
            [rowCard addSubview:tb];
        }

        CGFloat btnW = isPrimaryRow ? 92.0 : 76.0;
        SSButton *fillBtn = [[SSButton alloc] initWithFrame:NSMakeRect(rowW - btnW - 10.0, 10.0, btnW, 28.0)];
        fillBtn.tier = isPrimaryRow ? SSButtonTierPrimary : SSButtonTierSecondary;
        fillBtn.title = isPrimaryRow ? @"自動入力" : @"選択";
        fillBtn.palette = p;
        fillBtn.onClick = ^{
            SSBrowserWindowController *s = weakSelf;
            if (s) ss_rust_on_candidate_selected(s.windowId, cipherId.UTF8String);
        };
        [rowCard addSubview:fillBtn];
        [loopViews addObject:fillBtn];

        SSButton *copyBtn = [[SSButton alloc] initWithFrame:NSMakeRect(rowW - actionColW, 44.0, copyW, 26.0)];
        copyBtn.tier = SSButtonTierQuiet;
        copyBtn.title = @"コピー";
        copyBtn.trailingIcon = SSIconChevronDown;
        copyBtn.palette = p;
        __weak SSButton *weakCopyBtn = copyBtn;
        copyBtn.onClick = ^{
            SSBrowserWindowController *s = weakSelf;
            SSButton *b = weakCopyBtn;
            if (!s || !b) return;
            NSMenu *m = [s buildVaultCopyMenuForCipherId:cipherId
                                             hasUsername:(userHint.length > 0)
                                             hasPassword:hasPw
                                                 hasTotp:hasTotp];
            [m popUpMenuPositioningItem:nil atLocation:NSMakePoint(0.0, b.bounds.size.height + 2.0) inView:b];
        };
        [rowCard addSubview:copyBtn];
        [loopViews addObject:copyBtn];

        SSButton *editBtn = [[SSButton alloc] initWithFrame:NSMakeRect(rowW - editW - 10.0, 44.0, editW, 26.0)];
        editBtn.tier = SSButtonTierQuiet;
        editBtn.title = @"編集";
        editBtn.palette = p;
        editBtn.onClick = ^{
            SSBrowserWindowController *s = weakSelf;
            if (s) ss_rust_on_vault_open_edit(s.windowId, cipherId.UTF8String);
        };
        [rowCard addSubview:editBtn];
        [loopViews addObject:editBtn];

        y += rowH + rowGap;
    }

    // Footer bar: max 2 bordered Secondary buttons + 1 Quiet button.
    CGFloat footTop = cardH - footerH;
    SSSurfaceBandView *footDiv = [[SSSurfaceBandView alloc] initWithFrame:NSMakeRect(12.0, footTop, cardW - 24.0, 1.0)];
    footDiv.fillColor = p.borderSubtle;
    [card addSubview:footDiv];

    SSButton *addBtn = [[SSButton alloc] initWithFrame:NSMakeRect(12.0, footTop + 10.0, 108.0, 28.0)];
    addBtn.tier = SSButtonTierSecondary;
    addBtn.leadingIcon = SSIconPlus;
    addBtn.title = @"新規登録";
    addBtn.palette = p;
    addBtn.onClick = ^{
        SSBrowserWindowController *s = weakSelf;
        if (s) ss_rust_on_vault_open_create(s.windowId, false);
    };
    [card addSubview:addBtn];
    [loopViews addObject:addBtn];

    SSButton *genBtn = [[SSButton alloc] initWithFrame:NSMakeRect(128.0, footTop + 10.0, 126.0, 28.0)];
    genBtn.tier = SSButtonTierSecondary;
    genBtn.title = @"パスワード生成";
    genBtn.palette = p;
    genBtn.onClick = ^{
        SSBrowserWindowController *s = weakSelf;
        if (s) ss_rust_on_vault_open_generator(s.windowId, false);
    };
    [card addSubview:genBtn];
    [loopViews addObject:genBtn];

    SSButton *openVaultBtn = [[SSButton alloc] initWithFrame:NSMakeRect(cardW - 118.0, footTop + 10.0, 106.0, 28.0)];
    openVaultBtn.tier = SSButtonTierQuiet;
    openVaultBtn.title = @"保管庫を開く";
    openVaultBtn.palette = p;
    openVaultBtn.onClick = ^{
        SSBrowserWindowController *s = weakSelf;
        if (s) ss_rust_on_vault_open_list(s.windowId);
    };
    [card addSubview:openVaultBtn];
    [loopViews addObject:openVaultBtn];

    [loopViews addObject:closeBtn];
    ssWireClosedKeyViewLoop(loopViews);
    if (loopViews.firstObject) {
        [self.window makeFirstResponder:loopViews.firstObject];
    }
}

- (void)buildRemoteLoginPopoverInBackdropWithVm:(NSDictionary *)vm {
    SSPalette *p = self.palette;
    NSDictionary *rl = [vm[@"remote_login"] isKindOfClass:NSDictionary.class] ? vm[@"remote_login"] : @{};
    BOOL syncConfigured = [rl[@"sync_configured"] boolValue];
    BOOL checking = [rl[@"checking"] boolValue];
    NSString *errStr = [rl[@"error"] isKindOfClass:NSString.class] ? rl[@"error"] : nil;
    NSArray<NSDictionary *> *sessions = [rl[@"sessions"] isKindOfClass:NSArray.class] ? rl[@"sessions"] : @[];

    NSRect bellRect = [self.remoteLoginButton convertRect:self.remoteLoginButton.bounds toView:self.overlayBackdrop];
    NSSize rootSz = self.rootView.bounds.size;

    CGFloat cardW = 408.0;
    CGFloat headerH = 44.0;
    CGFloat footerH = 48.0;
    CGFloat rowH = 84.0;
    CGFloat rowGap = 8.0;
    CGFloat contentH = sessions.count > 0
        ? (CGFloat)sessions.count * rowH + (CGFloat)(sessions.count - 1) * rowGap
        : 76.0;
    CGFloat maxCardH = MAX(190.0, rootSz.height - 60.0);
    CGFloat maxScrollH = MIN(310.0, MAX(76.0, maxCardH - headerH - footerH - 12.0));
    CGFloat scrollH = MIN(contentH, maxScrollH);
    CGFloat cardH = headerH + scrollH + 8.0 + footerH;

    CGFloat cardX = MAX(12.0, MIN(rootSz.width - cardW - 12.0, NSMaxX(bellRect) - cardW));
    NSRect cardRect = NSMakeRect(cardX, NSMaxY(bellRect) + 7.0, cardW, cardH);

    SSSurfaceBandView *card = [[SSSurfaceBandView alloc] initWithFrame:cardRect];
    card.fillColor = p.surfaceRaised;
    card.boxBorderColor = p.borderSubtle;
    card.cornerRadius = 12.0;
    card.castsFloatingShadow = YES;
    self.overlayBackdrop.cardView = card;
    [self.overlayBackdrop addSubview:card];

    [card addSubview:ssMakeLabel(NSMakeRect(16.0, 12.0, cardW - 56.0, 20.0),
                                 @"遠隔ログイン依頼", 14.0, NSFontWeightSemibold, p.onSurface)];

    __weak SSBrowserWindowController *weakSelf = self;
    SSButton *closeBtn = [[SSButton alloc] initWithFrame:NSMakeRect(cardW - 38.0, 9.0, 26.0, 26.0)];
    closeBtn.tier = SSButtonTierQuiet;
    closeBtn.leadingIcon = SSIconClose;
    closeBtn.palette = p;
    closeBtn.onClick = ^{
        SSBrowserWindowController *s = weakSelf;
        if (s) ss_rust_on_overlay_dismiss(s.windowId);
    };
    [card addSubview:closeBtn];

    NSMutableArray<NSView *> *loopViews = [NSMutableArray array];

    if (!syncConfigured || sessions.count == 0) {
        NSString *msg = !syncConfigured
            ? @"同期サーバーが未設定です。設定から同期サーバー URL を設定すると遠隔ログイン依頼を自動受信します。"
            : (errStr.length > 0 ? errStr : @"待機中の遠隔ログイン依頼はありません。");
        NSColor *msgColor = (syncConfigured && errStr.length > 0) ? p.danger : p.muted;
        NSTextField *emptyLbl = ssMakeLabel(NSMakeRect(16.0, headerH + 8.0, cardW - 32.0, 56.0),
                                            msg, 12.5, NSFontWeightRegular, msgColor);
        emptyLbl.lineBreakMode = NSLineBreakByWordWrapping;
        emptyLbl.maximumNumberOfLines = 3;
        [card addSubview:emptyLbl];
    } else {
        BOOL needsScroll = (contentH > scrollH + 0.5);
        NSScrollView *scrollView = [[NSScrollView alloc] initWithFrame:NSMakeRect(12.0, headerH, cardW - 24.0, scrollH)];
        scrollView.drawsBackground = NO;
        scrollView.borderType = NSNoBorder;
        scrollView.hasVerticalScroller = needsScroll;
        scrollView.hasHorizontalScroller = NO;
        scrollView.autohidesScrollers = YES;
        scrollView.scrollerStyle = NSScrollerStyleOverlay;

        CGFloat rowW = scrollView.bounds.size.width - (needsScroll ? 10.0 : 0.0);
        SSFlippedView *docView = [[SSFlippedView alloc] initWithFrame:NSMakeRect(0.0, 0.0, scrollView.bounds.size.width, contentH)];
        scrollView.documentView = docView;
        [card addSubview:scrollView];

        CGFloat y = 0.0;
        for (NSUInteger i = 0; i < sessions.count; i++) {
            NSDictionary *sess = sessions[i];
            NSString *sid = [sess[@"session_id"] isKindOfClass:NSString.class] ? sess[@"session_id"] : @"";
            NSString *wsName = [sess[@"workspace_name"] isKindOfClass:NSString.class] ? sess[@"workspace_name"] : @"Workspace";
            NSString *reason = [sess[@"reason"] isKindOfClass:NSString.class] ? sess[@"reason"] : @"";
            NSString *urlStr = [sess[@"url"] isKindOfClass:NSString.class] ? sess[@"url"] : @"";

            SSSurfaceBandView *rowCard = [[SSSurfaceBandView alloc] initWithFrame:NSMakeRect(0.0, y, rowW, rowH)];
            rowCard.fillColor = p.surface;
            rowCard.boxBorderColor = p.borderSubtle;
            rowCard.cornerRadius = 8.0;
            [docView addSubview:rowCard];

            CGFloat openW = 86.0;
            CGFloat textW = MAX(120.0, rowW - openW - 30.0);
            [rowCard addSubview:ssMakeLabel(NSMakeRect(12.0, 10.0, textW, 18.0),
                                            wsName, 14.0, NSFontWeightMedium, p.onSurface)];
            NSString *subText = reason.length > 0 ? reason : urlStr;
            [rowCard addSubview:ssMakeLabel(NSMakeRect(12.0, 32.0, textW, 16.0),
                                            subText, 12.0, NSFontWeightRegular, p.muted)];
            NSTextField *urlLbl = ssMakeLabel(NSMakeRect(12.0, 52.0, textW, 16.0),
                                              urlStr, 11.5, NSFontWeightRegular, p.muted);
            urlLbl.font = [NSFont monospacedSystemFontOfSize:11.0 weight:NSFontWeightRegular];
            [rowCard addSubview:urlLbl];

            SSButton *openBtn = [[SSButton alloc] initWithFrame:NSMakeRect(rowW - openW - 10.0, 28.0, openW, 28.0)];
            openBtn.tier = SSButtonTierSecondary;
            openBtn.title = @"代行を開く";
            openBtn.palette = p;
            NSString *sidCopy = [sid copy];
            openBtn.onClick = ^{
                SSBrowserWindowController *s = weakSelf;
                if (s && sidCopy.length > 0) ss_rust_remote_login_open(s.windowId, sidCopy.UTF8String);
            };
            [rowCard addSubview:openBtn];
            [loopViews addObject:openBtn];

            y += rowH + rowGap;
        }
    }

    CGFloat footTop = headerH + scrollH + 8.0;
    SSSurfaceBandView *footDivider = [[SSSurfaceBandView alloc] initWithFrame:NSMakeRect(0.0, footTop, cardW, 1.0)];
    footDivider.fillColor = p.borderSubtle;
    [card addSubview:footDivider];

    if (syncConfigured) {
        SSButton *refreshBtn = [[SSButton alloc] initWithFrame:NSMakeRect(12.0, footTop + 10.0, 108.0, 28.0)];
        refreshBtn.tier = SSButtonTierSecondary;
        refreshBtn.title = checking ? @"確認中…" : @"今すぐ確認";
        refreshBtn.enabled = !checking;
        refreshBtn.palette = p;
        refreshBtn.onClick = ^{ ss_rust_poll_remote_login_sessions(); };
        [card addSubview:refreshBtn];
        [loopViews addObject:refreshBtn];
    } else {
        SSButton *settingsBtn = [[SSButton alloc] initWithFrame:NSMakeRect(12.0, footTop + 10.0, 112.0, 28.0)];
        settingsBtn.tier = SSButtonTierSecondary;
        settingsBtn.title = @"設定を開く";
        settingsBtn.palette = p;
        settingsBtn.onClick = ^{
            SSBrowserWindowController *s = weakSelf;
            if (s) ss_rust_on_toolbar_action(s.windowId, SSToolbarActionSettings);
        };
        [card addSubview:settingsBtn];
        [loopViews addObject:settingsBtn];
    }

    [loopViews addObject:closeBtn];
    ssWireClosedKeyViewLoop(loopViews);
    if (loopViews.firstObject) {
        [self.window makeFirstResponder:loopViews.firstObject];
    }
}

@end

// --- Global macOS Application Delegate, Timers & Lifecycle ---
static BOOL gObservingAppearance = NO;
static BOOL gAppLoopRunning = NO;
static BOOL gAppFinishedLaunching = NO;
static uint32_t gFinishLaunchingCount = 0;
static NSTimer *gStateFlushTimer = nil;
static NSTimer *gSmokeCaptureTimer = nil;
static NSTimer *gRemoteLoginPollTimer = nil;

static bool ssHasQuartzGuiSession(void) {
    CFDictionaryRef session = CGSessionCopyCurrentDictionary();
    if (session == NULL) {
        return false;
    }
    CFTypeRef loginDone = CFDictionaryGetValue(session, kCGSessionLoginDoneKey);
    bool isLoginDone = (loginDone != NULL) &&
                       (CFGetTypeID(loginDone) == CFBooleanGetTypeID()) &&
                       CFBooleanGetValue((CFBooleanRef)loginDone);
    bool ok = isLoginDone ||
              (loginDone == NULL) ||
              (CFDictionaryGetValue(session, kCGSessionUserIDKey) != NULL);
    CFRelease(session);
    return ok;
}

static uint64_t ssCurrentTargetWindowId(void) {
    NSWindow *keyWin = [NSApp keyWindow] ?: [NSApp mainWindow];
    if ([keyWin isKindOfClass:[SSBrowserWindow class]]) {
        return [(SSBrowserWindow *)keyWin starstreamWindowId];
    }
    if ([keyWin.delegate isKindOfClass:SSPopupWindowController.class]) {
        return ((SSPopupWindowController *)keyWin.delegate).ownerWindow.windowId;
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

static SSAppDelegate *gAppDelegate = nil;

static void ssCancelStateFlushTimer(void) {
    if (gStateFlushTimer) {
        [gStateFlushTimer invalidate];
        gStateFlushTimer = nil;
    }
}

static void ssCancelSmokeCaptureTimer(void) {
    if (gSmokeCaptureTimer) {
        [gSmokeCaptureTimer invalidate];
        gSmokeCaptureTimer = nil;
    }
}

static void ssCancelRemoteLoginPollTimer(void) {
    if (gRemoteLoginPollTimer) {
        [gRemoteLoginPollTimer invalidate];
        gRemoteLoginPollTimer = nil;
    }
}

static void ssRemoveAppearanceObserverIfNeeded(void) {
    if (gObservingAppearance && gAppDelegate) {
        @try {
            [NSApp removeObserver:gAppDelegate
                       forKeyPath:@"effectiveAppearance"
                          context:kSSAppearanceKVOContext];
        } @catch (NSException *exception) {
            (void)exception;
        }
        gObservingAppearance = NO;
    }
}

void ss_macos_teardown_windows(void) {
    ssCancelStateFlushTimer();
    ssCancelSmokeCaptureTimer();
    NSArray<SSBrowserWindowController *> *windows = gWindows.allValues;
    // Closing the key window can make a sibling key during teardown.
    for (SSBrowserWindowController *ctrl in windows) {
        ctrl.suppressCloseCallback = YES;
        ctrl.window.delegate = nil;
    }
    for (SSBrowserWindowController *ctrl in windows) {
        [ctrl finishSidebarDrag:NO];
        [ctrl destroyAllWebViews];
        [ctrl.window orderOut:nil];
        [ctrl.window close];
    }
    [gWindows removeAllObjects];
}

static void ssSyncAllWindowPlacements(BOOL scheduleFlush) {
    NSArray<NSNumber *> *ids = [[gWindows allKeys] sortedArrayUsingSelector:@selector(compare:)];
    for (NSNumber *key in ids) {
        SSBrowserWindowController *ctrl = gWindows[key];
        if (!ctrl || ctrl.suppressGeometryCallbacks || !ctrl.window || ctrl.window.isMiniaturized) {
            continue;
        }
        [ctrl reportPlacementSyncUI:NO scheduleFlush:scheduleFlush];
    }
    if (!gBackgroundSmokeMode && [NSApp.keyWindow isKindOfClass:[SSBrowserWindow class]]) {
        uint64_t keyId = ((SSBrowserWindow *)NSApp.keyWindow).starstreamWindowId;
        if (keyId > 0) {
            if (scheduleFlush) {
                ss_rust_on_window_focused(keyId);
            } else {
                ss_rust_sync_window_focused(keyId);
            }
        }
    }
}

void ss_macos_sync_all_window_placements(void) {
    @autoreleasepool {
        ssSyncAllWindowPlacements(NO);
    }
}

static void ssRemovePlacementObserversIfNeeded(void) {
    if (gScreenParamsObserver) {
        [NSNotificationCenter.defaultCenter removeObserver:gScreenParamsObserver];
        gScreenParamsObserver = nil;
    }
    if (gActiveSpaceObserver) {
        [NSWorkspace.sharedWorkspace.notificationCenter removeObserver:gActiveSpaceObserver];
        gActiveSpaceObserver = nil;
    }
}

static void ssTeardownAllWindowsAndObservers(void) {
    SSAppDelegate *prevDelegate = gAppDelegate;
    (void)prevDelegate;
    ssRemovePlacementObserversIfNeeded();
    ss_macos_teardown_windows();
    ssRemoveAppearanceObserverIfNeeded();
    if (gAppDelegate && [NSApp delegate] == gAppDelegate) {
        [NSApp setDelegate:nil];
    }
    gAppDelegate = nil;
}

static BOOL gRuntimeReady;
static NSMutableArray<NSString *> *gPendingExternalURLs;

void ss_macos_runtime_ready(void) {
    if (!gBackgroundSmokeMode) {
        BOOL keyWasInactive = NO;
        SSBrowserWindowController *activeSpaceFallback = nil;
        NSArray<NSNumber *> *ids = [[gWindows allKeys] sortedArrayUsingSelector:@selector(compare:)];
        for (NSNumber *key in ids) {
            SSBrowserWindowController *ctrl = gWindows[key];
            if (!ctrl) continue;
            if (ctrl.requestedMakeKey && ctrl.restoredOnInactiveSpace) {
                keyWasInactive = YES;
            }
            if (!ctrl.restoredOnInactiveSpace && ctrl.window.isVisible) {
                activeSpaceFallback = ctrl;
            }
            ctrl.requestedMakeKey = NO;
            ctrl.restoredOnInactiveSpace = NO;
        }
        if (keyWasInactive && activeSpaceFallback &&
            ![NSApp.keyWindow isKindOfClass:[SSBrowserWindow class]]) {
            [activeSpaceFallback.window makeKeyAndOrderFront:nil];
        }
    }
    gRuntimeReady = YES;
    NSArray *pending = gPendingExternalURLs;
    gPendingExternalURLs = nil;
    for (NSString *url in pending) ss_rust_on_open_external_url(url.UTF8String);
}

void ss_macos_activate_window(uint64_t wid) {
    if (gBackgroundSmokeMode) return;
    NSWindow *window = gWindows[@(wid)].window;
    if (!window) return;
    [window makeKeyAndOrderFront:nil];
    [NSApp activate];
}

typedef NS_ENUM(uint32_t, SSBrowserState) {
    SSBrowserUnavailable, SSBrowserNotDefault, SSBrowserDefault
};

static NSNumber *gSmokeBrowserState;
static SSBrowserState gSmokeBrowserResult = SSBrowserDefault;
static NSError *gSmokeBrowserError;
static NSUInteger gSmokeBrowserRequests;

static BOOL ssHandlesWebURL(NSURL *bundle, NSString *url) {
    NSURL *handler = [NSWorkspace.sharedWorkspace URLForApplicationToOpenURL:[NSURL URLWithString:url]];
    if (!handler) return NO;
    if ([handler.URLByResolvingSymlinksInPath.standardizedURL
            isEqual:bundle.URLByResolvingSymlinksInPath.standardizedURL]) return YES;
    NSString *identifier = NSBundle.mainBundle.bundleIdentifier;
    return identifier.length && [identifier isEqual:[NSBundle bundleWithURL:handler].bundleIdentifier];
}

static SSBrowserState ssQueryDefaultBrowserState(void) {
    if (gBackgroundSmokeMode && gSmokeBrowserState) return gSmokeBrowserState.unsignedIntValue;
    NSURL *bundle = NSBundle.mainBundle.bundleURL;
    if (![bundle.pathExtension.lowercaseString isEqual:@"app"]) return SSBrowserUnavailable;
    BOOL http = ssHandlesWebURL(bundle, @"http://example.com");
    BOOL https = ssHandlesWebURL(bundle, @"https://example.com");
    return http && https ? SSBrowserDefault : SSBrowserNotDefault;
}

uint32_t ss_macos_query_default_browser(void) {
    return ssQueryDefaultBrowserState();
}

static void ssFinishBrowserRequest(NSError *error) {
    BOOL cancelled = ([error.domain isEqual:NSCocoaErrorDomain] && error.code == NSUserCancelledError)
        || error.code == -128;
    BOOL failed = error && !cancelled;
    ss_rust_on_default_browser_request_finished(failed ? "デフォルトのブラウザに設定できませんでした。" : NULL);
}

static void ssRequestBrowserScheme(NSURL *bundle, NSString *scheme) {
    [NSWorkspace.sharedWorkspace setDefaultApplicationAtURL:bundle toOpenURLsWithScheme:scheme
        completionHandler:^(NSError *error) {
            dispatch_async(dispatch_get_main_queue(), ^{
                if (!error && [scheme isEqual:@"http"] &&
                    ssQueryDefaultBrowserState() != SSBrowserDefault &&
                    !ssHandlesWebURL(bundle, @"https://example.com")) {
                    ssRequestBrowserScheme(bundle, @"https");
                    return;
                }
                ssFinishBrowserRequest(error);
            });
        }];
}

void ss_macos_request_set_default_browser(void) {
    if (gBackgroundSmokeMode) {
        gSmokeBrowserRequests++;
        dispatch_async(dispatch_get_main_queue(), ^{
            gSmokeBrowserState = @(gSmokeBrowserResult);
            ssFinishBrowserRequest(gSmokeBrowserError);
        });
        return;
    }
    if (ssQueryDefaultBrowserState() != SSBrowserNotDefault) {
        ssFinishBrowserRequest(nil);
        return;
    }
    ssRequestBrowserScheme(NSBundle.mainBundle.bundleURL, @"http");
}

@implementation SSAppDelegate

- (void)applicationDidBecomeActive:(NSNotification *)notification {
    (void)notification;
    ss_rust_refresh_default_browser();
}

- (void)application:(NSApplication *)application openURLs:(NSArray<NSURL *> *)urls {
    (void)application;
    for (NSURL *url in urls) {
        NSString *raw = url.absoluteString;
        if (!raw.length) continue;
        if (gRuntimeReady) ss_rust_on_open_external_url(raw.UTF8String);
        else [gPendingExternalURLs addObject:raw];
    }
}

- (void)observeValueForKeyPath:(NSString *)keyPath
                      ofObject:(id)object
                        change:(NSDictionary *)change
                       context:(void *)context {
    if (context == kSSAppearanceKVOContext && [keyPath isEqualToString:@"effectiveAppearance"]) {
        ss_rust_on_system_appearance_changed(ssDetermineSystemDark());
        return;
    }
    [super observeValueForKeyPath:keyPath ofObject:object change:change context:context];
}

- (BOOL)applicationShouldTerminateAfterLastWindowClosed:(NSApplication *)sender {
    (void)sender;
    return NO;
}

- (BOOL)applicationShouldHandleReopen:(NSApplication *)sender hasVisibleWindows:(BOOL)visible {
    (void)sender;
    if (!visible && !gBackgroundSmokeMode) {
        ss_rust_on_new_window(0);
        return NO;
    }
    return YES;
}

- (void)applicationWillTerminate:(NSNotification *)notification {
    (void)notification;
    gAppLoopRunning = NO;
    ss_macos_sync_all_window_placements();
    ssTeardownAllWindowsAndObservers();
    [NSFileManager.defaultManager removeItemAtPath:ssPromisedDropsRootDir() error:nil];
    ss_rust_on_app_will_terminate();
}

- (void)menuAboutStarstream:(id)sender {
    (void)sender;
    const char *raw = starstream_core_version_cstr();
    NSString *ver = raw ? [NSString stringWithUTF8String:raw] : @"";
    NSDictionary<NSAboutPanelOptionKey, id> *options = ver.length
        ? @{
            NSAboutPanelOptionApplicationVersion: ver,
            NSAboutPanelOptionVersion: ver,
        }
        : @{};
    [NSApp orderFrontStandardAboutPanelWithOptions:options];
}

- (void)menuNewWindow:(id)sender {
    (void)sender;
    ss_rust_on_new_window(ssCurrentTargetWindowId());
}

- (void)menuOpenDownloads:(id)sender {
    (void)sender;
    ssOpenDownloadsDirectory();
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
    if ([NSApp.keyWindow.delegate isKindOfClass:SSPopupWindowController.class]) {
        [NSApp.keyWindow performClose:sender];
        return;
    }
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
    if ([NSApp.keyWindow.delegate isKindOfClass:SSPopupWindowController.class]) {
        [(SSPopupWindowController *)NSApp.keyWindow.delegate triggerVaultButton];
        return;
    }
    uint64_t wid = ssCurrentTargetWindowId();
    if (wid) ss_rust_on_shortcut_key(wid, "L", 0x03);
}

- (void)menuVaultSheet:(id)sender {
    (void)sender;
    uint64_t wid = ssCurrentTargetWindowId();
    if (wid) ss_rust_on_toolbar_action(wid, SSToolbarActionVaultManage);
}

- (void)menuVaultCreateLogin:(id)sender {
    (void)sender;
    uint64_t wid = ssCurrentTargetWindowId();
    if (wid) ss_rust_on_vault_open_create(wid, false);
}

- (void)menuVaultGenerator:(id)sender {
    (void)sender;
    uint64_t wid = ssCurrentTargetWindowId();
    if (wid) ss_rust_on_vault_open_generator(wid, false);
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

static void ssBuildMainMenu(SSAppDelegate *target) {
    NSMenu *mainMenu = [[NSMenu alloc] initWithTitle:@"MainMenu"];

    // 1. Application Menu
    NSMenuItem *appRoot = [[NSMenuItem alloc] initWithTitle:@"Starstream" action:nil keyEquivalent:@""];
    NSMenu *appMenu = [[NSMenu alloc] initWithTitle:@"Starstream"];
    NSMenuItem *aboutItem = [appMenu addItemWithTitle:@"Starstream について"
                                               action:@selector(menuAboutStarstream:)
                                        keyEquivalent:@""];
    aboutItem.target = target;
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
    NSMenuItem *newWindowItem = [fileMenu addItemWithTitle:@"新規ウィンドウ" action:@selector(menuNewWindow:) keyEquivalent:@"n"];
    newWindowItem.keyEquivalentModifierMask = NSEventModifierFlagCommand;
    newWindowItem.target = target;
    NSMenuItem *newTab = [fileMenu addItemWithTitle:@"新規タブ" action:@selector(menuNewTab:) keyEquivalent:@"t"];
    newTab.target = target;
    [fileMenu addItemWithTitle:SSOpenDownloadsTitle
                        action:@selector(menuOpenDownloads:) keyEquivalent:@""].target = target;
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

    // 6. Bitwarden Menu
    NSMenuItem *vaultRoot = [[NSMenuItem alloc] initWithTitle:@"Bitwarden" action:nil keyEquivalent:@""];
    NSMenu *vaultMenu = [[NSMenu alloc] initWithTitle:@"Bitwarden"];
    NSMenuItem *vPrimary = [vaultMenu addItemWithTitle:@"Bitwarden 解錠 / 自動入力" action:@selector(menuVaultPrimary:) keyEquivalent:@"L"];
    vPrimary.keyEquivalentModifierMask = NSEventModifierFlagCommand | NSEventModifierFlagShift;
    vPrimary.target = target;
    NSMenuItem *vSheet = [vaultMenu addItemWithTitle:@"Bitwarden 保管庫・検索…" action:@selector(menuVaultSheet:) keyEquivalent:@""];
    vSheet.target = target;
    NSMenuItem *vCreate = [vaultMenu addItemWithTitle:@"新規ログインを登録…" action:@selector(menuVaultCreateLogin:) keyEquivalent:@""];
    vCreate.target = target;
    NSMenuItem *vGen = [vaultMenu addItemWithTitle:@"パスワードを生成…" action:@selector(menuVaultGenerator:) keyEquivalent:@""];
    vGen.target = target;
    [vaultMenu addItem:[NSMenuItem separatorItem]];
    NSMenuItem *vLock = [vaultMenu addItemWithTitle:@"今すぐ施錠" action:@selector(menuVaultLockNow:) keyEquivalent:@"l"];
    vLock.keyEquivalentModifierMask = NSEventModifierFlagCommand | NSEventModifierFlagOption;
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
        if (!ssHasQuartzGuiSession()) {
            return false;
        }
        [NSApplication sharedApplication];
        NSApplicationActivationPolicy policy = gBackgroundSmokeMode ?
            NSApplicationActivationPolicyAccessory : NSApplicationActivationPolicyRegular;
        if (NSApp.activationPolicy != policy && ![NSApp setActivationPolicy:policy] &&
            NSApp.activationPolicy != policy) return false;
        gAppLoopRunning = NO;
        ssTeardownAllWindowsAndObservers();
        gWindows = [NSMutableDictionary dictionary];
        gRuntimeReady = NO;
        gPendingExternalURLs = [NSMutableArray array];
        gAppDelegate = [[SSAppDelegate alloc] init];
        [NSApp setDelegate:gAppDelegate];
        ssBuildMainMenu(gAppDelegate);
        [NSApp addObserver:gAppDelegate
                forKeyPath:@"effectiveAppearance"
                   options:NSKeyValueObservingOptionNew
                   context:kSSAppearanceKVOContext];
        gObservingAppearance = YES;
        gScreenParamsObserver = [NSNotificationCenter.defaultCenter
            addObserverForName:NSApplicationDidChangeScreenParametersNotification
                        object:nil
                         queue:NSOperationQueue.mainQueue
                    usingBlock:^(NSNotification *note) {
                        (void)note;
                        ssSyncAllWindowPlacements(YES);
                    }];
        gActiveSpaceObserver = [NSWorkspace.sharedWorkspace.notificationCenter
            addObserverForName:NSWorkspaceActiveSpaceDidChangeNotification
                        object:nil
                         queue:NSOperationQueue.mainQueue
                    usingBlock:^(NSNotification *note) {
                        (void)note;
                        ssSyncAllWindowPlacements(YES);
                    }];
        if ([NSApp isRunning]) {
            gAppFinishedLaunching = YES;
        } else if (!gAppFinishedLaunching) {
            [NSApp finishLaunching];
            gAppFinishedLaunching = YES;
            gFinishLaunchingCount += 1;
        }
        if (!gBackgroundSmokeMode) [NSApp activateIgnoringOtherApps:YES];
        return true;
    }
}

uint32_t ss_macos_finish_launching_count(void) {
    return gFinishLaunchingCount;
}

bool ss_macos_has_active_state_flush_timer(void) {
    @autoreleasepool {
        return gStateFlushTimer != nil && gStateFlushTimer.isValid;
    }
}

bool ss_macos_is_observing_appearance(void) {
    return gObservingAppearance ? true : false;
}

uint32_t ss_macos_nsapp_browser_window_count(void) {
    @autoreleasepool {
        uint32_t count = 0;
        for (NSWindow *win in [NSApp windows]) {
            if ([win isKindOfClass:[SSBrowserWindow class]] && win.isVisible) {
                count += 1;
            }
        }
        return count;
    }
}

void ss_macos_app_run(void) {
    @autoreleasepool {
        gAppLoopRunning = YES;
        ssCancelRemoteLoginPollTimer();
        gRemoteLoginPollTimer = [NSTimer scheduledTimerWithTimeInterval:5.0
                                                                repeats:YES
                                                                  block:^(NSTimer *timer) {
            (void)timer;
            ss_rust_poll_remote_login_sessions();
        }];
        [NSApp run];
        ssCancelRemoteLoginPollTimer();
        gAppLoopRunning = NO;
    }
}

void ss_macos_app_teardown(void) {
    @autoreleasepool {
        gAppLoopRunning = NO;
        ssCancelRemoteLoginPollTimer();
        ssTeardownAllWindowsAndObservers();
        [NSFileManager.defaultManager removeItemAtPath:ssPromisedDropsRootDir() error:nil];
    }
}

void ss_macos_schedule_state_flush(uint32_t delay_ms) {
    @autoreleasepool {
        ssCancelStateFlushTimer();
        NSTimeInterval secs = MAX(0.05, (NSTimeInterval)delay_ms / 1000.0);
        gStateFlushTimer = [NSTimer scheduledTimerWithTimeInterval:secs
                                                           repeats:NO
                                                             block:^(NSTimer *timer) {
            (void)timer;
            gStateFlushTimer = nil;
            ss_rust_on_flush_dirty_state();
        }];
    }
}

void ss_macos_dispatch_vault_unlock_ready(uint64_t job_id) {
    dispatch_async(dispatch_get_main_queue(), ^{
        ss_rust_on_vault_unlock_job_ready(job_id);
    });
}

void ss_macos_dispatch_vault_crud_ready(uint64_t job_id) {
    dispatch_async(dispatch_get_main_queue(), ^{
        ss_rust_on_vault_crud_job_ready(job_id);
    });
}

bool ss_macos_windows_cascaded(uint64_t first, uint64_t second) {
    NSWindow *a = gWindows[@(first)].window;
    NSWindow *b = gWindows[@(second)].window;
    return a && b && !NSEqualPoints(a.frame.origin, b.frame.origin);
}

void ss_macos_window_switch_workspace(uint64_t win_id, const char *workspace_uuid) {
    @autoreleasepool {
        SSBrowserWindowController *ctrl = gWindows[@(win_id)];
        if (!ctrl || !workspace_uuid) return;
        // Rust already discarded this window's old popup opener counts.
        BOOL previous = ctrl.suppressCloseCallback;
        ctrl.suppressCloseCallback = YES;
        [ctrl destroyAllWebViews];
        ctrl.suppressCloseCallback = previous;
        ctrl.workspaceUuid = [NSString stringWithUTF8String:workspace_uuid];
        ctrl.activeTabId = nil;
    }
}

uint32_t ss_macos_open_window_count(void) {
    @autoreleasepool {
        return (uint32_t)gWindows.count;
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

void ss_macos_window_create(
    uint64_t win_id,
    const char *workspace_uuid,
    double x,
    double y,
    double w,
    double h,
    const char *display_uuid_or_null,
    uint64_t space_id,
    const char *space_uuid_or_null,
    bool make_key
) {
    @autoreleasepool {
        NSString *wsUuid = [NSString stringWithUTF8String:workspace_uuid ?: ""];
        NSString *displayUuid = (display_uuid_or_null && *display_uuid_or_null)
            ? [NSString stringWithUTF8String:display_uuid_or_null]
            : nil;
        NSString *spaceUuid = (space_uuid_or_null && *space_uuid_or_null)
            ? [NSString stringWithUTF8String:space_uuid_or_null]
            : nil;
        NSRect rect = NSMakeRect(x, y, w, h);
        SSBrowserWindowController *ctrl = [[SSBrowserWindowController alloc]
            initWithWindowId:win_id
               workspaceUuid:wsUuid
                        rect:rect
                 displayUuid:displayUuid
                     spaceId:space_id
                   spaceUuid:spaceUuid
                     makeKey:make_key ? YES : NO];
        gWindows[@(win_id)] = ctrl;
    }
}

char *ss_macos_connected_screens_json_copy(void) {
    @autoreleasepool {
        NSMutableArray *list = [NSMutableArray array];
        for (NSScreen *screen in [NSScreen screens]) {
            NSMutableDictionary *entry = [NSMutableDictionary dictionary];
            NSString *uuid = ssDisplayUuidForScreen(screen);
            if (uuid.length > 0) {
                entry[@"display_uuid"] = uuid;
            }
            entry[@"frame"] = ssRectToJsonDict(screen.frame);
            entry[@"visible_frame"] = ssRectToJsonDict(screen.visibleFrame);
            [list addObject:entry];
        }
        return ssCopyJsonObject(list);
    }
}

char *ss_macos_managed_display_spaces_json_copy(void) {
    @autoreleasepool {
        NSArray<NSDictionary *> *displays = ssCopyManagedDisplaySpacesArray();
        NSMutableArray *out = [NSMutableArray array];
        for (NSDictionary *disp in displays) {
            if (![disp isKindOfClass:[NSDictionary class]]) continue;
            NSString *dispId = [disp[@"Display Identifier"] isKindOfClass:[NSString class]] ? disp[@"Display Identifier"] : @"";
            uint64_t currentId = ssSpaceIdFromDict(disp[@"Current Space"]);
            NSMutableArray *spaceList = [NSMutableArray array];
            NSArray *spaces = [disp[@"Spaces"] isKindOfClass:[NSArray class]] ? disp[@"Spaces"] : nil;
            for (NSDictionary *sp in spaces) {
                if (![sp isKindOfClass:[NSDictionary class]]) continue;
                uint64_t sid = ssSpaceIdFromDict(sp);
                int typeVal = [sp[@"type"] isKindOfClass:[NSNumber class]] ? [sp[@"type"] intValue] : -1;
                NSString *uuid = [sp[@"uuid"] isKindOfClass:[NSString class]] ? sp[@"uuid"] : @"";
                [spaceList addObject:@{
                    @"id64": @(sid),
                    @"type": @(typeVal),
                    @"uuid": uuid,
                }];
            }
            [out addObject:@{
                @"display_identifier": dispId,
                @"current_space_id": @(currentId),
                @"spaces": spaceList,
            }];
        }
        return ssCopyJsonObject(out);
    }
}

char *ss_macos_window_placement_json_copy(uint64_t win_id) {
    @autoreleasepool {
        SSBrowserWindowController *ctrl = gWindows[@(win_id)];
        if (!ctrl || !ctrl.window) return NULL;
        NSRect contentRect = [ctrl.window contentRectForFrameRect:ctrl.window.frame];
        NSScreen *screen = ctrl.window.screen ?: ssFindTargetScreen(nil, contentRect);
        NSString *displayUuid = ssDisplayUuidForScreen(screen);
        uint64_t spaceId = 0;
        NSString *spaceUuid = nil;
        ssQueryWindowSpace(ctrl.window, displayUuid, &spaceId, &spaceUuid);
        NSMutableDictionary *dict = [NSMutableDictionary dictionary];
        dict[@"content_rect"] = ssRectToJsonDict(contentRect);
        if (displayUuid.length > 0) dict[@"display_uuid"] = displayUuid;
        if (screen) dict[@"screen_rect"] = ssRectToJsonDict(screen.frame);
        if (spaceId > 0) dict[@"space_id"] = @(spaceId);
        if (spaceUuid.length > 0) dict[@"space_uuid"] = spaceUuid;
        return ssCopyJsonObject(dict);
    }
}

bool ss_macos_window_set_placement(
    uint64_t win_id,
    double x,
    double y,
    double w,
    double h,
    uint64_t space_id
) {
    @autoreleasepool {
        SSBrowserWindowController *ctrl = gWindows[@(win_id)];
        if (!ctrl || !ctrl.window) return false;
        NSRect contentRect = NSMakeRect(x, y, w, h);
        NSScreen *targetScreen = ssFindTargetScreen(nil, contentRect);
        NSRect targetFrame = ssFrameForTargetScreen(ctrl.window, contentRect, targetScreen);
        BOOL prevSuppress = ctrl.suppressGeometryCallbacks;
        ctrl.suppressGeometryCallbacks = YES;
        ssApplyExactWindowFrame(ctrl.window, targetFrame);
        if (space_id > 0) {
            ssMoveWindowToManagedSpace(ctrl.window, space_id);
            ssApplyExactWindowFrame(ctrl.window, targetFrame);
        }
        [ctrl.rootView layoutSubtreeIfNeeded];
        [ctrl.window displayIfNeeded];
        ctrl.suppressGeometryCallbacks = prevSuppress;
        [ctrl reportPlacementSyncUI:YES scheduleFlush:YES];
        return true;
    }
}

void ss_macos_window_focus(uint64_t win_id) {
    @autoreleasepool {
        SSBrowserWindowController *ctrl = gWindows[@(win_id)];
        if (ctrl) {
            ssPresentWindow(ctrl.window);
            if (!gBackgroundSmokeMode) [NSApp activateIgnoringOtherApps:YES];
        }
    }
}

void ss_macos_window_close(uint64_t win_id) {
    @autoreleasepool {
        SSBrowserWindowController *ctrl = gWindows[@(win_id)];
        if (ctrl) {
            ctrl.suppressCloseCallback = YES;
            if (!gAppLoopRunning) {
                [ctrl.window orderOut:nil];
            }
            [ctrl.window close];
            ctrl.window.delegate = nil;
            [gWindows removeObjectForKey:@(win_id)];
        }
    }
}

void ss_macos_window_perform_close(uint64_t win_id) {
    @autoreleasepool {
        SSBrowserWindowController *ctrl = gWindows[@(win_id)];
        if (ctrl && ctrl.window) {
            [ctrl.window performClose:nil];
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

char *ss_macos_window_focused_overlay_field_copy(uint64_t win_id) {
    @autoreleasepool {
        SSBrowserWindowController *ctrl = gWindows[@(win_id)];
        if (!ctrl) {
            return NULL;
        }
        return ssCopyUTF8StringOrNull([ctrl focusedOverlayFieldKey]);
    }
}

void ss_macos_window_fill_and_submit_vault_unlock(
    uint64_t win_id,
    const char *server_or_null,
    const char *email_or_null,
    const char *password_or_null,
    const char *two_factor_or_null
) {
    @autoreleasepool {
        SSBrowserWindowController *ctrl = gWindows[@(win_id)];
        if (!ctrl) {
            return;
        }
        if (server_or_null && ctrl.vaultServerInput) {
            ctrl.vaultServerInput.textField.stringValue = [NSString stringWithUTF8String:server_or_null] ?: @"";
        }
        if (email_or_null && ctrl.vaultEmailInput) {
            ctrl.vaultEmailInput.textField.stringValue = [NSString stringWithUTF8String:email_or_null] ?: @"";
        }
        if (password_or_null && ctrl.vaultPasswordInput) {
            ctrl.vaultPasswordInput.textField.stringValue = [NSString stringWithUTF8String:password_or_null] ?: @"";
        }
        if (two_factor_or_null && ctrl.vaultTwoFactorInput) {
            ctrl.vaultTwoFactorInput.textField.stringValue = [NSString stringWithUTF8String:two_factor_or_null] ?: @"";
        }
        SSInputBoxView *activeSubmitBox = ctrl.vaultTwoFactorInput ?: ctrl.vaultPasswordInput ?: ctrl.vaultEmailInput;
        if (activeSubmitBox && activeSubmitBox.onSubmit) {
            activeSubmitBox.onSubmit(activeSubmitBox.textField.stringValue ?: @"");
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
        SSBrowserWindowController *ctrl = gWindows[@(win_id)];
        if (!ctrl || !tab_uuid) return;
        if (workspace_uuid) ctrl.workspaceUuid = [NSString stringWithUTF8String:workspace_uuid];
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
            entry.isProvisionalNavigation = YES;
            [entry.webView loadHTMLString:@"" baseURL:nil];
            return;
        }
        NSURL *nsurl = [NSURL URLWithString:urlStr];
        if (nsurl) {
            entry.isProvisionalNavigation = YES;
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

// WebKit's network process may still hold the store after the last view closes.
static BOOL ssIsDataStoreInUseError(NSError *error) {
    return [error.domain isEqualToString:@"WKWebSiteDataStore"] && error.code == 1;
}

static void ssRemoveDataStoreAsyncWithRetries(NSUUID *uuid, NSUInteger remainingAttempts) {
    [WKWebsiteDataStore removeDataStoreForIdentifier:uuid completionHandler:^(NSError *error) {
        if (!error) return;
        if (remainingAttempts > 1 && ssIsDataStoreInUseError(error)) {
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 100 * NSEC_PER_MSEC),
                           dispatch_get_main_queue(), ^{
                ssRemoveDataStoreAsyncWithRetries(uuid, remainingAttempts - 1);
            });
            return;
        }
        NSLog(@"Workspace data removal failed for %@: %@", uuid, error);
    }];
}

static NSUUID *SSWorkspaceUUID(const char *workspace_uuid) {
    NSString *value = workspace_uuid ? [NSString stringWithUTF8String:workspace_uuid] : nil;
    return value ? [[NSUUID alloc] initWithUUIDString:value] : nil;
}

// Removing the identifier alone can leave cookies in the network process.
static void SSClearDataStore(NSUUID *uuid, void (^completion)(void)) {
    [WKWebsiteDataStore fetchAllDataStoreIdentifiers:^(NSArray<NSUUID *> *identifiers) {
        if (![identifiers containsObject:uuid]) {
            completion();
            return;
        }
        @autoreleasepool {
            __block WKWebsiteDataStore *store = [WKWebsiteDataStore dataStoreForIdentifier:uuid];
            [store removeDataOfTypes:[WKWebsiteDataStore allWebsiteDataTypes]
                       modifiedSince:[NSDate distantPast]
                   completionHandler:^{
                store = nil;
                completion();
            }];
        }
    }];
}

void ss_macos_remove_datastore_async(const char *workspace_uuid) {
    @autoreleasepool {
        NSUUID *uuid = SSWorkspaceUUID(workspace_uuid);
        if (!uuid) return;
        SSClearDataStore(uuid, ^{
            // Let WebKit unwind the clear callback before removing the identifier.
            dispatch_async(dispatch_get_main_queue(), ^{
                ssRemoveDataStoreAsyncWithRetries(uuid, 30);
            });
        });
    }
}

static NSDate *SSDataStoreDeadline(void) {
    return [NSDate dateWithTimeIntervalSinceNow:5.0];
}

static bool SSWaitForDataStore(NSDate *deadline, BOOL (^finished)(void)) {
    while (!finished() && [deadline timeIntervalSinceNow] > 0.0) {
        NSDate *slice = [NSDate dateWithTimeIntervalSinceNow:0.01];
        [[NSRunLoop mainRunLoop] runMode:NSDefaultRunLoopMode beforeDate:[slice earlierDate:deadline]];
    }
    return finished();
}

bool ss_macos_remove_datastore_sync(const char *workspace_uuid) {
    @autoreleasepool {
        NSUUID *uuid = SSWorkspaceUUID(workspace_uuid);
        if (!uuid) return false;
        __block BOOL cleared = NO;
        SSClearDataStore(uuid, ^{
            cleared = YES;
        });
        if (!SSWaitForDataStore(SSDataStoreDeadline(), ^BOOL{ return cleared; })) {
            NSLog(@"Workspace data clearing timed out for %@", uuid);
            return false;
        }
        NSDate *deadline = SSDataStoreDeadline();
        while ([deadline timeIntervalSinceNow] > 0.0) {
            __block BOOL finished = NO;
            __block NSError *error = nil;
            [WKWebsiteDataStore removeDataStoreForIdentifier:uuid completionHandler:^(NSError *result) {
                error = result;
                finished = YES;
            }];
            if (!SSWaitForDataStore(deadline, ^BOOL{ return finished; })) break;
            if (!error) return true;
            if (!ssIsDataStoreInUseError(error)) {
                NSLog(@"Workspace data removal failed for %@: %@", uuid, error);
                return false;
            }
            NSDate *retry = [NSDate dateWithTimeIntervalSinceNow:0.05];
            [[NSRunLoop mainRunLoop] runUntilDate:[retry earlierDate:deadline]];
        }
        NSLog(@"Workspace data removal timed out for %@", uuid);
        return false;
    }
}

// A timeout proves neither presence nor absence.
static bool SSDataStoreMatches(const char *workspace_uuid, BOOL expected) {
    @autoreleasepool {
        NSUUID *uuid = SSWorkspaceUUID(workspace_uuid);
        if (!uuid) return false;
        __block NSArray<NSUUID *> *identifiers = nil;
        [WKWebsiteDataStore fetchAllDataStoreIdentifiers:^(NSArray<NSUUID *> *values) {
            identifiers = values;
        }];
        return SSWaitForDataStore(SSDataStoreDeadline(), ^BOOL{ return identifiers != nil; })
            && [identifiers containsObject:uuid] == expected;
    }
}

bool ss_macos_datastore_identifier_exists(const char *workspace_uuid) {
    return SSDataStoreMatches(workspace_uuid, YES);
}

bool ss_macos_datastore_identifier_absent(const char *workspace_uuid) {
    return SSDataStoreMatches(workspace_uuid, NO);
}

int64_t ss_macos_datastore_cookie_count(const char *workspace_uuid) {
    @autoreleasepool {
        NSUUID *uuid = SSWorkspaceUUID(workspace_uuid);
        if (!uuid) return -1;
        __block int64_t count = -1;
        WKWebsiteDataStore *store = [WKWebsiteDataStore dataStoreForIdentifier:uuid];
        [store.httpCookieStore getAllCookies:^(NSArray<NSHTTPCookie *> *cookies) {
            if (cookies) count = (int64_t)cookies.count;
        }];
        return SSWaitForDataStore(SSDataStoreDeadline(), ^BOOL{ return count >= 0; }) ? count : -1;
    }
}

bool ss_macos_window_shows_tab(uint64_t win_id, const char *tab_uuid) {
    @autoreleasepool {
        SSBrowserWindowController *ctrl = gWindows[@(win_id)];
        if (!tab_uuid || ![ctrl.activeTabId isEqualToString:[NSString stringWithUTF8String:tab_uuid]]) {
            return false;
        }
        WKWebView *view = ctrl.liveWebViews[ctrl.activeTabId].webView;
        return view && !view.hidden && !ctrl.webViewContainer.hidden;
    }
}

bool ss_macos_window_has_workspace(uint64_t win_id, const char *workspace_uuid) {
    @autoreleasepool {
        return workspace_uuid && [gWindows[@(win_id)].workspaceUuid
            isEqualToString:[NSString stringWithUTF8String:workspace_uuid]];
    }
}

static SSPopupWindowController *ssFindPopupController(uint64_t win_id, uint64_t popup_id) {
    SSBrowserWindowController *ctrl = gWindows[@(win_id)];
    if (!ctrl || popup_id == 0) return nil;
    for (SSPopupWindowController *popup in ctrl.popupControllers) {
        if (popup.popupId == popup_id) return popup;
    }
    return nil;
}

char *ss_macos_webview_live_url_copy(uint64_t win_id, const char *tab_uuid) {
    @autoreleasepool {
        SSBrowserWindowController *ctrl = gWindows[@(win_id)];
        if (!ctrl || !tab_uuid) return NULL;
        SSTabWebViewEntry *entry = ctrl.liveWebViews[[NSString stringWithUTF8String:tab_uuid]];
        if (!entry || !entry.webView || entry.isProvisionalNavigation) {
            return NULL;
        }
        if (entry.committedURL.length == 0) {
            return NULL;
        }
        NSURL *liveURL = entry.webView.URL;
        NSURL *committedURL = [NSURL URLWithString:entry.committedURL];
        if (!liveURL || !committedURL || !ssUrlsShareHttpOrigin(liveURL, committedURL)) {
            return NULL;
        }
        return ssCopyUTF8StringOrNull(liveURL.absoluteString);
    }
}

char *ss_macos_popup_live_url_copy(uint64_t win_id, uint64_t popup_id) {
    @autoreleasepool {
        SSPopupWindowController *popup = ssFindPopupController(win_id, popup_id);
        if (!popup || !popup.webView || popup.isProvisionalNavigation ||
            !popup.hasCommittedDocument || popup.committedURL.length == 0) {
            return NULL;
        }
        NSURL *liveURL = popup.webView.URL;
        NSURL *committedURL = [NSURL URLWithString:popup.committedURL];
        if (!liveURL || !committedURL || !ssUrlsShareHttpOrigin(liveURL, committedURL)) {
            return NULL;
        }
        return ssCopyUTF8StringOrNull(liveURL.absoluteString);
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
        return ssCopyUTF8StringOrNull(val);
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

static void ssPerformWebViewAutofillAsync(
    WKWebView *webView,
    const char *js_body,
    const char *expected_origin,
    const char *username_or_null,
    const char *password_or_null,
    const char *totp_or_null,
    void (^onReport)(const char *report_json)
) {
    if (!webView || !js_body || !expected_origin) return;
    NSString *bodyStr = [NSString stringWithUTF8String:js_body];
    NSMutableDictionary<NSString *, id> *args = [NSMutableDictionary dictionary];
    args[@"expectedOrigin"] = [NSString stringWithUTF8String:expected_origin];
    args[@"username"] = username_or_null ? [NSString stringWithUTF8String:username_or_null] : @"";
    args[@"password"] = password_or_null ? [NSString stringWithUTF8String:password_or_null] : @"";
    args[@"totp"] = totp_or_null ? [NSString stringWithUTF8String:totp_or_null] : @"";

    // Execute autofill inside isolated `defaultClientWorld` so page-side Prototype pollution
    // (`String.prototype.toLowerCase`, `HTMLInputElement.prototype`, `JSON.stringify`, etc.)
    // cannot tamper with origin re-verification or DOM input injection.
    [webView callAsyncJavaScript:bodyStr
                       arguments:args
                         inFrame:nil
                  inContentWorld:WKContentWorld.defaultClientWorld
               completionHandler:^(id result, NSError *error) {
        if (!onReport) return;
        if (error || ![result isKindOfClass:[NSString class]]) {
            const char *fallback =
                "{\"applied\":false,\"fields\":{\"username\":false,\"password\":false,\"totp\":false},\"rejection_reason\":\"js_eval_error\"}";
            onReport(fallback);
            return;
        }
        NSString *jsonRes = (NSString *)result;
        onReport(jsonRes.UTF8String);
    }];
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
        ssPerformWebViewAutofillAsync(
            entry.webView,
            js_body,
            expected_origin,
            username_or_null,
            password_or_null,
            totp_or_null,
            ^(const char *report_json) {
                ss_rust_on_autofill_finished(win_id, report_json, copied_totp, totp_remaining_secs);
            }
        );
    }
}

void ss_macos_popup_autofill_async(
    uint64_t win_id,
    uint64_t popup_id,
    const char *js_body,
    const char *expected_origin,
    const char *username_or_null,
    const char *password_or_null,
    const char *totp_or_null,
    uint32_t totp_remaining_secs,
    bool copied_totp
) {
    @autoreleasepool {
        SSPopupWindowController *popup = ssFindPopupController(win_id, popup_id);
        if (!popup || !popup.webView || !js_body || !expected_origin) return;
        ssPerformWebViewAutofillAsync(
            popup.webView,
            js_body,
            expected_origin,
            username_or_null,
            password_or_null,
            totp_or_null,
            ^(const char *report_json) {
                ss_rust_on_popup_autofill_finished(
                    win_id,
                    popup_id,
                    report_json,
                    copied_totp,
                    totp_remaining_secs
                );
            }
        );
    }
}

void ss_macos_webview_fill_generated_password_async(
    uint64_t win_id,
    const char *tab_uuid,
    const char *js_body,
    const char *expected_origin,
    const char *password_utf8,
    bool use_context_target,
    bool copied_to_clipboard
) {
    @autoreleasepool {
        SSBrowserWindowController *ctrl = gWindows[@(win_id)];
        if (!ctrl || !tab_uuid || !js_body || !expected_origin || !password_utf8) return;
        SSTabWebViewEntry *entry = ctrl.liveWebViews[[NSString stringWithUTF8String:tab_uuid]];
        if (!entry.webView) return;

        NSString *bodyStr = [NSString stringWithUTF8String:js_body];
        NSDictionary<NSString *, id> *args = @{
            @"expectedOrigin": [NSString stringWithUTF8String:expected_origin],
            @"password": [NSString stringWithUTF8String:password_utf8],
            @"useContextTarget": @(use_context_target ? YES : NO),
        };
        [entry.webView callAsyncJavaScript:bodyStr
                                 arguments:args
                                   inFrame:nil
                            inContentWorld:WKContentWorld.defaultClientWorld
                         completionHandler:^(id result, NSError *error) {
            if (error || ![result isKindOfClass:[NSString class]]) {
                const char *fallback =
                    "{\"applied\":false,\"filled_count\":0,\"rejection_reason\":\"js_eval_error\"}";
                ss_rust_on_generated_password_fill_finished(win_id, fallback, copied_to_clipboard);
                return;
            }
            NSString *jsonRes = (NSString *)result;
            ss_rust_on_generated_password_fill_finished(win_id, jsonRes.UTF8String, copied_to_clipboard);
        }];
    }
}

void ss_macos_webview_read_page_login_context_async(
    uint64_t win_id,
    const char *tab_uuid,
    const char *js_body,
    bool from_generator
) {
    @autoreleasepool {
        SSBrowserWindowController *ctrl = gWindows[@(win_id)];
        if (!ctrl || !tab_uuid || !js_body) {
            ss_rust_on_page_login_context_ready(win_id, NULL, from_generator);
            return;
        }
        SSTabWebViewEntry *entry = ctrl.liveWebViews[[NSString stringWithUTF8String:tab_uuid]];
        if (!entry.webView || entry.isProvisionalNavigation) {
            ss_rust_on_page_login_context_ready(win_id, NULL, from_generator);
            return;
        }
        NSString *bodyStr = [NSString stringWithUTF8String:js_body];
        [entry.webView callAsyncJavaScript:bodyStr
                                 arguments:@{}
                                   inFrame:nil
                            inContentWorld:WKContentWorld.defaultClientWorld
                         completionHandler:^(id result, NSError *error) {
            if (error || ![result isKindOfClass:[NSString class]]) {
                ss_rust_on_page_login_context_ready(win_id, NULL, from_generator);
                return;
            }
            NSString *jsonRes = (NSString *)result;
            ss_rust_on_page_login_context_ready(win_id, jsonRes.UTF8String, from_generator);
        }];
    }
}

void ss_macos_dispatch_mcp_tick(void) {
    dispatch_async(dispatch_get_main_queue(), ^{
        ss_rust_process_mcp_queue();
    });
}

void ss_macos_schedule_mcp_nav_poll(uint64_t req_id, uint32_t delay_ms) {
    dispatch_after(
        dispatch_time(DISPATCH_TIME_NOW, (int64_t)delay_ms * NSEC_PER_MSEC),
        dispatch_get_main_queue(),
        ^{
            ss_rust_mcp_nav_poll_tick(req_id);
        }
    );
}

void ss_macos_webview_eval_js_async_for_mcp(
    uint64_t req_id,
    uint64_t win_id,
    const char *tab_uuid,
    const char *script_body
) {
    @autoreleasepool {
        SSBrowserWindowController *ctrl = gWindows[@(win_id)];
        if (!ctrl || !tab_uuid || !script_body) {
            ss_rust_complete_mcp_js(req_id, false, "invalid window or tab for JS evaluation");
            return;
        }
        SSTabWebViewEntry *entry = ctrl.liveWebViews[[NSString stringWithUTF8String:tab_uuid]];
        if (!entry.webView) {
            ss_rust_complete_mcp_js(req_id, false, "active tab has no live WKWebView");
            return;
        }
        NSString *js = [NSString stringWithUTF8String:script_body];
        [entry.webView evaluateJavaScript:js completionHandler:^(id result, NSError *error) {
            if (error) {
                ss_rust_complete_mcp_js(req_id, false, error.localizedDescription.UTF8String ?: "JS evaluation failed");
                return;
            }
            NSString *out = nil;
            if ([result isKindOfClass:[NSString class]]) {
                out = (NSString *)result;
            } else if (result == nil || result == [NSNull null]) {
                out = @"null";
            } else if ([NSJSONSerialization isValidJSONObject:result]) {
                NSData *data = [NSJSONSerialization dataWithJSONObject:result options:0 error:nil];
                out = data ? [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding] : [result description];
            } else {
                out = [result description];
            }
            ss_rust_complete_mcp_js(req_id, true, out.UTF8String ?: "");
        }];
    }
}

void ss_macos_webview_snapshot_png_async_for_mcp(
    uint64_t req_id,
    uint64_t win_id,
    const char *tab_uuid
) {
    @autoreleasepool {
        SSBrowserWindowController *ctrl = gWindows[@(win_id)];
        if (!ctrl || !tab_uuid) {
            ss_rust_complete_mcp_png(req_id, NULL, 0, "invalid window or tab for snapshot");
            return;
        }
        SSTabWebViewEntry *entry = ctrl.liveWebViews[[NSString stringWithUTF8String:tab_uuid]];
        if (!entry.webView) {
            ss_rust_complete_mcp_png(req_id, NULL, 0, "active tab has no live WKWebView");
            return;
        }
        [entry.webView layoutSubtreeIfNeeded];
        [entry.webView takeSnapshotWithConfiguration:nil completionHandler:^(NSImage *image, NSError *error) {
            if (error || !image) {
                ss_rust_complete_mcp_png(req_id, NULL, 0, error.localizedDescription.UTF8String ?: "WKWebView snapshot failed");
                return;
            }
            CGImageRef cgImg = [image CGImageForProposedRect:NULL context:nil hints:nil];
            NSData *png = nil;
            if (cgImg) {
                NSBitmapImageRep *rep = [[NSBitmapImageRep alloc] initWithCGImage:cgImg];
                png = [rep representationUsingType:NSBitmapImageFileTypePNG properties:@{}];
            } else {
                NSData *tiff = [image TIFFRepresentation];
                NSBitmapImageRep *rep = tiff ? [NSBitmapImageRep imageRepWithData:tiff] : nil;
                png = rep ? [rep representationUsingType:NSBitmapImageFileTypePNG properties:@{}] : nil;
            }
            if (!png.length) {
                ss_rust_complete_mcp_png(req_id, NULL, 0, "failed to encode WKWebView snapshot as PNG");
                return;
            }
            ss_rust_complete_mcp_png(req_id, (const uint8_t *)png.bytes, png.length, NULL);
        }];
    }
}

void ss_macos_webview_snapshot_jpeg_async_for_mcp(
    uint64_t req_id,
    uint64_t win_id,
    const char *tab_uuid
) {
    @autoreleasepool {
        SSBrowserWindowController *ctrl = gWindows[@(win_id)];
        if (!ctrl || !tab_uuid) {
            ss_rust_complete_mcp_jpeg(req_id, NULL, 0, "invalid window or tab for JPEG snapshot");
            return;
        }
        SSTabWebViewEntry *entry = ctrl.liveWebViews[[NSString stringWithUTF8String:tab_uuid]];
        if (!entry.webView) {
            ss_rust_complete_mcp_jpeg(req_id, NULL, 0, "active tab has no live WKWebView");
            return;
        }
        [entry.webView layoutSubtreeIfNeeded];
        [entry.webView takeSnapshotWithConfiguration:nil completionHandler:^(NSImage *image, NSError *error) {
            if (error || !image) {
                ss_rust_complete_mcp_jpeg(req_id, NULL, 0, error.localizedDescription.UTF8String ?: "WKWebView snapshot failed");
                return;
            }
            CGImageRef cgImg = [image CGImageForProposedRect:NULL context:nil hints:nil];
            NSBitmapImageRep *rep = nil;
            if (cgImg) {
                rep = [[NSBitmapImageRep alloc] initWithCGImage:cgImg];
            } else {
                NSData *tiff = [image TIFFRepresentation];
                rep = tiff ? [NSBitmapImageRep imageRepWithData:tiff] : nil;
            }
            NSData *encoded = rep
                ? [rep representationUsingType:NSBitmapImageFileTypeJPEG
                                    properties:@{NSImageCompressionFactor: @0.82}]
                : nil;
            if (!encoded.length && rep) {
                encoded = [rep representationUsingType:NSBitmapImageFileTypePNG properties:@{}];
            }
            if (!encoded.length) {
                ss_rust_complete_mcp_jpeg(req_id, NULL, 0, "failed to encode WKWebView snapshot as JPEG");
                return;
            }
            ss_rust_complete_mcp_jpeg(req_id, (const uint8_t *)encoded.bytes, encoded.length, NULL);
        }];
    }
}

bool ss_macos_remote_login_dom_overlay_visible(uint64_t win_id) {
    @autoreleasepool {
        SSBrowserWindowController *ctrl = gWindows[@(win_id)];
        if (!ctrl || !ctrl.remoteLoginPane || ctrl.remoteLoginPane.hidden) {
            return false;
        }
        return [ctrl.remoteLoginPane.screenView hasVisibleDomOverlay];
    }
}

void ss_macos_webview_autofill_async_for_mcp(const SSMacosMcpAutofillRequest *req) {
    @autoreleasepool {
        if (!req) return;
        uint64_t req_id = req->req_id;
        SSBrowserWindowController *ctrl = gWindows[@(req->win_id)];
        if (!ctrl || !req->tab_uuid || !req->js_body || !req->expected_origin) {
            const char *fallback =
                "{\"applied\":false,\"fields\":{\"username\":false,\"password\":false,\"totp\":false},\"rejection_reason\":\"invalid_request\"}";
            ss_rust_complete_mcp_autofill(req_id, fallback);
            return;
        }
        SSTabWebViewEntry *entry = ctrl.liveWebViews[[NSString stringWithUTF8String:req->tab_uuid]];
        if (!entry.webView) {
            const char *fallback =
                "{\"applied\":false,\"fields\":{\"username\":false,\"password\":false,\"totp\":false},\"rejection_reason\":\"missing_webview\"}";
            ss_rust_complete_mcp_autofill(req_id, fallback);
            return;
        }
        ssPerformWebViewAutofillAsync(
            entry.webView,
            req->js_body,
            req->expected_origin,
            req->username_or_null,
            req->password_or_null,
            req->totp_or_null,
            ^(const char *report_json) {
                ss_rust_complete_mcp_autofill(req_id, report_json);
            }
        );
    }
}

static NSUInteger ssCountPrimaryButtonsInTree(NSView *root) {
    if (!root || root.hidden) return 0;
    NSUInteger count = 0;
    if ([root isKindOfClass:[SSButton class]] && ((SSButton *)root).tier == SSButtonTierPrimary) {
        count += 1;
    }
    for (NSView *sub in root.subviews) {
        count += ssCountPrimaryButtonsInTree(sub);
    }
    return count;
}

static BOOL ssCheckClosedKeyLoopForViews(NSArray<NSView *> *views) {
    NSMutableArray<NSView *> *ring = [NSMutableArray array];
    for (NSView *v in views) {
        if (ssIsKeyView(v)) [ring addObject:v];
    }
    if (ring.count < 2) return ring.count > 0;
    for (NSUInteger i = 0; i < ring.count; i++) {
        NSView *cur = ring[i];
        NSView *expectedNext = ring[(i + 1) % ring.count];
        if (cur.nextKeyView != expectedNext) return NO;
    }
    return YES;
}

bool ss_macos_vault_manage_probe(
    uint64_t win_id,
    uint32_t action,
    const char *arg1_or_null,
    const char *arg2_or_null
) {
    @autoreleasepool {
        SSBrowserWindowController *ctrl = gWindows[@(win_id)];
        if (!ctrl) return false;
        NSString *arg1 = arg1_or_null ? [NSString stringWithUTF8String:arg1_or_null] : @"";
        NSString *arg2 = arg2_or_null ? [NSString stringWithUTF8String:arg2_or_null] : @"";
        switch (action) {
            case 1: {
                // Verify overlay fits within root bounds, <= 1 Primary button, and closed Tab key loop.
                NSView *card = ctrl.overlayBackdrop.cardView;
                if (ctrl.overlayBackdrop.hidden || !card) return false;
                if (!NSContainsRect(ctrl.rootView.bounds, card.frame)) return false;
                if (ssCountPrimaryButtonsInTree(card) > 1) return false;
                return ssCheckClosedKeyLoopForViews(ctrl.vaultManageKeyLoopViews);
            }
            case 2: {
                // Trigger generator primary button (fill page / copy).
                if (!ctrl.vaultGenPrimaryButton || !ctrl.vaultGenPrimaryButton.enabled) return false;
                if (ctrl.vaultGenPrimaryButton.onClick) ctrl.vaultGenPrimaryButton.onClick();
                return true;
            }
            case 3: {
                // Fill editor name & username, click inline Generate password button.
                if (!ctrl.vaultEditorNameInput || !ctrl.vaultEditorUserInput || !ctrl.vaultEditorGenButton) return false;
                if (arg1.length > 0) ctrl.vaultEditorNameInput.textField.stringValue = arg1;
                if (arg2.length > 0) ctrl.vaultEditorUserInput.textField.stringValue = arg2;
                if (ctrl.vaultEditorGenButton.onClick) ctrl.vaultEditorGenButton.onClick();
                return true;
            }
            case 4: {
                // Click editor Save button.
                if (!ctrl.vaultEditorSaveButton || !ctrl.vaultEditorSaveButton.enabled) return false;
                if (ctrl.vaultEditorSaveButton.onClick) ctrl.vaultEditorSaveButton.onClick();
                return true;
            }
            case 5: {
                // Update editor name and password, then save.
                if (!ctrl.vaultEditorNameInput || !ctrl.vaultEditorPasswordInput || !ctrl.vaultEditorSaveButton) return false;
                if (arg1.length > 0) ctrl.vaultEditorNameInput.textField.stringValue = arg1;
                if (arg2.length > 0) ctrl.vaultEditorPasswordInput.textField.stringValue = arg2;
                if (ctrl.vaultEditorSaveButton.onClick) ctrl.vaultEditorSaveButton.onClick();
                return true;
            }
            case 6: {
                // Click editor Delete (trash) button.
                if (!ctrl.vaultEditorDeleteButton || !ctrl.vaultEditorDeleteButton.enabled) return false;
                if (ctrl.vaultEditorDeleteButton.onClick) ctrl.vaultEditorDeleteButton.onClick();
                return true;
            }
            default:
                return false;
        }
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

// A NULL tab UUID selects the sized popup in the smoke harness.
static SSWebView *ssSmokeWebView(SSBrowserWindowController *ctrl, const char *tab_uuid) {
    return tab_uuid ? ctrl.liveWebViews[[NSString stringWithUTF8String:tab_uuid]].webView
                    : ctrl.popupControllers.firstObject.webView;
}

int32_t ss_macos_webview_upgrades_known_hosts(uint64_t win_id, const char *tab_uuid) {
    @autoreleasepool {
        SSBrowserWindowController *ctrl = gWindows[@(win_id)];
        WKWebView *view = ssSmokeWebView(ctrl, tab_uuid);
        if (!view) return -1;
        return view.configuration.upgradeKnownHostsToHTTPS ? 1 : 0;
    }
}

size_t ss_macos_popup_count(uint64_t win_id) {
    return gWindows[@(win_id)].popupControllers.count;
}

uint64_t ss_macos_popup_origin_change_count(uint64_t win_id) {
    return gWindows[@(win_id)].popupControllers.firstObject.originChangeCount;
}

bool ss_macos_popup_is_provisional(uint64_t win_id) {
    return gWindows[@(win_id)].popupControllers.firstObject.isProvisionalNavigation;
}

void ss_macos_stop_popup_loading(uint64_t win_id) {
    [gWindows[@(win_id)].popupControllers.firstObject.webView stopLoading];
}

bool ss_macos_popup_shows_origin(uint64_t win_id, const char *origin) {
    SSPopupWindowController *popup = gWindows[@(win_id)].popupControllers.firstObject;
    if (!popup || !origin) return false;
    return [popup.originLabel.stringValue isEqualToString:[NSString stringWithUTF8String:origin]];
}

uint64_t ss_macos_first_popup_id(uint64_t win_id) {
    SSPopupWindowController *popup = gWindows[@(win_id)].popupControllers.firstObject;
    return popup ? popup.popupId : 0;
}

void ss_macos_popup_show_notice(
    uint64_t win_id,
    uint64_t popup_id,
    const char *tone,
    const char *message
) {
    @autoreleasepool {
        SSPopupWindowController *popup = ssFindPopupController(win_id, popup_id);
        if (!popup || !message) return;
        NSString *toneStr = tone ? [NSString stringWithUTF8String:tone] : @"info";
        NSString *msgStr = [NSString stringWithUTF8String:message];
        [popup showPopupNoticeTone:toneStr message:msgStr];
    }
}

void ss_macos_popup_toggle_candidate_popover(
    uint64_t win_id,
    uint64_t popup_id,
    const char *view_model_json
) {
    @autoreleasepool {
        SSPopupWindowController *popup = ssFindPopupController(win_id, popup_id);
        if (!popup || !view_model_json) return;
        [popup toggleCandidatePopoverWithJson:[NSString stringWithUTF8String:view_model_json]];
    }
}

void ss_macos_popup_dismiss_candidate_popover(uint64_t win_id, uint64_t popup_id) {
    @autoreleasepool {
        SSPopupWindowController *popup = ssFindPopupController(win_id, popup_id);
        if (popup) [popup dismissCandidatePopover];
    }
}

void ss_macos_sync_popups_vault_ui(uint64_t win_id) {
    @autoreleasepool {
        SSBrowserWindowController *ctrl = gWindows[@(win_id)];
        if (!ctrl) return;
        for (SSPopupWindowController *popup in [ctrl.popupControllers copy]) {
            [popup syncVaultUi];
        }
    }
}

char *ss_macos_popup_vault_badge_copy(uint64_t win_id, uint64_t popup_id) {
    @autoreleasepool {
        SSPopupWindowController *popup = ssFindPopupController(win_id, popup_id);
        if (!popup || !popup.vaultButton) return NULL;
        return ssCopyUTF8StringOrNull(popup.vaultButton.badge);
    }
}

int32_t ss_macos_popup_popover_candidate_count(uint64_t win_id, uint64_t popup_id) {
    @autoreleasepool {
        SSPopupWindowController *popup = ssFindPopupController(win_id, popup_id);
        if (!popup || !popup.popoverBackdrop || popup.popoverBackdrop.hidden || !popup.popoverCard) {
            return -1;
        }
        NSView *content = popup.window.contentView;
        if (!content) return -1;
        NSRect cardInContent = [popup.popoverBackdrop convertRect:popup.popoverCard.frame
                                                           toView:content];
        if (!NSContainsRect(content.bounds, cardInContent)) return -1;
        if (ssCountPrimaryButtonsInTree(popup.popoverCard) > 1) return -1;
        return (int32_t)popup.popoverRows.count;
    }
}

bool ss_macos_popup_press_vault_button(uint64_t win_id, uint64_t popup_id) {
    @autoreleasepool {
        SSPopupWindowController *popup = ssFindPopupController(win_id, popup_id);
        if (!popup || !popup.vaultButton || !popup.vaultButton.onClick) return false;
        popup.vaultButton.onClick();
        return true;
    }
}

bool ss_macos_popup_click_candidate_index(uint64_t win_id, uint64_t popup_id, size_t index) {
    @autoreleasepool {
        SSPopupWindowController *popup = ssFindPopupController(win_id, popup_id);
        if (!popup || !popup.popoverBackdrop || popup.popoverBackdrop.hidden) return false;
        if (index >= popup.popoverRows.count) return false;
        SSPopupCandidateRowView *row = popup.popoverRows[index];
        if (!row.onSelect) return false;
        row.onSelect();
        return true;
    }
}

const char *ss_macos_pending_opener(uint64_t win_id) {
    return gWindows[@(win_id)].pendingOpener.UTF8String;
}

void ss_macos_attach_pending_tab(uint64_t win_id, const char *tab_id) {
    SSBrowserWindowController *owner = gWindows[@(win_id)];
    if (!owner || !owner.pendingTab || !tab_id) return;
    SSTabWebViewEntry *entry = [[SSTabWebViewEntry alloc] init];
    entry.ownerWindow = owner;
    entry.tabId = [NSString stringWithUTF8String:tab_id];
    entry.isProvisionalNavigation = YES;
    entry.isAdoptedChildTab = YES;
    entry.ownsUserContentController = NO;
    [owner attachView:owner.pendingTab entry:entry];
}

char *ss_macos_webview_eval_js_sync(uint64_t win_id, const char *tab_uuid, const char *js_expr) {
    @autoreleasepool {
        SSBrowserWindowController *ctrl = gWindows[@(win_id)];
        SSWebView *view = ssSmokeWebView(ctrl, tab_uuid);
        if (!view || !js_expr) return NULL;

        __block BOOL done = NO;
        __block NSString *strOut = nil;
        [view evaluateJavaScript:[NSString stringWithUTF8String:js_expr]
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
        return ssCopyUTF8StringOrNull(strOut);
    }
}

// Captures a full-window composite PNG combining AppKit outer chrome, live WKWebView GPU content,
// and any active scrim / sheet / candidate popover in proper z-order.
static bool ssCaptureContentPNG(uint64_t win_id, bool capturePopup, const char *output_png_path) {
    @autoreleasepool {
        SSBrowserWindowController *ctrl = gWindows[@(win_id)];
        if (!ctrl || !output_png_path) {
            return false;
        }
        SSPopupWindowController *popup = capturePopup ? ctrl.popupControllers.firstObject : nil;
        if (capturePopup && !popup) return false;
        NSWindow *window = popup ? popup.window : ctrl.window;
        NSView *root = popup ? window.contentView : ctrl.rootView;
        [window displayIfNeeded];
        if (!gAppLoopRunning) {
            ss_macos_pump_runloop_ms(60);
            if (gWindows[@(win_id)] != ctrl || (popup && !popup.webView)) {
                return false;
            }
        }

        WKWebView *activeWV = popup ? popup.webView : (ctrl.activeTabId ? ctrl.liveWebViews[ctrl.activeTabId].webView : nil);
        NSImage *wvImage = nil;
        if ((popup || !ctrl.webViewContainer.hidden) && activeWV && !activeWV.isHidden && !NSIsEmptyRect(activeWV.bounds)) {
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
            if (gWindows[@(win_id)] != ctrl || (popup && !popup.webView)) {
                return false;
            }
            WKWebView *currentWV = popup ? popup.webView : (ctrl.activeTabId ? ctrl.liveWebViews[ctrl.activeTabId].webView : nil);
            if (currentWV != activeWV) {
                activeWV = nil;
                wvImage = nil;
            } else {
                wvImage = captured;
            }
        }

        if (popup && !wvImage) return false;
        NSImageView *standIn = nil;
        if (wvImage && activeWV) {
            standIn = [[NSImageView alloc] initWithFrame:activeWV.frame];
            standIn.imageScaling = NSImageScaleAxesIndependently;
            standIn.image = wvImage;
            activeWV.hidden = YES;
            [activeWV.superview addSubview:standIn positioned:NSWindowAbove relativeTo:activeWV];
        }

        [root layoutSubtreeIfNeeded];
        [window displayIfNeeded];

        NSRect bounds = root.bounds;
        NSBitmapImageRep *rep = [root bitmapImageRepForCachingDisplayInRect:bounds];
        BOOL ok = NO;
        if (rep) {
            [root cacheDisplayInRect:bounds toBitmapImageRep:rep];
            NSData *pngData = [rep representationUsingType:NSBitmapImageFileTypePNG properties:@{}];
            if (pngData) {
                NSString *outPath = [NSString stringWithUTF8String:output_png_path];
                ok = [pngData writeToFile:outPath atomically:YES];
            }
        }

        if (standIn) {
            [standIn removeFromSuperview];
            activeWV.hidden = NO;
        }
        return ok;
    }
}

bool ss_macos_capture_window_png(uint64_t win_id, const char *output_png_path) {
    return ssCaptureContentPNG(win_id, false, output_png_path);
}

bool ss_macos_capture_popup_png(uint64_t win_id, const char *output_png_path) {
    return ssCaptureContentPNG(win_id, true, output_png_path);
}

void ss_macos_schedule_smoke_window_capture(uint64_t win_id, const char *output_png_path) {
    @autoreleasepool {
        ssCancelSmokeCaptureTimer();
        if (!output_png_path || output_png_path[0] == '\0') {
            return;
        }
        NSString *targetPath = [NSString stringWithUTF8String:output_png_path];
        if (targetPath.length == 0) {
            return;
        }
        __block uint32_t ticks = 0;
        __block uint32_t settledTicks = 0;
        gSmokeCaptureTimer = [NSTimer scheduledTimerWithTimeInterval:0.05
                                                             repeats:YES
                                                               block:^(NSTimer *timer) {
            (void)timer;
            ticks += 1;
            if (!gWindows[@(win_id)]) {
                ssCancelSmokeCaptureTimer();
                return;
            }
            bool loading = ss_macos_window_active_webview_is_loading(win_id);
            if (!loading && ticks >= 4) {
                settledTicks += 1;
            } else {
                settledTicks = 0;
            }
            if (settledTicks >= 3 || ticks >= 80) {
                ssCancelSmokeCaptureTimer();
                ss_macos_capture_window_png(win_id, targetPath.UTF8String);
            }
        }];
    }
}

bool ss_macos_pid_is_alive(int32_t pid) {
    if (pid <= 0) {
        return false;
    }
    return (kill((pid_t)pid, 0) == 0) || (errno == EPERM);
}

bool ss_macos_find_running_app_by_executable(
    const char *canonical_exe_path,
    int32_t *out_pid,
    int64_t *out_activation_policy,
    bool *out_finished_launching,
    bool *out_terminated
) {
    @autoreleasepool {
        if (!canonical_exe_path || canonical_exe_path[0] == '\0') {
            return false;
        }
        NSString *expected = [[[NSURL fileURLWithFileSystemRepresentation:canonical_exe_path
                                                              isDirectory:NO
                                                            relativeToURL:nil]
                               URLByResolvingSymlinksInPath] path];
        if (expected.length == 0) {
            return false;
        }
        pid_t selfPid = [NSProcessInfo processInfo].processIdentifier;
        for (NSRunningApplication *app in [NSWorkspace.sharedWorkspace runningApplications]) {
            if (app.processIdentifier <= 0 ||
                app.processIdentifier == selfPid ||
                app.isTerminated ||
                !ss_macos_pid_is_alive((int32_t)app.processIdentifier)) {
                continue;
            }
            NSString *candidate = [[app.executableURL URLByResolvingSymlinksInPath] path];
            if (candidate && [candidate isEqualToString:expected]) {
                if (out_pid) *out_pid = (int32_t)app.processIdentifier;
                if (out_activation_policy) *out_activation_policy = (int64_t)app.activationPolicy;
                if (out_finished_launching) *out_finished_launching = app.isFinishedLaunching ? true : false;
                if (out_terminated) *out_terminated = app.isTerminated ? true : false;
                return true;
            }
        }
        return false;
    }
}

bool ss_macos_query_running_app_by_pid(
    int32_t pid,
    int64_t *out_activation_policy,
    bool *out_finished_launching,
    bool *out_terminated
) {
    @autoreleasepool {
        if (pid <= 0) {
            return false;
        }
        NSRunningApplication *app = [NSRunningApplication runningApplicationWithProcessIdentifier:(pid_t)pid];
        if (!app) {
            return false;
        }
        if (out_activation_policy) *out_activation_policy = (int64_t)app.activationPolicy;
        if (out_finished_launching) *out_finished_launching = app.isFinishedLaunching ? true : false;
        if (out_terminated) *out_terminated = app.isTerminated ? true : false;
        return true;
    }
}

bool ss_macos_query_onscreen_window_for_pid(
    int32_t pid,
    uint32_t *out_window_number,
    double *out_width,
    double *out_height
) {
    @autoreleasepool {
        if (pid <= 0) {
            return false;
        }
        CFArrayRef windowList = CGWindowListCopyWindowInfo(
            (gBackgroundSmokeMode ? kCGWindowListOptionAll : kCGWindowListOptionOnScreenOnly) | kCGWindowListExcludeDesktopElements,
            kCGNullWindowID
        );
        if (!windowList) {
            return false;
        }
        NSArray<NSDictionary *> *infos = CFBridgingRelease(windowList);
        double bestArea = 0.0;
        uint32_t bestNumber = 0;
        CGRect bestBounds = CGRectZero;
        for (NSDictionary *info in infos) {
            if ([info[(id)kCGWindowOwnerPID] intValue] != pid) {
                continue;
            }
            if ([info[(id)kCGWindowLayer] integerValue] != 0) {
                continue;
            }
            if (!gBackgroundSmokeMode && ![info[(id)kCGWindowIsOnscreen] boolValue]) {
                continue;
            }
            NSDictionary *boundsDict = info[(id)kCGWindowBounds];
            CGRect bounds = CGRectZero;
            if ([boundsDict isKindOfClass:[NSDictionary class]] &&
                CGRectMakeWithDictionaryRepresentation((__bridge CFDictionaryRef)boundsDict, &bounds)) {
                if (bounds.size.width < 400 || bounds.size.height < 300) continue;
                double area = bounds.size.width * bounds.size.height;
                if (area > bestArea) {
                    bestArea = area;
                    bestNumber = [info[(id)kCGWindowNumber] unsignedIntValue];
                    bestBounds = bounds;
                }
            }
        }
        if (bestArea <= 0.0) {
            return false;
        }
        if (out_window_number) *out_window_number = bestNumber;
        if (out_width) *out_width = (double)bestBounds.size.width;
        if (out_height) *out_height = (double)bestBounds.size.height;
        return true;
    }
}

bool ss_macos_request_terminate_running_app(int32_t pid) {
    @autoreleasepool {
        if (pid <= 0) {
            return false;
        }
        NSRunningApplication *app = [NSRunningApplication runningApplicationWithProcessIdentifier:(pid_t)pid];
        if (app && !app.isTerminated) {
            return [app terminate] ? true : false;
        }
        return kill((pid_t)pid, SIGTERM) == 0;
    }
}

bool ss_macos_terminate_and_wait_pid(int32_t pid, uint32_t timeout_ms) {
    @autoreleasepool {
        if (pid <= 0) {
            return false;
        }
        if (!ss_macos_pid_is_alive(pid)) {
            return true;
        }
        NSRunningApplication *app = [NSRunningApplication runningApplicationWithProcessIdentifier:(pid_t)pid];
        if (app && !app.isTerminated) {
            [app terminate];
        } else {
            kill((pid_t)pid, SIGTERM);
        }
        NSDate *deadline = [NSDate dateWithTimeIntervalSinceNow:(NSTimeInterval)timeout_ms / 1000.0];
        while ([deadline timeIntervalSinceNow] > 0.0 && ss_macos_pid_is_alive(pid)) {
            [[NSRunLoop currentRunLoop] runMode:NSDefaultRunLoopMode
                                     beforeDate:[NSDate dateWithTimeIntervalSinceNow:0.015]];
        }
        if (!ss_macos_pid_is_alive(pid)) {
            return true;
        }
        if (app && !app.isTerminated) {
            [app forceTerminate];
        }
        kill((pid_t)pid, SIGKILL);
        NSDate *hardDeadline = [NSDate dateWithTimeIntervalSinceNow:1.0];
        while ([hardDeadline timeIntervalSinceNow] > 0.0 && ss_macos_pid_is_alive(pid)) {
            [[NSRunLoop currentRunLoop] runMode:NSDefaultRunLoopMode
                                     beforeDate:[NSDate dateWithTimeIntervalSinceNow:0.015]];
        }
        return false;
    }
}

static char *ssCopyJsonFromObject(id obj) {
    if (!obj) {
        return NULL;
    }
    NSData *data = [NSJSONSerialization dataWithJSONObject:obj options:0 error:nil];
    if (!data) {
        return NULL;
    }
    NSString *str = [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding];
    return ssCopyUTF8StringOrNull(str);
}

static NSArray<NSString *> *ssCollectMenuTitles(NSMenu *menu) {
    if (!menu) {
        return @[];
    }
    NSMutableArray<NSString *> *out = [NSMutableArray array];
    for (NSMenuItem *item in menu.itemArray) {
        if (item.isSeparatorItem) {
            [out addObject:@"---"];
        } else {
            [out addObject:(item.title ?: @"")];
            if (item.submenu) {
                for (NSMenuItem *sub in item.submenu.itemArray) {
                    if (!sub.isSeparatorItem) {
                        [out addObject:[NSString stringWithFormat:@"%@ > %@", item.title ?: @"", sub.title ?: @""]];
                    }
                }
            }
        }
    }
    return out;
}

static bool ssInvokeMenuByTitleOrRep(NSMenu *menu, NSString *target) {
    if (!menu || target.length == 0) {
        return false;
    }
    NSInteger count = menu.numberOfItems;
    for (NSInteger idx = 0; idx < count; idx++) {
        NSMenuItem *item = [menu itemAtIndex:idx];
        if (item.isSeparatorItem) {
            continue;
        }
        if (item.action != NULL && [item.title isEqualToString:target]) {
            [menu performActionForItemAtIndex:idx];
            return true;
        }
        if (item.submenu) {
            NSInteger subCount = item.submenu.numberOfItems;
            for (NSInteger sIdx = 0; sIdx < subCount; sIdx++) {
                NSMenuItem *sub = [item.submenu itemAtIndex:sIdx];
                id value = sub.representedObject;
                if ([value isKindOfClass:[NSDictionary class]]) {
                    value = value[@"stack_id"];
                }
                NSString *rep = [value isKindOfClass:[NSString class]] ? value : nil;
                if (sub.action != NULL &&
                    ([sub.title isEqualToString:target] || [rep isEqualToString:target])) {
                    [item.submenu performActionForItemAtIndex:sIdx];
                    return true;
                }
            }
        }
    }
    return false;
}

char *ss_macos_open_downloads_for_smoke(uint64_t win_id, bool via_menu, uint64_t *count) {
    @autoreleasepool {
        if (!gBackgroundSmokeMode || !gDownloadsOverride.length || !count) return NULL;
        gSmokeLastOpenedDownloadsDir = nil;
        if (via_menu) {
            NSMenu *file = [NSApp.mainMenu itemWithTitle:@"ファイル"].submenu;
            if (!ssInvokeMenuByTitleOrRep(file, SSOpenDownloadsTitle)) return NULL;
        } else {
            SSButton *button = gWindows[@(win_id)].downloadsButton;
            if (!button.enabled || !button.onClick) return NULL;
            button.onClick();
        }
        *count = gSmokeDownloadsOpenCount;
        return ssCopyUTF8StringOrNull(gSmokeLastOpenedDownloadsDir);
    }
}

static BOOL ssCheckPageKeyViewLoop(SSBrowserWindowController *ctrl, BOOL settingsOpen) {
    NSView *menu = ctrl.hamburgerButton;
    SSSettingsPaneView *pane = ctrl.settingsPane;
    if (settingsOpen) {
        if (!pane || ![menu.nextKeyView isDescendantOf:pane] ||
            menu.nextKeyView != pane.closeButton) return NO;
    } else {
        WKWebView *web = ctrl.activeTabId ? ctrl.liveWebViews[ctrl.activeTabId].webView : nil;
        if (!web || web.hidden) return YES;
        if (menu.nextKeyView != web || web.previousKeyView != menu ||
            web.nextKeyView != ctrl.workspaceSelectButton) return NO;
    }

    // Bound traversal even if a broken link leads into a different cycle.
    NSMutableSet<NSView *> *visited = [NSMutableSet set];
    NSView *view = menu;
    do {
        if (!view || [visited containsObject:view] || view.nextKeyView.previousKeyView != view) return NO;
        [visited addObject:view];
        view = view.nextKeyView;
    } while (view != menu);
    for (NSView *row in ctrl.sidebarItemViews) {
        if ([row isKindOfClass:SSSidebarRowView.class] && ![visited containsObject:row]) return NO;
    }
    if (menu.previousKeyView != ctrl.downloadsButton ||
        ![visited containsObject:ctrl.workspaceSelectButton]) return NO;
    if (settingsOpen && ((pane.browserButton.enabled && ![visited containsObject:pane.browserButton]) ||
                         ![visited containsObject:pane.persistSession] ||
                         ![visited containsObject:pane.nameBox.textField] ||
                         ![visited containsObject:pane.folderBox.textField] ||
                         ![ctrl.workspaceSelectButton.previousKeyView isDescendantOf:pane])) return NO;
    do {
        if (![visited containsObject:view]) return NO;
        [visited removeObject:view];
        view = view.previousKeyView;
    } while (view != menu);
    return visited.count == 0;
}

bool ss_macos_window_check_chrome(uint64_t win_id, const char *view_model_json) {
    @autoreleasepool {
        SSBrowserWindowController *ctrl = gWindows[@(win_id)];
        if (!ctrl || !view_model_json) return false;
        NSData *data = [NSData dataWithBytes:view_model_json length:strlen(view_model_json)];
        NSDictionary *vm = [NSJSONSerialization JSONObjectWithData:data options:0 error:NULL];
        if (![vm isKindOfClass:NSDictionary.class]) return false;

        NSView *root = ctrl.rootView;
        NSView *page = [vm[@"settings_open"] boolValue] ? ctrl.settingsScroll : ctrl.webViewContainer;
        if (page.hidden || !NSEqualRects(page.frame, ssRectFromDict(vm[@"webview_rect"])) ||
            !NSEqualRects(ctrl.sidebarView.frame, ssRectFromDict(vm[@"sidebar_rect"])) ||
            !NSEqualRects(ctrl.toolbarView.frame, ssRectFromDict(vm[@"toolbar_rect"])) ||
            (!ctrl.toastView.hidden && !NSContainsRect(page.frame, ctrl.toastView.frame))) {
            return false;
        }

        if ([vm[@"active_overlay"] isEqual:@"none"] && !ctrl.overlayBackdrop.hidden) return false;
        if (ctrl.overlayBackdrop.hidden && !ssCheckPageKeyViewLoop(ctrl, [vm[@"settings_open"] boolValue])) {
            return false;
        }
        BOOL hasShare = [vm[@"address_share_rect"] isKindOfClass:NSDictionary.class];
        if (ctrl.addressShareButton.hidden == hasShare) return false;
        if (ctrl.addressBox.textField.nextKeyView != ctrl.addressGoButton ||
            ctrl.addressGoButton.nextKeyView != ctrl.addressCopyButton) return false;
        if (hasShare) {
            if (ctrl.addressCopyButton.nextKeyView != ctrl.addressShareButton ||
                ctrl.addressShareButton.nextKeyView != ctrl.vaultButton) return false;
        } else if (ctrl.addressCopyButton.nextKeyView != ctrl.vaultButton) {
            return false;
        }
        if (ctrl.vaultButton.nextKeyView != ctrl.remoteLoginButton ||
            ctrl.remoteLoginButton.nextKeyView != ctrl.downloadsButton ||
            ctrl.downloadsButton.nextKeyView != ctrl.hamburgerButton ||
            !ctrl.remoteLoginButton.canBecomeKeyView ||
            !ctrl.downloadsButton.canBecomeKeyView) return false;

        if ([vm[@"active_overlay"] isEqual:@"vault_candidate_popover"]) {
            NSRect card = ctrl.overlayBackdrop.cardView.frame;
            NSRect vault = ssRectFromDict(vm[@"vault_rect"]);
            return !ctrl.overlayBackdrop.hidden && NSContainsRect(page.frame, card) &&
                   NSMaxX(card) == NSMaxX(vault) && NSMinY(card) == NSMinY(page.frame);
        }

        NSMutableDictionary<NSString *, NSView *> *controls = [@{
            @"back_rect": ctrl.backButton, @"forward_rect": ctrl.forwardButton,
            @"reload_stop_rect": ctrl.reloadStopButton, @"address_rect": ctrl.addressBox,
            @"address_go_rect": ctrl.addressGoButton, @"address_copy_rect": ctrl.addressCopyButton,
            @"vault_rect": ctrl.vaultButton, @"remote_login_rect": ctrl.remoteLoginButton,
            @"downloads_rect": ctrl.downloadsButton,
            @"hamburger_rect": ctrl.hamburgerButton,
            @"workspace_select_rect": ctrl.workspaceSelectButton,
            @"workspace_add_rect": ctrl.workspaceAddButton, @"new_tab_rect": ctrl.addTabButton
        } mutableCopy];
        if (hasShare) {
            controls[@"address_share_rect"] = ctrl.addressShareButton;
        }
        for (NSString *key in controls) {
            NSView *control = controls[key];
            NSRect expected = ssRectFromDict(vm[key]);
            if (!NSEqualRects([control convertRect:control.bounds toView:root], expected)) return false;
            // hitTest: expects coordinates in the receiver's superview.
            NSPoint center = NSMakePoint(NSMidX(expected), NSMidY(expected));
            NSView *hit = [root hitTest:[root convertPoint:center toView:root.superview]];
            if (hit != control && ![hit isDescendantOf:control]) return false;
        }
        return true;
    }
}

double ss_macos_window_sidebar_scroll_offset_y(uint64_t win_id) {
    @autoreleasepool {
        SSBrowserWindowController *ctrl = gWindows[@(win_id)];
        if (!ctrl || !ctrl.tabScrollView) {
            return 0.0;
        }
        return (double)ctrl.tabScrollView.contentView.bounds.origin.y;
    }
}

char *ss_macos_window_workspace_select_menu_titles_json(uint64_t win_id) {
    @autoreleasepool {
        SSBrowserWindowController *ctrl = gWindows[@(win_id)];
        if (!ctrl) {
            return NULL;
        }
        NSMenu *menu = [ctrl buildWorkspaceSelectMenu];
        NSMutableArray<NSDictionary *> *items = [NSMutableArray array];
        for (NSMenuItem *item in menu.itemArray) {
            [items addObject:@{
                @"title": item.title ?: @"",
                @"checked": (item.state == NSControlStateValueOn) ? @YES : @NO,
                @"workspace_id": [item.representedObject isKindOfClass:[NSString class]] ? item.representedObject : @"",
            }];
        }
        return ssCopyJsonFromObject(items);
    }
}

bool ss_macos_window_invoke_workspace_select_menu_item(uint64_t win_id, const char *workspace_uuid) {
    @autoreleasepool {
        SSBrowserWindowController *ctrl = gWindows[@(win_id)];
        if (!ctrl || !workspace_uuid) {
            return false;
        }
        NSString *targetWs = [NSString stringWithUTF8String:workspace_uuid];
        NSMenu *menu = [ctrl buildWorkspaceSelectMenu];
        for (NSInteger idx = 0; idx < menu.numberOfItems; idx++) {
            NSMenuItem *item = [menu itemAtIndex:idx];
            if ([item.representedObject isKindOfClass:[NSString class]] &&
                [(NSString *)item.representedObject isEqualToString:targetWs]) {
                [menu performActionForItemAtIndex:idx];
                return true;
            }
        }
        return false;
    }
}

bool ss_macos_window_invoke_workspace_plus_menu_item(uint64_t win_id, uint32_t item_index) {
    @autoreleasepool {
        SSBrowserWindowController *ctrl = gWindows[@(win_id)];
        if (!ctrl) {
            return false;
        }
        NSMenu *menu = [ctrl buildWorkspaceActionMenu];
        if ((NSInteger)item_index < 0 || (NSInteger)item_index >= menu.numberOfItems) {
            return false;
        }
        [menu performActionForItemAtIndex:(NSInteger)item_index];
        return true;
    }
}

static SSTabRowView *ssFindTabRowView(SSBrowserWindowController *ctrl, NSString *tabId) {
    if (!ctrl || tabId.length == 0) {
        return nil;
    }
    for (NSView *sub in ctrl.sidebarItemViews) {
        if ([sub isKindOfClass:[SSTabRowView class]]) {
            SSTabRowView *row = (SSTabRowView *)sub;
            if ([row.tabId isEqualToString:tabId]) {
                return row;
            }
        }
    }
    return nil;
}

static SSStackHeaderView *ssFindStackHeaderView(SSBrowserWindowController *ctrl, NSString *stackId) {
    if (!ctrl || stackId.length == 0) {
        return nil;
    }
    for (NSView *sub in ctrl.sidebarItemViews) {
        if ([sub isKindOfClass:[SSStackHeaderView class]]) {
            SSStackHeaderView *hdr = (SSStackHeaderView *)sub;
            if ([hdr.stackId isEqualToString:stackId]) {
                return hdr;
            }
        }
    }
    return nil;
}

// Dispatch directly to the real row without ordering or activating the window.
static SSSidebarRowView *ssSidebarRow(SSBrowserWindowController *ctrl, NSString *uuid, bool header) {
    if (header) return ssFindStackHeaderView(ctrl, uuid);
    return ssFindTabRowView(ctrl, uuid);
}

static NSEvent *ssSmokeKey(NSWindow *window, unichar key, unsigned short code, NSEventModifierFlags flags) {
    NSString *chars = [NSString stringWithCharacters:&key length:1];
    return [NSEvent keyEventWithType:NSEventTypeKeyDown location:NSZeroPoint modifierFlags:flags
                          timestamp:NSProcessInfo.processInfo.systemUptime windowNumber:window.windowNumber
                            context:nil characters:chars charactersIgnoringModifiers:chars isARepeat:NO keyCode:code];
}

bool ss_macos_sidebar_step_row(uint64_t win_id, const char *uuid, bool header, bool down) {
    @autoreleasepool {
        SSBrowserWindowController *ctrl = gWindows[@(win_id)];
        NSString *item = [NSString stringWithUTF8String:uuid];
        SSSidebarRowView *row = ssSidebarRow(ctrl, item, header);
        if (!row || ![ctrl.window makeFirstResponder:row]) return false;
        [row keyDown:ssSmokeKey(ctrl.window, down ? NSDownArrowFunctionKey : NSUpArrowFunctionKey,
                                  down ? 125 : 126, NSEventModifierFlagOption)];
        SSSidebarRowView *moved = ssSidebarRow(ctrl, item, header);
        return moved && ctrl.window.firstResponder == moved;
    }
}

bool ss_macos_sidebar_drag_row(uint64_t win_id, const char *uuid, bool header, double doc_y,
                               bool cancel, bool close, bool scroll, void (*closePrevious)(uint64_t, size_t),
                               void (*sync)(uint64_t), const char *png) {
    @autoreleasepool {
        SSBrowserWindowController *ctrl = gWindows[@(win_id)];
        SSSidebarRowView *row = ssSidebarRow(ctrl, [NSString stringWithUTF8String:uuid], header);
        if (!row || (header && close)) return false;
        NSClipView *clip = ctrl.tabScrollView.contentView;
        if (scroll) {
            [clip scrollToPoint:NSZeroPoint];
            [ctrl.tabScrollView reflectScrolledClipView:clip];
        }
        CGFloat x = close ? NSMidX(((SSTabRowView *)row).closeHitRect) : NSMidX(row.bounds);
        NSPoint start = [row convertPoint:NSMakePoint(x, NSMidY(row.bounds)) toView:nil];
        NSPoint end = [ctrl.tabDocumentView convertPoint:NSMakePoint(NSMinX(row.frame) + x, doc_y) toView:nil];
        NSEvent *(^mouse)(NSEventType, NSPoint) = ^NSEvent *(NSEventType type, NSPoint point) {
            return [NSEvent mouseEventWithType:type location:point modifierFlags:0
                                    timestamp:NSProcessInfo.processInfo.systemUptime
                                 windowNumber:ctrl.window.windowNumber context:nil eventNumber:1
                                   clickCount:1 pressure:type == NSEventTypeLeftMouseUp ? 0 : 1];
        };
        [row mouseDown:mouse(NSEventTypeLeftMouseDown, start)];
        [row mouseDragged:mouse(NSEventTypeLeftMouseDragged, end)];
        BOOL dragging = !close && fabs(start.y - end.y) >= 4;
        BOOL ok = ctrl.isDraggingSidebarItem == dragging;
        sync(win_id);
        ok = ok && ctrl.pendingSidebarViewModel && row.superview == ctrl.tabDocumentView && ctrl.dragSource == row;
        if (dragging) {
            ok = ok && fabs(row.alphaValue - 0.45) < 0.001 &&
                ctrl.dragGhost.superview == ctrl.tabDocumentView &&
                ctrl.tabDropIndicatorView.superview == ctrl.tabDocumentView &&
                !ctrl.tabDropIndicatorView.hidden && NSHeight(ctrl.tabDropIndicatorView.frame) == 2;
        }
        if (scroll) {
            NSRect ghost = ctrl.dragGhost.frame;
            NSRect line = ctrl.tabDropIndicatorView.frame;
            CGFloat y = [clip convertPoint:end fromView:nil].y;
            ok = ok && dragging && y > NSMinY(clip.bounds) + 24 && y < NSMaxY(clip.bounds) - 24 &&
                [ctrl.dragPreview[@"target_index"] unsignedIntegerValue] == 5;
            [clip scrollToPoint:NSMakePoint(0, 36)];
            [ctrl.tabScrollView reflectScrolledClipView:clip];
            ok = ok && ctrl.isDraggingSidebarItem && !ctrl.tabDropIndicatorView.hidden &&
                NSEqualRects(ctrl.dragGhost.frame, NSOffsetRect(ghost, 0, 36)) &&
                NSEqualRects(ctrl.tabDropIndicatorView.frame, NSOffsetRect(line, 0, 36)) &&
                [ctrl.dragPreview[@"target_index"] unsignedIntegerValue] == 6;
        }
        if (closePrevious) {
            // The scroll fixture contains only ungrouped, unpinned tab rows.
            NSUInteger index = [ctrl.sidebarItemViews indexOfObjectIdenticalTo:row];
            if (index == NSNotFound || index == 0 || !dragging) return false;
            SSTabRowView *previous = (SSTabRowView *)ctrl.sidebarItemViews[index - 1];
            NSString *sourceId = ((SSTabRowView *)row).tabId;
            NSUInteger count = ctrl.sidebarItemViews.count;
            closePrevious(win_id, index - 1);
            SSTabRowView *rebuilt = ssFindTabRowView(ctrl, sourceId);
            ok = ok && !ctrl.isDraggingSidebarItem && !ctrl.dragSource && !ctrl.dragGhost &&
                !ctrl.tabDropIndicatorView && !ctrl.dragTimer && !ctrl.pendingSidebarViewModel &&
                !ssFindTabRowView(ctrl, previous.tabId) && ctrl.sidebarItemViews.count == count - 1 &&
                rebuilt.superview == ctrl.tabDocumentView && NSEqualRects(rebuilt.frame, previous.frame);
        }
        if (png) ok = ok && dragging && ss_macos_capture_window_png(win_id, png);
        if (cancel) {
            BOOL handled = [ctrl.window performKeyEquivalent:ssSmokeKey(ctrl.window, 27, 53, 0)];
            ok = ok && handled && !ctrl.isDraggingSidebarItem;
        }
        [row mouseUp:mouse(NSEventTypeLeftMouseUp, end)];
        return ok && row.alphaValue == 1 && !ctrl.isDraggingSidebarItem && !ctrl.dragGhost &&
            !ctrl.tabDropIndicatorView && !ctrl.dragTimer && !ctrl.pendingSidebarViewModel;
    }
}

char *ss_macos_window_tab_context_menu_titles_json(uint64_t win_id, const char *tab_uuid) {
    @autoreleasepool {
        SSBrowserWindowController *ctrl = gWindows[@(win_id)];
        NSString *tid = tab_uuid ? [NSString stringWithUTF8String:tab_uuid] : @"";
        SSTabRowView *row = ssFindTabRowView(ctrl, tid);
        if (!row) {
            return NULL;
        }
        return ssCopyJsonFromObject(ssCollectMenuTitles([row buildContextMenu]));
    }
}

bool ss_macos_window_invoke_tab_submenu_item(
    uint64_t win_id, const char *tab_uuid, const char *parent_title, const char *child_title
) {
    @autoreleasepool {
        if (!tab_uuid || !parent_title || !child_title) return false;
        SSTabRowView *row = ssFindTabRowView(gWindows[@(win_id)], [NSString stringWithUTF8String:tab_uuid]);
        NSMenuItem *parent = [[row buildContextMenu] itemWithTitle:[NSString stringWithUTF8String:parent_title]];
        return ssInvokeMenuByTitleOrRep(parent.submenu, [NSString stringWithUTF8String:child_title]);
    }
}

bool ss_macos_window_invoke_tab_context_menu_title(
    uint64_t win_id,
    const char *tab_uuid,
    const char *item_title_utf8
) {
    @autoreleasepool {
        SSBrowserWindowController *ctrl = gWindows[@(win_id)];
        NSString *tid = tab_uuid ? [NSString stringWithUTF8String:tab_uuid] : @"";
        NSString *title = item_title_utf8 ? [NSString stringWithUTF8String:item_title_utf8] : @"";
        SSTabRowView *row = ssFindTabRowView(ctrl, tid);
        if (!row) {
            return false;
        }
        return ssInvokeMenuByTitleOrRep([row buildContextMenu], title);
    }
}

char *ss_macos_window_stack_context_menu_titles_json(uint64_t win_id, const char *stack_uuid) {
    @autoreleasepool {
        SSBrowserWindowController *ctrl = gWindows[@(win_id)];
        NSString *sid = stack_uuid ? [NSString stringWithUTF8String:stack_uuid] : @"";
        SSStackHeaderView *hdr = ssFindStackHeaderView(ctrl, sid);
        if (!hdr) {
            return NULL;
        }
        return ssCopyJsonFromObject(ssCollectMenuTitles([hdr buildContextMenu]));
    }
}

bool ss_macos_window_invoke_stack_context_menu_title(
    uint64_t win_id,
    const char *stack_uuid,
    const char *item_title_utf8
) {
    @autoreleasepool {
        SSBrowserWindowController *ctrl = gWindows[@(win_id)];
        NSString *sid = stack_uuid ? [NSString stringWithUTF8String:stack_uuid] : @"";
        NSString *title = item_title_utf8 ? [NSString stringWithUTF8String:item_title_utf8] : @"";
        SSStackHeaderView *hdr = ssFindStackHeaderView(ctrl, sid);
        if (!hdr) {
            return false;
        }
        return ssInvokeMenuByTitleOrRep([hdr buildContextMenu], title);
    }
}

bool ss_macos_background_link_ready(uint64_t win_id, const char *parent_id, const char *child_id) {
    if (!parent_id || !child_id) return false;
    @autoreleasepool {
        SSBrowserWindowController *owner = gWindows[@(win_id)];
        NSString *parentId = [NSString stringWithUTF8String:parent_id];
        NSString *childId = [NSString stringWithUTF8String:child_id];
        WKWebView *parent = owner.liveWebViews[parentId].webView;
        WKWebView *child = owner.liveWebViews[childId].webView;
        return [owner.activeTabId isEqualToString:parentId]
            && parent.window && !parent.hidden && !parent.isLoading
            && child.window && child.hidden && !child.isLoading;
    }
}

bool ss_macos_webview_modifier_click(uint64_t win_id, double x, double y, bool shift, bool command) {
    @autoreleasepool {
        SSBrowserWindowController *owner = gWindows[@(win_id)];
        if (!owner.activeTabId) return false;
        WKWebView *view = owner.liveWebViews[owner.activeTabId].webView;
        if (!view.window || view.hidden) return false;
        NSPoint point = NSMakePoint(x, view.isFlipped ? y : NSHeight(view.bounds) - y);
        if (!NSPointInRect(point, view.visibleRect)) return false;
        NSPoint location = [view convertPoint:point toView:nil];
        NSEventModifierFlags flags = (shift ? NSEventModifierFlagShift : 0) |
                                     (command ? NSEventModifierFlagCommand : 0);
        for (NSInteger i = 0; i < 2; i++) {
            NSEvent *event = [NSEvent mouseEventWithType:i == 0 ? NSEventTypeLeftMouseDown : NSEventTypeLeftMouseUp
                                                location:location
                                           modifierFlags:flags
                                               timestamp:NSProcessInfo.processInfo.systemUptime
                                            windowNumber:view.window.windowNumber
                                                 context:nil
                                             eventNumber:i + 1
                                              clickCount:1
                                                pressure:i == 0 ? 1.0 : 0.0];
            if (!event) return false;
            // Bypass window hit testing in background smoke mode without activating the app.
            if (i == 0) [view mouseDown:event];
            else [view mouseUp:event];
        }
        return true;
    }
}

char *ss_macos_webview_test_context_menu_json(
    uint64_t win_id,
    const char *tab_uuid,
    bool include_wk_open_link_item,
    bool include_wk_download_image_item,
    bool include_wk_download_link_item,
    const char *invoke_title_or_null
) {
    @autoreleasepool {
        SSBrowserWindowController *ctrl = gWindows[@(win_id)];
        SSWebView *view = ssSmokeWebView(ctrl, tab_uuid);
        if (!view) return NULL;

        NSMenu *menu = [[NSMenu alloc] initWithTitle:@"WKContextMenu"];
        menu.autoenablesItems = NO;
        [menu addItem:[NSMenuItem separatorItem]];
        NSMenuItem *subject = [[NSMenuItem alloc] initWithTitle:@"被写体をコピー" action:nil keyEquivalent:@""];
        subject.identifier = @"WKMenuItemIdentifierCopySubject";
        [menu addItem:subject];
        [menu addItem:[NSMenuItem separatorItem]];
        NSMenuItem *localized = [[NSMenuItem alloc] initWithTitle:@"Copier le sujet" action:nil keyEquivalent:@""];
        localized.identifier = @"_WKMenuItemIdentifierCopySubject";
        [menu addItem:localized];
        if (include_wk_open_link_item) {
            NSMenuItem *openItem = [[NSMenuItem alloc] initWithTitle:@"リンクを開く" action:nil keyEquivalent:@""];
            openItem.identifier = @"WKMenuItemIdentifierOpenLink";
            [menu addItem:openItem];

            NSMenuItem *newWinItem = [[NSMenuItem alloc] initWithTitle:@"リンクを新規ウインドウで開く" action:nil keyEquivalent:@""];
            newWinItem.identifier = @"WKMenuItemIdentifierOpenLinkInNewWindow";
            [menu addItem:newWinItem];

            NSMenuItem *copyItem = [[NSMenuItem alloc] initWithTitle:@"リンクをコピー" action:nil keyEquivalent:@""];
            copyItem.identifier = @"WKMenuItemIdentifierCopyLink";
            [menu addItem:copyItem];
        } else {
            NSMenuItem *reloadItem = [[NSMenuItem alloc] initWithTitle:@"再読み込み" action:nil keyEquivalent:@""];
            reloadItem.identifier = @"WKMenuItemIdentifierReload";
            [menu addItem:reloadItem];

            NSMenuItem *frameNewWin = [[NSMenuItem alloc] initWithTitle:@"フレームを新規ウインドウで開く" action:nil keyEquivalent:@""];
            frameNewWin.identifier = @"WKMenuItemIdentifierOpenFrameInNewWindow";
            [menu addItem:frameNewWin];
        }
        if (include_wk_download_image_item) {
            NSMenuItem *downloadImg = [[NSMenuItem alloc] initWithTitle:@"イメージをダウンロード" action:nil keyEquivalent:@""];
            downloadImg.identifier = @"WKMenuItemIdentifierDownloadImage";
            [menu addItem:downloadImg];
        }
        if (include_wk_download_link_item) {
            NSMenuItem *downloadLink = [[NSMenuItem alloc] initWithTitle:@"リンク先のファイルをダウンロード" action:nil keyEquivalent:@""];
            downloadLink.identifier = @"WKMenuItemIdentifierDownloadLinkedFile";
            [menu addItem:downloadLink];
        }

        for (NSString *title in @[@"被写体をコピー", @"Copy Subject"]) {
            [menu addItem:[NSMenuItem separatorItem]];
            [menu addItemWithTitle:title action:nil keyEquivalent:@""];
        }

        NSEvent *rightEv = [NSEvent mouseEventWithType:NSEventTypeRightMouseDown
                                              location:NSMakePoint(260.0, 200.0)
                                         modifierFlags:0
                                             timestamp:[NSProcessInfo processInfo].systemUptime
                                          windowNumber:view.window.windowNumber
                                               context:nil
                                           eventNumber:1
                                            clickCount:1
                                              pressure:1.0];
        [view willOpenMenu:menu withEvent:rightEv];

        NSMutableArray<NSString *> *titles = [NSMutableArray array];
        NSMutableArray<NSString *> *identifiers = [NSMutableArray array];
        NSMutableDictionary *urls = [NSMutableDictionary dictionary];
        for (NSMenuItem *item in menu.itemArray) {
            if (item.identifier) {
                if ([item.representedObject isKindOfClass:[NSString class]]) {
                    urls[item.identifier] = item.representedObject;
                } else if ([item.representedObject isKindOfClass:[NSDictionary class]] &&
                           [item.representedObject[@"url"] isKindOfClass:[NSString class]]) {
                    urls[item.identifier] = item.representedObject[@"url"];
                }
            }
            if (item.isSeparatorItem) {
                [titles addObject:@"---"];
                [identifiers addObject:@"---"];
            } else {
                [titles addObject:(item.title ?: @"")];
                [identifiers addObject:(item.identifier ?: @"")];
            }
        }

        NSInteger previousChangeCount = NSPasteboard.generalPasteboard.changeCount;
        BOOL invoked = NO;
        if (invoke_title_or_null && invoke_title_or_null[0] != '\0') {
            NSString *want = [NSString stringWithUTF8String:invoke_title_or_null];
            invoked = ssInvokeMenuByTitleOrRep(menu, want) ? YES : NO;
        }
        return ssCopyJsonFromObject(@{
            @"titles": titles,
            @"pasteboardChanged": (NSPasteboard.generalPasteboard.changeCount != previousChangeCount) ? @YES : @NO,
            @"urls": urls,
            @"toast": !ctrl.toastView.hidden && NSContainsRect(ctrl.webViewContainer.frame, ctrl.toastView.frame)
                ? (ctrl.toastView.message ?: @"") : @"",
            @"identifiers": identifiers,
            @"invoked": invoked ? @YES : @NO,
        });
    }
}

void ss_macos_dispatch_clean_sync(void) {
    dispatch_async(dispatch_get_main_queue(), ^{ ss_rust_clean_ready(); });
}

void ss_macos_dispatch_url_share(void) {
    dispatch_async(dispatch_get_main_queue(), ^{ ss_rust_share_ready(); });
}

bool ss_macos_copy_address(const char *url, const char *board) {
    NSPasteboard *pb = ssResolvePasteboard(board);
    [pb clearContents];
    return [pb setString:[NSString stringWithUTF8String:url] forType:NSPasteboardTypeString];
}

void ss_macos_dispatch_update(void) {
    dispatch_async(dispatch_get_main_queue(), ^{ ss_rust_update_ready(); });
}

void ss_macos_quit_for_update(void) {
    [NSApp terminate:nil];
}

int32_t ss_macos_frontmost_app_pid(void) {
    @autoreleasepool {
        return NSWorkspace.sharedWorkspace.frontmostApplication.processIdentifier;
    }
}

void ss_macos_set_background_smoke_mode(bool enabled) {
    @autoreleasepool {
        gBackgroundSmokeMode = enabled;
        NSNotificationCenter *center = NSWorkspace.sharedWorkspace.notificationCenter;
        if (gFocusObserver) [center removeObserver:gFocusObserver];
        gFocusChanges = 0;
        if (!enabled) return;
        int32_t initial = ss_macos_frontmost_app_pid();
        gFocusObserver = [center addObserverForName:NSWorkspaceDidActivateApplicationNotification
            object:nil queue:NSOperationQueue.mainQueue usingBlock:^(NSNotification *event) {
                NSRunningApplication *app = event.userInfo[NSWorkspaceApplicationKey];
                if (app.processIdentifier != initial) gFocusChanges++;
            }];
    }
}

uint32_t ss_macos_focus_changes(void) { return gFocusChanges; }

bool ss_macos_smoke_open_urls(const char *json) {
    if (!gBackgroundSmokeMode || !json || !gAppDelegate) return false;
    NSData *data = [NSData dataWithBytes:json length:strlen(json)];
    NSArray *strings = [NSJSONSerialization JSONObjectWithData:data options:0 error:nil];
    if (![strings isKindOfClass:NSArray.class]) return false;
    NSMutableArray *urls = [NSMutableArray array];
    for (NSString *string in strings) {
        NSURL *url = [NSURL URLWithString:string];
        if (!url) return false;
        [urls addObject:url];
    }
    [gAppDelegate application:NSApp openURLs:urls];
    return true;
}

static BOOL ssBrowserProbe(SSSettingsPaneView *pane, uint32_t action) {
    if (!gBackgroundSmokeMode) return NO;
    switch (action) {
        case 20:
        case 21:
            gSmokeBrowserState = @(action == 20 ? SSBrowserNotDefault : SSBrowserUnavailable);
            ss_rust_refresh_default_browser();
            return YES;
        case 22: {
            NSView *card = pane.browserStatus.superview;
            if (!card || !pane.browserButton.enabled || pane.browserButton.tier != SSButtonTierSecondary ||
                ![pane.browserButton.title isEqual:@"デフォルトに設定"] ||
                ![pane.browserStatus.stringValue isEqual:@"現在、デフォルトのブラウザに設定されていません。"] ||
                !NSContainsRect(card.bounds,pane.browserButton.frame) ||
                NSMaxY(pane.browserStatus.frame) >= NSMinY(pane.browserButton.frame)) return NO;
            [pane scrollRectToVisible:NSInsetRect(card.frame,0,-12)];
            return NSContainsRect(pane.visibleRect,card.frame);
        }
        case 23:
        case 24:
        case 25: {
            if (!pane.browserButton.enabled) return NO;
            gSmokeBrowserResult = action == 25 ? SSBrowserDefault : SSBrowserNotDefault;
            gSmokeBrowserError = action == 25 ? nil : [NSError errorWithDomain:NSCocoaErrorDomain
                code:action == 23 ? NSFileWriteNoPermissionError : NSUserCancelledError userInfo:nil];
            NSUInteger before = gSmokeBrowserRequests;
            pane.browserButton.onClick();
            return gSmokeBrowserRequests == before+1 && !pane.browserButton.enabled &&
                [pane.browserButton.title isEqual:@"確認中…"] && !pane.browserError;
        }
        case 26:
            return !pane.browserButton && !pane.browserError &&
                [pane.browserStatus.stringValue isEqual:@"デフォルトのブラウザに設定されています。"];
        case 27:
            return !pane.browserButton && !pane.browserError &&
                [pane.browserStatus.stringValue isEqual:@"Starstream.app から起動するとデフォルトのブラウザに設定できます。"];
        case 28:
            return pane.browserError.stringValue.length && [pane.browserError.textColor isEqual:pane.palette.danger]
                && NSMaxY(pane.browserError.frame) < NSMinY(pane.browserButton.frame);
        case 29:
            gSmokeBrowserState = nil;
            ss_rust_refresh_default_browser();
            return YES;
        default: return NO;
    }
}

bool ss_macos_settings_probe(uint64_t win, uint32_t action, const char *value) {
    @autoreleasepool {
        SSBrowserWindowController *ctrl = gWindows[@(win)];
        SSSettingsPaneView *pane = ctrl.settingsPane;
        if (!ctrl) return false;
        NSString *input = value ? [NSString stringWithUTF8String:value] : @"";
        if (action >= 30) {
            switch (action) {
                case 30: return !ctrl.addressCopyButton.enabled;
                case 31:
                case 42:
                case 43:
                case 44: {
                    NSWindow *window = ctrl.window;
                    NSTextField *field = ctrl.addressBox.textField;
                    SSButton *go = ctrl.addressGoButton;
                    NSString *original = ctrl.syncedAddressText;
                    if (!original.length || [original isEqual:input] ||
                        ![field.stringValue isEqual:original] || ![window makeFirstResponder:field]) return false;
                    NSTextView *editor = (NSTextView *)field.currentEditor;
                    if (!editor || window.firstResponder != editor) return false;
                    [editor insertText:input replacementRange:NSMakeRange(0, editor.string.length)];
                    if (![editor.string isEqual:input]) return false;
                    if (action == 31) {
                        NSPoint center = NSMakePoint(NSMidX(go.bounds), NSMidY(go.bounds));
                        NSPoint point = [go convertPoint:center toView:nil];
                        if ([window.contentView hitTest:point] != go) return false;
                        // Mirror AppKit click-focus transfer without activating the background smoke window.
                        if (![window makeFirstResponder:go] || window.firstResponder != go ||
                            ![field.stringValue isEqual:input]) return false;
                        NSEvent *down = [NSEvent mouseEventWithType:NSEventTypeLeftMouseDown
                            location:point modifierFlags:0 timestamp:NSProcessInfo.processInfo.systemUptime
                            windowNumber:window.windowNumber context:nil eventNumber:1 clickCount:1 pressure:1];
                        NSEvent *up = [NSEvent mouseEventWithType:NSEventTypeLeftMouseUp
                            location:point modifierFlags:0 timestamp:NSProcessInfo.processInfo.systemUptime
                            windowNumber:window.windowNumber context:nil eventNumber:2 clickCount:1 pressure:0];
                        if (!down || !up) return false;
                        [go mouseDown:down];
                        if (!go.pressed || ![field.stringValue isEqual:input]) return false;
                        [go mouseUp:up];
                        return !go.pressed;
                    }
                    [editor keyDown:ssSmokeKey(window, '\t', 48, 0)];
                    if (window.firstResponder != go || ![field.stringValue isEqual:input]) return false;
                    if (action == 42) {
                        return [window makeFirstResponder:ctrl.addressCopyButton] &&
                               window.firstResponder == ctrl.addressCopyButton &&
                               [field.stringValue isEqual:original];
                    }
                    [go keyDown:ssSmokeKey(window, action == 43 ? ' ' : '\r', action == 43 ? 49 : 36, 0)];
                    return true;
                }
                case 32:
                    if (!ctrl.addressCopyButton.enabled || ![ctrl.addressBox.textField.stringValue isEqual:input]) return false;
                    ctrl.addressCopyButton.onClick();
                    return !ctrl.toastView.hidden && [ctrl.addressBox.textField.stringValue isEqual:input];
                case 33:
                case 34: {
                    if (!pane.cleanCard || NSWidth(pane.cleanCard.frame)>720) return false;
                    for (NSView *item in pane.cleanCard.subviews)
                        if (!NSContainsRect(pane.cleanCard.bounds,item.frame)) return false;
                    CGFloat y = action == 33 ? NSMinY(pane.cleanCard.frame)-8 : NSMaxY(pane.cleanCard.frame)-NSHeight(pane.visibleRect)+8;
                    [pane scrollPoint:NSMakePoint(0,y)];
                    return NSIntersectsRect(pane.visibleRect,pane.cleanCard.frame);
                }
                case 35:
                    pane.syncBox.textField.stringValue = input;
                    pane.saveSync.onClick();
                    return true;
                case 36:
                    if (!pane.pullSync.enabled) return false;
                    pane.pullSync.onClick();
                    return true;
                case 37:
                    pane.ruleFields[0].textField.stringValue = @"Example";
                    pane.ruleFields[1].textField.stringValue = @"example.com";
                    pane.ruleFields[3].textField.stringValue = @"secret";
                    pane.modeButtons[1].onClick();
                    pane.saveRule.onClick();
                    return !pane.ruleError.stringValue.length;
                case 38: {
                    SSButton *edit = pane.ruleControls.lastObject[1];
                    edit.onClick();
                    if (![pane.ruleFields[0].textField.stringValue isEqual:@"Example"]) return false;
                    pane.ruleFields[0].textField.stringValue = @"Edited";
                    pane.saveRule.onClick();
                    return !pane.ruleError.stringValue.length;
                }
                case 39: {
                    NSButton *toggle = pane.ruleControls.lastObject[0];
                    if (![toggle.title isEqual:@"Edited"]) return false;
                    [toggle performClick:nil];
                    return true;
                }
                case 40: {
                    SSButton *remove = pane.ruleControls.lastObject[2];
                    remove.onClick();
                    return true;
                }
                case 41:
                    pane.previewBox.textField.stringValue = @"https://example.com/?secret=1&keep=2";
                    [pane.previewBox controlTextDidChange:[NSNotification notificationWithName:NSControlTextDidChangeNotification object:pane.previewBox.textField]];
                    return [pane.previewResult.stringValue isEqual:input];
                case 50:
                    return ctrl.addressShareButton.hidden && !ctrl.addressShareButton.enabled;
                case 51:
                    return !ctrl.addressShareButton.hidden && !ctrl.addressShareButton.enabled;
                case 52:
                    if (ctrl.addressShareButton.hidden || !ctrl.addressShareButton.enabled) return false;
                    ctrl.addressShareButton.onClick();
                    return true;
                case 53: {
                    if (!pane.shareCard || NSWidth(pane.shareCard.frame) > 720 ||
                        pane.saveShareButton.tier != SSButtonTierSecondary ||
                        pane.clearShareButton.tier != SSButtonTierSecondary) return false;
                    for (NSView *item in pane.shareCard.subviews) {
                        if (!NSContainsRect(pane.shareCard.bounds, item.frame)) return false;
                    }
                    [pane scrollRectToVisible:NSInsetRect(pane.shareCard.frame, 0, -12)];
                    return NSIntersectsRect(pane.visibleRect, pane.shareCard.frame);
                }
                case 54:
                    if (!pane.shareBox || !pane.saveShareButton) return false;
                    pane.shareBox.textField.stringValue = input;
                    pane.saveShareButton.onClick();
                    return ![pane.shareStatus.textColor isEqual:pane.palette.danger];
                case 55:
                    if (!pane.shareBox || !pane.saveShareButton) return false;
                    pane.shareBox.textField.stringValue = input;
                    pane.saveShareButton.onClick();
                    return [pane.shareStatus.textColor isEqual:pane.palette.danger] &&
                        pane.shareStatus.stringValue.length > 0;
                case 56:
                    if (!pane.clearShareButton || !pane.clearShareButton.enabled) return false;
                    pane.clearShareButton.onClick();
                    return !pane.clearShareButton.enabled;
                case 60: {
                    if (!pane.bitwardenCard || !pane.workspaceCard ||
                        !pane.mcpFoldersBox || !pane.saveMcpFoldersButton ||
                        !pane.workspaceMcpAllowed || !pane.saveButton) return false;
                    if (NSWidth(pane.bitwardenCard.frame) > 720 || NSHeight(pane.bitwardenCard.frame) > 320 ||
                        NSWidth(pane.workspaceCard.frame) > 720) return false;
                    if (pane.saveMcpFoldersButton.tier != SSButtonTierSecondary ||
                        pane.saveButton.tier != SSButtonTierSecondary) return false;
                    for (NSView *card in @[pane.bitwardenCard, pane.workspaceCard]) {
                        NSArray<NSView *> *subs = card.subviews;
                        for (NSUInteger i = 0; i < subs.count; i++) {
                            if (!NSContainsRect(card.bounds, subs[i].frame)) return false;
                            for (NSUInteger j = i + 1; j < subs.count; j++) {
                                if (!NSIsEmptyRect(NSIntersectionRect(subs[i].frame, subs[j].frame))) return false;
                            }
                        }
                    }
                    CGFloat scrollY = MAX(0.0, NSMinY(pane.bitwardenCard.frame) - 8.0);
                    [pane scrollPoint:NSMakePoint(0, scrollY)];
                    return NSContainsRect(pane.visibleRect, pane.bitwardenCard.frame) ||
                        NSIntersectsRect(pane.visibleRect, pane.bitwardenCard.frame);
                }
                case 61:
                    if (!pane.mcpFoldersBox || !pane.saveMcpFoldersButton) return false;
                    pane.mcpFoldersBox.textField.stringValue = input;
                    pane.saveMcpFoldersButton.onClick();
                    return true;
                case 62:
                    if (!pane.workspaceMcpAllowed || !pane.saveButton) return false;
                    pane.workspaceMcpAllowed.state = [input isEqual:@"1"] ? NSControlStateValueOn : NSControlStateValueOff;
                    pane.saveButton.onClick();
                    return true;
                case 63:
                    if (!pane.workspaceMcpAllowed) return false;
                    return pane.workspaceMcpAllowed.state == ([input isEqual:@"1"] ? NSControlStateValueOn : NSControlStateValueOff);
                case 64:
                    if (!pane.mcpFoldersBox) return false;
                    return [pane.mcpFoldersBox.textField.stringValue isEqual:input];
                default: return false;
            }
        }
        if (action >= 20) return ssBrowserProbe(pane, action);
        switch (action) {
            case 0: return ctrl.hamburgerButton.updateHighlight;
            case 1: ctrl.hamburgerButton.onClick(); break;
            case 2: if (!pane) return false; pane.closeButton.onClick(); break;
            case 3:
            case 4:
                for (NSView *row in ctrl.tabDocumentView.subviews) {
                    if (![row isKindOfClass:SSTabRowView.class]) continue;
                    SSTabRowView *tab = (SSTabRowView *)row;
                    if (tab.isActiveTab == (action == 3)) {
                        tab.onSelect(tab.tabId);
                        return true;
                    }
                }
                return false;
            case 5: if (!pane) return false; pane.themes[1].onClick(); break;
            case 6:
                if (!pane) return false;
                pane.nameBox.textField.stringValue = @"Settings Probe";
                pane.saveButton.onClick();
                break;
            case 7:
                if (!pane || !pane.updateButton.enabled || pane.updateButton.tier != SSButtonTierPrimary) return false;
                pane.updateButton.onClick();
                break;
            case 8: return !ctrl.webViewContainer.hidden && ctrl.settingsScroll.hidden &&
                ctrl.liveWebViews[ctrl.activeTabId] && !ctrl.liveWebViews[ctrl.activeTabId].webView.hidden;
            case 10: {
                NSEvent *escape = [NSEvent keyEventWithType:NSEventTypeKeyDown location:NSZeroPoint
                    modifierFlags:0 timestamp:0 windowNumber:ctrl.window.windowNumber context:nil
                    characters:@"\033" charactersIgnoringModifiers:@"\033" isARepeat:NO keyCode:53];
                return [ctrl.window performKeyEquivalent:escape];
            }
            case 11:
                ctrl.addTabButton.onClick();
                break;
            case 12:
            case 13:
            case 14:
                if (pane.engines.count != 3) return false;
                pane.engines[action-12].onClick();
                break;
            case 15:
                if (!pane.searchBox || !pane.saveSearchButton || !pane.engines[2].selectedChoice ||
                    pane.saveSearchButton.tier != SSButtonTierSecondary || !value) return false;
                pane.searchBox.textField.stringValue = [NSString stringWithUTF8String:value];
                pane.saveSearchButton.onClick();
                break;
            case 16:
                return pane.searchError.stringValue.length && pane.engines[2].selectedChoice &&
                    [pane.searchError.textColor isEqual:pane.palette.danger] &&
                    NSMaxY(pane.searchError.frame) < NSMinY(pane.saveSearchButton.frame);
            case 18: {
                NSView *card = pane.persistSession.superview;
                if (!card || !NSContainsRect(card.bounds,pane.persistSession.frame)) return false;
                [pane scrollRectToVisible:NSInsetRect(card.frame,0,-12)];
                return NSContainsRect(pane.visibleRect,card.frame);
            }
            case 19:
                if (!pane.persistSession) return false;
                [pane.persistSession performClick:nil];
                break;
            case 17: {
                if (pane.engines.count != 3 || !pane.engines[0].selectedChoice || pane.searchBox) return false;
                NSView *card = pane.engines[0].superview;
                for (SSButton *button in pane.engines) {
                    if (button.tier != SSButtonTierSecondary || !NSContainsRect(card.bounds,button.frame) ||
                        button.selectedChoice != (button == pane.engines[0])) return false;
                }
                [pane scrollPoint:NSZeroPoint];
                [pane scrollRectToVisible:NSInsetRect(card.frame,0,-12)];
                return NSContainsRect(pane.visibleRect,card.frame);
            }
            case 9: return ctrl.webViewContainer.hidden && !ctrl.settingsScroll.hidden &&
                pane.updateButton.tier == SSButtonTierPrimary && [pane.updateButton.title isEqual:@"今すぐ更新して再起動"];
            default: return false;
        }
        return true;
    }
}

@interface SSSmokeFilePromiseDelegate : NSObject <NSFilePromiseProviderDelegate>
@property (nonatomic, copy) NSString *fileName;
@property (nonatomic, copy) NSData *fileData;
@property (nonatomic, strong) NSOperationQueue *writeQueue;
@end

@implementation SSSmokeFilePromiseDelegate
- (NSString *)filePromiseProvider:(NSFilePromiseProvider *)filePromiseProvider
                  fileNameForType:(NSString *)fileType {
    (void)filePromiseProvider;
    (void)fileType;
    return self.fileName ?: @"promised.txt";
}

- (void)filePromiseProvider:(NSFilePromiseProvider *)filePromiseProvider
          writePromiseToURL:(NSURL *)url
          completionHandler:(void (^)(NSError * _Nullable errorOrNil))completionHandler {
    (void)filePromiseProvider;
    NSError *err = nil;
    [self.fileData writeToURL:url options:NSDataWritingAtomic error:&err];
    completionHandler(err);
}

- (NSOperationQueue *)operationQueueForFilePromiseProvider:(NSFilePromiseProvider *)filePromiseProvider {
    (void)filePromiseProvider;
    return self.writeQueue ?: NSOperationQueue.mainQueue;
}
@end

bool ss_macos_webview_click_point(uint64_t win_id, const char *tab_uuid, double x, double y) {
    @autoreleasepool {
        if (!gBackgroundSmokeMode) return false;
        SSBrowserWindowController *ctrl = gWindows[@(win_id)];
        SSWebView *view = ssSmokeWebView(ctrl, tab_uuid);
        if (!view || !view.window || view.hidden) return false;
        NSPoint point = NSMakePoint(x, view.isFlipped ? y : NSHeight(view.bounds) - y);
        if (!NSPointInRect(point, view.visibleRect)) return false;
        NSPoint location = [view convertPoint:point toView:nil];
        for (NSInteger i = 0; i < 2; i++) {
            NSEvent *event = [NSEvent mouseEventWithType:i == 0 ? NSEventTypeLeftMouseDown : NSEventTypeLeftMouseUp
                                                location:location
                                           modifierFlags:0
                                               timestamp:NSProcessInfo.processInfo.systemUptime
                                            windowNumber:view.window.windowNumber
                                                 context:nil
                                             eventNumber:i + 1
                                              clickCount:1
                                                pressure:i == 0 ? 1.0 : 0.0];
            if (!event) return false;
            if (i == 0) [view mouseDown:event];
            else [view mouseUp:event];
        }
        return true;
    }
}

bool ss_macos_webview_has_file_drag_types(uint64_t win_id, const char *tab_uuid) {
    @autoreleasepool {
        SSBrowserWindowController *ctrl = gWindows[@(win_id)];
        SSWebView *view = ssSmokeWebView(ctrl, tab_uuid);
        if (!view) return false;
        NSSet<NSPasteboardType> *registered = [NSSet setWithArray:(view.registeredDraggedTypes ?: @[])];
        if (![registered containsObject:NSPasteboardTypeFileURL]) return false;
        for (NSPasteboardType type in [NSFilePromiseReceiver readableDraggedTypes]) {
            if (type.length > 0 && ![registered containsObject:type]) {
                return false;
            }
        }
        return true;
    }
}

bool ss_macos_smoke_overlay_backdrop_is_hidden(uint64_t win_id) {
    @autoreleasepool {
        SSBrowserWindowController *ctrl = gWindows[@(win_id)];
        if (!ctrl) return true;
        return ctrl.overlayBackdrop.hidden ? true : false;
    }
}

void ss_macos_close_first_popup(uint64_t win_id) {
    @autoreleasepool {
        SSBrowserWindowController *ctrl = gWindows[@(win_id)];
        SSPopupWindowController *popup = ctrl.popupControllers.firstObject;
        if (popup && popup.window) {
            [popup.window close];
        }
    }
}

bool ss_macos_smoke_drop_file_urls(
    uint64_t win_id,
    const char *tab_uuid,
    double x,
    double y,
    const char *paths_json,
    bool use_file_reference_urls
) {
    @autoreleasepool {
        if (!gBackgroundSmokeMode || !paths_json) return false;
        SSBrowserWindowController *ctrl = gWindows[@(win_id)];
        SSWebView *view = ssSmokeWebView(ctrl, tab_uuid);
        if (!view || !view.window || view.hidden) return false;

        NSData *data = [NSData dataWithBytes:paths_json length:strlen(paths_json)];
        id parsed = [NSJSONSerialization JSONObjectWithData:data options:0 error:nil];
        if (![parsed isKindOfClass:NSArray.class]) return false;

        NSMutableArray<NSURL *> *urls = [NSMutableArray array];
        for (id item in (NSArray *)parsed) {
            if (![item isKindOfClass:NSString.class] || [(NSString *)item length] == 0) continue;
            NSString *path = (NSString *)item;
            BOOL isDir = NO;
            BOOL exists = [NSFileManager.defaultManager fileExistsAtPath:path isDirectory:&isDir];
            NSURL *url = exists
                ? [NSURL fileURLWithPath:path isDirectory:isDir]
                : [NSURL fileURLWithPath:path];
            if (use_file_reference_urls && url) {
                NSURL *refUrl = [url fileReferenceURL];
                if (refUrl) url = refUrl;
            }
            if (url) [urls addObject:url];
        }
        if (urls.count == 0) return false;

        NSPoint viewPt = NSMakePoint(x, view.isFlipped ? y : NSHeight(view.bounds) - y);
        NSPoint windowPt = [view convertPoint:viewPt toView:nil];

        NSPasteboard *pb = [NSPasteboard pasteboardWithUniqueName];
        [pb clearContents];
        if (![pb writeObjects:urls]) {
            [pb releaseGlobally];
            return false;
        }
        SSSyntheticDraggingInfo *info =
            [[SSSyntheticDraggingInfo alloc] initWithWindow:view.window
                                                   location:windowPt
                                                 sourceMask:NSDragOperationCopy
                                                 pasteboard:pb
                                                  itemCount:(NSInteger)urls.count];

        // Mirror AppKit hit-testing when the overlay backdrop sits above the WebView.
        if (tab_uuid != NULL && !ctrl.overlayBackdrop.hidden) {
            [ctrl.overlayBackdrop draggingEntered:info];
            ss_macos_pump_runloop_ms(30);
            if (!ctrl.overlayBackdrop.hidden) {
                [pb releaseGlobally];
                return false;
            }
        }

        [view draggingEntered:info];
        ss_macos_pump_runloop_ms(140);
        [view draggingUpdated:info];
        ss_macos_pump_runloop_ms(60);
        BOOL prepared = [view prepareForDragOperation:info];
        if (prepared) {
            BOOL performed = [view performDragOperation:info];
            if (performed) {
                [view concludeDragOperation:info];
            }
        }
        ss_macos_pump_runloop_ms(80);
        [pb releaseGlobally];
        return true;
    }
}

bool ss_macos_smoke_drop_file_promise(
    uint64_t win_id,
    const char *tab_uuid,
    double x,
    double y,
    const char *filename,
    const char *content_utf8
) {
    @autoreleasepool {
        if (!gBackgroundSmokeMode || !filename || !content_utf8) return false;
        SSBrowserWindowController *ctrl = gWindows[@(win_id)];
        SSWebView *view = ssSmokeWebView(ctrl, tab_uuid);
        if (!view || !view.window || view.hidden) return false;

        SSSmokeFilePromiseDelegate *delegate = [[SSSmokeFilePromiseDelegate alloc] init];
        delegate.fileName = [NSString stringWithUTF8String:filename];
        delegate.fileData = [NSData dataWithBytes:content_utf8 length:strlen(content_utf8)];
        delegate.writeQueue = [[NSOperationQueue alloc] init];

        NSFilePromiseProvider *provider =
            [[NSFilePromiseProvider alloc] initWithFileType:@"public.plain-text" delegate:delegate];
        NSPasteboard *pb = [NSPasteboard pasteboardWithUniqueName];
        [pb clearContents];
        if (![pb writeObjects:@[provider]] || !ssPasteboardHasOnlyFilePromises(pb)) {
            [pb releaseGlobally];
            return false;
        }

        NSPoint viewPt = NSMakePoint(x, view.isFlipped ? y : NSHeight(view.bounds) - y);
        NSPoint windowPt = [view convertPoint:viewPt toView:nil];
        SSSyntheticDraggingInfo *info =
            [[SSSyntheticDraggingInfo alloc] initWithWindow:view.window
                                                   location:windowPt
                                                 sourceMask:NSDragOperationCopy
                                                 pasteboard:pb
                                                  itemCount:1];
        info.smokePromiseProviders = @[provider];

        NSDragOperation entered = [view draggingEntered:info];
        NSDragOperation updated = [view draggingUpdated:info];
        BOOL prepared = [view prepareForDragOperation:info];
        BOOL performed = (entered == NSDragOperationCopy && updated == NSDragOperationCopy && prepared)
            ? [view performDragOperation:info]
            : NO;
        if (performed) {
            [view concludeDragOperation:info];
        }
        // Keep provider, delegate, and pasteboard alive across async promise write, 120ms forward, and pasteboard read.
        ss_macos_pump_runloop_ms(550);
        [delegate.writeQueue waitUntilAllOperationsAreFinished];
        [pb releaseGlobally];
        return performed ? true : false;
    }
}
