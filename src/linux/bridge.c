/* Headless WebKit2GTK + GTK3 offscreen bridge for Linux Starstream. */

#include <cairo.h>
#include <gdk-pixbuf/gdk-pixbuf.h>
#include <gdk/gdkkeysyms.h>
#include <glib-unix.h>
#include <gtk/gtk.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <webkit2/webkit2.h>

extern void ss_linux_rust_on_webview_state(
    uint64_t window_id,
    const char *tab_uuid,
    const char *url,
    const char *title,
    int is_loading,
    int can_go_back,
    int can_go_forward);

extern char *ss_linux_rust_on_create_related_tab(
    uint64_t window_id, const char *opener_tab_uuid, const char *initial_uri);
extern void ss_linux_rust_on_close_related_tab(
    uint64_t window_id, const char *tab_uuid, const char *opener_tab_uuid);
extern void ss_linux_rust_free_cstr(char *ptr);
extern void ss_linux_rust_on_eval_js_done(
    uint64_t req_id, int ok, const char *result_or_error);
extern void ss_linux_rust_on_snapshot_png_done(
    uint64_t req_id,
    int ok,
    const uint8_t *bytes,
    size_t len,
    const char *error_or_null);
extern void ss_linux_rust_on_snapshot_jpeg_done(
    uint64_t req_id,
    int ok,
    const uint8_t *bytes,
    size_t len,
    const char *error_or_null);
extern void ss_linux_rust_on_idle_tick(void);
extern void ss_linux_rust_on_timer_tick(uint64_t timer_id);
extern void ss_linux_rust_on_unix_signal(int signum);
extern void ss_linux_rust_on_workspace_data_cleared(const char *workspace_uuid);

typedef struct {
    uint64_t window_id;
    const char *workspace_uuid;
    const char *tab_uuid;
    const char *url;
    const char *data_dir;
    const char *cache_dir;
    const char *cookie_sqlite_path;
    int32_t viewport_width;
    int32_t viewport_height;
    double scroll_x;
    double scroll_y;
} SSLinuxSpawnTabParams;

typedef struct {
    char *workspace_uuid;
    WebKitWebsiteDataManager *data_manager;
    WebKitWebContext *web_context;
} SSWorkspaceContext;

typedef struct {
    uint64_t window_id;
    char *tab_uuid;
    char *workspace_uuid;
    char *opener_tab_uuid;
    GtkWidget *offscreen_win;
    WebKitWebView *web_view;
    char *pending_restore_scroll_js;
} SSTabEntry;

typedef struct {
    uint64_t req_id;
} SSAsyncReqCtx;

static GMainLoop *g_main_loop = NULL;
static GHashTable *g_workspaces = NULL;
static GHashTable *g_tabs = NULL;
static guint g_sigint_source = 0;
static guint g_sigterm_source = 0;

static const char *SS_LINUX_USER_AGENT =
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/135.0.0.0 Safari/537.36";

static char *make_tab_key(uint64_t window_id, const char *tab_uuid) {
    return g_strdup_printf("%" G_GUINT64_FORMAT ":%s", window_id, tab_uuid ? tab_uuid : "");
}

static void free_workspace_context(gpointer data) {
    SSWorkspaceContext *ws = (SSWorkspaceContext *)data;
    if (ws == NULL) {
        return;
    }
    if (ws->web_context != NULL) {
        g_object_unref(ws->web_context);
        ws->web_context = NULL;
    }
    if (ws->data_manager != NULL) {
        g_object_unref(ws->data_manager);
        ws->data_manager = NULL;
    }
    g_free(ws->workspace_uuid);
    g_free(ws);
}

static void free_tab_entry(gpointer data) {
    SSTabEntry *entry = (SSTabEntry *)data;
    if (entry == NULL) {
        return;
    }
    if (entry->web_view != NULL) {
        g_signal_handlers_disconnect_by_data(entry->web_view, entry);
        entry->web_view = NULL;
    }
    if (entry->offscreen_win != NULL) {
        gtk_widget_destroy(entry->offscreen_win);
        entry->offscreen_win = NULL;
    }
    g_free(entry->pending_restore_scroll_js);
    g_free(entry->opener_tab_uuid);
    g_free(entry->workspace_uuid);
    g_free(entry->tab_uuid);
    g_free(entry);
}

static gboolean on_idle_tick_cb(gpointer user_data) {
    (void)user_data;
    ss_linux_rust_on_idle_tick();
    return G_SOURCE_REMOVE;
}

static gboolean on_timer_tick_cb(gpointer user_data) {
    uint64_t *id_ptr = (uint64_t *)user_data;
    uint64_t timer_id = id_ptr != NULL ? *id_ptr : 0;
    g_free(id_ptr);
    ss_linux_rust_on_timer_tick(timer_id);
    return G_SOURCE_REMOVE;
}

static gboolean on_unix_signal_cb(gpointer user_data) {
    int signum = GPOINTER_TO_INT(user_data);
    ss_linux_rust_on_unix_signal(signum);
    return G_SOURCE_REMOVE;
}

static void emit_webview_state(SSTabEntry *entry) {
    if (entry == NULL || entry->web_view == NULL) {
        return;
    }
    const char *uri = webkit_web_view_get_uri(entry->web_view);
    const char *title = webkit_web_view_get_title(entry->web_view);
    int is_loading = webkit_web_view_is_loading(entry->web_view) ? 1 : 0;
    int can_back = webkit_web_view_can_go_back(entry->web_view) ? 1 : 0;
    int can_fwd = webkit_web_view_can_go_forward(entry->web_view) ? 1 : 0;
    ss_linux_rust_on_webview_state(
        entry->window_id,
        entry->tab_uuid,
        uri,
        title,
        is_loading,
        can_back,
        can_fwd);
}

static void on_restore_scroll_eval_done(
    GObject *source_object, GAsyncResult *res, gpointer user_data) {
    (void)user_data;
    GError *err = NULL;
    JSCValue *val = webkit_web_view_evaluate_javascript_finish(
        WEBKIT_WEB_VIEW(source_object), res, &err);
    if (err != NULL) {
        g_error_free(err);
    }
    if (val != NULL) {
        g_object_unref(val);
    }
}

static void on_load_changed_cb(
    WebKitWebView *web_view, WebKitLoadEvent load_event, gpointer user_data) {
    SSTabEntry *entry = (SSTabEntry *)user_data;
    if (entry == NULL) {
        return;
    }
    emit_webview_state(entry);
    if (load_event == WEBKIT_LOAD_FINISHED && entry->pending_restore_scroll_js != NULL) {
        char *script = entry->pending_restore_scroll_js;
        entry->pending_restore_scroll_js = NULL;
        webkit_web_view_evaluate_javascript(
            web_view, script, -1, NULL, NULL, NULL, on_restore_scroll_eval_done, NULL);
        g_free(script);
    }
}

static void on_notify_state_cb(
    GObject *object, GParamSpec *pspec, gpointer user_data) {
    (void)object;
    (void)pspec;
    SSTabEntry *entry = (SSTabEntry *)user_data;
    emit_webview_state(entry);
}

static void on_close_cb(WebKitWebView *web_view, gpointer user_data) {
    (void)web_view;
    SSTabEntry *entry = (SSTabEntry *)user_data;
    if (entry == NULL) {
        return;
    }
    uint64_t win_id = entry->window_id;
    char *tab_uuid = g_strdup(entry->tab_uuid);
    char *opener_uuid = entry->opener_tab_uuid != NULL ? g_strdup(entry->opener_tab_uuid) : NULL;
    ss_linux_rust_on_close_related_tab(win_id, tab_uuid, opener_uuid);
    g_free(tab_uuid);
    g_free(opener_uuid);
}

static GtkWidget *on_create_cb(
    WebKitWebView *web_view, WebKitNavigationAction *navigation_action, gpointer user_data) {
    SSTabEntry *opener = (SSTabEntry *)user_data;
    if (opener == NULL || web_view == NULL || g_tabs == NULL) {
        return NULL;
    }
    const char *uri = "";
    if (navigation_action != NULL) {
        WebKitURIRequest *req = webkit_navigation_action_get_request(navigation_action);
        const char *req_uri = req != NULL ? webkit_uri_request_get_uri(req) : NULL;
        if (req_uri != NULL) {
            uri = req_uri;
        }
    }
    char *child_tab_uuid =
        ss_linux_rust_on_create_related_tab(opener->window_id, opener->tab_uuid, uri);
    if (child_tab_uuid == NULL || child_tab_uuid[0] == '\0') {
        if (child_tab_uuid != NULL) {
            ss_linux_rust_free_cstr(child_tab_uuid);
        }
        return NULL;
    }

    int width = 1280;
    int height = 800;
    GtkWidget *offscreen_win = gtk_offscreen_window_new();
    gtk_window_set_default_size(GTK_WINDOW(offscreen_win), width, height);
    gtk_widget_set_size_request(offscreen_win, width, height);

    WebKitWebView *child_view =
        WEBKIT_WEB_VIEW(webkit_web_view_new_with_related_view(web_view));
    gtk_widget_set_size_request(GTK_WIDGET(child_view), width, height);

    WebKitSettings *settings = webkit_web_view_get_settings(child_view);
    if (settings != NULL) {
        webkit_settings_set_hardware_acceleration_policy(
            settings, WEBKIT_HARDWARE_ACCELERATION_POLICY_NEVER);
        webkit_settings_set_enable_javascript(settings, TRUE);
        webkit_settings_set_user_agent(settings, SS_LINUX_USER_AGENT);
    }

    SSTabEntry *child = g_new0(SSTabEntry, 1);
    child->window_id = opener->window_id;
    child->tab_uuid = g_strdup(child_tab_uuid);
    child->workspace_uuid = g_strdup(opener->workspace_uuid);
    child->opener_tab_uuid = g_strdup(opener->tab_uuid);
    child->offscreen_win = offscreen_win;
    child->web_view = child_view;
    ss_linux_rust_free_cstr(child_tab_uuid);

    g_signal_connect(child_view, "load-changed", G_CALLBACK(on_load_changed_cb), child);
    g_signal_connect(child_view, "notify::uri", G_CALLBACK(on_notify_state_cb), child);
    g_signal_connect(child_view, "notify::title", G_CALLBACK(on_notify_state_cb), child);
    g_signal_connect(child_view, "notify::is-loading", G_CALLBACK(on_notify_state_cb), child);
    g_signal_connect(child_view, "create", G_CALLBACK(on_create_cb), child);
    g_signal_connect(child_view, "close", G_CALLBACK(on_close_cb), child);

    gtk_container_add(GTK_CONTAINER(offscreen_win), GTK_WIDGET(child_view));
    gtk_widget_show_all(offscreen_win);

    char *key = make_tab_key(child->window_id, child->tab_uuid);
    g_hash_table_insert(g_tabs, key, child);

    /* Let WebKit navigate the related view directly so window.opener stays intact. */
    return GTK_WIDGET(child_view);
}

static SSWorkspaceContext *get_or_create_workspace_context(
    const char *workspace_uuid,
    const char *data_dir,
    const char *cache_dir,
    const char *cookie_sqlite_path) {
    if (g_workspaces == NULL || workspace_uuid == NULL || workspace_uuid[0] == '\0') {
        return NULL;
    }
    SSWorkspaceContext *existing =
        (SSWorkspaceContext *)g_hash_table_lookup(g_workspaces, workspace_uuid);
    if (existing != NULL) {
        return existing;
    }

    if (data_dir != NULL && data_dir[0] != '\0') {
        g_mkdir_with_parents(data_dir, 0700);
    }
    if (cache_dir != NULL && cache_dir[0] != '\0') {
        g_mkdir_with_parents(cache_dir, 0700);
    }

    WebKitWebsiteDataManager *mgr = webkit_website_data_manager_new(
        "base-data-directory",
        data_dir,
        "base-cache-directory",
        cache_dir,
        NULL);
    if (mgr == NULL) {
        return NULL;
    }

    if (cookie_sqlite_path != NULL && cookie_sqlite_path[0] != '\0') {
        WebKitCookieManager *cm = webkit_website_data_manager_get_cookie_manager(mgr);
        if (cm != NULL) {
            webkit_cookie_manager_set_persistent_storage(
                cm, cookie_sqlite_path, WEBKIT_COOKIE_PERSISTENT_STORAGE_SQLITE);
        }
    }

    WebKitWebContext *ctx = webkit_web_context_new_with_website_data_manager(mgr);
    if (ctx == NULL) {
        g_object_unref(mgr);
        return NULL;
    }

    SSWorkspaceContext *ws = g_new0(SSWorkspaceContext, 1);
    ws->workspace_uuid = g_strdup(workspace_uuid);
    ws->data_manager = mgr;
    ws->web_context = ctx;
    g_hash_table_insert(g_workspaces, g_strdup(workspace_uuid), ws);
    return ws;
}

static SSTabEntry *lookup_tab(uint64_t window_id, const char *tab_uuid) {
    if (g_tabs == NULL || tab_uuid == NULL) {
        return NULL;
    }
    char *key = make_tab_key(window_id, tab_uuid);
    SSTabEntry *entry = (SSTabEntry *)g_hash_table_lookup(g_tabs, key);
    g_free(key);
    return entry;
}

int ss_linux_gtk_init(void) {
    if (!gtk_init_check(NULL, NULL)) {
        return 0;
    }
    /*
     * GDK Broadway defaults to gtk-xft-dpi = -1, which breaks WebKit viewport sizing
     * (negative innerWidth and getBoundingClientRect). Setting 96 * 1024 yields exact 1:1 DPI.
     */
    GtkSettings *settings = gtk_settings_get_default();
    if (settings != NULL) {
        g_object_set(settings, "gtk-xft-dpi", (gint)(96 * 1024), NULL);
    }

    if (g_workspaces == NULL) {
        g_workspaces = g_hash_table_new_full(
            g_str_hash, g_str_equal, g_free, free_workspace_context);
    }
    if (g_tabs == NULL) {
        g_tabs = g_hash_table_new_full(
            g_str_hash, g_str_equal, g_free, free_tab_entry);
    }
    if (g_main_loop == NULL) {
        g_main_loop = g_main_loop_new(NULL, FALSE);
    }
    if (g_sigint_source == 0) {
        g_sigint_source =
            g_unix_signal_add(SIGINT, on_unix_signal_cb, GINT_TO_POINTER(SIGINT));
    }
    if (g_sigterm_source == 0) {
        g_sigterm_source =
            g_unix_signal_add(SIGTERM, on_unix_signal_cb, GINT_TO_POINTER(SIGTERM));
    }
    return 1;
}

void ss_linux_main_loop_run(void) {
    if (g_main_loop != NULL) {
        g_main_loop_run(g_main_loop);
    }
}

void ss_linux_main_loop_quit(void) {
    if (g_main_loop != NULL && g_main_loop_is_running(g_main_loop)) {
        g_main_loop_quit(g_main_loop);
    }
}

void ss_linux_schedule_idle_tick(void) {
    g_idle_add(on_idle_tick_cb, NULL);
}

void ss_linux_schedule_timer(uint64_t timer_id, uint32_t delay_ms) {
    uint64_t *id_ptr = g_new(uint64_t, 1);
    *id_ptr = timer_id;
    g_timeout_add(delay_ms, on_timer_tick_cb, id_ptr);
}

void ss_linux_cleanup_all(void) {
    if (g_sigint_source != 0) {
        g_source_remove(g_sigint_source);
        g_sigint_source = 0;
    }
    if (g_sigterm_source != 0) {
        g_source_remove(g_sigterm_source);
        g_sigterm_source = 0;
    }
    if (g_tabs != NULL) {
        g_hash_table_destroy(g_tabs);
        g_tabs = NULL;
    }
    if (g_workspaces != NULL) {
        g_hash_table_destroy(g_workspaces);
        g_workspaces = NULL;
    }
    if (g_main_loop != NULL) {
        g_main_loop_unref(g_main_loop);
        g_main_loop = NULL;
    }
}

int ss_linux_spawn_or_restore_tab(const SSLinuxSpawnTabParams *params) {
    if (params == NULL || params->tab_uuid == NULL || params->workspace_uuid == NULL) {
        return 0;
    }
    if (lookup_tab(params->window_id, params->tab_uuid) != NULL) {
        return 1;
    }

    SSWorkspaceContext *ws = get_or_create_workspace_context(
        params->workspace_uuid,
        params->data_dir,
        params->cache_dir,
        params->cookie_sqlite_path);
    if (ws == NULL) {
        return 0;
    }

    int width = params->viewport_width > 0 ? params->viewport_width : 1280;
    int height = params->viewport_height > 0 ? params->viewport_height : 800;

    GtkWidget *offscreen_win = gtk_offscreen_window_new();
    gtk_window_set_default_size(GTK_WINDOW(offscreen_win), width, height);
    gtk_widget_set_size_request(offscreen_win, width, height);

    WebKitWebView *web_view =
        WEBKIT_WEB_VIEW(webkit_web_view_new_with_context(ws->web_context));
    gtk_widget_set_size_request(GTK_WIDGET(web_view), width, height);

    WebKitSettings *settings = webkit_web_view_get_settings(web_view);
    if (settings != NULL) {
        webkit_settings_set_hardware_acceleration_policy(
            settings, WEBKIT_HARDWARE_ACCELERATION_POLICY_NEVER);
        webkit_settings_set_enable_javascript(settings, TRUE);
        webkit_settings_set_user_agent(settings, SS_LINUX_USER_AGENT);
    }

    SSTabEntry *entry = g_new0(SSTabEntry, 1);
    entry->window_id = params->window_id;
    entry->tab_uuid = g_strdup(params->tab_uuid);
    entry->workspace_uuid = g_strdup(params->workspace_uuid);
    entry->offscreen_win = offscreen_win;
    entry->web_view = web_view;
    if (params->scroll_x > 0.0 || params->scroll_y > 0.0) {
        entry->pending_restore_scroll_js = g_strdup_printf(
            "window.scrollTo(%f, %f);", params->scroll_x, params->scroll_y);
    }

    g_signal_connect(web_view, "load-changed", G_CALLBACK(on_load_changed_cb), entry);
    g_signal_connect(web_view, "notify::uri", G_CALLBACK(on_notify_state_cb), entry);
    g_signal_connect(web_view, "notify::title", G_CALLBACK(on_notify_state_cb), entry);
    g_signal_connect(web_view, "notify::is-loading", G_CALLBACK(on_notify_state_cb), entry);
    g_signal_connect(web_view, "create", G_CALLBACK(on_create_cb), entry);
    g_signal_connect(web_view, "close", G_CALLBACK(on_close_cb), entry);

    gtk_container_add(GTK_CONTAINER(offscreen_win), GTK_WIDGET(web_view));
    gtk_widget_show_all(offscreen_win);

    char *key = make_tab_key(params->window_id, params->tab_uuid);
    g_hash_table_insert(g_tabs, key, entry);

    if (params->url != NULL && params->url[0] != '\0') {
        webkit_web_view_load_uri(web_view, params->url);
    }
    return 1;
}

void ss_linux_destroy_tab(uint64_t window_id, const char *tab_uuid) {
    if (g_tabs == NULL || tab_uuid == NULL) {
        return;
    }
    char *key = make_tab_key(window_id, tab_uuid);
    g_hash_table_remove(g_tabs, key);
    g_free(key);
}

void ss_linux_webview_navigate(uint64_t window_id, const char *tab_uuid, const char *url) {
    SSTabEntry *entry = lookup_tab(window_id, tab_uuid);
    if (entry != NULL && entry->web_view != NULL && url != NULL) {
        webkit_web_view_load_uri(entry->web_view, url);
    }
}

void ss_linux_webview_go_back(uint64_t window_id, const char *tab_uuid) {
    SSTabEntry *entry = lookup_tab(window_id, tab_uuid);
    if (entry != NULL && entry->web_view != NULL) {
        webkit_web_view_go_back(entry->web_view);
    }
}

void ss_linux_webview_go_forward(uint64_t window_id, const char *tab_uuid) {
    SSTabEntry *entry = lookup_tab(window_id, tab_uuid);
    if (entry != NULL && entry->web_view != NULL) {
        webkit_web_view_go_forward(entry->web_view);
    }
}

void ss_linux_webview_reload(uint64_t window_id, const char *tab_uuid) {
    SSTabEntry *entry = lookup_tab(window_id, tab_uuid);
    if (entry != NULL && entry->web_view != NULL) {
        webkit_web_view_reload(entry->web_view);
    }
}

void ss_linux_webview_stop(uint64_t window_id, const char *tab_uuid) {
    SSTabEntry *entry = lookup_tab(window_id, tab_uuid);
    if (entry != NULL && entry->web_view != NULL) {
        webkit_web_view_stop_loading(entry->web_view);
    }
}

char *ss_linux_webview_live_url_copy(uint64_t window_id, const char *tab_uuid) {
    SSTabEntry *entry = lookup_tab(window_id, tab_uuid);
    if (entry == NULL || entry->web_view == NULL) {
        return NULL;
    }
    const char *uri = webkit_web_view_get_uri(entry->web_view);
    if (uri == NULL) {
        return NULL;
    }
    return g_strdup(uri);
}

int ss_linux_webview_is_loading(uint64_t window_id, const char *tab_uuid) {
    SSTabEntry *entry = lookup_tab(window_id, tab_uuid);
    if (entry == NULL || entry->web_view == NULL) {
        return 0;
    }
    return webkit_web_view_is_loading(entry->web_view) ? 1 : 0;
}

void ss_linux_free_cstr(char *ptr) {
    g_free(ptr);
}

static void on_eval_js_cb(
    GObject *source_object, GAsyncResult *res, gpointer user_data) {
    SSAsyncReqCtx *ctx = (SSAsyncReqCtx *)user_data;
    uint64_t req_id = ctx != NULL ? ctx->req_id : 0;
    g_free(ctx);

    GError *err = NULL;
    JSCValue *val = webkit_web_view_evaluate_javascript_finish(
        WEBKIT_WEB_VIEW(source_object), res, &err);
    if (err != NULL) {
        ss_linux_rust_on_eval_js_done(
            req_id, 0, err->message != NULL ? err->message : "JS evaluation failed");
        g_error_free(err);
        if (val != NULL) {
            g_object_unref(val);
        }
        return;
    }
    if (val == NULL) {
        ss_linux_rust_on_eval_js_done(req_id, 1, "null");
        return;
    }
    if (jsc_value_is_string(val)) {
        char *str = jsc_value_to_string(val);
        ss_linux_rust_on_eval_js_done(req_id, 1, str != NULL ? str : "");
        g_free(str);
    } else if (jsc_value_is_undefined(val) || jsc_value_is_null(val)) {
        ss_linux_rust_on_eval_js_done(req_id, 1, "null");
    } else {
        char *json = jsc_value_to_json(val, 0);
        ss_linux_rust_on_eval_js_done(req_id, 1, json != NULL ? json : "null");
        g_free(json);
    }
    g_object_unref(val);
}

void ss_linux_webview_eval_js_async(
    uint64_t req_id, uint64_t window_id, const char *tab_uuid, const char *script) {
    SSTabEntry *entry = lookup_tab(window_id, tab_uuid);
    if (entry == NULL || entry->web_view == NULL || script == NULL) {
        ss_linux_rust_on_eval_js_done(req_id, 0, "tab webview not found");
        return;
    }
    SSAsyncReqCtx *ctx = g_new(SSAsyncReqCtx, 1);
    ctx->req_id = req_id;
    webkit_web_view_evaluate_javascript(
        entry->web_view, script, -1, NULL, NULL, NULL, on_eval_js_cb, ctx);
}

static cairo_status_t write_png_to_byte_array(
    void *closure, const unsigned char *data, unsigned int length) {
    GByteArray *arr = (GByteArray *)closure;
    if (arr == NULL || (data == NULL && length > 0)) {
        return CAIRO_STATUS_WRITE_ERROR;
    }
    if (length > 0) {
        g_byte_array_append(arr, data, length);
    }
    return CAIRO_STATUS_SUCCESS;
}

static void on_snapshot_cb(
    GObject *source_object, GAsyncResult *res, gpointer user_data) {
    SSAsyncReqCtx *ctx = (SSAsyncReqCtx *)user_data;
    uint64_t req_id = ctx != NULL ? ctx->req_id : 0;
    g_free(ctx);

    GError *err = NULL;
    cairo_surface_t *surface = webkit_web_view_get_snapshot_finish(
        WEBKIT_WEB_VIEW(source_object), res, &err);
    if (err != NULL || surface == NULL) {
        const char *msg =
            (err != NULL && err->message != NULL) ? err->message : "snapshot returned null surface";
        ss_linux_rust_on_snapshot_png_done(req_id, 0, NULL, 0, msg);
        if (err != NULL) {
            g_error_free(err);
        }
        if (surface != NULL) {
            cairo_surface_destroy(surface);
        }
        return;
    }

    GByteArray *arr = g_byte_array_new();
    cairo_status_t status =
        cairo_surface_write_to_png_stream(surface, write_png_to_byte_array, arr);
    cairo_surface_destroy(surface);

    if (status != CAIRO_STATUS_SUCCESS) {
        g_byte_array_unref(arr);
        ss_linux_rust_on_snapshot_png_done(
            req_id, 0, NULL, 0, "failed to encode snapshot surface as PNG");
        return;
    }

    ss_linux_rust_on_snapshot_png_done(req_id, 1, arr->data, arr->len, NULL);
    g_byte_array_unref(arr);
}

void ss_linux_webview_snapshot_png_async(
    uint64_t req_id, uint64_t window_id, const char *tab_uuid) {
    SSTabEntry *entry = lookup_tab(window_id, tab_uuid);
    if (entry == NULL || entry->web_view == NULL) {
        ss_linux_rust_on_snapshot_png_done(req_id, 0, NULL, 0, "tab webview not found");
        return;
    }
    SSAsyncReqCtx *ctx = g_new(SSAsyncReqCtx, 1);
    ctx->req_id = req_id;
    webkit_web_view_get_snapshot(
        entry->web_view,
        WEBKIT_SNAPSHOT_REGION_VISIBLE,
        WEBKIT_SNAPSHOT_OPTIONS_NONE,
        NULL,
        on_snapshot_cb,
        ctx);
}

static GdkPixbuf *ensure_rgb24_pixbuf(GdkPixbuf *src) {
    if (src == NULL || !gdk_pixbuf_get_has_alpha(src)) {
        return src;
    }
    int w = gdk_pixbuf_get_width(src);
    int h = gdk_pixbuf_get_height(src);
    GdkPixbuf *rgb = gdk_pixbuf_new(GDK_COLORSPACE_RGB, FALSE, 8, w, h);
    if (rgb == NULL) {
        return src;
    }
    int src_stride = gdk_pixbuf_get_rowstride(src);
    int dst_stride = gdk_pixbuf_get_rowstride(rgb);
    const guchar *src_pixels = gdk_pixbuf_read_pixels(src);
    guchar *dst_pixels = gdk_pixbuf_get_pixels(rgb);
    for (int y = 0; y < h; y++) {
        const guchar *s = src_pixels + (size_t)y * (size_t)src_stride;
        guchar *d = dst_pixels + (size_t)y * (size_t)dst_stride;
        for (int x = 0; x < w; x++) {
            d[x * 3 + 0] = s[x * 4 + 0];
            d[x * 3 + 1] = s[x * 4 + 1];
            d[x * 3 + 2] = s[x * 4 + 2];
        }
    }
    g_object_unref(src);
    return rgb;
}

static void on_snapshot_jpeg_cb(
    GObject *source_object, GAsyncResult *res, gpointer user_data) {
    SSAsyncReqCtx *ctx = (SSAsyncReqCtx *)user_data;
    uint64_t req_id = ctx != NULL ? ctx->req_id : 0;
    g_free(ctx);

    GError *err = NULL;
    cairo_surface_t *surface = webkit_web_view_get_snapshot_finish(
        WEBKIT_WEB_VIEW(source_object), res, &err);
    if (err != NULL || surface == NULL) {
        const char *msg =
            (err != NULL && err->message != NULL) ? err->message : "snapshot returned null surface";
        ss_linux_rust_on_snapshot_jpeg_done(req_id, 0, NULL, 0, msg);
        if (err != NULL) {
            g_error_free(err);
        }
        if (surface != NULL) {
            cairo_surface_destroy(surface);
        }
        return;
    }

    int width = cairo_image_surface_get_width(surface);
    int height = cairo_image_surface_get_height(surface);
    if (width <= 0 || height <= 0) {
        cairo_surface_destroy(surface);
        ss_linux_rust_on_snapshot_jpeg_done(
            req_id, 0, NULL, 0, "snapshot surface has invalid dimensions");
        return;
    }

    GdkPixbuf *pixbuf = ensure_rgb24_pixbuf(gdk_pixbuf_get_from_surface(surface, 0, 0, width, height));
    cairo_surface_destroy(surface);
    if (pixbuf == NULL) {
        ss_linux_rust_on_snapshot_jpeg_done(
            req_id, 0, NULL, 0, "failed to convert snapshot surface to GdkPixbuf");
        return;
    }

    gchar *jpeg_buf = NULL;
    gsize jpeg_len = 0;
    GError *save_err = NULL;
    gboolean ok = gdk_pixbuf_save_to_buffer(
        pixbuf, &jpeg_buf, &jpeg_len, "jpeg", &save_err, "quality", "82", NULL);
    g_object_unref(pixbuf);

    if (!ok || jpeg_buf == NULL || jpeg_len == 0) {
        const char *msg = (save_err != NULL && save_err->message != NULL)
                              ? save_err->message
                              : "failed to encode snapshot as JPEG";
        ss_linux_rust_on_snapshot_jpeg_done(req_id, 0, NULL, 0, msg);
        if (save_err != NULL) {
            g_error_free(save_err);
        }
        g_free(jpeg_buf);
        return;
    }

    ss_linux_rust_on_snapshot_jpeg_done(req_id, 1, (const uint8_t *)jpeg_buf, (size_t)jpeg_len, NULL);
    g_free(jpeg_buf);
}

void ss_linux_webview_snapshot_jpeg_async(
    uint64_t req_id, uint64_t window_id, const char *tab_uuid) {
    SSTabEntry *entry = lookup_tab(window_id, tab_uuid);
    if (entry == NULL || entry->web_view == NULL) {
        ss_linux_rust_on_snapshot_jpeg_done(req_id, 0, NULL, 0, "tab webview not found");
        return;
    }
    SSAsyncReqCtx *ctx = g_new(SSAsyncReqCtx, 1);
    ctx->req_id = req_id;
    webkit_web_view_get_snapshot(
        entry->web_view,
        WEBKIT_SNAPSHOT_REGION_VISIBLE,
        WEBKIT_SNAPSHOT_OPTIONS_NONE,
        NULL,
        on_snapshot_jpeg_cb,
        ctx);
}

static guint32 current_event_time_ms(void) {
    gint64 ms = g_get_monotonic_time() / 1000;
    guint32 t = (guint32)(ms & 0xFFFFFFFFu);
    return t == 0 ? 1u : t;
}

static GdkWindow *ensure_webview_input_window(SSTabEntry *entry, gboolean grab_focus) {
    if (entry == NULL || entry->web_view == NULL) {
        return NULL;
    }
    GtkWidget *widget = GTK_WIDGET(entry->web_view);
    if (!gtk_widget_get_realized(widget)) {
        if (entry->offscreen_win != NULL) {
            gtk_widget_show_all(entry->offscreen_win);
        }
        gtk_widget_realize(widget);
    }
    GdkWindow *gdk_win = gtk_widget_get_window(widget);
    if (gdk_win == NULL) {
        return NULL;
    }
    if (grab_focus) {
        gtk_widget_set_can_focus(widget, TRUE);
        gtk_widget_grab_focus(widget);
        if (entry->offscreen_win != NULL &&
            !gtk_window_has_toplevel_focus(GTK_WINDOW(entry->offscreen_win))) {
            GdkWindow *top_win = gtk_widget_get_window(entry->offscreen_win);
            if (top_win != NULL) {
                GdkEvent *fev = gdk_event_new(GDK_FOCUS_CHANGE);
                fev->focus_change.window = (GdkWindow *)g_object_ref(top_win);
                fev->focus_change.send_event = TRUE;
                fev->focus_change.in = TRUE;
                gtk_main_do_event(fev);
                gdk_event_free(fev);
            }
        }
    }
    return gdk_win;
}

static void dispatch_gdk_motion(
    GdkWindow *gdk_win, GdkDevice *pointer, double x, double y, guint32 time_ms) {
    GdkEvent *ev = gdk_event_new(GDK_MOTION_NOTIFY);
    ev->motion.window = (GdkWindow *)g_object_ref(gdk_win);
    ev->motion.send_event = TRUE;
    ev->motion.time = time_ms;
    ev->motion.x = x;
    ev->motion.y = y;
    ev->motion.x_root = x;
    ev->motion.y_root = y;
    ev->motion.state = 0;
    ev->motion.is_hint = FALSE;
    if (pointer != NULL) {
        ev->motion.device = pointer;
        gdk_event_set_source_device(ev, pointer);
    }
    gtk_main_do_event(ev);
    gdk_event_free(ev);
}

static void dispatch_gdk_button(
    GdkWindow *gdk_win,
    GdkDevice *pointer,
    GdkEventType type,
    double x,
    double y,
    guint gdk_button,
    guint state,
    guint32 time_ms) {
    GdkEvent *ev = gdk_event_new(type);
    ev->button.window = (GdkWindow *)g_object_ref(gdk_win);
    ev->button.send_event = TRUE;
    ev->button.time = time_ms;
    ev->button.x = x;
    ev->button.y = y;
    ev->button.x_root = x;
    ev->button.y_root = y;
    ev->button.button = gdk_button;
    ev->button.state = state;
    if (pointer != NULL) {
        ev->button.device = pointer;
        gdk_event_set_source_device(ev, pointer);
    }
    gtk_main_do_event(ev);
    gdk_event_free(ev);
}

/* kind: 0 = move, 1 = down, 2 = up, 3 = click; button: 0 = left, 1 = middle, 2 = right */
int ss_linux_webview_mouse_event(
    uint64_t window_id, const char *tab_uuid, int kind, double x, double y, int button) {
    SSTabEntry *entry = lookup_tab(window_id, tab_uuid);
    GdkWindow *gdk_win = ensure_webview_input_window(entry, kind != 0);
    if (gdk_win == NULL) {
        return 0;
    }
    GdkDisplay *display = gdk_window_get_display(gdk_win);
    GdkSeat *seat = display != NULL ? gdk_display_get_default_seat(display) : NULL;
    GdkDevice *pointer = seat != NULL ? gdk_seat_get_pointer(seat) : NULL;

    guint gdk_btn = (button == 1) ? 2u : ((button == 2) ? 3u : 1u);
    guint btn_mask =
        (gdk_btn == 2u) ? GDK_BUTTON2_MASK : ((gdk_btn == 3u) ? GDK_BUTTON3_MASK : GDK_BUTTON1_MASK);
    guint32 now = current_event_time_ms();

    if (kind == 0) {
        dispatch_gdk_motion(gdk_win, pointer, x, y, now);
    } else if (kind == 1) {
        dispatch_gdk_motion(gdk_win, pointer, x, y, now);
        dispatch_gdk_button(gdk_win, pointer, GDK_BUTTON_PRESS, x, y, gdk_btn, 0, now);
    } else if (kind == 2) {
        dispatch_gdk_button(gdk_win, pointer, GDK_BUTTON_RELEASE, x, y, gdk_btn, btn_mask, now);
    } else if (kind == 3) {
        dispatch_gdk_motion(gdk_win, pointer, x, y, now);
        dispatch_gdk_button(gdk_win, pointer, GDK_BUTTON_PRESS, x, y, gdk_btn, 0, now);
        dispatch_gdk_button(gdk_win, pointer, GDK_BUTTON_RELEASE, x, y, gdk_btn, btn_mask, now + 1u);
    } else {
        return 0;
    }
    return 1;
}

int ss_linux_webview_wheel_event(
    uint64_t window_id,
    const char *tab_uuid,
    double x,
    double y,
    double delta_x,
    double delta_y) {
    SSTabEntry *entry = lookup_tab(window_id, tab_uuid);
    GdkWindow *gdk_win = ensure_webview_input_window(entry, FALSE);
    if (gdk_win == NULL) {
        return 0;
    }
    GdkDisplay *display = gdk_window_get_display(gdk_win);
    GdkSeat *seat = display != NULL ? gdk_display_get_default_seat(display) : NULL;
    GdkDevice *pointer = seat != NULL ? gdk_seat_get_pointer(seat) : NULL;

    GdkEvent *ev = gdk_event_new(GDK_SCROLL);
    ev->scroll.window = (GdkWindow *)g_object_ref(gdk_win);
    ev->scroll.send_event = TRUE;
    ev->scroll.time = current_event_time_ms();
    ev->scroll.x = x;
    ev->scroll.y = y;
    ev->scroll.x_root = x;
    ev->scroll.y_root = y;
    ev->scroll.direction = GDK_SCROLL_SMOOTH;
    ev->scroll.delta_x = delta_x / 40.0;
    ev->scroll.delta_y = delta_y / 40.0;
    if (pointer != NULL) {
        ev->scroll.device = pointer;
        gdk_event_set_source_device(ev, pointer);
    }
    gtk_main_do_event(ev);
    gdk_event_free(ev);
    return 1;
}

static guint resolve_gdk_keyval(const char *key_name, guint16 *fallback_hwcode) {
    *fallback_hwcode = 0;
    if (key_name == NULL || key_name[0] == '\0') {
        return GDK_KEY_VoidSymbol;
    }
    if (strcmp(key_name, "Enter") == 0) {
        *fallback_hwcode = 36;
        return GDK_KEY_Return;
    }
    if (strcmp(key_name, "Tab") == 0) {
        *fallback_hwcode = 23;
        return GDK_KEY_Tab;
    }
    if (strcmp(key_name, "Backspace") == 0) {
        *fallback_hwcode = 22;
        return GDK_KEY_BackSpace;
    }
    if (strcmp(key_name, "Delete") == 0) {
        *fallback_hwcode = 119;
        return GDK_KEY_Delete;
    }
    if (strcmp(key_name, "Escape") == 0) {
        *fallback_hwcode = 9;
        return GDK_KEY_Escape;
    }
    if (strcmp(key_name, "ArrowLeft") == 0) {
        *fallback_hwcode = 113;
        return GDK_KEY_Left;
    }
    if (strcmp(key_name, "ArrowRight") == 0) {
        *fallback_hwcode = 114;
        return GDK_KEY_Right;
    }
    if (strcmp(key_name, "ArrowUp") == 0) {
        *fallback_hwcode = 111;
        return GDK_KEY_Up;
    }
    if (strcmp(key_name, "ArrowDown") == 0) {
        *fallback_hwcode = 116;
        return GDK_KEY_Down;
    }
    if (strcmp(key_name, "Home") == 0) {
        *fallback_hwcode = 110;
        return GDK_KEY_Home;
    }
    if (strcmp(key_name, "End") == 0) {
        *fallback_hwcode = 115;
        return GDK_KEY_End;
    }
    if (strcmp(key_name, "PageUp") == 0) {
        *fallback_hwcode = 112;
        return GDK_KEY_Page_Up;
    }
    if (strcmp(key_name, "PageDown") == 0) {
        *fallback_hwcode = 117;
        return GDK_KEY_Page_Down;
    }
    if (strcmp(key_name, " ") == 0) {
        *fallback_hwcode = 65;
        return GDK_KEY_space;
    }
    if (g_utf8_validate(key_name, -1, NULL) && g_utf8_strlen(key_name, -1) == 1) {
        gunichar ch = g_utf8_get_char(key_name);
        return gdk_unicode_to_keyval(ch);
    }
    return GDK_KEY_VoidSymbol;
}

int ss_linux_webview_key_event(
    uint64_t window_id,
    const char *tab_uuid,
    const char *key_name,
    int shift,
    int ctrl,
    int alt,
    int meta) {
    SSTabEntry *entry = lookup_tab(window_id, tab_uuid);
    GdkWindow *gdk_win = ensure_webview_input_window(entry, TRUE);
    if (gdk_win == NULL) {
        return 0;
    }
    guint16 hwcode = 0;
    guint keyval = resolve_gdk_keyval(key_name, &hwcode);
    if (keyval == 0 || keyval == GDK_KEY_VoidSymbol) {
        return 0;
    }

    GdkDisplay *display = gdk_window_get_display(gdk_win);
    GdkSeat *seat = display != NULL ? gdk_display_get_default_seat(display) : NULL;
    GdkDevice *keyboard = seat != NULL ? gdk_seat_get_keyboard(seat) : NULL;

    if (display != NULL) {
        GdkKeymap *keymap = gdk_keymap_get_for_display(display);
        if (keymap != NULL) {
            GdkKeymapKey *keys = NULL;
            gint n_keys = 0;
            if (gdk_keymap_get_entries_for_keyval(keymap, keyval, &keys, &n_keys) && n_keys > 0) {
                hwcode = (guint16)keys[0].keycode;
            }
            g_free(keys);
        }
    }

    guint state = 0;
    if (shift) state |= GDK_SHIFT_MASK;
    if (ctrl) state |= GDK_CONTROL_MASK;
    if (alt) state |= GDK_MOD1_MASK;
    if (meta) state |= GDK_SUPER_MASK;
    guint32 now = current_event_time_ms();

    for (int phase = 0; phase < 2; phase++) {
        GdkEvent *ev = gdk_event_new(phase == 0 ? GDK_KEY_PRESS : GDK_KEY_RELEASE);
        ev->key.window = (GdkWindow *)g_object_ref(gdk_win);
        ev->key.send_event = TRUE;
        ev->key.time = now + (guint32)phase;
        ev->key.state = state;
        ev->key.keyval = keyval;
        ev->key.hardware_keycode = hwcode;
        ev->key.group = 0;
        if (keyboard != NULL) {
            gdk_event_set_device(ev, keyboard);
            gdk_event_set_source_device(ev, keyboard);
        }
        gtk_main_do_event(ev);
        gdk_event_free(ev);
    }
    return 1;
}

typedef struct {
    WebKitWebsiteDataManager *mgr;
    char *workspace_uuid;
} SSClearWorkspaceCtx;

static void on_clear_workspace_data_cb(
    GObject *source_object, GAsyncResult *res, gpointer user_data) {
    WebKitWebsiteDataManager *mgr = WEBKIT_WEBSITE_DATA_MANAGER(source_object);
    SSClearWorkspaceCtx *ctx = (SSClearWorkspaceCtx *)user_data;
    GError *err = NULL;
    webkit_website_data_manager_clear_finish(mgr, res, &err);
    if (err != NULL) {
        g_error_free(err);
    }
    if (ctx != NULL) {
        if (ctx->mgr != NULL) {
            g_object_unref(ctx->mgr);
        }
        if (ctx->workspace_uuid != NULL) {
            ss_linux_rust_on_workspace_data_cleared(ctx->workspace_uuid);
            g_free(ctx->workspace_uuid);
        }
        g_free(ctx);
    }
}

void ss_linux_clear_workspace_data(const char *workspace_uuid) {
    if (workspace_uuid == NULL || workspace_uuid[0] == '\0') {
        return;
    }
    if (g_tabs != NULL) {
        GHashTableIter iter;
        gpointer key = NULL;
        gpointer value = NULL;
        g_hash_table_iter_init(&iter, g_tabs);
        while (g_hash_table_iter_next(&iter, &key, &value)) {
            SSTabEntry *entry = (SSTabEntry *)value;
            if (entry != NULL && entry->workspace_uuid != NULL &&
                strcmp(entry->workspace_uuid, workspace_uuid) == 0) {
                g_hash_table_iter_remove(&iter);
            }
        }
    }
    if (g_workspaces != NULL) {
        SSWorkspaceContext *ws =
            (SSWorkspaceContext *)g_hash_table_lookup(g_workspaces, workspace_uuid);
        if (ws != NULL && ws->data_manager != NULL) {
            SSClearWorkspaceCtx *ctx = g_new0(SSClearWorkspaceCtx, 1);
            ctx->mgr = (WebKitWebsiteDataManager *)g_object_ref(ws->data_manager);
            ctx->workspace_uuid = g_strdup(workspace_uuid);
            webkit_website_data_manager_clear(
                ws->data_manager,
                WEBKIT_WEBSITE_DATA_ALL,
                0,
                NULL,
                on_clear_workspace_data_cb,
                ctx);
        }
        g_hash_table_remove(g_workspaces, workspace_uuid);
    }
}
