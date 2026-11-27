// Tapo Control — Pebble Time Steel (basalt).
// Menu of Tapo plugs and lights, toggled through TP-Link's cloud.
// The phone side (PebbleKit JS) does all the cloud talking; this side is
// just the list. SELECT toggles. On a light, hold UP / DOWN to nudge
// brightness up / down in steps of 10.

#include <pebble.h>

#define MAX_DEVICES 20
#define REPLY_TIMEOUT_MS 10000
#define LONG_CLICK_DELAY_MS 500

typedef struct {
  char name[29];
  int32_t state;   // -1 unknown, 0 off, 1 on
  int32_t kind;    // 0 plug, 1 light
  int32_t bright;  // -1 unknown, else 0-100
  bool working;
} TapoDevice;

static Window *s_main_window;
static MenuLayer *s_menu_layer;
static Window *s_info_window;
static TextLayer *s_info_title_layer;
static TextLayer *s_info_body_layer;
static char s_info_title[32];
static char s_info_body[128];

static TapoDevice s_devices[MAX_DEVICES];
static int s_device_count = 0;
static int s_expected = -1;
static int s_received = 0;
static bool s_loading = true;
static bool s_busy = false;
static bool s_retried = false;
static AppTimer *s_reply_timer = NULL;

static void prv_send_list_request(void);
static void prv_cancel_reply_timer(void);
static void prv_reply_timeout(void *data);

// ---------- info window ----------

static void prv_show_info(const char *title, const char *body) {
  // Remember the text: the layers do not exist until the info window has
  // been pushed at least once, so set it on the layers only if they exist
  // and let prv_info_load pick it up otherwise.
  snprintf(s_info_title, sizeof(s_info_title), "%s", title);
  snprintf(s_info_body, sizeof(s_info_body), "%s", body);
  if (s_info_title_layer) {
    text_layer_set_text(s_info_title_layer, s_info_title);
  }
  if (s_info_body_layer) {
    text_layer_set_text(s_info_body_layer, s_info_body);
  }
  if (!window_stack_contains_window(s_info_window)) {
    window_stack_push(s_info_window, true);
  }
}

static void prv_hide_info(void) {
  if (window_stack_contains_window(s_info_window)) {
    window_stack_remove(s_info_window, true);
  }
}

static void prv_info_select_click(ClickRecognizerRef recognizer, void *context) {
  // SELECT on an info screen dismisses it and retries the list request,
  // so a failed first attempt (or newly entered credentials) recovers
  // without reopening the app.
  prv_hide_info();
  s_loading = true;
  s_retried = false;
  menu_layer_reload_data(s_menu_layer);
  prv_send_list_request();
}

static void prv_info_click_config_provider(void *context) {
  window_single_click_subscribe(BUTTON_ID_SELECT, prv_info_select_click);
}

static void prv_info_load(Window *window) {
  Layer *root = window_get_root_layer(window);
  GRect bounds = layer_get_bounds(root);

  window_set_click_config_provider(window, prv_info_click_config_provider);

  s_info_title_layer = text_layer_create(GRect(8, 24, bounds.size.w - 16, 30));
  text_layer_set_text_alignment(s_info_title_layer, GTextAlignmentCenter);
  text_layer_set_font(s_info_title_layer, fonts_get_system_font(FONT_KEY_GOTHIC_24_BOLD));
  layer_add_child(root, text_layer_get_layer(s_info_title_layer));

  s_info_body_layer = text_layer_create(GRect(10, 58, bounds.size.w - 20, 100));
  text_layer_set_text_alignment(s_info_body_layer, GTextAlignmentCenter);
  text_layer_set_font(s_info_body_layer, fonts_get_system_font(FONT_KEY_GOTHIC_18));
  text_layer_set_overflow_mode(s_info_body_layer, GTextOverflowModeWordWrap);
  layer_add_child(root, text_layer_get_layer(s_info_body_layer));

  text_layer_set_text(s_info_title_layer, s_info_title);
  text_layer_set_text(s_info_body_layer, s_info_body);
}

static void prv_info_unload(Window *window) {
  text_layer_destroy(s_info_title_layer);
  text_layer_destroy(s_info_body_layer);
  s_info_title_layer = NULL;
  s_info_body_layer = NULL;
}

// ---------- outgoing AppMessages ----------

static bool prv_outbox_begin(DictionaryIterator **out) {
  return app_message_outbox_begin(out) == APP_MSG_OK;
}

static void prv_send_list_request(void) {
  DictionaryIterator *out;
  AppMessageResult res = app_message_outbox_begin(&out);
  if (res != APP_MSG_OK) {
    APP_LOG(APP_LOG_LEVEL_ERROR, "outbox_begin failed: %d", (int)res);
    return;
  }
  dict_write_uint8(out, MESSAGE_KEY_REQ_LIST, 1);
  APP_LOG(APP_LOG_LEVEL_DEBUG, "sending REQ_LIST");
  app_message_outbox_send();
  prv_cancel_reply_timer();
  s_reply_timer = app_timer_register(REPLY_TIMEOUT_MS, prv_reply_timeout, NULL);
}

static void prv_send_toggle(int idx) {
  DictionaryIterator *out;
  if (!prv_outbox_begin(&out)) return;
  dict_write_int32(out, MESSAGE_KEY_TOGGLE, idx);
  app_message_outbox_send();
}

static void prv_send_brightness(int idx, int level) {
  DictionaryIterator *out;
  if (!prv_outbox_begin(&out)) return;
  dict_write_int32(out, MESSAGE_KEY_BRIGHT_IDX, idx);
  dict_write_int32(out, MESSAGE_KEY_BRIGHT_VAL, level);
  app_message_outbox_send();
}

static void prv_cancel_reply_timer(void) {
  if (s_reply_timer) {
    app_timer_cancel(s_reply_timer);
    s_reply_timer = NULL;
  }
}

static void prv_reply_timeout(void *data) {
  s_reply_timer = NULL;
  if (!s_loading) return;
  if (!s_retried) {
    // One automatic retry: the request sent at launch can go out before
    // the phone's JS is ready and be dropped. The JS is up by now, so
    // a second attempt usually gets through.
    s_retried = true;
    prv_send_list_request();
    return;
  }
  prv_show_info("No reply",
    "The phone did not answer. Check Bluetooth, then press Select to try again.");
}

// ---------- menu ----------

static uint16_t prv_num_sections(MenuLayer *menu_layer, void *data) {
  return 1;
}

static uint16_t prv_num_rows(MenuLayer *menu_layer, uint16_t section_index, void *data) {
  if (s_loading) return 1;
  return s_device_count;
}

static int16_t prv_header_height(MenuLayer *menu_layer, uint16_t section_index, void *data) {
  return 16;
}

static void prv_draw_header(GContext *ctx, const Layer *cell_layer,
                            uint16_t section_index, void *data) {
  menu_cell_basic_header_draw(ctx, cell_layer, "TAPO CONTROL");
}

static void prv_draw_row(GContext *ctx, const Layer *cell_layer,
                         MenuIndex *cell_index, void *data) {
  if (s_loading) {
    menu_cell_basic_draw(ctx, cell_layer, "Loading...",
                         "Talking to the cloud", NULL);
    return;
  }
  TapoDevice *d = &s_devices[cell_index->row];
  char sub[40];
  if (d->working) {
    snprintf(sub, sizeof(sub), "Working...");
  } else if (d->state < 0) {
    snprintf(sub, sizeof(sub), "...");
  } else if (d->kind == 1 && d->state == 1 && d->bright >= 0) {
    snprintf(sub, sizeof(sub), "On - %ld%%", (long)d->bright);
  } else {
    snprintf(sub, sizeof(sub), d->state ? "On" : "Off");
  }
  menu_cell_basic_draw(ctx, cell_layer, d->name, sub, NULL);
}

static void prv_select_click(MenuLayer *menu_layer, MenuIndex *cell_index, void *data) {
  if (s_loading) {
    // Retry the list request: the first one can go out before the phone's
    // JS is ready and be dropped, and the reply timer may have expired.
    prv_hide_info();
    s_retried = false;
    prv_send_list_request();
    return;
  }
  if (s_busy) return;
  int row = cell_index->row;
  if (row < 0 || row >= s_device_count) return;
  s_devices[row].working = true;
  s_busy = true;
  menu_layer_reload_data(s_menu_layer);
  prv_send_toggle(row);
}

static void prv_clear_working(void) {
  for (int i = 0; i < s_device_count; i++) s_devices[i].working = false;
  s_busy = false;
}

// ---------- clicks ----------
// MenuLayer's own click config is not used: this provider replicates its
// UP/DOWN/SELECT navigation so long-press UP/DOWN can drive brightness.

static void prv_up_click(ClickRecognizerRef recognizer, void *context) {
  if (s_loading) return;
  menu_layer_set_selected_next(s_menu_layer, true, MenuRowAlignCenter, true);
}

static void prv_down_click(ClickRecognizerRef recognizer, void *context) {
  if (s_loading) return;
  menu_layer_set_selected_next(s_menu_layer, false, MenuRowAlignCenter, true);
}

static void prv_select_click_handler(ClickRecognizerRef recognizer, void *context) {
  MenuIndex idx = menu_layer_get_selected_index(s_menu_layer);
  prv_select_click(s_menu_layer, &idx, NULL);
}

static void prv_brightness_long(ClickRecognizerRef recognizer, void *context, bool up) {
  if (s_loading || s_busy) return;
  MenuIndex idx = menu_layer_get_selected_index(s_menu_layer);
  int row = idx.row;
  if (row < 0 || row >= s_device_count) return;
  TapoDevice *d = &s_devices[row];
  if (d->kind != 1) return; // brightness only makes sense on lights
  int cur = d->bright < 0 ? 50 : (int)d->bright;
  int next = up ? cur + 10 : cur - 10;
  if (next > 100) next = 100;
  if (next < 10) next = 10;
  d->working = true;
  s_busy = true;
  menu_layer_reload_data(s_menu_layer);
  prv_send_brightness(row, next);
}

static void prv_up_long(ClickRecognizerRef recognizer, void *context) {
  prv_brightness_long(recognizer, context, true);
}

static void prv_down_long(ClickRecognizerRef recognizer, void *context) {
  prv_brightness_long(recognizer, context, false);
}

static void prv_click_config_provider(void *context) {
  window_single_click_subscribe(BUTTON_ID_UP, prv_up_click);
  window_single_click_subscribe(BUTTON_ID_DOWN, prv_down_click);
  window_single_click_subscribe(BUTTON_ID_SELECT, prv_select_click_handler);
  window_long_click_subscribe(BUTTON_ID_UP, LONG_CLICK_DELAY_MS, prv_up_long, NULL);
  window_long_click_subscribe(BUTTON_ID_DOWN, LONG_CLICK_DELAY_MS, prv_down_long, NULL);
}

// ---------- incoming AppMessages ----------

static void prv_inbox_received(DictionaryIterator *iter, void *context) {
  Tuple *t;
  APP_LOG(APP_LOG_LEVEL_DEBUG, "inbox received");

  if ((t = dict_find(iter, MESSAGE_KEY_ERROR)) != NULL) {
    prv_cancel_reply_timer();
    s_retried = false;
    prv_clear_working();
    menu_layer_reload_data(s_menu_layer);
    prv_show_info("Error", t->value->cstring);
    return;
  }
  if (dict_find(iter, MESSAGE_KEY_NOT_CONFIGURED) != NULL) {
    prv_cancel_reply_timer();
    s_retried = false;
    s_loading = false;
    prv_show_info("Not set up",
      "Open the Pebble app, go to Tapo Control settings, and enter your TP-Link account.");
    return;
  }
  if (dict_find(iter, MESSAGE_KEY_MFA_NEEDED) != NULL) {
    prv_cancel_reply_timer();
    s_retried = false;
    prv_show_info("MFA code needed",
      "TP-Link emailed you a code. Open Tapo Control settings in the Pebble app and enter it.");
    return;
  }
  if ((t = dict_find(iter, MESSAGE_KEY_LIST_COUNT)) != NULL) {
    prv_cancel_reply_timer();
    s_retried = false;
    prv_hide_info();
    s_expected = (int)t->value->int32;
    APP_LOG(APP_LOG_LEVEL_DEBUG, "LIST_COUNT %d", s_expected);
    s_received = 0;
    s_device_count = 0;
    if (s_expected == 0) {
      s_loading = false;
      prv_show_info("No devices",
        "No plugs or lights found on your TP-Link account.");
    } else {
      s_loading = true;
    }
    menu_layer_reload_data(s_menu_layer);
    return;
  }
  if ((t = dict_find(iter, MESSAGE_KEY_DEV_IDX)) != NULL) {
    int idx = (int)t->value->int32;
    if (idx < 0 || idx >= MAX_DEVICES) return;
    Tuple *name = dict_find(iter, MESSAGE_KEY_DEV_NAME);
    Tuple *state = dict_find(iter, MESSAGE_KEY_DEV_STATE);
    Tuple *kind = dict_find(iter, MESSAGE_KEY_DEV_KIND);
    Tuple *bright = dict_find(iter, MESSAGE_KEY_DEV_BRIGHT);
    if (name != NULL) {
      snprintf(s_devices[idx].name, sizeof(s_devices[idx].name), "%s",
               name->value->cstring);
    }
    if (state != NULL) s_devices[idx].state = state->value->int32;
    if (kind != NULL) s_devices[idx].kind = kind->value->int32;
    if (bright != NULL) s_devices[idx].bright = bright->value->int32;
    s_devices[idx].working = false;
    s_busy = false;
    if (idx >= s_device_count) s_device_count = idx + 1;
    s_received++;
    APP_LOG(APP_LOG_LEVEL_DEBUG, "DEV row idx=%d received=%d expected=%d loading=%d",
            idx, s_received, s_expected, (int)s_loading);
    if (s_expected > 0 && s_received >= s_expected) {
      s_loading = false;
      prv_hide_info();
    }
    menu_layer_reload_data(s_menu_layer);
    return;
  }
}

static void prv_inbox_dropped(AppMessageResult reason, void *context) {
  // A dropped message just means a row update is lost; the next refresh
  // fixes it. Nothing to show the user.
}

static void prv_outbox_failed(DictionaryIterator *iter, AppMessageResult reason,
                              void *context) {
  prv_clear_working();
  menu_layer_reload_data(s_menu_layer);
  prv_show_info("Error", "Could not reach the phone. Check Bluetooth.");
}

// ---------- window setup ----------

static void prv_main_load(Window *window) {
  Layer *root = window_get_root_layer(window);
  GRect bounds = layer_get_bounds(root);

  s_menu_layer = menu_layer_create(bounds);
  menu_layer_set_callbacks(s_menu_layer, NULL, (MenuLayerCallbacks) {
    .get_num_sections = prv_num_sections,
    .get_num_rows = prv_num_rows,
    .get_header_height = prv_header_height,
    .draw_header = prv_draw_header,
    .draw_row = prv_draw_row,
    .select_click = prv_select_click,
  });
  menu_layer_set_click_config_onto_window(s_menu_layer, window);
  layer_add_child(root, menu_layer_get_layer(s_menu_layer));

  // The menu layer installs its own click config above; replace it with
  // ours (same navigation, plus long-press brightness). Our provider
  // replicates MenuLayer's UP/DOWN/SELECT handling by hand.
  window_set_click_config_provider(window, prv_click_config_provider);

  prv_send_list_request();
}

static void prv_main_unload(Window *window) {
  menu_layer_destroy(s_menu_layer);
}

static void prv_init(void) {
  app_message_register_inbox_received(prv_inbox_received);
  app_message_register_inbox_dropped(prv_inbox_dropped);
  app_message_register_outbox_failed(prv_outbox_failed);
  app_message_open(512, 128);

  s_main_window = window_create();
  window_set_window_handlers(s_main_window, (WindowHandlers) {
    .load = prv_main_load,
    .unload = prv_main_unload,
  });
  window_stack_push(s_main_window, true);

  s_info_window = window_create();
  window_set_window_handlers(s_info_window, (WindowHandlers) {
    .load = prv_info_load,
    .unload = prv_info_unload,
  });
}

static void prv_deinit(void) {
  prv_cancel_reply_timer();
  window_destroy(s_info_window);
  window_destroy(s_main_window);
}

int main(void) {
  prv_init();
  app_event_loop();
  prv_deinit();
}
