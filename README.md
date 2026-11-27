# Tapo Control — for Pebble Time Steel

Turn TP-Link Tapo plugs and lights on/off from a Pebble Time Steel (basalt,
144×168). The watch talks to the phone; the phone talks **straight to
TP-Link's cloud** — there is no bridge, server, or intermediary app to run.

Scope is plugs and lights only. Tapo automations (Smart Actions, e.g. the
alarm button's enable/disable) are **not** included: no known API can
list, enable, or disable them — that toggle exists only in the Tapo app.

Built with Pebble SDK 4.44, in C + PebbleKit JS. Basalt only.

## How it works

```
Watch (C menu) --AppMessage--> Phone (PebbleKit JS) --HTTPS--> TP-Link cloud
```

The phone side is a pure-JS client for the unofficial TP-Link Cloud API V2
(same protocol as
[piekstra/tplink-cloud-api](https://github.com/piekstra/tplink-cloud-api),
Tapo path):

- Login at `https://n-wap.i.tplinkcloud.com`, HMAC-SHA1 signed requests
  (`TP-Link_Tapo_Android`, app version `3.4.451`). The signing keys are
  app-level constants from the Tapo Android app, not user secrets.
- The login response gives a regional host (`appServerUrl`) and a token.
  The token is cached and refreshed on expiry (`-20651`); a wrong
  password (`-20601`) or an MFA challenge (`-20677`) is reported to the
  watch as a plain error / MFA prompt.
- Device list via `getDeviceList`, filtered to plugs (models starting
  `P`, `HS`, `KP`, `EP`) and lights (models starting `L`, `KL`). Cameras
  and anything else are left out.
- On/off and state go through the passthrough endpoint as the generic
  IOT commands (`system.set_relay_state` / `system.get_sysinfo`), which
  the Tapo cloud translates for SMART devices.
- Brightness uses the device-native SMART command
  (`set_device_info` with `device_on` + `brightness`). This format is
  **not yet verified on a real bulb** — see Known limitations.

The MD5 / SHA-1 / HMAC-SHA1 / base64 / UUID code in `src/pkjs/index.js`
is hand-written in the source (no dependencies), because PebbleKit JS
has no Node `crypto`.

## Install

1. Take `tapo-control.pbw` and open it in the **Pebble** app on your
   phone (Share → open in Pebble). It installs to the watch.
2. In the Pebble app, open Tapo Control → **Settings**. That opens the
   config page, where you enter your TP-Link account email and password
   (and an MFA code if TP-Link asks for one).
3. The app lists your plugs and lights. SELECT toggles. On a light,
   hold UP / DOWN to nudge brightness ±10. If the list doesn't appear,
   press SELECT to retry.

The config page source is `docs/config.html`. Once this repo is on
GitHub Pages it lives at:

`https://bthompson91.github.io/pebble-tapo/config.html`

## Credentials

- Your TP-Link email and password live **only** in the Pebble phone
  app's `localStorage`, on your own phone, after you type them into the
  config page. They are sent only to TP-Link, over HTTPS.
- The password is **never** written into source, logs, or any file in
  this repo. The config page sends back `hasPassword: true` instead of
  the password, so a saved password is never echoed back to the page.
- Clearing saved credentials is on the config page (Clear button).

## Permissions

`package.json` declares two `Internet` permissions (manifest version 2,
the SDK 4.44 default). Without them the Pebble phone app blocks the JS
network requests — and the settings page itself would come up blank:

- `tplinkcloud.com` — the TP-Link cloud (covers the entry host and
  every regional `appServerUrl` host, since a domain covers its
  subdomains).
- `bthompson91.github.io` — the config page host.

## Files

- `tapo-control/` — the Pebble project (`package.json`, `wscript`,
  `src/c/main.c`, `src/pkjs/index.js`). `pebble build` writes
  `tapo-control/build/tapo-control.pbw`.
- `tapo-control.pbw` — the built app (copy of the build output, for
  sideloading without building).
- `docs/config.html` — the config page source (published to GitHub
  Pages; see above).
- `tests/tapo-test.js` — Node test harness for the JS: crypto vectors,
  request signing, and the full mocked flow (login → list → states →
  toggle → brightness, plus MFA, wrong password, no-credentials, and
  empty-list cases). Run with `node tests/tapo-test.js`.

## Build

```sh
pebble sdk install latest   # once; SDK 4.44
cd tapo-control && pebble build   # writes build/tapo-control.pbw
```

Note: the SDK toolchain ships without the execute bit on some installs —
if `pebble build` says `arm-none-eabi-gcc is not executable`, run
`chmod -R a+x ~/.local/share/pebble-sdk/SDKs/4.44/toolchain/`.

## Known limitations / not yet tested on real hardware

Everything below needs Brendan's real watch, TP-Link account, and
devices — none of it has run against the live cloud yet:

- **All real cloud calls**: login, device list, toggle, brightness.
  Verified only against mocked responses in `tests/tapo-test.js`.
- **Brightness command format**: `set_device_info` is the best-effort
  SMART format. If a real bulb ignores it, the fallback is the IOT
  bulb command
  (`smartlife.iot.smartbulb.lightingservice.transition_light_state`
  with `on_off` + `brightness`). The code has a comment marking the
  spot; the format is a one-line change.
- **MFA**: the flow is implemented (login `-20677` → watch shows
  "MFA code needed" → enter the code on the config page →
  `checkMFACodeAndLogin`), and the harness drives it with mocked
  responses, but it has not run against a real MFA challenge. 2FA
  status on the account is unknown.
- **Regional host TLS**: the entry host's certificate verifies against
  system CAs; a regional `appServerUrl` host's certificate has not
  been checked (it is the same `*.tplinkcloud.com` domain).
- **Unofficial API**: TP-Link does not publish this API. It can
  change or break without notice; the app reports cloud errors on the
  watch instead of failing silently.
- **Launch race**: the watch sends its list request as soon as the app
  opens, which can land before the phone's JS is ready (seen in the
  emulator: the first request is dropped). The app retries once
  automatically after 10 s, and SELECT retries any time while the list
  is loading, so it recovers on its own.

Emulator notes (basalt, SDK 4.44): the menu, the "Not set up" and
"No reply" states, the device list rendering, and the full
C → JS → C round trip (toggle → error reply) were verified in the
emulator. The emulator's phone simulator drops multi-key AppMessages
sent by the `pebble send-app-message` tool (single-key messages get
through); that is a tool/emulator quirk, not an app bug — the JS
sends multi-key dicts the normal way and they arrive fine.
