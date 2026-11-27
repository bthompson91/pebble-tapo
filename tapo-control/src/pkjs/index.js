// Tapo Control — PebbleKit JS.
// Talks straight to TP-Link's cloud (Cloud API V2) — no bridge, no server.
// Watch (C) <-> this JS <-> https://n-wap.i.tplinkcloud.com
// Port of the protocol in piekstra/tplink-cloud-api (Python):
//   V2 login + HMAC-SHA1 signing + Tapo passthrough.
// Credentials live only in this app's localStorage on the phone; they are
// sent only to TP-Link's servers over HTTPS. Nothing is logged.

var CONFIG_URL = 'https://bthompson91.github.io/pebble-tapo/config.html';

// ---- Tapo cloud constants (app-level, from the Tapo Android app) ----
var TAPO_HOST = 'https://n-wap.i.tplinkcloud.com';
var TAPO_APP_TYPE = 'TP-Link_Tapo_Android';
var TAPO_APP_NAME = 'TP-Link_Tapo_Android';
var TAPO_APP_VER = '3.4.451';
var TAPO_ACCESS_KEY = '4d11b6b9d5ea4d19a829adbb9714b057';
var TAPO_SECRET_KEY = '6ed7d97f3e73467f8a5bab90b577ba4c';
var SIGN_TIMESTAMP = '9999999999';

// V2 error codes (tplink-cloud-api client.py)
var ERR_MFA_REQUIRED = -20677;
var ERR_TOKEN_EXPIRED = -20651;
var ERR_REFRESH_TOKEN_EXPIRED = -20655;
var ERR_WRONG_CREDENTIALS = -20601;
var ERR_ACCOUNT_LOCKED = -20675;

// ---- storage keys (phone-side localStorage only) ----
var LS_EMAIL = 'tapo_email';
var LS_PASS = 'tapo_pass';
var LS_TOKEN = 'tapo_token';
var LS_REFRESH = 'tapo_refresh';
var LS_HOST = 'tapo_host';
var LS_TERM = 'tapo_term';

// ================= crypto (pure JS, no dependencies) =================

function utf8Bytes(str) {
  var bytes = [];
  for (var i = 0; i < str.length; i++) {
    var c = str.charCodeAt(i);
    if (c < 0x80) {
      bytes.push(c);
    } else if (c < 0x800) {
      bytes.push(0xC0 | (c >> 6), 0x80 | (c & 0x3F));
    } else if (c >= 0xD800 && c <= 0xDBFF && i + 1 < str.length) {
      var c2 = str.charCodeAt(i + 1);
      if (c2 >= 0xDC00 && c2 <= 0xDFFF) {
        var cp = 0x10000 + ((c - 0xD800) << 10) + (c2 - 0xDC00);
        bytes.push(0xF0 | (cp >> 18), 0x80 | ((cp >> 12) & 0x3F),
                   0x80 | ((cp >> 6) & 0x3F), 0x80 | (cp & 0x3F));
        i++;
      } else {
        bytes.push(0xE0 | (c >> 12), 0x80 | ((c >> 6) & 0x3F), 0x80 | (c & 0x3F));
      }
    } else {
      bytes.push(0xE0 | (c >> 12), 0x80 | ((c >> 6) & 0x3F), 0x80 | (c & 0x3F));
    }
  }
  return bytes;
}

function bytesToHex(bytes) {
  var h = '0123456789abcdef';
  var s = '';
  for (var i = 0; i < bytes.length; i++) {
    s += h[(bytes[i] >> 4) & 0xF] + h[bytes[i] & 0xF];
  }
  return s;
}

function base64Encode(bytes) {
  var chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
  var out = '';
  for (var i = 0; i < bytes.length; i += 3) {
    var b0 = bytes[i];
    var b1 = (i + 1 < bytes.length) ? bytes[i + 1] : 0;
    var b2 = (i + 2 < bytes.length) ? bytes[i + 2] : 0;
    out += chars[b0 >> 2];
    out += chars[((b0 & 3) << 4) | (b1 >> 4)];
    out += (i + 1 < bytes.length) ? chars[((b1 & 15) << 2) | (b2 >> 6)] : '=';
    out += (i + 2 < bytes.length) ? chars[b2 & 63] : '=';
  }
  return out;
}

function newUuid() {
  var h = '0123456789abcdef';
  var s = [];
  for (var i = 0; i < 36; i++) s[i] = h[Math.floor(Math.random() * 16)];
  s[14] = '4';
  s[19] = h[(parseInt(s[19], 16) & 0x3) | 0x8];
  s[8] = s[13] = s[18] = s[23] = '-';
  return s.join('');
}

// MD5 (RFC 1321), input/output are byte arrays.
function md5Bytes(input) {
  function addU(x, y) {
    var l = (x & 0xFFFF) + (y & 0xFFFF);
    var m = (x >> 16) + (y >> 16) + (l >> 16);
    return (m << 16) | (l & 0xFFFF);
  }
  function rol(n, c) { return (n << c) | (n >>> (32 - c)); }
  function cmn(q, a, b, x, s, t) {
    a = addU(a, addU(addU(q, x), t));
    return addU(rol(a, s), b);
  }
  function ff(a, b, c, d, x, s, t) { return cmn((b & c) | ((~b) & d), a, b, x, s, t); }
  function gg(a, b, c, d, x, s, t) { return cmn((b & d) | (c & (~d)), a, b, x, s, t); }
  function hh(a, b, c, d, x, s, t) { return cmn(b ^ c ^ d, a, b, x, s, t); }
  function ii(a, b, c, d, x, s, t) { return cmn(c ^ (b | (~d)), a, b, x, s, t); }

  var bytes = input.slice();
  var bitLen = input.length * 8;
  bytes.push(0x80);
  while (bytes.length % 64 !== 56) bytes.push(0);
  var lo = bitLen >>> 0;
  var hi = Math.floor(bitLen / 4294967296);
  for (var i = 0; i < 4; i++) bytes.push((lo >>> (i * 8)) & 0xFF);
  for (var j = 0; j < 4; j++) bytes.push((hi >>> (j * 8)) & 0xFF);

  var s = [7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
           5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
           4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
           6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21];
  var K = [];
  for (var n = 0; n < 64; n++) K[n] = Math.floor(Math.abs(Math.sin(n + 1)) * 4294967296);

  var a0 = 0x67452301, b0 = 0xEFCDAB89, c0 = 0x98BADCFE, d0 = 0x10325476;
  for (var off = 0; off < bytes.length; off += 64) {
    var M = [];
    for (var m = 0; m < 16; m++) {
      M[m] = bytes[off + m * 4] | (bytes[off + m * 4 + 1] << 8) |
             (bytes[off + m * 4 + 2] << 16) | (bytes[off + m * 4 + 3] << 24);
    }
    var A = a0, B = b0, C = c0, D = d0;
    for (var k = 0; k < 64; k++) {
      var F;
      if (k < 16) F = ff(A, B, C, D, M[k], s[k], K[k]);
      else if (k < 32) F = gg(A, B, C, D, M[(5 * k + 1) % 16], s[k], K[k]);
      else if (k < 48) F = hh(A, B, C, D, M[(3 * k + 5) % 16], s[k], K[k]);
      else F = ii(A, B, C, D, M[(7 * k) % 16], s[k], K[k]);
      var tmp = D; D = C; C = B; B = F; A = tmp;
    }
    a0 = addU(a0, A); b0 = addU(b0, B); c0 = addU(c0, C); d0 = addU(d0, D);
  }
  var out = [];
  [a0, b0, c0, d0].forEach(function (v) {
    for (var i = 0; i < 4; i++) out.push((v >>> (i * 8)) & 0xFF);
  });
  return out;
}

// SHA-1 (FIPS 180-1), input/output are byte arrays.
function sha1Bytes(input) {
  function rol(n, c) { return (n << c) | (n >>> (32 - c)); }
  var bytes = input.slice();
  var bitLen = input.length * 8;
  bytes.push(0x80);
  while (bytes.length % 64 !== 56) bytes.push(0);
  var hi = Math.floor(bitLen / 4294967296);
  var lo = bitLen >>> 0;
  for (var i = 3; i >= 0; i--) bytes.push((hi >>> (i * 8)) & 0xFF);
  for (var j = 3; j >= 0; j--) bytes.push((lo >>> (j * 8)) & 0xFF);

  var h0 = 0x67452301, h1 = 0xEFCDAB89, h2 = 0x98BADCFE, h3 = 0x10325476, h4 = 0xC3D2E1F0;
  for (var off = 0; off < bytes.length; off += 64) {
    var w = [];
    for (var t = 0; t < 16; t++) {
      w[t] = (bytes[off + t * 4] << 24) | (bytes[off + t * 4 + 1] << 16) |
             (bytes[off + t * 4 + 2] << 8) | bytes[off + t * 4 + 3];
    }
    for (var u = 16; u < 80; u++) w[u] = rol(w[u - 3] ^ w[u - 8] ^ w[u - 14] ^ w[u - 16], 1);
    var a = h0, b = h1, c = h2, d = h3, e = h4;
    for (var k = 0; k < 80; k++) {
      var f, kk;
      if (k < 20) { f = (b & c) | ((~b) & d); kk = 0x5A827999; }
      else if (k < 40) { f = b ^ c ^ d; kk = 0x6ED9EBA1; }
      else if (k < 60) { f = (b & c) | (b & d) | (c & d); kk = 0x8F1BBCDC; }
      else { f = b ^ c ^ d; kk = 0xCA62C1D6; }
      var temp = (rol(a, 5) + f + e + kk + w[k]) | 0;
      e = d; d = c; c = rol(b, 30); b = a; a = temp;
    }
    h0 = (h0 + a) | 0; h1 = (h1 + b) | 0; h2 = (h2 + c) | 0;
    h3 = (h3 + d) | 0; h4 = (h4 + e) | 0;
  }
  var out = [];
  [h0, h1, h2, h3, h4].forEach(function (v) {
    for (var i = 3; i >= 0; i--) out.push((v >>> (i * 8)) & 0xFF);
  });
  return out;
}

function hmacSha1Hex(keyBytes, msgBytes) {
  var key = keyBytes.slice();
  if (key.length > 64) key = sha1Bytes(key);
  while (key.length < 64) key.push(0);
  var ipad = [], opad = [];
  for (var i = 0; i < 64; i++) {
    ipad.push(key[i] ^ 0x36);
    opad.push(key[i] ^ 0x5C);
  }
  var inner = sha1Bytes(ipad.concat(msgBytes));
  return bytesToHex(sha1Bytes(opad.concat(inner)));
}

// ---- V2 request signing (tplink-cloud-api signing.py) ----
// sig = HMAC-SHA1(secret, "{content_md5}\n9999999999\n{nonce}\n{url_path}")
// headers: Content-MD5, X-Authorization: Timestamp=..., Nonce=..., AccessKey=..., Signature=...
function signHeaders(bodyStr, urlPath) {
  var contentMd5 = base64Encode(md5Bytes(utf8Bytes(bodyStr)));
  var nonce = newUuid();
  var sigStr = contentMd5 + '\n' + SIGN_TIMESTAMP + '\n' + nonce + '\n' + urlPath;
  var sig = hmacSha1Hex(utf8Bytes(TAPO_SECRET_KEY), utf8Bytes(sigStr));
  return {
    'Content-MD5': contentMd5,
    'X-Authorization': 'Timestamp=' + SIGN_TIMESTAMP + ', Nonce=' + nonce +
      ', AccessKey=' + TAPO_ACCESS_KEY + ', Signature=' + sig
  };
}

function queryParams(token) {
  var p = {
    appName: TAPO_APP_NAME,
    appVer: TAPO_APP_VER,
    netType: 'wifi',
    termID: termId(),
    ospf: 'Android 14',
    brand: 'TPLINK',
    locale: 'en_US',
    model: 'Pixel',
    termName: 'Pixel',
    termMeta: 'Pixel'
  };
  if (token) p.token = token;
  var parts = [];
  for (var k in p) parts.push(encodeURIComponent(k) + '=' + encodeURIComponent(p[k]));
  return parts.join('&');
}

function termId() {
  var t = null;
  try { t = localStorage.getItem(LS_TERM); } catch (e) { t = null; }
  if (!t) {
    t = newUuid();
    try { localStorage.setItem(LS_TERM, t); } catch (e) {}
  }
  return t;
}

// ================= HTTP =================

function httpPost(url, bodyStr, headers, onOk, onErr) {
  var xhr;
  try {
    xhr = new XMLHttpRequest();
  } catch (e) {
    onErr('No network');
    return;
  }
  try { xhr.timeout = 20000; } catch (e) {}
  xhr.open('POST', url, true);
  for (var k in headers) {
    try { xhr.setRequestHeader(k, headers[k]); } catch (e) {}
  }
  xhr.onload = function () {
    if (xhr.status === 200) onOk(xhr.responseText);
    else onErr('HTTP ' + xhr.status);
  };
  xhr.onerror = function () { onErr('Network error'); };
  xhr.ontimeout = function () { onErr('Timed out'); };
  try {
    xhr.send(bodyStr);
  } catch (e) {
    onErr('Network error');
  }
}

// Signed V2 POST. cb(err, parsedResponse) where parsedResponse is the
// decoded JSON body ({error_code, msg, result}).
function apiPost(baseUrl, urlPath, bodyObj, token, cb) {
  var bodyStr = JSON.stringify(bodyObj);
  var url = baseUrl + urlPath + '?' + queryParams(token);
  var headers = signHeaders(bodyStr, urlPath);
  headers['Content-Type'] = 'application/json;charset=UTF-8';
  headers['User-Agent'] = 'Dalvik/2.1.0 (Linux; U; Android 14; Pixel Build/UP1A)';
  httpPost(url, bodyStr, headers, function (text) {
    var json = null;
    try { json = JSON.parse(text); } catch (e) { json = null; }
    if (!json) { cb('Bad reply from cloud'); return; }
    cb(null, json);
  }, function (err) { cb(err); });
}

// ================= cloud session =================

var session = {
  host: null,      // regional appServerUrl, or TAPO_HOST until discovered
  token: null,
  refreshToken: null
};

function loadSession() {
  try {
    session.token = localStorage.getItem(LS_TOKEN);
    session.refreshToken = localStorage.getItem(LS_REFRESH);
    session.host = localStorage.getItem(LS_HOST) || TAPO_HOST;
  } catch (e) {
    session.host = TAPO_HOST;
  }
}

function saveSession() {
  try {
    if (session.token) localStorage.setItem(LS_TOKEN, session.token);
    if (session.refreshToken) localStorage.setItem(LS_REFRESH, session.refreshToken);
    if (session.host) localStorage.setItem(LS_HOST, session.host);
  } catch (e) {}
}

function clearSession() {
  session.token = null;
  session.refreshToken = null;
  try {
    localStorage.removeItem(LS_TOKEN);
    localStorage.removeItem(LS_REFRESH);
  } catch (e) {}
}

function creds() {
  var email = null, pass = null;
  try {
    email = localStorage.getItem(LS_EMAIL);
    pass = localStorage.getItem(LS_PASS);
  } catch (e) {}
  return { email: email, pass: pass };
}

// Login flow: account status -> regional URL -> login. cb(err, info)
// err is a short string for the watch, or {mfa:true} for MFA challenge.
function cloudLogin(cb) {
  var c = creds();
  if (!c.email || !c.pass) { cb('NOT_CONFIGURED'); return; }
  loadSession();
  apiPost(TAPO_HOST, '/api/v2/account/getAccountStatusAndUrl',
    { appType: TAPO_APP_TYPE, cloudUserName: c.email }, null,
    function (err, res) {
      var host = TAPO_HOST;
      if (!err && res && res.error_code === 0 && res.result && res.result.appServerUrl) {
        host = res.result.appServerUrl;
      }
      session.host = host;
      apiPost(host, '/api/v2/account/login', {
        appType: TAPO_APP_TYPE,
        appVersion: TAPO_APP_VER,
        cloudPassword: c.pass,
        cloudUserName: c.email,
        platform: 'Android',
        refreshTokenNeeded: true,
        supportBindAccount: false,
        terminalUUID: termId(),
        terminalName: 'Pixel',
        terminalMeta: 'Pixel'
      }, null, function (err2, res2) {
        if (err2) { cb(err2); return; }
        handleLoginResult(res2, host, c, cb);
      });
    });
}

function handleLoginResult(res, host, c, cb) {
  if (!res) { cb('Bad reply from cloud'); return; }
  if (res.error_code === 0 && res.result) {
    session.token = res.result.token || null;
    session.refreshToken = res.result.refreshToken || null;
    saveSession();
    cb(null, { token: session.token });
    return;
  }
  if (res.error_code === ERR_MFA_REQUIRED) { cb({ mfa: true }); return; }
  if (res.error_code === ERR_WRONG_CREDENTIALS) { cb('Wrong email or password'); return; }
  if (res.error_code === ERR_ACCOUNT_LOCKED) { cb('Account locked'); return; }
  cb(res.msg || ('Login failed (' + res.error_code + ')'));
}

function cloudVerifyMfa(code, cb) {
  var c = creds();
  if (!c.email || !c.pass) { cb('NOT_CONFIGURED'); return; }
  loadSession();
  var host = session.host || TAPO_HOST;
  apiPost(host, '/api/v2/account/checkMFACodeAndLogin', {
    appType: TAPO_APP_TYPE,
    cloudPassword: c.pass,
    cloudUserName: c.email,
    code: code,
    terminalUUID: termId()
  }, null, function (err, res) {
    if (err) { cb(err); return; }
    handleLoginResult(res, host, c, cb);
  });
}

function cloudRefresh(cb) {
  loadSession();
  if (!session.refreshToken) { cb('Login expired'); return; }
  var host = session.host || TAPO_HOST;
  apiPost(host, '/api/v2/account/refreshToken', {
    appType: TAPO_APP_TYPE,
    refreshToken: session.refreshToken,
    terminalUUID: termId()
  }, null, function (err, res) {
    if (err) { cb(err); return; }
    if (res && res.error_code === 0 && res.result) {
      session.token = res.result.token || null;
      session.refreshToken = res.result.refreshToken || session.refreshToken;
      saveSession();
      cb(null);
      return;
    }
    if (res && res.error_code === ERR_REFRESH_TOKEN_EXPIRED) {
      clearSession();
      cb('Login expired');
      return;
    }
    cb((res && res.msg) || 'Login expired');
  });
}

// Run fn(afterAuth) with a valid token; refresh once on -20651.
function withAuth(fn) {
  loadSession();
  if (!session.token) {
    cloudLogin(function (err) {
      if (err) { fn(err); return; }
      fn(null);
    });
    return;
  }
  fn(null);
}

// ================= devices =================

// deviceList entries: deviceId, alias, deviceModel, appServerUrl, status.
var devices = []; // {id, name, model, kind, host, on, bright}

function deviceKind(model) {
  if (!model) return -1;
  var m = String(model).toUpperCase();
  if (m.charAt(0) === 'L' || m.indexOf('KL') === 0) return 1; // light
  if (m.charAt(0) === 'P' || m.indexOf('HS') === 0 ||
      m.indexOf('KP') === 0 || m.indexOf('EP') === 0) return 0; // plug
  return -1; // camera, hub, sensor, button... not shown
}

function fetchDevices(cb) {
  withAuth(function (authErr) {
    if (authErr) { cb(authErr); return; }
    loadSession();
    apiPost(session.host, '/', { method: 'getDeviceList' }, session.token,
      function (err, res) {
        if (err) { cb(err); return; }
        if (res && res.error_code === ERR_TOKEN_EXPIRED) {
          cloudRefresh(function (rErr) {
            if (rErr) { cb(rErr); return; }
            fetchDevices(cb);
          });
          return;
        }
        if (!res || res.error_code !== 0 || !res.result) {
          cb((res && res.msg) || 'Could not list devices');
          return;
        }
        var list = res.result.deviceList || [];
        devices = [];
        for (var i = 0; i < list.length; i++) {
          var d = list[i];
          var kind = deviceKind(d.deviceModel || d.model);
          if (kind < 0) continue;
          devices.push({
            id: d.deviceId,
            name: d.alias || d.deviceName || d.deviceModel || 'Device',
            model: d.deviceModel || d.model || '',
            kind: kind,
            host: d.appServerUrl || session.host,
            on: -1,
            bright: -1
          });
        }
        cb(null, devices);
      });
  });
}

// requestData formats (tplink-cloud-api device.py / device_client.py):
//   on/off + state read use the generic IOT shape, which the Tapo cloud
//   translates for SMART devices (its own tests assert get_sysinfo here):
//     {"system":{"set_relay_state":{"state":1}}}
//     {"system":{"get_sysinfo":null}} -> system.get_sysinfo.relay_state
//   Brightness has no equivalent in that library for Tapo bulbs, so it uses
//   the device-native SMART command, which the passthrough forwards:
//     {"method":"set_device_info","params":{"device_on":true,"brightness":N}}
//   If brightness fails on real hardware, the IOT bulb format to try is
//   {"smartlife.iot.smartbulb.lightingservice":
//     {"transition_light_state":{"on_off":1,"brightness":N}}}.
function passthrough(dev, requestData, cb) {
  loadSession();
  apiPost(dev.host, '/api/v2/common/passthrough',
    { deviceId: dev.id, requestData: JSON.stringify(requestData) },
    session.token, function (err, res) {
      if (err) { cb(err); return; }
      if (res && res.error_code === ERR_TOKEN_EXPIRED) {
        cloudRefresh(function (rErr) {
          if (rErr) { cb(rErr); return; }
          passthrough(dev, requestData, cb);
        });
        return;
      }
      if (!res || res.error_code !== 0) {
        cb((res && res.msg) || 'Device did not respond');
        return;
      }
      var data = res.result ? res.result.responseData : null;
      if (typeof data === 'string') {
        try { data = JSON.parse(data); } catch (e) { data = null; }
      }
      cb(null, data);
    });
}

function parseState(sysinfo) {
  if (!sysinfo) return { on: -1, bright: -1 };
  var on = -1, bright = -1;
  if (typeof sysinfo.relay_state !== 'undefined') on = sysinfo.relay_state ? 1 : 0;
  if (sysinfo.light_state) {
    if (typeof sysinfo.light_state.on_off !== 'undefined') {
      on = sysinfo.light_state.on_off ? 1 : 0;
    }
    if (typeof sysinfo.light_state.brightness !== 'undefined') {
      bright = sysinfo.light_state.brightness;
    }
  }
  if (typeof sysinfo.device_on !== 'undefined') on = sysinfo.device_on ? 1 : 0;
  if (typeof sysinfo.brightness !== 'undefined') bright = sysinfo.brightness;
  return { on: on, bright: bright };
}

function readState(dev, cb) {
  passthrough(dev, { system: { get_sysinfo: null } }, function (err, data) {
    if (err) { cb(err); return; }
    var sysinfo = data && data.system ? data.system.get_sysinfo : null;
    var st = parseState(sysinfo);
    dev.on = st.on;
    dev.bright = st.bright;
    cb(null, st);
  });
}

function setPower(dev, on, cb) {
  passthrough(dev, { system: { set_relay_state: { state: on ? 1 : 0 } } },
    function (err, data) {
      if (err) { cb(err); return; }
      var r = data && data.system ? data.system.set_relay_state : null;
      if (r && typeof r.err_code !== 'undefined' && r.err_code !== 0) {
        cb('Device refused (err ' + r.err_code + ')');
        return;
      }
      readState(dev, cb);
    });
}

function setBrightness(dev, level, cb) {
  level = Math.max(1, Math.min(100, level));
  passthrough(dev, { method: 'set_device_info',
    params: { device_on: true, brightness: level } }, function (err, data) {
      if (err) { cb(err); return; }
      if (data && typeof data.err_code !== 'undefined' && data.err_code !== 0) {
        cb('Brightness failed (err ' + data.err_code + ')');
        return;
      }
      readState(dev, cb);
    });
}

// ================= Pebble glue =================

// Small send queue: AppMessages go one at a time, in order.
var msgQueue = [];
var msgBusy = false;

function sendToWatch(dict, cb) {
  msgQueue.push({ dict: dict, cb: cb });
  pumpQueue();
}

function pumpQueue() {
  if (msgBusy || msgQueue.length === 0) return;
  msgBusy = true;
  var item = msgQueue.shift();
  try {
    Pebble.sendAppMessage(item.dict,
      function () {
        msgBusy = false;
        if (item.cb) item.cb(null);
        pumpQueue();
      },
      function () {
        msgBusy = false;
        console.log('[tapo] sendAppMessage failed: ' + JSON.stringify(item.dict));
        if (item.cb) item.cb('send failed');
        pumpQueue();
      });
  } catch (e) {
    msgBusy = false;
    if (item.cb) item.cb('send failed');
    pumpQueue();
  }
}

function sendError(msg) {
  sendToWatch({ ERROR: String(msg).substring(0, 90) });
}

function sendDeviceRow(i) {
  var d = devices[i];
  if (!d) return;
  sendToWatch({
    DEV_IDX: i,
    DEV_NAME: d.name.substring(0, 28),
    DEV_STATE: d.on,
    DEV_KIND: d.kind,
    DEV_BRIGHT: d.bright
  });
}

function sendDeviceList() {
  sendToWatch({ LIST_COUNT: devices.length });
  for (var i = 0; i < devices.length; i++) sendDeviceRow(i);
  // States arrive one by one; refresh each row as its state lands.
  refreshAllStates();
}

function refreshAllStates() {
  var i = 0;
  function next() {
    if (i >= devices.length) return;
    var idx = i;
    i++;
    readState(devices[idx], function () {
      sendDeviceRow(idx);
      next();
    });
  }
  next();
}

function handleListRequest() {
  var c = creds();
  if (!c.email || !c.pass) {
    sendToWatch({ NOT_CONFIGURED: 1 });
    return;
  }
  fetchDevices(function (err) {
    if (err) {
      if (err === 'NOT_CONFIGURED') { sendToWatch({ NOT_CONFIGURED: 1 }); return; }
      if (err && err.mfa) { sendToWatch({ MFA_NEEDED: 1 }); return; }
      sendError(err);
      return;
    }
    sendDeviceList();
  });
}

Pebble.addEventListener('ready', function () {
  console.log('[tapo] ready');
  // The watch asks for the list when it opens; nothing to push here.
});

Pebble.addEventListener('appmessage', function (e) {
  var p = e.payload || {};
  console.log('[tapo] appmessage ' + JSON.stringify(p));
  if (p.REQ_LIST !== undefined) {
    handleListRequest();
    return;
  }
  if (p.TOGGLE !== undefined) {
    var idx = p.TOGGLE;
    var dev = devices[idx];
    if (!dev) { sendError('Unknown device'); return; }
    var wantOn = dev.on === 1 ? 0 : 1;
    setPower(dev, wantOn, function (err) {
      if (err) { sendError(err); sendDeviceRow(idx); return; }
      sendDeviceRow(idx);
    });
    return;
  }
  if (p.BRIGHT_IDX !== undefined && p.BRIGHT_VAL !== undefined) {
    var bdev = devices[p.BRIGHT_IDX];
    if (!bdev) { sendError('Unknown device'); return; }
    if (bdev.kind !== 1) return; // brightness only makes sense on lights
    setBrightness(bdev, p.BRIGHT_VAL, function (err) {
      if (err) { sendError(err); sendDeviceRow(p.BRIGHT_IDX); return; }
      sendDeviceRow(p.BRIGHT_IDX);
    });
    return;
  }
});

Pebble.addEventListener('showConfiguration', function () {
  var c = creds();
  var settings = {
    email: c.email || '',
    hasPassword: !!c.pass,
    mfaCode: ''
  };
  Pebble.openURL(CONFIG_URL + '#' +
    encodeURIComponent(JSON.stringify(settings)));
});

Pebble.addEventListener('webviewclosed', function (e) {
  if (!e || !e.response) return; // user cancelled
  var settings = null;
  try { settings = JSON.parse(decodeURIComponent(e.response)); } catch (err) { return; }
  if (!settings) return;
  try {
    if (settings.email) localStorage.setItem(LS_EMAIL, settings.email);
    if (settings.password) localStorage.setItem(LS_PASS, settings.password);
    if (settings.clearCredentials) {
      localStorage.removeItem(LS_EMAIL);
      localStorage.removeItem(LS_PASS);
      clearSession();
      sendToWatch({ NOT_CONFIGURED: 1 });
      return;
    }
  } catch (err) {}
  if (settings.mfaCode) {
    cloudVerifyMfa(settings.mfaCode, function (err) {
      if (err) {
        if (err && err.mfa) { sendToWatch({ MFA_NEEDED: 1 }); return; }
        sendError(err);
        return;
      }
      handleListRequest();
    });
    return;
  }
  // New/changed credentials: log in fresh, then send the list.
  clearSession();
  handleListRequest();
});
