// Test harness for pebble-tapo pkjs. Runs index.js in Node with stubbed
// Pebble / localStorage / XMLHttpRequest. No network, no credentials.
const fs = require('fs');
const nodeCrypto = require('crypto');

const src = fs.readFileSync(
  process.env.HOME + '/workspace/pebble-tapo/tapo-control/src/pkjs/index.js', 'utf8');

// ---- stubs (defined before the source is evaluated) ----
const store = {};
global.localStorage = {
  getItem: (k) => (k in store ? store[k] : null),
  setItem: (k, v) => { store[k] = String(v); },
  removeItem: (k) => { delete store[k]; },
};
const listeners = {};
const sent = [];
const openedUrls = [];
global.Pebble = {
  addEventListener: (n, fn) => { (listeners[n] = listeners[n] || []).push(fn); },
  sendAppMessage: (dict, ok, err) => { sent.push(dict); if (ok) ok(); },
  openURL: (url) => { openedUrls.push(url); },
};

// Scripted XHR: routes keyed by URL/body substring -> response JSON.
const routes = [];
const requests = [];
global.XMLHttpRequest = function () {
  this.headers = {};
  this.open = (m, url) => { this._url = url; };
  this.setRequestHeader = (k, v) => { this.headers[k] = v; };
  this.send = (body) => {
    requests.push({ url: this._url, body, headers: this.headers });
    for (const r of routes) {
      if (r.match(this._url, body)) {
        this.status = 200;
        this.responseText = JSON.stringify(r.response);
        this.onload();
        return;
      }
    }
    this.status = 404;
    this.responseText = '{}';
    this.onload();
  };
};

function fire(name, arg) {
  (listeners[name] || []).forEach((fn) => fn(arg || {}));
}

let failures = 0;
function check(label, cond, extra) {
  if (cond) {
    console.log('ok   ' + label);
  } else {
    failures++;
    console.log('FAIL ' + label + (extra ? ' :: ' + extra : ''));
  }
}

const tests = `
// ---------- crypto vectors ----------
(function () {
  var md5abc = bytesToHex(md5Bytes(utf8Bytes('abc')));
  check('md5("abc")', md5abc === '900150983cd24fb0d6963f7d28e17f72', md5abc);
  check('md5("")', bytesToHex(md5Bytes(utf8Bytes(''))) === 'd41d8cd98f00b204e9800998ecf8427e');
  check('md5 matches node',
    bytesToHex(md5Bytes(utf8Bytes('The quick brown fox jumps over the lazy dog'))) ===
    nodeCrypto.createHash('md5').update('The quick brown fox jumps over the lazy dog').digest('hex'));
  check('sha1("abc")',
    bytesToHex(sha1Bytes(utf8Bytes('abc'))) === 'a9993e364706816aba3e25717850c26c9cd0d89d');
  check('sha1 matches node',
    bytesToHex(sha1Bytes(utf8Bytes('The quick brown fox jumps over the lazy dog'))) ===
    nodeCrypto.createHash('sha1').update('The quick brown fox jumps over the lazy dog').digest('hex'));
  check('hmac-sha1 RFC2202 #2',
    hmacSha1Hex(utf8Bytes('Jefe'), utf8Bytes('what do ya want for nothing?')) ===
    'effcdf6ae5eb2fa2d27416d5f184df9c259a7c79');
  check('hmac-sha1 matches node',
    hmacSha1Hex(utf8Bytes('6ed7d97f3e73467f8a5bab90b577ba4c'), utf8Bytes('x\\ny\\nz')) ===
    nodeCrypto.createHmac('sha1', '6ed7d97f3e73467f8a5bab90b577ba4c').update('x\\ny\\nz').digest('hex'));
  check('base64(md5("abc"))',
    base64Encode(md5Bytes(utf8Bytes('abc'))) === 'kAFQmDzST7DWlj99KOF/cg==');
  check('uuid format',
    /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(newUuid()));

  // signing: recompute the signature node-side from the emitted header
  var h = signHeaders('{"a":1}', '/api/v2/account/login');
  check('signHeaders has Content-MD5', !!h['Content-MD5']);
  var m = /Timestamp=(\\d+), Nonce=([^,]+), AccessKey=([^,]+), Signature=([0-9a-f]+)/.exec(h['X-Authorization']);
  check('signHeaders X-Authorization shape', !!m);
  if (m) {
    var expect = nodeCrypto.createHmac('sha1', '6ed7d97f3e73467f8a5bab90b577ba4c')
      .update(h['Content-MD5'] + '\\n' + m[1] + '\\n' + m[2] + '\\n/api/v2/account/login')
      .digest('hex');
    check('signHeaders signature verifies', m[4] === expect, m[4] + ' vs ' + expect);
    check('signHeaders access key is Tapo', m[3] === '4d11b6b9d5ea4d19a829adbb9714b057');
    check('signHeaders Content-MD5 verifies',
      h['Content-MD5'] === nodeCrypto.createHash('md5').update('{"a":1}').digest('base64'));
  }
})();

// ---------- full flow: login -> list -> states -> toggle -> brightness ----------
(function () {
  localStorage.setItem('tapo_email', 'brendan@example.com');
  localStorage.setItem('tapo_pass', 'hunter2');
  routes.length = 0; requests.length = 0; sent.length = 0;
  routes.push(
    { match: (u) => u.indexOf('getAccountStatusAndUrl') >= 0,
      response: { error_code: 0, result: { appServerUrl: 'https://euw1-app-server.i.tplinkcloud.com' } } },
    { match: (u) => u.indexOf('/api/v2/account/login') >= 0,
      response: { error_code: 0, result: { token: 'TOK', refreshToken: 'REF' } } },
    { match: (u, b) => u.indexOf('euw1-app-server') >= 0 && b.indexOf('getDeviceList') >= 0,
      response: { error_code: 0, result: { deviceList: [
        { deviceId: 'D1', alias: 'Lamp Plug', deviceModel: 'P110', appServerUrl: 'https://euw1-app-server.i.tplinkcloud.com', status: 1 },
        { deviceId: 'D2', alias: 'Lounge Light', deviceModel: 'L530', appServerUrl: 'https://euw1-app-server.i.tplinkcloud.com', status: 1 },
        { deviceId: 'D3', alias: 'Hall Cam', deviceModel: 'C210', appServerUrl: 'https://euw1-app-server.i.tplinkcloud.com', status: 1 }
      ] } } },
    { match: (u, b) => b.indexOf('get_sysinfo') >= 0 && b.indexOf('D1') >= 0,
      response: { error_code: 0, result: { responseData: '{"system":{"get_sysinfo":{"relay_state":1}}}' } } },
    { match: (u, b) => b.indexOf('get_sysinfo') >= 0 && b.indexOf('D2') >= 0,
      response: { error_code: 0, result: { responseData: '{"system":{"get_sysinfo":{"relay_state":1,"light_state":{"on_off":1,"brightness":80}}}}' } } },
    { match: (u, b) => b.indexOf('set_relay_state') >= 0,
      response: { error_code: 0, result: { responseData: '{"system":{"set_relay_state":{"err_code":0}}}' } } },
    { match: (u, b) => b.indexOf('set_device_info') >= 0,
      response: { error_code: 0, result: { responseData: '{"err_code":0}' } } }
  );
  // After a toggle, get_sysinfo for D1 must then report off.
  var sysinfoCalls = 0;
  var origSend = XMLHttpRequest;
  fire('appmessage', { payload: { REQ_LIST: 1 } });
  check('login went to Tapo host',
    requests.some((r) => r.url.indexOf('n-wap.i.tplinkcloud.com') === 8));
  check('login body has Tapo appType',
    requests.some((r) => r.body.indexOf('TP-Link_Tapo_Android') >= 0));
  check('requests are signed',
    requests.every((r) => r.headers['X-Authorization'] && r.headers['Content-MD5']));
  check('device list asked with token',
    requests.some((r) => r.url.indexOf('token=TOK') >= 0));
  var count = sent.filter((d) => d.LIST_COUNT !== undefined)[0];
  check('list count is 2 (camera filtered out)', count && count.LIST_COUNT === 2, JSON.stringify(count));
  var rows = sent.filter((d) => d.DEV_IDX !== undefined);
  check('row 0 is the plug, on', rows.some((d) => d.DEV_IDX === 0 && d.DEV_NAME === 'Lamp Plug' && d.DEV_KIND === 0 && d.DEV_STATE === 1), JSON.stringify(rows));
  check('row 1 is the light, on, 80%', rows.some((d) => d.DEV_IDX === 1 && d.DEV_NAME === 'Lounge Light' && d.DEV_KIND === 1 && d.DEV_STATE === 1 && d.DEV_BRIGHT === 80), JSON.stringify(rows));
  check('no camera row', !rows.some((d) => (d.DEV_NAME || '').indexOf('Cam') >= 0));

  // Toggle plug 0 (was on -> off). Swap its sysinfo to off for the confirm read.
  routes.find((r) => r.match.toString().indexOf("b.indexOf('D1')") >= 0);
  var d1Route = routes[3];
  d1Route.response = { error_code: 0, result: { responseData: '{"system":{"get_sysinfo":{"relay_state":0}}}' } };
  sent.length = 0; requests.length = 0;
  fire('appmessage', { payload: { TOGGLE: 0 } });
  check('toggle sent set_relay_state state 0',
    requests.some((r) => {
      try {
        var rd = JSON.parse(JSON.parse(r.body).requestData);
        return rd.system && rd.system.set_relay_state && rd.system.set_relay_state.state === 0;
      } catch (e) { return false; }
    }), JSON.stringify(requests.map((r) => r.body)));
  check('toggle went to passthrough endpoint',
    requests.some((r) => r.url.indexOf('/api/v2/common/passthrough') >= 0));
  var upd = sent.filter((d) => d.DEV_IDX === 0);
  check('toggle confirm shows off', upd.some((d) => d.DEV_STATE === 0), JSON.stringify(upd));

  // Brightness on light 1 -> 50 via set_device_info.
  sent.length = 0; requests.length = 0;
  fire('appmessage', { payload: { BRIGHT_IDX: 1, BRIGHT_VAL: 50 } });
  check('brightness sent set_device_info 50',
    requests.some((r) => {
      try {
        var rd = JSON.parse(JSON.parse(r.body).requestData);
        return rd.method === 'set_device_info' && rd.params && rd.params.brightness === 50;
      } catch (e) { return false; }
    }), JSON.stringify(requests.map((r) => r.body)));
})();

// ---------- MFA flow ----------
(function () {
  // Fresh login: drop the token cached by the previous test.
  localStorage.removeItem('tapo_token');
  localStorage.removeItem('tapo_refresh');
  localStorage.removeItem('tapo_host');
  routes.length = 0; requests.length = 0; sent.length = 0;
  routes.push(
    { match: (u) => u.indexOf('getAccountStatusAndUrl') >= 0,
      response: { error_code: 0, result: { appServerUrl: 'https://euw1-app-server.i.tplinkcloud.com' } } },
    { match: (u) => u.indexOf('/api/v2/account/login') >= 0,
      response: { error_code: -20677, msg: 'MFA required', result: { mfaType: 'verifyCodeLogin' } } }
  );
  fire('appmessage', { payload: { REQ_LIST: 1 } });
  check('MFA challenge -> MFA_NEEDED to watch', sent.some((d) => d.MFA_NEEDED === 1), JSON.stringify(sent));
})();

// ---------- wrong password ----------
(function () {
  localStorage.removeItem('tapo_token');
  localStorage.removeItem('tapo_refresh');
  localStorage.removeItem('tapo_host');
  routes.length = 0; requests.length = 0; sent.length = 0;
  routes.push(
    { match: (u) => u.indexOf('getAccountStatusAndUrl') >= 0,
      response: { error_code: 0, result: { appServerUrl: 'https://euw1-app-server.i.tplinkcloud.com' } } },
    { match: (u) => u.indexOf('/api/v2/account/login') >= 0,
      response: { error_code: -20601, msg: 'Wrong credentials' } }
  );
  fire('appmessage', { payload: { REQ_LIST: 1 } });
  check('wrong password -> plain error', sent.some((d) => d.ERROR === 'Wrong email or password'), JSON.stringify(sent));
})();

// ---------- no credentials ----------
(function () {
  localStorage.removeItem('tapo_email');
  localStorage.removeItem('tapo_pass');
  localStorage.removeItem('tapo_token');
  sent.length = 0; requests.length = 0;
  fire('appmessage', { payload: { REQ_LIST: 1 } });
  check('no creds -> NOT_CONFIGURED', sent.some((d) => d.NOT_CONFIGURED === 1), JSON.stringify(sent));
  check('no creds -> no HTTP at all', requests.length === 0);
})();

// ---------- config page open ----------
(function () {
  localStorage.setItem('tapo_email', 'brendan@example.com');
  localStorage.setItem('tapo_pass', 'hunter2');
  openedUrls.length = 0;
  fire('showConfiguration', {});
  check('config URL is the GitHub Pages one',
    openedUrls.length === 1 && openedUrls[0].indexOf('https://bthompson91.github.io/pebble-tapo/config.html#') === 0, JSON.stringify(openedUrls));
  var hash = openedUrls[0] ? JSON.parse(decodeURIComponent(openedUrls[0].split('#')[1])) : {};
  check('config URL carries email + hasPassword, not the password',
    hash.email === 'brendan@example.com' && hash.hasPassword === true && !hash.password);
})();

// ---------- webviewclosed saves settings + completes MFA ----------
(function () {
  routes.length = 0; requests.length = 0; sent.length = 0;
  routes.push(
    { match: (u) => u.indexOf('checkMFACodeAndLogin') >= 0,
      response: { error_code: 0, result: { token: 'TOK2', refreshToken: 'REF2' } } },
    { match: (u, b) => b.indexOf('getDeviceList') >= 0,
      response: { error_code: 0, result: { deviceList: [] } } }
  );
  fire('webviewclosed', { response: encodeURIComponent(JSON.stringify({ email: 'brendan@example.com', password: '', mfaCode: '123456' })) });
  check('MFA verify called checkMFACodeAndLogin',
    requests.some((r) => r.url.indexOf('checkMFACodeAndLogin') >= 0 && r.body.indexOf('123456') >= 0));
  check('MFA verify stored new token', localStorage.getItem('tapo_token') === 'TOK2');
  check('empty device list reported', sent.some((d) => d.LIST_COUNT === 0), JSON.stringify(sent));
})();

console.log(failures === 0 ? 'ALL TESTS PASSED' : failures + ' FAILURES');
process.exit(failures === 0 ? 0 : 1);
`;

eval(src + '\n' + tests);
