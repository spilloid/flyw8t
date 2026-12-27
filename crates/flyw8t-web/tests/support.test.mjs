// Unit tests for support.js in a mocked browser: fail-closed teardown, the screen picker
// racing an ending, and the security-code commitment. Run with `node --test` (the Rust test
// `support_js` does this). The real-browser run is crates/flyw8t-server/tests/support_browser.rs.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { webcrypto } from 'node:crypto';
import vm from 'node:vm';

const SOURCE = ['support-screenshot.js', 'support.js']
  .map(file => readFileSync(new URL('../src/' + file, import.meta.url), 'utf8')).join('\n');
const SID = '11111111-2222-3333-4444-555555555555';
const CRLF = String.fromCharCode(13, 10);
const VIDEO_SDP = ['v=0', 'm=video 9 UDP/TLS/RTP/SAVPF 96', 'a=mid:0', ''].join(CRLF);
const offer = (sdp = VIDEO_SDP) => ({ type: 'signal', data: { sdp: { type: 'offer', sdp } } });
const tick = () => new Promise((r) => setTimeout(r, 0));
const settle = async () => { for (let i = 0; i < 20; i++) await tick(); };
const hex = (buf) => Array.from(new Uint8Array(buf), (b) => b.toString(16).padStart(2, '0')).join('');
const sha = async (s) => hex(await webcrypto.subtle.digest('SHA-256', typeof s === 'string' ? new TextEncoder().encode(s) : s));
const der = (label) => new TextEncoder().encode(`certificate ${label}`).buffer;
const fpOf = async (d) => (await sha(d)).match(/../g).join(':').toUpperCase();
const commitOf = async (d) => sha(`flyw8t-sas-commit-v1|${SID}|${await sha(d)}`);

// A page with support.js loaded. `localDer` is this browser's certificate, `remoteDer` the
// one the other end presents over DTLS.
async function page({ role, localDer, remoteDer, transports = 1, delayCert = false, lateCerts = 0, certificateAccess = true, control = false, initialSocketState = 1, beforeRemote, newCanvas, post, mobile = false, copy, ice = [] }) {
  const els = new Map();
  const el = (id) => {
    if (!els.has(id)) {
      els.set(id, {
        id, hidden: false, disabled: false, textContent: '', className: '', dataset: {}, srcObject: null,
        handlers: {}, addEventListener(t, f) { this.handlers[t] = f; },
        remove() { this.removed = true; }, load() { this.loaded = true; },
        focus() { this.focused = true; }, select() { this.selected = true; }, scrollTo() {},
        click() { return this.handlers.click && this.handlers.click({ preventDefault() {} }); },
      });
    }
    return els.get(id);
  };
  el('support').dataset = { role, session: SID, ice: JSON.stringify(ice), state: role === 'participant' ? 'authorizing' : 'waiting', control: control ? '1' : '0' };
  if (mobile) {
    Object.assign(el('support').dataset, { mobile: '1', inviteMs: '600000' });
    el('remote').paused = true;
    el('remote').play = async function () { this.paused = false; };
    el('mobile-link').value = 'https://rmm.example/mobile/join#unit-test';
  }
  let clock = 0, wallOffset = 0, timer, historyPath;
  const sockets = [];
  const peers = [];
  const hintTimers = new Map();
  let pickerCalls = 0;
  let releaseCert = () => {};
  const certGate = delayCert ? new Promise((r) => { releaseCert = r; }) : Promise.resolve();
  let resolvePicker;
  let rejectPicker;
  class WebSocket {
    static OPEN = 1;
    constructor() { this.readyState = initialSocketState; this.sent = []; sockets.push(this); }
    send(x) { this.sent.push(JSON.parse(x)); }
    close() { this.readyState = 3; }
  }
  class RTCPeerConnection {
    static async generateCertificate() {
      await certGate;
      const value = await fpOf(localDer);
      return { getFingerprints: () => [{ algorithm: 'sha-256', value }] };
    }
    constructor(cfg) {
      this.cfg = cfg; this.closed = false; this.connectionState = 'new'; this.tracks = [];
      this.remoteDescription = null; this.localDescription = null; this.appliedIce = []; peers.push(this);
    }
    addTrack(t) { this.tracks.push(t); }
    addTransceiver(kind, config) {
      assert.equal(kind, 'video');
      assert.equal(config.direction, 'sendonly');
      this.sender = {
        track: null, parameters: [],
        async replaceTrack(track) { this.track = track; },
        getParameters() { return { encodings: [{}] }; },
        async setParameters(value) { this.parameters.push(value); },
      };
      return { sender: this.sender };
    }
    ends() {
      return Array.from({ length: transports }, () => ({
        transport: certificateAccess
          ? { state: 'connected', getRemoteCertificates: () => (lateCerts-- > 0 ? [] : [remoteDer]) }
          : {},
      }));
    }
    getSenders() { return role === 'participant' ? this.ends() : []; }
    getReceivers() { return role === 'technician' ? this.ends() : []; }
    async createOffer() { return { type: 'offer', sdp: VIDEO_SDP }; }
    async createAnswer() { return { type: 'answer', sdp: VIDEO_SDP }; }
    async setLocalDescription(d) { this.localDescription = d; }
    async setRemoteDescription(d) { if (beforeRemote) await beforeRemote(); this.remoteDescription = d; }
    async addIceCandidate(c) {
      if (!this.remoteDescription) throw new Error('InvalidStateError');
      this.appliedIce.push(c.candidate);
    }
    close() { this.closed = true; }
    connect() { this.connectionState = 'connected'; this.onconnectionstatechange(); }
  }
  const windowHandlers = {};
  const context = {
    document: {
      hidden: false, handlers: {}, getElementById: el, createElement: newCanvas,
      addEventListener(name, callback) { (this.handlers[name] ??= []).push(callback); },
    },
    location: { protocol: 'https:', host: 'rmm.example' },
    WebSocket, RTCPeerConnection,
    MediaStream: class { constructor(tracks) { this.getTracks = () => tracks; } },
    history: { replaceState(_state, _title, path) { historyPath = path; } },
    performance: { now: () => clock },
    setInterval(fn) { timer = fn; return fn; }, clearInterval() { timer = null; },
    crypto: webcrypto, TextEncoder, AbortController, atob, btoa, fetch: post,
    setTimeout(fn, delay) {
      if (delay < 2500) return setTimeout(fn, delay);
      const token = {};
      hintTimers.set(token, fn);
      return token;
    },
    clearTimeout(token) { if (!hintTimers.delete(token)) clearTimeout(token); },
    navigator: { mediaDevices: { getDisplayMedia: () => { pickerCalls += 1; return new Promise((res, rej) => { resolvePicker = res; rejectPicker = rej; }); } } },
    window: { addEventListener: (t, f) => { windowHandlers[t] = f; } },
  };
  if (mobile) context.Date = { now: () => clock + wallOffset };
  if (copy) context.navigator.clipboard = { writeText: copy };
  vm.runInNewContext(SOURCE, context);
  await settle();
  const ws = sockets[0];
  const track = { kind: 'video', readyState: 'live', stopped: false, stop() { this.stopped = true; } };
  return {
    el, ws, peers, windowHandlers, track,
    hide(hidden) {
      context.document.hidden = hidden;
      context.document.handlers.visibilitychange.forEach(fn => fn());
    },
    advance(ms) { clock += ms; timer?.(); },
    moveWall(ms) { wallOffset += ms; timer?.(); },
    historyPath,
    showDelayedHint() {
      const callbacks = [...hintTimers.values()];
      hintTimers.clear();
      callbacks.forEach(fn => fn());
    },
    pickerCalls: () => pickerCalls,
    pick: async () => { resolvePicker({ getTracks: () => [track], getVideoTracks: () => [track] }); await settle(); },
    releaseCert: async () => { releaseCert(); await settle(); },
    cancelPicker: async () => { rejectPicker(new Error('NotAllowed')); await settle(); },
    recv: async (msg) => { await ws.onmessage({ data: JSON.stringify(msg) }); await settle(); },
    sent: (type) => ws.sent.filter((m) => m.type === type),
    sas: () => el('sas').textContent,
  };
}

const state = (s) => ({ type: 'state', state: s, label: s, peer_present: true });
const phoneViewer = (overrides = {}) => page({
  mobile: true, role: 'technician', localDer: der('viewer'), remoteDer: der('phone'), ...overrides,
});
const heartbeat = remaining_ms => ({ type: 'heartbeat', remaining_ms });

test('phone invitation copies the HTTPS fragment, falls back to selection, and is removed on join', async () => {
  let copied;
  const t = await phoneViewer({ copy(link) { copied = link; } });
  assert.equal(t.historyPath, '/support/' + SID);
  await t.el('copy-mobile-link').click();
  assert.equal(copied, 'https://rmm.example/mobile/join#unit-test');
  assert.match(t.el('mobile-copy-status').textContent, /copied/);
  await t.recv(state('authorizing'));
  assert.equal(t.el('mobile-link').value, '');
  assert.ok(t.el('mobile-invite').removed);
  assert.ok(t.el('mobile-replace').hidden);
  assert.equal(t.sent('signal').length, 0);
  const manual = await phoneViewer();
  await manual.el('copy-mobile-link').click();
  assert.ok(manual.el('mobile-link').focused && manual.el('mobile-link').selected);
  manual.el('end-live').click();
  assert.ok(manual.el('mobile-invite').removed);
  assert.equal(manual.sent('end').length, 1);
});

test('phone viewer rejects early offers and cannot fall back to unverified video', async () => {
  const early = await phoneViewer();
  await early.recv(offer());
  assert.equal(early.peers.length, 0);
  assert.equal(early.sent('end').length, 1);
  const t = await phoneViewer({ certificateAccess: false });
  await t.recv(state('connecting'));
  await t.recv(offer());
  t.peers[0].connect();
  await settle();
  assert.equal(t.sent('media').length, 0);
  assert.equal(t.sent('end').length, 1);
  assert.equal(t.el('support').dataset.state, 'ended');
  assert.equal(t.el('support').dataset.failure, 'certificate-unavailable');
});

const testIce = [
  { urls: 'stun:stun.example' },
  { urls: ['turn:turn.example?transport=udp', 'turns:turn.example?transport=tcp'],
    username: 'temporary-test-user', credential: 'fixture-password' },
];

test('mobile ICE preserves direct and relay options, with strict server-selected relay validation', async () => {
  for (const mode of ['direct', 'automatic fallback', 'relay only']) {
    const forced = mode === 'relay only';
    const ice = forced ? { iceServers: testIce, iceTransportPolicy: 'relay' } : testIce;
    const t = await phoneViewer({ ice });
    await t.recv(state('connecting'));
    await t.recv(offer());
    const pc = t.peers[0];
    assert.equal(pc.cfg.iceTransportPolicy, forced ? 'relay' : 'all');
    assert.equal(JSON.stringify(pc.cfg.iceServers), JSON.stringify(testIce));
    assert.equal(t.el('support').dataset.ice, undefined);
    const relayed = mode !== 'direct';
    pc.getStats = async () => routeStats(relayed ? 'relay' : 'host', 'srflx');
    pc.connect();
    await settle();
    assert.equal(t.el('connection-route').textContent, relayed ? 'TURN relay' : 'Direct');
    assert.equal(t.sent('media').length, 0, 'route selection does not prove decoded media');
    pc.iceConnectionState = 'disconnected';
    pc.oniceconnectionstatechange();
    assert.equal(t.el('support').dataset.failure, 'ice-disconnected');
    assert.match(t.el('peer').textContent, relayed ? /Last route TURN relay/ : /Last route Direct/);
    assert.doesNotMatch(t.el('peer').textContent, /192\.0|198\.51|temporary-test-user|fixture-password/);
  }
  const broken = await phoneViewer({ ice: { iceServers: [testIce[0]], iceTransportPolicy: 'relay' } });
  await broken.recv(state('waiting'));
  await broken.recv(state('connecting'));
  await broken.recv(offer());
  assert.equal(broken.peers.length, 0);
  assert.equal(broken.el('support').dataset.failure, 'relay-unavailable');
  assert.equal(broken.sent('end').length, 1);
});

test('at 15.36s a failed ICE path with fresh heartbeats differs from a silent signaling socket', async () => {
  for (const failure of ['ice-failed', 'heartbeat-timeout', 'signaling-lost', 'dtls-failed']) {
    const t = await phoneViewer({ ice: testIce });
    await t.recv(state('connecting'));
    await t.recv(offer());
    await t.recv(heartbeat(7200000));
    const pc = t.peers[0];
    pc.onicecandidateerror({ url: 'turn:turn.example', errorText: 'fixture-password', address: '192.0.2.100' });
    t.advance(12000);
    if (failure !== 'heartbeat-timeout') await t.recv(heartbeat(7188000));
    t.advance(3360);
    if (failure === 'ice-failed') {
      pc.iceConnectionState = 'failed';
      pc.connectionState = 'failed';
      pc.onconnectionstatechange();
    } else if (failure === 'dtls-failed') {
      pc.iceConnectionState = 'connected';
      pc.getReceivers = () => [{ transport: { state: 'failed' } }];
      pc.connectionState = 'failed';
      pc.onconnectionstatechange();
    }
    t.ws.onclose();
    assert.equal(t.el('support').dataset.failure, failure);
    assert.equal(t.el('support').dataset.state, 'ended');
    assert.ok(pc.closed);
    assert.match(t.el('peer').textContent, /TURN request failed/);
    assert.match(t.el('peer').textContent, failure === 'heartbeat-timeout' ? /heartbeat 15s/ : /heartbeat 3s/);
    assert.doesNotMatch(t.el('peer').textContent, /192\.0|turn\.example|temporary-test-user|fixture-password/);
    assert.equal(t.sent('media').length, 0);
  }
});

async function livePhone() {
  const t = await phoneViewer();
  await t.recv(state('connecting'));
  assert.equal(t.sent('signal')[0].data.commit, await commitOf(der('viewer')));
  await t.recv(offer());
  const pc = t.peers[0];
  const before = t.sent('signal').length;
  pc.onicecandidate({ candidate: { candidate: '' } });
  assert.equal(t.sent('signal').length, before);
  const video = t.el('remote');
  video.requestVideoFrameCallback = fn => { video.deferred = fn; };
  pc.ontrack({ track: t.track, streams: [] });
  pc.connect();
  await settle();
  assert.equal(t.sas(), await expectedCode(der('viewer'), der('phone')));
  assert.equal(t.sent('media').length, 0);
  video.onloadeddata();
  assert.equal(t.sent('media').length, 0);
  Object.assign(video, { readyState: 2, videoWidth: 720, videoHeight: 1280 });
  video.onloadeddata();
  video.deferred();
  assert.deepEqual(t.sent('media'), [{ type: 'media', state: 'connected' }]);
  await t.recv(state('connected'));
  assert.equal(t.el('support').dataset.state, 'connected');
  return t;
}

async function mobileParticipant({ relay = true, remoteDer, configure } = {}) {
  const viewer = der('viewer');
  const p = await page({ mobile: true, role: 'participant', localDer: der('phone'),
    remoteDer: remoteDer || viewer, ice: testIce });
  await p.recv(state('authorizing'));
  const allowing = p.el('allow').click();
  await p.pick();
  await allowing;
  await p.recv(state('connecting'));
  await p.recv({ type: 'signal', data: { commit: await commitOf(viewer) } });
  const pc = p.peers[0];
  assert.equal(pc.sender.track, null);
  assert.equal(pc.tracks.length, 0);
  pc.getStats = async () => routeStats(relay ? 'relay' : 'host', 'srflx');
  configure?.(pc.sender);
  await p.recv({ type: 'signal', data: { sdp: { type: 'answer', sdp: VIDEO_SDP } } });
  pc.connect();
  await settle();
  return p;
}

test('phone Stop queues its cause after capture stops and before RTC closes, even across app switches', async () => {
  const p = await mobileParticipant();
  const pc = p.peers[0];
  assert.equal(pc.sender.track, p.track);
  assert.equal(p.sas(), await expectedCode(der('viewer'), der('phone')));
  await p.recv(state('connected'));
  p.hide(true);
  for (let second = 4; second <= 32; second += 4) {
    p.advance(4000);
    await p.recv(heartbeat(7200000 - second * 1000));
  }
  assert.equal(p.sent('heartbeat').length, 8);
  assert.equal(p.sent('end').length, 0);
  assert.equal(p.track.stopped, false);
  p.hide(false);
  const send = p.ws.send.bind(p.ws);
  let ordering;
  p.ws.send = msg => {
    ordering = [p.track.stopped, pc.closed];
    send(msg);
  };
  p.el('end').click();
  p.track.onended();
  p.windowHandlers.pagehide();
  assert.deepEqual(ordering, [true, false]);
  assert.deepEqual(p.sent('end'), [{ type: 'end', cause: 'button' }]);
  assert.ok(pc.closed && p.track.stopped);
  assert.equal(p.sas(), '');
  assert.equal(p.ws.readyState, 3);
});

for (const cause of ['button', 'track-ended', 'heartbeat-timeout']) {
  test(`synchronous capture onended during stop preserves the first phone cause: ${cause}`, async () => {
    const p = await mobileParticipant({ relay: false });
    await p.recv(state('connected'));
    const events = [];
    p.track.stop = function () {
      events.push('stop');
      if (this.stopped) return;
      this.stopped = true;
      this.onended(); // A capture callback can run before stop() returns.
    };
    const send = p.ws.send.bind(p.ws);
    p.ws.send = message => {
      const report = JSON.parse(message);
      if (report.type === 'end') events.push(p.peers[0].closed ? 'late' : report.cause);
      send(message);
    };
    if (cause === 'button') p.el('end').click();
    if (cause === 'track-ended') p.track.onended();
    if (cause === 'heartbeat-timeout') p.advance(15000);
    assert.deepEqual(events, ['stop', cause]);
    assert.ok(p.track.stopped && p.peers[0].closed && p.ws.readyState === 3);
    p.track.onended();
    p.windowHandlers.pagehide();
    assert.deepEqual(p.sent('end'), [{ type: 'end', cause }]);
    assert.equal(p.sas(), '');
  });
}

test('automatic viewer and phone termination never report a manual button', async () => {
  const t = await livePhone();
  t.track.onended();
  t.el('end-live').click();
  assertStopped(t);
  assert.deepEqual(t.sent('end'), [{ type: 'end', cause: 'track-ended' }]);
  const manual = await livePhone();
  manual.el('end-live').click();
  manual.track.onended();
  assert.deepEqual(manual.sent('end'), [{ type: 'end', cause: 'button' }]);
  for (const cause of ['track-ended', 'pagehide', 'heartbeat-timeout', 'ice-disconnected']) {
    const p = await mobileParticipant();
    const pc = p.peers[0];
    p.hide(true);
    if (cause === 'track-ended') {
      p.track.onended();
      assert.equal(p.el('state').textContent, 'Screen capture ended. Sharing stopped.');
    }
    if (cause === 'pagehide') p.windowHandlers.pagehide();
    if (cause === 'heartbeat-timeout') p.advance(15000);
    if (cause === 'ice-disconnected') {
      pc.iceConnectionState = 'disconnected';
      pc.oniceconnectionstatechange();
    }
    p.hide(false);
    await p.recv(heartbeat(7200000));
    assert.deepEqual(p.sent('end'), [{ type: 'end', cause }]);
    assert.ok(pc.closed && p.track.stopped);
    assert.equal(p.sas(), '');
  }
  const p = await mobileParticipant();
  p.ws.send = () => { throw new Error('socket unavailable'); };
  p.el('end').click();
  assert.ok(p.track.stopped && p.peers[0].closed && p.ws.readyState === 3);
});

test('only a verified relayed participant limits uplink bursts and never raises existing limits', async () => {
  const direct = await mobileParticipant({ relay: false });
  assert.equal(direct.peers[0].sender.parameters.length, 0);
  const relay = await mobileParticipant();
  const sender = relay.peers[0].sender;
  assert.deepEqual(sender.parameters, [{ encodings: [{ maxBitrate: 2500000, maxFramerate: 15 }] }]);
  const constrained = await mobileParticipant({ configure(s) {
    s.getParameters = () => ({ encodings: [{ maxBitrate: 500000, maxFramerate: 8 }] });
  } });
  assert.deepEqual(constrained.peers[0].sender.parameters, [{ encodings: [{ maxBitrate: 500000, maxFramerate: 8 }] }]);
  const unsupported = await mobileParticipant({ configure(s) {
    s.setParameters = async () => { throw new Error('unsupported'); };
  } });
  assert.deepEqual(unsupported.sent('media'), [{ type: 'media', state: 'connected' }]);
  const mismatch = await mobileParticipant({ remoteDer: der('other') });
  assert.equal(mismatch.peers[0].sender.track, null);
  assert.equal(mismatch.peers[0].sender.parameters.length, 0);
  assert.equal(mismatch.sent('media').length, 0);
  assert.ok(mismatch.track.stopped);
});

function assertStopped(t) {
  assert.equal(t.el('support').dataset.state, 'ended');
  assert.ok(t.el('viewer').hidden && t.track.stopped && t.peers[0].closed);
  assert.equal(t.el('remote').srcObject, null);
  assert.equal(t.sas(), '');
  assert.equal(t.el('mobile-replace').hidden, false);
}

test('phone playback rejection or pause clears the viewer even after decoding', async () => {
  const t = await phoneViewer();
  await t.recv(state('connecting'));
  await t.recv(offer());
  const pc = t.peers[0];
  const video = t.el('remote');
  video.play = async () => { throw new Error('Playback blocked'); };
  Object.assign(video, { readyState: 4, videoWidth: 720, videoHeight: 1280 });
  pc.ontrack({ track: t.track, streams: [] });
  pc.connect();
  await settle();
  assert.equal(t.sent('media').length, 0);
  assertStopped(t);
  const live = await livePhone();
  assert.equal(live.el('remote').paused, false);
  live.el('remote').onpause();
  assertStopped(live);
});

test('phone viewer supports zoom, excludes screenshots, stops locally and clears the last frame', async () => {
  const t = await livePhone();
  t.el('phone-zoom').value = 'double';
  t.el('phone-zoom').handlers.change();
  assert.equal(t.el('phone-viewport').dataset.zoom, 'double');
  await t.recv(screenshotAllowed);
  assert.equal(t.sent('screenshot_permission').length, 0);
  assert.equal(t.el('screenshot-status').textContent, '');
  t.el('end-live').click();
  assertStopped(t);
  assert.equal(t.sent('end').length, 1);
});

test('a corrected wall clock cannot extend either watchdog, and suspension still expires', async () => {
  for (const cap of [true, false]) {
    const t = await livePhone();
    t.moveWall(9000);
    await t.recv(heartbeat(cap ? 11000 : 7191000));
    t.moveWall(-9000);
    t.advance(cap ? 11000 : 15000);
    assertStopped(t);
    if (cap) assert.match(t.el('state').textContent, /2-hour/);
    else assert.equal(t.el('support').dataset.failure, 'heartbeat-timeout');
  }
  const suspended = await livePhone();
  await suspended.recv(heartbeat(7200000));
  suspended.moveWall(15000);
  assertStopped(suspended);
  assert.equal(suspended.el('support').dataset.failure, 'heartbeat-timeout');
});

test('an early server end preserves local facts without attributing a remote cause', async () => {
  const t = await phoneViewer({ ice: testIce });
  await t.recv(state('connecting'));
  await t.recv(heartbeat(7200000));
  await t.recv({ type: 'ended', state: 'closed', label: 'Ended' });
  t.ws.onclose();
  assert.equal(t.el('support').dataset.failure, 'ended-before-live');
  assert.match(t.el('state').textContent, /remote cause is unknown/);
  assert.match(t.el('peer').textContent, /Last route Unavailable/);
  assert.equal(t.sent('end').length, 0);
});

test('phone deadline can only shorten and neither state updates nor late heartbeats revive it', async () => {
  const t = await livePhone();
  await t.recv(heartbeat(7000));
  t.advance(4000);
  await t.recv(state('connected'));
  await t.recv(heartbeat(7200000));
  assert.equal(t.sent('heartbeat').length, 2);
  t.advance(3000);
  assertStopped(t);
  await t.recv(heartbeat(7200000));
  assert.equal(t.sent('heartbeat').length, 2);
});

test('phone viewer independently enforces the 7200-second ceiling while receiving heartbeats', async () => {
  const t = await livePhone();
  assert.equal(t.el('phone-remaining').textContent, '2:00:00 remaining');
  for (let i = 0; i < 719; i++) {
    t.advance(10000);
    await t.ws.onmessage({ data: JSON.stringify(heartbeat(7200000)) });
  }
  assert.equal(t.el('support').dataset.state, 'connected');
  assert.equal(t.el('phone-remaining').textContent, '0:10 remaining');
  t.advance(10000);
  assertStopped(t);
  assert.match(t.el('state').textContent, /2-hour/);
});

test('phone viewer closes on network silence, track loss, peer disconnect, or server revocation', async () => {
  for (const cause of ['silent', 'track', 'peer', 'revoked']) {
    const t = await livePhone();
    if (cause === 'silent') {
      t.advance(4000);
      await t.recv(heartbeat(7196000));
      t.advance(15000);
    }
    if (cause === 'track') t.track.onended();
    if (cause === 'peer') {
      t.peers[0].connectionState = 'disconnected';
      t.peers[0].onconnectionstatechange();
    }
    if (cause === 'revoked') await t.recv({ type: 'ended', state: 'revoked', label: 'Access ended' });
    assertStopped(t);
  }
});
const candidate = (name) => ({ type: 'signal', data: { candidate: { candidate: name } } });

const screenshotGrant = 'e6894a0b-e580-47d4-abd9-2459e0311001';
const screenshotRequest = 'e6894a0b-e580-47d4-abd9-2459e0311002';
const recipient = 'Support copilot';
const screenshotAllowed = { type: 'screenshot_allowed', grant_id: screenshotGrant, recipient };

async function screenshotViewer(encode = callback => callback(new Blob(['test pixels'], { type: 'image/png' }))) {
  const draws = [], responses = [];
  const t = await page({
    role: 'technician', localDer: der('technician'), remoteDer: der('participant'),
    newCanvas() {
      return { width: 0, height: 0, getContext: () => ({ drawImage: (...args) => draws.push(args) }), toBlob: encode };
    },
    post(url, options) { responses.push({ url, body: JSON.parse(options.body) }); return Promise.resolve({ ok: true }); },
  });
  t.el('support').dataset.csrf = 'viewer-form-token';
  await t.recv(state('connecting'));
  await t.recv(offer());
  const pc = t.peers[0], video = t.el('remote');
  const track = Object.assign(new EventTarget(), { kind: 'video', readyState: 'live' });
  const stream = Object.assign(new EventTarget(), { getVideoTracks: () => [track] });
  Object.assign(video, { videoWidth: 640, videoHeight: 360, readyState: 2 });
  pc.connect();
  pc.ontrack({ track, streams: [stream] });
  await t.recv(state('connected'));
  let next;
  video.requestVideoFrameCallback = cb => { next = cb; return 1; };
  video.cancelVideoFrameCallback = () => { next = undefined; };
  const curve = { name: 'ECDH', namedCurve: 'P-256' };
  const clientKey = await webcrypto.subtle.generateKey(curve, false, ['deriveKey']);
  const rawKey = await webcrypto.subtle.exportKey('raw', clientKey.publicKey);
  const msg = { type: 'screenshot_capture', grant_id: screenshotGrant, request_id: screenshotRequest,
    public_key: Buffer.from(rawKey).toString('base64'), crop: { x: 0.25, y: 0.5, width: 0.5, height: 0.5 } };
  return { t, video, track, msg, curve, clientKey, responses, draws, frame: (receiveTime = 5000) => next(5000, { receiveTime }) };
}

test('screenshots require a separate named participant grant and can be switched off while the share continues', async () => {
  const { p, tDer } = await consentedParticipant();
  await p.recv({ type: 'signal', data: { commit: await commitOf(tDer) } });
  p.peers[0].connect();
  await p.recv(state('connected'));
  await p.recv(screenshotAllowed);
  assert.equal(p.sent('screenshot_permission').length, 0);
  await p.recv({ ...screenshotAllowed, type: 'screenshot_consent' });
  assert.equal(p.el('screenshot-panel').hidden, false);
  assert.equal(p.el('screenshot-recipient').textContent, recipient);
  assert.equal(p.el('screenshot-revoke').hidden, true);
  p.el('screenshot-allow').click();
  assert.deepEqual(p.sent('screenshot_permission').at(-1), { type: 'screenshot_permission', grant_id: screenshotGrant, allow: true });
  await p.recv(screenshotAllowed);
  assert.equal(p.el('screenshot-revoke').hidden, false);
  p.el('screenshot-revoke').click();
  assert.deepEqual(p.sent('screenshot_permission').at(-1), { type: 'screenshot_permission', grant_id: screenshotGrant, allow: false });
  assert.equal(p.el('screenshot-panel').hidden, true);
  assert.equal(p.track.stopped, false);
  await p.recv(screenshotAllowed);
  assert.equal(p.el('screenshot-panel').hidden, true, 'a late acknowledgement cannot reinstate permission');
});

test('one authorized fresh frame is cropped and encrypted to the requesting MCP key', async () => {
  const { t, msg, curve, clientKey, draws, responses, frame } = await screenshotViewer();
  await t.recv(msg);
  assert.equal(responses.length, 0);
  await t.recv(screenshotAllowed);
  const capturing = t.recv(msg);
  frame();
  await capturing;
  assert.equal(draws.length, 1);
  assert.deepEqual(draws[0].slice(1), [160, 180, 320, 180, 0, 0, 320, 180]);
  const [{ url, body }] = responses;
  assert.equal(url, '/support/' + SID + '/screenshot/' + screenshotRequest);
  assert.equal(body.csrf, 'viewer-form-token');
  assert.equal(body.grant_id, screenshotGrant);
  assert.equal(body.error, undefined);
  const { public_key, iv, ciphertext } = body.envelope;
  const peer = await webcrypto.subtle.importKey('raw', Buffer.from(public_key, 'base64'), curve, false, []);
  const key = await webcrypto.subtle.deriveKey({ name: 'ECDH', public: peer }, clientKey.privateKey, { name: 'AES-GCM', length: 256 }, false, ['decrypt']);
  const aad = new TextEncoder().encode(['flyw8t-screenshot-v1', SID, screenshotRequest].join('\n'));
  const decrypted = await webcrypto.subtle.decrypt({ name: 'AES-GCM', iv: Buffer.from(iv, 'base64'), additionalData: aad }, key, Buffer.from(ciphertext, 'base64'));
  const bytes = Buffer.from(decrypted);
  assert.equal(bytes.readUInt32BE(8), 320);
  assert.equal(bytes.readUInt32BE(12), 180);
  assert.ok(Math.abs(Date.now() - Number(bytes.readBigUInt64BE(0))) < 3000);
  assert.equal(bytes.subarray(16).toString(), 'test pixels');
  await t.recv(msg);
  assert.equal(responses.length, 1);
});

test('stale picture produces only an actionable error, even with WebRTC still connected', async () => {
  const { t, msg, frame, draws, responses } = await screenshotViewer();
  await t.recv(screenshotAllowed);
  const capturing = t.recv(msg);
  frame(500);
  await capturing;
  assert.equal(draws.length, 0);
  assert.equal(responses[0].body.error, 'no_fresh_frame');
  assert.equal(responses[0].body.envelope, undefined);
  assert.match(t.el('screenshot-status').textContent, /keep the viewer visible/i);
});

test('an invalid crop discloses no pixels; resizing for the PNG limit reuses the captured frame', async () => {
  let encodes = 0;
  const { t, msg, frame, draws, responses } = await screenshotViewer(callback => {
    const data = ++encodes === 1 ? new Uint8Array(600 * 1024) : 'smaller';
    callback(new Blob([data], { type: 'image/png' }));
  });
  await t.recv(screenshotAllowed);
  const outside = t.recv({ ...msg, crop: { x: 0.8, y: 0, width: 0.5, height: 1 } });
  frame();
  await outside;
  assert.equal(draws.length, 0);
  assert.equal(responses[0].body.error, 'capture_failed');
  assert.equal(responses[0].body.envelope, undefined);

  const inside = t.recv({ ...msg, request_id: '00223344-0000-0000-0000-000000000003' });
  frame();
  await inside;
  assert.equal(encodes, 2);
  assert.equal(draws.length, 2);
  assert.equal(draws[0][0], t.el('remote'));
  assert.notEqual(draws[1][0], t.el('remote'), 'the resize must not sample a later image');
  assert.ok(responses[1].body.envelope.ciphertext);
});

test('revocation or a changed source during PNG encoding discards the capture', async () => {
  for (const revoke of ['grant', 'source']) {
    let finish;
    const { t, msg, frame, track, responses } = await screenshotViewer(callback => { finish = callback; });
    await t.recv(screenshotAllowed);
    const capturing = t.recv(msg);
    frame();
    await tick();
    if (revoke === 'grant') await t.recv({ type: 'screenshot_revoked', grant_id: screenshotGrant });
    else track.dispatchEvent(new Event('mute'));
    finish(new Blob(['old frame'], { type: 'image/png' }));
    await capturing;
    assert.equal(responses.length, 0);
    assert.equal(t.el('screenshot-status').hidden, true);
    if (revoke === 'source') assert.equal(t.sent('screenshot_permission').at(-1).allow, false);
  }
});

test('ICE received before the peer and during setRemoteDescription is applied in arrival order', async () => {
  let start, release;
  const started = new Promise(r => { start = r; });
  const gate = new Promise(r => { release = r; });
  const t = await page({ role: 'technician', localDer: der('t'), remoteDer: der('p'),
    beforeRemote() { start(); return gate; } });
  await t.recv(state('connecting'));
  await t.recv(candidate('before-peer'));
  const applying = t.recv(offer());
  await started;
  await t.recv(candidate('during-sdp'));
  assert.deepEqual(t.peers[0].appliedIce, []);
  release();
  await applying;
  await t.recv(candidate('after-sdp'));
  assert.deepEqual(t.peers[0].appliedIce, ['before-peer', 'during-sdp', 'after-sdp']);
});

test('the participant applies queued ICE only after receiving its answer', async () => {
  const { p, tDer } = await consentedParticipant();
  await p.recv({ type: 'signal', data: { commit: await commitOf(tDer) } });
  await p.recv(candidate('before-answer'));
  assert.deepEqual(p.peers[0].appliedIce, []);
  await p.recv({ type: 'signal', data: { sdp: { type: 'answer', sdp: VIDEO_SDP } } });
  assert.deepEqual(p.peers[0].appliedIce, ['before-answer']);
});

test('an SDP operation completing after revocation cannot flush early ICE or answer', async () => {
  let started, release;
  const entered = new Promise(r => { started = r; });
  const gate = new Promise(r => { release = r; });
  const t = await page({ role: 'technician', localDer: der('t'), remoteDer: der('p'),
    beforeRemote() { started(); return gate; } });
  await t.recv(state('connecting'));
  await t.recv(candidate('early'));
  const applying = t.recv(offer());
  await entered;
  await t.recv({ type: 'ended', state: 'revoked', label: 'Ended' });
  assert.equal(t.peers[0].closed, true);
  release();
  await applying;
  assert.deepEqual(t.peers[0].appliedIce, []);
  assert.equal(t.sent('signal').filter(m => m.data.sdp).length, 0);
});

test('revocation interrupts an ICE drain without waiting for the browser operation', async () => {
  const t = await page({ role: 'technician', localDer: der('t'), remoteDer: der('p') });
  await t.recv(state('connecting'));
  await t.recv(offer());
  const pc = t.peers[0];
  let release, start;
  const began = new Promise(r => { start = r; });
  const gate = new Promise(r => { release = r; });
  pc.addIceCandidate = async c => { pc.appliedIce.push(c.candidate); start(); await gate; };
  const first = t.recv(candidate('in-progress'));
  await began;
  const later = t.recv(candidate('queued'));
  await t.recv({ type: 'ended', state: 'revoked', label: 'Ended' });
  assert.equal(pc.closed, true);
  release();
  await Promise.all([first, later]);
  assert.deepEqual(pc.appliedIce, ['in-progress']);
});

test('excess pending ICE ends the attempt and a later offer cannot reopen it', async () => {
  const t = await page({ role: 'technician', localDer: der('t'), remoteDer: der('p') });
  await t.recv(state('connecting'));
  for (let i = 0; i < 150; i++) await t.ws.onmessage({ data: JSON.stringify(candidate(String(i))) });
  assert.equal(t.el('support').dataset.state, 'ended');
  assert.equal(t.sent('end').length, 1);
  await t.recv(offer());
  assert.equal(t.peers.length, 0);
});

function routeStats(local, remote, selected = 'using') {
  return new Map([
    ['transport', { type: 'transport', selectedCandidatePairId: selected }],
    ['unused', { type: 'candidate-pair', nominated: true, localCandidateId: 'another', remoteCandidateId: 'r' }],
    ['another', { type: 'local-candidate', candidateType: 'relay' }],
    ['using', { type: 'candidate-pair', localCandidateId: 'l', remoteCandidateId: 'r' }],
    ['l', { type: 'local-candidate', candidateType: local, address: '192.0.2.100' }],
    ['r', { type: 'remote-candidate', candidateType: remote, address: '198.51.100.42' }],
  ]);
}

test('route disclosure reads the selected pair on demand and tracks path changes while open', async () => {
  const t = await page({ role: 'technician', localDer: der('t'), remoteDer: der('p') });
  await t.recv(state('connecting'));
  await t.recv(offer());
  const pc = t.peers[0];
  const details = t.el('connection-details');
  const route = t.el('connection-route');
  const ice = new EventTarget();
  ice.onselectedcandidatepairchange = null;
  const dtls = pc.getReceivers()[0].transport;
  pc.getReceivers = () => [{ transport: { ...dtls, iceTransport: ice } }];
  let lookups = 0;
  let stats = routeStats('srflx', 'host');
  pc.getStats = async () => { lookups++; return stats; };
  pc.connect();
  assert.equal(lookups, 0);
  details.open = true;
  await details.handlers.toggle();
  assert.equal(route.textContent, 'Direct');
  for (const [local, remote, selected, label] of [
    ['host', 'relay', 'using', 'TURN relay'],
    ['relay', 'host', 'using', 'TURN relay'],
    ['host', undefined, 'using', 'Unavailable'],
    ['host', 'host', 'missing', 'Unavailable'],
  ]) {
    stats = routeStats(local, remote, selected);
    ice.dispatchEvent(new Event('selectedcandidatepairchange'));
    await tick();
    assert.equal(route.textContent, label);
  }
  details.open = false;
  await details.handlers.toggle();
  ice.dispatchEvent(new Event('selectedcandidatepairchange'));
  await tick();
  assert.equal(lookups, 5);
  // When the browser exposes the actual pair on the ICE transport, no stats lookup is needed.
  ice.getSelectedCandidatePair = () => ({ local: { type: 'host' }, remote: { type: 'relay' } });
  details.open = true;
  await details.handlers.toggle();
  assert.equal(route.textContent, 'TURN relay');
  assert.equal(lookups, 5);
});

test('late route stats cannot overwrite a newer selected pair, disconnect, or revocation', async () => {
  const t = await page({ role: 'technician', localDer: der('t'), remoteDer: der('p') });
  await t.recv(state('connecting'));
  await t.recv(offer());
  const pc = t.peers[0];
  const details = t.el('connection-details');
  const route = t.el('connection-route');
  pc.connect();
  details.open = true;
  let release;
  const slow = () => new Promise(r => { release = () => r(routeStats('host', 'relay')); });
  pc.getStats = slow;
  const pending = details.handlers.toggle();
  pc.connectionState = 'disconnected';
  pc.onconnectionstatechange();
  assert.equal(route.textContent, 'Unavailable');
  pc.getStats = async () => routeStats('host', 'srflx');
  pc.connect();
  await tick();
  assert.equal(route.textContent, 'Direct');
  release();
  await pending;
  assert.equal(route.textContent, 'Direct');
  pc.getStats = slow;
  const lastLookup = details.handlers.toggle();
  await t.recv({ type: 'ended', state: 'revoked', label: 'Ended' });
  release();
  await lastLookup;
  assert.equal(route.textContent, 'Unavailable');
  assert.equal(t.el('viewer').hidden, true);
});

test('a normal connection stays quiet; repeated waiting updates keep one actionable hint', async () => {
  const t = await page({ role: 'technician', localDer: der('t'), remoteDer: der('p') });
  await t.recv({ ...state('waiting'), peer_present: false });
  assert.equal(t.el('peer').textContent, '');
  t.showDelayedHint();
  assert.match(t.el('peer').textContent, /invitation/i);
  await t.recv({ ...state('waiting'), peer_present: false });
  assert.match(t.el('peer').textContent, /invitation/i);
  await t.recv(state('connecting'));
  assert.equal(t.el('peer').textContent, '');
  await t.recv({ type: 'ended', state: 'revoked', label: 'Access ended' });
  t.showDelayedHint();
  assert.equal(t.el('state').textContent, 'Access ended');
  assert.equal(t.el('peer').textContent, '');
});

test('a technician reports connected only after a displayable frame and a connected transport', async () => {
  const t = await page({ role: 'technician', localDer: der('t'), remoteDer: der('p') });
  await t.recv(state('connecting'));
  await t.recv(offer());
  const pc = t.peers[0];
  const video = t.el('remote');
  let frame;
  video.requestVideoFrameCallback = cb => { frame = cb; };
  pc.ontrack({ track: { kind: 'video' }, streams: [{}] });
  pc.connect();
  assert.equal(t.sent('media').length, 0);
  await t.recv(state('connected'));
  assert.notEqual(t.el('support').dataset.state, 'connected');
  t.showDelayedHint();
  assert.match(t.el('peer').textContent, /first frame/i);
  frame();
  assert.equal(t.sent('media').length, 1);
  assert.equal(t.el('support').dataset.state, 'connected');
  assert.equal(t.el('peer').textContent, '');
  pc.connectionState = 'disconnected';
  pc.onconnectionstatechange();
  await t.recv(state('connected'));
  assert.equal(t.el('support').dataset.state, 'interrupted');
  t.showDelayedHint();
  assert.match(t.el('peer').textContent, /connection/i);
  pc.connect();
  assert.notEqual(t.el('support').dataset.state, 'connected');
  frame();
  assert.equal(t.el('support').dataset.state, 'connected');
  assert.equal(t.sent('media').length, 1);
  assert.equal(t.peers.length, 1);
});

test('a frame delivered after revocation cannot reopen the viewer or report media', async () => {
  const t = await page({ role: 'technician', localDer: der('t'), remoteDer: der('p') });
  await t.recv(state('connecting'));
  await t.recv(offer());
  const pc = t.peers[0];
  const video = t.el('remote');
  pc.connect();
  pc.ontrack({ track: { kind: 'video' }, streams: [{}] });
  const lateFrame = video.onloadeddata;
  await t.recv({ type: 'ended', state: 'revoked', label: 'Access ended' });
  lateFrame();
  t.showDelayedHint();
  assert.equal(t.sent('media').length, 0);
  assert.equal(t.el('support').dataset.state, 'ended');
  assert.equal(t.el('viewer').hidden, true);
  assert.equal(t.el('peer').textContent, '');
});

async function consentedParticipant(opts = {}) {
  const tDer = der('technician');
  const p = await page({ role: 'participant', localDer: der('participant'), remoteDer: opts.remoteDer || tDer });
  const allowing = p.el('allow').click();
  await p.pick();
  await allowing;
  assert.equal(p.sent('approve').length, 1);
  await p.recv(state('connecting'));
  return { p, tDer };
}

test('losing the signaling socket stops capture and closes the connection', async () => {
  const { p, tDer } = await consentedParticipant();
  await p.recv({ type: 'signal', data: { commit: await commitOf(tDer) } });
  assert.equal(p.peers.length, 1);
  p.ws.readyState = 3;
  p.ws.onclose();
  assert.equal(p.track.stopped, true);
  assert.equal(p.peers[0].closed, true);
  assert.equal(p.el('support').dataset.state, 'ended');
  assert.equal(p.el('end').hidden, true);
});

test('End works with no socket: capture stops locally first', async () => {
  const { p } = await consentedParticipant();
  p.ws.readyState = 3;
  p.el('end').click();
  assert.equal(p.track.stopped, true);
  assert.equal(p.el('support').dataset.state, 'ended');
});

test('a screen chosen after the session ended is stopped at once and never approved', async () => {
  const p = await page({ role: 'participant', localDer: der('p'), remoteDer: der('t') });
  const allowing = p.el('allow').click();
  await p.recv({ type: 'ended', state: 'revoked', label: 'Ended by the technician' });
  await p.pick();
  await allowing;
  assert.equal(p.track.stopped, true);
  assert.equal(p.sent('approve').length, 0);
  assert.equal(p.peers.length, 0);
});

test('Allow cannot open a second picker while one is open', async () => {
  const p = await page({ role: 'participant', localDer: der('p'), remoteDer: der('t') });
  p.el('allow').click();
  p.el('allow').click();
  assert.equal(p.pickerCalls(), 1);
  await p.cancelPicker();
  assert.equal(p.el('allow').disabled, false, 'a cancelled picker can be retried');
});

test('the participant makes no offer until the technician has committed', async () => {
  const { p, tDer } = await consentedParticipant();
  assert.equal(p.peers.length, 0);
  assert.equal(p.sent('signal').length, 0);
  await p.recv({ type: 'signal', data: { commit: await commitOf(tDer) } });
  assert.equal(p.peers.length, 1);
  assert.equal(p.sent('signal')[0].data.sdp.type, 'offer');
});

test('a certificate that does not match the commitment ends the session', async () => {
  const { p, tDer } = await consentedParticipant({ remoteDer: der('someone in the middle') });
  await p.recv({ type: 'signal', data: { commit: await commitOf(tDer) } });
  p.peers[0].connect();
  await settle();
  assert.equal(p.el('support').dataset.sas, 'mismatch');
  assert.equal(p.track.stopped, true);
  assert.equal(p.sent('end').length, 1);
  assert.equal(p.sent('media').length, 0, 'a rejected peer cannot create a connected audit event');
  assert.equal(p.el('sas-box').hidden, true, 'no code is shown');
});

test('both sides derive the same code from the certificates in use', async () => {
  const { p, tDer } = await consentedParticipant();
  await p.recv({ type: 'signal', data: { commit: await commitOf(tDer) } });
  p.peers[0].connect();
  await settle();
  assert.equal(p.el('support').dataset.sas, 'shown');
  assert.match(p.sas(), /^\d{3} \d{3}$/);
  assert.deepEqual(p.sent('media'), [{ type: 'media', state: 'connected' }]);

  const t = await page({ role: 'technician', localDer: tDer, remoteDer: der('participant') });
  await t.recv(state('connecting'));
  const commits = t.sent('signal').filter((m) => m.data.commit);
  assert.equal(commits.length, 1);
  assert.equal(commits[0].data.commit, await commitOf(tDer), 'the commitment is to its own certificate');
  await t.recv(offer());
  t.peers[0].connect();
  t.peers[0].ontrack({ track: { kind: 'video' }, streams: [{}] });
  t.el('remote').onloadeddata();
  await settle();
  assert.equal(t.sas(), p.sas());
  assert.equal(t.sent('media').length, 1);
});

test('the technician answers one offer only', async () => {
  const t = await page({ role: 'technician', localDer: der('t'), remoteDer: der('p') });
  await t.recv(state('connecting'));
  await t.recv(offer(VIDEO_SDP + 'a=one'));
  await t.recv(offer(VIDEO_SDP + 'a=two'));
  assert.equal(t.peers.length, 1);
  assert.match(t.peers[0].remoteDescription.sdp, /a=one/);
});

// An independent computation of the code, so a constant or a wrong formula fails.
async function expectedCode(techDer, partDer) {
  const input = `flyw8t-sas-v1|${SID}|${await sha(techDer)}|${await sha(partDer)}`;
  const d = new Uint8Array(await webcrypto.subtle.digest('SHA-256', new TextEncoder().encode(input)));
  const n = (d[0] * 2 ** 24 + d[1] * 2 ** 16 + d[2] * 2 ** 8 + d[3]) % 1000000;
  const s = String(n).padStart(6, '0');
  return `${s.slice(0, 3)} ${s.slice(3)}`;
}

async function connectedTechnician(partDer) {
  const tDer = der('technician');
  const t = await page({ role: 'technician', localDer: tDer, remoteDer: partDer });
  await t.recv(state('connecting'));
  await t.recv(offer());
  t.peers[0].connect();
  await settle();
  return { t, tDer };
}

test('the code is the specified hash of both certificates and changes with either', async () => {
  const pA = der('participant A');
  const { t, tDer } = await connectedTechnician(pA);
  assert.equal(t.sas(), await expectedCode(tDer, pA));
  const { t: t2 } = await connectedTechnician(der('participant B'));
  assert.notEqual(t2.sas(), t.sas(), 'a different participant certificate gives a different code');
  assert.equal(t2.sas(), await expectedCode(tDer, der('participant B')));
});

test('an offer with more than one media section is refused, unanswered', async () => {
  const t = await page({ role: 'technician', localDer: der('t'), remoteDer: der('p') });
  await t.recv(state('connecting'));
  await t.recv(offer(VIDEO_SDP + ['m=video 9 UDP/TLS/RTP/SAVPF 97', 'a=mid:1', ''].join(CRLF)));
  assert.equal(t.peers.length, 0);
  assert.equal(t.sent('signal').filter((m) => m.data.sdp).length, 0);
  assert.equal(t.el('support').dataset.state, 'ended');
});

test('a second transport or a second track ends the session instead of showing it', async () => {
  const t = await page({ role: 'technician', localDer: der('t'), remoteDer: der('p'), transports: 2 });
  await t.recv(state('connecting'));
  await t.recv(offer());
  t.peers[0].connect();
  await settle();
  assert.equal(t.el('support').dataset.state, 'ended', 'two transports: no code computed over one of them');
  assert.notEqual(t.el('support').dataset.sas, 'shown');

  const u = await page({ role: 'technician', localDer: der('t'), remoteDer: der('p') });
  await u.recv(state('connecting'));
  await u.recv(offer());
  const video = { kind: 'video' };
  u.peers[0].ontrack({ track: video, streams: [{ id: 'genuine' }] });
  assert.equal(u.el('remote').srcObject.id, 'genuine');
  u.peers[0].ontrack({ track: video, streams: [{ id: 'injected' }] });
  assert.equal(u.el('support').dataset.state, 'ended');
  assert.equal(u.el('remote').srcObject, null, 'nothing stays on screen');
});

test('an offer still waiting for the certificate is dropped if the session ends meanwhile', async () => {
  const t = await page({ role: 'technician', localDer: der('t'), remoteDer: der('p'), delayCert: true });
  const handling = t.recv(offer());
  await t.recv({ type: 'ended', state: 'closed', label: 'Ended' });
  await t.releaseCert();
  await handling;
  assert.equal(t.peers.length, 0, 'no connection is created after the end');
  assert.equal(t.sent('signal').length, 0, 'no answer is sent after the end');
});

test('leaving the page ends the session', async () => {
  const { p } = await consentedParticipant();
  p.windowHandlers.pagehide();
  assert.equal(p.track.stopped, true);
  assert.equal(p.sent('end').length, 1);
});

test('a certificate that arrives just after "connected" still gives a code', async () => {
  const tDer = der('technician');
  const pDer = der('participant');
  const t = await page({ role: 'technician', localDer: tDer, remoteDer: pDer, lateCerts: 3 });
  await t.recv(state('connecting'));
  await t.recv(offer());
  const pc = t.peers[0];
  pc.connect();
  pc.ontrack({ track: { kind: 'video' }, streams: [{}] });
  t.el('remote').onloadeddata();
  assert.equal(t.sent('media').length, 0, 'a rendered frame still waits for the transport check');
  await new Promise((r) => setTimeout(r, 600));
  await settle();
  assert.equal(t.el('support').dataset.sas, 'shown');
  assert.equal(t.sas(), await expectedCode(tDer, pDer));
  assert.deepEqual(t.sent('media'), [{ type: 'media', state: 'connected' }]);
});

test('a browser without certificate access reports media and shows that the code is unavailable', async () => {
  const t = await page({ role: 'technician', localDer: der('t'), certificateAccess: false });
  await t.recv(state('connecting'));
  await t.recv(offer());
  const pc = t.peers[0];
  pc.connect();
  pc.ontrack({ track: { kind: 'video' }, streams: [{}] });
  t.el('remote').onloadeddata();
  await settle();
  assert.equal(t.el('support').dataset.sas, 'unavailable');
  assert.deepEqual(t.sent('media'), [{ type: 'media', state: 'connected' }]);
});

test('control session: Allow consents without a picker, then offers the helper', async () => {
  const p = await page({ role: 'participant', localDer: der('p'), remoteDer: der('t'), control: true });
  await p.el('allow').click();
  assert.equal(p.pickerCalls(), 0, 'the helper captures, not the browser');
  assert.equal(p.sent('approve').length, 1);
  await p.recv(state('awaiting_helper'));
  assert.equal(p.el('helper-box').hidden, false);
  await p.recv({ type: 'helper', download: '/s/helper/download', expires_in_secs: 120 });
  assert.equal(p.el('helper-link').href, '/s/helper/download');
  // Only a same-server helper path is ever put in the link.
  await p.recv({ type: 'helper', download: 'https://evil.example/helper.exe', expires_in_secs: 120 });
  assert.equal(p.el('helper-link').href, '/s/helper/download');
  // The browser page never makes an offer in a control session.
  await p.recv(state('connecting'));
  assert.equal(p.peers.length, 0);
  await p.recv({ type: 'ended', state: 'closed', label: 'Ended' });
  assert.equal(p.el('helper-box').hidden, true);
});

test('control session: Allow requires a connected support socket and a fresh click', async () => {
  const p = await page({ role: 'participant', localDer: der('p'), remoteDer: der('t'), control: true, initialSocketState: 0 });
  assert.equal(p.el('allow').disabled, true);
  await p.el('allow').click();
  assert.equal(p.sent('approve').length, 0);

  p.ws.readyState = 1;
  p.ws.onopen();
  assert.equal(p.el('allow').disabled, false);
  assert.equal(p.sent('approve').length, 0);
  await p.el('allow').click();
  await p.el('allow').click();
  assert.equal(p.sent('approve').length, 1);
});

test('control session: Cancel ends the session even if the helper was already allowed', async () => {
  const p = await page({ role: 'participant', localDer: der('p'), remoteDer: der('t'), control: true });
  await p.el('allow').click();
  await p.recv(state('awaiting_helper'));
  await p.recv(state('connecting'));
  p.el('cancel-helper').click();
  assert.equal(p.sent('end').length, 1, 'End, which stops any state, not Decline');
  assert.equal(p.sent('decline').length, 0);
  assert.equal(p.el('support').dataset.state, 'ended');
});
