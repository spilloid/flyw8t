// flyw8t attended support (browser screen view). Invitation, review and viewer pages.
// The server relays signaling only after the participant allows; media is WebRTC between the
// two browsers.
//
// Fail closed: whenever this page can no longer reach the server (or the person ends the
// session, or the page goes away) it stops capture and closes the media connection itself,
// without waiting for anyone.
//
// Security code (docs/attended-support.md § Security code): each browser fixes its DTLS
// certificate before any signaling. Right after consent the technician sends a commitment to
// its certificate; the participant refuses to make an offer until it has one, and once media
// connects it checks that the certificate actually in use matches it. Both then show a code
// derived from the two certificates actually in use, which the people compare out loud.
(() => {
  'use strict';
  const root = document.getElementById('support');
  if (!root) {
    const form = document.getElementById('join-request');
    if (!form) return;
    const hint = document.getElementById('join-hint');
    const invite = location.hash.slice(1);
    window.addEventListener('hashchange', () => { if (!location.hash || !invite) location.reload(); });
    if (invite && !/^[A-Za-z0-9_-]{43}$/.test(invite)) {
      hint.textContent = 'This link is incomplete. Ask for the original link or a new invitation.';
      return;
    }
    // Detect the capture and verification APIs, never the phone model.
    const peer = window.RTCPeerConnection;
    const sender = window.RTCRtpSender?.prototype;
    const required = [
      ['getDisplayMedia', navigator.mediaDevices?.getDisplayMedia],
      ['crypto.subtle.digest', window.crypto?.subtle?.digest],
      ['generateCertificate', peer?.generateCertificate],
      ['getFingerprints', window.RTCCertificate?.prototype?.getFingerprints],
      ['getRemoteCertificates', window.RTCDtlsTransport?.prototype?.getRemoteCertificates],
      ['getSenders', peer?.prototype?.getSenders],
      ['addTransceiver', peer?.prototype?.addTransceiver],
      ['replaceTrack', sender?.replaceTrack],
    ];
    const missing = required.filter(([, fn]) => typeof fn !== 'function').map(([name]) => name);
    if (!sender || !('transport' in sender)) missing.push('RTCRtpSender.transport');
    if (missing.length) {
      hint.textContent = missing.includes('getDisplayMedia')
        ? 'This browser can’t share your screen.'
        : 'This browser can’t verify a secure screen share.';
      document.getElementById('missing-features').textContent = 'Unavailable here: ' + missing.join(', ');
      document.getElementById('join-fallback').hidden = false;
      const open = document.getElementById('open-app');
      if (open && location.pathname === '/mobile/join') {
        document.querySelector('#join-fallback details').open = true;
      }
      if (open && invite && location.pathname === '/join') {
        open.hidden = false;
        open.addEventListener('click', () => {
          const current = location.hash.slice(1);
          if (/^[A-Za-z0-9_-]{43}$/.test(current)) location.assign('/mobile/join#' + current);
        });
      }
      return;
    }
    if (invite) {
      const code = form.elements.namedItem('code');
      code.disabled = true;
      document.getElementById('manual-code').hidden = true;
      // No network request, external URL, storage or hidden credential
      // until the participant explicitly submits the review form.
      form.addEventListener('formdata', event => {
        const current = location.hash.slice(1);
        if (/^[A-Za-z0-9_-]{43}$/.test(current)) event.formData.set('invite', current);
      });
    }
    form.hidden = false;
    return;
  }
  const role = root.dataset.role;
  // A control session: the native helper captures and takes input (ADR-0012); this page only
  // consents, shows status, offers the helper and can end it.
  const control = root.dataset.control === '1';
  const mobile = root.dataset.mobile === '1';
  const browserJoin = mobile && role === 'participant';
  const noPicker = role === 'participant' && !control && typeof navigator.mediaDevices?.getDisplayMedia !== 'function';
  const sessionId = root.dataset.session || '';
  // Normal ICE gathers direct and relay candidates in the same negotiation.
  // Only the server can select the pilot's relay-only configuration.
  const config = JSON.parse(root.dataset.ice || '[]');
  const relayOnly = config?.iceTransportPolicy === 'relay';
  const ice = relayOnly ? config.iceServers : config;
  const hasTurn = Array.isArray(ice) && ice.some(server =>
    [server?.urls].flat().some(url => typeof url === 'string' && /^turns?:/i.test(url)));
  if (mobile) {
    delete root.dataset.ice;
    root.dataset.icePolicy = relayOnly ? 'relay' : 'all';
  }
  const $ = (id) => document.getElementById(id);
  const setText = (id, text) => { const el = $(id); if (el && el.textContent !== text) el.textContent = text; };
  const show = (id, on) => { const el = $(id); if (el) el.hidden = !on; };
  const path = role === 'technician'
    ? `/api/support/${sessionId}/ws`
    : browserJoin ? '/api/support/mobile/ws' : '/api/support/participant/ws';

  let ws = null;
  let pc = null;
  let stream = null;
  let ended = false;
  let endingHere = false;
  let cert = null;
  let commitment = null; // participant: the technician's commitment, from signaling
  let committed = false; // technician: commitment sent
  let committing = false;
  let acceptedSdp = false; // exactly one remote offer (technician) or answer (participant)
  const pendingIce = [];
  const maxPendingIce = 64;
  let iceReadyPeer = null;
  let drainingIce = null;
  let epoch = 0; // bumped by every teardown: async work started before it must not act after it
  let sessionState = root.dataset.state;
  let sessionLabel = $('state').textContent;
  let peerPresent = false;
  let frameReady = false;
  let verifiedSender;
  let hint = '';
  let hintTimer;
  const routeDetails = role === 'technician' && $('connection-details');
  let routeTransport = null;
  let routeGeneration = 0;
  let routeTimer;
  let lastRoute = 'Unavailable';
  let relayGathered = false;
  let turnError = false;
  let heartbeatSeen = false;

  // Only fixed categories and elapsed time may appear in diagnostics. ICE
  // events and exceptions can contain addresses, usernames and secret URLs.
  function failureDetails(reason) {
    const mode = relayOnly ? 'Relay only' : 'Automatic';
    const relay = relayGathered ? 'TURN candidate gathered'
      : turnError ? 'TURN request failed' : hasTurn ? 'No TURN candidate seen' : 'TURN not configured';
    const heartbeat = heartbeatSeen
      ? 'Last server heartbeat ' + Math.floor((elapsed() - lastHeartbeat) / 1000) + 's ago'
      : 'No server heartbeat received';
    root.dataset.failure = reason;
    return [mode, relay, 'Last route ' + lastRoute, heartbeat].join(' · ');
  }

  function failed(reason, label) {
    endHere('connection_failed', label, reason);
  }

  function transportLost(conn) {
    const iceState = conn.iceConnectionState;
    if (iceState === 'failed') {
      failed('ice-failed', 'ICE could not find a working network route. Sharing stopped.');
    } else if (iceState === 'disconnected') {
      failed('ice-disconnected', 'The ICE network route was interrupted. Sharing stopped.');
    } else if (mediaTransport()?.state === 'failed') {
      failed('dtls-failed', 'The secure connection failed during DTLS. Sharing stopped.');
    } else {
      failed('transport-lost', 'The screen connection was lost. Sharing stopped.');
    }
  }

  // Use monotonic progress plus suspend gaps on platforms whose performance
  // clock pauses during sleep. Count a forward jump once. A later wall-clock
  // correction must never lengthen a heartbeat window or sharing deadline.
  let previousTick = mobile ? performance.now() : 0;
  let previousWall = Date.now();
  let duration = 0;
  const elapsed = () => {
    const tick = performance.now();
    const wall = Date.now();
    const delta = Math.max(0, tick - previousTick);
    const gap = wall - previousWall - delta;
    previousTick = tick;
    previousWall = wall;
    // Avoid accumulating ordinary timer rounding on every sample.
    duration += delta + (gap > 100 ? gap : 0);
    return duration;
  };
  let lastHeartbeat = 0;
  const phoneLimitMs = 7200 * 1000;
  let phoneDeadline = Infinity;
  let phoneTimer;
  let expiryTimer;
  const countdown = (ms) => {
    const seconds = Math.max(0, Math.ceil(ms / 1000));
    const minutes = Math.floor(seconds / 60);
    const prefix = minutes < 60 ? minutes : Math.floor(minutes / 60) + ':' + String(minutes % 60).padStart(2, '0');
    return prefix + ':' + String(seconds % 60).padStart(2, '0');
  };

  function clearInvite() {
    const link = $('mobile-link');
    if (link) link.value = '';
    $('mobile-invite')?.remove();
  }

  function tightenDeadline(remaining) {
    const limit = elapsed() + Math.min(remaining, phoneLimitMs);
    if (limit >= phoneDeadline) return;
    phoneDeadline = limit;
    clearTimeout(expiryTimer);
    // The status clock is only for display. Schedule teardown separately.
    expiryTimer = setTimeout(() => endHere('closed', 'Sharing stopped at the 2-hour limit.', null, 'deadline'),
      Math.max(0, limit - elapsed()));
  }

  function checkPhone() {
    if (ended) return false;
    const now = elapsed();
    if (now >= phoneDeadline) {
      endHere('closed', 'Sharing stopped at the 2-hour limit.', null, 'deadline');
      return false;
    }
    if (now - lastHeartbeat >= 15000) {
      failed('heartbeat-timeout', 'No server heartbeat for 15 seconds. Sharing stopped. Create a new invitation to try again.');
      return false;
    }
    if (Number.isFinite(phoneDeadline)) {
      setText('phone-remaining', countdown(phoneDeadline - now) + ' remaining');
    } else if (sessionState === 'waiting' && $('mobile-invite')) {
      const left = Number(root.dataset.inviteMs) - now;
      if (left <= 0) {
        endHere('expired', 'Invitation expired. Create a new invitation.');
        return false;
      }
      setText('invite-remaining', countdown(left));
    }
    return true;
  }

  function bindPhoneViewer() {
    $('remote').disablePictureInPicture = true;
    $('remote').disableRemotePlayback = true;
    // Refreshing the viewer must not resubmit the create form.
    if ($('mobile-invite')) history.replaceState(null, '', `/support/${sessionId}`);
    $('copy-mobile-link')?.addEventListener('click', async () => {
      const link = $('mobile-link');
      if (!checkPhone() || sessionState !== 'waiting' || !link?.value) return;
      try {
        await navigator.clipboard.writeText(link.value);
        setText('mobile-copy-status', 'Link copied. Send it privately.');
      } catch (_) {
        link.hidden = false;
        link.focus();
        link.select();
        setText('mobile-copy-status', 'Link selected. Use Copy on your device.');
      }
    });
    const zoom = $('phone-zoom');
    zoom.addEventListener('change', () => {
      const viewport = $('phone-viewport');
      viewport.dataset.zoom = zoom.value;
      viewport.scrollTo(0, 0);
    });
    document.addEventListener('visibilitychange', checkPhone);
    phoneTimer = setInterval(checkPhone, 500);
    checkPhone();
  }

  const send = (msg) => { if (ws && ws.readyState === WebSocket.OPEN) ws.send(JSON.stringify(msg)); };
  const screenshots = mobile ? null : attendedScreenshots({
    root, role, session: sessionId, element: $, send,
    source: () => role === 'technician' ? $('remote')?.srcObject : stream,
    usable: () => !ended && !control && pc?.connectionState === 'connected' && (role === 'participant' || frameReady),
  });
  const hex = (buf) => Array.from(new Uint8Array(buf), (b) => b.toString(16).padStart(2, '0')).join('');
  const sha256 = async (data) => hex(await crypto.subtle.digest('SHA-256',
    typeof data === 'string' ? new TextEncoder().encode(data) : data));
  const certReady = Promise.resolve()
    .then(() => RTCPeerConnection.generateCertificate({ name: 'ECDSA', namedCurve: 'P-256' }))
    .then((c) => { cert = c; return c; })
    .catch(() => failed('certificate-local', 'This browser could not create a secure connection certificate.'));
  const localFingerprint = () => {
    if (mobile && !cert?.getFingerprints) return '';
    const f = cert.getFingerprints().find((x) => x.algorithm === 'sha-256');
    return f ? f.value.replace(/:/g, '').toLowerCase() : '';
  };
  const commitTo = (fp) => sha256(`flyw8t-sas-commit-v1|${sessionId}|${fp}`);

  const badgeClass = (state) => ({ connected: 'badge good', interrupted: 'badge busy', connection_failed: 'badge bad' }[state]
    || (['connecting', 'waiting', 'authorizing', 'created'].includes(state) ? 'badge busy' : 'badge neutral'));

  function setBadge(state, label) {
    const badge = $('state-badge');
    if (badge) { badge.textContent = label; badge.className = badgeClass(state); }
  }

  function delayedHint(next) {
    if (next === hint) return;
    clearTimeout(hintTimer);
    hint = next;
    setText('peer', '');
    show('peer', false);
    if (next) hintTimer = setTimeout(() => {
      setText('peer', next);
      show('peer', true);
    }, 2500);
  }

  function contextHint(state) {
    if (mobile && state === 'waiting') return $('mobile-invite') ? '' : 'Choose New invitation to replace a lost link or code.';
    if (mobile && state === 'authorizing') return 'Ask them to check your name and choose Share screen.';
    if (state === 'interrupted') return 'The screen connection was interrupted. Check that both devices are still online.';
    if (role === 'technician') {
      if (state === 'created' || state === 'waiting') return 'Send the participant the invitation link or code.';
      if (state === 'authorizing') return 'Ask the participant to review the request on their support page.';
      if (state === 'awaiting_helper') return 'Ask the participant to open the downloaded helper and review its request.';
    }
    if (state !== 'connecting') return '';
    if (!peerPresent) return 'Waiting for the other side. Check that they still have the session open.';
    if (role === 'technician' && pc?.connectionState === 'connected' && !frameReady)
      return 'Waiting for the first frame. Ask the participant to check their shared screen.';
    return 'The screen connection is still starting. Keep the session open on both devices.';
  }

  function render() {
    if (ended) return;
    let state = sessionState;
    let label = sessionLabel;
    const live = state === 'connecting' || state === 'connected';
    if (live && (pc?.connectionState === 'disconnected' || pc?.connectionState === 'failed')) {
      state = 'interrupted';
      label = 'Screen interrupted';
    } else if (state === 'connected' && !(control && role === 'participant')
      && (pc?.connectionState !== 'connected' || (role === 'technician' && !frameReady)
        || (mobile && root.dataset.sas !== 'shown'))) {
      state = 'connecting';
      label = 'Waiting for the screen';
    }
    if (mobile && !browserJoin) {
      label = ({
        waiting: 'Waiting for them to join',
        authorizing: 'Waiting for approval',
        connecting: 'Connecting…',
        connected: 'Live · View only',
      })[state] || label;
      if (state !== 'waiting') clearInvite();
      show('mobile-replace', state === 'waiting');
    }
    if (role === 'participant' && state === 'authorizing') {
      label = noPicker ? 'This browser cannot share a screen. Decline and ask for a new invitation on a supported device.' : 'Review the request, then allow or decline.';
    }
    root.dataset.state = state;
    setText('state', label);
    setBadge(state, label);
    delayedHint(contextHint(state));
    if (role === 'participant') {
      const heading = $('participant-heading');
      if (state !== 'authorizing' && heading?.dataset.live) setText('participant-heading', heading.dataset.live);
      if (browserJoin && state === 'authorizing') $('allow').disabled = !peerPresent || noPicker;
      show('screen-permissions', state === 'authorizing' && !noPicker);
      show('decide', state === 'authorizing');
      show('helper-box', control && state === 'awaiting_helper');
      show('end', live);
    } else {
      show('viewer', live);
    }
  }

  // Stop every local media resource. Safe to call any number of times.
  function stopMedia() {
    screenshots?.clear();
    epoch += 1; // anything still in flight (a screen picker, an offer, an answer) is now stale
    pendingIce.length = 0;
    iceReadyPeer = drainingIce = null;
    if (pc) { pc.close(); pc = null; }
    refreshRoute();
    if (stream) { stream.getTracks().forEach((t) => t.stop()); stream = null; }
    const video = $('remote');
    if (video) {
      if (mobile) {
        video.onpause = null;
        video.srcObject?.getTracks().forEach(track => track.stop());
      }
      video.srcObject = null;
      if (mobile) video.load();
    }
  }

  function finish(state, label, reason) {
    if (ended) return;
    ended = true;
    stopMedia();
    if (mobile) {
      clearInterval(phoneTimer);
      clearTimeout(expiryTimer);
      clearInvite();
      setText('sas', '');
      setText('phone-remaining', 'Stopped');
      show('mobile-replace', true);
    }
    delayedHint('');
    root.dataset.state = 'ended';
    setText('state', label);
    setBadge(state, label);
    if (role === 'participant') setText('participant-heading', 'Session ended');
    show('screen-permissions', false);
    show('decide', false);
    show('end', false);
    show('end-live', false);
    show('sas-box', false);
    show('viewer', false);
    show('helper-box', false);
    if (mobile && (reason || state === 'connection_failed')) {
      setText('peer', failureDetails(reason || 'server-failure'));
      show('peer', true);
    } else {
      setText('peer', '');
    }
  }

  // End from this page: stop locally first, then tell the server if it can still hear us.
  function endHere(state, label, reason, cause = reason || 'automatic') {
    if (ended || endingHere) return;
    if (!mobile) {
      finish(state, label, reason);
      send({ type: 'end' });
      return;
    }
    // Stop local capture synchronously. Queue the phone report before closing
    // RTC so the viewer closing on remote track loss need not win the race.
    // Both peers still tear down immediately, even if signaling is unusable.
    if (browserJoin && stream) {
      // A synchronous onended during stop() must not replace the initiating cause.
      endingHere = true;
      stream.getTracks().forEach(track => track.stop());
      stream = null;
    }
    if (!browserJoin) finish(state, label, reason);
    try {
      send({ type: 'end', cause });
    } catch (_) { /* the socket can close between readyState and send */ }
    if (browserJoin) finish(state, label, reason);
    ws?.close();
  }

  // Exactly one media section, carrying video: the screen. Anything else (a second section, a
  // second transport) could carry media the security code does not cover, so it is refused.
  const oneVideoSection = (sdp) => {
    const m = String((sdp && sdp.sdp) || '').match(/^m=\S+/gm) || [];
    return m.length === 1 && m[0] === 'm=video';
  };
  const refuseTopology = () => endHere('connection_failed', 'Stopped: the connection did not have the expected shape (one shared screen). Someone may be tampering with it.');

  // The one transport that media uses: the participant's single sender, or the technician's
  // single receiver (the one whose track is on screen).
  function mediaTransport() {
    const ends = role === 'participant' ? pc.getSenders() : pc.getReceivers();
    return ends.length === 1 ? ends[0].transport : null;
  }

  function routeLabel(local, remote) {
    if (local === 'relay' || remote === 'relay') return 'TURN relay';
    const direct = ['host', 'srflx', 'prflx'];
    return direct.includes(local) && direct.includes(remote) ? 'Direct' : 'Unavailable';
  }

  async function selectedRoute(conn, transport) {
    const pair = transport?.getSelectedCandidatePair?.();
    if (pair) {
      const label = routeLabel(pair.local?.type, pair.remote?.type);
      if (label !== 'Unavailable') return label;
    }
    // A nominated or successful pair can be idle. Follow the transport's selected pair.
    const stats = await conn.getStats();
    for (const entry of stats.values()) {
      if (entry.type !== 'transport' || !entry.selectedCandidatePairId) continue;
      const active = stats.get(entry.selectedCandidatePairId);
      if (active?.type === 'candidate-pair') {
        return routeLabel(stats.get(active.localCandidateId)?.candidateType,
          stats.get(active.remoteCandidateId)?.candidateType);
      }
    }
    return 'Unavailable';
  }

  // An app switch or rotation can replace the entire screen at once. Leave
  // headroom on a relayed phone uplink for signaling and congestion control.
  // Only adjust the verified sender. Unsupported controls are optional.
  let relayLimited = false;
  async function limitRelayBursts() {
    const sender = verifiedSender;
    if (ended || !browserJoin || relayLimited || lastRoute !== 'TURN relay'
        || !sender?.track || !sender.getParameters || !sender.setParameters) return;
    try {
      const parameters = sender.getParameters();
      if (parameters.encodings?.length !== 1) return;
      const encoding = parameters.encodings[0];
      encoding.maxBitrate = Math.min(encoding.maxBitrate ?? Infinity, 2500000);
      encoding.maxFramerate = Math.min(encoding.maxFramerate ?? Infinity, 15);
      relayLimited = true;
      await sender.setParameters(parameters);
    } catch (_) { relayLimited = false; }
  }

  async function refreshRoute() {
    if (!mobile && !routeDetails) return;
    const generation = ++routeGeneration;
    clearTimeout(routeTimer);
    const conn = pc;
    const visible = (mobile || routeDetails.open) && !document.hidden && !ended && conn?.connectionState === 'connected';
    const ice = visible ? mediaTransport()?.iceTransport : null;
    const observable = ice && 'onselectedcandidatepairchange' in ice ? ice : null;
    if (observable !== routeTransport) {
      routeTransport?.removeEventListener('selectedcandidatepairchange', refreshRoute);
      routeTransport = observable;
      routeTransport?.addEventListener('selectedcandidatepairchange', refreshRoute);
    }
    if (!visible) { setText('connection-route', 'Unavailable'); return; }
    let label = 'Unavailable';
    try { label = await selectedRoute(conn, ice); } catch (_) { /* browser statistics unavailable */ }
    if (generation !== routeGeneration || ended || conn !== pc || (!mobile && !routeDetails.open) || document.hidden
        || conn.connectionState !== 'connected') return;
    if (label !== 'Unavailable') lastRoute = label;
    if (label === 'TURN relay') void limitRelayBursts();
    setText('connection-route', label);
    // A few browsers expose selection only through stats. Sample while the details are visible.
    if (!observable && routeDetails?.open) routeTimer = setTimeout(refreshRoute, 5000);
  }

  async function securityCheck(conn, mine0) {
    const transport = mediaTransport();
    if (!transport) { refuseTopology(); return false; }
    // The certificate can lag the "connected" event by a moment; wait briefly before saying
    // this browser cannot show a code.
    const certificates = () => (transport.getRemoteCertificates ? transport.getRemoteCertificates() : []);
    let remote = certificates();
    for (let i = 0; !remote.length && transport.getRemoteCertificates && i < 30; i++) {
      await new Promise((r) => setTimeout(r, 100));
      if (stale(conn, mine0)) return false;
      remote = certificates();
    }
    if (!remote.length) {
      if (control || mobile) {
        root.dataset.sas = 'unavailable';
        failed('certificate-unavailable', 'This browser could not read the negotiated certificate. Use a browser that can show the security code.');
        return false;
      }
      root.dataset.sas = 'unavailable';
      setText('sas', 'not available in this browser');
      show('sas-box', true);
      return true;
    }
    if (mobile && (!remote[0]?.byteLength || transport.state !== 'connected')) {
      failed('certificate-invalid', 'Stopped because the peer certificate could not be verified.');
      return false;
    }
    const theirs = await sha256(remote[0]);
    if (stale(conn, mine0)) return false;
    const mine = localFingerprint();
    if (mobile && !/^[a-f0-9]{64}$/.test(mine)) {
      failed('certificate-local', 'Stopped because this browser lacks a usable security certificate.');
      return false;
    }
    if (role === 'participant') {
      const actualCommitment = await commitTo(theirs);
      if (stale(conn, mine0)) return false;
      if (actualCommitment !== commitment) {
        root.dataset.sas = 'mismatch';
        failed('commitment-mismatch', 'Stopped: this connection is not the one your technician set up. Someone may be in the middle.');
        return false;
      }
    }
    const [tech, part] = role === 'technician' ? [mine, theirs] : [theirs, mine];
    const code = await securityCode(sessionId, tech, part);
    if (stale(conn, mine0)) return false;
    if (browserJoin) {
      // Only attach the human-selected track to a verified transport.
      if (!verifiedSender || !checkPhone() || stale(conn, mine0)) return false;
      await verifiedSender.replaceTrack(stream.getVideoTracks()[0]);
      if (stale(conn, mine0)) return false;
      void limitRelayBursts();
    }
    root.dataset.sas = 'shown';
    setText('sas', `${code.slice(0, 3)} ${code.slice(3)}`);
    show('sas-box', true);
    return true;
  }

  async function securityCode(session, techFp, partFp) {
    const d = new Uint8Array(await crypto.subtle.digest('SHA-256',
      new TextEncoder().encode(`flyw8t-sas-v1|${session}|${techFp}|${partFp}`)));
    const n = (((d[0] << 24) >>> 0) + (d[1] << 16) + (d[2] << 8) + d[3]) % 1000000;
    return String(n).padStart(6, '0');
  }

  // An operation started before an ending, or for a connection since replaced, must not act.
  const stale = (conn, mine) => ended || mine !== epoch || (conn !== undefined && pc !== conn);

  async function drainIce() {
    const conn = iceReadyPeer;
    if (!conn || drainingIce === conn) return;
    const mine = epoch;
    drainingIce = conn;
    while (pendingIce.length && !stale(conn, mine)) {
      const candidate = pendingIce.shift();
      try { await conn.addIceCandidate(candidate); } catch (_) { /* invalid or obsolete candidate */ }
    }
    if (drainingIce === conn) drainingIce = null;
  }

  async function acceptRemoteSdp(conn, sdp, mine) {
    await conn.setRemoteDescription(sdp);
    if (stale(conn, mine)) return;
    iceReadyPeer = conn;
    void drainIce(); // Applying candidates must not delay SDP, End, or revocation.
  }

  function newPeerConnection() {
    // One bundled transport for everything: the security code covers exactly that transport.
    pc = new RTCPeerConnection({ iceServers: ice, certificates: [cert], bundlePolicy: 'max-bundle',
      rtcpMuxPolicy: 'require', iceTransportPolicy: relayOnly ? 'relay' : 'all' });
    const conn = pc;
    const mine = epoch;
    let shown = false;
    let reported = false;
    let securityCheckStarted = false;
    let securityReady = false;
    let playing = !mobile || browserJoin;
    let frameGeneration = 0;
    // Once interrupted, an already decoded frame may still be visible in the element.
    // A fresh frame confirms recovery even if the server still has both original reports.
    let framesAtInterruption = null;
    const video = $('remote');
    function reportReady() {
      if (!reported && securityReady && playing && conn.connectionState === 'connected'
          && (role === 'participant' || frameReady)) {
        reported = true;
        send({ type: 'media', state: 'connected' });
      }
    }
    async function checkBeforeReporting() {
      if (securityCheckStarted) return;
      securityCheckStarted = true;
      try {
        securityReady = await securityCheck(conn, mine);
        if (!stale(conn, mine)) {
          reportReady();
          if (mobile) render();
        }
      } catch (_) {
        if (!stale(conn, mine)) {
          failed('verification-failed', 'The screen connection stopped because its security check could not finish.');
        }
      }
    }
    function watchFrame() {
      if (!video?.srcObject || conn.connectionState !== 'connected' || frameReady) return;
      const check = ++frameGeneration;
      const received = () => {
        if (frameReady || stale(conn, mine) || check !== frameGeneration || conn.connectionState !== 'connected') return;
        frameReady = true;
        video.onloadeddata = video.ontimeupdate = null;
        reportReady();
        render();
      };
      if (framesAtInterruption === null && video.videoWidth > 0 && video.readyState >= 2) {
        received();
      } else if (video.requestVideoFrameCallback) {
        video.requestVideoFrameCallback(received);
        // The phone stays visually covered while verification runs. Browsers
        // can defer a paint callback on covered video even after decoding.
        if (mobile) video.onloadeddata = () => {
          if (video.readyState >= 2 && video.videoWidth > 0) received();
        };
      } else {
        video.onloadeddata = received;
        video.ontimeupdate = () => {
          if (video.videoWidth > 0 && video.getVideoPlaybackQuality?.().totalVideoFrames > (framesAtInterruption ?? 0)) received();
        };
      }
    }
    pc.onicecandidate = (e) => {
      if (!e.candidate || stale(conn, mine)) return;
      // A browser can signal the end of a generation with an empty candidate.
      if (mobile && !e.candidate.candidate) return;
      if (mobile && (e.candidate.type === 'relay' || /\btyp relay\b/.test(e.candidate.candidate))) relayGathered = true;
      send({ type: 'signal', data: { candidate: e.candidate.toJSON() } });
    };
    if (mobile) {
      pc.onicecandidateerror = event => {
        if (!stale(conn, mine) && /^turns?:/i.test(event.url || '')) turnError = true;
      };
      pc.oniceconnectionstatechange = () => {
        if (!stale(conn, mine) && ['failed', 'disconnected'].includes(conn.iceConnectionState)) transportLost(conn);
      };
    }
    pc.onconnectionstatechange = () => {
      if (stale(conn, mine)) return;
      refreshRoute();
      if (conn.connectionState === 'connected') {
        watchFrame();
        reportReady();
        void checkBeforeReporting();
      } else if (conn.connectionState === 'disconnected' || conn.connectionState === 'failed') {
        if (mobile) {
          transportLost(conn);
          return;
        }
        screenshots.clear(true);
        frameGeneration += 1;
        frameReady = false;
        framesAtInterruption = video?.getVideoPlaybackQuality?.().totalVideoFrames ?? 0;
        if (conn.connectionState === 'failed') send({ type: 'media', state: 'failed' });
      }
      render();
    };
    pc.ontrack = (e) => {
      if (stale(conn, mine)) return;
      if (shown || e.track.kind !== 'video') { refuseTopology(); return; }
      shown = true;
      if (video) {
        if (mobile) {
          e.track.onended = () => endHere('closed', 'Sharing stopped.', null, 'track-ended');
          video.muted = true;
          video.playsInline = true;
          video.srcObject = new MediaStream([e.track]);
          // A paused element can still report decoded frames. Require actual
          // playback before allowing this viewer to report a live session.
          const playbackFailed = () => {
            if (!stale(conn, mine)) failed('playback-stopped', 'Video stopped playing. Start a new invitation in Chrome.');
          };
          video.onpause = playbackFailed;
          video.play().then(() => {
            if (stale(conn, mine)) return;
            if (video.paused) { playbackFailed(); return; }
            playing = true;
            watchFrame();
            reportReady();
          }).catch(playbackFailed);
        } else {
          video.srcObject = e.streams[0] || new MediaStream([e.track]);
          screenshots.watchSource(video.srcObject, e.track);
        }
      }
      watchFrame();
    };
  }

  async function onSignal(data) {
    if (ended) return;
    if (mobile && ((!browserJoin && !committed) || !['connecting', 'connected'].includes(sessionState))) {
      endHere('connection_failed', 'Stopped because signaling arrived before approval and verification.');
      return;
    }
    const mine = epoch;
    if (data.commit && role === 'participant') {
      if (commitment === null) commitment = String(data.commit);
      await maybeStartSharing();
    } else if (data.sdp && role === 'technician' && data.sdp.type === 'offer') {
      if (acceptedSdp) return; // the certificate was committed to once; no renegotiation
      acceptedSdp = true;
      if (!oneVideoSection(data.sdp)) { refuseTopology(); return; }
      await certReady;
      if (stale(undefined, mine)) return;
      newPeerConnection();
      const conn = pc;
      await acceptRemoteSdp(conn, data.sdp, mine);
      if (stale(conn, mine)) return;
      const answer = await conn.createAnswer();
      if (stale(conn, mine)) return;
      await conn.setLocalDescription(answer);
      if (stale(conn, mine)) return;
      send({ type: 'signal', data: { sdp: conn.localDescription } });
    } else if (data.sdp && role === 'participant' && data.sdp.type === 'answer' && pc && !acceptedSdp) {
      acceptedSdp = true;
      if (!oneVideoSection(data.sdp)) { refuseTopology(); return; }
      await acceptRemoteSdp(pc, data.sdp, mine);
    } else if (data.candidate) {
      if (role === 'participant' && !stream) return;
      if (pendingIce.length >= maxPendingIce) {
        endHere('connection_failed', 'The screen connection stopped after receiving too many pending network candidates.');
        return;
      }
      pendingIce.push(data.candidate);
      void drainIce();
    }
  }

  // The participant offers only with consent given, a stream chosen, and the technician's
  // commitment in hand.
  async function maybeStartSharing() {
    if (ended || pc || !stream || commitment === null || root.dataset.state !== 'connecting') return;
    const mine = epoch;
    await certReady;
    if (stale(undefined, mine) || pc || !stream) return;
    newPeerConnection();
    const conn = pc;
    if (browserJoin) {
      verifiedSender = conn.addTransceiver('video', { direction: 'sendonly' }).sender;
    } else {
      stream.getVideoTracks().slice(0, 1).forEach((track) => conn.addTrack(track, stream));
    }
    const offer = await conn.createOffer();
    if (stale(conn, mine)) return;
    await conn.setLocalDescription(offer);
    if (stale(conn, mine)) return;
    send({ type: 'signal', data: { sdp: conn.localDescription } });
  }

  async function onState(msg) {
    if (ended) return;
    sessionState = msg.state;
    sessionLabel = msg.label;
    peerPresent = msg.peer_present;
    if (mobile && (msg.state === 'connecting' || msg.state === 'connected')) {
      tightenDeadline(phoneLimitMs);
      if (!checkPhone()) return;
    }
    render();
    if (msg.state !== 'connecting') return;
    if (role === 'technician' && !committed && !committing) {
      committing = true;
      const mine = epoch;
      await certReady;
      const fp = localFingerprint();
      if (mobile && !/^[a-f0-9]{64}$/.test(fp)) {
        failed('certificate-local', 'Stopped because this browser lacks a usable security certificate.');
        return;
      }
      const commit = await commitTo(fp);
      if (stale(undefined, mine)) return;
      send({ type: 'signal', data: { commit } });
      committed = true;
    } else if (role === 'participant') {
      await maybeStartSharing();
    }
  }

  function connect() {
    delayedHint('Waiting for the support server. Check your network connection.');
    ws = new WebSocket(`${location.protocol === 'https:' ? 'wss' : 'ws'}://${location.host}${path}`);
    if (control && role === 'participant') {
      const allow = $('allow');
      allow.disabled = ws.readyState !== WebSocket.OPEN;
      ws.onopen = () => {
        if (!ended) allow.disabled = false;
      };
    }
    const handleMessage = async (event) => {
      if (ended) return;
      if (relayOnly && !hasTurn) {
        failed('relay-unavailable', 'Relay-only validation requires a configured TURN server. Sharing stopped.');
        return;
      }
      const msg = JSON.parse(event.data);
      if (mobile && !checkPhone()) return;
      if (msg.type === 'heartbeat' && mobile) {
        lastHeartbeat = elapsed();
        heartbeatSeen = true;
        if (msg.remaining_ms !== null) {
          if (!Number.isSafeInteger(msg.remaining_ms) || msg.remaining_ms < 0) {
            endHere('connection_failed', 'Stopped because the session timer could not be verified.');
            return;
          }
          tightenDeadline(msg.remaining_ms);
        }
        if (checkPhone()) send({ type: 'heartbeat' });
      } else if (msg.type === 'state') {
        await onState(msg);
      } else if (msg.type === 'signal') {
        await onSignal(msg.data || {});
      } else if (typeof msg.type === 'string' && msg.type.startsWith('screenshot_') && !control && !mobile) {
        await screenshots.message(msg);
      } else if (msg.type === 'ended') {
        if (mobile && msg.state === 'closed' && sessionState === 'connecting') {
          finish(msg.state, 'The session ended before verified playback. The remote cause is unknown.', 'ended-before-live');
        } else {
          finish(msg.state, msg.label);
        }
        if (msg.state === 'connection_failed' && !mobile) {
          setText('peer', 'Check that both devices are online before starting a new session.');
          show('peer', true);
        }
      } else if (msg.type === 'helper' && control && role === 'participant') {
        // Only a helper download from this server ever goes into the link.
        const link = $('helper-link');
        if (link && typeof msg.download === 'string' && msg.download.startsWith('/s/helper/')) link.href = msg.download;
        show('helper-box', true);
      } else if (msg.type === 'error') {
        if (mobile) {
          failed('signal-rejected', 'Sharing stopped after a signaling error. Create a new invitation to try again.');
          return;
        }
        setText('error', msg.message);
      }
    };
    ws.onmessage = mobile ? event => handleMessage(event).catch(() => {
      failed('negotiation-failed', 'Could not negotiate the screen connection. Sharing stopped.');
    }) : handleMessage;
    // Without the server, nobody could end this session through it: end it here.
    const lost = () => finish('connection_failed', 'Disconnected from the server, so the session was stopped here. Reload the page to see its state.', 'signaling-lost');
    ws.onclose = lost;
    ws.onerror = lost;
  }

  if (role === 'participant') {
    const allow = $('allow');
    if (noPicker) { allow.hidden = true; allow.disabled = true; }
    allow.addEventListener('click', async () => {
      if (ended || allow.disabled) return;
      if (control) {
        // No picker here: the helper captures, after its own consent.
        if (ws?.readyState !== WebSocket.OPEN) return;
        allow.disabled = true;
        send({ type: 'approve' });
        return;
      }
      setText('error', '');
      allow.disabled = true;
      const mine = ++epoch;
      let chosen;
      try {
        // The browser's own picker: the person chooses exactly what to share, or nothing.
        chosen = await navigator.mediaDevices.getDisplayMedia({ video: true, audio: false, surfaceSwitching: 'exclude' });
      } catch (error) {
        if (mine === epoch && !ended) {
          allow.disabled = false;
          const unavailable = browserJoin && ['NotSupportedError', 'NotReadableError'].includes(error?.name);
          setText('error', unavailable
            ? 'Your browser or device could not start screen sharing. Nothing was shared.'
            : 'Nothing was shared. You can try again, or decline.');
        }
        return;
      }
      if (ended || mine !== epoch) {
        // The session ended while the picker was open: never start capturing now.
        chosen.getTracks().forEach((t) => t.stop());
        return;
      }
      stream = chosen;
      if (browserJoin) {
        if (stream.getTracks().length !== 1 || stream.getVideoTracks().length !== 1) {
          refuseTopology();
          return;
        }
        tightenDeadline(phoneLimitMs);
        if (!checkPhone()) return;
      }
      screenshots?.watchSource(stream, stream.getVideoTracks()[0]);
      // A capture source can end without a button tap, e.g. on suspension.
      stream.getTracks().forEach((t) => {
        t.onended = () => endHere('closed', browserJoin ? 'Screen capture ended. Sharing stopped.'
          : 'You stopped sharing. The session has ended.', null, 'track-ended');
      });
      send({ type: 'approve' });
    });
    const cancelHelper = $('cancel-helper');
    if (cancelHelper) {
      // End, not Decline: the helper may already have been allowed, and End stops the
      // session whatever state it reached (the server decides under its row lock).
      cancelHelper.addEventListener('click', () => endHere('closed', 'You cancelled. The session has ended.'));
    }
    $('decline').addEventListener('click', () => {
      send({ type: 'decline' });
      if (browserJoin) ws?.close();
      finish('rejected', 'Declined');
    });
    $('end').addEventListener('click', () => endHere('closed', 'You ended the session.', null, 'button'));
  } else {
    if (routeDetails) {
      routeDetails.addEventListener('toggle', refreshRoute);
      document.addEventListener('visibilitychange', refreshRoute);
    }
    const endLive = $('end-live');
    // With a live socket, end at once; otherwise the form posts as usual.
    if (endLive) {
      endLive.addEventListener('click', (e) => {
        if (ws && ws.readyState === WebSocket.OPEN) {
          e.preventDefault();
          endHere('closed', 'You ended the session.', null, 'button');
        }
      });
    }
  }
  window.addEventListener('pagehide', () => endHere('closed', 'Ended', null, 'pagehide'));
  if (root.dataset.state !== 'ended') {
    if (browserJoin) {
      document.addEventListener('visibilitychange', () => {
        if (checkPhone() && !document.hidden) void refreshRoute();
      });
      phoneTimer = setInterval(checkPhone, 500);
      checkPhone();
    } else if (mobile) bindPhoneViewer();
    if (!ended) connect();
  }
})();
