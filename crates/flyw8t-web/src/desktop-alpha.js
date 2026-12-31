"use strict";
(() => {
  const panel = document.getElementById("desktop-alpha");
  if (!panel) return;

  const view = document.getElementById("desktop-alpha-view");
  const control = document.getElementById("desktop-alpha-control");
  const reconnect = document.getElementById("desktop-alpha-reconnect");
  const reauthenticate = document.getElementById("desktop-alpha-reauthenticate");
  const stats = document.getElementById("desktop-alpha-stats");
  const close = document.getElementById("desktop-alpha-close");
  const canvas = document.getElementById("desktop-alpha-frame");
  const status = document.getElementById("desktop-alpha-status");
  const inputHint = document.getElementById("desktop-alpha-input-hint");
  const targetForm = document.getElementById("desktop-alpha-target-form");
  const targetSelect = document.getElementById("desktop-alpha-target");
  const available = panel.dataset.available === "true";
  const canControl = panel.dataset.canControl === "true";
  const unattended = panel.dataset.unattended === "true";
  const context = canvas.getContext("2d", { alpha: false });
  const endpoint = new URL(panel.dataset.endpoint, location.href);
  const admission = new URL(`${endpoint.pathname}/admit`, endpoint);
  const resumeKey = "flyw8t.desktop.resume";
  const returning = location.hash === "#desktop-resume";
  const pending = takePendingRequest();
  if (returning) history.replaceState(history.state, "", location.pathname + location.search);
  const refresh = panel.dataset.refreshPending === "true"
    ? window.setTimeout(() => location.reload(), 3000)
    : undefined;
  if (location.protocol !== "https:" || endpoint.origin !== location.origin
    || typeof VideoDecoder === "undefined" || !context) {
    if (available) {
      const hint = document.getElementById("desktop-availability");
      if (hint) hint.textContent = "The Windows desktop requires HTTPS and browser support for WebCodecs.";
    }
    return;
  }
  endpoint.protocol = "wss:";

  // A new service can register before its first policy acknowledgment.
  // Recheck an untouched device overview only. Never replace a form being
  // edited, carry an attempt across the reload or enable controls from a poll.
  function watchPolicy() {
    const selector = "#desktop-header-policy";
    if (available || pending || returning || refresh || location.hash || location.search
      || document.querySelector(selector)?.dataset.policyPending !== "true") return;
    const watcher = new AbortController();
    const { signal } = watcher;
    const delays = [2000, 4000, 8000, 16000, 30000];
    let timer;
    const stop = () => {
      clearTimeout(timer);
      clearTimeout(deadline);
      watcher.abort();
    };
    for (const type of ["input", "keydown", "pointerdown", "hashchange", "pagehide"]) {
      window.addEventListener(type, stop, { capture: true, signal });
    }
    const check = async () => {
      if (document.hidden || location.hash || viewer.attempt) return stop();
      try {
        const reply = await fetch(location.href, {
          signal, credentials: "same-origin", cache: "no-store", redirect: "error",
        });
        if (!reply.ok) return stop();
        const page = new DOMParser().parseFromString(await reply.text(), "text/html");
        if (signal.aborted) return;
        if (page.querySelector("#desktop-alpha")?.dataset.device !== panel.dataset.device) return stop();
        if (page.querySelector(selector)?.dataset.policyPending === "false") {
          if (!document.hidden && !location.hash && !viewer.attempt) location.reload();
          return stop();
        }
      } catch {
        if (signal.aborted) return;
      }
      if (delays.length === 0) return stop();
      timer = setTimeout(check, delays.shift());
    };
    timer = setTimeout(check, delays.shift());
    const deadline = setTimeout(stop, 90000);
  }

  // Supplying no decoder description selects Annex B access units.
  const codec = { codec: "avc1.42C01F", optimizeForLatency: true };
  const maxAccessUnitBytes = 8 * 1024 * 1024;
  const maxDecodeQueue = 12;
  const maxSocketBacklogBytes = 64 * 1024;
  const physicalCodes = new Set([
    "Backquote", "Minus", "Equal", "BracketLeft", "BracketRight", "Backslash", "Semicolon",
    "Quote", "Comma", "Period", "Slash", "Space", "Enter", "Tab", "Backspace", "Escape",
    "CapsLock", "ShiftLeft", "ShiftRight", "ControlLeft", "ControlRight", "AltLeft", "AltRight",
    "MetaLeft", "MetaRight", "ContextMenu", "Insert", "Delete", "Home", "End", "PageUp", "PageDown",
    "ArrowLeft", "ArrowRight", "ArrowUp", "ArrowDown", "PrintScreen", "ScrollLock", "Pause",
    "NumLock", "NumpadAdd", "NumpadSubtract", "NumpadMultiply", "NumpadDivide", "NumpadDecimal",
    "NumpadEnter",
  ]);
  const physicalCodePattern = /^(Key[A-Z]|Digit[0-9]|Numpad[0-9]|F(?:[1-9]|1[0-2]))$/;
  // The selection survives transport failure. Each attempt owns its own
  // admission, socket, decoder, timeouts and input for that selection.
  const viewer = { selection: undefined, attempt: undefined };
  const endMessages = new Map([
    ["access_revoked", "Flywat could no longer confirm access to this desktop. Refresh Windows session to check the current policy and availability."],
    ["verification_unavailable", "Flywat could not complete the access check. Reconnect to try again."],
    ["media_stalled", "The desktop stopped sending frames. Reconnect to continue."],
    ["transport_lost", "The desktop lost its connection to the Windows agent. Reconnect when the agent is online."],
    ["worker_exited", "The Windows desktop helper exited. Check that Windows is unlocked and reconnect."],
    ["endpoint_stopped", "The Windows agent ended this desktop session. Reconnect to request a new session."],
    ["reauthenticate", "Desktop authorization expired. Choose Reauthenticate to request the same desktop again. Confirm your passkey if prompted."],
    ["denied", "The person at the workstation denied this request."],
    ["timeout", "The workstation did not approve this request before the prompt timed out."],
    ["start_unconfirmed", "Flyw8t could not confirm whether the desktop started. Check Device Activity before reconnecting."],
    ["unavailable", "The Windows session or approval prompt is unavailable."],
    ["local_stop", "Windows stopped the session at the workstation."],
    ["session_changed", "The Windows session changed. Choose Refresh Windows session, then request access to the current desktop. Refreshing alone won’t connect."],
  ]);

  function takePendingRequest() {
    try {
      const stored = sessionStorage.getItem(resumeKey);
      sessionStorage.removeItem(resumeKey);
      if (!returning || !stored) return;
      const pending = JSON.parse(stored);
      if (pending.device === panel.dataset.device && typeof pending.resume === "string"
        && typeof pending.control === "boolean"
        && (pending.target === undefined || typeof pending.target === "string")) return pending;
    } catch {
      // The request can only continue after the server verifies its one-time, passkey-bound resume.
    }
  }

  function setStatus(state, message) {
    panel.dataset.state = state;
    status.textContent = message;
  }

  function setControls() {
    const active = Boolean(viewer.attempt);
    const selection = viewer.selection;
    const refreshSession = selection?.retry === "refresh";
    view.disabled = active || !available || refreshSession;
    control.disabled = view.disabled || !canControl;
    close.hidden = !active;
    reauthenticate.hidden = active || !selection?.target || selection.retry !== "reauthenticate";
    reconnect.hidden = active || (!refreshSession && (!selection?.target || selection.retry === "reauthenticate"));
    if (!reconnect.hidden) {
      reconnect.textContent = refreshSession ? "Refresh Windows session"
        : selection.requestedControl ? "Reconnect with control" : "Reconnect view-only";
    }
  }

  // Discard the old target and control intent together. Only a new device
  // document can restore the launch actions after a session or policy change.
  function requireRefresh() {
    viewer.selection = { retry: "refresh" };
    targetSelect.replaceChildren();
  }

  function clearCanvas() {
    canvas.hidden = true;
    stats.hidden = true;
    stats.textContent = "";
    canvas.width = 0;
    canvas.height = 0;
    canvas.tabIndex = -1;
    canvas.dataset.frames = "0";
    canvas.setAttribute("role", "img");
    canvas.removeAttribute("aria-describedby");
    panel.dataset.control = "false";
    inputHint.hidden = true;
  }

  function send(active, message) {
    const socket = active.socket;
    if (socket?.readyState !== WebSocket.OPEN || socket.bufferedAmount >= maxSocketBacklogBytes) {
      return false;
    }
    try {
      socket.send(JSON.stringify(message));
      return true;
    } catch {
      return false;
    }
  }

  function cancelPointerMove(active) {
    cancelAnimationFrame(active.pointerAnimation);
    active.pointerAnimation = 0;
    active.pointerMove = undefined;
  }

  function releaseInput(active) {
    cancelPointerMove(active);
    const held = active.keys.size > 0 || active.buttons !== 0;
    const pointer = active.pointer;
    active.keys.clear();
    active.buttons = 0;
    active.wheelRemainder = 0;
    active.pointer = undefined;
    if (pointer !== undefined && canvas.hasPointerCapture(pointer)) canvas.releasePointerCapture(pointer);
    return !held || send(active, { type: "release" });
  }

  function retire(active, stop) {
    viewer.attempt = undefined;
    window.clearTimeout(active.timeout);
    active.abort.abort();
    releaseInput(active);
    if (stop) send(active, { type: "stop" });
    if (active.socket && active.socket.readyState < WebSocket.CLOSING) active.socket.close();
    if (active.decoder && active.decoder.state !== "closed") active.decoder.close();
  }

  function finish(active, state, message, stop = false) {
    if (viewer.attempt !== active) return;
    const restoreFocus = panel.contains(document.activeElement);
    retire(active, stop);
    targetForm.hidden = true;
    clearCanvas();
    setControls();
    setStatus(state, message);
    if (restoreFocus && !document.hidden) {
      const retry = viewer.selection.retry === "reauthenticate" ? reauthenticate : reconnect;
      (retry.hidden ? (active.requestedControl ? control : view) : retry).focus();
    }
  }

  function releaseFocusedInput() {
    const active = viewer.attempt;
    if (active && !releaseInput(active)) {
      finish(active, "error", "The input connection fell behind. Reconnect to continue.");
    }
  }

  function armTimeout(active, milliseconds, message) {
    window.clearTimeout(active.timeout);
    const timeout = window.setTimeout(() => {
      if (active.timeout === timeout) finish(active, "error", message, true);
    }, milliseconds);
    active.timeout = timeout;
  }

  function updateStats(active, width, height) {
    const now = performance.now();
    const elapsed = now - active.sampleTime;
    if (!stats.hidden && elapsed < 1000) return;
    const rate = Math.round(1000 * (active.frames - active.sampleFrames) / Math.max(1, elapsed));
    const timing = stats.hidden ? `First picture in ${Math.round(now - active.started)} ms` : `${rate} fps`;
    stats.textContent = `${width} × ${height} · H.264 · ${timing} · Gateway relay · Clipboard sharing off · Use browser full screen to expand`;
    stats.hidden = false;
    active.sampleTime = now;
    active.sampleFrames = active.frames;
  }

  function displayFrame(active, frame) {
    try {
      if (viewer.attempt !== active) return;
      const width = frame.displayWidth;
      const height = frame.displayHeight;
      if (width < 1 || height < 1 || width > 4096 || height > 2160) {
        finish(active, "error", "The Windows desktop size is unsupported.", true);
        return;
      }
      if (canvas.width !== width || canvas.height !== height) {
        if (!releaseInput(active)) {
          finish(active, "error", "The input connection fell behind. Reconnect to continue.");
          return;
        }
        canvas.width = width;
        canvas.height = height;
      }
      context.drawImage(frame, 0, 0);
      active.frames += 1;
      canvas.dataset.frames = String(active.frames);
      canvas.hidden = false;
      updateStats(active, width, height);
      if (active.frames === 1 || active.recovering) {
        active.recovering = false;
        panel.dataset.control = String(active.control);
        if (active.control) {
          canvas.tabIndex = 0;
          canvas.setAttribute("role", "application");
          canvas.setAttribute("aria-describedby", inputHint.id);
          inputHint.hidden = false;
        }
        setStatus("live", active.control
          ? "Control approved. Focus the desktop to send input."
          : "Connected in view-only mode.");
      }
      armTimeout(active, 10000, endMessages.get("media_stalled"));
    } catch {
      finish(active, "error", "The desktop frame could not be displayed.", true);
    } finally {
      frame.close();
    }
  }

  function decodeAccessUnit(active, data) {
    if (!active.ready || !(data instanceof ArrayBuffer) || data.byteLength > maxAccessUnitBytes) {
      throw new Error("Invalid desktop access unit");
    }
    const bytes = new Uint8Array(data);
    let idr = false;
    let sps = false;
    let pps = false;
    let picture = false;
    for (let index = 0; index + 3 < bytes.length; index += 1) {
      if (bytes[index] !== 0 || bytes[index + 1] !== 0 || bytes[index + 2] !== 1) continue;
      const type = bytes[index + 3] & 31;
      idr ||= type === 5;
      sps ||= type === 7;
      pps ||= type === 8;
      picture ||= type >= 1 && type <= 5;
    }
    const key = idr && sps && pps;
    if (!picture || (!active.submitted && !key && !active.awaitingKey)) {
      throw new Error("Invalid desktop picture");
    }
    // Resume only at a self-contained picture on this exact live attempt.
    // Keep the original watchdog running until a new frame is actually drawn.
    if (active.submitted - active.frames >= maxDecodeQueue) {
      if (active.recovering || !releaseInput(active)) {
        finish(active, "error", "Video playback fell behind. Reconnect to continue.", true);
        return;
      }
      active.recovering = true;
      active.awaitingKey = true;
      active.submitted = active.frames;
      active.decoder.close();
      clearCanvas();
      setStatus("connecting", "Recovering video. Input paused until a fresh picture arrives.");
    }
    if (active.awaitingKey) {
      if (!key) return;
      active.awaitingKey = false;
      startDecoder(active);
    }
    active.submitted += 1;
    active.timestamp = Math.max(active.timestamp + 1, Math.floor(performance.now() * 1000));
    active.decoder.decode(new EncodedVideoChunk({
      type: key ? "key" : "delta",
      timestamp: active.timestamp,
      data,
    }));
  }

  function receive(active, data) {
    if (viewer.attempt !== active) return;
    try {
      if (typeof data !== "string") {
        decodeAccessUnit(active, data);
        return;
      }
      if (data.length > 1024) throw new Error("Invalid desktop response");
      const message = JSON.parse(data);
      if (message.type === "ended") {
        if (message.reason === "session_changed" || message.reason === "access_revoked") requireRefresh();
        if (message.reason === "reauthenticate") viewer.selection.retry = "reauthenticate";
        const text = endMessages.get(message.reason);
        finish(active, "closed", text ?? "The desktop session ended.");
        return;
      }
      if (message.type === "waiting" && !active.ready && !active.waiting) {
        active.waiting = true;
        active.approval = message.approval !== false;
        setStatus("waiting", active.approval
          ? "Waiting for approval at the workstation…"
          : "Waiting for the workstation to display the connection notice…");
        armTimeout(active, 120000, endMessages.get("start_unconfirmed"));
        return;
      }
      if (message.type !== "ready" || active.ready || message.control !== active.requestedControl) {
        throw new Error("Invalid desktop ready response");
      }
      active.ready = true;
      active.control = message.control;
      panel.dataset.control = String(active.control);
      setStatus("connecting", "Connected. Waiting for the desktop picture…");
      armTimeout(active, 20000, "The desktop did not send a picture. Reconnect to continue.");
    } catch {
      finish(active, "error", "The desktop sent an unexpected response. Reconnect to continue.", true);
    }
  }

  async function admit(active, resume) {
    const { target } = active;
    const response = await fetch(admission, {
      method: "POST",
      credentials: "same-origin",
      redirect: "error",
      cache: "no-store",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        csrf: panel.dataset.csrf, control: active.requestedControl, target, resume, unattended,
        sign_in: panel.dataset.signIn === "true",
      }),
      signal: active.abort.signal,
    });
    const result = await response.json().catch(() => ({}));
    if (viewer.attempt !== active) return;
    if (response.ok && typeof result.ticket === "string" && typeof result.target === "string"
      && (!target || target === result.target)) {
      viewer.selection.target = result.target;
      viewer.selection.retry = "reconnect";
      return result.ticket;
    }
    if (response.status === 428 && !resume
      && typeof result.resume === "string" && typeof result.next === "string") {
      const next = new URL(result.next, location.href);
      if (next.origin === location.origin && next.pathname === "/sudo") {
        try {
          sessionStorage.setItem(resumeKey, JSON.stringify({
            device: panel.dataset.device, control: active.requestedControl, target, resume: result.resume,
          }));
        } catch {
          finish(active, "error", "This browser cannot save the request while you confirm your passkey.");
          return;
        }
        location.assign(next.href);
        return;
      }
    }
    if (!target && !resume && response.status === 409
      && Array.isArray(result.targets) && result.targets.length > 0
      && result.targets.every(choice => typeof choice.id === "string" && typeof choice.label === "string")) {
      window.clearTimeout(active.timeout);
      active.timeout = undefined;
      targetSelect.replaceChildren(new Option("Choose a Windows session", ""));
      for (const { id, label } of result.targets) targetSelect.add(new Option(label, id));
      targetForm.hidden = false;
      setStatus("choosing", active.requestedControl
        ? "Choose the Windows session you want to control."
        : "Choose the Windows session you want to view.");
      targetSelect.focus();
      return;
    }
    // A changed desktop, connection or policy needs a fresh page. A reload
    // must not carry over control intent, a passkey return or a target.
    if (response.status === 409) requireRefresh();
    finish(active, "error", typeof result.error === "string" ? result.error : "The desktop request could not be admitted.");
  }

  function startDecoder(active) {
    const decoder = new VideoDecoder({
      output: frame => {
        if (active.decoder === decoder && !active.awaitingKey) displayFrame(active, frame);
        else frame.close();
      },
      error: () => {
        if (active.decoder === decoder && !active.awaitingKey)
          finish(active, "error", "The desktop video could not be decoded.", true);
      },
    });
    active.decoder = decoder;
    decoder.configure(codec);
  }

  async function open(active, resume) {
    setStatus("connecting", active.requestedControl ? "Requesting desktop control…" : "Requesting view-only access…");
    armTimeout(active, 20000, "The desktop connection timed out. Reconnect to continue.");
    try {
      const support = await VideoDecoder.isConfigSupported(codec);
      if (viewer.attempt !== active) return;
      if (!support.supported) {
        finish(active, "error", "This browser cannot decode the desktop’s H.264 stream.");
        return;
      }
      const ticket = await admit(active, resume);
      if (viewer.attempt !== active || !ticket) return;
      startDecoder(active);
      const socket = new WebSocket(endpoint);
      active.socket = socket;
      socket.binaryType = "arraybuffer";
      socket.addEventListener("open", () => {
        if (viewer.attempt !== active) return;
        if (!send(active, { type: "open", csrf: panel.dataset.csrf, control: active.requestedControl, ticket })) {
          finish(active, "error", "The desktop session could not be opened.");
        }
      });
      socket.addEventListener("message", event => receive(active, event.data));
      socket.addEventListener("error", () => finish(active, "error", "The desktop connection failed."));
      socket.addEventListener("close", () => finish(active, "closed", "The desktop disconnected."));
    } catch {
      finish(active, "error", "The desktop session could not be opened.");
    }
  }

  function beginAttempt(resume) {
    window.clearTimeout(refresh);
    clearCanvas();
    targetForm.hidden = true;
    const { requestedControl, target } = viewer.selection;
    const active = {
      requestedControl,
      target,
      abort: new AbortController(),
      ready: false,
      control: false,
      started: performance.now(),
      sampleTime: performance.now(),
      sampleFrames: 0,
      submitted: 0,
      timestamp: 0,
      frames: 0,
      keys: new Set(),
      buttons: 0,
      wheelRemainder: 0,
      pointerAnimation: 0,
    };
    viewer.attempt = active;
    panel.hidden = false;
    setControls();
    // Keep the Close session action reachable while the opening button is disabled.
    close.focus();
    void open(active, resume);
  }

  function connect(requestedControl, { target, resume } = {}) {
    if (viewer.attempt || viewer.selection?.retry === "refresh" || !available || (requestedControl && !canControl)) return;
    viewer.selection = { requestedControl, target, retry: "reconnect" };
    beginAttempt(resume);
  }

  function canSendInput(active) {
    return active?.control && !canvas.hidden && !document.hidden
      && document.hasFocus() && document.activeElement === canvas;
  }

  function sendInput(active, message) {
    if (send(active, message)) return true;
    finish(active, "error", "The input connection fell behind. Reconnect to continue.");
    return false;
  }

  function keyInput(event, down) {
    const active = viewer.attempt;
    if (!canSendInput(active) || event.isComposing) return;
    if (down && event.ctrlKey && event.shiftKey && event.code === "Enter") {
      event.preventDefault();
      releaseFocusedInput();
      if (viewer.attempt === active) close.focus();
      return;
    }
    if (!physicalCodes.has(event.code) && !physicalCodePattern.test(event.code)) return;
    event.preventDefault();
    if (down) {
      if (event.repeat && !active.keys.has(event.code)) return;
      if (sendInput(active, { type: "key", code: event.code, down: true })) active.keys.add(event.code);
    } else if (active.keys.has(event.code)
      && sendInput(active, { type: "key", code: event.code, down: false })) {
      active.keys.delete(event.code);
    }
  }

  function sendPointer(active, sample) {
    if (sendInput(active, sample)) active.buttons = sample.buttons;
  }

  function pointerInput(event, immediate) {
    const active = viewer.attempt;
    if (!event.isPrimary || !canSendInput(active)) return;
    if (event.buttons !== 0 && active.pointer !== event.pointerId) return;
    event.preventDefault();
    const bounds = canvas.getBoundingClientRect();
    const clamp = (value, limit) => Math.max(0, Math.min(limit - 1, Math.floor(value)));
    const sample = {
      type: "pointer",
      x: clamp((event.clientX - bounds.left) * canvas.width / bounds.width, canvas.width),
      y: clamp((event.clientY - bounds.top) * canvas.height / bounds.height, canvas.height),
      buttons: event.buttons & 7,
    };
    if (immediate || sample.buttons !== active.buttons) {
      cancelPointerMove(active);
      sendPointer(active, sample);
      return;
    }
    active.pointerMove = sample;
    if (active.pointerAnimation) return;
    const animation = requestAnimationFrame(() => {
      if (viewer.attempt !== active || active.pointerAnimation !== animation) return;
      active.pointerAnimation = 0;
      const pending = active.pointerMove;
      active.pointerMove = undefined;
      if (canSendInput(active)) sendPointer(active, pending);
    });
    active.pointerAnimation = animation;
  }

  view.addEventListener("click", () => connect(false));
  control.addEventListener("click", () => connect(true));
  const resumeTarget = () => {
    if (viewer.attempt) return;
    if (viewer.selection?.retry === "refresh") location.reload();
    else if (viewer.selection?.target) beginAttempt();
  };
  reconnect.addEventListener("click", resumeTarget);
  reauthenticate.addEventListener("click", resumeTarget);
  targetForm.addEventListener("submit", event => {
    event.preventDefault();
    if (!viewer.attempt || targetForm.hidden || !targetSelect.value) return;
    viewer.selection.target = targetSelect.value;
    retire(viewer.attempt, false);
    beginAttempt();
  });
  close.addEventListener("click", () => {
    if (viewer.attempt) finish(viewer.attempt, "closed", "Desktop session closed.", true);
  });
  // Browser and OS full-screen changes can consume key-up events.
  document.addEventListener("fullscreenchange", releaseFocusedInput);
  window.matchMedia("(display-mode: fullscreen)").addEventListener("change", releaseFocusedInput);
  for (const event of ["paste", "copy", "cut"]) {
    canvas.addEventListener(event, e => e.preventDefault());
  }
  canvas.addEventListener("keydown", event => keyInput(event, true));
  canvas.addEventListener("keyup", event => keyInput(event, false));
  canvas.addEventListener("blur", releaseFocusedInput);
  canvas.addEventListener("pointerdown", event => {
    const active = viewer.attempt;
    if (!active?.control || canvas.hidden || !event.isPrimary) return;
    canvas.focus({ preventScroll: true });
    if (!canSendInput(active)) return;
    canvas.setPointerCapture(event.pointerId);
    active.pointer = event.pointerId;
    pointerInput(event, true);
  });
  canvas.addEventListener("pointermove", event => pointerInput(event, false));
  canvas.addEventListener("pointerup", event => {
    const active = viewer.attempt;
    if (active?.pointer !== event.pointerId) return;
    if (event.buttons === 0) active.pointer = undefined;
    pointerInput(event, true);
  });
  canvas.addEventListener("pointercancel", event => {
    if (viewer.attempt?.pointer === event.pointerId) releaseFocusedInput();
  });
  canvas.addEventListener("lostpointercapture", event => {
    if (viewer.attempt?.pointer === event.pointerId && !canvas.hasPointerCapture(event.pointerId)) {
      releaseFocusedInput();
    }
  });
  canvas.addEventListener("contextmenu", event => {
    if (canSendInput(viewer.attempt)) event.preventDefault();
  });
  canvas.addEventListener("wheel", event => {
    const active = viewer.attempt;
    if (!canSendInput(active)) return;
    event.preventDefault();
    const unitsPerNotch = [100, 3, 1][event.deltaMode] ?? 100;
    const wheel = active.wheelRemainder - event.deltaY / unitsPerNotch;
    const wholeNotches = Math.trunc(wheel);
    active.wheelRemainder = wheel - wholeNotches;
    if (wholeNotches) sendInput(active, { type: "wheel", delta: Math.max(-8, Math.min(8, wholeNotches)) });
  }, { passive: false });
  window.addEventListener("blur", releaseFocusedInput);
  document.addEventListener("visibilitychange", () => {
    if (document.hidden) releaseFocusedInput();
  });
  window.addEventListener("pagehide", () => {
    if (viewer.attempt) finish(viewer.attempt, "closed", "Desktop session closed.", true);
  });
  window.addEventListener("pageshow", event => {
    if (event.persisted) takePendingRequest();
  });
  setControls();
  watchPolicy();
  if (pending) connect(pending.control, { target: pending.target, resume: pending.resume });
})();
