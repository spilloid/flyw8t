"use strict";
(() => {
  const panel = document.getElementById("desktop-alpha");
  if (!panel) return;

  const view = document.getElementById("desktop-alpha-view");
  const control = document.getElementById("desktop-alpha-control");
  const reconnect = document.getElementById("desktop-alpha-reconnect");
  const close = document.getElementById("desktop-alpha-close");
  const canvas = document.getElementById("desktop-alpha-frame");
  const status = document.getElementById("desktop-alpha-status");
  const inputHint = document.getElementById("desktop-alpha-input-hint");
  const context = canvas.getContext("2d", { alpha: false });
  const endpoint = new URL(panel.dataset.endpoint, location.href);
  if (location.protocol !== "https:" || endpoint.origin !== location.origin
    || typeof VideoDecoder === "undefined" || !context) {
    status.textContent = "The lab desktop requires HTTPS and browser support for WebCodecs.";
    return;
  }
  endpoint.protocol = "wss:";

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
  let session;
  let lastRequestedControl;

  function setStatus(state, message) {
    panel.dataset.state = state;
    status.textContent = message;
  }

  function setControls(active) {
    view.disabled = active;
    control.disabled = active || control.hidden;
    close.hidden = !active;
    reconnect.hidden = active || lastRequestedControl === undefined;
    if (!reconnect.hidden) {
      reconnect.textContent = lastRequestedControl ? "Reconnect with control" : "Reconnect view-only";
    }
  }

  function clearCanvas() {
    canvas.hidden = true;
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

  function finish(active, state, message, stop = false) {
    if (session !== active) return;
    const restoreFocus = document.activeElement === canvas || document.activeElement === close;
    session = undefined;
    window.clearTimeout(active.timeout);
    releaseInput(active);
    if (stop) send(active, { type: "stop" });
    if (active.socket && active.socket.readyState < WebSocket.CLOSING) active.socket.close();
    if (active.decoder && active.decoder.state !== "closed") active.decoder.close();
    clearCanvas();
    setControls(false);
    setStatus(state, message);
    if (restoreFocus && !document.hidden) reconnect.focus();
  }

  function releaseFocusedInput() {
    if (session && !releaseInput(session)) {
      finish(session, "error", "The input connection fell behind. Reconnect to continue.");
    }
  }

  function armTimeout(active, milliseconds, message) {
    window.clearTimeout(active.timeout);
    active.timeout = window.setTimeout(() => finish(active, "error", message, true), milliseconds);
  }

  function displayFrame(active, frame) {
    try {
      if (session !== active) return;
      const width = frame.displayWidth;
      const height = frame.displayHeight;
      if (width < 1 || height < 1 || width > 4096 || height > 2160) {
        finish(active, "error", "The lab desktop size is unsupported.", true);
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
      if (active.frames === 1) {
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
      armTimeout(active, 10000, "The lab desktop stopped sending frames. Reconnect to continue.");
    } catch {
      finish(active, "error", "The lab desktop frame could not be displayed.", true);
    } finally {
      frame.close();
    }
  }

  function decodeAccessUnit(active, data) {
    if (!active.ready || !(data instanceof ArrayBuffer) || data.byteLength > maxAccessUnitBytes) {
      throw new Error("Invalid desktop access unit");
    }
    // Dropping a delta unit can invalidate later units. End the overloaded stream and reopen at an IDR.
    if (active.submitted - active.frames >= maxDecodeQueue) {
      finish(active, "error", "Video playback fell behind. Reconnect to continue.", true);
      return;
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
    if (!picture || (!active.submitted && !key)) {
      throw new Error("Invalid desktop picture");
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
    if (session !== active) return;
    try {
      if (typeof data !== "string") {
        decodeAccessUnit(active, data);
        return;
      }
      if (data.length > 1024) throw new Error("Invalid desktop response");
      const message = JSON.parse(data);
      if (message.type === "ended") {
        finish(active, "closed", "The lab desktop session ended.");
        return;
      }
      if (message.type !== "ready" || active.ready || typeof message.control !== "boolean"
        || (message.control && !active.requestedControl)) {
        throw new Error("Invalid desktop ready response");
      }
      active.ready = true;
      active.control = message.control;
      panel.dataset.control = String(active.control);
      status.textContent = "Connected. Waiting for the desktop picture…";
    } catch {
      finish(active, "error", "The lab desktop sent an unexpected response. Reconnect to continue.", true);
    }
  }

  async function connect(requestedControl) {
    if (session || typeof requestedControl !== "boolean") return;
    clearCanvas();
    lastRequestedControl = requestedControl;
    const active = {
      requestedControl,
      ready: false,
      control: false,
      submitted: 0,
      timestamp: 0,
      frames: 0,
      keys: new Set(),
      buttons: 0,
      wheelRemainder: 0,
      pointerAnimation: 0,
    };
    session = active;
    setControls(true);
    setStatus("connecting", requestedControl ? "Requesting desktop control…" : "Opening a view-only session…");
    // Keep the Close session action reachable while the opening button is disabled.
    close.focus();
    armTimeout(active, 20000, "The lab desktop connection timed out. Reconnect to continue.");
    try {
      const support = await VideoDecoder.isConfigSupported(codec);
      if (session !== active) return;
      if (!support.supported) {
        finish(active, "error", "This browser cannot decode the lab desktop’s H.264 stream.");
        return;
      }
      active.decoder = new VideoDecoder({
        output: frame => displayFrame(active, frame),
        error: () => finish(active, "error", "The lab desktop video could not be decoded.", true),
      });
      active.decoder.configure(codec);
      const socket = new WebSocket(endpoint);
      active.socket = socket;
      socket.binaryType = "arraybuffer";
      socket.addEventListener("open", () => {
        if (session !== active) return;
        if (!send(active, { type: "open", csrf: panel.dataset.csrf, control: requestedControl })) {
          finish(active, "error", "The lab desktop session could not be opened.");
        }
      });
      socket.addEventListener("message", event => receive(active, event.data));
      socket.addEventListener("error", () => finish(active, "error", "The lab desktop connection failed."));
      socket.addEventListener("close", () => finish(active, "closed", "The lab desktop disconnected."));
    } catch {
      finish(active, "error", "The lab desktop session could not be opened.");
    }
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
    const active = session;
    if (!canSendInput(active) || event.isComposing) return;
    if (down && event.ctrlKey && event.shiftKey && event.code === "Enter") {
      event.preventDefault();
      releaseFocusedInput();
      if (session === active) close.focus();
      return;
    }
    if (!physicalCodes.has(event.code) && !physicalCodePattern.test(event.code)) return;
    event.preventDefault();
    if (down) {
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
    const active = session;
    if (!event.isPrimary || !canSendInput(active)) return;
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
    active.pointerAnimation = requestAnimationFrame(() => {
      active.pointerAnimation = 0;
      const pending = active.pointerMove;
      active.pointerMove = undefined;
      if (session === active && canSendInput(active)) sendPointer(active, pending);
    });
  }

  view.addEventListener("click", () => connect(false));
  control.addEventListener("click", () => connect(true));
  reconnect.addEventListener("click", () => connect(lastRequestedControl));
  close.addEventListener("click", () => {
    if (session) finish(session, "closed", "Lab desktop session closed.", true);
  });
  canvas.addEventListener("keydown", event => keyInput(event, true));
  canvas.addEventListener("keyup", event => keyInput(event, false));
  canvas.addEventListener("blur", releaseFocusedInput);
  canvas.addEventListener("pointerdown", event => {
    const active = session;
    if (!active?.control || canvas.hidden || !event.isPrimary) return;
    canvas.focus({ preventScroll: true });
    if (!canSendInput(active)) return;
    canvas.setPointerCapture(event.pointerId);
    active.pointer = event.pointerId;
    pointerInput(event, true);
  });
  canvas.addEventListener("pointermove", event => pointerInput(event, false));
  canvas.addEventListener("pointerup", event => {
    if (session?.pointer === event.pointerId && event.buttons === 0) session.pointer = undefined;
    pointerInput(event, true);
  });
  canvas.addEventListener("pointercancel", releaseFocusedInput);
  canvas.addEventListener("lostpointercapture", event => {
    if (session?.pointer === event.pointerId) releaseFocusedInput();
  });
  canvas.addEventListener("contextmenu", event => {
    if (canSendInput(session)) event.preventDefault();
  });
  canvas.addEventListener("wheel", event => {
    const active = session;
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
    if (session) finish(session, "closed", "Lab desktop session closed.", true);
  });
  setControls(false);
})();
