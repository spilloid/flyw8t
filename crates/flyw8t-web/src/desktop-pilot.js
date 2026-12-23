"use strict";
(() => {
  const panel = document.getElementById("desktop-pilot");
  if (!panel) return;

  const open = document.getElementById("desktop-pilot-open");
  const escapeButton = document.getElementById("desktop-pilot-escape");
  const close = document.getElementById("desktop-pilot-close");
  const frame = document.getElementById("desktop-pilot-frame");
  const status = document.getElementById("desktop-pilot-status");
  const subtle = window.crypto?.subtle;
  if (!subtle) {
    status.textContent = "The lab preview requires Web Crypto in a secure browser context.";
    return;
  }

  const ecdh = { name: "ECDH", namedCurve: "P-256" };
  const maxWidth = 1024;
  const maxHeight = 768;
  const frameCount = 8;
  const headerBytes = 8;
  const sequenceBytes = 1;
  const tagBytes = 16;
  const maxCiphertext = headerBytes + maxWidth * maxHeight + sequenceBytes + tagBytes;
  // Allow room for the JSON fields, sender key, and nonce in addition to the ciphertext.
  const maxLineBytes = Math.ceil(maxCiphertext / 3) * 4 + 256;
  let request;
  let expiry;

  function post(url, body, signal, accept = "*/*") {
    return fetch(url, {
      method: "POST",
      mode: "same-origin",
      credentials: "same-origin",
      redirect: "error",
      cache: "no-store",
      headers: {
        "Accept": accept,
        "Content-Type": "application/json",
        "X-CSRF-Token": panel.dataset.csrf,
      },
      body: JSON.stringify(body),
      signal,
    });
  }

  function setEscapeAvailable(available) {
    if (!escapeButton) return;
    escapeButton.hidden = !available;
    escapeButton.disabled = !available;
  }

  function decodeBase64(encoded, minBytes, maxBytes = minBytes) {
    if (typeof encoded !== "string" || encoded.length > Math.ceil(maxBytes / 3) * 4) {
      throw new Error("Invalid lab frame data");
    }
    const bytes = Uint8Array.from(atob(encoded), character => character.charCodeAt(0));
    if (bytes.length < minBytes || bytes.length > maxBytes) {
      throw new Error("Invalid lab frame length");
    }
    return bytes;
  }

  async function decryptFrame(privateKey, { sender, nonce, ciphertext }, senders) {
    const publicBytes = decodeBase64(sender, 65);
    if (publicBytes[0] !== 4 || btoa(String.fromCharCode(...publicBytes)) !== sender || senders.has(sender)) {
      throw new Error("Invalid or duplicate lab sender key");
    }
    senders.add(sender);
    const iv = decodeBase64(nonce, 12);
    const encrypted = decodeBase64(ciphertext, headerBytes + sequenceBytes + tagBytes + 1, maxCiphertext);
    const publicKey = await subtle.importKey("raw", publicBytes, ecdh, false, []);
    const secret = new Uint8Array(await subtle.deriveBits({ name: "ECDH", public: publicKey }, privateKey, 256));
    let rawKey;
    try {
      rawKey = new Uint8Array(await subtle.digest("SHA-256", secret));
      const key = await subtle.importKey("raw", rawKey, "AES-GCM", false, ["decrypt"]);
      return await subtle.decrypt({ name: "AES-GCM", iv }, key, encrypted);
    } finally {
      secret.fill(0);
      rawKey?.fill(0);
    }
  }

  function drawFrame(buffer, sequence) {
    const header = new DataView(buffer);
    const width = header.getUint32(0, true);
    const height = header.getUint32(4, true);
    const length = width * height;
    if (width === 0 || width > maxWidth || height === 0 || height > maxHeight
      || buffer.byteLength !== headerBytes + length + sequenceBytes) {
      throw new Error("Invalid lab frame dimensions");
    }
    if (header.getUint8(headerBytes + length) !== sequence) throw new Error("Unexpected lab frame sequence");
    const pixels = new Uint8Array(buffer, headerBytes, length);

    frame.width = width;
    frame.height = height;
    const ctx = frame.getContext("2d");
    const image = ctx.createImageData(width, height);
    try {
      for (let pixel = 0; pixel < pixels.length; pixel += 1) {
        const offset = pixel * 4;
        const gray = pixels[pixel];
        image.data[offset] = gray;
        image.data[offset + 1] = gray;
        image.data[offset + 2] = gray;
        image.data[offset + 3] = 255;
      }
      ctx.putImageData(image, 0, 0);
    } finally {
      image.data.fill(0);
    }
  }

  async function playStream(body, privateKey, active) {
    const { signal } = active.controller;
    const reader = body.getReader();
    const decoder = new TextDecoder("utf-8", { fatal: true });
    const senders = new Set();
    let count = 0;
    let line = "";
    let lineBytes = 0;
    try {
      while (true) {
        const { done, value } = await reader.read();
        signal.throwIfAborted();
        if (done) break;

        let offset = 0;
        while (offset < value.length) {
          if (count === frameCount) throw new Error("Unexpected extra lab frame data");
          const newline = value.indexOf(10, offset);
          const end = newline === -1 ? value.length : newline;
          lineBytes += end - offset;
          if (lineBytes > maxLineBytes) throw new Error("Oversized lab frame record");
          line += decoder.decode(value.subarray(offset, end), { stream: newline === -1 });
          if (newline === -1) break;

          const envelope = JSON.parse(line);
          line = "";
          lineBytes = 0;
          offset = newline + 1;
          const plaintext = await decryptFrame(privateKey, envelope, senders);
          try {
            signal.throwIfAborted();
            drawFrame(plaintext, count);
          } finally {
            new Uint8Array(plaintext).fill(0);
          }
          count += 1;
          frame.hidden = false;
          frame.dataset.frames = String(count);
          if (count === 1) {
            status.textContent = "Showing the live lab preview.";
            setEscapeAvailable(true);
          }
          if (active.escapeRequested && envelope.escaped === true) {
            frame.dataset.escaped = "true";
            status.textContent = "Escape was dispatched on the lab VM.";
          }
          if (count === frameCount) {
            setEscapeAvailable(false);
            status.textContent = frame.dataset.escaped === "true"
              ? "Escape was dispatched on the lab VM. Showing the final frame for 10 seconds."
              : "Showing the final lab frame for 10 seconds.";
            window.clearTimeout(expiry);
            expiry = window.setTimeout(() => clearPreview("Lab preview cleared."), 10000);
          }
        }
      }
      if (lineBytes !== 0 || count !== frameCount) throw new Error("Incomplete lab preview stream");
    } finally {
      reader.releaseLock();
    }
  }

  function clearPreview(message = "") {
    request?.controller.abort();
    request = undefined;
    window.clearTimeout(expiry);
    frame.hidden = true;
    frame.width = 0;
    frame.height = 0;
    frame.dataset.frames = "0";
    frame.dataset.escaped = "false";
    setEscapeAvailable(false);
    close.hidden = true;
    open.disabled = false;
    status.textContent = message;
  }

  open.addEventListener("click", async () => {
    const controller = new AbortController();
    const { signal } = controller;
    const active = { controller, peer: "", escapeRequested: false };
    request = active;
    open.disabled = true;
    close.hidden = false;
    status.textContent = "Requesting the live lab preview…";
    expiry = window.setTimeout(() => clearPreview("The lab preview timed out."), 30000);
    try {
      const keys = await subtle.generateKey(ecdh, false, ["deriveBits"]);
      const publicKey = new Uint8Array(await subtle.exportKey("raw", keys.publicKey));
      active.peer = btoa(String.fromCharCode(...publicKey));
      const response = await post(panel.dataset.endpoint, {
        peer: active.peer,
        escape: Boolean(escapeButton),
      }, signal, "application/x-ndjson");
      if (!response.ok || !response.body) throw new Error("Lab preview request failed");
      await playStream(response.body, keys.privateKey, active);
    } catch {
      if (!signal.aborted) clearPreview("The lab preview could not be displayed.");
    }
  });

  escapeButton?.addEventListener("click", async () => {
    const active = request;
    if (!active || active.escapeRequested || escapeButton.disabled) return;
    const { signal } = active.controller;
    active.escapeRequested = true;
    setEscapeAvailable(false);
    close.focus();
    status.textContent = "Requesting the approved Escape gesture…";
    let queued = false;
    try {
      const response = await post(`${panel.dataset.endpoint}/escape`, { peer: active.peer }, signal);
      queued = response.status === 202;
    } catch {
      // A failed request uses the same status as a rejected request.
    }
    if (!signal.aborted && frame.dataset.escaped !== "true" && Number(frame.dataset.frames) < frameCount) {
      status.textContent = queued
        ? "Escape request queued. Waiting for the lab VM to confirm dispatch."
        : "The Escape request failed.";
    }
  });

  close.addEventListener("click", () => {
    clearPreview("Lab preview cleared.");
    open.focus();
  });
  window.addEventListener("pagehide", () => clearPreview());
  open.disabled = false;
})();
