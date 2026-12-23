(() => {
  const shell = document.querySelector(".console-shell");
  if (!shell) return;
  const launch = shell.querySelector("[data-console-search]");
  const dialog = document.querySelector("#console-palette");
  const query = dialog.querySelector("input");
  const results = dialog.querySelector("[role=listbox]");
  const status = dialog.querySelector("[role=status]");
  const pins = shell.querySelector("[data-console-favorites]");
  const star = shell.querySelector("[data-favorite-device]");
  const fleet = shell.querySelector('.console-routes a[href="/devices"]');
  const storageKey = "flyw8t.favorites.v1." + shell.dataset.userId;
  const uuid = /^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/;
  const limit = 50;
  let pinRequest, searchRequest, delay, previousFocus;
  let choices = [], active = -1;

  async function devices(params, signal) {
    const response = await fetch("/console/devices?" + new URLSearchParams(params), {
      signal, cache: "no-store", redirect: "error", headers: { Accept: "application/json" }
    });
    if (!response.ok) throw new Error("Device search unavailable");
    return (await response.json()).filter(d => uuid.test(d.id) && uuid.test(d.organization.id));
  }

  // Persist only (organization, device) pairs. Names always come from a fresh scoped read.
  function saved() {
    try {
      const items = JSON.parse(localStorage.getItem(storageKey) || "[]");
      return items.filter(p => uuid.test(p?.org) && uuid.test(p?.id)).slice(0, limit);
    } catch {
      return [];
    }
  }

  function isCurrent(p) {
    return star && p.id === star.dataset.favoriteDevice && p.org === star.dataset.favoriteOrg;
  }

  function markStar(pressed) {
    if (!star) return;
    star.setAttribute("aria-pressed", String(pressed));
    star.setAttribute("aria-label", pressed ? "Remove from favorites" : "Add to favorites");
  }

  async function refreshPins() {
    pinRequest?.abort();
    pins.replaceChildren();
    const requested = saved();
    markStar(false);
    if (!fleet || !requested.length) return;
    const request = pinRequest = new AbortController();
    try {
      const rows = await devices({ids: requested.map(p => p.id).join(",")}, request.signal);
      if (request.signal.aborted) return;
      for (const p of requested) {
        const device = rows.find(d => d.id === p.id && d.organization.id === p.org);
        if (!device) continue;
        if (isCurrent(p)) markStar(true);
        const link = document.createElement("a");
        link.className = "side-item";
        link.href = "/devices/" + device.id;
        link.title = device.name + " · " + device.organization.name;
        link.setAttribute("aria-label", link.title);
        const label = document.createElement("span");
        label.className = "console-collapse";
        label.textContent = device.name;
        link.append(fleet.querySelector("svg").cloneNode(true), label);
        pins.append(link);
      }
    } catch {
      // Do not reuse stale labels after a scope change or failed request.
    }
  }

  star?.addEventListener("click", () => {
    const old = saved();
    const next = old.filter(p => !isCurrent(p));
    const message = shell.querySelector(".device-copy-message");
    if (old.length === next.length) {
      if (next.length >= limit) {
        message.textContent = "Remove a favorite before adding another (limit 50).";
        return;
      }
      next.unshift({org: star.dataset.favoriteOrg, id: star.dataset.favoriteDevice});
    }
    try {
      localStorage.setItem(storageKey, JSON.stringify(next));
      message.textContent = "";
      refreshPins();
    } catch {
      message.textContent = "Favorites require browser storage.";
    }
  });
  window.addEventListener("storage", e => { if (!e.key || e.key === storageKey) refreshPins(); });
  window.addEventListener("pageshow", e => { if (e.persisted) refreshPins(); });
  document.addEventListener("visibilitychange", () => {
    if (document.hidden) {
      pinRequest?.abort();
      pins.replaceChildren();
      if (dialog.open) dialog.close();
    } else refreshPins();
  });
  refreshPins();

  const commands = [
    ["Request control", "#desktop-alpha-control"],
    ["View only", "#desktop-alpha-view"],
    ["Terminal", '[data-console-action="terminal"]'],
    ["Run script", '[data-console-action="script"]']
  ];
  function action(selector) {
    const node = shell.querySelector(selector);
    return node && !node.matches(":disabled") && node.getClientRects().length ? node : null;
  }
  function options(text) {
    const rows = [];
    const add = (label, note, node) => {
      if (node && label.toLowerCase().includes(text.toLowerCase())) {
        rows.push({label, note, run: () => node.click()});
      }
    };
    for (const [label, selector] of commands) add(label, "This device", action(selector));
    for (const tab of shell.querySelectorAll(".device-tabs a")) add(tab.textContent, "This device", tab);
    for (const link of shell.querySelectorAll('.console-routes .side-item[href^="/"]')) {
      add(link.title, link.closest(".console-pins") ? "Favorite" : "Navigate", link);
    }
    return rows;
  }
  function select(index) {
    const old = results.children[active];
    if (old) old.setAttribute("aria-selected", "false");
    active = index;
    const row = results.children[active];
    if (!row) return query.removeAttribute("aria-activedescendant");
    row.setAttribute("aria-selected", "true");
    query.setAttribute("aria-activedescendant", row.id);
    row.scrollIntoView({block: "nearest"});
  }
  function choose(index) {
    const choice = choices[index];
    if (!choice) return;
    dialog.close();
    choice.run();
  }
  function show(rows, message) {
    choices = rows;
    results.replaceChildren();
    rows.forEach(({label, note}, i) => {
      const row = document.createElement("div");
      row.id = "palette-result-" + i;
      row.setAttribute("role", "option");
      row.setAttribute("aria-selected", "false");
      const title = document.createElement("span");
      title.textContent = label;
      const hint = document.createElement("small");
      hint.textContent = note;
      row.append(title, hint);
      row.addEventListener("click", () => choose(i));
      results.append(row);
    });
    status.textContent = message || (rows.length ? "Results · " + rows.length : "No matches");
    select(rows.length ? 0 : -1);
  }
  function search() {
    clearTimeout(delay);
    searchRequest?.abort();
    const text = query.value.trim();
    const actions = options(text);
    if (!fleet || !text) return show(actions);
    show(actions, "Searching devices…");
    const request = searchRequest = new AbortController();
    delay = setTimeout(async () => {
      try {
        const matches = await devices({q: text}, request.signal);
        if (request.signal.aborted) return;
        const found = matches.map(d => ({
          label: d.name, note: d.organization.name + (d.name === d.hostname ? "" : " · " + d.hostname),
          run: () => location.assign("/devices/" + d.id)
        }));
        show([...actions, ...found]);
      } catch {
        if (!request.signal.aborted) show(actions, "Device search unavailable");
      }
    }, 180);
  }
  function open() {
    previousFocus = document.activeElement;
    query.value = "";
    dialog.showModal();
    query.focus();
    search();
  }
  launch.hidden = false;
  launch.addEventListener("click", open);
  dialog.querySelector("button").addEventListener("click", () => dialog.close());
  dialog.addEventListener("close", () => {
    clearTimeout(delay);
    searchRequest?.abort();
    results.replaceChildren();
    choices = [];
    if (document.activeElement === document.body) (previousFocus === document.body ? launch : previousFocus)?.focus();
  });
  query.addEventListener("input", search);
  query.addEventListener("keydown", e => {
    if (e.isComposing || !choices.length) return;
    if (e.key === "Enter") {
      e.preventDefault();
      choose(active);
    } else if (e.key === "ArrowDown" || e.key === "ArrowUp") {
      e.preventDefault();
      select((active + (e.key === "ArrowDown" ? 1 : -1) + choices.length) % choices.length);
    }
  });

  document.addEventListener("keydown", e => {
    if (e.defaultPrevented || e.repeat || e.isComposing || e.altKey ||
        e.target.isContentEditable || e.target.closest("input, textarea, select, [role=textbox], canvas") ||
        shell.hasAttribute("data-console-open-rail") ||
        document.querySelector('dialog[open], #background-terminal, #support, #desktop-pilot, #desktop-alpha:is([data-state="connecting"],[data-state="choosing"],[data-state="live"],[data-state="waiting"])')) return;
    const key = e.key.toLowerCase();
    if ((e.metaKey || e.ctrlKey) && !e.shiftKey && key === "k") {
      e.preventDefault();
      open();
    } else if (!e.metaKey && !e.ctrlKey) {
      const node = key === "?" ? shell.querySelector('[data-console-open="console-shortcuts"]') :
        !e.shiftKey && (key === "t" || key === "r") ? action(key === "t" ? commands[2][1] : commands[3][1]) : null;
      if (node) {
        e.preventDefault();
        node.click();
      }
    }
  });
})();
