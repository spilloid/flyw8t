(() => {
    const device = document.querySelector(".device-console");
    if (!device) return;

    const panels = Array.from(device.querySelectorAll("[data-device-panel]"));
    const tabs = Array.from(device.querySelectorAll(".device-tabs [data-device-tab]"));
    const overflow = device.querySelector(".device-overflow");
    const render = () => {
        const target = document.getElementById(location.hash.slice(1));
        const selected = target?.closest("[data-device-panel]") || panels[0];
        for (const panel of panels) panel.hidden = panel !== selected;
        for (const tab of tabs) {
            if (tab.hash === "#" + selected.id) {
                tab.setAttribute("aria-current", "page");
            } else {
                tab.removeAttribute("aria-current");
            }
        }
    };

    device.addEventListener("click", async (event) => {
        const tab = event.target.closest("[data-device-tab]");
        if (tab && !event.defaultPrevented && event.button === 0 &&
            !event.metaKey && !event.ctrlKey && !event.shiftKey && !event.altKey) {
            event.preventDefault();
            if (location.hash !== tab.hash) history.pushState(null, "", tab.hash);
            render();
            const activeTab = tabs.find((link) => link.hash === tab.hash);
            activeTab?.focus();
            return;
        }

        const copy = event.target.closest("[data-device-copy]");
        if (copy) {
            const status = device.querySelector(".device-copy-message");
            try {
                await navigator.clipboard.writeText(copy.dataset.deviceCopy);
                status.textContent = "IP address copied.";
            } catch {
                status.textContent = "Copy unavailable. Select the IP address to copy it.";
            }
        }
    });

    document.addEventListener("click", (event) => {
        if (overflow?.open && !overflow.contains(event.target)) overflow.open = false;
    });
    overflow?.addEventListener("keydown", (event) => {
        if (event.key === "Escape" && overflow.open) {
            event.stopPropagation();
            overflow.open = false;
            overflow.querySelector("summary").focus();
        }
    });

    window.addEventListener("hashchange", render);
    window.addEventListener("popstate", render);
    render();

    // Keep one small, scoped read in flight. A presence response never grants
    // desktop access or changes the policy captured by the device document.
    const presence = device.querySelector("[data-device-presence]");
    const badge = presence?.querySelector(".badge");
    const detail = device.querySelector("[data-device-connection]");
    const refresh = device.querySelector(".device-refresh");
    const identity = device.querySelector("[data-favorite-device]")?.dataset;
    if (!badge || !detail || !refresh || !identity) return;
    const { favoriteDevice: id, favoriteOrg: org } = identity;
    const url = "/console/devices?" + new URLSearchParams({ ids: id, org });
    let request, timer, delay = 5000;
    let touched = false;
    for (const event of ["pointerdown", "keydown", "input", "change"]) {
        document.addEventListener(event, () => { touched = true; }, { capture: true, once: true });
    }

    function show(label, description, connected) {
        if (badge.textContent !== label) badge.textContent = label;
        badge.classList.toggle("good", connected);
        badge.classList.toggle("neutral", !connected);
        badge.title = description;
        if (detail.textContent !== description) detail.textContent = description;
    }

    function update(connection) {
        const online = connection?.state === "connected";
        const never = connection?.state === "never_connected";
        if (!online && !never && connection?.state !== "disconnected") throw new Error();
        const when = online ? connection.since : connection.last_seen;
        const stamp = when ? new Date(when).toISOString().slice(0, 19).replace("T", " ") + " UTC" : "";
        if (online && !stamp) throw new Error();
        if (online) show("Connected · live", "Live authenticated connection since " + stamp + ".", true);
        else if (never) show("Never connected", "Enrolled but has never connected.", false);
        else show("Offline", stamp ? "Last authenticated message " + stamp + "." : "Not connected.", false);

        // A changed connection timestamp also catches a quick reboot between reads.
        if ((online ? when : "") === presence.dataset.devicePresence && refresh.hidden) return;
        const viewer = document.getElementById("desktop-alpha");
        const idle = !viewer || viewer.dataset.state === "idle";
        if (online && !touched && idle && !location.hash && !location.search && !window.scrollY
            && !document.querySelector("dialog[open], details[open]") && document.activeElement === document.body) {
            location.reload();
            return;
        }
        refresh.hidden = false;
        const terminal = device.querySelector('[data-console-action="terminal"]');
        if (terminal) terminal.disabled = true;
        if (viewer && idle) {
            document.getElementById("desktop-alpha-control").disabled = true;
            document.getElementById("desktop-alpha-view").disabled = true;
            document.getElementById("desktop-availability").textContent = online
                ? "The agent reconnected. Refresh actions to check desktop access."
                : "Windows desktop is unavailable while this device is offline.";
        }
    }

    function pause() {
        clearTimeout(timer);
        request?.abort();
        request = undefined;
    }

    async function check() {
        if (document.hidden || request) return;
        const current = request = new AbortController();
        const timeout = setTimeout(() => current.abort(), 8000);
        try {
            const response = await fetch(url, {
                credentials: "same-origin", cache: "no-store", redirect: "error", signal: current.signal
            });
            if (!response.ok) throw new Error();
            const rows = await response.json();
            if (current !== request || document.hidden) return;
            if (rows.length !== 1 || rows[0].id !== id || rows[0].organization.id !== org) throw new Error();
            update(rows[0].connection);
            delay = 5000;
        } catch {
            if (current !== request || document.hidden) return;
            show("Status unavailable", "Could not verify the agent connection. Retrying…", false);
            delay = Math.min(delay * 2, 30000);
        } finally {
            clearTimeout(timeout);
            if (current === request) {
                request = undefined;
                if (!document.hidden) timer = setTimeout(check, delay);
            }
        }
    }
    function resume() {
        pause();
        if (!document.hidden) void check();
    }
    document.addEventListener("visibilitychange", resume);
    window.addEventListener("pagehide", pause);
    window.addEventListener("pageshow", event => { if (event.persisted) resume(); });
    if (!document.hidden) timer = setTimeout(check, delay);
})();
