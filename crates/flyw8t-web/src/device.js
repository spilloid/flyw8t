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
})();
