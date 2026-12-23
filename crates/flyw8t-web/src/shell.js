(() => {
  const shell = document.querySelector(".console-shell");
  if (!shell) return;

  const sidebar = shell.querySelector(".console-sidebar");
  const space = shell.querySelector(".console-space");
  const skip = shell.querySelector(".skip");
  const rail = shell.querySelector("[data-console-rail]");
  const backdrop = shell.querySelector("[data-console-backdrop]");
  const profile = shell.querySelector(".console-profile");
  const profileTrigger = profile.querySelector("summary");
  const hideArtwork = shell.querySelector("[data-console-hide-artwork]");
  const narrow = window.matchMedia("(max-width: 1000px)");
  const accountKey = `flyw8t.console.${shell.dataset.userId}.`;

  function preference(name) {
    try {
      return localStorage.getItem(accountKey + name);
    } catch {
      return null;
    }
  }

  function savePreference(name, value) {
    try {
      localStorage.setItem(accountKey + name, value);
    } catch {
      // The controls still work for this page if storage is disabled.
    }
  }

  function setRail(open, restoreFocus = false) {
    const mobileOpen = narrow.matches && open;
    shell.toggleAttribute("data-console-open-rail", mobileOpen);
    sidebar.inert = narrow.matches && !mobileOpen;
    space.inert = mobileOpen;
    skip.inert = mobileOpen;
    backdrop.hidden = !mobileOpen;
    rail.setAttribute("aria-expanded", String(open));
    if (mobileOpen) {
      (sidebar.querySelector('[aria-current="page"]') || sidebar.querySelector(".brand")).focus();
    } else if (restoreFocus) {
      profile.open = false;
      rail.focus();
    }
  }

  let folded = preference("rail") === "folded";
  shell.toggleAttribute("data-console-folded", folded);
  shell.setAttribute("data-console-ready", "");
  rail.hidden = false;
  setRail(!narrow.matches && !folded);
  narrow.addEventListener("change", () => {
    const restoreFocus = narrow.matches && sidebar.contains(document.activeElement);
    setRail(!narrow.matches && !folded, restoreFocus);
  });

  rail.addEventListener("click", () => {
    if (narrow.matches) {
      setRail(true);
      return;
    }
    folded = !folded;
    shell.toggleAttribute("data-console-folded", folded);
    setRail(!folded);
    savePreference("rail", folded ? "folded" : "expanded");
  });
  backdrop.addEventListener("click", () => setRail(false, true));

  document.addEventListener("click", (event) => {
    if (!profile.contains(event.target)) profile.open = false;
  });
  profile.addEventListener("focusout", (event) => {
    if (event.relatedTarget && !profile.contains(event.relatedTarget)) profile.open = false;
  });
  document.addEventListener("keydown", (event) => {
    if (event.defaultPrevented || document.querySelector("dialog[open]")) return;
    const mobileOpen = shell.hasAttribute("data-console-open-rail");
    if (event.key === "Tab" && mobileOpen) {
      const focusable = Array.from(sidebar.querySelectorAll("a[href], summary, button:not(:disabled)"))
        .filter((item) => item.getClientRects().length > 0);
      const edge = event.shiftKey ? focusable.at(0) : focusable.at(-1);
      if (document.activeElement === edge) {
        event.preventDefault();
        const destination = event.shiftKey ? focusable.at(-1) : focusable.at(0);
        destination.focus();
      }
    } else if (event.key === "Escape") {
      if (profile.open && profile.contains(document.activeElement)) {
        event.preventDefault();
        profile.open = false;
        profileTrigger.focus();
      } else if (mobileOpen) {
        event.preventDefault();
        setRail(false, true);
      }
    }
  });

  function applyArtwork() {
    if (hideArtwork.checked) {
      shell.dataset.consoleArtwork = "hidden";
    } else {
      delete shell.dataset.consoleArtwork;
    }
  }
  hideArtwork.checked = preference("artwork") === "hidden";
  applyArtwork();
  hideArtwork.addEventListener("change", () => {
    applyArtwork();
    savePreference("artwork", hideArtwork.checked ? "hidden" : "visible");
  });

  shell.querySelectorAll("[data-console-open]").forEach((button) => {
    const dialog = document.getElementById(button.dataset.consoleOpen);
    const returnTo = profile.contains(button) ? profileTrigger : button;
    button.hidden = false;
    button.addEventListener("click", () => {
      profile.open = false;
      dialog.showModal();
    });
    dialog.addEventListener("close", () => returnTo.focus());
  });

  if (/mac|iphone|ipad/i.test(navigator.platform)) {
    shell.querySelectorAll("[data-console-key]").forEach((key) => {
      key.textContent = "⌘ K";
    });
  }
})();
