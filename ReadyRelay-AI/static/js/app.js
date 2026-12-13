(() => {
  const $ = (selector, root = document) => root.querySelector(selector);
  const $$ = (selector, root = document) => Array.from(root.querySelectorAll(selector));

  // Theme preference is local to this browser and does not affect the account.
  const themeButton = $("#themeBtn");
  let savedTheme = "dark";
  try { savedTheme = localStorage.getItem("rr-theme") || "dark"; } catch (_) { /* Storage may be disabled. */ }
  if (savedTheme === "light") document.body.classList.add("light");
  const updateThemeButton = () => {
    if (!themeButton) return;
    const isLight = document.body.classList.contains("light");
    themeButton.title = isLight ? "Switch to dark mode" : "Switch to light mode";
    themeButton.setAttribute("aria-label", isLight ? "Switch to dark theme" : "Switch to light theme");
    const meta = $('meta[name="theme-color"]');
    if (meta) meta.content = isLight ? "#f0f5fa" : "#071018";
  };
  updateThemeButton();
  themeButton?.addEventListener("click", () => {
    document.body.classList.toggle("light");
    try { localStorage.setItem("rr-theme", document.body.classList.contains("light") ? "light" : "dark"); } catch (_) { /* Theme still changes for this page. */ }
    updateThemeButton();
  });

  // Password visibility controls improve form usability without changing markup.
  $$('input[type="password"]').forEach((input) => {
    const wrapper = document.createElement("span");
    wrapper.className = "password-wrap";
    input.parentNode.insertBefore(wrapper, input);
    wrapper.appendChild(input);
    const toggle = document.createElement("button");
    toggle.type = "button";
    toggle.className = "password-toggle";
    toggle.textContent = "Show";
    toggle.setAttribute("aria-label", "Show password");
    toggle.addEventListener("click", () => {
      const reveal = input.type === "password";
      input.type = reveal ? "text" : "password";
      toggle.textContent = reveal ? "Hide" : "Show";
      toggle.setAttribute("aria-label", reveal ? "Hide password" : "Show password");
    });
    wrapper.appendChild(toggle);
  });

  // Translate stored UTC timestamps into the viewer's local time zone.
  $$("time.local-time[datetime]").forEach((time) => {
    const parsed = new Date(time.dateTime);
    if (!Number.isNaN(parsed.getTime())) {
      const date = new Intl.DateTimeFormat(undefined, { dateStyle: "medium", timeStyle: "short" }).format(parsed);
      time.textContent = date;
      time.title = `Stored as ${parsed.toISOString()} (UTC)`;
    }
  });

  // Keep the report character count visible while drafting.
  const description = $("#description");
  const descriptionCount = $("#descriptionCount");
  const updateCount = () => {
    if (description && descriptionCount) descriptionCount.textContent = `${description.value.length} / 3000`;
  };
  description?.addEventListener("input", updateCount);
  updateCount();

  // Avoid accidental duplicate submissions and make long AI triage requests clear.
  const reportForm = $("#reportForm");
  const submitButton = $("#submitBtn");
  reportForm?.addEventListener("submit", (event) => {
    if (!reportForm.reportValidity()) return;
    if (submitButton) {
      submitButton.disabled = true;
      submitButton.textContent = "Analyzing and submitting…";
    }
  });

  // Render AI checklist items as text nodes (never as untrusted HTML).
  const checklist = $("#checklist");
  if (checklist) {
    try {
      const items = JSON.parse(checklist.dataset.json || "[]");
      checklist.replaceChildren();
      if (!Array.isArray(items) || items.length === 0) throw new Error("Empty checklist");
      items.slice(0, 6).forEach((item, index) => {
        const row = document.createElement("div");
        row.className = "check-item";
        const number = document.createElement("span");
        number.textContent = String(index + 1).padStart(2, "0");
        const text = document.createElement("p");
        text.textContent = String(item);
        row.append(number, text);
        checklist.appendChild(row);
      });
    } catch (_) {
      checklist.textContent = "The suggested checklist is currently unavailable. A human reviewer should verify the report details.";
    }
  }

  // Clickable desktop table rows remain keyboard-accessible via their explicit link.
  $$("tr[data-href]").forEach((row) => {
    row.addEventListener("click", (event) => {
      if (event.target.closest("a,button,input,select,form")) return;
      window.location.href = row.dataset.href;
    });
  });

  // Confirm destructive actions before removing a shared resource.
  $$('form[data-confirm]').forEach((form) => {
    form.addEventListener("submit", (event) => {
      if (!window.confirm(form.dataset.confirm || "Are you sure?")) event.preventDefault();
    });
  });

  // Flash messages can be dismissed; success messages also auto-hide gently.
  $$(".flash").forEach((flash) => {
    $(".flash-close", flash)?.addEventListener("click", () => flash.remove());
    if (flash.classList.contains("success")) {
      window.setTimeout(() => {
        flash.classList.add("flash-dismissed");
        window.setTimeout(() => flash.remove(), 250);
      }, 6500);
    }
  });

  // Live connection hint is informational only; forms are still submitted normally.
  const connection = $("#connectionStatus");
  const renderConnection = () => {
    if (!connection) return;
    const online = navigator.onLine;
    connection.classList.toggle("offline", !online);
    const label = $("span", connection);
    if (label) label.textContent = online ? "Connected" : "Offline";
    connection.title = online ? "You are connected to the app server's network." : "Connection unavailable. Changes may not save until you reconnect.";
  };
  window.addEventListener("online", renderConnection);
  window.addEventListener("offline", renderConnection);
  renderConnection();

  // Installable PWA shell. Authenticated pages and user data are never cached.
  if ("serviceWorker" in navigator && window.location.protocol.startsWith("http")) {
    window.addEventListener("load", () => {
      navigator.serviceWorker.register("/service-worker.js", { scope: "/" }).catch(() => {});
    }, { once: true });
  }
})();
