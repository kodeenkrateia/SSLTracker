(() => {
  const state = {
    websites: [],
    settings: {},
    alertLogs: [],
    filter: "all",
    search: "",
  };

  // DOM references
  const el = {
    kpiTotal: document.getElementById("kpi-total"),
    kpiHealthy: document.getElementById("kpi-healthy"),
    kpiExpiring: document.getElementById("kpi-expiring"),
    kpiDanger: document.getElementById("kpi-danger"),
    slackPill: document.getElementById("slack-status-pill"),
    slackStatusText: document.getElementById("slack-status-text"),
    btnCheckAll: document.getElementById("btn-check-all"),
    addForm: document.getElementById("add-website-form"),
    btnAddSite: document.getElementById("btn-add-site"),
    siteUrl: document.getElementById("site-url"),
    siteName: document.getElementById("site-name"),
    siteWarningDays: document.getElementById("site-warning-days"),
    tbody: document.getElementById("websites-tbody"),
    searchInput: document.getElementById("search-input"),
    filterTabs: document.querySelectorAll(".filter-tabs .tab"),
    settingsForm: document.getElementById("settings-form"),
    webhookInput: document.getElementById("slack-webhook-url"),
    btnToggleWebhook: document.getElementById("btn-toggle-webhook"),
    settingWarningDays: document.getElementById("setting-warning-days"),
    settingCooldown: document.getElementById("setting-cooldown"),
    settingInterval: document.getElementById("setting-interval"),
    settingAlertOnError: document.getElementById("setting-alert-on-error"),
    btnSaveSettings: document.getElementById("btn-save-settings"),
    btnTestWebhook: document.getElementById("btn-test-webhook"),
    logsList: document.getElementById("alert-logs-list"),
    editModal: document.getElementById("edit-modal"),
    editForm: document.getElementById("edit-website-form"),
    editSiteId: document.getElementById("edit-site-id"),
    editSiteName: document.getElementById("edit-site-name"),
    editSiteUrl: document.getElementById("edit-site-url"),
    editSitePort: document.getElementById("edit-site-port"),
    editSiteWarning: document.getElementById("edit-site-warning"),
    btnCloseModal: document.getElementById("btn-close-modal"),
    btnCancelModal: document.getElementById("btn-cancel-modal"),
    btnSaveEdit: document.getElementById("btn-save-edit"),
    toastContainer: document.getElementById("toast-container"),
  };

  function escapeHtml(str) {
    return String(str ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function showToast(message, type = "info") {
    const toast = document.createElement("div");
    toast.className = `toast ${type === "success" ? "toast-success" : type === "error" ? "toast-error" : ""}`;
    toast.textContent = message;
    el.toastContainer.appendChild(toast);
    setTimeout(() => {
      toast.remove();
    }, 4200);
  }

  async function apiRequest(url, options = {}) {
    const res = await fetch(url, {
      headers: { "Content-Type": "application/json", ...(options.headers || {}) },
      ...options,
    });
    const payload = await res.json().catch(() => ({}));
    if (!res.ok) {
      throw new Error(payload.error || payload.message || `Request failed (${res.status})`);
    }
    return payload;
  }

  function formatDateShort(isoStr) {
    if (!isoStr) return "—";
    const dt = new Date(isoStr);
    if (Number.isNaN(dt.getTime())) return isoStr;
    return dt.toLocaleString(undefined, {
      year: "numeric",
      month: "short",
      day: "numeric",
      hour: "2-digit",
      minute: "2-digit",
    });
  }

  function formatExpiryDate(isoStr) {
    if (!isoStr) return "—";
    const dt = new Date(isoStr);
    if (Number.isNaN(dt.getTime())) return isoStr;
    return dt.toLocaleDateString(undefined, {
      year: "numeric",
      month: "short",
      day: "numeric",
    });
  }

  function statusBadge(status) {
    const labels = {
      healthy: "Healthy",
      expiring: "Expiring",
      expired: "Expired",
      error: "Error",
      pending: "Pending",
    };
    const label = labels[status] || status;
    return `<span class="badge badge-${escapeHtml(status)}">${escapeHtml(label)}</span>`;
  }

  function daysDisplay(site) {
    if (site.days_remaining === null || site.days_remaining === undefined) {
      return `<span class="days-pill days-muted">—</span>`;
    }
    const d = Number(site.days_remaining);
    let cls = "days-healthy";
    if (site.status === "expired" || d < 0) cls = "days-danger";
    else if (site.status === "expiring") cls = "days-expiring";
    else if (site.status === "error") cls = "days-danger";

    const label = d < 0 ? `${Math.abs(d)}d ago` : `${d}d`;
    const thresholdNote =
      site.warning_days !== null && site.warning_days !== undefined
        ? `<span class="site-meta-sub">warn &le; ${site.warning_days}d</span>`
        : "";
    return `<span class="days-pill ${cls}">${escapeHtml(label)}</span>${thresholdNote}`;
  }

  function renderSummary(summary) {
    el.kpiTotal.textContent = summary.total ?? 0;
    el.kpiHealthy.textContent = summary.healthy ?? 0;
    el.kpiExpiring.textContent = summary.expiring ?? 0;
    el.kpiDanger.textContent = (summary.expired ?? 0) + (summary.error ?? 0);
  }

  function renderSettings(settings) {
    state.settings = settings || {};
    const url = state.settings.slack_webhook_url || "";
    el.webhookInput.value = url;
    el.settingWarningDays.value = state.settings.warning_days || "30";
    el.settingCooldown.value = state.settings.alert_cooldown_hours || "24";
    el.settingInterval.value = state.settings.check_interval_minutes || "60";
    el.settingAlertOnError.checked =
      (state.settings.alert_on_error || "true").toLowerCase() === "true";

    el.siteWarningDays.placeholder = `Default (${el.settingWarningDays.value}d)`;

    if (url.trim()) {
      el.slackPill.className = "status-pill status-pill-connected";
      el.slackStatusText.textContent = "Slack: Connected";
    } else {
      el.slackPill.className = "status-pill status-pill-muted";
      el.slackStatusText.textContent = "Slack: Not configured";
    }
  }

  function filteredWebsites() {
    return state.websites.filter((site) => {
      if (state.filter === "expiring" && site.status !== "expiring") return false;
      if (state.filter === "healthy" && site.status !== "healthy") return false;
      if (
        state.filter === "issues" &&
        site.status !== "expired" &&
        site.status !== "error"
      ) {
        return false;
      }
      if (state.search) {
        const q = state.search.toLowerCase();
        const hay = `${site.name} ${site.hostname} ${site.issuer || ""}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }

  function renderWebsites() {
    const rows = filteredWebsites();
    if (!rows.length) {
      const msg = state.websites.length
        ? "No websites match your current filter."
        : "No websites added yet. Add a website above to start tracking its SSL certificate.";
      el.tbody.innerHTML = `<tr><td colspan="6" class="empty-cell">${escapeHtml(msg)}</td></tr>`;
      return;
    }

    el.tbody.innerHTML = rows
      .map((site) => {
        const hostDisplay =
          site.port === 443 ? site.hostname : `${site.hostname}:${site.port}`;
        const errBlock = site.last_error
          ? `<div class="site-error">${escapeHtml(site.last_error)}</div>`
          : "";
        const issuerSub = site.issuer
          ? `<span class="site-meta-sub">${escapeHtml(site.issuer)}</span>`
          : "";

        return `
          <tr data-id="${site.id}">
            <td>${statusBadge(site.status)}</td>
            <td>
              <span class="site-name">${escapeHtml(site.name)}</span>
              <span class="site-host">${escapeHtml(hostDisplay)}</span>
              ${errBlock}
            </td>
            <td>${daysDisplay(site)}</td>
            <td>
              <span>${escapeHtml(formatExpiryDate(site.expires_at))}</span>
              ${issuerSub}
            </td>
            <td>
              <span>${escapeHtml(formatDateShort(site.last_checked_at))}</span>
              ${
                site.last_alerted_at
                  ? `<span class="site-meta-sub">Alerted ${escapeHtml(formatDateShort(site.last_alerted_at))}</span>`
                  : ""
              }
            </td>
            <td class="col-actions">
              <div class="row-actions">
                <button class="btn btn-ghost btn-sm" data-action="check" data-id="${site.id}" title="Re-check SSL now">Check</button>
                <button class="btn btn-ghost btn-sm" data-action="alert" data-id="${site.id}" title="Send Slack alert now">Slack</button>
                <button class="btn btn-ghost btn-sm" data-action="edit" data-id="${site.id}" title="Edit website">Edit</button>
                <button class="btn btn-danger-ghost btn-sm" data-action="delete" data-id="${site.id}" title="Remove website">Delete</button>
              </div>
            </td>
          </tr>
        `;
      })
      .join("");
  }

  function renderAlertLogs(logs) {
    state.alertLogs = logs || [];
    if (!state.alertLogs.length) {
      el.logsList.innerHTML = `<li class="log-empty">No Slack alerts sent yet.</li>`;
      return;
    }

    el.logsList.innerHTML = state.alertLogs
      .map(
        (log) => `
          <li class="log-item">
            <div class="log-top">
              <span class="log-label" title="${escapeHtml(log.website_label)}">${escapeHtml(log.website_label)}</span>
              <span class="badge badge-${escapeHtml(log.status)}">${escapeHtml(log.status)}</span>
            </div>
            <div class="log-message">${escapeHtml(log.message)}</div>
            <div class="log-time">${escapeHtml(log.alert_type.toUpperCase())} &middot; ${escapeHtml(formatDateShort(log.created_at))}</div>
          </li>
        `
      )
      .join("");
  }

  async function loadDashboard() {
    try {
      const data = await apiRequest("/api/dashboard");
      state.websites = data.websites || [];
      renderSummary(data.summary || {});
      renderSettings(data.settings || {});
      renderWebsites();
      renderAlertLogs(data.alert_logs || []);
    } catch (err) {
      showToast(`Failed to load dashboard: ${err.message}`, "error");
    }
  }

  // Add Website
  el.addForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    const url = el.siteUrl.value.trim();
    if (!url) {
      showToast("Please enter a website URL or hostname.", "error");
      el.siteUrl.focus();
      return;
    }

    const originalText = el.btnAddSite.textContent;
    el.btnAddSite.disabled = true;
    el.btnAddSite.textContent = "Checking SSL...";

    try {
      const res = await apiRequest("/api/websites", {
        method: "POST",
        body: JSON.stringify({
          url,
          name: el.siteName.value.trim(),
          warning_days: el.siteWarningDays.value.trim() || null,
          check_now: true,
        }),
      });
      el.addForm.reset();
      const site = res.website;
      showToast(`Added ${site.name} (${site.status.toUpperCase()})`, "success");
      await loadDashboard();
    } catch (err) {
      showToast(err.message, "error");
    } finally {
      el.btnAddSite.disabled = false;
      el.btnAddSite.textContent = originalText;
    }
  });

  // Check All & Alert
  el.btnCheckAll.addEventListener("click", async () => {
    const originalHtml = el.btnCheckAll.innerHTML;
    el.btnCheckAll.disabled = true;
    el.btnCheckAll.textContent = "Checking all...";
    try {
      const summary = await apiRequest("/api/check-all", {
        method: "POST",
        body: JSON.stringify({ send_alerts: true }),
      });
      const alertInfo =
        summary.alerts_sent > 0
          ? ` Sent ${summary.alerts_sent} Slack alert(s).`
          : "";
      showToast(
        `Checked ${summary.checked} website(s).${alertInfo}`,
        summary.alerts_failed > 0 ? "error" : "success"
      );
      await loadDashboard();
    } catch (err) {
      showToast(`Check failed: ${err.message}`, "error");
    } finally {
      el.btnCheckAll.disabled = false;
      el.btnCheckAll.innerHTML = originalHtml;
    }
  });

  // Filter tabs & search
  el.filterTabs.forEach((tab) => {
    tab.addEventListener("click", () => {
      el.filterTabs.forEach((t) => t.classList.remove("active"));
      tab.classList.add("active");
      state.filter = tab.dataset.filter;
      renderWebsites();
    });
  });

  el.searchInput.addEventListener("input", () => {
    state.search = el.searchInput.value.trim();
    renderWebsites();
  });

  // Table row actions
  el.tbody.addEventListener("click", async (e) => {
    const btn = e.target.closest("button[data-action]");
    if (!btn) return;
    const action = btn.dataset.action;
    const id = Number(btn.dataset.id);
    const site = state.websites.find((w) => w.id === id);
    if (!site) return;

    if (action === "check") {
      btn.disabled = true;
      btn.textContent = "...";
      try {
        const res = await apiRequest(`/api/websites/${id}/check`, {
          method: "POST",
          body: JSON.stringify({ send_alert: true }),
        });
        const alertNote = res.alert && res.alert.sent ? " (Slack alert sent)" : "";
        showToast(
          `Checked ${site.name}: ${res.website.status.toUpperCase()}${alertNote}`,
          "success"
        );
        await loadDashboard();
      } catch (err) {
        showToast(err.message, "error");
      } finally {
        btn.disabled = false;
        btn.textContent = "Check";
      }
    } else if (action === "alert") {
      btn.disabled = true;
      btn.textContent = "...";
      try {
        const res = await apiRequest(`/api/websites/${id}/alert`, {
          method: "POST",
        });
        showToast(res.message || "Slack alert sent!", "success");
        await loadDashboard();
      } catch (err) {
        showToast(err.message, "error");
      } finally {
        btn.disabled = false;
        btn.textContent = "Slack";
      }
    } else if (action === "edit") {
      openEditModal(site);
    } else if (action === "delete") {
      if (!confirm(`Remove "${site.name}" (${site.hostname}) from tracking?`)) {
        return;
      }
      try {
        await apiRequest(`/api/websites/${id}`, { method: "DELETE" });
        showToast(`Removed ${site.name}.`, "success");
        await loadDashboard();
      } catch (err) {
        showToast(err.message, "error");
      }
    }
  });

  // Slack Webhook show/hide toggle
  el.btnToggleWebhook.addEventListener("click", () => {
    const hidden = el.webhookInput.type === "password";
    el.webhookInput.type = hidden ? "text" : "password";
    el.btnToggleWebhook.textContent = hidden ? "Hide" : "Show";
  });

  // Save Settings
  el.settingsForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    el.btnSaveSettings.disabled = true;
    try {
      const res = await apiRequest("/api/settings", {
        method: "PUT",
        body: JSON.stringify({
          slack_webhook_url: el.webhookInput.value.trim(),
          warning_days: el.settingWarningDays.value,
          alert_cooldown_hours: el.settingCooldown.value,
          check_interval_minutes: el.settingInterval.value,
          alert_on_error: el.settingAlertOnError.checked,
        }),
      });
      renderSettings(res.settings);
      showToast("Settings saved.", "success");
    } catch (err) {
      showToast(err.message, "error");
    } finally {
      el.btnSaveSettings.disabled = false;
    }
  });

  // Send Test Webhook
  el.btnTestWebhook.addEventListener("click", async () => {
    const currentUrl = el.webhookInput.value.trim();
    if (!currentUrl) {
      showToast("Please paste your Slack webhook URL first.", "error");
      el.webhookInput.focus();
      return;
    }
    const orig = el.btnTestWebhook.textContent;
    el.btnTestWebhook.disabled = true;
    el.btnTestWebhook.textContent = "Sending...";
    try {
      const res = await apiRequest("/api/settings/test-webhook", {
        method: "POST",
        body: JSON.stringify({ slack_webhook_url: currentUrl }),
      });
      showToast(res.message || "Test alert sent to Slack!", "success");
      await loadDashboard();
    } catch (err) {
      showToast(err.message, "error");
      await loadDashboard();
    } finally {
      el.btnTestWebhook.disabled = false;
      el.btnTestWebhook.textContent = orig;
    }
  });

  // Edit Modal
  function openEditModal(site) {
    el.editSiteId.value = site.id;
    el.editSiteName.value = site.name;
    el.editSiteUrl.value = site.hostname;
    el.editSitePort.value = site.port;
    el.editSiteWarning.value =
      site.warning_days !== null && site.warning_days !== undefined
        ? site.warning_days
        : "";
    el.editModal.classList.remove("hidden");
    el.editSiteName.focus();
  }

  function closeEditModal() {
    el.editModal.classList.add("hidden");
  }

  el.btnCloseModal.addEventListener("click", closeEditModal);
  el.btnCancelModal.addEventListener("click", closeEditModal);
  el.editModal.addEventListener("click", (e) => {
    if (e.target === el.editModal) closeEditModal();
  });

  el.editForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    const id = Number(el.editSiteId.value);
    el.btnSaveEdit.disabled = true;
    el.btnSaveEdit.textContent = "Saving...";
    try {
      await apiRequest(`/api/websites/${id}`, {
        method: "PUT",
        body: JSON.stringify({
          name: el.editSiteName.value.trim(),
          url: el.editSiteUrl.value.trim(),
          port: Number(el.editSitePort.value),
          warning_days: el.editSiteWarning.value.trim() || null,
          check_now: true,
        }),
      });
      closeEditModal();
      showToast("Website updated and re-checked.", "success");
      await loadDashboard();
    } catch (err) {
      showToast(err.message, "error");
    } finally {
      el.btnSaveEdit.disabled = false;
      el.btnSaveEdit.textContent = "Save & Recheck";
    }
  });

  // Initial load
  loadDashboard();
})();
