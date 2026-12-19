(() => {
  "use strict";

  const $ = (selector) => document.querySelector(selector);
  const $$ = (selector) => Array.from(document.querySelectorAll(selector));

  async function api(path, options = {}) {
    const request = { credentials: "same-origin", ...options, headers: { ...(options.headers || {}) } };
    if (request.body !== undefined && typeof request.body !== "string") {
      request.headers["Content-Type"] = "application/json";
      request.body = JSON.stringify(request.body);
    }
    const response = await fetch(path, request);
    const text = await response.text();
    let payload = null;
    if (text) {
      try {
        payload = JSON.parse(text);
      } catch {
        payload = text;
      }
    }
    if (!response.ok) {
      const detail = (payload && (payload.detail || payload.title)) || response.statusText;
      const error = new Error(detail);
      error.status = response.status;
      throw error;
    }
    return payload;
  }

  let toastTimer = null;
  function toast(message, kind) {
    const node = $("#toast");
    node.textContent = message;
    node.className = "toast" + (kind === "error" ? " error" : "");
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => node.classList.add("hidden"), 3200);
  }

  function report(error) {
    toast((error && error.message) || "Request failed", "error");
  }

  function fmtDate(value) {
    if (!value) {
      return "—";
    }
    const date = new Date(value);
    return Number.isNaN(date.getTime()) ? String(value) : date.toLocaleString();
  }

  function chips(values) {
    return values.map((value) => {
      const span = document.createElement("span");
      span.className = "chip";
      span.textContent = value;
      return span;
    });
  }

  // ---------------------------------------------------------------- profile

  async function loadProfile() {
    const profile = await api("/api/me/profile");
    $("#profile-username").textContent = profile.username;
    $("#profile-employee").textContent = profile.employeeNumber || "—";
    $("#profile-department").textContent = profile.department || "—";
    $("#profile-roles").replaceChildren(...chips((profile.roles || []).map((role) => role.name)));
    const status = $("#profile-status");
    status.className = "badge " + (profile.enabled ? "ok" : "off");
    status.textContent = profile.enabled ? "active" : "disabled";

    const form = $("#profile-form");
    form.email.value = profile.email || "";
    form.displayName.value = profile.displayName || "";
  }

  async function saveProfile(event) {
    event.preventDefault();
    const form = event.currentTarget;
    try {
      await api("/api/me/profile", {
        method: "PATCH",
        body: {
          email: String(form.email.value || "").trim(),
          displayName: String(form.displayName.value || "").trim(),
        },
      });
      toast("Profile saved");
      await Promise.all([loadProfile(), loadActivity()]);
    } catch (error) {
      report(error);
    }
  }

  // --------------------------------------------------------------- password

  async function changePassword(event) {
    event.preventDefault();
    const form = event.currentTarget;
    if (form.newPassword.value !== form.confirmPassword.value) {
      toast("The new passwords do not match", "error");
      return;
    }
    try {
      await api("/api/me/password", {
        method: "POST",
        body: { currentPassword: form.currentPassword.value, newPassword: form.newPassword.value },
      });
      form.reset();
      toast("Password changed");
      await loadActivity();
    } catch (error) {
      report(error);
    }
  }

  // -------------------------------------------------------------------- mfa

  async function loadMfa() {
    const status = await api("/api/me/mfa");
    const totp = (status && status.totp) || { enrolled: false, confirmed: false };
    const badge = $("#mfa-badge");
    badge.className = "badge " + (totp.confirmed ? "ok" : "neutral");
    badge.textContent = totp.confirmed ? "enabled" : "not enabled";

    $("#mfa-enrol").classList.toggle("hidden", totp.confirmed);
    $("#mfa-setup").classList.add("hidden");
    $("#mfa-remove-form").classList.toggle("hidden", !totp.confirmed);
    $("#mfa-help").textContent = totp.confirmed
      ? "A code from your authenticator app is required at every sign-in."
      : "Add an authenticator app to require a second factor at sign-in.";
  }

  async function startEnrolment() {
    try {
      const enrolment = await api("/api/me/mfa/totp", { method: "POST" });
      $("#mfa-secret").textContent = enrolment.secret;
      $("#mfa-uri").textContent = enrolment.otpauthUri;
      $("#mfa-setup").classList.remove("hidden");
      const form = $("#mfa-confirm-form");
      form.reset();
      form.code.focus();
    } catch (error) {
      report(error);
    }
  }

  async function confirmEnrolment(event) {
    event.preventDefault();
    const form = event.currentTarget;
    try {
      await api("/api/me/mfa/totp/confirm", { method: "POST", body: { code: form.code.value.trim() } });
      form.reset();
      toast("Second factor enabled");
      await Promise.all([loadMfa(), loadActivity()]);
    } catch (error) {
      report(error);
      await loadActivity().catch(() => {});
    }
  }

  async function disableMfa(event) {
    event.preventDefault();
    const form = event.currentTarget;
    try {
      await api("/api/me/mfa/totp", { method: "DELETE", body: { code: form.code.value.trim() } });
      form.reset();
      toast("Second factor disabled");
      await Promise.all([loadMfa(), loadActivity()]);
    } catch (error) {
      report(error);
      await loadActivity().catch(() => {});
    }
  }

  // ----------------------------------------------------------------- session

  async function loadSession() {
    const session = await api("/api/me/session");
    $("#session-id").textContent = session.sessionId || "stateless request";
    $("#session-created").textContent = session.createdAt ? fmtDate(session.createdAt) : "—";
    $("#session-last").textContent = session.lastAccessedAt ? fmtDate(session.lastAccessedAt) : "—";
    $("#session-authorities").replaceChildren(...chips(session.authorities || []));
  }

  // ---------------------------------------------------------------- activity

  async function loadActivity() {
    const events = (await api("/api/me/activity?limit=25")) || [];
    const body = $("#activity-body");
    body.replaceChildren();
    if (events.length === 0) {
      const row = document.createElement("tr");
      const cell = document.createElement("td");
      cell.colSpan = 5;
      cell.className = "muted";
      cell.textContent = "No activity yet.";
      row.append(cell);
      body.append(row);
      return;
    }
    for (const event of events) {
      const row = document.createElement("tr");
      const cells = [
        fmtDate(event.occurredAt),
        event.actor,
        null,
        `${event.targetType}:${event.targetId}`,
        event.outcome,
      ];
      cells.forEach((value, index) => {
        const cell = document.createElement("td");
        if (index === 2) {
          const chip = document.createElement("span");
          chip.className = "chip";
          chip.textContent = event.action;
          cell.append(chip);
        } else {
          cell.textContent = value;
        }
        row.append(cell);
      });
      body.append(row);
    }
  }

  // ------------------------------------------------------------------- init

  async function init() {
    $("#profile-form").addEventListener("submit", saveProfile);
    $("#password-form").addEventListener("submit", changePassword);
    $("#mfa-start").addEventListener("click", startEnrolment);
    $("#mfa-confirm-form").addEventListener("submit", confirmEnrolment);
    $("#mfa-remove-form").addEventListener("submit", disableMfa);
    $("#activity-refresh").addEventListener("click", () => loadActivity().catch(report));

    let me;
    try {
      me = await api("/api/me");
    } catch {
      window.location.href = "/login";
      return;
    }
    $("#me").textContent = me.username;
    if ((me.authorities || []).includes("ROLE_ADMIN")) {
      $("#console-link").classList.remove("hidden");
    }

    const results = await Promise.allSettled([loadProfile(), loadMfa(), loadSession(), loadActivity()]);
    for (const result of results) {
      if (result.status === "rejected") {
        report(result.reason);
      }
    }
  }

  init();
})();
