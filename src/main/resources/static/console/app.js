(() => {
  "use strict";

  const $ = (selector, root = document) => root.querySelector(selector);
  const $$ = (selector, root = document) => Array.from(root.querySelectorAll(selector));

  const state = {
    me: null,
    users: [],
    roles: [],
    groups: [],
    auditPage: 0,
    auditTotalPages: 1,
    modalSave: null,
    webhooks: [],
    deliveries: {},
  };

  // ---------------------------------------------------------------- helpers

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

  function h(tag, props = {}, ...children) {
    const node = document.createElement(tag);
    for (const [key, value] of Object.entries(props)) {
      if (value === null || value === undefined || value === false) {
        continue;
      }
      if (key === "class") {
        node.className = value;
      } else if (key === "text") {
        node.textContent = value;
      } else if (key.startsWith("on") && typeof value === "function") {
        node.addEventListener(key.slice(2), value);
      } else {
        node.setAttribute(key, value === true ? "" : value);
      }
    }
    for (const child of children.flat()) {
      if (child === null || child === undefined || child === false) {
        continue;
      }
      node.append(child instanceof Node ? child : document.createTextNode(String(child)));
    }
    return node;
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
    if (error && error.status === 403) {
      $("#denied").classList.remove("hidden");
      $("#denied-user").textContent = state.me ? state.me.username : "";
      return;
    }
    toast((error && error.message) || "Request failed", "error");
  }

  function fmtDate(value) {
    const date = new Date(value);
    return Number.isNaN(date.getTime()) ? String(value) : date.toLocaleString();
  }

  // ------------------------------------------------------------ data loads

  async function refreshUsers() {
    const page = await api("/api/admin/users?size=200");
    state.users = page.content || [];
    renderUsers();
  }

  async function refreshRoles() {
    state.roles = (await api("/api/admin/roles")) || [];
    renderRoles();
    renderNewUserRoles();
  }

  async function refreshGroups() {
    state.groups = (await api("/api/admin/groups")) || [];
    renderGroups();
  }

  // ------------------------------------------------------------- rendering

  function showDenied(error) {
    report(error);
  }

  function renderUsers() {
    const query = ($("#user-filter").value || "").trim().toLowerCase();
    const users = state.users.filter((user) => {
      if (!query) {
        return true;
      }
      return [user.username, user.email, user.displayName, user.department]
        .filter(Boolean)
        .some((field) => String(field).toLowerCase().includes(query));
    });

    const body = $("#users-body");
    body.replaceChildren();
    if (users.length === 0) {
      body.append(h("tr", {}, h("td", { colspan: "6", class: "muted", text: "No users match." })));
      return;
    }
    for (const user of users) {
      body.append(
        h("tr", {},
          h("td", {},
            h("strong", { text: user.username }),
            user.displayName ? h("div", { class: "sub", text: user.displayName }) : null),
          h("td", { text: user.email }),
          h("td", { text: user.department || "—" }),
          h("td", {}, ...(user.roles || []).map((role) => h("span", { class: "chip", text: role.name }))),
          h("td", {}, h("span", {
            class: "badge " + (user.enabled ? "ok" : "off"),
            text: user.enabled ? "active" : "disabled",
          })),
          h("td", { class: "actions-cell" },
            h("button", { class: "btn small ghost", onclick: () => toggleUser(user) },
              user.enabled ? "Disable" : "Enable"),
            h("button", { class: "btn small ghost", onclick: () => openRolesModal(user) }, "Roles"),
            h("button", { class: "btn small ghost", onclick: () => resetMfa(user) }, "Reset MFA"))
        )
      );
    }
  }

  function renderNewUserRoles() {
    const container = $("#user-new-roles");
    container.replaceChildren();
    for (const role of state.roles) {
      const checkbox = h("input", { type: "checkbox", value: role.name, checked: role.name === "USER" });
      container.append(h("label", { class: "role-option" }, checkbox, role.name));
    }
  }

  function renderRoles() {
    const list = $("#roles-list");
    list.replaceChildren();
    for (const role of state.roles) {
      list.append(
        h("li", {},
          h("span", {},
            h("strong", { text: role.name }),
            role.description ? h("div", { class: "sub muted", text: role.description }) : null),
          h("span", { class: "badge neutral", text: role.system ? "seeded" : "custom" }))
      );
    }
  }

  function renderGroups() {
    const container = $("#groups-list");
    container.replaceChildren();
    if (state.groups.length === 0) {
      container.append(h("p", { class: "muted", text: "No groups yet." }));
      return;
    }
    for (const group of state.groups) {
      const memberIds = new Set((group.members || []).map((member) => member.id));
      const candidates = state.users.filter((user) => !memberIds.has(user.id));

      const select = h("select", { class: "member-select" },
        h("option", { value: "", text: "Add member…" }),
        ...candidates.map((user) => h("option", { value: user.id, text: user.username })));
      select.addEventListener("change", async () => {
        if (!select.value) {
          return;
        }
        try {
          await api(`/api/admin/groups/${group.id}/members/${select.value}`, { method: "PUT" });
          toast(`Added to ${group.name}`);
          await Promise.all([refreshGroups(), refreshUsers()]);
        } catch (error) {
          report(error);
        }
      });

      container.append(
        h("div", { class: "group" },
          h("div", { class: "group-head" },
            h("strong", { text: group.name }),
            h("span", { class: "muted", text: group.memberCount + (group.memberCount === 1 ? " member" : " members") })),
          group.description ? h("div", { class: "sub muted", text: group.description }) : null,
          h("div", { class: "group-members" },
            ...(group.members || []).map((member) =>
              h("span", { class: "member-chip" },
                member.username,
                h("button", {
                  type: "button",
                  title: "Remove member",
                  "aria-label": "Remove " + member.username,
                  onclick: () => removeMember(group, member),
                }, "×")))),
          h("div", { class: "inline-form" }, select))
      );
    }
  }

  // ---------------------------------------------------------------- users

  async function toggleUser(user) {
    try {
      await api(`/api/admin/users/${user.id}`, { method: "PATCH", body: { enabled: !user.enabled } });
      toast(`${user.username} ${user.enabled ? "disabled" : "enabled"}`);
      await refreshUsers();
    } catch (error) {
      report(error);
    }
  }

  async function resetMfa(user) {
    try {
      await api(`/api/admin/users/${user.id}/mfa/reset`, { method: "POST" });
      toast(`Second factor reset for ${user.username}`);
    } catch (error) {
      report(error);
    }
  }

  function openRolesModal(user) {
    const current = new Set((user.roles || []).map((role) => role.name));
    const body = h("div", {},
      ...state.roles.map((role) =>
        h("label", { class: "role-option" },
          h("input", { type: "checkbox", value: role.name, checked: current.has(role.name) }),
          role.name)));
    openModal(`Roles for ${user.username}`, body, async () => {
      const names = $$("#modal-body input[type=checkbox]:checked").map((input) => input.value);
      if (names.length === 0) {
        toast("A user must keep at least one role", "error");
        return;
      }
      await api(`/api/admin/users/${user.id}/roles`, { method: "PUT", body: { roles: names } });
      toast(`Roles updated for ${user.username}`);
      closeModal();
      await refreshUsers();
    });
  }

  // ----------------------------------------------------------- roles/groups

  async function removeMember(group, member) {
    try {
      await api(`/api/admin/groups/${group.id}/members/${member.id}`, { method: "DELETE" });
      toast(`Removed ${member.username} from ${group.name}`);
      await Promise.all([refreshGroups(), refreshUsers()]);
    } catch (error) {
      report(error);
    }
  }

  // ---------------------------------------------------------------- audit

  async function loadAudit() {
    const params = new URLSearchParams({ page: String(state.auditPage), size: "25" });
    const action = $("#audit-action").value.trim();
    if (action) {
      params.set("action", action);
    }
    try {
      const page = await api(`/api/audit?${params.toString()}`);
      state.auditTotalPages = Math.max(page.totalPages || 1, 1);
      const body = $("#audit-body");
      body.replaceChildren();
      if (!page.content || page.content.length === 0) {
        body.append(h("tr", {}, h("td", { colspan: "5", class: "muted", text: "No audit events." })));
      }
      for (const event of page.content || []) {
        body.append(
          h("tr", {},
            h("td", { text: fmtDate(event.occurredAt) }),
            h("td", { text: event.actor }),
            h("td", {}, h("span", { class: "chip", text: event.action })),
            h("td", { text: `${event.targetType}:${event.targetId}` }),
            h("td", { text: event.outcome }))
        );
      }
      $("#audit-page").textContent =
        `Page ${(page.page || 0) + 1} of ${state.auditTotalPages} · ${page.totalElements || 0} events`;
      $("#audit-prev").disabled = (page.page || 0) <= 0;
      $("#audit-next").disabled = (page.page || 0) + 1 >= state.auditTotalPages;
    } catch (error) {
      report(error);
    }
  }

  async function verifyChain() {
    try {
      const result = await api("/api/audit/verify");
      const banner = $("#audit-verify-result");
      banner.className = "banner " + (result.valid ? "good" : "bad");
      banner.textContent = result.valid
        ? `Chain intact: ${result.eventsChecked} event(s) verified.`
        : `Chain broken at sequence ${result.brokenAtSequence} (${result.eventsChecked} checked).`;
    } catch (error) {
      report(error);
    }
  }

  // --------------------------------------------------------------- policy

  async function loadPolicy() {
    try {
      const policy = await api("/api/admin/policies");
      const body = $("#policy-body");
      body.replaceChildren();
      for (const rule of policy.policies || []) {
        body.append(
          h("tr", {},
            h("td", {}, h("span", { class: "chip", text: rule.subject })),
            h("td", { text: rule.path }),
            h("td", { text: rule.method }))
        );
      }
      $("#policy-model").textContent = policy.model || "";
    } catch (error) {
      report(error);
    }
  }

  // ------------------------------------------------------ lifecycle demo

  async function runDemo() {
    const delay = Math.max(0, Math.min(5000, Number($("#demo-delay").value || 1200)));
    const button = $("#demo-run");
    const status = $("#demo-status");
    const summary = $("#demo-summary");
    const timeline = $("#demo-timeline");

    button.disabled = true;
    status.textContent = "Running… you can open Users or Audit and refresh while it runs.";
    summary.replaceChildren();
    timeline.replaceChildren();
    try {
      const run = await api(`/api/admin/lifecycle/demo?stepDelayMs=${encodeURIComponent(delay)}`, { method: "POST" });
      for (const [label, value] of [
        ["hired", run.hired], ["moved", run.moved], ["terminated", run.terminated],
        ["skipped", run.skipped], ["ms", run.durationMs],
      ]) {
        summary.append(h("span", { class: "stat" }, label, h("strong", { text: String(value) })));
      }
      for (const step of run.timeline || []) {
        timeline.append(
          h("li", {},
            h("span", { class: "step-type", text: step.type }),
            h("span", { text: `${step.username} · ${step.employeeNumber} · ${step.department}` }),
            h("span", { class: "step-outcome " + step.outcome, text: step.outcome }))
        );
      }
      status.textContent = `Done in ${run.durationMs} ms`;
      await Promise.all([refreshUsers(), refreshGroups(), loadAudit()]);
    } catch (error) {
      status.textContent = "";
      report(error);
    } finally {
      button.disabled = false;
    }
  }

  // ---------------------------------------------------------------- modal

  function openModal(title, body, onSave) {
    $("#modal-title").textContent = title;
    $("#modal-body").replaceChildren(body);
    state.modalSave = onSave;
    $("#modal").classList.remove("hidden");
  }

  function closeModal() {
    $("#modal").classList.add("hidden");
    state.modalSave = null;
  }

  async function saveModal() {
    if (!state.modalSave) {
      return;
    }
    const button = $("#modal-save");
    button.disabled = true;
    try {
      await state.modalSave();
    } catch (error) {
      report(error);
    } finally {
      button.disabled = false;
    }
  }

  // ----------------------------------------------------------------- tabs

  function selectTab(name) {
    $$(".tab").forEach((tab) => tab.classList.toggle("active", tab.dataset.tab === name));
    $$(".panel").forEach((panel) => panel.classList.toggle("active", panel.id === `tab-${name}`));
  }

  // --------------------------------------------------------------- webhooks

  async function refreshWebhooks() {
    state.webhooks = (await api("/api/admin/webhooks")) || [];
    renderWebhooks();
  }

  function renderWebhooks() {
    const container = $("#webhooks-list");
    container.replaceChildren();
    if (state.webhooks.length === 0) {
      container.append(h("p", { class: "muted", text: "No webhook subscriptions yet." }));
      return;
    }
    for (const subscription of state.webhooks) {
      const deliveryList = state.deliveries[subscription.id];
      const card = h("div", { class: "card" },
        h("div", { class: "card-head" },
          h("h2", { text: subscription.url }),
          h("span", { class: "badge " + (subscription.active ? "ok" : "off"), text: subscription.active ? "active" : "inactive" })),
        subscription.description ? h("div", { class: "sub muted", text: subscription.description }) : null,
        h("div", { class: "sub muted", text: "events: " + subscription.events }),
        h("div", { class: "actions" },
          h("button", { class: "btn small ghost", onclick: () => loadDeliveries(subscription) }, "Deliveries"),
          h("button", { class: "btn small ghost", onclick: () => sendTest(subscription) }, "Send test"),
          h("button", { class: "btn small ghost", onclick: () => deleteWebhook(subscription) }, "Delete")),
        deliveryList === undefined ? null : renderDeliveries(subscription, deliveryList));
      container.append(card);
    }
  }

  function renderDeliveries(subscription, deliveries) {
    const body = h("tbody", {});
    if (deliveries.length === 0) {
      body.append(h("tr", {}, h("td", { colspan: "7", class: "muted", text: "No deliveries yet." })));
    }
    for (const delivery of deliveries) {
      const badgeClass = delivery.status === "DELIVERED" ? "ok" : delivery.status === "FAILED" ? "off" : "neutral";
      body.append(h("tr", {},
        h("td", {}, h("span", { class: "chip", text: delivery.eventType })),
        h("td", {}, h("span", { class: "badge " + badgeClass, text: delivery.status })),
        h("td", { text: String(delivery.attempts) }),
        h("td", { text: delivery.lastStatusCode ? String(delivery.lastStatusCode) : "—" }),
        h("td", { text: delivery.nextAttemptAt ? fmtDate(delivery.nextAttemptAt) : "—" }),
        h("td", { text: delivery.deliveredAt ? fmtDate(delivery.deliveredAt) : "—" }),
        h("td", { class: "actions-cell" },
          delivery.status === "PENDING" ? null
            : h("button", { class: "btn small ghost", onclick: () => retryDelivery(subscription, delivery) }, "Retry"))));
    }
    return h("div", { class: "table-wrap" },
      h("table", {},
        h("thead", {}, h("tr", {},
          h("th", { text: "Event" }), h("th", { text: "Status" }), h("th", { text: "Attempts" }),
          h("th", { text: "Last HTTP" }), h("th", { text: "Next attempt" }),
          h("th", { text: "Delivered" }), h("th", {}))),
        body));
  }

  async function loadDeliveries(subscription) {
    try {
      state.deliveries[subscription.id] = (await api(`/api/admin/webhooks/${subscription.id}/deliveries?limit=25`)) || [];
      renderWebhooks();
    } catch (error) {
      report(error);
    }
  }

  async function sendTest(subscription) {
    try {
      await api(`/api/admin/webhooks/${subscription.id}/test`, { method: "POST" });
      toast(`Test delivery queued for ${subscription.url}`);
      await loadDeliveries(subscription);
    } catch (error) {
      report(error);
    }
  }

  async function retryDelivery(subscription, delivery) {
    try {
      await api(`/api/admin/webhooks/${subscription.id}/deliveries/${delivery.id}/retry`, { method: "POST" });
      toast("Delivery re-queued");
      await loadDeliveries(subscription);
    } catch (error) {
      report(error);
    }
  }

  async function deleteWebhook(subscription) {
    try {
      await api(`/api/admin/webhooks/${subscription.id}`, { method: "DELETE" });
      delete state.deliveries[subscription.id];
      toast(`Deleted ${subscription.url}`);
      await refreshWebhooks();
    } catch (error) {
      report(error);
    }
  }

  // ---------------------------------------------------------------- wiring

  function wireEvents() {
    $$(".tab").forEach((tab) => tab.addEventListener("click", () => selectTab(tab.dataset.tab)));
    document.addEventListener("click", (event) => {
      const jump = event.target.closest("[data-goto]");
      if (jump) {
        selectTab(jump.dataset.goto);
      }
    });

    $("#user-filter").addEventListener("input", renderUsers);
    $("#user-refresh").addEventListener("click", () => refreshUsers().catch(report));
    $("#user-new-toggle").addEventListener("click", () => $("#user-new").classList.toggle("hidden"));
    $("#user-new-cancel").addEventListener("click", () => {
      $("#user-new").reset();
      $("#user-new").classList.add("hidden");
    });

    $("#user-new").addEventListener("submit", async (event) => {
      event.preventDefault();
      const form = event.currentTarget;
      const data = new FormData(form);
      const roles = $$("#user-new-roles input:checked").map((input) => input.value);
      const body = {
        username: String(data.get("username") || "").trim(),
        email: String(data.get("email") || "").trim(),
        displayName: String(data.get("displayName") || "").trim() || null,
        department: String(data.get("department") || "").trim() || null,
        password: String(data.get("password") || ""),
        roles: roles.length ? roles : null,
      };
      try {
        await api("/api/admin/users", { method: "POST", body });
        toast(`Created ${body.username}`);
        form.reset();
        form.classList.add("hidden");
        renderNewUserRoles();
        await refreshUsers();
      } catch (error) {
        report(error);
      }
    });

    $("#role-new").addEventListener("submit", async (event) => {
      event.preventDefault();
      const body = {
        name: $("#role-name").value.trim(),
        description: $("#role-desc").value.trim() || null,
      };
      try {
        await api("/api/admin/roles", { method: "POST", body });
        toast(`Role ${body.name.toUpperCase()} added`);
        $("#role-new").reset();
        await refreshRoles();
        renderUsers();
      } catch (error) {
        report(error);
      }
    });

    $("#group-new").addEventListener("submit", async (event) => {
      event.preventDefault();
      const body = {
        name: $("#group-name").value.trim(),
        description: $("#group-desc").value.trim() || null,
      };
      try {
        await api("/api/admin/groups", { method: "POST", body });
        toast(`Group ${body.name} added`);
        $("#group-new").reset();
        await refreshGroups();
      } catch (error) {
        report(error);
      }
    });

    $("#audit-refresh").addEventListener("click", () => {
      state.auditPage = 0;
      loadAudit();
    });
    $("#audit-action").addEventListener("keydown", (event) => {
      if (event.key === "Enter") {
        state.auditPage = 0;
        loadAudit();
      }
    });
    $("#audit-prev").addEventListener("click", () => {
      if (state.auditPage > 0) {
        state.auditPage--;
        loadAudit();
      }
    });
    $("#audit-next").addEventListener("click", () => {
      if (state.auditPage + 1 < state.auditTotalPages) {
        state.auditPage++;
        loadAudit();
      }
    });
    $("#audit-verify").addEventListener("click", verifyChain);

    $("#demo-run").addEventListener("click", runDemo);
    $("#webhook-refresh").addEventListener("click", () => refreshWebhooks().catch(report));
    $("#webhook-new").addEventListener("submit", async (event) => {
      event.preventDefault();
      const form = event.currentTarget;
      const data = new FormData(form);
      const events = $$("#webhook-new input[name=event]:checked").map((input) => input.value);
      const body = {
        url: String(data.get("url") || "").trim(),
        description: String(data.get("description") || "").trim() || null,
        events: events.length ? events.join(",") : "*",
      };
      try {
        const created = await api("/api/admin/webhooks", { method: "POST", body });
        form.reset();
        const banner = $("#webhook-secret");
        banner.className = "banner good";
        banner.textContent = `Signing secret for ${created.subscription.url} — copy it now, it is not shown again: ${created.secret}`;
        state.deliveries[created.subscription.id] = [];
        toast("Webhook subscription added");
        await refreshWebhooks();
      } catch (error) {
        report(error);
      }
    });

    $("#modal-save").addEventListener("click", saveModal);
    $("#modal-cancel").addEventListener("click", closeModal);
    document.addEventListener("keydown", (event) => {
      if (event.key === "Escape") {
        closeModal();
      }
    });
  }

  async function init() {
    wireEvents();
    try {
      state.me = await api("/api/me");
    } catch {
      window.location.href = "/login";
      return;
    }
    $("#me").textContent = state.me.username;

    try {
      await refreshRoles();
    } catch (error) {
      showDenied(error);
    }
    const results = await Promise.allSettled([refreshUsers(), refreshGroups(), loadAudit(), loadPolicy(), refreshWebhooks()]);
    for (const result of results) {
      if (result.status === "rejected") {
        report(result.reason);
      }
    }
  }

  init();
})();
