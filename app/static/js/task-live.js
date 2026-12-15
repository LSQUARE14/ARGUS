/* Task-only committed reporting events. Raw state never substitutes for server pagination. */
(function () {
  "use strict";
  const statuses = new Set(["Pending", "Running", "Pausing", "Paused", "Stopped", "Completed", "Failed"]);
  const tools = new Set(["subfinder", "nmap", "dirsearch", "nuclei"]);
  const severities = new Set(["critical", "high", "medium", "low", "info"]);
  const charts = ["port_distribution", "severity_breakdown", "discoveries_by_tool", "discovery_timeline"];
  const taskActions = new Set(["pause", "stop", "resume", "restart"]);
  const actionLabels = { pause: "Pause", stop: "Stop", resume: "Resume", restart: "Restart" };
  let actionPending = false;
  let activeTaskState = null;
  let actionStateDirty = false;
  const uuid = value => typeof value === "string" && /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i.test(value);
  const natural = value => Number.isSafeInteger(value) && value >= 0;
  function allowedActionsFrom(value) {
    requireValue(Array.isArray(value) && value.every(action => typeof action === "string" && taskActions.has(action)));
    requireValue(new Set(value).size === value.length);
    return [...value];
  }
  // File versions may be nanosecond timestamps. The server URL carries the exact version.
  const validFileVersion = value => Number.isInteger(value) && value >= 0;
  const timestamp = value => typeof value === "string" && Number.isFinite(Date.parse(value));
  function requireValue(valid) { if (!valid) throw new Error("Invalid reporting update"); }
  function localURL(value) {
    const url = new URL(value, location.href);
    requireValue(url.origin === location.origin && /^https?:$/.test(url.protocol));
    return url;
  }
  function validFinding(finding, task, project) {
    requireValue(finding && uuid(finding.id) && finding.task_id === task && finding.project_id === project &&
      typeof finding.title === "string" && typeof finding.target === "string" &&
      severities.has(finding.severity) && tools.has(finding.tool_name) &&
      typeof finding.dedup_key === "string" && /^[0-9a-f]{64}$/i.test(finding.dedup_key));
  }
  function validAnalytics(value, task) {
    requireValue(value && value.scope_type === "task" && value.scope_id === task &&
      natural(value.total_findings) && natural(value.unique_findings) &&
      value.counts_by_severity && Object.values(value.counts_by_severity).every(natural));
  }
  function validArtifacts(payload, task) {
    requireValue(validFileVersion(payload.cache_version) && (payload.artifact_input_revision === null || natural(payload.artifact_input_revision)) &&
      Array.isArray(payload.chart_artifacts) && payload.chart_urls && typeof payload.chart_urls === "object" && !Array.isArray(payload.chart_urls));
    for (const [name, value] of Object.entries(payload.chart_urls)) {
      requireValue(charts.includes(name) && typeof value === "string"); localURL(value);
    }
    for (const item of payload.chart_artifacts) {
      requireValue(charts.includes(item.chart) && ["dark", "light"].includes(item.theme) &&
        natural(item.input_revision) && natural(item.publication_cursor) && validFileVersion(item.file_version));
      const url = localURL(item.url);
      requireValue(url.pathname === "/api/tasks/" + task + "/charts/" + item.chart ||
        url.pathname === "/api/tasks/" + task + "/charts/" + item.chart + ".png");
      requireValue(url.searchParams.get("theme") === item.theme);
    }
  }
  class TaskState {
    constructor(task, project) {
      this.id = task; this.project = project; this.cursor = null; this.revision = null;
      this.findings = new Map(); this.steps = new Map(); this.task = null; this.analytics = null;
      this.canExport = false; this.artifactRevision = null; this.artifacts = [];
      this.allowedActions = null;
    }
    snapshot(value) {
      requireValue(value && value.event === "snapshot" && value.task_id === this.id &&
        natural(value.snapshot_cursor) && natural(value.current_data_revision) && typeof value.can_export === "boolean" && timestamp(value.timestamp));
      const allowedActions = allowedActionsFrom(value.allowed_actions);
      requireValue(value.task && value.task.id === this.id && value.task.project_id === this.project && statuses.has(value.task.status) &&
        typeof value.task.name === "string" && Array.isArray(value.task.targets) && value.task.targets.every(target => typeof target === "string"));
      requireValue(Array.isArray(value.findings) && Array.isArray(value.steps));
      for (const finding of value.findings) validFinding(finding, this.id, this.project);
      const steps = value.steps.map(step => {
        requireValue(uuid(step.id) && step.task_id === this.id &&
          statuses.has(step.status) && tools.has(step.tool_name) && natural(step.step_order));
        return step.allowed_actions === undefined ? step : { ...step, allowed_actions: allowedActionsFrom(step.allowed_actions) };
      });
      validAnalytics(value.analytics, this.id); validArtifacts(value, this.id);
      requireValue(value.analytics.total_findings === value.findings.length && value.analytics.unique_findings <= value.analytics.total_findings);
      requireValue(new Set(value.findings.map(finding => finding.id)).size === value.findings.length &&
        new Set(steps.map(step => step.id)).size === steps.length);
      // Validation completes before replacing state. A restart may legitimately lower every revision/cursor.
      this.cursor = value.snapshot_cursor; this.revision = value.current_data_revision;
      this.findings = new Map(value.findings.map(finding => [finding.id, finding]));
      this.steps = new Map(steps.map(step => [step.id, step])); this.task = { ...value.task };
      this.analytics = value.analytics; this.canExport = value.can_export;
      this.artifactRevision = value.artifact_input_revision; this.artifacts = value.chart_artifacts;
      this.allowedActions = allowedActions;
    }
    delta(type, value) {
      if (!value || value.task_id !== this.id || this.cursor === null) return false;
      requireValue(value.event === type && natural(value.cursor) && natural(value.current_data_revision) && timestamp(value.timestamp));
      if (value.cursor <= this.cursor) return false;
      let actions = null;
      if (type === "new-finding") validFinding(value.finding, this.id, this.project);
      else if (type === "task-status") {
        requireValue(statuses.has(value.status) && typeof value.can_export === "boolean");
        actions = allowedActionsFrom(value.allowed_actions);
      } else if (type === "step-status") {
        requireValue(this.steps.has(value.step_id) && this.steps.get(value.step_id).tool_name === value.tool_name && statuses.has(value.status));
        actions = allowedActionsFrom(value.allowed_actions);
      } else if (type === "charts-updated") {
        if (value.scope_type !== "task" || value.scope_id !== this.id) return false;
        validArtifacts(value, this.id);
      } else return false;
      this.cursor = value.cursor; this.revision = Math.max(this.revision, value.current_data_revision);
      if (type === "new-finding") {
        this.findings.set(value.finding.id, value.finding);
        const rows = [...this.findings.values()]; const counts = {};
        for (const finding of rows) counts[finding.severity] = (counts[finding.severity] || 0) + 1;
        this.analytics = { ...this.analytics, total_findings: rows.length,
          unique_findings: new Set(rows.map(finding => finding.project_id + ":" + finding.dedup_key)).size,
          counts_by_severity: counts };
      } else if (type === "task-status") {
        this.task = { ...this.task, status: value.status, updated_at: value.timestamp };
        this.canExport = value.can_export;
        this.allowedActions = actions;
      } else if (type === "step-status") {
        this.steps.set(value.step_id, { ...this.steps.get(value.step_id), status: value.status, allowed_actions: actions });
      } else {
        this.artifactRevision = value.artifact_input_revision; this.artifacts = value.chart_artifacts;
      }
      return true;
    }
    summary() {
      return { cursor: this.cursor, current_data_revision: this.revision, finding_ids: [...this.findings.keys()],
        findings_count: this.findings.size, can_export: this.canExport, artifact_input_revision: this.artifactRevision };
    }
  }
  function element(tag, className, text) {
    const node = document.createElement(tag); if (className) node.className = className;
    if (text !== undefined) node.textContent = String(text); return node;
  }
  function timeValue(node, value, empty) {
    if (!value || !Number.isFinite(Date.parse(value))) { node.textContent = empty; return; }
    const time = element("time", "", new Date(value).toISOString().slice(0, 16).replace("T", " ") + " UTC");
    time.dateTime = value; node.replaceChildren(time);
  }
  function renderExports(root, state) {
    const box = root.querySelector(".report-downloads");
    if (box.dataset.canExport !== String(state.canExport) || box.dataset.exportBlocked === "true") {
      box.dataset.canExport = String(state.canExport); delete box.dataset.exportBlocked;
      const group = box.querySelector(".button-group"); group.replaceChildren();
      for (const format of ["json", "csv"]) {
        const control = element(state.canExport ? "a" : "span", "button " + (state.canExport ? "button-secondary" : "button-disabled"), format.toUpperCase());
        if (state.canExport) { control.href = "/api/tasks/" + state.id + "/export?format=" + format; control.setAttribute("download", ""); }
        else control.setAttribute("aria-disabled", "true");
        group.append(control);
      }
    }
    let help = box.querySelector(".help-text");
    if (!state.canExport && !help) { help = element("p", "help-text", "Reports are available when this task is completed, failed or stopped."); box.append(help); }
    if (state.canExport && help) help.remove();
    box.removeAttribute("aria-busy");
  }
  function renderActionButtons(root, state) {
    if (!root || actionPending || root.getAttribute("aria-busy") === "true") return;
    const group = root.querySelector(".task-action-group");
    if (!group) return;
    const desired = Array.isArray(state.allowedActions)
      ? state.allowedActions.filter(action => taskActions.has(action))
      : [];
    const current = [...group.querySelectorAll("button[data-task-action]")].map(button => ({
      action: button.dataset.taskAction, taskId: button.dataset.taskId
    }));
    if (current.length === desired.length && desired.every((action, index) =>
      current[index].action === action && current[index].taskId === state.id)) return;
    group.replaceChildren();
    for (const action of desired) {
      const button = element("button", "button", actionLabels[action]);
      button.type = "button";
      button.dataset.taskAction = action;
      button.dataset.taskId = state.id;
      group.append(button);
    }
  }
  function renderState(state, reports, type, value) {
    activeTaskState = state;
    if (actionPending && (type === "snapshot" || type === "task-status")) actionStateDirty = true;
    const root = document.querySelector("#task-status"); if (!root) return;
    if (type === "new-finding") { reports.renderAnalytics(state.analytics); return; }
    if (type === "charts-updated") return;
    if (type === "step-status") {
      const badge = root.querySelector('[data-step-id="' + value.step_id + '"] .badge');
      if (badge) { badge.className = "badge status-" + value.status.toLowerCase(); badge.textContent = value.status; }
      return;
    }
    root.dataset.status = state.task.status; root.dataset.canExport = String(state.canExport);
    const badge = root.querySelector(".status-summary .badge");
    badge.className = "badge status-" + state.task.status.toLowerCase(); badge.textContent = state.task.status;
    timeValue(root.querySelector(".status-summary > span:not(.badge)"), state.task.updated_at, "Update time unavailable");
    renderExports(root, state);
    if (type === "task-status") { renderActionButtons(root, state); return; }
    timeValue(root.querySelector("[data-task-started]"), state.task.started_at, "Not started");
    timeValue(root.querySelector("[data-task-finished]"), state.task.completed_at, "Not finished");
    const error = root.querySelector("[data-task-error]");
    error.hidden = !state.task.error_message; error.querySelector("p").textContent = state.task.error_message || "";
    const steps = [...state.steps.values()].sort((a, b) => a.step_order - b.step_order);
    const list = root.querySelector(".step-list"); list.replaceChildren();
    steps.forEach((step, index) => {
      const row = element("li"); row.dataset.stepId = step.id;
      const name = element("div", "step-name");
      const number = element("span", "step-number", index + 1); number.setAttribute("aria-hidden", "true");
      name.append(number, element("strong", "", step.tool_name), element("span", "badge status-" + step.status.toLowerCase(), step.status));
      row.append(name); if (step.error_message) row.append(element("p", "help-text", step.error_message)); list.append(row);
    });
    root.querySelector("[data-steps-empty]").hidden = steps.length > 0;
    document.querySelector("#task-report h1").textContent = state.task.name;
    document.title = state.task.name + " · Task report · Argus";
    const targets = document.querySelector('[aria-label="Task targets"]'); targets.replaceChildren();
    for (const target of state.task.targets) targets.append(element("span", "target-chip mono", target));
    if (!state.task.targets.length) targets.append(element("span", "muted", "No targets saved"));
    reports.renderAnalytics(state.analytics);
    document.querySelector('[data-metric="tool-steps"]').textContent = String(steps.length);
    document.querySelector('[data-metric="targets"]').textContent = String(state.task.targets.length);
    renderActionButtons(root, state);
  }
  class TaskStream {
    constructor(root, reports, options = {}) {
      this.root = root; this.reports = reports;
      this.state = new TaskState(root.dataset.taskId, root.dataset.projectId);
      this.sourceFactory = options.sourceFactory || (url => new EventSource(url));
      this.pollDelay = options.pollDelay ?? 2000; this.reconnectDelay = options.reconnectDelay ?? 1000;
      this.snapshotDelay = options.snapshotDelay ?? 10000;
      this.source = null; this.connection = 0; this.awaiting = true; this.stopped = true;
      this.fallback = false; this.pollRun = 0; this.reconnectAttempts = 0;
      this.timers = { poll: null, reconnect: null, watchdog: null, reconcile: null, recovery: null };
      this.warming = null; this.recoveryAttempts = 0;
    }
    label(state, text) {
      const node = this.root.querySelector("[data-live-status]");
      node.hidden = false; node.dataset.liveState = state; node.textContent = text;
      this.root.dataset.liveState = state;
    }
    clear(name) { if (this.timers[name] !== null) clearTimeout(this.timers[name]); this.timers[name] = null; }
    later(name, action, delay) {
      this.clear(name); this.timers[name] = setTimeout(() => { this.timers[name] = null; action(); }, delay);
    }
    start() { if (!this.stopped) return; this.stopped = false; this.connect(); this.scheduleRecovery(500); }
    connect() {
      if (this.stopped) return;
      const connection = ++this.connection; this.awaiting = true;
      if (!this.fallback) this.label("connecting", "Connecting to saved task updates…");
      try {
        this.source = this.sourceFactory("/partials/tasks/" + this.state.id + "/stream");
        this.source.addEventListener("open", () => { if (connection === this.connection && !this.stopped) this.awaiting = true; });
        for (const name of ["snapshot", "task-status", "step-status", "new-finding", "charts-updated"]) {
          this.source.addEventListener(name, event => {
            if (this.stopped || connection !== this.connection) return;
            try { this.receive(name, JSON.parse(event.data)); }
            catch (_) { this.failed(connection); }
          });
        }
        this.source.addEventListener("error", () => this.failed(connection));
        this.later("watchdog", () => this.failed(connection), this.snapshotDelay);
      } catch (_) { this.failed(connection); }
    }
    receive(type, value) {
      if (this.stopped) return false;
      if (type === "snapshot") {
        if (!this.awaiting) return false;
        this.state.snapshot(value); this.awaiting = false;
        this.clear("recovery");
        this.reports.resetTaskView(this.state.revision);
        this.clear("watchdog"); this.clear("reconnect"); this.stopFallback(); this.reconnectAttempts = 0;
        this.label("live", "Live reporting connected");
      } else {
        if (this.awaiting || !this.state.delta(type, value)) return false;
        this.reports.invalidateData(this.state.revision);
      }
      renderState(this.state, this.reports, type, value);
      this.root.dataset.liveCursor = String(this.state.cursor);
      this.scheduleReconcile(type === "snapshot" ? 0 : 100);
      return true;
    }
    failed(connection) {
      if (this.stopped || connection !== this.connection) return;
      this.connection += 1; this.source?.close(); this.source = null; this.awaiting = true;
      this.clear("watchdog"); this.reports.coordinator.invalidate();
      this.label("fallback", "Connection interrupted. Refreshing saved results…");
      this.startFallback();
      const delay = Math.min(15000, this.reconnectDelay * 2 ** Math.min(this.reconnectAttempts++, 4));
      this.later("reconnect", () => this.connect(), delay);
    }
    startFallback() {
      if (this.fallback) return;
      this.fallback = true; const run = ++this.pollRun;
      const poll = async () => {
        if (this.stopped || !this.fallback || run !== this.pollRun) return;
        await Promise.allSettled([this.reports.refreshStatus(), this.reports.refreshFindings(), this.reports.refreshCharts(), this.reports.refreshAnalytics()]);
        if (!this.stopped && this.fallback && run === this.pollRun) this.later("poll", poll, this.pollDelay);
      };
      poll();
    }
    stopFallback() { this.fallback = false; this.pollRun += 1; this.clear("poll"); }
    scheduleReconcile(delay) {
      if (this.stopped || this.timers.reconcile !== null) return;
      this.later("reconcile", () => {
        this.reports.refreshFindings(); this.reports.refreshStatus();
        Promise.resolve(this.reports.refreshCharts()).finally(() => this.scheduleRecovery(0));
      }, delay);
    }
    pending() {
      const node = this.root.querySelector(".chart-section");
      return node && (node.dataset.chartTheme !== document.documentElement.dataset.theme || node.dataset.chartsPending === "true" || node.dataset.artifactInputRevision === "" ||
        Number(node.dataset.artifactInputRevision) < Number(node.dataset.currentDataRevision));
    }
    scheduleRecovery(delay) {
      if (this.stopped || !this.pending() || this.warming || this.timers.recovery !== null) return;
      this.later("recovery", () => this.recoverCharts(), delay);
    }
    themeChanged() {
      if (this.stopped) return;
      this.clear("recovery");
      this.warming = null;
      this.reports.coordinator.begin("chart-recovery"); // Abort and invalidate the obsolete theme.
      this.recoveryAttempts = 0;
      this.scheduleRecovery(0);
    }
    recoverCharts() {
      if (this.stopped || this.warming || !this.pending()) return;
      const activeTheme = document.documentElement.dataset.theme;
      const token = this.reports.coordinator.begin("chart-recovery");
      const controller = new AbortController(); token.cancel = () => controller.abort();
      const current = () => !this.stopped && this.reports.coordinator.current(token) && document.documentElement.dataset.theme === activeTheme;
      const work = {}; this.warming = work;
      void (async () => {
        try {
          // One quartet at a time; the PNG route regenerates missing/untrusted stored artifacts.
          for (const name of charts) {
            if (!current() || !this.pending()) return;
            const response = await fetch(localURL("/api/tasks/" + this.state.id + "/charts/" + name + "?theme=" + activeTheme), {
              method: "GET", credentials: "same-origin", redirect: "error", signal: controller.signal
            });
            if (!response.ok) throw new Error("Chart recovery unavailable");
            await response.arrayBuffer();
          }
          if (!current()) return;
          await this.reports.refreshCharts(); // Only authoritative revision metadata may declare freshness.
          if (current() && !this.pending()) this.recoveryAttempts = 0;
        } catch (error) {
          if (current() && error.name !== "AbortError") this.reports.chartRecoveryMessage("Charts are not ready. Retrying shortly; you can also use Retry charts.");
        }
        finally {
          if (this.warming === work) {
            this.warming = null;
            if (!this.stopped && this.pending()) {
              const delay = Math.min(30000, 2000 * 2 ** Math.min(this.recoveryAttempts++, 4));
              this.scheduleRecovery(delay);
            }
          }
        }
      })();
    }
    stop() {
      if (this.stopped) return;
      this.stopped = true; this.connection += 1; this.source?.close(); this.source = null;
      this.stopFallback(); for (const name of Object.keys(this.timers)) this.clear(name);
      this.warming = null;
      this.reports.coordinator.invalidate();
    }
    inspect() {
      return { ...this.state.summary(), awaiting_snapshot: this.awaiting, fallback: this.fallback,
        stopped: this.stopped, connection: this.connection,
        timers: Object.fromEntries(Object.entries(this.timers).map(([name, value]) => [name, value !== null])),
        recovering_charts: this.warming !== null, recovery_attempts: this.recoveryAttempts };
    }
  }
  const api = { TaskState: TaskState, TaskStream: TaskStream, controller: null };
  window.ArgusTaskLive = api;
  function start() {
    const root = document.querySelector("#task-report"); if (!root || !window.ArgusReports) return;
    api.controller = new TaskStream(root, window.ArgusReports); api.controller.start();
    document.addEventListener("argus:theme-change", () => api.controller.themeChanged());
    document.addEventListener("argus:charts-rendered", () => {
      if (api.controller.pending()) api.controller.scheduleRecovery(0);
      else { api.controller.clear("recovery"); api.controller.recoveryAttempts = 0; }
    });
    window.addEventListener("pagehide", () => api.controller.stop());
    window.addEventListener("pageshow", event => { if (event.persisted) api.controller.start(); });
  }
  function actionStatusNode() {
    const container = document.querySelector("[data-task-action-feedback]");
    if (container) return container.querySelector("[data-task-action-status]");
    return document.querySelector("#task-status [data-task-action-status]") ||
      document.querySelector("[data-task-action-status]");
  }
  function actionErrorNode() {
    const container = document.querySelector("[data-task-action-feedback]");
    if (container) return container.querySelector("[data-task-action-error]");
    return document.querySelector("#task-status [data-task-action-error]") ||
      document.querySelector("[data-task-action-error]");
  }
  function announceStatus(text) {
    const statusNode = actionStatusNode();
    const errorNode = actionErrorNode();
    if (errorNode) errorNode.textContent = "";
    if (statusNode) {
      statusNode.hidden = false;
      statusNode.textContent = text;
    }
  }
  function announceError(text) {
    const statusNode = actionStatusNode();
    const errorNode = actionErrorNode();
    if (statusNode) statusNode.textContent = "";
    if (errorNode) {
      errorNode.hidden = false;
      errorNode.textContent = text;
    }
  }
  let actionObserver = null;
  function disableActionControls(region) {
    if (!region) return;
    for (const item of region.querySelectorAll("[data-task-id]")) item.disabled = true;
    region.setAttribute("aria-busy", "true");
  }
  function enableActionControls(region) {
    if (!region) return;
    region.removeAttribute("aria-busy");
    for (const item of region.querySelectorAll("[data-task-id]")) item.disabled = false;
  }
  function beginActionLock(region) {
    actionPending = true;
    actionStateDirty = false;
    disableActionControls(region);
    if (actionObserver) actionObserver.disconnect();
    actionObserver = null;
    if (typeof MutationObserver === "function") {
      const host = document.querySelector("#task-report") || document.body;
      if (host) {
        actionObserver = new MutationObserver(() => {
          if (!actionPending) return;
          const current = document.querySelector("#task-status");
          if (!current) return;
          const buttons = [...current.querySelectorAll("[data-task-id]")];
          if (current.getAttribute("aria-busy") !== "true" || buttons.some(item => !item.disabled)) {
            disableActionControls(current);
          }
        });
        actionObserver.observe(host, { childList: true, subtree: true });
      }
    }
  }
  function endActionLock(region) {
    actionPending = false;
    if (actionObserver) { actionObserver.disconnect(); actionObserver = null; }
    const current = region || document.querySelector("#task-status");
    enableActionControls(current);
    // Only re-apply SSE state when an SSE snapshot/status update arrived while
    // locked; otherwise the awaited server partial is the newest authority.
    if (current && activeTaskState && actionStateDirty) renderActionButtons(current, activeTaskState);
    actionStateDirty = false;
  }
  async function refreshStatusAfterAction(reloadOnFailure) {
    const before = document.querySelector("#task-status");
    const feedbackNode = document.querySelector("#report-feedback");
    const feedbackBefore = feedbackNode ? feedbackNode.textContent : "";
    const reports = window.ArgusReports;
    if (!reports || typeof reports.refreshStatus !== "function") {
      if (reloadOnFailure) { window.location.reload(); return null; }
      return before;
    }
    let result;
    try {
      result = reports.refreshStatus();
      if (result && typeof result.then === "function") await result;
    } catch (_) {
      if (reloadOnFailure) { window.location.reload(); return null; }
      return document.querySelector("#task-status");
    }
    const after = document.querySelector("#task-status");
    if (!after) {
      if (reloadOnFailure) { window.location.reload(); return null; }
      return null;
    }
    const feedbackAfter = feedbackNode ? feedbackNode.textContent : "";
    const refreshFailed = after === before &&
      (!window.htmx || Boolean(feedbackNode && feedbackAfter !== feedbackBefore));
    if (refreshFailed && reloadOnFailure) {
      window.location.reload();
      return null;
    }
    return after;
  }
  function focusAfterAction(action) {
    const region = document.querySelector("#task-status");
    const equivalent = action && region
      ? region.querySelector('[data-task-action="' + action + '"]')
      : null;
    if (equivalent && !equivalent.disabled) {
      equivalent.focus();
      return;
    }
    const heading = document.querySelector("#task-status-heading");
    if (heading) {
      heading.focus();
      return;
    }
    if (region && typeof region.focus === "function") region.focus();
  }
  function actionErrorMessage(status, action, label) {
    if (status === 403) return "You are not allowed to " + label.toLowerCase() + " this task.";
    if (status === 404) return "This task could not be found.";
    if (status === 409) return "This task cannot be '" + label.toLowerCase() + "' in its current state. The task status was refreshed.";
    if (status === 400) return "This action is not valid for the current task state.";
    if (status >= 500) return "The server could not " + label.toLowerCase() + " the task. Try again.";
    return "Could not " + label.toLowerCase() + " the task (HTTP " + status + ").";
  }
  async function handleTaskAction(event) {
    const target = event.target;
    const button = target && typeof target.closest === "function" ? target.closest("[data-task-action]") : null;
    if (!button) return;
    if (button.disabled) return;
    const region = document.querySelector("#task-status");
    if (!region || actionPending || region.getAttribute("aria-busy") === "true") return;
    const action = button.dataset.taskAction;
    const taskId = button.dataset.taskId || region.dataset.taskId;
    if (!taskActions.has(action) || !uuid(taskId) || taskId !== region.dataset.taskId) return;
    const label = actionLabels[action];
    announceStatus("Applying " + action + "…");
    beginActionLock(region);
    try {
      const response = await fetch("/api/tasks/" + taskId + "/" + action, {
        method: "POST",
        mode: "same-origin",
        redirect: "error",
        credentials: "same-origin",
        headers: { Accept: "application/json" }
      });
      if (action === "restart") {
        if (response.status === 201) {
          let payload = null;
          try { payload = await response.json(); } catch (_) { payload = null; }
          if (!payload || !uuid(payload.id)) {
            announceError("The restarted task response was invalid. Refresh and try again.");
            endActionLock(document.querySelector("#task-status"));
            focusAfterAction(action);
            return;
          }
          announceStatus("Restart requested. Opening new task…");
          window.location.assign("/tasks/" + payload.id);
          return;
        }
        if (response.ok) {
          announceError("The restarted task response was invalid. Refresh and try again.");
          endActionLock(document.querySelector("#task-status"));
          focusAfterAction(action);
          return;
        }
      } else if (response.ok) {
        announceStatus(label + " requested. Refreshing task status…");
        const refreshed = await refreshStatusAfterAction(true);
        if (!refreshed) return;
        announceStatus(label + " requested. Task status updated.");
        endActionLock(refreshed);
        focusAfterAction(action);
        return;
      }
      if (response.status === 409) {
        announceError(actionErrorMessage(409, action, label));
        const refreshed = await refreshStatusAfterAction(false);
        if (refreshed) endActionLock(refreshed);
        else endActionLock(document.querySelector("#task-status"));
        focusAfterAction(action);
        return;
      }
      announceError(actionErrorMessage(response.status, action, label));
      endActionLock(document.querySelector("#task-status"));
      focusAfterAction(action);
    } catch (_) {
      announceError("Network error while applying " + action + ". Check your connection and try again.");
      endActionLock(document.querySelector("#task-status"));
      focusAfterAction(action);
    }
  }
  if (typeof document.addEventListener === "function") document.addEventListener("click", event => { void handleTaskAction(event); });
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", start); else start();
}());
