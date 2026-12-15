const assert = require("node:assert/strict");
const { readFileSync } = require("node:fs");
const { join } = require("node:path");
const { test } = require("node:test");
const { runInNewContext } = require("node:vm");

const origin = "https://fixture.example";
const browser = {
  URL,
  location: { origin, href: origin + "/" },
  window: {},
  document: { readyState: "loading", addEventListener() {} },
};
const source = join(__dirname, "../../app/static/js/task-live.js");
runInNewContext(readFileSync(source, "utf8"), browser, { filename: source });
const { TaskState } = browser.window.ArgusTaskLive;

const task = "aaaaaaaa-aaaa-4aaa-aaaa-aaaaaaaaaaaa";
const project = "bbbbbbbb-bbbb-4bbb-bbbb-bbbbbbbbbbbb";
const exactVersion = "1797279342080844890";
const version = JSON.parse(exactVersion);
const chart = "port_distribution";
const chartURL = `/api/tasks/${task}/charts/${chart}?theme=dark&v=${exactVersion}`;

function payload(event) {
  const value = {
    event,
    task_id: task,
    timestamp: "2026-12-15T00:00:00Z",
    current_data_revision: 3,
    artifact_input_revision: 3,
    cache_version: 1,
    chart_urls: { [chart]: chartURL },
    chart_artifacts: [{
      chart,
      theme: "dark",
      input_revision: 3,
      publication_cursor: 10,
      file_version: 1,
      url: chartURL,
    }],
  };
  if (event === "snapshot") {
    return {
      ...value,
      snapshot_cursor: 10,
      allowed_actions: ["restart"],
      can_export: false,
      task: { id: task, project_id: project, name: "Fixture", status: "Running", targets: [] },
      steps: [],
      findings: [],
      analytics: {
        scope_type: "task",
        scope_id: task,
        total_findings: 0,
        unique_findings: 0,
        counts_by_severity: {},
      },
    };
  }
  return { ...value, cursor: 11, scope_type: "task", scope_id: task };
}

function apply(state, value) {
  if (value.event === "snapshot") state.snapshot(value);
  else assert.equal(state.delta(value.event, value), true);
}

const stepId = "cccccccc-cccc-4ccc-cccc-cccccccccccc";

function statusPayload(overrides = {}) {
  return {
    event: "task-status",
    task_id: task,
    timestamp: "2026-12-15T00:00:00Z",
    cursor: 11,
    current_data_revision: 3,
    status: "Paused",
    can_export: false,
    allowed_actions: ["resume", "stop"],
    ...overrides,
  };
}

function stepPayload(overrides = {}) {
  return {
    event: "step-status",
    task_id: task,
    timestamp: "2026-12-15T00:00:00Z",
    cursor: 11,
    current_data_revision: 3,
    step_id: stepId,
    tool_name: "nmap",
    status: "Paused",
    allowed_actions: ["resume", "stop"],
    ...overrides,
  };
}

function snapshotWithStep(overrides = {}) {
  const value = payload("snapshot");
  value.steps = [{
    id: stepId,
    task_id: task,
    status: "Running",
    tool_name: "nmap",
    step_order: 0,
    allowed_actions: ["pause", "stop"],
  }];
  return { ...value, ...overrides };
}

for (const event of ["snapshot", "charts-updated"]) {
  for (const field of ["cache_version", "file_version"]) {
    test(`${event} accepts an unsafe integer in ${field} and preserves the exact artifact URL`, () => {
      const state = new TaskState(task, project);
      if (event === "charts-updated") state.snapshot(payload("snapshot"));
      const value = payload(event);
      const record = field === "cache_version" ? value : value.chart_artifacts[0];
      assert.equal(Number.isSafeInteger(version), false);
      assert.notEqual(String(version), exactVersion);
      record[field] = version;

      apply(state, value);

      assert.equal(state.cursor, event === "snapshot" ? 10 : 11);
      assert.equal(state.artifacts[0].url, chartURL);
      assert.equal(new URL(state.artifacts[0].url, origin).searchParams.get("v"), exactVersion);
    });

    test(`${event} rejects malformed ${field} values`, () => {
      const state = new TaskState(task, project);
      if (event === "charts-updated") state.snapshot(payload("snapshot"));
      for (const invalid of [-1, 1.25, exactVersion, null, undefined, NaN, Infinity]) {
        const value = payload(event);
        const record = field === "cache_version" ? value : value.chart_artifacts[0];
        record[field] = invalid;
        assert.throws(() => apply(state, value), /Invalid reporting update/, String(invalid));
      }
      assert.equal(state.cursor, event === "snapshot" ? null : 10);
    });
  }

  test(`${event} still rejects unsafe cursor and revision values`, () => {
    const state = new TaskState(task, project);
    if (event === "charts-updated") state.snapshot(payload("snapshot"));
    const cursor = event === "snapshot" ? "snapshot_cursor" : "cursor";
    for (const field of [cursor, "current_data_revision", "artifact_input_revision"]) {
      const value = payload(event);
      value[field] = version;
      assert.throws(() => apply(state, value), /Invalid reporting update/, field);
    }
    for (const field of ["input_revision", "publication_cursor"]) {
      const value = payload(event);
      value.chart_artifacts[0][field] = version;
      assert.throws(() => apply(state, value), /Invalid reporting update/, field);
    }
    assert.equal(state.cursor, event === "snapshot" ? null : 10);
  });
}

test("snapshot accepts valid task and step allowed_actions", () => {
  const state = new TaskState(task, project);
  const value = snapshotWithStep();
  state.snapshot(value);
  assert.deepEqual(Array.from(state.allowedActions), ["restart"]);
  assert.deepEqual(Array.from(state.steps.get(stepId).allowed_actions), ["pause", "stop"]);
  const all = snapshotWithStep({ allowed_actions: ["pause", "stop", "resume", "restart"] });
  all.steps[0].allowed_actions = ["restart"];
  state.snapshot(all);
  assert.deepEqual(Array.from(state.allowedActions), ["pause", "stop", "resume", "restart"]);
  assert.deepEqual(Array.from(state.steps.get(stepId).allowed_actions), ["restart"]);
});

test("snapshot rejects missing, malformed or unknown allowed_actions without changing state", () => {
  const state = new TaskState(task, project);
  state.snapshot(snapshotWithStep({ allowed_actions: ["restart"] }));
  const invalidValues = [null, "restart", 42, {}, ["bogus"], ["pause", "bogus"], ["pause", "pause"], [1]];
  for (const invalid of invalidValues) {
    const value = snapshotWithStep({ allowed_actions: invalid });
    assert.throws(() => state.snapshot(value), /Invalid reporting update/, JSON.stringify(invalid));
    assert.equal(state.cursor, 10);
    assert.deepEqual(Array.from(state.allowedActions), ["restart"]);
  }
  const missing = snapshotWithStep();
  delete missing.allowed_actions;
  assert.throws(() => state.snapshot(missing), /Invalid reporting update/);
  assert.equal(state.cursor, 10);
  assert.deepEqual(Array.from(state.allowedActions), ["restart"]);

  const fresh = new TaskState(task, project);
  const badStep = snapshotWithStep();
  badStep.steps[0].allowed_actions = ["bogus"];
  assert.throws(() => fresh.snapshot(badStep), /Invalid reporting update/);
  assert.equal(fresh.cursor, null);
  assert.equal(fresh.allowedActions, null);
});

test("task-status delta rejects missing, malformed or unknown allowed_actions and preserves state", () => {
  const state = new TaskState(task, project);
  state.snapshot(payload("snapshot"));
  const invalidValues = [null, "pause", 42, {}, ["bogus"], ["pause", "bogus"], ["pause", "pause"], [1]];
  for (const invalid of invalidValues) {
    const value = statusPayload({ allowed_actions: invalid });
    assert.throws(() => state.delta("task-status", value), /Invalid reporting update/, JSON.stringify(invalid));
    assert.equal(state.cursor, 10);
    assert.equal(state.task.status, "Running");
    assert.equal(state.canExport, false);
    assert.deepEqual(Array.from(state.allowedActions), ["restart"]);
  }
  const missing = statusPayload();
  delete missing.allowed_actions;
  assert.throws(() => state.delta("task-status", missing), /Invalid reporting update/);
  assert.equal(state.cursor, 10);
  assert.deepEqual(Array.from(state.allowedActions), ["restart"]);
});

test("task-status delta accepts valid allowed_actions", () => {
  const state = new TaskState(task, project);
  state.snapshot(payload("snapshot"));
  assert.equal(state.delta("task-status", statusPayload({ status: "Paused", can_export: true, allowed_actions: ["resume", "stop"] })), true);
  assert.equal(state.cursor, 11);
  assert.equal(state.task.status, "Paused");
  assert.equal(state.canExport, true);
  assert.deepEqual(Array.from(state.allowedActions), ["resume", "stop"]);
  assert.equal(state.delta("task-status", statusPayload({ cursor: 12, status: "Completed", allowed_actions: [] })), true);
  assert.deepEqual(Array.from(state.allowedActions), []);
});

test("step-status delta retains validated step allowed_actions", () => {
  const state = new TaskState(task, project);
  state.snapshot(snapshotWithStep());
  assert.equal(state.delta("step-status", stepPayload({ status: "Completed", allowed_actions: ["restart"] })), true);
  assert.equal(state.cursor, 11);
  assert.equal(state.steps.get(stepId).status, "Completed");
  assert.deepEqual(Array.from(state.steps.get(stepId).allowed_actions), ["restart"]);
  assert.equal(state.delta("step-status", stepPayload({ cursor: 12, status: "Paused", allowed_actions: ["resume", "stop"] })), true);
  assert.deepEqual(Array.from(state.steps.get(stepId).allowed_actions), ["resume", "stop"]);
  for (const invalid of [null, "pause", ["bogus"], ["pause", "pause"], [1]]) {
    const value = stepPayload({ cursor: 13, status: "Running", allowed_actions: invalid });
    assert.throws(() => state.delta("step-status", value), /Invalid reporting update/, JSON.stringify(invalid));
    assert.equal(state.cursor, 12);
    assert.equal(state.steps.get(stepId).status, "Paused");
    assert.deepEqual(Array.from(state.steps.get(stepId).allowed_actions), ["resume", "stop"]);
  }
  const missing = stepPayload({ cursor: 13 });
  delete missing.allowed_actions;
  assert.throws(() => state.delta("step-status", missing), /Invalid reporting update/);
  assert.equal(state.cursor, 12);
  assert.deepEqual(Array.from(state.steps.get(stepId).allowed_actions), ["resume", "stop"]);
});

class FakeElement {
  constructor(tag) {
    this.tagName = String(tag).toUpperCase();
    this.children = [];
    this.parent = null;
    this.dataset = {};
    this.attributes = {};
    this.className = "";
    this.id = "";
    this.textContent = "";
    this.hidden = false;
    this.disabled = false;
    this.type = "";
  }
  setAttribute(name, value) {
    const text = String(value);
    this.attributes[name] = text;
    if (name === "id") this.id = text;
    if (name === "class") this.className = text;
    if (name.startsWith("data-")) {
      const key = name.slice(5).replace(/-([a-z])/g, (_, c) => c.toUpperCase());
      this.dataset[key] = text;
    }
  }
  getAttribute(name) {
    if (name === "id") return this.id || null;
    if (name === "class") return this.className || null;
    if (name.startsWith("data-")) {
      const key = name.slice(5).replace(/-([a-z])/g, (_, c) => c.toUpperCase());
      if (this.dataset[key] !== undefined) return this.dataset[key];
    }
    return Object.prototype.hasOwnProperty.call(this.attributes, name) ? this.attributes[name] : null;
  }
  removeAttribute(name) {
    delete this.attributes[name];
  }
  append(...nodes) {
    for (const node of nodes) {
      if (node.parent) node.remove();
      node.parent = this;
      this.children.push(node);
    }
  }
  replaceChildren(...nodes) {
    for (const child of this.children) child.parent = null;
    this.children = [];
    this.append(...nodes);
  }
  remove() {
    if (!this.parent) return;
    this.parent.children = this.parent.children.filter(child => child !== this);
    this.parent = null;
  }
  focus() {
    this.focused = true;
  }
  closest(selector) {
    let node = this;
    while (node) {
      if (matchesSelector(node, selector)) return node;
      node = node.parent;
    }
    return null;
  }
  querySelectorAll(selector) {
    const found = [];
    const walk = node => {
      for (const child of node.children) {
        if (matchesSelector(child, selector)) found.push(child);
        walk(child);
      }
    };
    walk(this);
    return found;
  }
  querySelector(selector) {
    return this.querySelectorAll(selector)[0] || null;
  }
}

function matchesSimple(node, selector) {
  let text = selector.trim();
  const negated = [];
  text = text.replace(/:not\(([^)]+)\)/g, (_, inner) => { negated.push(inner); return ""; });
  const tag = text.match(/^[a-zA-Z][\w-]*/);
  if (tag) {
    if (node.tagName !== tag[0].toUpperCase()) return false;
    text = text.slice(tag[0].length);
  }
  let consumed = "";
  const token = /#([\w-]+)|\.([\w-]+)|\[([\w-]+)(?:="([^"]*)")?\]/g;
  let match;
  while ((match = token.exec(text))) {
    consumed += match[0];
    if (match[1]) {
      if (node.id !== match[1]) return false;
    } else if (match[2]) {
      if (!node.className.split(/\s+/).filter(Boolean).includes(match[2])) return false;
    } else if (match[3]) {
      const value = node.getAttribute(match[3]);
      if (match[4] !== undefined ? value !== match[4] : value === null) return false;
    }
  }
  if (text.replace(/\s/g, "") !== consumed) return false;
  return !negated.some(inner => matchesSimple(node, inner));
}

function matchesSelector(node, selector) {
  const parts = selector.trim().replace(/\s*>\s*/g, " > ").split(/\s+/);
  function match(current, index) {
    if (!current || !matchesSimple(current, parts[index])) return false;
    if (index === 0) return true;
    if (parts[index - 1] === ">") return match(current.parent, index - 2);
    let ancestor = current.parent;
    while (ancestor) {
      if (match(ancestor, index - 1)) return true;
      ancestor = ancestor.parent;
    }
    return false;
  }
  return match(node, parts.length - 1);
}

function actionTestHarness(fetchImpl) {
  const documentRoot = new FakeElement("document");
  let clickListener = null;
  const document = {
    readyState: "loading",
    createElement(tag) { return new FakeElement(tag); },
    querySelector(selector) { return documentRoot.querySelector(selector); },
    addEventListener(type, listener) { if (type === "click") clickListener = listener; },
  };
  const windowObject = {};
  const context = {
    URL,
    location: { origin, href: origin + "/" },
    window: windowObject,
    document,
    fetch: fetchImpl,
    setTimeout() { return 1; },
    clearTimeout() {},
  };
  runInNewContext(readFileSync(source, "utf8"), context, { filename: source });
  return { document, documentRoot, window: windowObject, click() { return clickListener; } };
}

test("action controls re-render from latest state after the pending lock clears", async () => {
  let resolveFetch = null;
  const pendingFetch = new Promise(resolve => { resolveFetch = resolve; });
  const harness = actionTestHarness(() => pendingFetch);
  const { TaskStream } = harness.window.ArgusTaskLive;
  const root = new FakeElement("section");
  root.id = "task-status";
  root.dataset.taskId = task;
  root.dataset.projectId = project;
  const summary = new FakeElement("span");
  summary.className = "status-summary";
  const badge = new FakeElement("span");
  badge.className = "badge";
  summary.append(badge, new FakeElement("span"));
  const downloads = new FakeElement("div");
  downloads.className = "report-downloads";
  downloads.dataset.canExport = "false";
  const downloadGroup = new FakeElement("div");
  downloadGroup.className = "button-group";
  downloads.append(downloadGroup);
  const actionGroup = new FakeElement("div");
  actionGroup.className = "task-action-group";
  root.append(summary, downloads, actionGroup);
  harness.documentRoot.append(root);
  const reports = {
    invalidateData() {},
    refreshStatus: () => Promise.resolve(),
    refreshFindings() {},
    refreshCharts: () => Promise.resolve(),
    refreshAnalytics() {},
    renderAnalytics() {},
    coordinator: { invalidate() {} },
  };
  const stream = new TaskStream(root, reports);
  const initial = payload("snapshot");
  initial.allowed_actions = ["pause", "stop"];
  stream.state.snapshot(initial);
  stream.awaiting = false;
  stream.stopped = false;
  assert.equal(stream.receive("task-status", statusPayload({ status: "Running", allowed_actions: ["pause", "stop"] })), true);
  const actions = () => actionGroup.querySelectorAll("button[data-task-action]").map(button => button.dataset.taskAction);
  const buttons = () => actionGroup.querySelectorAll("button[data-task-action]");
  assert.deepEqual(actions(), ["pause", "stop"]);

  const pauseButton = actionGroup.querySelector('[data-task-action="pause"]');
  harness.click()({ target: pauseButton });
  await Promise.resolve();
  await Promise.resolve();
  assert.equal(root.getAttribute("aria-busy"), "true");
  assert.equal(buttons().every(button => button.disabled), true);

  assert.equal(stream.receive("task-status", statusPayload({ cursor: 12, status: "Completed", allowed_actions: ["restart"] })), true);
  assert.deepEqual(Array.from(stream.state.allowedActions), ["restart"]);
  assert.deepEqual(actions(), ["pause", "stop"]);
  assert.equal(buttons().every(button => button.disabled), true);

  resolveFetch({ ok: false, status: 403 });
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(root.getAttribute("aria-busy"), null);
  assert.deepEqual(actions(), ["restart"]);
  assert.equal(buttons()[0].disabled, false);
  assert.equal(buttons()[0].textContent, "Restart");

  assert.equal(stream.receive("task-status", statusPayload({ cursor: 13, status: "Running", allowed_actions: [] })), true);
  assert.deepEqual(actions(), []);
});
