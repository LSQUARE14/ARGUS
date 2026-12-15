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
