/* Server-owned reporting projections. Every asynchronous side effect owns a generation. */
(function () {
  "use strict";
  class Coordinator {
    constructor() { this.epoch = 0; this.sequence = 0; this.active = new Map(); }
    begin(channel) {
      const previous = this.active.get(channel);
      if (previous && previous.cancel) previous.cancel();
      const token = { epoch: this.epoch, generation: ++this.sequence, channel: channel, cancel: null };
      this.active.set(channel, token);
      return token;
    }
    current(token) { return token.epoch === this.epoch && this.active.get(token.channel) === token; }
    invalidate() {
      this.epoch += 1;
      for (const token of this.active.values()) if (token.cancel) token.cancel();
      this.active.clear();
    }
  }
  function localURL(value) {
    const url = new URL(value, location.href);
    if (url.origin !== location.origin || !/^https?:$/.test(url.protocol)) throw new Error("Invalid report URL");
    return url;
  }
  function documentFrom(html) { return new DOMParser().parseFromString(html, "text/html"); }
  function unique(doc, selector) {
    const nodes = doc.querySelectorAll(selector);
    if (nodes.length !== 1) throw new Error("Incomplete reporting response");
    return nodes[0];
  }
  const coordinator = new Coordinator();
  const xhrTokens = new WeakMap();
  let desiredURL = localURL(location.href);
  let revisionFloor = null;
  let timer = null;
  const theme = () => document.documentElement.dataset.theme;
  const taskId = () => document.querySelector("#task-report")?.dataset.taskId;
  const findingsSelector = () => taskId() ? "#task-findings [data-findings-projection]" : "#findings [data-findings-projection]";
  function findingsMessage(text) {
    const node = document.querySelector("[data-findings-message]");
    if (node) { node.textContent = text; node.hidden = !text; }
  }
  function feedback(text) {
    const node = document.querySelector("#report-feedback");
    if (node) { node.textContent = text; node.hidden = !text; }
  }
  function chartMessage(text) {
    const node = document.querySelector("[data-chart-message]");
    if (node) { node.textContent = text; node.hidden = !text; }
  }
  async function fetchCurrent(token, url, binary) {
    const controller = new AbortController();
    token.cancel = () => controller.abort();
    const response = await fetch(localURL(url), {
      method: "GET", credentials: "same-origin", redirect: "error", signal: controller.signal,
      headers: { Accept: binary ? "application/json, text/csv" : "text/html" }
    });
    if (!coordinator.current(token)) return null;
    if (response.url) localURL(response.url);
    return response;
  }
  function htmlRequest(channel, url, selector, validate, done, failed, clamped) {
    const token = coordinator.begin(channel);
    const target = document.querySelector(selector);
    if (!target || !window.htmx) return token;
    const source = document.createElement("span");
    source.hidden = true;
    document.body.append(source);
    token.validate = validate; token.done = done; token.failed = failed; token.selector = selector;
    token.clamped = clamped;
    source.addEventListener("htmx:beforeRequest", event => xhrTokens.set(event.detail.xhr, token));
    token.promise = window.htmx.ajax("GET", localURL(url).href, {
      source: source, target: target, select: selector, swap: "outerHTML"
    }).catch(() => {
      if (coordinator.current(token)) failed("The report could not be refreshed. Try again.");
    }).finally(() => source.remove());
    return token;
  }
  document.addEventListener("htmx:beforeSwap", event => {
    const token = xhrTokens.get(event.detail.xhr);
    if (!token) return;
    if (!coordinator.current(token)) { event.preventDefault(); return; }
    try {
      if (event.detail.xhr.status !== 200) throw new Error("The report could not be refreshed. Try again.");
      if (event.detail.xhr.responseURL) localURL(event.detail.xhr.responseURL);
      const doc = documentFrom(event.detail.serverResponse);
      const result = token.validate(unique(doc, token.selector), doc);
      if (typeof result === "number") {
        if (!token.clamped) throw new Error("Invalid findings page");
        event.preventDefault();
        token.clamped(result);
        return;
      }
      event.detail.serverResponse = doc.documentElement.outerHTML;
      event.detail.ignoreTitle = true;
    } catch (error) {
      event.preventDefault();
      token.failed(error.message);
    }
  });
  document.addEventListener("htmx:afterSwap", event => {
    const token = xhrTokens.get(event.detail.xhr);
    if (token && coordinator.current(token)) token.done();
  });
  function findingsClampPage(node) {
    const page = Number(node.dataset.page);
    if (!Number.isSafeInteger(page) || page < 1) throw new Error("Invalid findings page");
    if (!node.hasAttribute("data-pages")) return null;
    const rawPages = node.dataset.pages;
    const pages = Number(rawPages);
    if (rawPages === "" || !Number.isSafeInteger(pages) || pages < 0) throw new Error("Invalid findings pages");
    const finalPage = Math.max(1, pages);
    return page > finalPage ? finalPage : null;
  }
  function acceptFindings(node, doc) {
    if (taskId() && unique(doc, "#task-findings").dataset.taskId !== taskId()) throw new Error("Incorrect report scope");
    return findingsClampPage(node);
  }
  function requestClampedFindings(clampedPage) {
    const target = String(clampedPage);
    if (desiredURL.searchParams.get("page") === target) {
      throw new Error("The findings page could not be refreshed. Try again.");
    }
    desiredURL.searchParams.set("page", target);
    return refreshFindings();
  }
  function initialFindingsOutOfRange() {
    const node = document.querySelector(findingsSelector());
    if (!node) return false;
    try { return findingsClampPage(node) !== null; } catch (_) { return false; }
  }
  function finishFindings() {
    const node = document.querySelector(findingsSelector());
    node.removeAttribute("aria-busy");
    findingsMessage("");
    // A refreshed projection may clamp a now-out-of-range page.
    desiredURL.searchParams.set("page", node.dataset.page);
    history.replaceState(null, "", desiredURL);
  }
  function findingsFailed(text) {
    document.querySelector(findingsSelector())?.removeAttribute("aria-busy");
    findingsMessage(text);
  }
  async function refreshFindings() {
    const selector = findingsSelector();
    const target = document.querySelector(selector);
    if (!target) return;
    findingsMessage("Loading findings…"); target.setAttribute("aria-busy", "true");
    if (taskId()) {
      const url = localURL(desiredURL);
      url.pathname = "/partials/tasks/" + taskId() + "/findings";
      return htmlRequest("findings", url, selector, acceptFindings, finishFindings, findingsFailed, requestClampedFindings).promise;
    }
    const token = coordinator.begin("findings");
    try {
      const response = await fetchCurrent(token, desiredURL, false);
      if (!response) return;
      if (!response.ok) throw new Error("The report could not be refreshed. Try again.");
      const doc = documentFrom(await response.text());
      if (!coordinator.current(token)) return;
      const node = unique(doc, selector); const clampPage = acceptFindings(node, doc);
      if (clampPage !== null) return await requestClampedFindings(clampPage);
      document.querySelector(selector).replaceWith(node);
      finishFindings();
    } catch (error) {
      if (coordinator.current(token) && error.name !== "AbortError") findingsFailed(error.message);
    }
  }
  function watchImages(section) {
    section.querySelector("[data-retry-charts]").hidden = false;
    for (const image of section.querySelectorAll("img")) {
      const card = image.closest("figure"); const message = card.querySelector("[data-image-message]");
      function update(state) {
        if (!image.isConnected || !section.isConnected) return;
        card.dataset.imageState = state;
        message.textContent = state === "error" ? "Chart unavailable. Retry charts to recover." : "Loading chart…";
        message.hidden = state === "ready";
      }
      try { localURL(image.getAttribute("src")); }
      catch (_) { image.removeAttribute("src"); update("error"); continue; }
      image.addEventListener("load", () => update("ready"), { once: true });
      image.addEventListener("error", () => update("error"), { once: true });
      update(image.complete ? (image.naturalWidth ? "ready" : "error") : "loading");
    }
    document.dispatchEvent(new CustomEvent("argus:charts-rendered"));
  }
  function readRevision(section) {
    const raw = section.dataset.currentDataRevision;
    const revision = Number(raw);
    if (!raw || !Number.isSafeInteger(revision) || revision < 0) throw new Error("Missing chart data revision");
    return revision;
  }
  function pendingCharts(section) {
    const grid = section.querySelector(".chart-grid");
    if (grid) grid.remove();
    section.dataset.chartsPending = "true";
    chartMessage("Charts are updating. Current findings remain available.");
  }
  function prepareCharts(node, scope, activeTheme) {
    if (node.dataset.chartScope !== scope || node.dataset.chartTheme !== activeTheme) throw new Error("Incorrect chart scope or theme");
    const current = readRevision(node);
    if (revisionFloor !== null && current < revisionFloor) throw new Error("Waiting for current chart data. Retry charts.");
    const artifactText = node.dataset.artifactInputRevision;
    const artifact = artifactText === "" ? null : Number(artifactText);
    if (artifact !== null && (!Number.isSafeInteger(artifact) || artifact < 0)) throw new Error("Missing chart artifact revision");
    if (artifact === null || artifact < current) {
      node.querySelector(".chart-grid")?.remove(); node.dataset.chartsPending = "true";
    }
    for (const image of node.querySelectorAll("img")) {
      const url = localURL(image.getAttribute("src"));
      if (url.searchParams.get("theme") !== activeTheme) throw new Error("Incorrect chart image theme");
    }
    return current;
  }
  async function refreshCharts() {
    const section = document.querySelector(".chart-section");
    if (!section) return;
    const activeTheme = theme(); const scope = section.dataset.chartScope;
    section.setAttribute("aria-busy", "true"); chartMessage("Loading charts…");
    const url = localURL(desiredURL); url.searchParams.set("theme", activeTheme);
    if (taskId()) {
      url.pathname = "/partials/tasks/" + taskId() + "/charts";
      return htmlRequest("charts", url, "#task-charts .chart-section", node => {
        if (theme() !== activeTheme) throw new Error("Theme changed");
        prepareCharts(node, scope, activeTheme);
      }, () => {
        const node = document.querySelector(".chart-section");
        revisionFloor = readRevision(node); watchImages(node);
      }, text => { document.querySelector(".chart-section")?.removeAttribute("aria-busy"); chartMessage(text); }).promise;
    }
    const token = coordinator.begin("charts");
    try {
      const response = await fetchCurrent(token, url, false);
      if (!response) return;
      if (!response.ok) throw new Error("Charts could not be refreshed. Retry charts.");
      const doc = documentFrom(await response.text());
      if (!coordinator.current(token) || theme() !== activeTheme) return;
      const node = unique(doc, ".chart-section");
      const current = prepareCharts(node, scope, activeTheme);
      revisionFloor = current;
      document.querySelector(".chart-section").replaceWith(node);
      watchImages(node);
    } catch (error) {
      if (coordinator.current(token) && error.name !== "AbortError") {
        document.querySelector(".chart-section")?.removeAttribute("aria-busy");
        chartMessage(error.message);
      }
    }
  }
  function exportContainer(scope, id) {
    return [...document.querySelectorAll(".report-downloads")].find(node => node.dataset.exportScope === scope && node.dataset.exportId === id);
  }
  function refreshStatus() {
    const id = taskId();
    if (!id) return Promise.resolve();
    return htmlRequest("status", "/partials/tasks/" + id + "/status", "#task-status", node => {
      if (node.dataset.taskId !== id || !["true", "false"].includes(node.dataset.canExport)) throw new Error("Incomplete task status");
    }, () => {}, text => feedback(text)).promise;
  }
  function renderAnalytics(analytics) {
    for (const [key, value] of [["total-findings", analytics.total_findings], ["unique-findings", analytics.unique_findings]]) {
      const node = document.querySelector('[data-metric="' + key + '"]');
      if (node) node.textContent = String(value);
    }
    for (const node of document.querySelectorAll("[data-severity]")) node.textContent = String(analytics.counts_by_severity[node.dataset.severity] || 0);
    const total = document.querySelector(".severity-summary .card-heading > span");
    if (total) total.textContent = analytics.total_findings + " findings";
  }
  async function refreshAnalytics() {
    const id = taskId();
    if (!id) return;
    const token = coordinator.begin("analytics");
    try {
      const response = await fetchCurrent(token, "/api/tasks/" + id + "/analytics", false);
      if (!response) return;
      if (!response.ok) throw new Error("Stored analytics could not be refreshed.");
      const value = await response.json();
      if (!coordinator.current(token)) return;
      if (value.scope_type !== "task" || value.scope_id !== id ||
          ![value.total_findings, value.unique_findings, ...Object.values(value.counts_by_severity || {})].every(number => Number.isSafeInteger(number) && number >= 0)) throw new Error("Incomplete stored analytics");
      renderAnalytics(value);
    } catch (error) { if (coordinator.current(token) && error.name !== "AbortError") feedback(error.message); }
  }
  function markRevision(revision, reset) {
    if (!Number.isSafeInteger(revision) || revision < 0) throw new Error("Invalid chart data revision");
    revisionFloor = reset ? revision : Math.max(revisionFloor ?? 0, revision);
    const section = document.querySelector(".chart-section");
    if (section) {
      section.dataset.currentDataRevision = String(revisionFloor);
      if (reset) section.dataset.artifactInputRevision = "";
      if (Number(section.dataset.artifactInputRevision) < revisionFloor || section.dataset.artifactInputRevision === "") pendingCharts(section);
    }
  }
  function refreshEligibility(scope, id) {
    const failed = text => feedback(text + " Reload the page to refresh report availability.");
    const done = () => feedback("Report availability refreshed. Download a report when its format link is enabled.");
    if (scope === "task") {
      return htmlRequest("status", "/partials/tasks/" + id + "/status", "#task-status", node => {
        if (node.dataset.taskId !== id || !["true", "false"].includes(node.dataset.canExport)) throw new Error("Incomplete report eligibility");
      }, done, failed);
    }
    const token = coordinator.begin("eligibility");
    (async () => {
      try {
        const url = localURL(desiredURL); url.pathname = "/projects/" + id;
        const response = await fetchCurrent(token, url, false);
        if (!response) return;
        if (!response.ok) throw new Error("Report availability could not be refreshed.");
        const doc = documentFrom(await response.text());
        if (!coordinator.current(token)) return;
        const node = unique(doc, ".report-downloads");
        if (node.dataset.exportScope !== scope || node.dataset.exportId !== id || !["true", "false"].includes(node.dataset.canExport)) throw new Error("Incomplete report eligibility");
        exportContainer(scope, id).replaceWith(node); done();
      } catch (error) { if (coordinator.current(token) && error.name !== "AbortError") failed(error.message); }
    })();
    return token;
  }
  async function download(link) {
    const box = link.closest(".report-downloads");
    if (box.dataset.canExport !== "true" || box.dataset.exportBlocked === "true") return;
    const scope = box.dataset.exportScope; const id = box.dataset.exportId;
    const url = localURL(link.href); const format = url.searchParams.get("format");
    if (!["json", "csv"].includes(format)) return;
    const token = coordinator.begin("export");
    box.setAttribute("aria-busy", "true"); feedback("Preparing " + format.toUpperCase() + " report…");
    try {
      const response = await fetchCurrent(token, url, true);
      if (!response) return;
      if (response.status === 409) {
        box.dataset.exportBlocked = "true";
        for (const anchor of box.querySelectorAll("a")) { anchor.removeAttribute("href"); anchor.setAttribute("aria-disabled", "true"); }
        feedback("Report eligibility changed. Refreshing availability…");
        refreshEligibility(scope, id); return;
      }
      if (!response.ok) throw new Error("The report could not be downloaded. Try again.");
      const contentType = (response.headers.get("Content-Type") || "").split(";")[0].trim();
      if (contentType !== (format === "json" ? "application/json" : "text/csv")) throw new Error("The report response had an unexpected format. Try again.");
      const blob = await response.blob();
      if (!coordinator.current(token)) return;
      const objectURL = URL.createObjectURL(blob);
      const anchor = document.createElement("a"); anchor.href = objectURL;
      anchor.download = "argus-" + scope + "-" + id + "." + format;
      document.body.append(anchor); anchor.click(); anchor.remove();
      setTimeout(() => URL.revokeObjectURL(objectURL), 1000);
      feedback(format.toUpperCase() + " report downloaded.");
    } catch (error) { if (coordinator.current(token) && error.name !== "AbortError") feedback(error.message); }
    finally { if (coordinator.current(token)) exportContainer(scope, id)?.removeAttribute("aria-busy"); }
  }
  function syncFilters() {
    const form = document.querySelector(".findings-filters");
    if (form) for (const name of ["tool", "severity", "q"]) form.elements.namedItem(name).value = desiredURL.searchParams.get(name) || "";
  }
  function start() {
    const section = document.querySelector(".chart-section");
    if (section) { revisionFloor = readRevision(section); watchImages(section); if (section.dataset.chartTheme !== theme()) refreshCharts(); }
    document.addEventListener("submit", event => {
      if (!event.target.matches(".findings-filters")) return;
      event.preventDefault(); clearTimeout(timer);
      const data = new FormData(event.target);
      for (const name of ["tool", "severity", "q"]) {
        const value = data.get(name);
        if (value) desiredURL.searchParams.set(name, value); else desiredURL.searchParams.delete(name);
      }
      desiredURL.searchParams.set("page", "1");
      history.pushState(null, "", desiredURL); refreshFindings();
    });
    document.addEventListener("change", event => {
      if (event.target.matches(".findings-filters select")) event.target.form.requestSubmit();
    });
    document.addEventListener("input", event => {
      if (event.target.matches(".findings-filters input[type=search]")) {
        // Invalidate immediately, including the debounce window before the next request.
        coordinator.begin("findings");
        clearTimeout(timer); timer = setTimeout(() => event.target.form.requestSubmit(), 200);
      }
    });
    document.addEventListener("click", event => {
      if (event.target.closest("[data-retry-charts]")) { refreshCharts(); return; }
      const link = event.target.closest("a");
      if (!link || event.defaultPrevented || event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
      if (link.closest(".report-downloads")) { event.preventDefault(); if (link.hasAttribute("href")) download(link); return; }
      if (link.closest(".pagination") && link.closest("#findings, #task-findings")) {
        event.preventDefault(); clearTimeout(timer); desiredURL = localURL(link.href);
        history.pushState(null, "", desiredURL); syncFilters(); refreshFindings();
      }
    });
    document.addEventListener("argus:theme-change", refreshCharts);
    window.addEventListener("popstate", () => { desiredURL = localURL(location.href); syncFilters(); refreshFindings(); });
    window.addEventListener("pagehide", () => { clearTimeout(timer); coordinator.invalidate(); });
    if (initialFindingsOutOfRange()) refreshFindings();
  }
  window.ArgusReports = Object.freeze({
    Coordinator: Coordinator, coordinator: coordinator, refreshFindings: refreshFindings,
    refreshCharts: refreshCharts, refreshEligibility: refreshEligibility,
    refreshStatus: refreshStatus, refreshAnalytics: refreshAnalytics, renderAnalytics: renderAnalytics,
    chartRecoveryMessage: chartMessage,
    markRevision: revision => markRevision(revision, false),
    invalidateData: revision => { coordinator.invalidate(); markRevision(revision, false); },
    resetTaskView: revision => {
      coordinator.invalidate(); markRevision(revision, true);
      const projection = document.querySelector(findingsSelector());
      if (projection) {
        const notice = document.createElement("p"); notice.className = "empty-state";
        notice.textContent = "Refreshing saved findings…"; projection.replaceChildren(notice);
      }
    }
  });
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", start); else start();
}());
