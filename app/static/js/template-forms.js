(() => {
  "use strict";

  const TOOLS = ["subfinder", "nmap", "dirsearch", "nuclei"];
  const TOOL_LABELS = {
    subfinder: "Subfinder",
    nmap: "Nmap",
    dirsearch: "Dirsearch",
    nuclei: "Nuclei",
  };
  const SEVERITIES = ["info", "low", "medium", "high", "critical"];
  const TIMINGS = ["T2", "T3", "T4"];
  const SCAN_TYPES = ["sS", "sT", "O"];

  const editor = document.querySelector("[data-template-editor]");
  const deleteDialog = document.querySelector("[data-template-delete-dialog]");
  if (!editor || !deleteDialog) return;

  const form = editor.querySelector("[data-template-form]");
  const heading = editor.querySelector("#template-editor-heading");
  const nameInput = form.elements.namedItem("name");
  const submitButton = form.querySelector("[data-template-submit]");
  const closeButton = editor.querySelector("[data-template-close]");
  const cancelButton = form.querySelector("[data-template-cancel]");
  const editorStatus = form.querySelector("[data-template-status]");
  const editorError = form.querySelector("[data-template-error]");

  const deleteName = deleteDialog.querySelector("[data-template-delete-name]");
  const deleteCancel = deleteDialog.querySelector("[data-template-delete-cancel]");
  const deleteConfirm = deleteDialog.querySelector("[data-template-delete-confirm]");
  const deleteStatus = deleteDialog.querySelector("[data-template-delete-status]");
  const deleteError = deleteDialog.querySelector("[data-template-delete-error]");

  if (!form || !heading || !nameInput || !submitButton || !closeButton || !cancelButton ||
      !editorStatus || !editorError || !deleteName || !deleteCancel || !deleteConfirm ||
      !deleteStatus || !deleteError) return;

  const isUuid = (value) =>
    typeof value === "string" && value.length === 36 &&
    /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i.test(value);

  function restoreFocus(trigger) {
    if (!trigger || !trigger.isConnected) return;
    trigger.focus();
    // Re-assert after the browser's own dialog focus restoration completes.
    window.setTimeout(() => {
      if (trigger.isConnected) trigger.focus();
    }, 0);
  }

  let editorMode = "create";
  let editingId = null;
  let editorTrigger = null;
  let editorPending = false;
  let editorDone = false;

  let deletingId = null;
  let deleteTrigger = null;
  let deletePending = false;
  let deleteDone = false;

  function control(tool, field) {
    return form.querySelector(`[data-tool="${tool}"][data-field="${field}"]`);
  }

  function defaultToolConfig() {
    return {
      enabled: true,
      threads: 10,
      rate_limit: 50,
      nmap_timing: "T3",
      nmap_scan_type: "sT",
      nmap_scripts: true,
      nmap_service_version: true,
      nmap_top_ports: null,
      port_range: null,
      headers: {},
      wordlist: "common.txt",
      severity_filters: [...SEVERITIES],
      nuclei_templates: [],
    };
  }

  function defaultTemplate() {
    const toolConfigs = {};
    for (const tool of TOOLS) toolConfigs[tool] = defaultToolConfig();
    return { name: "", tool_configs: toolConfigs };
  }

  function formatHeaders(headers) {
    if (!headers || typeof headers !== "object" || Array.isArray(headers) ||
        Object.keys(headers).length === 0) return "";
    return JSON.stringify(headers, null, 2);
  }

  function fillTool(tool, source) {
    const defaults = defaultToolConfig();
    const config = source && typeof source === "object" ? source : {};
    control(tool, "enabled").checked = config.enabled ?? defaults.enabled;
    control(tool, "threads").value = String(config.threads ?? defaults.threads);
    control(tool, "rate_limit").value = String(config.rate_limit ?? defaults.rate_limit);
    const timing = TIMINGS.includes(config.nmap_timing) ? config.nmap_timing : defaults.nmap_timing;
    control(tool, "nmap_timing").value = timing;
    const scanType = SCAN_TYPES.includes(config.nmap_scan_type)
      ? config.nmap_scan_type
      : defaults.nmap_scan_type;
    control(tool, "nmap_scan_type").value = scanType;
    control(tool, "nmap_scripts").checked = config.nmap_scripts ?? defaults.nmap_scripts;
    control(tool, "nmap_service_version").checked =
      config.nmap_service_version ?? defaults.nmap_service_version;
    control(tool, "nmap_top_ports").value =
      config.nmap_top_ports === null || config.nmap_top_ports === undefined
        ? ""
        : String(config.nmap_top_ports);
    control(tool, "port_range").value =
      typeof config.port_range === "string" ? config.port_range : "";
    control(tool, "headers").value = formatHeaders(config.headers);
    control(tool, "wordlist").value =
      typeof config.wordlist === "string" ? config.wordlist : defaults.wordlist;
    const selectedSeverities = new Set(
      Array.isArray(config.severity_filters)
        ? config.severity_filters.map(String)
        : defaults.severity_filters,
    );
    for (const box of form.querySelectorAll(
      `[data-tool="${tool}"][data-field="severity_filters"]`,
    )) {
      box.checked = selectedSeverities.has(box.dataset.severity);
    }
    control(tool, "nuclei_templates").value = Array.isArray(config.nuclei_templates)
      ? config.nuclei_templates.map(String).join("\n")
      : "";
  }

  function fillForm(payload) {
    form.reset();
    nameInput.value = typeof payload.name === "string" ? payload.name : "";
    const toolConfigs = payload.tool_configs && typeof payload.tool_configs === "object"
      ? payload.tool_configs
      : {};
    for (const tool of TOOLS) fillTool(tool, toolConfigs[tool]);
  }

  function clearAriaInvalid(container) {
    for (const element of container.querySelectorAll("[aria-invalid]")) {
      element.removeAttribute("aria-invalid");
    }
  }

  function setEditorDisabled(disabled) {
    for (const element of editor.querySelectorAll("input, select, textarea, button")) {
      element.disabled = disabled;
    }
  }

  function setDeleteDisabled(disabled) {
    for (const element of deleteDialog.querySelectorAll("button")) {
      element.disabled = disabled;
    }
  }

  function readInteger(element, label, min, max, optional) {
    const raw = element.value.trim();
    if (optional && raw === "") return { ok: true, value: null };
    if (!/^\d+$/.test(raw)) {
      return { ok: false, message: `${label} must be a whole number between ${min} and ${max}.` };
    }
    const value = Number(raw);
    if (!Number.isSafeInteger(value) || value < min || value > max) {
      return { ok: false, message: `${label} must be a whole number between ${min} and ${max}.` };
    }
    return { ok: true, value };
  }

  function readHeaders(element, label) {
    const raw = element.value.trim();
    if (raw === "") return { ok: true, value: {} };
    let parsed;
    try {
      parsed = JSON.parse(raw);
    } catch {
      return { ok: false, message: `${label} must be valid JSON.` };
    }
    if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
      return {
        ok: false,
        message: `${label} must be a JSON object mapping header names to string values.`,
      };
    }
    for (const value of Object.values(parsed)) {
      if (typeof value !== "string") {
        return { ok: false, message: `${label} values must all be strings.` };
      }
    }
    return { ok: true, value: parsed };
  }

  function readToolConfig(tool) {
    const label = TOOL_LABELS[tool];
    const threadsEl = control(tool, "threads");
    const threads = readInteger(threadsEl, `${label} threads`, 1, 200, false);
    if (!threads.ok) return { error: { controls: [threadsEl], message: threads.message } };

    const rateEl = control(tool, "rate_limit");
    const rateLimit = readInteger(rateEl, `${label} rate limit`, 1, 10000, false);
    if (!rateLimit.ok) return { error: { controls: [rateEl], message: rateLimit.message } };

    const timingEl = control(tool, "nmap_timing");
    if (!TIMINGS.includes(timingEl.value)) {
      return {
        error: {
          controls: [timingEl],
          message: `${label} Nmap timing must be T2, T3 or T4.`,
        },
      };
    }

    const scanTypeEl = control(tool, "nmap_scan_type");
    if (!SCAN_TYPES.includes(scanTypeEl.value)) {
      return {
        error: {
          controls: [scanTypeEl],
          message: `${label} Nmap scan type must be sS, sT or O.`,
        },
      };
    }

    const topPortsEl = control(tool, "nmap_top_ports");
    const topPorts = readInteger(topPortsEl, `${label} top ports`, 1, 65535, true);
    if (!topPorts.ok) return { error: { controls: [topPortsEl], message: topPorts.message } };

    const portRangeEl = control(tool, "port_range");
    const rawPortRange = portRangeEl.value.trim();
    const portRange = rawPortRange === "" ? null : rawPortRange;
    if (topPorts.value !== null && portRange !== null) {
      return {
        error: {
          controls: [topPortsEl, portRangeEl],
          message: `${label} accepts either top ports or a port range, not both.`,
        },
      };
    }

    const headersEl = control(tool, "headers");
    const headers = readHeaders(headersEl, `${label} headers`);
    if (!headers.ok) return { error: { controls: [headersEl], message: headers.message } };

    const severityBoxes = new Map(
      [...form.querySelectorAll(`[data-tool="${tool}"][data-field="severity_filters"]`)]
        .map((box) => [box.dataset.severity, box]),
    );
    const severityFilters = SEVERITIES.filter(
      (severity) => severityBoxes.get(severity)?.checked,
    );

    const nucleiTemplates = control(tool, "nuclei_templates").value
      .split(/\r\n|\r|\n/)
      .map((line) => line.trim())
      .filter((line) => line.length > 0);

    return {
      config: {
        enabled: control(tool, "enabled").checked,
        threads: threads.value,
        rate_limit: rateLimit.value,
        nmap_timing: timingEl.value,
        nmap_scan_type: scanTypeEl.value,
        nmap_scripts: control(tool, "nmap_scripts").checked,
        nmap_service_version: control(tool, "nmap_service_version").checked,
        nmap_top_ports: topPorts.value,
        port_range: portRange,
        headers: headers.value,
        wordlist: control(tool, "wordlist").value,
        severity_filters: severityFilters,
        nuclei_templates: nucleiTemplates,
      },
    };
  }

  function readTemplateForm() {
    const rawName = nameInput.value;
    if (rawName.includes("\u0000")) {
      return {
        error: {
          controls: [nameInput],
          message: "Template name cannot contain null characters.",
        },
      };
    }
    const nameLength = Array.from(rawName).length;
    if (nameLength < 1 || nameLength > 120) {
      return {
        error: {
          controls: [nameInput],
          message: "Enter a template name between 1 and 120 characters.",
        },
      };
    }
    const toolConfigs = {};
    for (const tool of TOOLS) {
      const result = readToolConfig(tool);
      if (result.error) return result;
      toolConfigs[tool] = result.config;
    }
    return { ok: true, body: { name: rawName, tool_configs: toolConfigs } };
  }

  function saveErrorMessage(statusCode, mode) {
    switch (statusCode) {
      case 403: return "The server blocked this template change.";
      case 404: return mode === "edit"
        ? "This template no longer exists."
        : "The template service could not be reached.";
      case 409: return "A template with this name already exists.";
      case 422: return "The server rejected the template details. Review the fields and try again.";
      default: return "The template could not be saved. Try again.";
    }
  }

  function deleteErrorMessage(statusCode) {
    switch (statusCode) {
      case 403: return "The server blocked deleting this template.";
      case 404: return "This template no longer exists.";
      case 409: return "This template cannot be deleted because of a conflict.";
      case 422: return "The server rejected the delete request.";
      default: return "The template could not be deleted. Try again.";
    }
  }

  function openEditor(mode, trigger, payload) {
    if (editor.open) return;
    if (mode === "edit") {
      if (!payload || !isUuid(payload.id)) return;
      editingId = payload.id;
    } else {
      editingId = null;
    }
    editorMode = mode;
    editorTrigger = trigger;
    editorPending = false;
    editorDone = false;
    clearAriaInvalid(editor);
    editorError.textContent = "";
    editorStatus.textContent = "";
    heading.textContent = mode === "edit" ? "Edit custom template" : "New custom template";
    submitButton.textContent = mode === "edit" ? "Save changes" : "Create template";
    fillForm(mode === "edit" ? payload : defaultTemplate());
    setEditorDisabled(false);
    editor.showModal();
    nameInput.focus();
  }

  function closeEditor() {
    if (editorPending || !editor.open) return;
    editor.close();
  }

  async function submitEditor(event) {
    event.preventDefault();
    if (editorPending) return;
    editorError.textContent = "";
    editorStatus.textContent = "";
    clearAriaInvalid(form);
    const result = readTemplateForm();
    if (!result.ok) {
      for (const element of result.error.controls) {
        element.setAttribute("aria-invalid", "true");
      }
      editorError.textContent = result.error.message;
      result.error.controls[0].focus();
      return;
    }
    if (editorMode === "edit" && !isUuid(editingId)) {
      editorError.textContent = "This template could not be opened for editing.";
      return;
    }

    const editing = editorMode === "edit";
    const url = editing ? `/api/templates/${encodeURIComponent(editingId)}` : "/api/templates";
    const focused = document.activeElement;
    editorPending = true;
    setEditorDisabled(true);
    editorStatus.textContent = editing ? "Saving template…" : "Creating template…";

    try {
      const response = await fetch(url, {
        method: editing ? "PATCH" : "POST",
        mode: "same-origin",
        redirect: "error",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(result.body),
      });
      if (response.status !== (editing ? 200 : 201)) {
        editorError.textContent = saveErrorMessage(response.status, editorMode);
        return;
      }
      editorDone = true;
      editorStatus.textContent = "Template saved. Reloading…";
      window.location.reload();
    } catch {
      editorError.textContent = "The template could not be saved. Try again.";
    } finally {
      editorPending = false;
      if (!editorDone) {
        setEditorDisabled(false);
        editorStatus.textContent = "";
        if (document.activeElement === document.body && focused && editor.contains(focused)) {
          focused.focus();
        }
      }
    }
  }

  function openDelete(trigger, payload) {
    if (deleteDialog.open) return;
    if (!payload || !isUuid(payload.id)) return;
    deletingId = payload.id;
    deleteTrigger = trigger;
    deletePending = false;
    deleteDone = false;
    deleteName.textContent = typeof payload.name === "string" ? payload.name : "";
    deleteError.textContent = "";
    deleteStatus.textContent = "";
    setDeleteDisabled(false);
    deleteDialog.showModal();
    deleteCancel.focus();
  }

  function closeDeleteDialog() {
    if (deletePending || !deleteDialog.open) return;
    deleteDialog.close();
  }

  async function confirmDelete() {
    if (deletePending) return;
    deleteError.textContent = "";
    deleteStatus.textContent = "";
    if (!isUuid(deletingId)) {
      deleteError.textContent = "This template could not be deleted.";
      return;
    }
    const focused = document.activeElement;
    deletePending = true;
    setDeleteDisabled(true);
    deleteStatus.textContent = "Deleting template…";

    try {
      const response = await fetch(`/api/templates/${encodeURIComponent(deletingId)}`, {
        method: "DELETE",
        mode: "same-origin",
        redirect: "error",
      });
      if (response.status !== 204) {
        deleteError.textContent = deleteErrorMessage(response.status);
        return;
      }
      deleteDone = true;
      deleteStatus.textContent = "Template deleted. Reloading…";
      window.location.reload();
    } catch {
      deleteError.textContent = "The template could not be deleted. Try again.";
    } finally {
      deletePending = false;
      if (!deleteDone) {
        setDeleteDisabled(false);
        deleteStatus.textContent = "";
        if (document.activeElement === document.body && focused && deleteDialog.contains(focused)) {
          focused.focus();
        }
      }
    }
  }

  function readCardPayload(card) {
    const script = card.querySelector('script[type="application/json"][data-template-data]');
    if (!script) return null;
    try {
      const payload = JSON.parse(script.textContent || "");
      if (!payload || typeof payload !== "object" || Array.isArray(payload)) return null;
      const cardId = card.dataset.templateId;
      if (typeof cardId === "string" && cardId.toLowerCase() !== String(payload.id).toLowerCase()) {
        return null;
      }
      return payload;
    } catch {
      return null;
    }
  }

  form.addEventListener("input", (event) => {
    if (event.target instanceof Element) event.target.removeAttribute("aria-invalid");
  });
  form.addEventListener("change", (event) => {
    if (event.target instanceof Element) event.target.removeAttribute("aria-invalid");
  });
  form.addEventListener("submit", submitEditor);
  closeButton.addEventListener("click", closeEditor);
  cancelButton.addEventListener("click", closeEditor);
  editor.addEventListener("cancel", (event) => {
    if (editorPending) event.preventDefault();
  });
  editor.addEventListener("close", () => {
    const trigger = editorTrigger;
    editorTrigger = null;
    restoreFocus(trigger);
  });

  deleteCancel.addEventListener("click", closeDeleteDialog);
  deleteConfirm.addEventListener("click", confirmDelete);
  deleteDialog.addEventListener("cancel", (event) => {
    if (deletePending) event.preventDefault();
  });
  deleteDialog.addEventListener("close", () => {
    const trigger = deleteTrigger;
    deleteTrigger = null;
    restoreFocus(trigger);
  });

  document.addEventListener("click", (event) => {
    const target = event.target instanceof Element ? event.target : null;
    if (!target) return;
    const newButton = target.closest("[data-template-new]");
    if (newButton) {
      openEditor("create", newButton, null);
      return;
    }
    const actionButton = target.closest("[data-template-action]");
    if (!actionButton) return;
    const card = actionButton.closest(".template-card");
    if (!card) return;
    const payload = readCardPayload(card);
    if (!payload || payload.is_preset === true) return;
    const action = actionButton.dataset.templateAction;
    if (action === "edit") openEditor("edit", actionButton, payload);
    else if (action === "delete") openDelete(actionButton, payload);
  });

  window.addEventListener("pageshow", (event) => {
    if (!event.persisted) return;
    if (editorDone) {
      editorDone = false;
      editorPending = false;
      setEditorDisabled(false);
      editorStatus.textContent = "";
    }
    if (deleteDone) {
      deleteDone = false;
      deletePending = false;
      setDeleteDisabled(false);
      deleteStatus.textContent = "";
    }
  });
})();
