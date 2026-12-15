(() => {
  "use strict";

  const form = document.querySelector("[data-project-record-form]");
  if (!form) return;

  const isUuid = (value) =>
    typeof value === "string" && value.length === 36 &&
    /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i.test(value);

  const editing = form.dataset.projectRecordForm === "edit";
  const projectId = form.dataset.projectId;
  const fields = form.querySelector(".project-record-fields");
  const name = form.elements.namedItem("name");
  const description = form.elements.namedItem("description");
  const rows = form.querySelector("[data-project-targets]");
  const template = form.querySelector("[data-project-target-template]");
  const add = form.querySelector("[data-project-target-add]");
  const status = form.querySelector("[data-project-record-status]");
  const error = form.querySelector("[data-project-record-error]");
  const targets = () => [...rows.querySelectorAll("[data-project-target]")];
  const original = editing ? JSON.parse(form.dataset.projectOriginal) : null;
  let nextTargetId = targets().length + 1;
  let openingReport = false;

  // HTML parsing and form controls can normalize stored line endings. Reuse
  // the exact stored string whenever a control matches its initial display.
  const initialValues = new WeakMap();
  const encodedTargets = new WeakSet();
  function remember(control, storedValue) {
    initialValues.set(control, { displayed: control.value, stored: storedValue });
  }

  function read(control) {
    const initial = initialValues.get(control);
    return initial?.displayed === control.value ? initial.stored : control.value;
  }

  if (editing) {
    if (!isUuid(projectId)) {
      error.textContent = "This project could not be opened for editing.";
      return;
    }
    remember(name, original.name);
    remember(description, original.description);
    targets().forEach((target, index) => {
      const value = original.targets[index];
      if (value.includes("\r")) {
        // A textarea normalizes carriage returns. Keep a reversible display for these values.
        target.value = JSON.stringify(value);
        encodedTargets.add(target);
        const hint = target.closest("[data-project-target-row]").querySelector("[data-project-target-format]");
        hint.id = `${target.id}-format`;
        hint.hidden = false;
        target.setAttribute("aria-describedby", hint.id);
        target.addEventListener("input", () => target.removeAttribute("aria-invalid"));
      }
      remember(target, value);
    });
    // A saved name made entirely of line breaks can display as an empty input.
    name.required = name.value !== "";
  }

  function numberTargets() {
    [...rows.children].forEach((row, index) => {
      row.querySelector("label").textContent = `Target ${index + 1}`;
      row.querySelector("[data-project-target-remove]")
        .setAttribute("aria-label", `Remove target ${index + 1}`);
    });
  }

  add.addEventListener("click", () => {
    const row = template.content.firstElementChild.cloneNode(true);
    const target = row.querySelector("[data-project-target]");
    target.id = `project-target-${nextTargetId++}`;
    row.querySelector("label").htmlFor = target.id;
    rows.append(row);
    numberTargets();
    target.focus();
  });

  rows.addEventListener("click", (event) => {
    const remove = event.target.closest("[data-project-target-remove]");
    if (!remove) return;
    const row = remove.closest("[data-project-target-row]");
    const nextRow = row.nextElementSibling || row.previousElementSibling;
    row.remove();
    numberTargets();
    (nextRow?.querySelector("[data-project-target]") || add).focus();
  });

  function readTargets() {
    const values = [];
    for (const target of targets()) {
      if (!encodedTargets.has(target)) {
        values.push(read(target));
        continue;
      }
      try {
        const value = JSON.parse(target.value);
        if (typeof value === "string") {
          values.push(value);
          continue;
        }
      } catch {
        // Report the invalid string without changing the draft.
      }
      target.setAttribute("aria-invalid", "true");
      error.textContent = "Enter a quoted JSON string for this target.";
      target.focus();
      return null;
    }
    return values;
  }

  function requestBody(targetValues) {
    const draft = {
      name: read(name),
      description: read(description),
      targets: targetValues,
    };
    if (!editing) return { ...draft, description: draft.description || null };
    const changes = {};
    if (draft.name !== original.name) changes.name = draft.name;
    // A preexisting empty string is distinct from an explicit clear.
    if (draft.description !== original.description) changes.description = draft.description || null;
    if (draft.targets.length !== original.targets.length ||
        draft.targets.some((target, index) => target !== original.targets[index])) {
      changes.targets = draft.targets;
    }
    return changes;
  }

  function saveError(statusCode) {
    switch (statusCode) {
      case 403: return "The server blocked this save.";
      case 404: return editing ? "This project no longer exists." : "The project service could not be reached.";
      case 422: return "The server rejected the project details. Review the fields and try again.";
      default: return "The project could not be saved. Try again.";
    }
  }

  name.addEventListener("input", () => name.removeAttribute("aria-invalid"));
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    if (fields.disabled) return;
    error.textContent = "";
    const nameLength = Array.from(read(name)).length;
    if (nameLength < 1 || nameLength > 200) {
      name.setAttribute("aria-invalid", "true");
      error.textContent = "Enter a name between 1 and 200 characters.";
      name.focus();
      return;
    }
    name.removeAttribute("aria-invalid");
    const targetValues = readTargets();
    if (targetValues === null) return;
    const body = JSON.stringify(requestBody(targetValues));
    const focused = document.activeElement;
    fields.disabled = true;
    status.textContent = "Saving project…";

    try {
      const response = await fetch(editing ? `/api/projects/${projectId}` : "/api/projects", {
        method: editing ? "PATCH" : "POST",
        mode: "same-origin",
        redirect: "error",
        headers: { "Content-Type": "application/json" },
        body,
      });
      if (response.status !== (editing ? 200 : 201)) {
        error.textContent = saveError(response.status);
        return;
      }
      const record = await response.json().catch(() => null);
      if (!isUuid(record?.id) ||
          (editing && record.id.toLowerCase() !== projectId.toLowerCase())) {
        error.textContent = "The server did not return a valid project report link.";
        return;
      }
      window.location.assign(`/projects/${record.id.toLowerCase()}`);
      openingReport = true;
      status.textContent = "Opening project report…";
    } catch {
      error.textContent = "The project could not be saved. Try again.";
    } finally {
      if (!openingReport) {
        fields.disabled = false;
        status.textContent = "";
        if (document.activeElement === document.body && form.contains(focused)) focused.focus();
      }
    }
  });

  window.addEventListener("pageshow", (event) => {
    if (!event.persisted || !openingReport) return;
    openingReport = false;
    fields.disabled = false;
    status.textContent = "";
  });

  fields.disabled = false;
})();

(() => {
  "use strict";

  const form = document.querySelector("[data-task-create-form]");
  if (!form) return;

  const isUuid = (value) =>
    typeof value === "string" && value.length === 36 &&
    /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i.test(value);

  const projectId = form.dataset.projectId;
  const fields = form.querySelector("[data-task-create-fields]");
  const name = form.elements.namedItem("name");
  const template = form.elements.namedItem("template_id");
  const targets = form.elements.namedItem("targets");
  const executionMode = form.elements.namedItem("execution_mode");
  const chainDiscovered = form.elements.namedItem("chain_discovered_assets");
  const status = form.querySelector("[data-task-create-status]");
  const error = form.querySelector("[data-task-create-error]");
  if (!fields || !name || !template || !targets || !executionMode ||
      !chainDiscovered || !status || !error) return;

  let pending = false;
  let leaving = false;

  function errorMessage(statusCode) {
    switch (statusCode) {
      case 403: return "The server blocked this task.";
      case 404: return "This project or template no longer exists.";
      case 422: return "The server rejected the task. Review the fields and try again.";
      default: return "The scan task could not be created. Try again.";
    }
  }

  async function responseError(response) {
    const fallback = errorMessage(response.status);
    const body = await response.json().catch(() => null);
    if (typeof body?.detail === "string" && body.detail.trim()) return body.detail.trim();
    if (typeof body?.message === "string" && body.message.trim()) return body.message.trim();
    return fallback;
  }

  name.addEventListener("input", () => name.removeAttribute("aria-invalid"));
  template.addEventListener("change", () => template.removeAttribute("aria-invalid"));
  targets.addEventListener("input", () => targets.removeAttribute("aria-invalid"));

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    if (pending) return;
    error.textContent = "";
    status.textContent = "";

    const taskName = name.value.trim();
    const templateId = template.value.trim();
    const targetValues = targets.value.split(/\r?\n/).map((s) => s.trim()).filter((s) => s.length > 0);

    const nameLength = Array.from(taskName).length;
    if (nameLength < 1 || nameLength > 200) {
      name.setAttribute("aria-invalid", "true");
      error.textContent = "Enter a task name between 1 and 200 characters.";
      name.focus();
      return;
    }
    if (!templateId) {
      template.setAttribute("aria-invalid", "true");
      error.textContent = "Select a template.";
      template.focus();
      return;
    }
    if (targetValues.length === 0) {
      targets.setAttribute("aria-invalid", "true");
      error.textContent = "Enter at least one target, one per line.";
      targets.focus();
      return;
    }
    if (!isUuid(projectId)) {
      error.textContent = "This project could not be opened for a scan.";
      return;
    }

    const body = JSON.stringify({
      name: taskName,
      template_id: templateId,
      targets: targetValues,
      execution_mode: executionMode.value === "parallel" ? "parallel" : "sequential",
      chain_discovered_assets: Boolean(chainDiscovered.checked),
    });
    const focused = document.activeElement;
    pending = true;
    fields.disabled = true;
    status.textContent = "Creating and starting scan…";

    try {
      const response = await fetch(`/api/projects/${encodeURIComponent(projectId)}/tasks`, {
        method: "POST",
        mode: "same-origin",
        redirect: "error",
        headers: { "Content-Type": "application/json" },
        body,
      });
      if (response.status !== 201) {
        error.textContent = await responseError(response);
        return;
      }
      const task = await response.json().catch(() => null);
      if (!isUuid(task?.id)) {
        error.textContent = "The server did not return a valid task link.";
        return;
      }
      status.textContent = "Opening task…";
      leaving = true;
      window.location.assign(`/tasks/${task.id.toLowerCase()}`);
    } catch {
      error.textContent = "The scan task could not be created. Try again.";
    } finally {
      pending = false;
      if (!leaving) {
        fields.disabled = false;
        status.textContent = "";
        if (document.activeElement === document.body && form.contains(focused)) focused.focus();
      }
    }
  });

  window.addEventListener("pageshow", (event) => {
    if (!event.persisted || !leaving) return;
    leaving = false;
    pending = false;
    fields.disabled = false;
    status.textContent = "";
  });
})();
