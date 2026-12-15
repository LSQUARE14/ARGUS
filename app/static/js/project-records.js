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

(() => {
  "use strict";

  const isUuid = (value) =>
    typeof value === "string" && value.length === 36 &&
    /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i.test(value);

  const months = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
  function formatDate(date) {
    return `${String(date.getUTCDate()).padStart(2, "0")} ${months[date.getUTCMonth()]} ${date.getUTCFullYear()}`;
  }

  function normalizeMode(value) {
    return String(value || "").toLowerCase().includes("parallel") ? "parallel" : "sequential";
  }

  function openDialog(dialog) {
    if (!dialog) return;
    if (typeof dialog.showModal === "function") {
      if (!dialog.open) dialog.showModal();
    } else {
      dialog.setAttribute("open", "");
    }
  }

  function closeDialog(dialog) {
    if (!dialog) return;
    if (typeof dialog.close === "function" && dialog.open) dialog.close();
    else dialog.removeAttribute("open");
  }

  async function readJson(response) {
    try {
      return await response.json();
    } catch (_) {
      return null;
    }
  }

  const projectOpen = document.querySelector("[data-project-delete-open]");
  const projectDialog = document.querySelector("#project-delete-dialog");
  if (projectOpen && projectDialog) {
    const projectId = projectDialog.dataset.projectId || "";
    const confirm = projectDialog.querySelector("[data-project-delete-confirm]");
    const force = projectDialog.querySelector("[data-project-delete-force]");
    const cancel = projectDialog.querySelector("[data-project-delete-cancel]");
    const statusNode = projectDialog.querySelector("[data-project-delete-status]");
    const errorNode = projectDialog.querySelector("[data-project-delete-error]");
    let pending = false;
    let forceMode = false;
    let leaving = false;

    function reset() {
      pending = false;
      forceMode = false;
      leaving = false;
      projectDialog.removeAttribute("aria-busy");
      if (confirm) {
        confirm.hidden = false;
        confirm.disabled = false;
      }
      if (force) {
        force.hidden = true;
        force.disabled = false;
      }
      if (cancel) cancel.disabled = false;
      if (statusNode) statusNode.textContent = "";
      if (errorNode) errorNode.textContent = "";
    }

    function setPending(value) {
      pending = value;
      if (value) projectDialog.setAttribute("aria-busy", "true");
      else projectDialog.removeAttribute("aria-busy");
      if (cancel) cancel.disabled = value;
      if (confirm) confirm.disabled = value;
      if (force) force.disabled = value;
    }

    function restoreControls() {
      pending = false;
      projectDialog.removeAttribute("aria-busy");
      if (cancel) cancel.disabled = false;
      if (confirm) confirm.disabled = false;
      if (force) force.disabled = false;
    }

    function errorMessage(statusCode, usedForce) {
      if (statusCode === 403) return "You are not allowed to delete this project.";
      if (statusCode === 404) return "This project no longer exists.";
      if (usedForce) return "The project could not be stopped, so it was not deleted. Try again.";
      return "The server could not delete this project. Try again.";
    }

    projectOpen.addEventListener("click", () => {
      reset();
      openDialog(projectDialog);
    });
    cancel?.addEventListener("click", () => {
      if (!pending) closeDialog(projectDialog);
    });
    projectDialog.addEventListener("cancel", (event) => {
      if (pending) event.preventDefault();
    });
    projectDialog.addEventListener("close", reset);

    async function deleteProject(usedForce) {
      if (pending) return;
      if (!isUuid(projectId)) {
        if (errorNode) errorNode.textContent = "This project could not be deleted.";
        return;
      }
      if (errorNode) errorNode.textContent = "";
      if (statusNode) {
        statusNode.textContent = usedForce
          ? "Stopping active tasks and deleting project…"
          : "Deleting project…";
      }
      setPending(true);
      try {
        const query = usedForce ? "?force=true" : "";
        const response = await fetch(`/api/projects/${encodeURIComponent(projectId)}${query}`, {
          method: "DELETE",
          mode: "same-origin",
          redirect: "error",
          headers: { Accept: "application/json" },
        });
        if (response.status === 204) {
          leaving = true;
          if (statusNode) statusNode.textContent = "Project deleted. Opening projects…";
          window.location.assign("/projects");
          return;
        }
        const body = await readJson(response);
        if (response.status === 409 && !usedForce) {
          forceMode = true;
          if (confirm) confirm.hidden = true;
          if (force) force.hidden = false;
          restoreControls();
          if (statusNode) statusNode.textContent = "";
          const count = Number.isSafeInteger(body?.active_task_count) && body.active_task_count >= 0
            ? body.active_task_count
            : (Array.isArray(body?.active_task_ids) ? body.active_task_ids.length : null);
          const countText = count === null
            ? "This project has active tasks."
            : `Project has ${count} active task${count === 1 ? "" : "s"}.`;
          const detail = typeof body?.detail === "string" ? body.detail.trim() : "";
          if (errorNode) errorNode.textContent = detail ? `${countText} ${detail}` : countText;
          if (force) force.focus();
          return;
        }
        if (statusNode) statusNode.textContent = "";
        if (errorNode) errorNode.textContent = errorMessage(response.status, usedForce);
        restoreControls();
        const active = usedForce && forceMode ? force : confirm;
        if (active && !active.hidden) active.focus();
      } catch (_) {
        if (statusNode) statusNode.textContent = "";
        if (errorNode) errorNode.textContent = "Network error while deleting the project. Check your connection and try again.";
        restoreControls();
        const active = usedForce && forceMode ? force : confirm;
        if (active && !active.hidden) active.focus();
      }
    }

    confirm?.addEventListener("click", () => {
      void deleteProject(false);
    });
    force?.addEventListener("click", () => {
      void deleteProject(true);
    });
  }

  const editDialog = document.querySelector("#task-edit-dialog");
  const editForm = editDialog?.querySelector("[data-task-edit-form]");
  if (editDialog && editForm) {
    const fields = editForm.querySelector("[data-task-edit-fields]");
    const nameInput = editForm.elements.namedItem("name");
    const templateSelect = editForm.elements.namedItem("template_id");
    const targetsInput = editForm.elements.namedItem("targets");
    const modeSelect = editForm.elements.namedItem("execution_mode");
    const chainInput = editForm.elements.namedItem("chain_discovered_assets");
    const cancel = editForm.querySelector("[data-task-edit-cancel]");
    const submit = editForm.querySelector("[data-task-edit-submit]");
    const statusNode = editForm.querySelector("[data-task-edit-status]");
    const errorNode = editForm.querySelector("[data-task-edit-error]");
    const listStatus = document.querySelector("[data-task-list-status]");
    let pending = false;
    let current = null;
    let opener = null;
    let leaving = false;

    function reset() {
      pending = false;
      leaving = false;
      editDialog.removeAttribute("aria-busy");
      if (fields) fields.disabled = false;
      if (submit) submit.disabled = false;
      if (cancel) cancel.disabled = false;
      if (statusNode) statusNode.textContent = "";
      if (errorNode) errorNode.textContent = "";
      if (current) {
        const row = current.row;
        const target = row?.querySelector("[data-task-edit-open]") || opener;
        current = null;
        opener = null;
        if (target && target.isConnected) target.focus();
      } else {
        opener = null;
      }
    }

    function setPending(value) {
      pending = value;
      if (value) editDialog.setAttribute("aria-busy", "true");
      else editDialog.removeAttribute("aria-busy");
      if (fields) fields.disabled = value;
      if (submit) submit.disabled = value;
      if (cancel) cancel.disabled = value;
    }

    function populate(record) {
      nameInput.value = typeof record.name === "string" ? record.name : "";
      const templateId = typeof record.template_id === "string" ? record.template_id : "";
      let selectedTemplate = "";
      if (templateId) {
        const options = [...templateSelect.options];
        let option = options.find((item) => item.value.toLowerCase() === templateId.toLowerCase());
        if (!option) {
          option = document.createElement("option");
          option.value = templateId;
          option.textContent = "Current template (not listed)";
          templateSelect.append(option);
        }
        selectedTemplate = option.value;
      }
      templateSelect.value = selectedTemplate;
      targetsInput.value = Array.isArray(record.targets) ? record.targets.join("\n") : "";
      modeSelect.value = normalizeMode(record.execution_mode);
      chainInput.checked = Boolean(record.chain_discovered_assets);
      for (const control of [nameInput, templateSelect, targetsInput, modeSelect]) {
        control.removeAttribute("aria-invalid");
      }
    }

    function buildBody(values) {
      const record = current?.record || {};
      const changes = {};
      const originalName = typeof record.name === "string" ? record.name : "";
      if (values.name !== originalName) changes.name = values.name;
      const originalTemplate = typeof record.template_id === "string" ? record.template_id.toLowerCase() : "";
      const nextTemplate = values.template_id ? values.template_id.toLowerCase() : "";
      if (nextTemplate !== originalTemplate) changes.template_id = values.template_id || null;
      const originalTargets = Array.isArray(record.targets) ? record.targets : [];
      if (values.targets.length !== originalTargets.length ||
          values.targets.some((target, index) => target !== originalTargets[index])) {
        changes.targets = values.targets;
      }
      if (values.execution_mode !== normalizeMode(record.execution_mode)) {
        changes.execution_mode = values.execution_mode;
      }
      if (values.chain_discovered_assets !== Boolean(record.chain_discovered_assets)) {
        changes.chain_discovered_assets = values.chain_discovered_assets;
      }
      return changes;
    }

    function updateRow(row, taskId, updated, fallback) {
      if (!row) return null;
      const cells = [...row.children];
      const titleLink = row.querySelector("td:first-child a");
      const targetsSpan = row.querySelector(".cell-secondary");
      const name = typeof updated.name === "string" && updated.name ? updated.name : fallback.name;
      const targets = Array.isArray(updated.targets) && updated.targets.every((item) => typeof item === "string")
        ? updated.targets
        : fallback.targets;
      const mode = normalizeMode(updated.execution_mode || fallback.execution_mode);
      const templateId = typeof updated.template_id === "string"
        ? updated.template_id
        : (fallback.template_id || "");
      const chain = typeof updated.chain_discovered_assets === "boolean"
        ? updated.chain_discovered_assets
        : fallback.chain_discovered_assets;
      if (titleLink) titleLink.textContent = name;
      if (targetsSpan) targetsSpan.textContent = targets.join(", ");
      if (cells[2]) cells[2].textContent = mode.charAt(0).toUpperCase() + mode.slice(1);
      if (cells[4] && typeof updated.updated_at === "string") {
        const date = new Date(updated.updated_at);
        const time = cells[4].querySelector("time");
        if (time && Number.isFinite(date.getTime())) {
          time.dateTime = updated.updated_at;
          time.textContent = formatDate(date);
        }
      }
      const record = {
        id: taskId,
        name,
        template_id: templateId,
        targets,
        execution_mode: mode,
        chain_discovered_assets: chain,
      };
      const editButton = row.querySelector("[data-task-edit-open]");
      const deleteButton = row.querySelector("[data-task-delete-open]");
      if (editButton) {
        editButton.dataset.taskRecord = JSON.stringify(record);
        editButton.setAttribute("aria-label", `Edit task ${name}`);
      }
      if (deleteButton) {
        deleteButton.dataset.taskName = name;
        deleteButton.setAttribute("aria-label", `Delete task ${name}`);
      }
      return { name, record };
    }

    function errorMessage(statusCode) {
      switch (statusCode) {
        case 403: return "You are not allowed to edit this task.";
        case 404: return "This task no longer exists.";
        case 409: return "This task is active and cannot be edited. Stop the task before editing its settings.";
        case 422: return "The server rejected the task changes. Review the fields and try again.";
        default: return "The task could not be saved. Try again.";
      }
    }

    document.addEventListener("click", (event) => {
      const button = event.target && typeof event.target.closest === "function"
        ? event.target.closest("[data-task-edit-open]")
        : null;
      if (!button) return;
      const taskId = button.dataset.taskId || "";
      if (!isUuid(taskId)) {
        if (listStatus) listStatus.textContent = "This task could not be opened for editing.";
        return;
      }
      let record;
      try {
        record = JSON.parse(button.dataset.taskRecord || "");
      } catch (_) {
        record = null;
      }
      if (!record || typeof record !== "object" || Array.isArray(record)) {
        if (listStatus) listStatus.textContent = "This task could not be opened for editing.";
        return;
      }
      reset();
      opener = button;
      current = { taskId, record, row: button.closest("tr[data-task-id]") };
      populate(record);
      openDialog(editDialog);
      nameInput.focus();
    });

    cancel?.addEventListener("click", () => {
      if (!pending) closeDialog(editDialog);
    });
    editDialog.addEventListener("cancel", (event) => {
      if (pending) event.preventDefault();
    });
    editDialog.addEventListener("close", reset);

    nameInput.addEventListener("input", () => nameInput.removeAttribute("aria-invalid"));
    targetsInput.addEventListener("input", () => targetsInput.removeAttribute("aria-invalid"));
    templateSelect.addEventListener("change", () => templateSelect.removeAttribute("aria-invalid"));

    editForm.addEventListener("submit", async (event) => {
      event.preventDefault();
      if (pending || !current) return;
      if (errorNode) errorNode.textContent = "";
      if (statusNode) statusNode.textContent = "";
      const taskId = current.taskId;
      const values = {
        name: nameInput.value.trim(),
        template_id: templateSelect.value.trim(),
        targets: String(targetsInput.value || "").split(/\r?\n/).map((item) => item.trim()).filter((item) => item.length > 0),
        execution_mode: normalizeMode(modeSelect.value),
        chain_discovered_assets: Boolean(chainInput.checked),
      };
      const nameLength = Array.from(values.name).length;
      if (nameLength < 1 || nameLength > 200) {
        nameInput.setAttribute("aria-invalid", "true");
        if (errorNode) errorNode.textContent = "Enter a task name between 1 and 200 characters.";
        nameInput.focus();
        return;
      }
      if (values.targets.length === 0) {
        targetsInput.setAttribute("aria-invalid", "true");
        if (errorNode) errorNode.textContent = "Enter at least one target, one per line.";
        targetsInput.focus();
        return;
      }
      const originalTemplate = typeof current.record.template_id === "string" ? current.record.template_id : "";
      if (!values.template_id && originalTemplate) {
        templateSelect.setAttribute("aria-invalid", "true");
        if (errorNode) errorNode.textContent = "Select a template.";
        templateSelect.focus();
        return;
      }
      if (!isUuid(taskId)) {
        if (errorNode) errorNode.textContent = "This task could not be edited.";
        return;
      }
      const changes = buildBody(values);
      const focused = document.activeElement;
      if (statusNode) statusNode.textContent = "Saving task…";
      setPending(true);
      try {
        const response = await fetch(`/api/tasks/${encodeURIComponent(taskId)}`, {
          method: "PATCH",
          mode: "same-origin",
          redirect: "error",
          headers: { "Content-Type": "application/json", Accept: "application/json" },
          body: JSON.stringify(changes),
        });
        if (response.status === 200) {
          const updated = await readJson(response);
          if (updated && typeof updated === "object" &&
              isUuid(updated.id) && updated.id.toLowerCase() === taskId.toLowerCase()) {
            const result = updateRow(current?.row, taskId, updated, values);
            if (statusNode) statusNode.textContent = "Task updated.";
            if (listStatus) listStatus.textContent = `Task “${result?.name || values.name}” updated.`;
            closeDialog(editDialog);
            return;
          }
          leaving = true;
          if (statusNode) statusNode.textContent = "Task updated. Refreshing project…";
          closeDialog(editDialog);
          window.location.reload();
          return;
        }
        if (statusNode) statusNode.textContent = "";
        if (errorNode) errorNode.textContent = errorMessage(response.status);
        setPending(false);
        if (document.activeElement === document.body && focused && editForm.contains(focused)) focused.focus();
        return;
      } catch (_) {
        if (statusNode) statusNode.textContent = "";
        if (errorNode) errorNode.textContent = "Network error while saving the task. Check your connection and try again.";
        setPending(false);
        if (document.activeElement === document.body && focused && editForm.contains(focused)) focused.focus();
      }
    });
  }

  const taskDeleteDialog = document.querySelector("#task-delete-dialog");
  if (taskDeleteDialog) {
    const confirm = taskDeleteDialog.querySelector("[data-task-delete-confirm]");
    const force = taskDeleteDialog.querySelector("[data-task-delete-force]");
    const cancel = taskDeleteDialog.querySelector("[data-task-delete-cancel]");
    const statusNode = taskDeleteDialog.querySelector("[data-task-delete-status]");
    const errorNode = taskDeleteDialog.querySelector("[data-task-delete-error]");
    const nameNode = taskDeleteDialog.querySelector("[data-task-delete-name]");
    let pending = false;
    let forceMode = false;
    let leaving = false;
    let current = null;

    function reset() {
      pending = false;
      forceMode = false;
      leaving = false;
      taskDeleteDialog.removeAttribute("aria-busy");
      if (confirm) {
        confirm.hidden = false;
        confirm.disabled = false;
      }
      if (force) {
        force.hidden = true;
        force.disabled = false;
      }
      if (cancel) cancel.disabled = false;
      if (statusNode) statusNode.textContent = "";
      if (errorNode) errorNode.textContent = "";
      current = null;
    }

    function setPending(value) {
      pending = value;
      if (value) taskDeleteDialog.setAttribute("aria-busy", "true");
      else taskDeleteDialog.removeAttribute("aria-busy");
      if (cancel) cancel.disabled = value;
      if (confirm) confirm.disabled = value;
      if (force) force.disabled = value;
    }

    function restoreControls() {
      pending = false;
      taskDeleteDialog.removeAttribute("aria-busy");
      if (cancel) cancel.disabled = false;
      if (confirm) confirm.disabled = false;
      if (force) force.disabled = false;
    }

    function errorMessage(statusCode, usedForce) {
      if (statusCode === 403) return "You are not allowed to delete this task.";
      if (statusCode === 404) return "This task no longer exists. Reload the project page to refresh the list.";
      if (usedForce) return "The task could not be stopped, so it was not deleted. Try again.";
      return "The server could not delete this task. Try again.";
    }

    document.addEventListener("click", (event) => {
      const button = event.target && typeof event.target.closest === "function"
        ? event.target.closest("[data-task-delete-open]")
        : null;
      if (!button) return;
      const taskId = button.dataset.taskId || "";
      if (!isUuid(taskId)) return;
      reset();
      current = {
        taskId,
        name: button.dataset.taskName || "",
        row: button.closest("tr[data-task-id]"),
      };
      if (nameNode) nameNode.textContent = current.name || "this task";
      openDialog(taskDeleteDialog);
    });
    cancel?.addEventListener("click", () => {
      if (!pending) closeDialog(taskDeleteDialog);
    });
    taskDeleteDialog.addEventListener("cancel", (event) => {
      if (pending) event.preventDefault();
    });
    taskDeleteDialog.addEventListener("close", reset);

    async function deleteTask(usedForce) {
      if (pending || !current) return;
      const taskId = current.taskId;
      if (errorNode) errorNode.textContent = "";
      if (statusNode) {
        statusNode.textContent = usedForce
          ? "Stopping task and deleting…"
          : "Deleting task…";
      }
      setPending(true);
      try {
        const query = usedForce ? "?force=true" : "";
        const response = await fetch(`/api/tasks/${encodeURIComponent(taskId)}${query}`, {
          method: "DELETE",
          mode: "same-origin",
          redirect: "error",
          headers: { Accept: "application/json" },
        });
        if (response.status === 204) {
          leaving = true;
          if (statusNode) statusNode.textContent = "Task deleted. Refreshing project…";
          window.location.reload();
          return;
        }
        const body = await readJson(response);
        if (response.status === 409 && !usedForce) {
          forceMode = true;
          if (confirm) confirm.hidden = true;
          if (force) force.hidden = false;
          restoreControls();
          if (statusNode) statusNode.textContent = "";
          const detail = typeof body?.detail === "string" ? body.detail.trim() : "";
          const taskStatus = typeof body?.task_status === "string" ? body.task_status.trim() : "";
          let message = "This task has active work and cannot be deleted. Stop it first or use the button below.";
          if (taskStatus) message += ` Task status: ${taskStatus}.`;
          if (detail) message += ` ${detail}`;
          if (errorNode) errorNode.textContent = message;
          if (force) force.focus();
          return;
        }
        if (statusNode) statusNode.textContent = "";
        if (errorNode) errorNode.textContent = errorMessage(response.status, usedForce);
        restoreControls();
        const active = usedForce && forceMode ? force : confirm;
        if (active && !active.hidden) active.focus();
      } catch (_) {
        if (statusNode) statusNode.textContent = "";
        if (errorNode) errorNode.textContent = "Network error while deleting the task. Check your connection and try again.";
        restoreControls();
        const active = usedForce && forceMode ? force : confirm;
        if (active && !active.hidden) active.focus();
      }
    }

    confirm?.addEventListener("click", () => {
      void deleteTask(false);
    });
    force?.addEventListener("click", () => {
      void deleteTask(true);
    });
  }
})();
