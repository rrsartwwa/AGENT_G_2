(() => {
  "use strict";

  const SESSION_ADMIN_KEY = "agw_ops_admin_jwt";
  const SESSION_RUNTIME_KEY = "agw_ops_runtime_jwt";
  const UUID_PATTERN =
    /^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/;

  const $ = (id) => document.getElementById(id);

  function logOutput(title, payload) {
    const out = $("output");
    const ts = new Date().toISOString();
    const formatted =
      typeof payload === "string" ? payload : JSON.stringify(payload, null, 2);
    out.textContent = `[${ts}] ${title}\n${formatted}\n\n${out.textContent}`;
  }

  function getAdminToken() {
    return ($("admin-token").value || sessionStorage.getItem(SESSION_ADMIN_KEY) || "").trim();
  }

  function getRuntimeToken() {
    return ($("runtime-token").value || sessionStorage.getItem(SESSION_RUNTIME_KEY) || "").trim();
  }

  function requireUuid(value, label) {
    const trimmed = value.trim();
    if (!UUID_PATTERN.test(trimmed)) {
      logOutput(`Validation error (${label})`, `Expected a valid UUID, got: "${trimmed}"`);
      return null;
    }
    return trimmed;
  }

  async function apiCall(method, path, token, bodyObj) {
    const headers = { Accept: "application/json" };
    if (token) {
      headers["Authorization"] = `Bearer ${token}`;
    }
    const init = { method, headers };
    if (bodyObj !== undefined) {
      headers["Content-Type"] = "application/json";
      init.body = JSON.stringify(bodyObj);
    }

    const t0 = performance.now();
    const resp = await fetch(path, init);
    const elapsedMs = Math.round(performance.now() - t0);
    const text = await resp.text();
    let parsed = text;
    try {
      parsed = JSON.parse(text);
    } catch (_) {
      // keep raw text
    }
    return { status: resp.status, ok: resp.ok, elapsedMs, body: parsed };
  }

  function setBadge(id, text, state) {
    const el = $(id);
    el.textContent = text;
    el.className = `badge ${state === "ok" ? "badge-ok" : state === "err" ? "badge-err" : "badge-muted"}`;
  }

  async function checkHealth() {
    try {
      const adminRes = await apiCall("GET", "/api/admin/health/ready", "");
      setBadge(
        "badge-admin",
        `Admin: ${adminRes.ok ? "READY" : `HTTP ${adminRes.status}`}`,
        adminRes.ok ? "ok" : "err"
      );
      logOutput(`GET /api/admin/health/ready (${adminRes.status}, ${adminRes.elapsedMs}ms)`, adminRes.body);
    } catch (err) {
      setBadge("badge-admin", "Admin: UNREACHABLE", "err");
      logOutput("Admin health error", String(err));
    }

    try {
      const rtRes = await apiCall("GET", "/api/runtime/health/ready", "");
      if (rtRes.status === 503 && rtRes.body && rtRes.body.error === "runtime_upstream_disabled") {
        setBadge("badge-runtime", "Runtime RO: disabled", "muted");
      } else {
        setBadge(
          "badge-runtime",
          `Runtime RO: ${rtRes.ok ? "READY" : `HTTP ${rtRes.status}`}`,
          rtRes.ok ? "ok" : "err"
        );
      }
      logOutput(`GET /api/runtime/health/ready (${rtRes.status}, ${rtRes.elapsedMs}ms)`, rtRes.body);
    } catch (err) {
      setBadge("badge-runtime", "Runtime RO: UNREACHABLE", "err");
      logOutput("Runtime health error", String(err));
    }
  }

  function makeTextCell(text) {
    const td = document.createElement("td");
    td.textContent = text;
    return td;
  }

  function renderQueueEmpty(message) {
    const tbody = $("queue-tbody");
    const tr = document.createElement("tr");
    const td = document.createElement("td");
    td.colSpan = 9;
    td.className = "hint";
    td.textContent = message;
    tr.appendChild(td);
    tbody.replaceChildren(tr);
  }

  function renderQueueRows(items) {
    const tbody = $("queue-tbody");
    if (!Array.isArray(items) || items.length === 0) {
      renderQueueEmpty("No executions matching the selected status.");
      return;
    }
    const fragment = document.createDocumentFragment();
    for (const item of items) {
      const tr = document.createElement("tr");
      tr.appendChild(makeTextCell(String(item.created_at || "")));
      tr.appendChild(makeTextCell(String(item.status || "")));
      tr.appendChild(makeTextCell(String(item.tool || "")));
      tr.appendChild(makeTextCell(String(item.task_id || "")));
      tr.appendChild(makeTextCell(String(item.execution_id || "")));
      tr.appendChild(makeTextCell(String(item.estimated_cost ?? "")));
      tr.appendChild(
        makeTextCell(
          item.request_payload_preview ? String(item.request_payload_preview) : "-"
        )
      );
      tr.appendChild(makeTextCell(item.last_error ? String(item.last_error) : "-"));

      const actionTd = document.createElement("td");
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "btn-secondary btn-sm";
      if (item.status === "AWAITING_APPROVAL") {
        btn.textContent = "Fill HitL";
        btn.addEventListener("click", () => {
          $("hitl-task-id").value = String(item.task_id || "");
          $("hitl-exec-id").value = String(item.execution_id || "");
          $("hitl-reason").focus();
          logOutput("Prefilled HitL form", {
            task_id: item.task_id,
            execution_id: item.execution_id,
            tool: item.tool,
          });
        });
      } else {
        btn.textContent = "Fill Resolve";
        btn.addEventListener("click", () => {
          $("admin-task-id").value = String(item.task_id || "");
          $("resolve-exec-id").value = String(item.execution_id || "");
          $("resolve-reason").focus();
          logOutput("Prefilled Resolve form", {
            task_id: item.task_id,
            execution_id: item.execution_id,
            tool: item.tool,
          });
        });
      }
      actionTd.appendChild(btn);
      tr.appendChild(actionTd);
      fragment.appendChild(tr);
    }
    tbody.replaceChildren(fragment);
  }

  async function loadPendingQueue() {
    const token = getAdminToken();
    if (!token) {
      logOutput("Missing Admin JWT", "Paste an Admin Bearer JWT in section 1.");
      return;
    }
    const status = $("queue-status").value;
    const rawLimit = $("queue-limit").value.trim();
    const limitNum = Number(rawLimit);
    if (!Number.isInteger(limitNum) || limitNum < 1 || limitNum > 100) {
      logOutput("Validation error (limit)", "Limit must be an integer between 1 and 100.");
      return;
    }
    const query = new URLSearchParams({ status, limit: String(limitNum) }).toString();
    const res = await apiCall("GET", `/api/admin/admin/executions?${query}`, token);
    logOutput(
      `GET /admin/executions?${query} (HTTP ${res.status}, ${res.elapsedMs}ms)`,
      res.body
    );
    if (res.ok && res.body && Array.isArray(res.body.executions)) {
      renderQueueRows(res.body.executions);
    } else {
      renderQueueEmpty(`Queue request failed (HTTP ${res.status}).`);
    }
  }

  async function decideHitl(approve) {
    const taskId = requireUuid($("hitl-task-id").value, "Task ID");
    const execId = requireUuid($("hitl-exec-id").value, "Execution ID");
    if (!taskId || !execId) return;
    const token = getAdminToken();
    if (!token) {
      logOutput("Missing Admin JWT", "Paste an Admin Bearer JWT in section 1.");
      return;
    }
    const reason = $("hitl-reason").value.trim();
    const action = approve ? "approve" : "reject";
    const res = await apiCall(
      "POST",
      `/api/admin/admin/tasks/${taskId}/executions/${execId}/${action}`,
      token,
      reason ? { reason } : {}
    );
    logOutput(`POST .../${action} (HTTP ${res.status}, ${res.elapsedMs}ms)`, res.body);
  }

  async function adminCancelTask() {
    const taskId = requireUuid($("admin-task-id").value, "Task ID");
    if (!taskId) return;
    const token = getAdminToken();
    if (!token) {
      logOutput("Missing Admin JWT", "Paste an Admin Bearer JWT in section 1.");
      return;
    }
    const res = await apiCall("POST", `/api/admin/admin/tasks/${taskId}/cancel`, token, {});
    logOutput(`POST .../cancel (HTTP ${res.status}, ${res.elapsedMs}ms)`, res.body);
  }

  async function adminResolveExecution() {
    const taskId = requireUuid($("admin-task-id").value, "Task ID");
    const execId = requireUuid($("resolve-exec-id").value, "Execution ID");
    if (!taskId || !execId) return;
    const token = getAdminToken();
    if (!token) {
      logOutput("Missing Admin JWT", "Paste an Admin Bearer JWT in section 1.");
      return;
    }
    const payload = {
      outcome: $("resolve-outcome").value,
      reason: $("resolve-reason").value.trim() || "operator_resolved",
    };
    const rawResult = $("resolve-result").value.trim();
    if (rawResult) {
      try {
        payload.result = JSON.parse(rawResult);
      } catch (err) {
        logOutput("Invalid Result JSON", String(err));
        return;
      }
    }
    const res = await apiCall(
      "POST",
      `/api/admin/admin/tasks/${taskId}/executions/${execId}/resolve`,
      token,
      payload
    );
    logOutput(`POST .../resolve (HTTP ${res.status}, ${res.elapsedMs}ms)`, res.body);
  }

  async function inspectTask() {
    const taskId = requireUuid($("inspect-task-id").value, "Task ID");
    if (!taskId) return;
    const res = await apiCall("GET", `/api/runtime/tasks/${taskId}`, getRuntimeToken());
    logOutput(`GET /tasks/${taskId} (HTTP ${res.status}, ${res.elapsedMs}ms)`, res.body);
  }

  async function inspectExecution() {
    const taskId = requireUuid($("inspect-task-id").value, "Task ID");
    const execId = requireUuid($("inspect-exec-id").value, "Execution ID");
    if (!taskId || !execId) return;
    const res = await apiCall(
      "GET",
      `/api/runtime/tasks/${taskId}/executions/${execId}`,
      getRuntimeToken()
    );
    logOutput(`GET /executions/${execId} (HTTP ${res.status}, ${res.elapsedMs}ms)`, res.body);
  }

  async function inspectAudit() {
    const res = await apiCall("GET", "/api/runtime/audit?limit=25", getRuntimeToken());
    logOutput(`GET /audit?limit=25 (HTTP ${res.status}, ${res.elapsedMs}ms)`, res.body);
  }

  function init() {
    $("admin-token").value = sessionStorage.getItem(SESSION_ADMIN_KEY) || "";
    $("runtime-token").value = sessionStorage.getItem(SESSION_RUNTIME_KEY) || "";

    $("btn-save-session").addEventListener("click", () => {
      sessionStorage.setItem(SESSION_ADMIN_KEY, $("admin-token").value.trim());
      sessionStorage.setItem(SESSION_RUNTIME_KEY, $("runtime-token").value.trim());
      logOutput("Session saved", "Tokens stored in browser sessionStorage only.");
    });

    $("btn-clear-session").addEventListener("click", () => {
      sessionStorage.removeItem(SESSION_ADMIN_KEY);
      sessionStorage.removeItem(SESSION_RUNTIME_KEY);
      $("admin-token").value = "";
      $("runtime-token").value = "";
      logOutput("Session cleared", "All tokens removed from sessionStorage.");
    });

    $("btn-check-health").addEventListener("click", checkHealth);
    $("btn-load-queue").addEventListener("click", loadPendingQueue);
    $("btn-approve").addEventListener("click", () => decideHitl(true));
    $("btn-reject").addEventListener("click", () => decideHitl(false));
    $("btn-cancel-task").addEventListener("click", adminCancelTask);
    $("btn-resolve-exec").addEventListener("click", adminResolveExecution);
    $("btn-get-task").addEventListener("click", inspectTask);
    $("btn-get-exec").addEventListener("click", inspectExecution);
    $("btn-get-audit").addEventListener("click", inspectAudit);
    $("btn-clear-log").addEventListener("click", () => {
      $("output").textContent = "Cleared.";
    });
  }

  document.addEventListener("DOMContentLoaded", init);
})();
