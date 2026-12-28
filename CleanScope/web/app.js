// 净界 CleanScope 网页端：调用同源 FastAPI 接口，token 存 localStorage。
const STATUS_LABELS = {
  pending: "待扫描", scanning: "扫描中", stopped: "已停止",
  completed: "已完成", abnormal: "异常", deleted: "已删除",
};
const VERIFY_LABELS = { pending: "未复验", passed: "通过", failed: "不通过" };
const CATEGORY_LABELS = {
  id_card: "身份证", phone: "手机号", bank_card: "银行卡", secret_key: "密钥",
};
const ROLE_LABELS = { ordinary: "普通用户", sec_admin: "安全管理员", sys_admin: "系统管理员" };

const state = { token: null, user: null, selectedId: null, tasks: [], detail: null };

const $ = (id) => document.getElementById(id);

// ---------------- 接口封装 ----------------
async function api(method, path, body) {
  const opt = { method, headers: { "Content-Type": "application/json" } };
  if (state.token) opt.headers.Authorization = "Bearer " + state.token;
  if (body !== undefined) opt.body = JSON.stringify(body);
  const resp = await fetch("/api" + path, opt);
  let data = null;
  try { data = await resp.json(); } catch (_) { /* 空响应 */ }
  if (!resp.ok || (data && data.code !== 0)) {
    throw new Error((data && data.message) || ("HTTP " + resp.status));
  }
  return data ? data.data : null;
}

// ---------------- 登录 / 注册 ----------------
let authMode = "login";

function switchMode(mode) {
  authMode = mode;
  document.querySelectorAll(".tab").forEach((t) => t.classList.toggle("active", t.dataset.mode === mode));
  $("loginTitle").textContent = mode === "login" ? "登录" : "注册新账号";
  $("authBtn").textContent = mode === "login" ? "登录" : "注册";
  $("authMsg").textContent = "";
}

async function authenticate() {
  const username = $("username").value.trim();
  const password = $("password").value;
  $("authMsg").textContent = "";
  if (!username || !password) { $("authMsg").textContent = "请填写账号与口令"; return; }
  try {
    if (authMode === "register") {
      await api("POST", "/auth/register", { username, password });
      $("authMsg").style.color = "var(--ok)";
      $("authMsg").textContent = "注册成功，请点击登录。";
      switchMode("login");
      return;
    }
    const data = await api("POST", "/auth/login", { username, password });
    state.token = data.access_token;
    state.user = data.user;
    localStorage.setItem("cs_token", state.token);
    localStorage.setItem("cs_user", JSON.stringify(state.user));
    enterApp();
  } catch (e) {
    $("authMsg").style.color = "var(--danger)";
    $("authMsg").textContent = e.message;
  }
}

function logout() {
  api("POST", "/auth/logout").catch(() => {});
  state.token = null; state.user = null; state.selectedId = null; state.tasks = [];
  localStorage.removeItem("cs_token");
  localStorage.removeItem("cs_user");
  $("appView").classList.add("hidden");
  $("loginView").classList.remove("hidden");
  $("userLabel").textContent = "";
}

// ---------------- 主界面 ----------------
function enterApp() {
  $("loginView").classList.add("hidden");
  $("appView").classList.remove("hidden");
  $("userLabel").textContent = `${state.user.username}（${ROLE_LABELS[state.user.role] || state.user.role}）`;
  loadTasks();
}

async function loadTasks() {
  try {
    const data = await api("GET", "/tasks?page=1&page_size=50");
    state.tasks = data.items || [];
    renderTasks();
    if (state.selectedId == null && state.tasks.length) state.selectedId = state.tasks[0].id;
    await loadDetail();
  } catch (e) {
    if (String(e.message).includes("401")) { logout(); }
  }
}

function renderTasks() {
  const body = $("taskBody");
  body.innerHTML = "";
  state.tasks.forEach((t) => {
    const tr = document.createElement("tr");
    if (t.id === state.selectedId) tr.style.background = "#eff6ff";
    tr.onclick = () => selectTask(t.id);
    tr.innerHTML = `
      <td>${t.id}</td>
      <td>${escapeHtml(t.root_name)}</td>
      <td><span class="status-pill st-${t.status}">${STATUS_LABELS[t.status] || t.status}</span></td>
      <td>${t.progress}%</td>
      <td>${t.file_count}</td>
      <td>${VERIFY_LABELS[t.verify_status] || t.verify_status}</td>
      <td></td>`;
    body.appendChild(tr);
  });
  $("taskSummary").textContent = `共 ${state.tasks.length} 个任务`;
}

function selectTask(id) {
  state.selectedId = id;
  renderTasks();
  loadDetail();
}

async function loadDetail() {
  if (state.selectedId == null) { $("detailInfo").textContent = "未选择任务"; return; }
  try {
    state.detail = await api("GET", `/tasks/${state.selectedId}/detail`);
    renderDetail();
    await loadHits();
  } catch (e) {
    $("detailInfo").textContent = "详情加载失败：" + e.message;
  }
}

function renderDetail() {
  const d = state.detail;
  if (!d) return;
  const stats = Object.entries(d.category_stats || {})
    .map(([k, v]) => `${CATEGORY_LABELS[k] || k} ${v}`).join("；") || "-";
  $("detailInfo").innerHTML = `
    <div>根目录：<b>${escapeHtml(d.root_name)}</b></div>
    <div>状态：${STATUS_LABELS[d.status] || d.status}</div>
    <div>进度：${d.progress}%</div>
    <div>文件数 / 深度：${d.file_count} / ${d.depth}</div>
    <div>命中总数：${d.hit_total}</div>
    <div>命中类别数：${d.category_count}</div>
    <div>类别统计：${escapeHtml(stats)}</div>
    <div>异常文件数：${d.exception_count}</div>
    <div>断点位置：${d.checkpoint_index ?? "-"}</div>
    <div>副本可用：${d.copy_available ? "是" : "否"}</div>
    <div>复验结论：${VERIFY_LABELS[d.verify_status] || d.verify_status}</div>
    <div>创建时间：${d.created_at || "-"}</div>
    <div>完成时间：${d.finished_at || "-"}</div>`;
  $("stopBtn").disabled = d.status !== "scanning";
  $("resumeBtn").disabled = !(d.status === "stopped" || d.status === "abnormal");
  $("copyBtn").disabled = d.status !== "completed";
  $("verifyBtn").disabled = !(d.status === "completed" && (d.verify_status === "pending" || d.verify_status === "failed"));
  $("deleteBtn").disabled = !d;
}

async function loadHits() {
  if (state.selectedId == null) return;
  const data = await api("GET", `/tasks/${state.selectedId}/hits?page=1&page_size=50`);
  const body = $("hitBody");
  body.innerHTML = "";
  (data.items || []).forEach((h) => {
    const tr = document.createElement("tr");
    tr.innerHTML = `
      <td>${CATEGORY_LABELS[h.category] || h.category}</td>
      <td>${escapeHtml(h.file_path)}</td>
      <td>${escapeHtml(String(h.position))}</td>
      <td>${escapeHtml(h.masked_preview)}</td>
      <td>${h.rule_id ?? "-"}</td>`;
    body.appendChild(tr);
  });
  $("hitSummary").textContent = `共 ${data.total || 0} 条命中`;
}

// ---------------- 操作 ----------------
async function createTask() {
  const rootPath = $("rootPath").value.trim();
  if (!rootPath) { alert("请填写待扫描目录"); return; }
  try {
    const t = await api("POST", "/tasks", { root_path: rootPath });
    state.selectedId = t.id;
    $("rootPath").value = "";
    await loadTasks();
    alert(`任务 ${t.id} 已提交，扫描在后台执行。`);
  } catch (e) { alert("创建失败：" + e.message); }
}

async function act(fn, okMsg) {
  if (state.selectedId == null) { alert("请先选择任务"); return; }
  try {
    await fn(state.selectedId);
    if (okMsg) alert(okMsg);
    await loadTasks();
  } catch (e) { alert("操作失败：" + e.message); }
}

const stopTask = () => act((id) => api("POST", `/tasks/${id}/stop`), "已停止并记录断点。");
const resumeTask = () => act((id) => api("POST", `/tasks/${id}/resume`), "已续扫。");
const deleteTask = () => {
  if (!confirm("删除后命中记录与中间结果将一并清除，是否继续？")) return;
  act(async (id) => {
    const r = await api("DELETE", `/tasks/${id}`);
    state.selectedId = null;
    alert(r.message || "任务已删除");
  });
};
const maskedCopy = () => act(async (id) => {
  const r = await api("POST", `/tasks/${id}/masked-copy`);
  alert(`副本目录：${r.copy_dir}\n文件数：${r.file_count}，跳过：${r.skipped}，复验状态：${r.verify_status}`);
}, "");
const verifyCopy = () => act(async (id) => {
  const r = await api("GET", `/tasks/${id}/copy-verify`);
  alert(`复验：${VERIFY_LABELS[r.verify_status] || r.verify_status}\n检出数：${r.hit_count ?? "复用历史结论"}\n${r.message}`);
}, "");

// ---------------- 工具 ----------------
function escapeHtml(s) {
  return String(s ?? "").replace(/[&<>"']/g, (c) => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
  }[c]));
}

// ---------------- 绑定与启动 ----------------
document.querySelectorAll(".tab").forEach((t) => t.onclick = () => switchMode(t.dataset.mode));
$("authBtn").onclick = authenticate;
$("logoutBtn").onclick = logout;
$("createBtn").onclick = createTask;
$("refreshBtn").onclick = loadTasks;
$("stopBtn").onclick = stopTask;
$("resumeBtn").onclick = resumeTask;
$("deleteBtn").onclick = deleteTask;
$("copyBtn").onclick = maskedCopy;
$("verifyBtn").onclick = verifyCopy;

(function init() {
  const token = localStorage.getItem("cs_token");
  const user = localStorage.getItem("cs_user");
  if (token && user) {
    state.token = token;
    state.user = JSON.parse(user);
    enterApp();
  }
  setInterval(loadTasks, 5000);
})();
