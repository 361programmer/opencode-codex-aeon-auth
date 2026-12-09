"use strict"

let csrfToken = ""
let activeTab = "file"
let pendingFileText = ""

const $ = (id) => document.getElementById(id)

function showToast(message, kind = "ok") {
  const area = $("toast-area")
  const item = document.createElement("div")
  item.className = `toast ${kind === "err" ? "toast-err" : "toast-ok"}`
  item.textContent = String(message || "")
  area.appendChild(item)
  setTimeout(() => {
    item.remove()
  }, 4200)
}

async function apiFetch(url, options = {}) {
  const headers = new Headers(options.headers || {})
  const method = (options.method || "GET").toUpperCase()
  if (method !== "GET" && method !== "HEAD" && csrfToken) {
    headers.set("X-CSRF-Token", csrfToken)
  }
  const res = await fetch(url, {
    ...options,
    credentials: "same-origin",
    headers,
  })
  return res
}

function setLoggedInView(loggedIn) {
  if (loggedIn) {
    $("view-login").classList.add("hidden")
    $("view-main").classList.remove("hidden")
    $("btn-logout").classList.remove("hidden")
    $("ep-base").textContent = `${window.location.origin}/v1`
  } else {
    $("view-main").classList.add("hidden")
    $("btn-logout").classList.add("hidden")
    $("view-login").classList.remove("hidden")
  }
}

function renderStatus(data) {
  const pill = $("status-pill")
  const up = data?.upstream || {}
  if (up.signedIn) {
    pill.textContent = "已登录上游"
    pill.className = "pill pill-ok"
    $("acct-signed-in").textContent = up.owned ? "已导入（支持自动续期）" : "已导入（只读/无刷新令牌）"
    $("acct-email").textContent = up.emailMasked || "-"
    $("acct-id").textContent = up.accountId || "-"
    $("acct-plan").textContent = up.plan || "-"
    $("acct-expires").textContent = up.expires ? new Date(up.expires).toLocaleString() : "未知 / 长期"
  } else {
    pill.textContent = "未导入上游凭据"
    pill.className = "pill pill-warn"
    $("acct-signed-in").textContent = "未配置"
    $("acct-email").textContent = "-"
    $("acct-id").textContent = "-"
    $("acct-plan").textContent = "-"
    $("acct-expires").textContent = "-"
  }

  const opts = data?.options || {}
  $("opt-fast-mode").checked = Boolean(opts.fast_mode)
  $("opt-ultra-effort").checked = Boolean(opts.ultra_effort)
  $("opt-reasoning-summary").checked = opts.reasoning_summary !== false
  $("opt-warm-pool").checked = opts.warm_thread_pool !== false
}

function renderModels(list) {
  const select = $("test-model")
  select.replaceChildren()
  const items = Array.isArray(list) && list.length > 0 ? list : [{ id: "gpt-6.2-sol" }, { id: "gpt-6.2-astra" }]
  for (const m of items) {
    const opt = document.createElement("option")
    opt.value = m.id
    opt.textContent = m.id
    select.appendChild(opt)
  }
}

async function refreshAll() {
  const res = await apiFetch("/admin/status")
  if (res.status === 401) {
    csrfToken = ""
    setLoggedInView(false)
    return false
  }
  if (!res.ok) {
    const err = await res.json().catch(() => ({}))
    throw new Error(err?.error?.message || `HTTP ${res.status}`)
  }
  const data = await res.json()
  renderStatus(data)
  if (data?.upstream?.signedIn) {
    await loadModels().catch(() => {})
  } else {
    renderModels([])
  }
  return true
}

async function loadModels() {
  const res = await apiFetch("/v1/models")
  if (!res.ok) {
    renderModels([])
    return
  }
  const payload = await res.json()
  renderModels(payload?.data || [])
}

async function checkSession() {
  try {
    const res = await apiFetch("/ui/session")
    const data = await res.json()
    if (data?.authenticated && data?.csrfToken) {
      csrfToken = data.csrfToken
      setLoggedInView(true)
      await refreshAll()
      return
    }
  } catch {}

  setLoggedInView(false)
  const health = await apiFetch("/health").then((r) => r.json()).catch(() => null)
  const pill = $("status-pill")
  if (health?.ok) {
    pill.textContent = health.signedIn ? "网关在线（未登录控制台）" : "网关在线（待导入凭据）"
    pill.className = "pill pill-muted"
  } else {
    pill.textContent = "网关异常"
    pill.className = "pill pill-warn"
  }
}

function switchTab(tab) {
  activeTab = tab
  for (const btn of document.querySelectorAll(".tab")) {
    btn.classList.toggle("active", btn.dataset.tab === tab)
  }
  $("panel-file").classList.toggle("hidden", tab !== "file")
  $("panel-json").classList.toggle("hidden", tab !== "json")
  $("panel-token").classList.toggle("hidden", tab !== "token")
}

function handleSelectedFile(file) {
  if (!file) return
  if (file.size > 512 * 1024) {
    showToast("auth.json 文件过大（上限 512KB）", "err")
    return
  }
  const reader = new FileReader()
  reader.onload = () => {
    pendingFileText = String(reader.result || "")
    $("dropzone-label").textContent = `已读取文件：${file.name}（${file.size} 字节）`
  }
  reader.onerror = () => {
    showToast("读取本地文件失败", "err")
  }
  reader.readAsText(file, "utf-8")
}

function renderUsage(data) {
  const box = $("usage-box")
  const container = $("usage-windows")
  container.replaceChildren()
  if (data?.error) {
    $("usage-balance").textContent = `读取失败: ${data.error}`
    box.classList.remove("hidden")
    return
  }
  $("usage-balance").textContent = data?.balance ? `余额: ${data.balance}` : (data?.plan || "")
  const wins = Array.isArray(data?.windows) ? data.windows : []
  if (wins.length === 0) {
    const empty = document.createElement("div")
    empty.className = "muted"
    empty.textContent = "暂无窗口限额数据"
    container.appendChild(empty)
  } else {
    for (const w of wins) {
      const pct = Math.max(0, Math.min(100, Number(w.used || 0)))
      const row = document.createElement("div")
      row.className = "usage-row"

      const label = document.createElement("div")
      label.className = "usage-label"
      const left = document.createElement("span")
      left.textContent = `${w.name || "window"} 已用`
      const right = document.createElement("span")
      right.textContent = `${pct}%`
      label.append(left, right)

      const track = document.createElement("div")
      track.className = "bar-track"
      const fill = document.createElement("div")
      fill.className = "bar-fill"
      fill.style.width = `${pct}%`
      track.appendChild(fill)

      row.append(label, track)
      container.appendChild(row)
    }
  }
  box.classList.remove("hidden")
}

async function runModelTest(e) {
  e.preventDefault()
  const model = $("test-model").value || "gpt-6.2-sol"
  const protocol = $("test-protocol").value
  const tier = $("test-tier").value
  const prompt = $("test-prompt").value.trim()
  if (!prompt) {
    showToast("请输入测试提示词", "err")
    return
  }

  const btn = $("btn-run-test")
  const out = $("test-output")
  const meta = $("test-meta")
  btn.disabled = true
  out.textContent = "请求发送中..."
  meta.textContent = ""

  const headers = { "Content-Type": "application/json" }
  if (tier) headers["X-Codex-Service-Tier"] = tier

  let url = "/v1/responses"
  let payload = { model, input: prompt, stream: false }
  if (protocol === "chat") {
    url = "/v1/chat/completions"
    payload = { model, messages: [{ role: "user", content: prompt }], stream: false }
  } else if (protocol === "anthropic") {
    url = "/v1/messages"
    payload = { model, max_tokens: 1024, messages: [{ role: "user", content: prompt }], stream: false }
  }

  const started = performance.now()
  try {
    const res = await apiFetch(url, {
      method: "POST",
      headers,
      body: JSON.stringify(payload),
    })
    const text = await res.text()
    const elapsed = Math.round(performance.now() - started)
    meta.textContent = `HTTP ${res.status} · ${elapsed} ms`
    try {
      const parsed = JSON.parse(text)
      out.textContent = JSON.stringify(parsed, null, 2)
    } catch {
      out.textContent = text
    }
  } catch (err) {
    out.textContent = `请求失败: ${err?.message || String(err)}`
  } finally {
    btn.disabled = false
  }
}

document.addEventListener("DOMContentLoaded", () => {
  for (const btn of document.querySelectorAll(".tab")) {
    btn.addEventListener("click", () => switchTab(btn.dataset.tab))
  }

  const dropzone = $("dropzone")
  dropzone.addEventListener("dragover", (e) => {
    e.preventDefault()
    dropzone.classList.add("dragover")
  })
  dropzone.addEventListener("dragleave", () => dropzone.classList.remove("dragover"))
  dropzone.addEventListener("drop", (e) => {
    e.preventDefault()
    dropzone.classList.remove("dragover")
    handleSelectedFile(e.dataTransfer?.files?.[0])
  })
  $("auth-file-input").addEventListener("change", (e) => {
    handleSelectedFile(e.target?.files?.[0])
  })

  $("login-form").addEventListener("submit", async (e) => {
    e.preventDefault()
    const apiKey = $("login-key").value.trim()
    if (!apiKey) return
    const btn = $("btn-login")
    btn.disabled = true
    try {
      const res = await fetch("/ui/login", {
        method: "POST",
        credentials: "same-origin",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ apiKey }),
      })
      const data = await res.json().catch(() => ({}))
      if (!res.ok) {
        showToast(data?.error?.message || `登录失败 (HTTP ${res.status})`, "err")
        return
      }
      $("login-key").value = ""
      csrfToken = data.csrfToken || ""
      setLoggedInView(true)
      await refreshAll()
      showToast("登录成功", "ok")
    } catch (err) {
      showToast(err?.message || "网络错误", "err")
    } finally {
      btn.disabled = false
    }
  })

  $("btn-logout").addEventListener("click", async () => {
    await apiFetch("/ui/logout", { method: "POST" }).catch(() => {})
    csrfToken = ""
    pendingFileText = ""
    setLoggedInView(false)
    showToast("已安全退出", "ok")
  })

  $("btn-refresh-status").addEventListener("click", async () => {
    try {
      await refreshAll()
      showToast("状态已刷新", "ok")
    } catch (err) {
      showToast(err?.message || "刷新失败", "err")
    }
  })

  $("import-form").addEventListener("submit", async (e) => {
    e.preventDefault()
    let body = null
    if (activeTab === "file") {
      if (!pendingFileText.trim()) {
        showToast("请先选择或拖拽 auth.json 文件", "err")
        return
      }
      body = { authJson: pendingFileText }
    } else if (activeTab === "json") {
      const txt = $("import-json-text").value.trim()
      if (!txt) {
        showToast("请粘贴 auth.json 内容", "err")
        return
      }
      body = { authJson: txt }
    } else {
      const tok = $("import-token-text").value.trim()
      if (!tok) {
        showToast("请粘贴 Access Token", "err")
        return
      }
      body = { accessToken: tok }
    }

    const btn = $("btn-import")
    btn.disabled = true
    try {
      const res = await apiFetch("/admin/auth/import", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
      })
      const data = await res.json().catch(() => ({}))
      if (!res.ok) {
        showToast(data?.error?.message || `导入失败 (HTTP ${res.status})`, "err")
        return
      }
      $("import-json-text").value = ""
      $("import-token-text").value = ""
      pendingFileText = ""
      $("dropzone-label").textContent = "点击选择本地 auth.json 或拖拽文件到此区域"
      await refreshAll()
      showToast("凭据验证并导入成功", "ok")
    } catch (err) {
      showToast(err?.message || "导入失败", "err")
    } finally {
      btn.disabled = false
    }
  })

  $("btn-usage").addEventListener("click", async () => {
    const btn = $("btn-usage")
    btn.disabled = true
    try {
      const res = await apiFetch("/admin/auth/usage")
      const data = await res.json().catch(() => ({}))
      if (!res.ok) {
        showToast(data?.error?.message || "读取额度失败", "err")
        return
      }
      renderUsage(data)
    } catch (err) {
      showToast(err?.message || "读取额度失败", "err")
    } finally {
      btn.disabled = false
    }
  })

  $("options-form").addEventListener("submit", async (e) => {
    e.preventDefault()
    const btn = $("btn-save-options")
    btn.disabled = true
    try {
      const res = await apiFetch("/admin/options", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          fast_mode: $("opt-fast-mode").checked,
          ultra_effort: $("opt-ultra-effort").checked,
          reasoning_summary: $("opt-reasoning-summary").checked,
          warm_thread_pool: $("opt-warm-pool").checked,
        }),
      })
      const data = await res.json().catch(() => ({}))
      if (!res.ok) {
        showToast(data?.error?.message || "保存失败", "err")
        return
      }
      showToast("网关选项已保存", "ok")
    } catch (err) {
      showToast(err?.message || "保存失败", "err")
    } finally {
      btn.disabled = false
    }
  })

  $("btn-load-models").addEventListener("click", async () => {
    await loadModels()
    showToast("模型列表已更新", "ok")
  })

  $("test-form").addEventListener("submit", runModelTest)

  checkSession()
})
