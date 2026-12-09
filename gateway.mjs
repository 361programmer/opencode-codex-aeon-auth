import crypto from "node:crypto"
import fs from "node:fs"
import http from "node:http"
import os from "node:os"
import path from "node:path"
import { Readable } from "node:stream"
import { fileURLToPath } from "node:url"
import { CodexAeonPlugin } from "./index.mjs"
import { listLiveModels } from "./lib/aeon-client.mjs"
import { parseCodexAuthText, resolveUpstreamCredential } from "./lib/auth.mjs"
import { PROVIDER_ID } from "./lib/constants.mjs"

const HERE = path.dirname(fileURLToPath(import.meta.url))
const UI_DIR = path.join(HERE, "ui")

const DEFAULT_HOST = "127.0.0.1"
const DEFAULT_PORT = 14327
const MAX_BODY_BYTES = 32 * 1024 * 1024
const VIRTUAL_ORIGIN = "https://codex-cloud-backend.chatgpt.com"
const SESSION_TTL_MS = 12 * 60 * 60 * 1000
const LOGIN_RATE_LIMIT = { windowMs: 60_000, max: 20 }
const API_RATE_LIMIT = { windowMs: 60_000, max: 300 }
const MAX_RECENT_STATS = 100
const MAX_ERROR_LOGS = 100

const CSP_POLICY = [
  "default-src 'none'",
  "script-src 'self'",
  "style-src 'self'",
  "img-src 'self' data:",
  "connect-src 'self'",
  "form-action 'self'",
  "base-uri 'none'",
  "frame-ancestors 'none'",
].join("; ")

const SECURITY_HEADERS = Object.freeze({
  "Content-Security-Policy": CSP_POLICY,
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "DENY",
  "Referrer-Policy": "no-referrer",
  "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
  "Cache-Control": "no-store",
})

const UI_ASSETS = Object.freeze({
  "/": { file: path.join(UI_DIR, "index.html"), contentType: "text/html; charset=utf-8" },
  "/ui/index.html": { file: path.join(UI_DIR, "index.html"), contentType: "text/html; charset=utf-8" },
  "/ui/app.css": { file: path.join(UI_DIR, "app.css"), contentType: "text/css; charset=utf-8" },
  "/ui/app.js": { file: path.join(UI_DIR, "app.js"), contentType: "application/javascript; charset=utf-8" },
})

export function defaultStatePath() {
  if (process.env.GATEWAY_STATE_PATH?.trim()) {
    return path.resolve(process.env.GATEWAY_STATE_PATH.trim())
  }
  return path.join(os.homedir(), ".config", "opencode-codex-aeon-auth", "gateway-state.json")
}

export function generateApiKey(prefix = "ocae") {
  return `${prefix}_${crypto.randomBytes(24).toString("hex")}`
}

export function maskSecret(secret) {
  const s = String(secret || "")
  if (s.length <= 10) return s ? `${s.slice(0, 3)}...` : ""
  return `${s.slice(0, 6)}...${s.slice(-4)}`
}

export function maskEmail(email) {
  const s = String(email || "").trim()
  const at = s.indexOf("@")
  if (at <= 0) return s ? "***" : ""
  const local = s.slice(0, at)
  const domain = s.slice(at + 1)
  const visible = local.length <= 2 ? local.slice(0, 1) : local.slice(0, 2)
  return `${visible}***@${domain}`
}

export function sanitizeErrorMessage(raw) {
  let s = String(raw || "").trim()
  if (!s) return ""
  s = s.replace(/\bBearer\s+[A-Za-z0-9._-]{12,}/gi, "Bearer [REDACTED]")
  s = s.replace(/\b(ocae_(?:key_)?[A-Za-z0-9]{8,}|sk-[A-Za-z0-9_-]{12,})\b/g, "[REDACTED_KEY]")
  s = s.replace(/\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}(?:\.[A-Za-z0-9_-]{4,})?/g, "[REDACTED_JWT]")
  return s.slice(0, 600)
}

function constantTimeMatch(provided, expected) {
  if (!provided || !expected || typeof provided !== "string" || typeof expected !== "string") {
    return false
  }
  const a = crypto.createHash("sha256").update(provided, "utf8").digest()
  const b = crypto.createHash("sha256").update(expected, "utf8").digest()
  return crypto.timingSafeEqual(a, b)
}

function parseBoolEnv(name, fallback) {
  const raw = process.env[name]
  if (raw == null || raw === "") return fallback
  const v = String(raw).trim().toLowerCase()
  if (v === "1" || v === "true" || v === "yes" || v === "on") return true
  if (v === "0" || v === "false" || v === "no" || v === "off") return false
  return fallback
}

function emptyAccountStats() {
  return {
    totalRequests: 0,
    successRequests: 0,
    errorRequests: 0,
    inputTokens: 0,
    cachedInputTokens: 0,
    outputTokens: 0,
    reasoningOutputTokens: 0,
    totalTokens: 0,
    totalLatencyMs: 0,
    lastUsedAt: null,
    lastModel: "",
    lastError: "",
  }
}

function emptyGlobalStats() {
  return {
    totalRequests: 0,
    successRequests: 0,
    errorRequests: 0,
    inputTokens: 0,
    cachedInputTokens: 0,
    outputTokens: 0,
    reasoningOutputTokens: 0,
    totalTokens: 0,
    totalLatencyMs: 0,
    byModel: {},
    recent: [],
    errorLogs: [],
  }
}

function normalizeUsageNumbers(raw) {
  if (!raw || typeof raw !== "object") {
    return {
      inputTokens: 0,
      cachedInputTokens: 0,
      outputTokens: 0,
      reasoningOutputTokens: 0,
      totalTokens: 0,
    }
  }
  const inputTokens = Number(raw.input_tokens ?? raw.prompt_tokens ?? raw.inputTokens ?? 0) || 0
  const cachedInputTokens =
    Number(
      raw.input_tokens_details?.cached_tokens ??
        raw.prompt_tokens_details?.cached_tokens ??
        raw.cache_read_input_tokens ??
        raw.cachedInputTokens ??
        0,
    ) || 0
  const outputTokens = Number(raw.output_tokens ?? raw.completion_tokens ?? raw.outputTokens ?? 0) || 0
  const reasoningOutputTokens =
    Number(
      raw.output_tokens_details?.reasoning_tokens ??
        raw.completion_tokens_details?.reasoning_tokens ??
        raw.reasoningOutputTokens ??
        0,
    ) || 0
  const totalTokens = Number(raw.total_tokens ?? raw.totalTokens ?? inputTokens + outputTokens) || 0
  return {
    inputTokens,
    cachedInputTokens,
    outputTokens,
    reasoningOutputTokens,
    totalTokens,
  }
}

class SlidingWindowRateLimiter {
  constructor({ windowMs, max, maxEntries = 2000 }) {
    this.windowMs = windowMs
    this.max = max
    this.maxEntries = maxEntries
    this.buckets = new Map()
  }

  consume(key) {
    const now = Date.now()
    if (this.buckets.size > this.maxEntries) {
      for (const [k, entry] of this.buckets) {
        if (entry.resetAt <= now) this.buckets.delete(k)
      }
      if (this.buckets.size > this.maxEntries) this.buckets.clear()
    }
    let entry = this.buckets.get(key)
    if (!entry || entry.resetAt <= now) {
      entry = { count: 0, resetAt: now + this.windowMs }
      this.buckets.set(key, entry)
    }
    entry.count += 1
    if (entry.count > this.max) {
      return { allowed: false, retryAfterSec: Math.max(1, Math.ceil((entry.resetAt - now) / 1000)) }
    }
    return { allowed: true, retryAfterSec: 0 }
  }
}

class SessionManager {
  constructor(ttlMs = SESSION_TTL_MS) {
    this.ttlMs = ttlMs
    this.sessions = new Map()
  }

  _prune() {
    const now = Date.now()
    for (const [id, sess] of this.sessions) {
      if (sess.expiresAt <= now) this.sessions.delete(id)
    }
  }

  create() {
    this._prune()
    const id = crypto.randomBytes(32).toString("hex")
    const csrfToken = crypto.randomBytes(24).toString("hex")
    const expiresAt = Date.now() + this.ttlMs
    const sess = { id, csrfToken, expiresAt }
    this.sessions.set(id, sess)
    return sess
  }

  get(id) {
    if (!id || typeof id !== "string") return null
    const sess = this.sessions.get(id)
    if (!sess) return null
    if (sess.expiresAt <= Date.now()) {
      this.sessions.delete(id)
      return null
    }
    return sess
  }

  destroy(id) {
    if (id) this.sessions.delete(id)
  }
}

function isHttpsRequest(req) {
  if (req.socket?.encrypted) return true
  const proto = String(req.headers["x-forwarded-proto"] || "").split(",")[0].trim().toLowerCase()
  return proto === "https"
}

function parseCookies(req) {
  const raw = req.headers.cookie
  const out = Object.create(null)
  if (!raw || typeof raw !== "string") return out
  for (const part of raw.split(";")) {
    const idx = part.indexOf("=")
    if (idx <= 0) continue
    const k = part.slice(0, idx).trim()
    const v = part.slice(idx + 1).trim()
    if (k && v) out[k] = v
  }
  return out
}

function buildSessionCookie(req, value, maxAgeSec) {
  const https = isHttpsRequest(req)
  const name = https ? "__Host-ocae_sid" : "ocae_sid"
  const attrs = [
    `${name}=${value}`,
    "Path=/",
    "HttpOnly",
    "SameSite=Strict",
    `Max-Age=${maxAgeSec}`,
  ]
  if (https) {
    attrs.push("Secure")
  }
  // TODO(security): when accessed directly over HTTP (without TLS reverse proxy), browsers reject Secure cookies;
  // deploy behind an HTTPS reverse proxy in production so __Host- + Secure is always enforced.
  return attrs.join("; ")
}

function getSessionCookieValue(req) {
  const cookies = parseCookies(req)
  return cookies["__Host-ocae_sid"] || cookies.ocae_sid || ""
}

function getClientIp(req) {
  return String(req.socket?.remoteAddress || "unknown")
}

function summarizeIncomingPayload(targetPath, body) {
  if (!body || typeof body !== "object") return { path: targetPath }
  const extraTools = Array.isArray(body.input)
    ? body.input.filter((it) => it && it.type === "additional_tools").flatMap((it) => (Array.isArray(it.tools) ? it.tools : [it]))
    : []
  const rawTools = [...(Array.isArray(body.tools) ? body.tools : []), ...extraTools]
  const tools = rawTools.slice(0, 60).map((t) => {
    if (!t || typeof t !== "object") return { type: typeof t }
    if (Array.isArray(t.tools)) {
      return {
        type: t.type || "namespace",
        name: String(t.name || ""),
        children: t.tools.slice(0, 20).map((c) => String(c?.name || c?.function?.name || c?.type || "")),
      }
    }
    return {
      type: String(t.type || ""),
      name: String(t.name || t.function?.name || ""),
      hasParams: Boolean(t.parameters || t.input_schema || t.function?.parameters),
    }
  })

  const inputItems = Array.isArray(body.input)
    ? body.input.slice(0, 40).map((it) => ({
        type: String(it?.type || ""),
        role: String(it?.role || ""),
        name: String(it?.name || ""),
      }))
    : Array.isArray(body.messages)
      ? body.messages.slice(0, 40).map((m) => ({
          role: String(m?.role || ""),
          contentTypes: Array.isArray(m?.content) ? m.content.map((p) => String(p?.type || typeof p)) : [typeof m?.content],
        }))
      : [{ type: typeof body.input }]

  return {
    at: new Date().toISOString(),
    path: targetPath,
    model: String(body.model || ""),
    stream: body.stream === true,
    hasInstructions: Boolean(body.instructions || body.system),
    previousResponseId: Boolean(body.previous_response_id),
    toolChoice: body.tool_choice ?? null,
    toolCount: rawTools.length,
    tools,
    inputItems,
  }
}

export class GatewayStateStore {
  constructor(filePath = defaultStatePath(), { apiKeyOverride = "" } = {}) {
    this.filePath = path.resolve(filePath)
    this.apiKeyOverride = String(apiKeyOverride || "").trim()
    this.state = this._load()
  }

  _normalizeAccount(raw) {
    if (!raw || typeof raw !== "object") return null
    const id = typeof raw.id === "string" && raw.id.trim() ? raw.id.trim() : crypto.randomUUID()
    const callerKey =
      typeof raw.callerKey === "string" && raw.callerKey.trim() ? raw.callerKey.trim() : generateApiKey("ocae_key")
    const auth = raw.auth && typeof raw.auth === "object" ? raw.auth : null
    const md = auth?.metadata && typeof auth.metadata === "object" ? auth.metadata : {}
    const fallbackLabel = md.email || auth?.accountId || md.accountId || `account-${id.slice(0, 6)}`
    const label = typeof raw.label === "string" && raw.label.trim() ? raw.label.trim().slice(0, 64) : String(fallbackLabel).slice(0, 64)
    const rawStats = raw.stats && typeof raw.stats === "object" ? raw.stats : {}
    const stats = {
      ...emptyAccountStats(),
      totalRequests: Number(rawStats.totalRequests || 0) || 0,
      successRequests: Number(rawStats.successRequests || 0) || 0,
      errorRequests: Number(rawStats.errorRequests || 0) || 0,
      inputTokens: Number(rawStats.inputTokens || 0) || 0,
      cachedInputTokens: Number(rawStats.cachedInputTokens || 0) || 0,
      outputTokens: Number(rawStats.outputTokens || 0) || 0,
      reasoningOutputTokens: Number(rawStats.reasoningOutputTokens || 0) || 0,
      totalTokens: Number(rawStats.totalTokens || 0) || 0,
      totalLatencyMs: Number(rawStats.totalLatencyMs || 0) || 0,
      lastUsedAt: typeof rawStats.lastUsedAt === "string" ? rawStats.lastUsedAt : null,
      lastModel: typeof rawStats.lastModel === "string" ? rawStats.lastModel : "",
      lastError: typeof rawStats.lastError === "string" ? rawStats.lastError : "",
    }
    return {
      id,
      label,
      callerKey,
      enabled: raw.enabled !== false,
      auth,
      createdAt: typeof raw.createdAt === "string" ? raw.createdAt : new Date().toISOString(),
      updatedAt: typeof raw.updatedAt === "string" ? raw.updatedAt : new Date().toISOString(),
      stats,
    }
  }

  _load() {
    const defaults = {
      version: 2,
      apiKey: this.apiKeyOverride || generateApiKey("ocae"),
      defaultAccountId: "",
      accounts: [],
      stats: emptyGlobalStats(),
      options: {
        fast_mode: parseBoolEnv("GATEWAY_FAST_MODE", false),
        ultra_effort: parseBoolEnv("GATEWAY_ULTRA_EFFORT", false),
        reasoning_summary: parseBoolEnv("GATEWAY_REASONING_SUMMARY", true),
        warm_thread_pool: parseBoolEnv("GATEWAY_WARM_POOL", true),
      },
      auth: null,
      updatedAt: new Date().toISOString(),
    }

    try {
      if (fs.existsSync(this.filePath)) {
        const parsed = JSON.parse(fs.readFileSync(this.filePath, "utf8"))
        const opts = parsed?.options && typeof parsed.options === "object" ? parsed.options : {}
        const accounts = Array.isArray(parsed?.accounts)
          ? parsed.accounts.map((a) => this._normalizeAccount(a)).filter(Boolean)
          : []

        let migrated = false
        // Migrate legacy v1 single `auth` record into multi-account list automatically.
        if (accounts.length === 0 && parsed?.auth && typeof parsed.auth === "object" && (parsed.auth.access || parsed.auth.key)) {
          const acct = this._normalizeAccount({
            label: parsed.auth.metadata?.email || parsed.auth.accountId || "default",
            auth: parsed.auth,
            enabled: true,
          })
          if (acct) {
            accounts.push(acct)
            migrated = true
          }
        }

        let defaultAccountId = typeof parsed?.defaultAccountId === "string" ? parsed.defaultAccountId.trim() : ""
        if (!defaultAccountId || !accounts.some((a) => a.id === defaultAccountId)) {
          defaultAccountId = accounts.find((a) => a.enabled)?.id || accounts[0]?.id || ""
        }

        const rawStats = parsed?.stats && typeof parsed.stats === "object" ? parsed.stats : {}
        const stats = {
          ...emptyGlobalStats(),
          totalRequests: Number(rawStats.totalRequests || 0) || 0,
          successRequests: Number(rawStats.successRequests || 0) || 0,
          errorRequests: Number(rawStats.errorRequests || 0) || 0,
          inputTokens: Number(rawStats.inputTokens || 0) || 0,
          cachedInputTokens: Number(rawStats.cachedInputTokens || 0) || 0,
          outputTokens: Number(rawStats.outputTokens || 0) || 0,
          reasoningOutputTokens: Number(rawStats.reasoningOutputTokens || 0) || 0,
          totalTokens: Number(rawStats.totalTokens || 0) || 0,
          totalLatencyMs: Number(rawStats.totalLatencyMs || 0) || 0,
          byModel: rawStats.byModel && typeof rawStats.byModel === "object" ? rawStats.byModel : {},
          recent: Array.isArray(rawStats.recent) ? rawStats.recent.slice(-MAX_RECENT_STATS) : [],
          errorLogs: Array.isArray(rawStats.errorLogs) ? rawStats.errorLogs.slice(-MAX_ERROR_LOGS) : [],
        }

        const merged = {
          version: 2,
          apiKey:
            this.apiKeyOverride ||
            (typeof parsed?.apiKey === "string" && parsed.apiKey.trim() ? parsed.apiKey.trim() : defaults.apiKey),
          defaultAccountId,
          accounts,
          stats,
          options: {
            fast_mode: typeof opts.fast_mode === "boolean" ? opts.fast_mode : defaults.options.fast_mode,
            ultra_effort: typeof opts.ultra_effort === "boolean" ? opts.ultra_effort : defaults.options.ultra_effort,
            reasoning_summary:
              typeof opts.reasoning_summary === "boolean" ? opts.reasoning_summary : defaults.options.reasoning_summary,
            warm_thread_pool:
              typeof opts.warm_thread_pool === "boolean" ? opts.warm_thread_pool : defaults.options.warm_thread_pool,
          },
          auth: null,
          updatedAt: parsed?.updatedAt || defaults.updatedAt,
        }
        if (migrated || !parsed?.apiKey && !this.apiKeyOverride) {
          this._save(merged)
        }
        return merged
      }
    } catch {
      // Fallback cleanly on corrupt file and re-persist
    }

    this._save(defaults)
    return defaults
  }

  _save(next = this.state) {
    next.updatedAt = new Date().toISOString()
    const serialized = JSON.stringify(next, null, 2)
    const dir = path.dirname(this.filePath)
    const tmp = path.join(dir, `.${path.basename(this.filePath)}.${process.pid}.${Date.now()}.tmp`)
    try {
      fs.mkdirSync(dir, { recursive: true, mode: 0o700 })
      fs.writeFileSync(tmp, serialized, { encoding: "utf8", mode: 0o600 })
      try {
        fs.renameSync(tmp, this.filePath)
      } catch {
        fs.writeFileSync(this.filePath, serialized, { encoding: "utf8", mode: 0o600 })
        try {
          fs.unlinkSync(tmp)
        } catch {}
      }
    } catch {
      try {
        if (fs.existsSync(tmp)) fs.unlinkSync(tmp)
      } catch {}
    }
  }

  getApiKey() {
    return this.apiKeyOverride || this.state.apiKey
  }

  listAccounts() {
    return this.state.accounts
  }

  getAccountById(id) {
    if (!id) return null
    return this.state.accounts.find((a) => a.id === id) || null
  }

  findAccountByCallerKey(key) {
    if (!key) return null
    for (const acct of this.state.accounts) {
      if (constantTimeMatch(key, acct.callerKey)) {
        return acct
      }
    }
    return null
  }

  getDefaultAccount() {
    if (this.state.defaultAccountId) {
      const def = this.getAccountById(this.state.defaultAccountId)
      if (def && def.enabled) return def
    }
    return this.state.accounts.find((a) => a.enabled) || this.state.accounts[0] || null
  }

  getAccountAuth(accountId) {
    const acct = this.getAccountById(accountId)
    return acct?.auth || null
  }

  setAccountAuth(accountId, authObj) {
    const acct = this.getAccountById(accountId)
    if (!acct) return null
    acct.auth = authObj
    acct.updatedAt = new Date().toISOString()
    this._save()
    return acct
  }

  upsertAccount({ accountId = "", label = "", auth, setDefault = false }) {
    const now = new Date().toISOString()
    if (accountId) {
      const existing = this.getAccountById(accountId)
      if (!existing) return null
      if (label) existing.label = String(label).trim().slice(0, 64)
      if (auth) existing.auth = auth
      existing.updatedAt = now
      if (setDefault) this.state.defaultAccountId = existing.id
      this._save()
      return existing
    }

    const md = auth?.metadata && typeof auth.metadata === "object" ? auth.metadata : {}
    const defaultLabel = md.email || auth?.accountId || md.accountId || `account-${this.state.accounts.length + 1}`
    const cleanLabel = (label && String(label).trim()) || String(defaultLabel)
    const acct = this._normalizeAccount({
      id: crypto.randomUUID(),
      label: cleanLabel.slice(0, 64),
      callerKey: generateApiKey("ocae_key"),
      enabled: true,
      auth,
      createdAt: now,
      updatedAt: now,
    })
    this.state.accounts.push(acct)
    if (setDefault || !this.state.defaultAccountId || this.state.accounts.length === 1) {
      this.state.defaultAccountId = acct.id
    }
    this._save()
    return acct
  }

  updateAccount(accountId, patch = {}) {
    const acct = this.getAccountById(accountId)
    if (!acct) return null
    if (typeof patch.label === "string" && patch.label.trim()) {
      acct.label = patch.label.trim().slice(0, 64)
    }
    if (typeof patch.enabled === "boolean") {
      acct.enabled = patch.enabled
    }
    if (patch.isDefault === true) {
      this.state.defaultAccountId = acct.id
    }
    acct.updatedAt = new Date().toISOString()
    if (!this.getAccountById(this.state.defaultAccountId)?.enabled) {
      this.state.defaultAccountId = this.state.accounts.find((a) => a.enabled)?.id || this.state.accounts[0]?.id || ""
    }
    this._save()
    return acct
  }

  rotateAccountKey(accountId) {
    const acct = this.getAccountById(accountId)
    if (!acct) return null
    acct.callerKey = generateApiKey("ocae_key")
    acct.updatedAt = new Date().toISOString()
    this._save()
    return acct
  }

  deleteAccount(accountId) {
    const idx = this.state.accounts.findIndex((a) => a.id === accountId)
    if (idx < 0) return false
    this.state.accounts.splice(idx, 1)
    if (this.state.defaultAccountId === accountId) {
      this.state.defaultAccountId = this.state.accounts.find((a) => a.enabled)?.id || this.state.accounts[0]?.id || ""
    }
    this._save()
    return true
  }

  // Legacy compatibility helpers for callers expecting single auth
  getAuth() {
    return this.getDefaultAccount()?.auth || null
  }

  setAuth(authObj) {
    const def = this.getDefaultAccount()
    if (def) {
      return this.setAccountAuth(def.id, authObj)
    }
    return this.upsertAccount({ auth: authObj, setDefault: true })
  }

  getOption(key, fallback) {
    if (key in this.state.options) {
      return this.state.options[key]
    }
    return fallback
  }

  updateOptions(patch) {
    if (!patch || typeof patch !== "object") return { ...this.state.options }
    for (const key of ["fast_mode", "ultra_effort", "reasoning_summary", "warm_thread_pool"]) {
      if (typeof patch[key] === "boolean") {
        this.state.options[key] = patch[key]
      }
    }
    this._save()
    return { ...this.state.options }
  }

  recordErrorLog({
    accountId = "",
    accountLabel = "",
    keySource = "admin",
    method = "POST",
    path: reqPath = "",
    model = "",
    status = 500,
    latencyMs = 0,
    errorType = "",
    errorCode = "",
    message = "",
  }) {
    const gs = this.state.stats
    if (!Array.isArray(gs.errorLogs)) gs.errorLogs = []
    const entry = {
      id: crypto.randomUUID(),
      at: new Date().toISOString(),
      accountId: accountId || "",
      accountLabel: accountLabel || (keySource === "local-fallback" ? "local(~/.codex)" : "default"),
      keySource,
      method: String(method || "POST").toUpperCase(),
      path: String(reqPath || ""),
      model: String(model || "unknown").trim() || "unknown",
      status: Number(status || 500) || 500,
      latencyMs: Math.round(Math.max(0, Number(latencyMs || 0) || 0)),
      errorType: String(errorType || ""),
      errorCode: String(errorCode || ""),
      message: sanitizeErrorMessage(message || `HTTP ${status}`),
    }
    gs.errorLogs.push(entry)
    if (gs.errorLogs.length > MAX_ERROR_LOGS) {
      gs.errorLogs = gs.errorLogs.slice(-MAX_ERROR_LOGS)
    }
    this._save()
    return entry
  }

  recordRequestStats({
    accountId = "",
    accountLabel = "",
    keySource = "admin",
    method = "POST",
    path: reqPath = "",
    model = "",
    status = 200,
    latencyMs = 0,
    usage = null,
    error = "",
    errorType = "",
    errorCode = "",
  }) {
    const ok = status >= 200 && status < 400 && !error
    const u = normalizeUsageNumbers(usage)
    const gs = this.state.stats
    if (!Array.isArray(gs.errorLogs)) gs.errorLogs = []
    gs.totalRequests += 1
    if (ok) gs.successRequests += 1
    else gs.errorRequests += 1
    gs.inputTokens += u.inputTokens
    gs.cachedInputTokens += u.cachedInputTokens
    gs.outputTokens += u.outputTokens
    gs.reasoningOutputTokens += u.reasoningOutputTokens
    gs.totalTokens += u.totalTokens
    gs.totalLatencyMs += Math.max(0, Number(latencyMs || 0) || 0)

    const modelKey = String(model || "unknown").trim() || "unknown"
    if (!gs.byModel[modelKey]) {
      gs.byModel[modelKey] = {
        requests: 0,
        success: 0,
        error: 0,
        inputTokens: 0,
        cachedInputTokens: 0,
        outputTokens: 0,
        reasoningOutputTokens: 0,
        totalTokens: 0,
      }
    }
    const ms = gs.byModel[modelKey]
    ms.requests += 1
    if (ok) ms.success += 1
    else ms.error += 1
    ms.inputTokens += u.inputTokens
    ms.cachedInputTokens += u.cachedInputTokens
    ms.outputTokens += u.outputTokens
    ms.reasoningOutputTokens += u.reasoningOutputTokens
    ms.totalTokens += u.totalTokens

    const cleanErr = sanitizeErrorMessage(error)
    const nowIso = new Date().toISOString()
    gs.recent.push({
      at: nowIso,
      accountId: accountId || "",
      accountLabel: accountLabel || (keySource === "local-fallback" ? "local(~/.codex)" : "default"),
      keySource,
      path: reqPath,
      model: modelKey,
      status,
      latencyMs: Math.round(Math.max(0, Number(latencyMs || 0) || 0)),
      inputTokens: u.inputTokens,
      cachedInputTokens: u.cachedInputTokens,
      outputTokens: u.outputTokens,
      reasoningOutputTokens: u.reasoningOutputTokens,
      totalTokens: u.totalTokens,
      ...(cleanErr ? { error: cleanErr.slice(0, 160) } : {}),
    })
    if (gs.recent.length > MAX_RECENT_STATS) {
      gs.recent = gs.recent.slice(-MAX_RECENT_STATS)
    }

    if (!ok) {
      gs.errorLogs.push({
        id: crypto.randomUUID(),
        at: nowIso,
        accountId: accountId || "",
        accountLabel: accountLabel || (keySource === "local-fallback" ? "local(~/.codex)" : "default"),
        keySource,
        method: String(method || "POST").toUpperCase(),
        path: String(reqPath || ""),
        model: modelKey,
        status: Number(status || 500) || 500,
        latencyMs: Math.round(Math.max(0, Number(latencyMs || 0) || 0)),
        errorType: String(errorType || ""),
        errorCode: String(errorCode || ""),
        message: cleanErr || `HTTP ${status}`,
      })
      if (gs.errorLogs.length > MAX_ERROR_LOGS) {
        gs.errorLogs = gs.errorLogs.slice(-MAX_ERROR_LOGS)
      }
    }

    if (accountId) {
      const acct = this.getAccountById(accountId)
      if (acct) {
        const as = acct.stats
        as.totalRequests += 1
        if (ok) as.successRequests += 1
        else as.errorRequests += 1
        as.inputTokens += u.inputTokens
        as.cachedInputTokens += u.cachedInputTokens
        as.outputTokens += u.outputTokens
        as.reasoningOutputTokens += u.reasoningOutputTokens
        as.totalTokens += u.totalTokens
        as.totalLatencyMs += Math.max(0, Number(latencyMs || 0) || 0)
        as.lastUsedAt = nowIso
        as.lastModel = modelKey
        if (!ok && cleanErr) as.lastError = cleanErr.slice(0, 160)
        else if (ok) as.lastError = ""
      }
    }

    this._save()
  }

  resetStats() {
    const prevErrors = Array.isArray(this.state.stats?.errorLogs) ? this.state.stats.errorLogs : []
    this.state.stats = { ...emptyGlobalStats(), errorLogs: prevErrors }
    for (const acct of this.state.accounts) {
      acct.stats = emptyAccountStats()
    }
    this._save()
  }

  resetErrorLogs() {
    if (!this.state.stats) this.state.stats = emptyGlobalStats()
    this.state.stats.errorLogs = []
    this._save()
  }
}

function sendJson(res, status, payload, extraHeaders = {}) {
  if (res.headersSent || res.writableEnded) return
  const body = JSON.stringify(payload)
  res.writeHead(status, {
    ...SECURITY_HEADERS,
    "Content-Type": "application/json; charset=utf-8",
    "Content-Length": Buffer.byteLength(body),
    ...extraHeaders,
  })
  res.end(body)
}

function sendAsset(res, asset) {
  if (res.headersSent || res.writableEnded) return
  const content = fs.readFileSync(asset.file)
  res.writeHead(200, {
    ...SECURITY_HEADERS,
    "Content-Type": asset.contentType,
    "Content-Length": content.length,
  })
  res.end(content)
}

function readRequestBody(req, maxBytes = MAX_BODY_BYTES) {
  return new Promise((resolve, reject) => {
    const chunks = []
    let total = 0
    let settled = false
    const finish = (fn, value) => {
      if (settled) return
      settled = true
      fn(value)
    }

    req.on("data", (chunk) => {
      total += chunk.length
      if (total > maxBytes) {
        const err = new Error(`Request body exceeded ${maxBytes} bytes`)
        err.statusCode = 413
        finish(reject, err)
        req.destroy()
        return
      }
      chunks.push(chunk)
    })
    req.on("end", () => finish(resolve, Buffer.concat(chunks)))
    req.on("error", (err) => finish(reject, err))
    req.on("aborted", () => {
      const err = new Error("Request aborted")
      err.statusCode = 499
      finish(reject, err)
    })
  })
}

function extractCallerKey(req) {
  const authHeader = req.headers.authorization
  if (typeof authHeader === "string" && /^bearer\s+/i.test(authHeader)) {
    return authHeader.replace(/^bearer\s+/i, "").trim()
  }
  const xApiKey = req.headers["x-api-key"]
  if (typeof xApiKey === "string" && xApiKey.trim()) {
    return xApiKey.trim()
  }
  return ""
}

function normalizeGatewayPath(pathname) {
  if (pathname === "/models" || pathname === "/v1/models") return "/v1/models"
  if (pathname === "/responses" || pathname === "/v1/responses") return "/v1/responses"
  if (pathname === "/chat/completions" || pathname === "/v1/chat/completions") return "/v1/chat/completions"
  if (pathname === "/messages" || pathname === "/v1/messages") return "/v1/messages"
  if (pathname === "/images/generations" || pathname === "/v1/images/generations") return "/v1/images/generations"
  return null
}

function mergeUsageSnapshot(target, candidate) {
  if (!candidate || typeof candidate !== "object") return target
  const norm = normalizeUsageNumbers(candidate)
  return {
    inputTokens: Math.max(target?.inputTokens || 0, norm.inputTokens),
    cachedInputTokens: Math.max(target?.cachedInputTokens || 0, norm.cachedInputTokens),
    outputTokens: Math.max(target?.outputTokens || 0, norm.outputTokens),
    reasoningOutputTokens: Math.max(target?.reasoningOutputTokens || 0, norm.reasoningOutputTokens),
    totalTokens: Math.max(target?.totalTokens || 0, norm.totalTokens),
  }
}

async function pipeWebResponse(webRes, nodeRes, { onFinish } = {}) {
  const outHeaders = { ...SECURITY_HEADERS }
  webRes.headers.forEach((value, key) => {
    const lower = key.toLowerCase()
    if (lower === "transfer-encoding" || lower === "connection" || lower === "content-length") return
    outHeaders[key] = value
  })
  nodeRes.writeHead(webRes.status, outHeaders)

  if (!webRes.body) {
    nodeRes.end()
    onFinish?.({
      status: webRes.status,
      usage: null,
      error: webRes.ok ? "" : `HTTP ${webRes.status}`,
      errorType: "",
      errorCode: "",
    })
    return
  }

  const ct = String(webRes.headers.get("content-type") || "").toLowerCase()
  const isSse = ct.includes("text/event-stream")
  const isJson = ct.includes("application/json")
  let sseTail = ""
  const jsonChunks = []
  let jsonBytes = 0
  let capturedUsage = null
  let capturedError = ""
  let capturedErrorType = ""
  let capturedErrorCode = ""
  let finished = false

  const emitFinish = () => {
    if (finished) return
    finished = true
    if (isJson && jsonChunks.length > 0) {
      try {
        const parsed = JSON.parse(Buffer.concat(jsonChunks).toString("utf8"))
        if (parsed?.usage) capturedUsage = mergeUsageSnapshot(capturedUsage, parsed.usage)
        if (!webRes.ok && parsed?.error) {
          if (parsed.error.message) capturedError = String(parsed.error.message)
          if (parsed.error.type) capturedErrorType = String(parsed.error.type)
          if (parsed.error.code) capturedErrorCode = String(parsed.error.code)
        }
      } catch {}
    }
    if (!webRes.ok && !capturedError) capturedError = `HTTP ${webRes.status}`
    onFinish?.({
      status: webRes.status,
      usage: capturedUsage,
      error: capturedError,
      errorType: capturedErrorType,
      errorCode: capturedErrorCode,
    })
  }

  const processSseLine = (line) => {
    if (!line.startsWith("data:")) return
    const payload = line.slice(5).trim()
    if (!payload || payload === "[DONE]" || (!payload.includes("usage") && !payload.includes('"error"'))) return
    try {
      const obj = JSON.parse(payload)
      if (obj?.usage) capturedUsage = mergeUsageSnapshot(capturedUsage, obj.usage)
      if (obj?.response?.usage) capturedUsage = mergeUsageSnapshot(capturedUsage, obj.response.usage)
      if (obj?.message?.usage) capturedUsage = mergeUsageSnapshot(capturedUsage, obj.message.usage)
      if (obj?.type === "error" || obj?.error) {
        const errObj = obj?.error && typeof obj.error === "object" ? obj.error : obj
        if (errObj?.message) capturedError = String(errObj.message)
        if (errObj?.type) capturedErrorType = String(errObj.type)
        if (errObj?.code) capturedErrorCode = String(errObj.code)
      }
    } catch {}
  }

  const readable = Readable.fromWeb(webRes.body)
  readable.on("data", (chunk) => {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk)
    if (isSse) {
      sseTail += buf.toString("utf8")
      let nl
      while ((nl = sseTail.indexOf("\n")) !== -1) {
        const line = sseTail.slice(0, nl).trim()
        sseTail = sseTail.slice(nl + 1)
        processSseLine(line)
      }
    } else if (isJson && jsonBytes < 1024 * 1024) {
      jsonChunks.push(buf)
      jsonBytes += buf.length
    }
  })
  readable.on("end", () => {
    if (isSse && sseTail.trim()) {
      processSseLine(sseTail.trim())
      sseTail = ""
    }
    emitFinish()
  })
  readable.on("error", (err) => {
    capturedError = capturedError || err?.message || "Upstream stream error"
    emitFinish()
    if (!nodeRes.writableEnded) nodeRes.end()
  })
  nodeRes.on("close", () => {
    readable.destroy()
    emitFinish()
  })
  readable.pipe(nodeRes)
}

function summarizeAccount(acct, defaultAccountId) {
  const md = acct?.auth?.metadata && typeof acct.auth.metadata === "object" ? acct.auth.metadata : {}
  const email = md.email || ""
  const accountId = acct?.auth?.accountId || md.accountId || ""
  const plan = md.plan || ""
  const expires = Number(acct?.auth?.expires || 0)
  const owned = Boolean(acct?.auth?.refresh)
  return {
    id: acct.id,
    label: acct.label,
    callerKeyMasked: maskSecret(acct.callerKey),
    enabled: Boolean(acct.enabled),
    isDefault: acct.id === defaultAccountId,
    createdAt: acct.createdAt,
    updatedAt: acct.updatedAt,
    upstream: acct.auth
      ? {
          signedIn: true,
          accountId,
          emailMasked: maskEmail(email),
          plan,
          expires,
          owned,
        }
      : { signedIn: false },
    stats: { ...acct.stats },
  }
}

export async function createGatewayServer({
  statePath,
  apiKey = process.env.GATEWAY_API_KEY || "",
  pluginFactory = CodexAeonPlugin,
  fetchImpl = fetch,
} = {}) {
  const store = new GatewayStateStore(statePath, { apiKeyOverride: apiKey })
  const sessions = new SessionManager()
  const loginLimiter = new SlidingWindowRateLimiter(LOGIN_RATE_LIMIT)
  const apiLimiter = new SlidingWindowRateLimiter(API_RATE_LIMIT)
  const recentDebug = []
  const pushDebug = (entry) => {
    recentDebug.push(entry)
    if (recentDebug.length > 20) recentDebug.shift()
  }

  const magpie = {
    option(_providerId, key) {
      return store.getOption(key, undefined)
    },
  }

  // Admin / shared plugin instance (used for auth.import and fallback when no account specified)
  const sharedPlugin = await pluginFactory({
    client: {
      auth: {
        async set({ path: p, body }) {
          if (p?.id === PROVIDER_ID && body && typeof body === "object") {
            store.setAuth(body)
          }
        },
      },
    },
    magpie,
  })

  // Isolated per-account plugin & loader cache so token refreshes and credentials never leak across accounts.
  const accountContexts = new Map()
  const getAccountLoader = async (account) => {
    const acctId = account.id
    if (!store.getAccountAuth(acctId)) return null
    let ctx = accountContexts.get(acctId)
    if (!ctx) {
      const acctPlugin = await pluginFactory({
        client: {
          auth: {
            async set({ path: p, body }) {
              if (p?.id === PROVIDER_ID && body && typeof body === "object") {
                store.setAccountAuth(acctId, body)
              }
            },
          },
        },
        magpie,
      })
      ctx = { plugin: acctPlugin, loader: null }
      accountContexts.set(acctId, ctx)
    }
    if (ctx.loader && typeof ctx.loader.fetch === "function") {
      return ctx.loader
    }
    const loaded = await ctx.plugin.auth.loader(async () => store.getAccountAuth(acctId))
    if (loaded && typeof loaded.fetch === "function") {
      ctx.loader = loaded
      return ctx.loader
    }
    return null
  }

  let fallbackLoader = null
  const getFallbackLoader = async () => {
    if (fallbackLoader && typeof fallbackLoader.fetch === "function") {
      return fallbackLoader
    }
    const loaded = await sharedPlugin.auth.loader(async () => store.getAuth())
    if (loaded && typeof loaded.fetch === "function") {
      fallbackLoader = loaded
      return fallbackLoader
    }
    return null
  }

  const invalidateAccountCache = (accountId) => {
    if (accountId) accountContexts.delete(accountId)
    fallbackLoader = null
  }

  const authenticateRequest = (req, method) => {
    const callerKey = extractCallerKey(req)
    if (callerKey) {
      if (constantTimeMatch(callerKey, store.getApiKey())) {
        return { ok: true, mode: "admin" }
      }
      const matchedAcct = store.findAccountByCallerKey(callerKey)
      if (matchedAcct) {
        return { ok: true, mode: "account", account: matchedAcct }
      }
      return { ok: false, status: 401, message: "Unauthorized: invalid API key" }
    }

    const sid = getSessionCookieValue(req)
    const sess = sessions.get(sid)
    if (!sess) {
      return { ok: false, status: 401, message: "Unauthorized: valid Bearer key or login session required" }
    }

    if (method !== "GET") {
      const providedCsrf = String(req.headers["x-csrf-token"] || "").trim()
      if (!constantTimeMatch(providedCsrf, sess.csrfToken)) {
        return { ok: false, status: 403, message: "Forbidden: invalid or missing CSRF token" }
      }
    }

    return { ok: true, mode: "session", session: sess }
  }

  const server = http.createServer(async (req, res) => {
    const urlObj = new URL(req.url || "/", "http://127.0.0.1")
    const pathname = urlObj.pathname
    const method = (req.method || "GET").toUpperCase()
    const clientIp = getClientIp(req)

    if (method !== "GET" && method !== "POST") {
      return sendJson(res, 405, { error: { message: "Method not allowed", type: "invalid_request_error" } })
    }

    const reqAbort = new AbortController()
    const onClose = () => {
      if (!res.writableEnded) reqAbort.abort()
    }
    res.on("close", onClose)

    try {
      if (method === "GET" && Object.prototype.hasOwnProperty.call(UI_ASSETS, pathname)) {
        return sendAsset(res, UI_ASSETS[pathname])
      }

      if (method === "GET" && pathname === "/health") {
        const defAcct = store.getDefaultAccount()
        const resolved = await resolveUpstreamCredential(defAcct?.auth || null, {
          allowLocalFallback: store.listAccounts().length === 0,
          fetchImpl,
          signal: reqAbort.signal,
        }).catch(() => null)
        return sendJson(res, 200, {
          ok: true,
          service: "opencode-codex-aeon-auth",
          provider: PROVIDER_ID,
          accountCount: store.listAccounts().length,
          signedIn: Boolean(resolved?.accessToken),
        })
      }

      if (method === "GET" && pathname === "/ui/session") {
        const sess = sessions.get(getSessionCookieValue(req))
        if (!sess) {
          return sendJson(res, 200, { authenticated: false })
        }
        return sendJson(res, 200, { authenticated: true, csrfToken: sess.csrfToken })
      }

      if (method === "POST" && pathname === "/ui/login") {
        const rate = loginLimiter.consume(clientIp)
        if (!rate.allowed) {
          return sendJson(
            res,
            429,
            { error: { message: "Too many login attempts, please try again later", type: "rate_limit_error" } },
            { "Retry-After": String(rate.retryAfterSec) },
          )
        }
        const raw = await readRequestBody(req, 16 * 1024)
        let body
        try {
          body = raw.length ? JSON.parse(raw.toString("utf8")) : {}
        } catch {
          return sendJson(res, 400, { error: { message: "Invalid JSON body", type: "invalid_request_error" } })
        }
        const providedKey = typeof body.apiKey === "string" ? body.apiKey.trim() : ""
        if (!constantTimeMatch(providedKey, store.getApiKey())) {
          return sendJson(res, 401, { error: { message: "Invalid API key", type: "authentication_error" } })
        }
        const sess = sessions.create()
        const cookie = buildSessionCookie(req, sess.id, Math.floor(SESSION_TTL_MS / 1000))
        return sendJson(res, 200, { ok: true, csrfToken: sess.csrfToken }, { "Set-Cookie": cookie })
      }

      if (method === "POST" && pathname === "/ui/logout") {
        const sid = getSessionCookieValue(req)
        const sess = sessions.get(sid)
        if (sess) {
          const providedCsrf = String(req.headers["x-csrf-token"] || "").trim()
          if (!constantTimeMatch(providedCsrf, sess.csrfToken)) {
            return sendJson(res, 403, { error: { message: "Invalid CSRF token", type: "invalid_request_error" } })
          }
          sessions.destroy(sid)
        }
        return sendJson(res, 200, { ok: true }, { "Set-Cookie": buildSessionCookie(req, "", 0) })
      }

      const apiRate = apiLimiter.consume(clientIp)
      if (!apiRate.allowed) {
        return sendJson(
          res,
          429,
          { error: { message: "Rate limit exceeded", type: "rate_limit_error" } },
          { "Retry-After": String(apiRate.retryAfterSec) },
        )
      }

      const authCheck = authenticateRequest(req, method)
      if (!authCheck.ok) {
        const extra = authCheck.status === 401 ? { "WWW-Authenticate": "Bearer" } : {}
        return sendJson(
          res,
          authCheck.status,
          {
            error: {
              message: authCheck.message,
              type: authCheck.status === 403 ? "permission_error" : "authentication_error",
            },
          },
          extra,
        )
      }

      // Per-account caller keys are strictly scoped to inference (/v1/*) endpoints only.
      if (pathname.startsWith("/admin/")) {
        if (authCheck.mode === "account") {
          return sendJson(res, 403, {
            error: { message: "Forbidden: admin privileges required", type: "permission_error" },
          })
        }
      }

      if (method === "GET" && pathname === "/admin/status") {
        const defAcct = store.getDefaultAccount()
        const resolved = await resolveUpstreamCredential(defAcct?.auth || null, {
          allowLocalFallback: store.listAccounts().length === 0,
          fetchImpl,
          signal: reqAbort.signal,
        }).catch(() => null)
        return sendJson(res, 200, {
          ok: true,
          provider: PROVIDER_ID,
          options: { ...store.state.options },
          defaultAccountId: store.state.defaultAccountId,
          accountCount: store.listAccounts().length,
          upstream: resolved
            ? {
                signedIn: true,
                accountId: resolved.accountId || "",
                emailMasked: maskEmail(resolved.email),
                plan: resolved.plan || "",
                expires: resolved.expires || 0,
                owned: Boolean(resolved.owned),
              }
            : { signedIn: false },
        })
      }

      if (method === "GET" && pathname === "/admin/accounts") {
        const list = store.listAccounts().map((a) => summarizeAccount(a, store.state.defaultAccountId))
        return sendJson(res, 200, {
          ok: true,
          defaultAccountId: store.state.defaultAccountId,
          accounts: list,
        })
      }

      if (method === "POST" && pathname === "/admin/accounts/reveal-key") {
        const raw = await readRequestBody(req, 16 * 1024)
        let body
        try {
          body = raw.length ? JSON.parse(raw.toString("utf8")) : {}
        } catch {
          return sendJson(res, 400, { error: { message: "Invalid JSON body", type: "invalid_request_error" } })
        }
        const acct = store.getAccountById(String(body.accountId || "").trim())
        if (!acct) {
          return sendJson(res, 404, { error: { message: "Account not found", type: "not_found_error" } })
        }
        return sendJson(res, 200, {
          ok: true,
          accountId: acct.id,
          callerKey: acct.callerKey,
        })
      }

      if (method === "POST" && pathname === "/admin/accounts/update") {
        const raw = await readRequestBody(req, 32 * 1024)
        let body
        try {
          body = raw.length ? JSON.parse(raw.toString("utf8")) : {}
        } catch {
          return sendJson(res, 400, { error: { message: "Invalid JSON body", type: "invalid_request_error" } })
        }
        const acct = store.updateAccount(String(body.accountId || "").trim(), {
          label: body.label,
          enabled: typeof body.enabled === "boolean" ? body.enabled : undefined,
          isDefault: body.isDefault === true,
        })
        if (!acct) {
          return sendJson(res, 404, { error: { message: "Account not found", type: "not_found_error" } })
        }
        return sendJson(res, 200, {
          ok: true,
          account: summarizeAccount(acct, store.state.defaultAccountId),
        })
      }

      if (method === "POST" && pathname === "/admin/accounts/rotate-key") {
        const raw = await readRequestBody(req, 16 * 1024)
        let body
        try {
          body = raw.length ? JSON.parse(raw.toString("utf8")) : {}
        } catch {
          return sendJson(res, 400, { error: { message: "Invalid JSON body", type: "invalid_request_error" } })
        }
        const acct = store.rotateAccountKey(String(body.accountId || "").trim())
        if (!acct) {
          return sendJson(res, 404, { error: { message: "Account not found", type: "not_found_error" } })
        }
        return sendJson(res, 200, {
          ok: true,
          accountId: acct.id,
          callerKey: acct.callerKey,
          callerKeyMasked: maskSecret(acct.callerKey),
        })
      }

      if (method === "POST" && pathname === "/admin/accounts/delete") {
        const raw = await readRequestBody(req, 16 * 1024)
        let body
        try {
          body = raw.length ? JSON.parse(raw.toString("utf8")) : {}
        } catch {
          return sendJson(res, 400, { error: { message: "Invalid JSON body", type: "invalid_request_error" } })
        }
        const targetId = String(body.accountId || "").trim()
        const deleted = store.deleteAccount(targetId)
        if (!deleted) {
          return sendJson(res, 404, { error: { message: "Account not found", type: "not_found_error" } })
        }
        invalidateAccountCache(targetId)
        return sendJson(res, 200, { ok: true, defaultAccountId: store.state.defaultAccountId })
      }

      if (method === "GET" && pathname === "/admin/auth/usage") {
        const qId = String(urlObj.searchParams.get("accountId") || "").trim()
        const targetAcct = qId ? store.getAccountById(qId) : store.getDefaultAccount()
        if (qId && !targetAcct) {
          return sendJson(res, 404, { error: { message: "Account not found", type: "not_found_error" } })
        }
        const usage = await sharedPlugin.auth.usage(
          async () => targetAcct?.auth || null,
          undefined,
          { signal: reqAbort.signal },
        )
        return sendJson(res, 200, {
          ...usage,
          ...(usage?.user ? { user: maskEmail(usage.user) } : {}),
        })
      }

      if (method === "GET" && pathname === "/admin/stats") {
        const accounts = store.listAccounts().map((a) => ({
          id: a.id,
          label: a.label,
          enabled: a.enabled,
          isDefault: a.id === store.state.defaultAccountId,
          callerKeyMasked: maskSecret(a.callerKey),
          stats: { ...a.stats },
        }))
        return sendJson(res, 200, {
          ok: true,
          stats: {
            ...store.state.stats,
            recent: [...store.state.stats.recent].reverse(),
            errorLogs: [...(store.state.stats.errorLogs || [])].reverse(),
          },
          accounts,
        })
      }

      if (method === "POST" && pathname === "/admin/stats/reset") {
        store.resetStats()
        return sendJson(res, 200, { ok: true })
      }

      if (method === "GET" && pathname === "/admin/errors") {
        const logs = [...(store.state.stats.errorLogs || [])].reverse()
        return sendJson(res, 200, {
          ok: true,
          count: logs.length,
          max: MAX_ERROR_LOGS,
          errorLogs: logs,
        })
      }

      if (method === "POST" && pathname === "/admin/errors/reset") {
        store.resetErrorLogs()
        return sendJson(res, 200, { ok: true })
      }

      if (method === "GET" && pathname === "/admin/debug/recent") {
        return sendJson(res, 200, { ok: true, count: recentDebug.length, recent: recentDebug })
      }

      if (method === "POST" && pathname === "/admin/options") {
        const raw = await readRequestBody(req, 64 * 1024)
        let body
        try {
          body = raw.length ? JSON.parse(raw.toString("utf8")) : {}
        } catch {
          return sendJson(res, 400, { error: { message: "Invalid JSON body", type: "invalid_request_error" } })
        }
        const options = store.updateOptions(body)
        return sendJson(res, 200, { ok: true, options })
      }

      if (method === "POST" && (pathname === "/admin/auth/import" || pathname === "/admin/accounts/import")) {
        const raw = await readRequestBody(req, 1024 * 1024)
        let body
        try {
          body = raw.length ? JSON.parse(raw.toString("utf8")) : {}
        } catch {
          return sendJson(res, 400, { error: { message: "Invalid JSON body", type: "invalid_request_error" } })
        }

        const label = typeof body.label === "string" ? body.label.trim() : ""
        const targetId = typeof body.accountId === "string" ? body.accountId.trim() : ""
        const setDefault = body.setDefault === true
        // Preserve legacy POST /admin/auth/import behavior when updating default if only 1 legacy flow without new flag
        const createNew = pathname === "/admin/accounts/import" || body.createNew === true || (!targetId && store.listAccounts().length > 0 && body.replaceDefault !== true)

        let authObj = null
        let respMeta = null

        if (typeof body.authJson === "string" && body.authJson.trim()) {
          const results = await sharedPlugin.auth.import([body.authJson], { signal: reqAbort.signal })
          const first = results?.[0]
          if (!first || first.type !== "success") {
            return sendJson(res, 400, { error: { message: first?.error || "Failed to import credential", type: "invalid_request_error" } })
          }
          authObj = {
            type: "oauth",
            access: first.access,
            refresh: first.refresh || "",
            expires: first.expires || 0,
            accountId: first.accountId || "",
            metadata: first.metadata || {},
          }
          respMeta = {
            accountId: first.metadata?.accountId || first.accountId || "",
            emailMasked: maskEmail(first.metadata?.email || ""),
            plan: first.metadata?.plan || "",
            expires: first.expires || 0,
          }
        } else if (body.authJson && typeof body.authJson === "object") {
          const results = await sharedPlugin.auth.import([JSON.stringify(body.authJson)], { signal: reqAbort.signal })
          const first = results?.[0]
          if (!first || first.type !== "success") {
            return sendJson(res, 400, { error: { message: first?.error || "Failed to import credential", type: "invalid_request_error" } })
          }
          authObj = {
            type: "oauth",
            access: first.access,
            refresh: first.refresh || "",
            expires: first.expires || 0,
            accountId: first.accountId || "",
            metadata: first.metadata || {},
          }
          respMeta = {
            accountId: first.metadata?.accountId || first.accountId || "",
            emailMasked: maskEmail(first.metadata?.email || ""),
            plan: first.metadata?.plan || "",
            expires: first.expires || 0,
          }
        } else if (typeof body.accessToken === "string" && body.accessToken.trim()) {
          const parsed = parseCodexAuthText(JSON.stringify({ access_token: body.accessToken.trim() }), "accessToken")
          await listLiveModels(parsed, { fetchImpl, signal: reqAbort.signal })
          authObj = {
            type: "api",
            key: parsed.accessToken,
            access: parsed.accessToken,
            refresh: "",
            expires: parsed.expires || 0,
            accountId: parsed.email || parsed.accountId || "codex-api",
            metadata: {
              accountId: parsed.accountId,
              email: parsed.email,
              plan: parsed.plan,
              source: "api",
            },
          }
          respMeta = {
            accountId: parsed.accountId,
            emailMasked: maskEmail(parsed.email),
            plan: parsed.plan,
            expires: parsed.expires,
          }
        } else {
          return sendJson(res, 400, {
            error: { message: "Provide authJson (string/object) or accessToken (string)", type: "invalid_request_error" },
          })
        }

        const effectiveTargetId = targetId || (!createNew && store.getDefaultAccount()?.id) || ""
        const saved = store.upsertAccount({
          accountId: effectiveTargetId,
          label,
          auth: authObj,
          setDefault: setDefault || !store.state.defaultAccountId,
        })
        if (!saved) {
          return sendJson(res, 404, { error: { message: "Target account not found", type: "not_found_error" } })
        }
        invalidateAccountCache(saved.id)
        return sendJson(res, 200, {
          ok: true,
          ...respMeta,
          account: {
            ...summarizeAccount(saved, store.state.defaultAccountId),
            callerKey: saved.callerKey,
          },
        })
      }

      const targetPath = normalizeGatewayPath(pathname)
      if (!targetPath) {
        return sendJson(res, 404, { error: { message: `Not found: ${method} ${pathname}`, type: "not_found_error" } })
      }

      if (targetPath === "/v1/models" && method !== "GET") {
        return sendJson(res, 405, { error: { message: "Method not allowed", type: "invalid_request_error" } })
      }
      if (targetPath !== "/v1/models" && method !== "POST") {
        return sendJson(res, 405, { error: { message: "Method not allowed", type: "invalid_request_error" } })
      }

      // Resolve target upstream account strictly by caller key or admin override.
      let routedAccount = null
      let keySource = "admin"
      if (authCheck.mode === "account") {
        routedAccount = authCheck.account
        keySource = "account-key"
        if (!routedAccount.enabled) {
          store.recordErrorLog({
            accountId: routedAccount.id,
            accountLabel: routedAccount.label,
            keySource,
            method,
            path: targetPath,
            status: 403,
            errorType: "permission_error",
            errorCode: "account_disabled",
            message: "This API key's account has been disabled.",
          })
          return sendJson(res, 403, {
            error: { message: "This API key's account has been disabled.", type: "permission_error" },
          })
        }
      } else {
        const explicitAcctId = String(req.headers["x-account-id"] || "").trim()
        if (explicitAcctId) {
          routedAccount = store.getAccountById(explicitAcctId)
          if (!routedAccount) {
            return sendJson(res, 404, { error: { message: "Requested account not found", type: "not_found_error" } })
          }
          if (!routedAccount.enabled) {
            store.recordErrorLog({
              accountId: routedAccount.id,
              accountLabel: routedAccount.label,
              keySource: authCheck.mode === "session" ? "ui-session" : "admin-select",
              method,
              path: targetPath,
              status: 403,
              errorType: "permission_error",
              errorCode: "account_disabled",
              message: "Requested account is disabled",
            })
            return sendJson(res, 403, { error: { message: "Requested account is disabled", type: "permission_error" } })
          }
          keySource = authCheck.mode === "session" ? "ui-session" : "admin-select"
        } else {
          routedAccount = store.getDefaultAccount()
          keySource = authCheck.mode === "session" ? "ui-session" : "admin-default"
        }
      }

      let loader = null
      if (routedAccount) {
        loader = await getAccountLoader(routedAccount)
      } else if (authCheck.mode !== "account" && store.listAccounts().length === 0) {
        loader = await getFallbackLoader()
        if (loader) keySource = "local-fallback"
      }

      if (!loader) {
        const msg = "Upstream Codex credentials are not configured. Import credentials via Web UI or POST /admin/accounts/import."
        store.recordErrorLog({
          accountId: routedAccount?.id || "",
          accountLabel: routedAccount?.label || "",
          keySource,
          method,
          path: targetPath,
          status: 503,
          errorType: "service_unavailable_error",
          errorCode: "credentials_missing",
          message: msg,
        })
        return sendJson(res, 503, {
          error: {
            message: msg,
            type: "service_unavailable_error",
          },
        })
      }

      const startedAt = Date.now()
      const bodyBuf = method === "GET" ? Buffer.alloc(0) : await readRequestBody(req, MAX_BODY_BYTES)
      let reqModel = ""
      if (method === "POST" && bodyBuf.length > 0) {
        try {
          const parsedBody = JSON.parse(bodyBuf.toString("utf8"))
          reqModel = String(parsedBody?.model || "")
          const parsedMeta = summarizeIncomingPayload(targetPath, parsedBody)
          pushDebug(parsedMeta)
          console.log(`[gateway-meta] ${parsedMeta.path} model=${parsedMeta.model} tools=${parsedMeta.toolCount} names=${parsedMeta.tools.map((t) => t.name || t.type).join(",")}`)
        } catch {}
      }

      const forwardHeaders = new Headers()
      for (const hName of ["content-type", "accept", "x-codex-service-tier", "anthropic-version"]) {
        const val = req.headers[hName]
        if (typeof val === "string" && val.trim()) {
          forwardHeaders.set(hName, val)
        }
      }

      const targetUrl = `${VIRTUAL_ORIGIN}${targetPath}${urlObj.search}`
      const webRes = await loader.fetch(targetUrl, {
        method,
        headers: forwardHeaders,
        body: method === "GET" ? undefined : bodyBuf,
        signal: reqAbort.signal,
      })

      const shouldRecordStats = targetPath !== "/v1/models"
      await pipeWebResponse(webRes, res, {
        onFinish: ({ status, usage, error, errorType, errorCode }) => {
          const latencyMs = Date.now() - startedAt
          if (shouldRecordStats) {
            store.recordRequestStats({
              accountId: routedAccount?.id || "",
              accountLabel: routedAccount?.label || "",
              keySource,
              method,
              path: targetPath,
              model: reqModel,
              status,
              latencyMs,
              usage,
              error,
              errorType,
              errorCode,
            })
          } else if (status >= 400 || error) {
            store.recordErrorLog({
              accountId: routedAccount?.id || "",
              accountLabel: routedAccount?.label || "",
              keySource,
              method,
              path: targetPath,
              model: reqModel,
              status,
              latencyMs,
              errorType,
              errorCode,
              message: error || `HTTP ${status}`,
            })
          }
        },
      })
    } catch (err) {
      if (err?.statusCode === 413) {
        if (normalizeGatewayPath(pathname)) {
          store.recordErrorLog({
            method,
            path: pathname,
            status: 413,
            errorType: "invalid_request_error",
            errorCode: "payload_too_large",
            message: "Request body too large",
          })
        }
        return sendJson(res, 413, { error: { message: "Request body too large", type: "invalid_request_error" } })
      }
      if (reqAbort.signal.aborted || err?.name === "AbortError") {
        if (!res.writableEnded) res.end()
        return
      }
      console.error(`[gateway] ${method} ${pathname} error:`, err?.message || "Internal error")
      const status = Number.isInteger(err?.status) && err.status >= 400 && err.status < 600 ? err.status : 500
      if (normalizeGatewayPath(pathname)) {
        store.recordErrorLog({
          method,
          path: pathname,
          status,
          errorType: status >= 500 ? "server_error" : "invalid_request_error",
          message: err?.message || "Gateway internal error",
        })
      }
      return sendJson(res, status, {
        error: {
          message: status >= 500 ? "Gateway internal error" : err?.message || "Request failed",
          type: status >= 500 ? "server_error" : "invalid_request_error",
        },
      })
    } finally {
      res.off("close", onClose)
    }
  })

  return { server, store, plugin: sharedPlugin }
}

export async function startGatewayServer({
  host = process.env.GATEWAY_HOST || DEFAULT_HOST,
  port = Number(process.env.GATEWAY_PORT || DEFAULT_PORT),
  statePath,
  apiKey = process.env.GATEWAY_API_KEY || "",
} = {}) {
  const actualPort = Number.isInteger(port) && port >= 0 && port < 65536 ? port : DEFAULT_PORT
  const { server, store, plugin } = await createGatewayServer({ statePath, apiKey })

  await new Promise((resolve, reject) => {
    const onError = (err) => {
      server.off("listening", onListening)
      reject(err)
    }
    const onListening = () => {
      server.off("error", onError)
      resolve()
    }
    server.once("error", onError)
    server.once("listening", onListening)
    server.listen(actualPort, host)
  })

  const boundPort = server.address()?.port ?? actualPort
  const stop = () =>
    new Promise((resolve) => {
      server.close(() => resolve())
      server.closeAllConnections?.()
    })

  return { server, store, plugin, host, port: boundPort, stop }
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  startGatewayServer()
    .then(({ host, port, store }) => {
      console.log(`[opencode-codex-aeon-auth] HTTP gateway & Web UI listening on http://${host}:${port}`)
      console.log(`[opencode-codex-aeon-auth] State file: ${store.filePath}`)
      console.log(`[opencode-codex-aeon-auth] Admin API key: ${maskSecret(store.getApiKey())}`)
      console.log(`[opencode-codex-aeon-auth] Configured accounts: ${store.listAccounts().length}`)
    })
    .catch((err) => {
      console.error("[opencode-codex-aeon-auth] Failed to start:", err?.message || err)
      process.exit(1)
    })
}
