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

export function generateApiKey() {
  return `ocae_${crypto.randomBytes(24).toString("hex")}`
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

  _load() {
    const defaults = {
      version: 1,
      apiKey: this.apiKeyOverride || generateApiKey(),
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
        const merged = {
          version: 1,
          apiKey: this.apiKeyOverride || (typeof parsed?.apiKey === "string" && parsed.apiKey.trim() ? parsed.apiKey.trim() : defaults.apiKey),
          options: {
            fast_mode: typeof opts.fast_mode === "boolean" ? opts.fast_mode : defaults.options.fast_mode,
            ultra_effort: typeof opts.ultra_effort === "boolean" ? opts.ultra_effort : defaults.options.ultra_effort,
            reasoning_summary: typeof opts.reasoning_summary === "boolean" ? opts.reasoning_summary : defaults.options.reasoning_summary,
            warm_thread_pool: typeof opts.warm_thread_pool === "boolean" ? opts.warm_thread_pool : defaults.options.warm_thread_pool,
          },
          auth: parsed?.auth && typeof parsed.auth === "object" ? parsed.auth : null,
          updatedAt: parsed?.updatedAt || defaults.updatedAt,
        }
        if (!parsed?.apiKey && !this.apiKeyOverride) {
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

  getAuth() {
    return this.state.auth
  }

  setAuth(authObj) {
    this.state.auth = authObj
    this._save()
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

async function pipeWebResponse(webRes, nodeRes) {
  const outHeaders = { ...SECURITY_HEADERS }
  webRes.headers.forEach((value, key) => {
    const lower = key.toLowerCase()
    if (lower === "transfer-encoding" || lower === "connection" || lower === "content-length") return
    outHeaders[key] = value
  })
  nodeRes.writeHead(webRes.status, outHeaders)

  if (!webRes.body) {
    nodeRes.end()
    return
  }

  const readable = Readable.fromWeb(webRes.body)
  readable.on("error", () => {
    if (!nodeRes.writableEnded) nodeRes.end()
  })
  nodeRes.on("close", () => {
    readable.destroy()
  })
  readable.pipe(nodeRes)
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

  const client = {
    auth: {
      async set({ path: p, body }) {
        if (p?.id === PROVIDER_ID && body && typeof body === "object") {
          store.setAuth(body)
        }
      },
    },
  }

  const magpie = {
    option(_providerId, key) {
      return store.getOption(key, undefined)
    },
  }

  const plugin = await pluginFactory({ client, magpie })
  const getAuth = async () => store.getAuth()

  let cachedLoader = null
  const ensureLoader = async () => {
    if (cachedLoader && typeof cachedLoader.fetch === "function") {
      return cachedLoader
    }
    const loaded = await plugin.auth.loader(getAuth)
    if (loaded && typeof loaded.fetch === "function") {
      cachedLoader = loaded
      return cachedLoader
    }
    return null
  }

  const authenticateRequest = (req, method) => {
    const callerKey = extractCallerKey(req)
    if (callerKey) {
      if (constantTimeMatch(callerKey, store.getApiKey())) {
        return { ok: true, mode: "apiKey" }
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
      // Static Web UI assets
      if (method === "GET" && Object.prototype.hasOwnProperty.call(UI_ASSETS, pathname)) {
        return sendAsset(res, UI_ASSETS[pathname])
      }

      if (method === "GET" && pathname === "/health") {
        const stored = store.getAuth()
        const resolved = await resolveUpstreamCredential(stored, { allowLocalFallback: true, fetchImpl, signal: reqAbort.signal }).catch(() => null)
        return sendJson(res, 200, {
          ok: true,
          service: "opencode-codex-aeon-auth",
          provider: PROVIDER_ID,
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

      if (method === "GET" && pathname === "/admin/status") {
        const stored = store.getAuth()
        const resolved = await resolveUpstreamCredential(stored, { allowLocalFallback: true, fetchImpl, signal: reqAbort.signal }).catch(() => null)
        return sendJson(res, 200, {
          ok: true,
          provider: PROVIDER_ID,
          options: { ...store.state.options },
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

      if (method === "GET" && pathname === "/admin/auth/usage") {
        const usage = await plugin.auth.usage(getAuth, undefined, { signal: reqAbort.signal })
        return sendJson(res, 200, {
          ...usage,
          ...(usage?.user ? { user: maskEmail(usage.user) } : {}),
        })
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

      if (method === "POST" && pathname === "/admin/auth/import") {
        const raw = await readRequestBody(req, 1024 * 1024)
        let body
        try {
          body = raw.length ? JSON.parse(raw.toString("utf8")) : {}
        } catch {
          return sendJson(res, 400, { error: { message: "Invalid JSON body", type: "invalid_request_error" } })
        }

        let authText = ""
        if (typeof body.authJson === "string" && body.authJson.trim()) {
          authText = body.authJson
        } else if (body.authJson && typeof body.authJson === "object") {
          authText = JSON.stringify(body.authJson)
        } else if (typeof body.accessToken === "string" && body.accessToken.trim()) {
          const parsed = parseCodexAuthText(JSON.stringify({ access_token: body.accessToken.trim() }), "accessToken")
          await listLiveModels(parsed, { fetchImpl, signal: reqAbort.signal })
          store.setAuth({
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
          })
          cachedLoader = null
          return sendJson(res, 200, {
            ok: true,
            accountId: parsed.accountId,
            emailMasked: maskEmail(parsed.email),
            plan: parsed.plan,
            expires: parsed.expires,
          })
        } else {
          return sendJson(res, 400, {
            error: { message: "Provide authJson (string/object) or accessToken (string)", type: "invalid_request_error" },
          })
        }

        const results = await plugin.auth.import([authText], { signal: reqAbort.signal })
        const first = results?.[0]
        if (!first || first.type !== "success") {
          return sendJson(res, 400, { error: { message: first?.error || "Failed to import credential", type: "invalid_request_error" } })
        }
        store.setAuth({
          type: "oauth",
          access: first.access,
          refresh: first.refresh || "",
          expires: first.expires || 0,
          accountId: first.accountId || "",
          metadata: first.metadata || {},
        })
        cachedLoader = null
        return sendJson(res, 200, {
          ok: true,
          accountId: first.metadata?.accountId || first.accountId || "",
          emailMasked: maskEmail(first.metadata?.email || ""),
          plan: first.metadata?.plan || "",
          expires: first.expires || 0,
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

      const loader = await ensureLoader()
      if (!loader) {
        return sendJson(res, 503, {
          error: {
            message: "Upstream Codex credentials are not configured. Import credentials via Web UI or POST /admin/auth/import.",
            type: "service_unavailable_error",
          },
        })
      }

      const bodyBuf = method === "GET" ? Buffer.alloc(0) : await readRequestBody(req, MAX_BODY_BYTES)
      if (method === "POST" && bodyBuf.length > 0) {
        try {
          const parsedMeta = summarizeIncomingPayload(targetPath, JSON.parse(bodyBuf.toString("utf8")))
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

      await pipeWebResponse(webRes, res)
    } catch (err) {
      if (err?.statusCode === 413) {
        return sendJson(res, 413, { error: { message: "Request body too large", type: "invalid_request_error" } })
      }
      if (reqAbort.signal.aborted || err?.name === "AbortError") {
        if (!res.writableEnded) res.end()
        return
      }
      console.error(`[gateway] ${method} ${pathname} error:`, err?.message || "Internal error")
      const status = Number.isInteger(err?.status) && err.status >= 400 && err.status < 600 ? err.status : 500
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

  return { server, store, plugin }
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
      console.log(`[opencode-codex-aeon-auth] Gateway API key: ${maskSecret(store.getApiKey())}`)
    })
    .catch((err) => {
      console.error("[opencode-codex-aeon-auth] Failed to start:", err?.message || err)
      process.exit(1)
    })
}
