import crypto from "node:crypto"
import { normalizeEffort, normalizeServiceTier, stripProviderPrefix } from "./constants.mjs"
import { executeAeonChildStream, defaultSessionManager } from "./aeon-client.mjs"

function resolveRequestServiceTier(body, defaults = {}) {
  const fallback = normalizeServiceTier(defaults.defaultServiceTier, null)
  const explicit = body?.service_tier !== undefined
    ? body.service_tier
    : body?.serviceTier !== undefined
      ? body.serviceTier
      : body?.speed !== undefined
        ? body.speed
        : defaults.headerServiceTier
  return normalizeServiceTier(explicit, fallback)
}

const DEFAULT_TOOL_BASE_INSTRUCTIONS =
  "You are a helpful AI assistant. Use the provided tools directly whenever the user's request requires reading, writing, searching, or executing actions."

const CUSTOM_TOOL_INPUT_KEY = "input"

// The Codex Cloud (aeon_child) backend ships its own built-in tools. When a
// client declares a tool with one of these names, the model calls the
// backend's built-in version instead of the client's dynamic tool: no
// `serverRequest.itemToolCall` ever reaches the client, and the turn ends with
// plain text ("no execution environment is selected"). Codex's own
// `exec_command` / `apply_patch` collide exactly this way, so every shell or
// edit request silently loses its tool call. Rename reserved names on the way
// in and restore them on the way out (see restoreToolName).
const RESERVED_AEON_TOOL_NAMES = new Set([
  "exec",
  "exec_command",
  "apply_patch",
  "view_image",
  "write_stdin",
  "wait",
  "clock",
  "list_mcp_resources",
  "list_mcp_resource_templates",
  "read_mcp_resource",
])

const RENAMED_TOOL_PREFIX = "client_"

/** Map a dynamic-tool name the backend echoed back to the name the client declared. */
export function restoreToolName(parsed, name) {
  const restored = parsed?.toolNameMap instanceof Map ? parsed.toolNameMap.get(name) : undefined
  return restored || name
}

function customToolInputSchema() {
  return {
    type: "object",
    properties: {
      [CUSTOM_TOOL_INPUT_KEY]: {
        type: "string",
        description: "Complete raw input for this tool, passed verbatim.",
      },
    },
    required: [CUSTOM_TOOL_INPUT_KEY],
  }
}

/**
 * Freeform/custom tools (OpenAI Responses `type: "custom"`, e.g. Codex `exec`) take raw text
 * instead of JSON. The aeon_child dynamic tool protocol only carries JSON arguments, so the
 * model writes the raw input into a single `input` string field and we unwrap it on the way out.
 */
export function extractCustomToolInput(toolCall) {
  const obj = toolCall?.argumentsObj
  if (obj && typeof obj === "object") {
    if (typeof obj[CUSTOM_TOOL_INPUT_KEY] === "string") return obj[CUSTOM_TOOL_INPUT_KEY]
    const strings = Object.values(obj).filter((v) => typeof v === "string")
    if (strings.length === 1) return strings[0]
  }
  return typeof toolCall?.argumentsJson === "string" ? toolCall.argumentsJson : ""
}

export function normalizeDynamicTools(rawTools, toolChoice) {
  if (toolChoice === "none" || toolChoice?.type === "none") {
    return {
      dynamicTools: [],
      toolChoiceHint: "",
      toolRenameHint: "",
      customToolNames: new Set(),
      toolNameMap: new Map(),
      toolAliasMap: new Map(),
    }
  }
  const dynamicTools = []
  const customToolNames = new Set()
  const seen = new Set()
  const taken = new Set(RESERVED_AEON_TOOL_NAMES)
  const toolNameMap = new Map() // name sent to aeon -> name the client declared
  const toolAliasMap = new Map() // name the client declared -> name sent to aeon

  const sentNameFor = (name) => {
    if (!taken.has(name)) return name
    const base = `${RENAMED_TOOL_PREFIX}${name}`
    let candidate = base
    for (let i = 2; taken.has(candidate); i++) candidate = `${base}_${i}`
    return candidate
  }

  const addTool = (name, description, schema, deferLoading, isCustom) => {
    name = String(name || "").trim()
    if (!name || seen.has(name)) return
    seen.add(name)

    const sentName = sentNameFor(name)
    taken.add(sentName)
    if (sentName !== name) {
      toolNameMap.set(sentName, name)
      toolAliasMap.set(name, sentName)
    }

    let inputSchema
    let finalDescription = String(description || "")
    if (isCustom) {
      customToolNames.add(sentName)
      inputSchema = customToolInputSchema()
      const hint = `Pass the complete raw tool input in the "${CUSTOM_TOOL_INPUT_KEY}" string field.`
      finalDescription = finalDescription ? `${finalDescription}\n\n${hint}` : hint
    } else {
      inputSchema =
        schema && typeof schema === "object" && !Array.isArray(schema)
          ? schema
          : { type: "object", properties: {} }
    }

    const fnSpec = {
      name: sentName,
      description: finalDescription,
      inputSchema,
    }
    if (deferLoading) fnSpec.deferLoading = true
    dynamicTools.push({ function: fnSpec })
  }

  const visit = (t) => {
    if (!t || typeof t !== "object") return

    // Namespace / tool group (Codex app-server `additional_tools` and Magpie requests):
    // { name: "collaboration", description, tools: [ ... ] }. Flatten nested tools into
    // standalone dynamic tools; the group itself is not callable.
    if (Array.isArray(t.tools)) {
      for (const child of t.tools) visit(child)
      return
    }

    if (t.type === "function" && t.function && typeof t.function === "object") {
      addTool(
        t.function.name,
        t.function.description,
        t.function.parameters,
        Boolean(t.defer_loading || t.function.defer_loading),
        false,
      )
      return
    }

    if (t.type === "custom" && typeof t.name === "string") {
      addTool(t.name, t.description, t.parameters || t.input_schema, Boolean(t.defer_loading), true)
      return
    }

    if (t.type === "function" && typeof t.name === "string") {
      addTool(t.name, t.description, t.parameters || t.input_schema, Boolean(t.defer_loading), false)
      return
    }

    if (typeof t.name === "string" && (t.input_schema || t.parameters || !t.type)) {
      addTool(t.name, t.description, t.input_schema || t.parameters, Boolean(t.defer_loading), false)
    }
  }

  if (Array.isArray(rawTools)) {
    for (const t of rawTools) visit(t)
  }

  let toolChoiceHint = ""
  const choiceName = (raw) => {
    const target = String(raw || "").trim()
    if (!target) return ""
    return toolAliasMap.get(target) || target
  }
  if (dynamicTools.length > 0 && toolChoice) {
    if (toolChoice === "required" || toolChoice?.type === "any") {
      toolChoiceHint = "You must call at least one of the provided tools to fulfill this request."
    } else if (toolChoice?.type === "function" && (toolChoice.function?.name || toolChoice.name)) {
      const target = choiceName(toolChoice.function?.name || toolChoice.name)
      if (target) toolChoiceHint = `You must call the tool \`${target}\` to fulfill this request.`
    } else if (toolChoice?.type === "tool" && toolChoice.name) {
      const target = choiceName(toolChoice.name)
      if (target) toolChoiceHint = `You must call the tool \`${target}\` to fulfill this request.`
    }
  }

  // Tell the model about the renamed tools in-band: without this it keeps
  // reaching for the backend's built-in tool of the same name and the call is
  // swallowed instead of being handed to the client.
  let toolRenameHint = ""
  if (toolNameMap.size > 0) {
    const pairs = [...toolNameMap.entries()].map(([sent, original]) => `\`${original}\` is \`${sent}\``).join("; ")
    toolRenameHint =
      `Some client tools are registered under a \`${RENAMED_TOOL_PREFIX}\` prefix: ${pairs}. ` +
      "Call the registered name exactly. The server-side built-in tools are unavailable in this thread " +
      "(there is no execution environment), so do not call a bare name for those."
  }

  return { dynamicTools, toolChoiceHint, toolRenameHint, customToolNames, toolNameMap, toolAliasMap }
}

function splitInstructions(sysParts, devParts, hasTools, toolChoiceHint, toolRenameHint) {
  const sysText = sysParts.filter(Boolean).join("\n\n").trim()
  const devList = [...devParts.filter(Boolean)]
  if (toolRenameHint) devList.push(toolRenameHint)
  if (toolChoiceHint) devList.push(toolChoiceHint)
  const devText = devList.join("\n\n").trim()

  let baseInstructions = sysText || undefined
  let developerInstructions = devText || undefined
  if (!baseInstructions && hasTools) {
    baseInstructions = developerInstructions || DEFAULT_TOOL_BASE_INSTRUCTIONS
    if (baseInstructions === developerInstructions) {
      developerInstructions = undefined
    }
  }
  return { baseInstructions, developerInstructions }
}

function hashText(s) {
  return crypto.createHash("sha256").update(String(s || "")).digest("hex").slice(0, 20)
}

function computeConfigFingerprint({ model, serviceTier, baseInstructions, developerInstructions, dynamicTools }) {
  const toolSig = Array.isArray(dynamicTools)
    ? dynamicTools.map((t) => `${t.function?.name || ""}:${JSON.stringify(t.function?.inputSchema || {}).length}`).join(",")
    : ""
  return hashText(`${model}\0${serviceTier || ""}\0${baseInstructions || ""}\0${developerInstructions || ""}\0${toolSig}`)
}

function serializeTurnForHash(t) {
  return `${t.role}:${String(t.text || "").trim()}:${(t.images || []).length}`
}

function computeTurnChainInfo({ turns, configFingerprint, hasTrailingToolResults }) {
  const filtered = turns.filter((t) => t.text || (t.images && t.images.length > 0))
  const fullFingerprint = hashText(`${configFingerprint}\0${filtered.map(serializeTurnForHash).join("\u001f")}`)

  if (hasTrailingToolResults || filtered.length < 2) {
    return {
      conversationPrefixHash: null,
      latestInputItems: null,
      configFingerprint,
      filteredTurns: filtered,
      fullFingerprint,
    }
  }

  let lastAssistantIdx = -1
  for (let i = filtered.length - 1; i >= 0; i--) {
    if (filtered[i].role === "assistant") {
      lastAssistantIdx = i
      break
    }
  }
  if (lastAssistantIdx < 0 || lastAssistantIdx === filtered.length - 1) {
    return {
      conversationPrefixHash: null,
      latestInputItems: null,
      configFingerprint,
      filteredTurns: filtered,
      fullFingerprint,
    }
  }

  const trailing = filtered.slice(lastAssistantIdx + 1)
  if (!trailing.every((t) => t.role === "user")) {
    return {
      conversationPrefixHash: null,
      latestInputItems: null,
      configFingerprint,
      filteredTurns: filtered,
      fullFingerprint,
    }
  }

  const prior = filtered.slice(0, lastAssistantIdx + 1)
  const conversationPrefixHash = hashText(`${configFingerprint}\0${prior.map(serializeTurnForHash).join("\u001f")}`)
  const latestTexts = trailing.map((t) => t.text).filter(Boolean)
  const latestImages = trailing.flatMap((t) => t.images || [])
  const latestInputItems = []
  if (latestTexts.length > 0) latestInputItems.push({ text: { text: latestTexts.join("\n\n") } })
  for (const img of latestImages) latestInputItems.push(img)

  return {
    conversationPrefixHash,
    latestInputItems: latestInputItems.length ? latestInputItems : null,
    configFingerprint,
    filteredTurns: filtered,
    fullFingerprint,
  }
}

function computeCompletedThreadHash(configFingerprint, filteredTurns, assistantText) {
  const withAssistant = [...(filteredTurns || []), { role: "assistant", text: assistantText || "", images: [] }]
  return hashText(`${configFingerprint}\0${withAssistant.map(serializeTurnForHash).join("\u001f")}`)
}

function extractTextAndImages(content, aliasName = (name) => name) {
  const texts = []
  const images = []
  if (typeof content === "string") {
    if (content) texts.push(content)
    return { text: texts.join("\n"), images }
  }
  if (!Array.isArray(content)) return { text: "", images }
  for (const part of content) {
    if (!part) continue
    if (typeof part === "string") {
      texts.push(part)
      continue
    }
    if (typeof part.text === "string" && (part.type === "text" || part.type === "input_text" || part.type === "output_text" || !part.type)) {
      texts.push(part.text)
    } else if (part.type === "image_url") {
      const url = typeof part.image_url === "string" ? part.image_url : part.image_url?.url
      if (url) images.push({ image: { image: { url } } })
    } else if (part.type === "input_image" && part.image_url) {
      const url = typeof part.image_url === "string" ? part.image_url : part.image_url?.url
      if (url) images.push({ image: { image: { url } } })
    } else if (part.type === "image" && part.source?.type === "base64" && part.source?.data) {
      const mt = part.source.media_type || "image/png"
      images.push({ image: { image: { url: `data:${mt};base64,${part.source.data}` } } })
    } else if (part.type === "image" && part.source?.type === "url" && part.source?.url) {
      images.push({ image: { image: { url: part.source.url } } })
    } else if (part.type === "tool_use") {
      texts.push(`[Tool Call ${aliasName(part.name || "tool")}]: ${JSON.stringify(part.input ?? {})}`)
    } else if (part.type === "tool_result") {
      const inner = typeof part.content === "string" ? part.content : JSON.stringify(part.content ?? "")
      texts.push(`[Tool Result ${part.tool_use_id || ""}]: ${inner}`)
    }
  }
  return { text: texts.join("\n"), images }
}

function formatConversationToInput(turns, latestOnly = false) {
  const filtered = turns.filter((t) => t.text || (t.images && t.images.length > 0))
  if (filtered.length === 0) {
    return [{ text: { text: "Hello" } }]
  }

  // Single user turn: send directly without synthetic role prefixes.
  if (filtered.length === 1 && filtered[0].role === "user") {
    const last = filtered[0]
    const items = []
    if (last.text) items.push({ text: { text: last.text } })
    for (const img of last.images || []) items.push(img)
    return items.length ? items : [{ text: { text: " " } }]
  }

  // If all turns are user messages (e.g. agent harness [user_prompt, system-reminder, skills, timestamp]),
  // concatenate them cleanly without injecting synthetic "User:" prefixes.
  if (filtered.every((t) => t.role === "user")) {
    const texts = filtered.map((t) => t.text).filter(Boolean)
    const images = filtered.flatMap((t) => t.images || [])
    const items = []
    if (texts.length > 0) items.push({ text: { text: texts.join("\n\n") } })
    for (const img of images) items.push(img)
    return items.length ? items : [{ text: { text: " " } }]
  }

  // Multi-turn / mixed-item request (including previous_response_id with multiple items or tool outputs):
  // serialize all turns cleanly while preserving attached images.
  const lines = []
  const images = []
  for (let i = 0; i < filtered.length; i++) {
    const t = filtered[i]
    const label = t.role === "assistant" ? "Assistant" : t.role === "tool" ? "Tool" : "User"
    if (t.text) lines.push(latestOnly && filtered.length === 1 ? t.text : `${label}:\n${t.text}`)
    if (t.images?.length) {
      images.push(...t.images)
    }
  }
  const items = []
  if (lines.length > 0) items.push({ text: { text: lines.join("\n\n") } })
  items.push(...images)
  return items.length ? items : [{ text: { text: " " } }]
}

export function parseResponsesRequest(body, defaults = {}) {
  const model = stripProviderPrefix(body?.model || defaults.model || "gpt-6.2-sol")
  const effort = normalizeEffort(
    body?.reasoning?.effort || body?.reasoning_effort || body?.effort,
    defaults.defaultEffort || "medium",
  )
  const serviceTier = resolveRequestServiceTier(body, defaults)
  const stream = body?.stream === true
  const previousResponseId = typeof body?.previous_response_id === "string" ? body.previous_response_id.trim() : ""

  const { dynamicTools, toolChoiceHint, toolRenameHint, customToolNames, toolNameMap, toolAliasMap } = normalizeDynamicTools(
    body?.tools,
    body?.tool_choice,
  )
  // History names must match the renamed dynamic tools, or the model will
  // replay a reserved name and hit the backend's built-in tool again.
  const aliasName = (name) => toolAliasMap.get(String(name || "")) || name
  const sysParts = []
  const devParts = []
  if (typeof body?.instructions === "string" && body.instructions.trim()) {
    sysParts.push(body.instructions.trim())
  }

  const turns = []
  const toolResults = []
  const input = body?.input
  if (typeof input === "string") {
    turns.push({ role: "user", text: input, images: [] })
  } else if (Array.isArray(input)) {
    for (const item of input) {
      if (!item) continue
      if (typeof item === "string") {
        turns.push({ role: "user", text: item, images: [] })
        continue
      }
      if (item.type === "function_call") {
        turns.push({ role: "assistant", text: `[Function Call ${aliasName(item.name)}]: ${item.arguments || "{}"}`, images: [] })
        continue
      }
      if (item.type === "function_call_output") {
        turns.push({ role: "tool", text: `[Function Output ${item.call_id || ""}]: ${typeof item.output === "string" ? item.output : JSON.stringify(item.output ?? "")}`, images: [] })
        continue
      }
      if (item.type === "custom_tool_call") {
        const input = typeof item.input === "string" ? item.input : JSON.stringify(item.input ?? "")
        turns.push({ role: "assistant", text: `[Custom Tool Call ${aliasName(item.name)}]: ${input}`, images: [] })
        continue
      }
      if (item.type === "custom_tool_call_output") {
        turns.push({ role: "tool", text: `[Custom Tool Output ${item.call_id || ""}]: ${typeof item.output === "string" ? item.output : JSON.stringify(item.output ?? "")}`, images: [] })
        continue
      }
      if (item.type === "reasoning" || item.type === "item_reference") {
        continue
      }
      if (item.type === "input_text" && typeof item.text === "string") {
        turns.push({ role: "user", text: item.text, images: [] })
        continue
      }
      if (!item.role && item.type && item.type !== "message") {
        continue
      }
      const role = String(item.role || "user").toLowerCase()
      const { text, images } = extractTextAndImages(item.content, aliasName)
      if (role === "system") {
        if (text.trim()) sysParts.push(text.trim())
      } else if (role === "developer") {
        if (text.trim()) devParts.push(text.trim())
      } else {
        turns.push({ role, text, images })
      }
    }
    // Extract contiguous trailing tool output items for live RespondServerRequest continuation.
    for (let i = input.length - 1; i >= 0; i--) {
      const item = input[i]
      if (item && typeof item === "object" && (item.type === "function_call_output" || item.type === "custom_tool_call_output")) {
        toolResults.unshift({
          callId: String(item.call_id || ""),
          content: item.output ?? "",
          isError: false,
        })
      } else {
        break
      }
    }
  }

  const { baseInstructions, developerInstructions } = splitInstructions(
    sysParts,
    devParts,
    dynamicTools.length > 0,
    toolChoiceHint,
    toolRenameHint,
  )

  const outputSchema =
    body?.text?.format?.type === "json_schema" && body.text.format.schema && typeof body.text.format.schema === "object"
      ? body.text.format.schema
      : undefined

  const configFingerprint = computeConfigFingerprint({
    model,
    serviceTier,
    baseInstructions,
    developerInstructions,
    dynamicTools,
  })
  const chainInfo = computeTurnChainInfo({
    turns,
    configFingerprint,
    hasTrailingToolResults: toolResults.length > 0,
  })

  return {
    protocol: "responses",
    model,
    effort,
    serviceTier,
    stream,
    previousResponseId,
    baseInstructions,
    developerInstructions,
    dynamicTools,
    customToolNames,
    toolNameMap,
    toolAliasMap,
    toolResults,
    inputItems: formatConversationToInput(turns, Boolean(previousResponseId)),
    conversationPrefixHash: previousResponseId ? null : chainInfo.conversationPrefixHash,
    latestInputItems: previousResponseId ? null : chainInfo.latestInputItems,
    configFingerprint,
    filteredTurns: chainInfo.filteredTurns,
    outputSchema,
    reasoningSummary:
      body?.reasoning?.summary === "none" ? false : (defaults.reasoningSummary ?? true),
    includeUsage: true,
  }
}

export function parseChatRequest(body, defaults = {}) {
  const model = stripProviderPrefix(body?.model || defaults.model || "gpt-6.2-sol")
  const effort = normalizeEffort(
    body?.reasoning_effort || body?.reasoning?.effort || body?.effort,
    defaults.defaultEffort || "medium",
  )
  const serviceTier = resolveRequestServiceTier(body, defaults)
  const stream = body?.stream === true
  const includeUsage = body?.stream_options?.include_usage !== false

  const { dynamicTools, toolChoiceHint, toolRenameHint, customToolNames, toolNameMap, toolAliasMap } = normalizeDynamicTools(
    body?.tools,
    body?.tool_choice,
  )
  const aliasName = (name) => toolAliasMap.get(String(name || "")) || name
  const sysParts = []
  const devParts = []
  const turns = []
  const toolResults = []
  const messages = Array.isArray(body?.messages) ? body.messages : []
  for (const msg of messages) {
    if (!msg) continue
    const role = String(msg.role || "user").toLowerCase()
    const { text, images } = extractTextAndImages(msg.content, aliasName)
    if (role === "system") {
      if (text.trim()) sysParts.push(text.trim())
    } else if (role === "developer") {
      if (text.trim()) devParts.push(text.trim())
    } else if (role === "tool") {
      turns.push({ role: "tool", text: `[Tool ${aliasName(msg.name || msg.tool_call_id || "")}]: ${text}`, images })
    } else {
      let combined = text
      if (Array.isArray(msg.tool_calls) && msg.tool_calls.length > 0) {
        const calls = msg.tool_calls.map((c) => `[Tool Call ${aliasName(c.function?.name)}]: ${c.function?.arguments || "{}"}`).join("\n")
        combined = combined ? `${combined}\n${calls}` : calls
      }
      turns.push({ role, text: combined, images })
    }
  }

  // Extract contiguous trailing role="tool" messages for live RespondServerRequest continuation.
  for (let i = messages.length - 1; i >= 0; i--) {
    const msg = messages[i]
    if (msg && String(msg.role || "").toLowerCase() === "tool") {
      toolResults.unshift({
        callId: String(msg.tool_call_id || ""),
        content: msg.content ?? "",
        isError: false,
      })
    } else {
      break
    }
  }

  const { baseInstructions, developerInstructions } = splitInstructions(
    sysParts,
    devParts,
    dynamicTools.length > 0,
    toolChoiceHint,
    toolRenameHint,
  )

  const outputSchema =
    body?.response_format?.type === "json_schema" && body.response_format.json_schema?.schema
      ? body.response_format.json_schema.schema
      : undefined

  const configFingerprint = computeConfigFingerprint({
    model,
    serviceTier,
    baseInstructions,
    developerInstructions,
    dynamicTools,
  })
  const chainInfo = computeTurnChainInfo({
    turns,
    configFingerprint,
    hasTrailingToolResults: toolResults.length > 0,
  })

  return {
    protocol: "chat",
    model,
    effort,
    serviceTier,
    stream,
    previousResponseId: "",
    baseInstructions,
    developerInstructions,
    dynamicTools,
    customToolNames,
    toolNameMap,
    toolAliasMap,
    toolResults,
    inputItems: formatConversationToInput(turns, false),
    conversationPrefixHash: chainInfo.conversationPrefixHash,
    latestInputItems: chainInfo.latestInputItems,
    configFingerprint,
    filteredTurns: chainInfo.filteredTurns,
    outputSchema,
    reasoningSummary: defaults.reasoningSummary ?? true,
    includeUsage,
  }
}

export function parseAnthropicRequest(body, defaults = {}) {
  const model = stripProviderPrefix(body?.model || defaults.model || "gpt-6.2-sol")
  let effort = normalizeEffort(defaults.defaultEffort, "medium")
  if (body?.output_config?.effort) {
    effort = normalizeEffort(body.output_config.effort, effort)
  } else if (body?.thinking?.type === "disabled") {
    effort = "low"
  } else if (body?.thinking?.type === "enabled") {
    if (effort === "low" || effort === "medium") {
      effort = "high"
    }
  } else if (body?.effort) {
    effort = normalizeEffort(body.effort, effort)
  }
  const serviceTier = resolveRequestServiceTier(body, defaults)
  const stream = body?.stream === true

  const { dynamicTools, toolChoiceHint, toolRenameHint, customToolNames, toolNameMap, toolAliasMap } = normalizeDynamicTools(
    body?.tools,
    body?.tool_choice,
  )
  const aliasName = (name) => toolAliasMap.get(String(name || "")) || name
  const sysParts = []
  if (typeof body?.system === "string" && body.system.trim()) {
    sysParts.push(body.system.trim())
  } else if (Array.isArray(body?.system)) {
    const sys = extractTextAndImages(body.system).text.trim()
    if (sys) sysParts.push(sys)
  }

  const turns = []
  const toolResults = []
  const messages = Array.isArray(body?.messages) ? body.messages : []
  for (const msg of messages) {
    if (!msg) continue
    const role = String(msg.role || "user").toLowerCase()
    const { text, images } = extractTextAndImages(msg.content, aliasName)
    turns.push({ role, text, images })
  }

  // Extract tool_result blocks from the final user message for live RespondServerRequest continuation.
  const lastMsg = messages[messages.length - 1]
  if (lastMsg && String(lastMsg.role || "").toLowerCase() === "user" && Array.isArray(lastMsg.content)) {
    const trailingNotes = []
    for (const block of lastMsg.content) {
      if (block?.type === "tool_result") {
        toolResults.push({
          callId: String(block.tool_use_id || ""),
          content: block.content ?? "",
          isError: block.is_error === true,
        })
      } else if (block?.type === "text" && typeof block.text === "string" && block.text.trim()) {
        trailingNotes.push(block.text.trim())
      }
    }
    if (toolResults.length > 0 && trailingNotes.length > 0) {
      const lastRes = toolResults[toolResults.length - 1]
      const suffix = `\n\n${trailingNotes.join("\n")}`
      if (typeof lastRes.content === "string") lastRes.content += suffix
      else if (Array.isArray(lastRes.content)) lastRes.content = [...lastRes.content, { type: "text", text: suffix }]
      else lastRes.content = `${JSON.stringify(lastRes.content ?? "")}${suffix}`
    }
  }

  const { baseInstructions, developerInstructions } = splitInstructions(
    sysParts,
    [],
    dynamicTools.length > 0,
    toolChoiceHint,
    toolRenameHint,
  )

  const configFingerprint = computeConfigFingerprint({
    model,
    serviceTier,
    baseInstructions,
    developerInstructions,
    dynamicTools,
  })
  const chainInfo = computeTurnChainInfo({
    turns,
    configFingerprint,
    hasTrailingToolResults: toolResults.length > 0,
  })

  return {
    protocol: "anthropic",
    model,
    effort,
    serviceTier,
    stream,
    previousResponseId: "",
    baseInstructions,
    developerInstructions,
    dynamicTools,
    customToolNames,
    toolNameMap,
    toolAliasMap,
    toolResults,
    inputItems: formatConversationToInput(turns, false),
    conversationPrefixHash: chainInfo.conversationPrefixHash,
    latestInputItems: chainInfo.latestInputItems,
    configFingerprint,
    filteredTurns: chainInfo.filteredTurns,
    outputSchema: undefined,
    reasoningSummary: defaults.reasoningSummary ?? true,
    includeUsage: true,
  }
}

function sse(eventName, payload) {
  const data = typeof payload === "string" ? payload : JSON.stringify(payload)
  return eventName ? `event: ${eventName}\ndata: ${data}\n\n` : `data: ${data}\n\n`
}

function toResponsesUsage(u) {
  if (!u) {
    return {
      input_tokens: 0,
      input_tokens_details: { cached_tokens: 0 },
      output_tokens: 0,
      output_tokens_details: { reasoning_tokens: 0 },
      total_tokens: 0,
    }
  }
  return {
    input_tokens: u.inputTokens || 0,
    input_tokens_details: { cached_tokens: u.cachedInputTokens || 0 },
    output_tokens: u.outputTokens || 0,
    output_tokens_details: { reasoning_tokens: u.reasoningOutputTokens || 0 },
    total_tokens: u.totalTokens || (u.inputTokens || 0) + (u.outputTokens || 0),
  }
}

function toChatUsage(u) {
  if (!u) {
    return {
      prompt_tokens: 0,
      completion_tokens: 0,
      total_tokens: 0,
    }
  }
  return {
    prompt_tokens: u.inputTokens || 0,
    prompt_tokens_details: { cached_tokens: u.cachedInputTokens || 0 },
    completion_tokens: u.outputTokens || 0,
    completion_tokens_details: { reasoning_tokens: u.reasoningOutputTokens || 0 },
    total_tokens: u.totalTokens || (u.inputTokens || 0) + (u.outputTokens || 0),
  }
}

function buildResponsesObject({ id, createdAt, model, effort, serviceTier, status, text, reasoningText, toolCalls = [], msgItemId, reasoningItemId, outputItems, usage, error }) {
  const output = Array.isArray(outputItems) ? outputItems : []
  if (!Array.isArray(outputItems)) {
    if (reasoningText) {
      output.push({
        id: reasoningItemId,
        type: "reasoning",
        status: status === "completed" ? "completed" : "in_progress",
        summary: [{ type: "summary_text", text: reasoningText }],
      })
    }
    if (text || (status === "completed" && toolCalls.length === 0)) {
      output.push({
        id: msgItemId,
        type: "message",
        status: status === "completed" ? "completed" : "in_progress",
        role: "assistant",
        content: [
          {
            type: "output_text",
            text,
            annotations: [],
          },
        ],
      })
    }
    for (const tc of toolCalls) {
      if (tc.custom) {
        output.push({
          id: tc.itemId || `ctc_${crypto.randomBytes(8).toString("hex")}`,
          type: "custom_tool_call",
          status: "completed",
          call_id: tc.callId,
          name: tc.name,
          input: extractCustomToolInput(tc),
        })
        continue
      }
      output.push({
        id: tc.itemId || `fc_${crypto.randomBytes(8).toString("hex")}`,
        type: "function_call",
        status: "completed",
        call_id: tc.callId,
        name: tc.name,
        arguments: tc.argumentsJson,
      })
    }
  }
  return {
    id,
    object: "response",
    created_at: createdAt,
    status,
    error: error ? { code: "server_error", message: String(error) } : null,
    incomplete_details: null,
    instructions: null,
    model,
    output,
    output_text: text,
    parallel_tool_calls: true,
    reasoning: { effort, summary: reasoningText ? "auto" : null },
    service_tier: serviceTier || "default",
    usage: status === "completed" ? toResponsesUsage(usage) : null,
    metadata: {
      upstream: "codex-cloud-backend",
      thread_source: "aeon_child",
      ...(serviceTier ? { applied_service_tier: serviceTier } : {}),
    },
  }
}

/**
 * Executes a parsed protocol request against Codex Cloud (aeon_child) and returns a standard Web Response
 * (either text/event-stream SSE or application/json).
 */
export async function executeProtocolRequest(
  parsed,
  cred,
  {
    warmPool = true,
    sessionManager = defaultSessionManager,
    fetchImpl = fetch,
    signal,
    onComplete,
    onDebugEvent,
    explicitThreadId,
  } = {},
) {
  const respId = `resp_${crypto.randomBytes(12).toString("hex")}`
  const chatId = `chatcmpl-${crypto.randomBytes(12).toString("hex")}`
  const msgId = `msg_${crypto.randomBytes(12).toString("hex")}`
  const createdAt = Math.floor(Date.now() / 1000)

  const streamOpts = {
    model: parsed.model,
    effort: parsed.effort,
    serviceTier: parsed.serviceTier,
    inputItems: parsed.inputItems,
    latestInputItems: parsed.latestInputItems,
    baseInstructions: parsed.baseInstructions,
    developerInstructions: parsed.developerInstructions,
    dynamicTools: parsed.dynamicTools,
    toolResults: parsed.toolResults,
    conversationPrefixHash: parsed.conversationPrefixHash,
    outputSchema: parsed.outputSchema,
    reasoningSummary: parsed.reasoningSummary,
    warmPool,
    previousResponseId: parsed.previousResponseId,
    threadId: explicitThreadId,
    sessionManager,
    fetchImpl,
    signal,
    onDebugEvent,
  }

  const saveCompletedConversation = (threadId, effectiveModel, appliedServiceTier, text, toolCalls) => {
    if (!threadId) return
    if (parsed.protocol === "responses") {
      sessionManager.saveChain(respId, threadId, effectiveModel, cred?.accountId || "")
    }
    if (toolCalls.length === 0 && parsed.configFingerprint && Array.isArray(parsed.filteredTurns) && parsed.filteredTurns.length > 0) {
      const nextHash = computeCompletedThreadHash(parsed.configFingerprint, parsed.filteredTurns, text)
      sessionManager.saveConversationThread(nextHash, {
        threadId,
        accountId: cred?.accountId || "",
        model: effectiveModel,
        appliedServiceTier,
      })
    }
  }

  const buildErrorResponse = ({ message, status = 502, code = "", signIn }) => {
    const httpStatus = Number.isInteger(status) && status >= 400 && status < 600 ? status : 502
    const headers = {}
    if (httpStatus === 503 || httpStatus === 429) headers["Retry-After"] = "2"
    if (signIn === "expired") headers["X-Magpie-Sign-In"] = "expired"
    const msg = String(message || "Upstream Codex Cloud error")
    if (parsed.protocol === "anthropic") {
      const errType =
        httpStatus === 503
          ? "overloaded_error"
          : httpStatus === 429
            ? "rate_limit_error"
            : httpStatus === 401
              ? "authentication_error"
              : httpStatus === 400
                ? "invalid_request_error"
                : "api_error"
      return Response.json({ type: "error", error: { type: errType, message: msg } }, { status: httpStatus, headers })
    }
    const errType =
      httpStatus === 401
        ? "authentication_error"
        : httpStatus === 429
          ? "rate_limit_error"
          : httpStatus === 400
            ? "invalid_request_error"
            : "server_error"
    return Response.json(
      { error: { message: msg, type: errType, ...(code ? { code } : {}) } },
      { status: httpStatus, headers },
    )
  }

  // Non-streaming mode: collect full turn before responding.
  if (!parsed.stream) {
    let text = ""
    let reasoningText = ""
    let fallbackText = ""
    let usage = null
    let effectiveModel = parsed.model
    let appliedServiceTier = parsed.serviceTier || null
    let turnError = null
    let turnErrorStatus = 502
    let turnErrorCode = ""
    let turnErrorSignIn
    let threadId = null
    const toolCalls = []

    try {
      for await (const ev of executeAeonChildStream(cred, streamOpts)) {
        if (ev.type === "thread_ready") {
          threadId = ev.threadId
          if ("appliedServiceTier" in ev) appliedServiceTier = ev.appliedServiceTier
        } else if (ev.type === "text_delta") {
          text += ev.delta
        } else if (ev.type === "reasoning_summary_delta" || ev.type === "reasoning_delta") {
          reasoningText += ev.delta
        } else if (ev.type === "agent_message_completed" && ev.text) {
          fallbackText = ev.text
        } else if (ev.type === "tool_call") {
          const sentName = String(ev.name || "")
          toolCalls.push({
            ...ev,
            name: restoreToolName(parsed, sentName),
            itemId: `fc_${crypto.randomBytes(8).toString("hex")}`,
            custom: Boolean(parsed.customToolNames?.has(sentName)),
          })
        } else if (ev.type === "token_usage") {
          usage = ev.usage
        } else if (ev.type === "turn_completed") {
          usage = ev.usage || usage
          effectiveModel = ev.effectiveModel || effectiveModel
          if ("serviceTier" in ev) appliedServiceTier = ev.serviceTier
          turnError = ev.error
          if (ev.errorHttpStatus) turnErrorStatus = ev.errorHttpStatus
          if (ev.errorCode) turnErrorCode = ev.errorCode
          if (ev.errorSignIn) turnErrorSignIn = ev.errorSignIn
        }
      }
    } catch (err) {
      if (signal?.aborted) throw err
      return buildErrorResponse({
        message: err?.message || String(err),
        status: err?.httpStatus || 502,
        code: err?.code || "",
        signIn: err?.signIn,
      })
    }

    if (!text && fallbackText && toolCalls.length === 0) text = fallbackText
    if (turnError) {
      return buildErrorResponse({
        message: turnError,
        status: turnErrorStatus,
        code: turnErrorCode,
        signIn: turnErrorSignIn,
      })
    }

    saveCompletedConversation(threadId, effectiveModel, appliedServiceTier, text, toolCalls)
    onComplete?.({ model: effectiveModel, serviceTier: appliedServiceTier, usage, text, reasoningText, toolCalls, threadId })

    if (parsed.protocol === "responses") {
      const payload = buildResponsesObject({
        id: respId,
        createdAt,
        model: effectiveModel,
        effort: parsed.effort,
        serviceTier: appliedServiceTier,
        status: "completed",
        text,
        reasoningText,
        toolCalls,
        msgItemId: `msg_${crypto.randomBytes(8).toString("hex")}`,
        reasoningItemId: `rs_${crypto.randomBytes(8).toString("hex")}`,
        usage,
      })
      return Response.json(payload)
    }

    if (parsed.protocol === "anthropic") {
      const content = []
      if (reasoningText) content.push({ type: "thinking", thinking: reasoningText, signature: "" })
      if (text || toolCalls.length === 0) content.push({ type: "text", text })
      for (const tc of toolCalls) {
        content.push({
          type: "tool_use",
          id: tc.callId,
          name: tc.name,
          input: tc.argumentsObj || {},
        })
      }
      return Response.json({
        id: msgId,
        type: "message",
        role: "assistant",
        model: effectiveModel,
        content,
        stop_reason: toolCalls.length > 0 ? "tool_use" : "end_turn",
        stop_sequence: null,
        usage: {
          input_tokens: usage?.inputTokens || 0,
          cache_read_input_tokens: usage?.cachedInputTokens || 0,
          output_tokens: usage?.outputTokens || 0,
        },
      })
    }

    // OpenAI Chat Completions JSON
    return Response.json({
      id: chatId,
      object: "chat.completion",
      created: createdAt,
      model: effectiveModel,
      service_tier: appliedServiceTier || "default",
      choices: [
        {
          index: 0,
          message: {
            role: "assistant",
            content: toolCalls.length > 0 && !text ? null : text,
            ...(reasoningText ? { reasoning_content: reasoningText } : {}),
            ...(toolCalls.length > 0
              ? {
                  tool_calls: toolCalls.map((tc) => ({
                    id: tc.callId,
                    type: "function",
                    function: {
                      name: tc.name,
                      arguments: tc.argumentsJson,
                    },
                  })),
                }
              : {}),
          },
          finish_reason: toolCalls.length > 0 ? "tool_calls" : "stop",
        },
      ],
      usage: toChatUsage(usage),
    })
  }

  // Streaming SSE mode: wait for the first meaningful upstream event before committing HTTP 200 SSE
  // so pre-output errors (e.g. 503 SERVER_OVERLOADED / 429 / 401) return real HTTP status codes
  // that gateways (Magpie / OpenCode) can retry or fail over immediately.
  const encoder = new TextEncoder()
  const streamCtl = new AbortController()
  const onParentAbort = () => streamCtl.abort(signal?.reason)
  if (signal) {
    if (signal.aborted) streamCtl.abort(signal.reason)
    else signal.addEventListener("abort", onParentAbort, { once: true })
  }
  const effectiveStreamOpts = { ...streamOpts, signal: streamCtl.signal }
  const gen = executeAeonChildStream(cred, effectiveStreamOpts)

  let preflightThreadId = null
  let preflightEffectiveModel = parsed.model
  let preflightServiceTier = parsed.serviceTier || null
  let preflightUsage = null
  const preflightEvents = []
  let genExhausted = false

  try {
    while (true) {
      const step = await gen.next()
      if (step.done) {
        genExhausted = true
        break
      }
      const ev = step.value
      if (ev.type === "thread_ready") {
        preflightThreadId = ev.threadId
        if ("appliedServiceTier" in ev) preflightServiceTier = ev.appliedServiceTier
        continue
      }
      if (ev.type === "model_rerouted" && ev.toModel) {
        preflightEffectiveModel = ev.toModel
        continue
      }
      if (ev.type === "token_usage") {
        preflightUsage = ev.usage
        continue
      }
      if (
        ev.type === "reasoning_summary_delta" ||
        ev.type === "reasoning_delta" ||
        ev.type === "text_delta" ||
        ev.type === "tool_call" ||
        ev.type === "agent_message_completed" ||
        ev.type === "turn_completed"
      ) {
        if (ev.type === "turn_completed" && ev.error) {
          if (signal) signal.removeEventListener("abort", onParentAbort)
          streamCtl.abort()
          return buildErrorResponse({
            message: ev.error,
            status: ev.errorHttpStatus || 502,
            code: ev.errorCode || "",
            signIn: ev.errorSignIn,
          })
        }
        preflightEvents.push(ev)
        break
      }
    }
  } catch (err) {
    if (signal) signal.removeEventListener("abort", onParentAbort)
    streamCtl.abort()
    if (signal?.aborted) throw err
    return buildErrorResponse({
      message: err?.message || String(err),
      status: err?.httpStatus || 502,
      code: err?.code || "",
      signIn: err?.signIn,
    })
  }

  let closed = false
  let keepalive = null

  const bodyStream = new ReadableStream({
    async start(controller) {
      const emit = (chunk) => {
        if (closed) return
        try {
          controller.enqueue(encoder.encode(chunk))
        } catch {
          closed = true
        }
      }
      keepalive = setInterval(() => {
        emit(": keepalive\n\n")
      }, 5000)
      let seq = 0
      let text = ""
      let reasoningText = ""
      let fallbackText = ""
      let usage = preflightUsage
      let effectiveModel = preflightEffectiveModel
      let appliedServiceTier = preflightServiceTier
      let threadId = preflightThreadId
      const toolCalls = []
      const emittedOutputItems = []

      let msgItemId = `msg_${crypto.randomBytes(8).toString("hex")}`
      let reasoningItemId = `rs_${crypto.randomBytes(8).toString("hex")}`
      let reasoningActive = false
      let textActive = false
      let anyTextEmitted = false
      let currentReasoningText = ""
      let currentMsgText = ""
      let nextOutputIndex = 0
      let reasoningOutputIndex = 0
      let textOutputIndex = 0

      // Anthropic block indexes
      let anthropicBlockIndex = 0
      let anthropicThinkingIdx = -1
      let anthropicTextIdx = -1

      const closeTextIfOpen = () => {
        if (!textActive) return
        textActive = false
        if (parsed.protocol === "responses") {
          const itemObj = {
            id: msgItemId,
            type: "message",
            status: "completed",
            role: "assistant",
            content: [{ type: "output_text", text: currentMsgText, annotations: [] }],
          }
          emittedOutputItems.push(itemObj)
          emit(
            sse("response.output_text.done", {
              type: "response.output_text.done",
              sequence_number: seq++,
              item_id: msgItemId,
              output_index: textOutputIndex,
              content_index: 0,
              text: currentMsgText,
            }),
          )
          emit(
            sse("response.content_part.done", {
              type: "response.content_part.done",
              sequence_number: seq++,
              item_id: msgItemId,
              output_index: textOutputIndex,
              content_index: 0,
              part: { type: "output_text", text: currentMsgText, annotations: [] },
            }),
          )
          emit(
            sse("response.output_item.done", {
              type: "response.output_item.done",
              sequence_number: seq++,
              output_index: textOutputIndex,
              item: itemObj,
            }),
          )
        } else if (parsed.protocol === "anthropic" && anthropicTextIdx >= 0) {
          emit(sse("content_block_stop", { type: "content_block_stop", index: anthropicTextIdx }))
          anthropicTextIdx = -1
        }
        currentMsgText = ""
      }

      const closeReasoningIfOpen = () => {
        if (!reasoningActive) return
        reasoningActive = false
        if (parsed.protocol === "responses") {
          const itemObj = {
            id: reasoningItemId,
            type: "reasoning",
            status: "completed",
            summary: [{ type: "summary_text", text: currentReasoningText }],
          }
          emittedOutputItems.push(itemObj)
          emit(
            sse("response.reasoning_summary_text.done", {
              type: "response.reasoning_summary_text.done",
              sequence_number: seq++,
              item_id: reasoningItemId,
              output_index: reasoningOutputIndex,
              summary_index: 0,
              text: currentReasoningText,
            }),
          )
          emit(
            sse("response.reasoning_summary_part.done", {
              type: "response.reasoning_summary_part.done",
              sequence_number: seq++,
              item_id: reasoningItemId,
              output_index: reasoningOutputIndex,
              summary_index: 0,
              part: { type: "summary_text", text: currentReasoningText },
            }),
          )
          emit(
            sse("response.output_item.done", {
              type: "response.output_item.done",
              sequence_number: seq++,
              output_index: reasoningOutputIndex,
              item: itemObj,
            }),
          )
        } else if (parsed.protocol === "anthropic" && anthropicThinkingIdx >= 0) {
          emit(sse("content_block_stop", { type: "content_block_stop", index: anthropicThinkingIdx }))
          anthropicThinkingIdx = -1
        }
        currentReasoningText = ""
      }

      const openReasoningIfNeeded = () => {
        if (reasoningActive) return
        closeTextIfOpen()
        reasoningActive = true
        currentReasoningText = ""
        reasoningItemId = `rs_${crypto.randomBytes(8).toString("hex")}`
        if (parsed.protocol === "responses") {
          reasoningOutputIndex = nextOutputIndex++
          emit(
            sse("response.output_item.added", {
              type: "response.output_item.added",
              sequence_number: seq++,
              output_index: reasoningOutputIndex,
              item: { id: reasoningItemId, type: "reasoning", status: "in_progress", summary: [] },
            }),
          )
          emit(
            sse("response.reasoning_summary_part.added", {
              type: "response.reasoning_summary_part.added",
              sequence_number: seq++,
              item_id: reasoningItemId,
              output_index: reasoningOutputIndex,
              summary_index: 0,
              part: { type: "summary_text", text: "" },
            }),
          )
        } else if (parsed.protocol === "anthropic") {
          anthropicThinkingIdx = anthropicBlockIndex++
          emit(
            sse("content_block_start", {
              type: "content_block_start",
              index: anthropicThinkingIdx,
              content_block: { type: "thinking", thinking: "" },
            }),
          )
        }
      }

      const openTextIfNeeded = () => {
        if (textActive) return
        closeReasoningIfOpen()
        textActive = true
        anyTextEmitted = true
        currentMsgText = ""
        msgItemId = `msg_${crypto.randomBytes(8).toString("hex")}`
        if (parsed.protocol === "responses") {
          textOutputIndex = nextOutputIndex++
          emit(
            sse("response.output_item.added", {
              type: "response.output_item.added",
              sequence_number: seq++,
              output_index: textOutputIndex,
              item: { id: msgItemId, type: "message", status: "in_progress", role: "assistant", content: [] },
            }),
          )
          emit(
            sse("response.content_part.added", {
              type: "response.content_part.added",
              sequence_number: seq++,
              item_id: msgItemId,
              output_index: textOutputIndex,
              content_index: 0,
              part: { type: "output_text", text: "", annotations: [] },
            }),
          )
        } else if (parsed.protocol === "anthropic") {
          anthropicTextIdx = anthropicBlockIndex++
          emit(
            sse("content_block_start", {
              type: "content_block_start",
              index: anthropicTextIdx,
              content_block: { type: "text", text: "" },
            }),
          )
        }
      }

      try {
        // Emit opening envelope with confirmed serviceTier / model now that upstream is producing output.
        if (parsed.protocol === "responses") {
          const initial = buildResponsesObject({
            id: respId,
            createdAt,
            model: effectiveModel,
            effort: parsed.effort,
            serviceTier: appliedServiceTier,
            status: "in_progress",
            text: "",
            reasoningText: "",
            msgItemId,
            reasoningItemId,
            usage: null,
          })
          emit(sse("response.created", { type: "response.created", sequence_number: seq++, response: initial }))
          emit(sse("response.in_progress", { type: "response.in_progress", sequence_number: seq++, response: initial }))
        } else if (parsed.protocol === "chat") {
          emit(
            sse("", {
              id: chatId,
              object: "chat.completion.chunk",
              created: createdAt,
              model: effectiveModel,
              service_tier: appliedServiceTier || "default",
              choices: [{ index: 0, delta: { role: "assistant" }, finish_reason: null }],
            }),
          )
        } else if (parsed.protocol === "anthropic") {
          emit(
            sse("message_start", {
              type: "message_start",
              message: {
                id: msgId,
                type: "message",
                role: "assistant",
                model: effectiveModel,
                content: [],
                stop_reason: null,
                stop_sequence: null,
                usage: { input_tokens: 0, output_tokens: 0 },
              },
            }),
          )
        }

        const remainingEvents = async function* () {
          for (const ev of preflightEvents) yield ev
          if (!genExhausted) {
            while (true) {
              const step = await gen.next()
              if (step.done) break
              yield step.value
            }
          }
        }

        for await (const ev of remainingEvents()) {
          if (closed) break
          if (ev.type === "thread_ready") {
            threadId = ev.threadId
            if ("appliedServiceTier" in ev) appliedServiceTier = ev.appliedServiceTier
          } else if (ev.type === "reasoning_summary_delta" || ev.type === "reasoning_delta") {
            openReasoningIfNeeded()
            reasoningText += ev.delta
            currentReasoningText += ev.delta
            if (parsed.protocol === "responses") {
              emit(
                sse("response.reasoning_summary_text.delta", {
                  type: "response.reasoning_summary_text.delta",
                  sequence_number: seq++,
                  item_id: reasoningItemId,
                  output_index: reasoningOutputIndex,
                  summary_index: 0,
                  delta: ev.delta,
                }),
              )
            } else if (parsed.protocol === "chat") {
              emit(
                sse("", {
                  id: chatId,
                  object: "chat.completion.chunk",
                  created: createdAt,
                  model: effectiveModel,
                  service_tier: appliedServiceTier || "default",
                  choices: [{ index: 0, delta: { reasoning_content: ev.delta }, finish_reason: null }],
                }),
              )
            } else if (parsed.protocol === "anthropic") {
              emit(
                sse("content_block_delta", {
                  type: "content_block_delta",
                  index: anthropicThinkingIdx,
                  delta: { type: "thinking_delta", thinking: ev.delta },
                }),
              )
            }
          } else if (ev.type === "text_delta") {
            openTextIfNeeded()
            text += ev.delta
            currentMsgText += ev.delta
            if (parsed.protocol === "responses") {
              emit(
                sse("response.output_text.delta", {
                  type: "response.output_text.delta",
                  sequence_number: seq++,
                  item_id: msgItemId,
                  output_index: textOutputIndex,
                  content_index: 0,
                  delta: ev.delta,
                }),
              )
            } else if (parsed.protocol === "chat") {
              emit(
                sse("", {
                  id: chatId,
                  object: "chat.completion.chunk",
                  created: createdAt,
                  model: effectiveModel,
                  service_tier: appliedServiceTier || "default",
                  choices: [{ index: 0, delta: { content: ev.delta }, finish_reason: null }],
                }),
              )
            } else if (parsed.protocol === "anthropic") {
              emit(
                sse("content_block_delta", {
                  type: "content_block_delta",
                  index: anthropicTextIdx,
                  delta: { type: "text_delta", text: ev.delta },
                }),
              )
            }
          } else if (ev.type === "tool_call") {
            closeReasoningIfOpen()
            closeTextIfOpen()
            const sentName = String(ev.name || "")
            const isCustom = Boolean(parsed.customToolNames?.has(sentName))
            const itemId = `${isCustom ? "ctc" : "fc"}_${crypto.randomBytes(8).toString("hex")}`
            const tc = { ...ev, name: restoreToolName(parsed, sentName), itemId, custom: isCustom }
            toolCalls.push(tc)
            if (parsed.protocol === "responses") {
              const outIdx = nextOutputIndex++
              if (isCustom) {
                const input = extractCustomToolInput(tc)
                const customDoneItem = {
                  id: itemId,
                  type: "custom_tool_call",
                  status: "completed",
                  call_id: tc.callId,
                  name: tc.name,
                  input,
                }
                emittedOutputItems.push(customDoneItem)
                emit(
                  sse("response.output_item.added", {
                    type: "response.output_item.added",
                    sequence_number: seq++,
                    output_index: outIdx,
                    item: {
                      id: itemId,
                      type: "custom_tool_call",
                      status: "in_progress",
                      call_id: tc.callId,
                      name: tc.name,
                      input: "",
                    },
                  }),
                )
                emit(
                  sse("response.custom_tool_call_input.delta", {
                    type: "response.custom_tool_call_input.delta",
                    sequence_number: seq++,
                    item_id: itemId,
                    output_index: outIdx,
                    delta: input,
                  }),
                )
                emit(
                  sse("response.custom_tool_call_input.done", {
                    type: "response.custom_tool_call_input.done",
                    sequence_number: seq++,
                    item_id: itemId,
                    output_index: outIdx,
                    input,
                  }),
                )
                emit(
                  sse("response.output_item.done", {
                    type: "response.output_item.done",
                    sequence_number: seq++,
                    output_index: outIdx,
                    item: customDoneItem,
                  }),
                )
              } else {
                const fcDoneItem = {
                  id: itemId,
                  type: "function_call",
                  status: "completed",
                  call_id: tc.callId,
                  name: tc.name,
                  arguments: tc.argumentsJson,
                }
                emittedOutputItems.push(fcDoneItem)
                emit(
                  sse("response.output_item.added", {
                    type: "response.output_item.added",
                    sequence_number: seq++,
                    output_index: outIdx,
                    item: {
                      id: itemId,
                      type: "function_call",
                      status: "in_progress",
                      call_id: tc.callId,
                      name: tc.name,
                      arguments: "",
                    },
                  }),
                )
                emit(
                  sse("response.function_call_arguments.delta", {
                    type: "response.function_call_arguments.delta",
                    sequence_number: seq++,
                    item_id: itemId,
                    output_index: outIdx,
                    delta: tc.argumentsJson,
                  }),
                )
                emit(
                  sse("response.function_call_arguments.done", {
                    type: "response.function_call_arguments.done",
                    sequence_number: seq++,
                    item_id: itemId,
                    output_index: outIdx,
                    arguments: tc.argumentsJson,
                  }),
                )
                emit(
                  sse("response.output_item.done", {
                    type: "response.output_item.done",
                    sequence_number: seq++,
                    output_index: outIdx,
                    item: fcDoneItem,
                  }),
                )
              }
            } else if (parsed.protocol === "chat") {
              emit(
                sse("", {
                  id: chatId,
                  object: "chat.completion.chunk",
                  created: createdAt,
                  model: effectiveModel,
                  service_tier: appliedServiceTier || "default",
                  choices: [
                    {
                      index: 0,
                      delta: {
                        tool_calls: [
                          {
                            index: tc.index,
                            id: tc.callId,
                            type: "function",
                            function: {
                              name: tc.name,
                              arguments: tc.argumentsJson,
                            },
                          },
                        ],
                      },
                      finish_reason: null,
                    },
                  ],
                }),
              )
            } else if (parsed.protocol === "anthropic") {
              const blockIdx = anthropicBlockIndex++
              emit(
                sse("content_block_start", {
                  type: "content_block_start",
                  index: blockIdx,
                  content_block: {
                    type: "tool_use",
                    id: tc.callId,
                    name: tc.name,
                    input: {},
                  },
                }),
              )
              emit(
                sse("content_block_delta", {
                  type: "content_block_delta",
                  index: blockIdx,
                  delta: {
                    type: "input_json_delta",
                    partial_json: tc.argumentsJson,
                  },
                }),
              )
              emit(sse("content_block_stop", { type: "content_block_stop", index: blockIdx }))
            }
          } else if (ev.type === "agent_message_completed" && ev.text) {
            fallbackText = ev.text
          } else if (ev.type === "token_usage") {
            usage = ev.usage
          } else if (ev.type === "turn_completed") {
            usage = ev.usage || usage
            effectiveModel = ev.effectiveModel || effectiveModel
            if ("serviceTier" in ev) appliedServiceTier = ev.serviceTier
            if (ev.error) throw new Error(ev.error)
          }
        }

        if (closed) return

        // If upstream coalesced text only into itemCompleted without deltas, emit it now.
        if (!text && fallbackText && toolCalls.length === 0) {
          openTextIfNeeded()
          text = fallbackText
          currentMsgText = fallbackText
          if (parsed.protocol === "responses") {
            emit(
              sse("response.output_text.delta", {
                type: "response.output_text.delta",
                sequence_number: seq++,
                item_id: msgItemId,
                output_index: textOutputIndex,
                content_index: 0,
                delta: text,
              }),
            )
          } else if (parsed.protocol === "chat") {
            emit(
              sse("", {
                id: chatId,
                object: "chat.completion.chunk",
                created: createdAt,
                model: effectiveModel,
                service_tier: appliedServiceTier || "default",
                choices: [{ index: 0, delta: { content: text }, finish_reason: null }],
              }),
            )
          } else if (parsed.protocol === "anthropic") {
            emit(
              sse("content_block_delta", {
                type: "content_block_delta",
                index: anthropicTextIdx,
                delta: { type: "text_delta", text },
              }),
            )
          }
        }

        closeReasoningIfOpen()
        if (!anyTextEmitted && toolCalls.length === 0) openTextIfNeeded()
        closeTextIfOpen()

        saveCompletedConversation(threadId, effectiveModel, appliedServiceTier, text, toolCalls)
        onComplete?.({ model: effectiveModel, serviceTier: appliedServiceTier, usage, text, reasoningText, toolCalls, threadId })

        if (parsed.protocol === "responses") {
          const doneResp = buildResponsesObject({
            id: respId,
            createdAt,
            model: effectiveModel,
            effort: parsed.effort,
            serviceTier: appliedServiceTier,
            status: "completed",
            text,
            reasoningText,
            toolCalls,
            msgItemId,
            reasoningItemId,
            outputItems: emittedOutputItems,
            usage,
          })
          emit(sse("response.completed", { type: "response.completed", sequence_number: seq++, response: doneResp }))
        } else if (parsed.protocol === "chat") {
          emit(
            sse("", {
              id: chatId,
              object: "chat.completion.chunk",
              created: createdAt,
              model: effectiveModel,
              service_tier: appliedServiceTier || "default",
              choices: [{ index: 0, delta: {}, finish_reason: toolCalls.length > 0 ? "tool_calls" : "stop" }],
            }),
          )
          if (parsed.includeUsage && usage) {
            emit(
              sse("", {
                id: chatId,
                object: "chat.completion.chunk",
                created: createdAt,
                model: effectiveModel,
                service_tier: appliedServiceTier || "default",
                choices: [],
                usage: toChatUsage(usage),
              }),
            )
          }
          emit(sse("", "[DONE]"))
        } else if (parsed.protocol === "anthropic") {
          emit(
            sse("message_delta", {
              type: "message_delta",
              delta: { stop_reason: toolCalls.length > 0 ? "tool_use" : "end_turn", stop_sequence: null },
              usage: {
                input_tokens: usage?.inputTokens || 0,
                cache_read_input_tokens: usage?.cachedInputTokens || 0,
                cache_creation_input_tokens: usage?.cacheWriteInputTokens || 0,
                output_tokens: usage?.outputTokens || 0,
              },
            }),
          )
          emit(sse("message_stop", { type: "message_stop" }))
        }
      } catch (err) {
        if (!closed) {
          const msg = err?.message || String(err)
          if (parsed.protocol === "responses") {
            emit(sse("error", { type: "error", message: msg, code: "server_error" }))
          } else if (parsed.protocol === "anthropic") {
            emit(sse("error", { type: "error", error: { type: "api_error", message: msg } }))
          } else {
            emit(sse("", { error: { message: msg, type: "server_error" } }))
            emit(sse("", "[DONE]"))
          }
        }
      } finally {
        if (signal) signal.removeEventListener("abort", onParentAbort)
        if (keepalive) {
          clearInterval(keepalive)
          keepalive = null
        }
        if (!closed) {
          closed = true
          try {
            controller.close()
          } catch {}
        }
      }
    },
    cancel() {
      closed = true
      if (keepalive) {
        clearInterval(keepalive)
        keepalive = null
      }
      if (signal) signal.removeEventListener("abort", onParentAbort)
      streamCtl.abort()
      gen.return?.().catch?.(() => {})
    },
  })

  return new Response(bodyStream, {
    status: 200,
    headers: {
      "Content-Type": "text/event-stream; charset=utf-8",
      "Cache-Control": "no-cache, no-transform",
      Connection: "keep-alive",
    },
  })
}

export function buildModelsListResponse(models) {
  const now = Math.floor(Date.now() / 1000)
  return {
    object: "list",
    data: models.map((m) => ({
      id: m.id,
      object: "model",
      created: now,
      owned_by: "codex-aeon",
      display_name: m.name || `Codex Aeon · ${m.displayName || m.id}`,
      name: m.name || `Codex Aeon · ${m.displayName || m.id}`,
      context_length: m.context || 272000,
      max_output_tokens: m.output || 128000,
      supported_reasoning_efforts: m.efforts || ["low", "medium", "high", "xhigh", "max"],
      supported_service_tiers: m.serviceTiers || ["fast"],
    })),
  }
}
