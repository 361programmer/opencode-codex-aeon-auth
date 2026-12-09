import test from "node:test"
import assert from "node:assert/strict"
import { RPC_METHODS } from "../lib/constants.mjs"
import { AeonChildSessionManager, executeAeonChildStream, iterNdjsonEnvelopes } from "../lib/aeon-client.mjs"
import { parseResponsesRequest, executeProtocolRequest } from "../lib/translator.mjs"
import { makeMockAsbFetch } from "./helpers.mjs"

test("NDJSON envelope reader accepts multi-megabyte image lines split across chunks", async () => {
  const payload = "A".repeat(8 * 1024 * 1024)
  const line = JSON.stringify({ result: { event: { image: payload } } })
  const bytes = new TextEncoder().encode(line)
  const body = new ReadableStream({
    start(controller) {
      controller.enqueue(bytes.slice(0, 1_000_000))
      controller.enqueue(bytes.slice(1_000_000))
      controller.close()
    },
  })
  const envs = []
  for await (const env of iterNdjsonEnvelopes(body)) envs.push(env)
  assert.equal(envs.length, 1)
  assert.equal(envs[0].result.event.image.length, payload.length)
})

test("AeonChildSessionManager isolates standby pool by serviceTier and reflects server downgrade", async () => {
  const { fetchImpl } = makeMockAsbFetch()
  const mgr = new AeonChildSessionManager({ maxStandby: 4 })
  const cred = { accessToken: "tok", accountId: "acct-1" }

  const a = await mgr.acquireThread(cred, { model: "gpt-6.2-astra", serviceTier: "fast", warmPool: true, fetchImpl })
  assert.equal(a.appliedServiceTier, "fast")
  // Wait for async replenish
  await new Promise((r) => setTimeout(r, 20))

  // Acquiring default tier must NOT reuse the fast standby thread
  const b = await mgr.acquireThread(cred, { model: "gpt-6.2-astra", serviceTier: null, warmPool: true, fetchImpl })
  assert.equal(b.reused, false)
  assert.equal(b.appliedServiceTier, null)

  // Acquiring fast again DOES reuse the fast standby thread
  const c = await mgr.acquireThread(cred, { model: "gpt-6.2-astra", serviceTier: "fast", warmPool: true, fetchImpl })
  assert.equal(c.reused, true)
  assert.equal(c.appliedServiceTier, "fast")

  // Server downgrade (ultrafast -> null) is reflected in appliedServiceTier
  const d = await mgr.acquireThread(cred, { model: "gpt-6.2-astra", serviceTier: "ultrafast", warmPool: false, fetchImpl })
  assert.equal(d.appliedServiceTier, null)

  // Standby pool also prewarms and isolates threads with baseInstructions + dynamicTools
  const toolsA = [{ function: { name: "read", description: "read", inputSchema: { type: "object" } } }]
  const toolsB = [{ function: { name: "write", description: "write", inputSchema: { type: "object" } } }]
  const t1 = await mgr.acquireThread(cred, {
    model: "gpt-6.2-astra",
    serviceTier: "fast",
    baseInstructions: "Agent sys",
    dynamicTools: toolsA,
    warmPool: true,
    fetchImpl,
  })
  assert.equal(t1.reused, false)
  await new Promise((r) => setTimeout(r, 20))
  const t2 = await mgr.acquireThread(cred, {
    model: "gpt-6.2-astra",
    serviceTier: "fast",
    baseInstructions: "Agent sys",
    dynamicTools: toolsA,
    warmPool: true,
    fetchImpl,
  })
  assert.equal(t2.reused, true)
  const t3 = await mgr.acquireThread(cred, {
    model: "gpt-6.2-astra",
    serviceTier: "fast",
    baseInstructions: "Agent sys",
    dynamicTools: toolsB,
    warmPool: true,
    fetchImpl,
  })
  assert.equal(t3.reused, false)
})

test("Cached threads (convThreads, standby, previousResponseId) recover from Attach HTTP 400 unknown thread", async () => {
  const cred = { accessToken: "tok", accountId: "acct-1" }
  const enc = new TextEncoder()

  const makeFetchWithDeadThreads = (deadIds) => {
    let seq = 0
    const calls = []
    const fetchImpl = async (_url, init = {}) => {
      const body = init.body ? JSON.parse(init.body) : {}
      calls.push(body)
      if (body.method === RPC_METHODS.PREWARM) {
        seq += 1
        return Response.json({ serviceTier: { null: {} }, thread: { id: `th-${seq}`, model: body.request.model } })
      }
      if (body.method === RPC_METHODS.RESUME) {
        return Response.json({})
      }
      if (body.method === RPC_METHODS.ATTACH) {
        if (deadIds.has(body.request.threadId)) {
          return Response.json({ message: "unknown thread" }, { status: 400 })
        }
        const stream = new ReadableStream({
          start(ctrl) {
            ctrl.enqueue(enc.encode(`${JSON.stringify({ result: { notification: { turnStarted: { params: { turn: { id: "t1" } } } } } })}\n`))
            ctrl.enqueue(enc.encode(`${JSON.stringify({ result: { notification: { itemAgentMessageDelta: { params: { turnId: "t1", delta: "RECOVERED" } } } } })}\n`))
            ctrl.enqueue(enc.encode(`${JSON.stringify({ result: { notification: { turnCompleted: { params: { turn: { id: "t1", status: "TURN_STATUS_COMPLETED" } } } } } })}\n`))
            ctrl.close()
          },
        })
        return new Response(stream, { status: 200, headers: { "Content-Type": "application/x-ndjson" } })
      }
      if (body.method === RPC_METHODS.ADD_USER_MESSAGE) {
        return Response.json({ turn: { id: "t1", status: "TURN_STATUS_IN_PROGRESS" } })
      }
      return Response.json({})
    }
    return { fetchImpl, calls }
  }

  // 1. Standby thread returns 400 unknown thread on Attach -> falls back to fresh Prewarm
  {
    const dead = new Set(["th-dead-standby"])
    const { fetchImpl, calls } = makeFetchWithDeadThreads(dead)
    const mgr = new AeonChildSessionManager({ maxStandby: 2 })
    mgr.standby.push({
      key: mgr._key(cred, "gpt-6.2-astra", { serviceTier: "" }),
      threadId: "th-dead-standby",
      appliedServiceTier: null,
      createdAt: Date.now(),
    })
    const req = parseResponsesRequest({ model: "gpt-6.2-astra", input: "hi", stream: false })
    const res = await executeProtocolRequest(req, cred, { fetchImpl, sessionManager: mgr, warmPool: false })
    assert.equal(res.status, 200)
    assert.equal((await res.json()).output_text, "RECOVERED")
    assert.equal(calls.filter((c) => c.method === RPC_METHODS.PREWARM).length, 1)
  }

  // 2. previousResponseId chain returns 400 unknown thread on Attach -> deletes stale chain and falls back to fresh Prewarm
  {
    const dead = new Set(["th-dead-chain"])
    const { fetchImpl } = makeFetchWithDeadThreads(dead)
    const mgr = new AeonChildSessionManager()
    mgr.saveChain("resp_stale", "th-dead-chain", "gpt-6.2-astra", cred.accountId)
    const req = parseResponsesRequest({
      model: "gpt-6.2-astra",
      previous_response_id: "resp_stale",
      input: "follow up",
      stream: false,
    })
    const res = await executeProtocolRequest(req, cred, { fetchImpl, sessionManager: mgr, warmPool: false })
    assert.equal(res.status, 200)
    assert.equal((await res.json()).output_text, "RECOVERED")
    assert.equal(mgr.getChain("resp_stale", cred.accountId), null)
  }

  // 3. convThreads returns 400 thread not found on Attach -> drops stale entry and falls back to fresh Prewarm
  {
    const { fetchImpl } = makeFetchWithDeadThreads(new Set(["th-dead-conv"]))
    const mgr = new AeonChildSessionManager()
    const turn2 = parseResponsesRequest({
      model: "gpt-6.2-astra",
      input: [
        { role: "user", content: "q1" },
        { role: "assistant", content: "a1" },
        { role: "user", content: "q2" },
      ],
      stream: false,
    })
    mgr.saveConversationThread(turn2.conversationPrefixHash, {
      threadId: "th-dead-conv",
      accountId: cred.accountId,
      model: "gpt-6.2-astra",
      appliedServiceTier: null,
    })
    const out = []
    for await (const ev of executeAeonChildStream(cred, {
      model: turn2.model,
      effort: turn2.effort,
      inputItems: turn2.inputItems,
      latestInputItems: turn2.latestInputItems,
      conversationPrefixHash: turn2.conversationPrefixHash,
      warmPool: false,
      sessionManager: mgr,
      fetchImpl,
    })) {
      out.push(ev)
    }
    assert.ok(out.some((e) => e.type === "text_delta" && e.delta === "RECOVERED"))
  }
})
