// OpenCode 1.x & Magpie plugin host entry: export only plugin functions
// (OpenCode 1.x rejects packages whose entry exports non-plugin values).
// OpenCode 2.x loads ./opencode2.mjs via package.json exports["."].
export { CodexAeonPlugin } from "./index.mjs"
