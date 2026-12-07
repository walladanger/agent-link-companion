import { spawn } from "node:child_process";
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { homedir } from "node:os";
import { redact } from "./redact.mjs";

const OPENCODE_BIN = process.env.OPENCODE_BIN || "opencode.cmd";
const OPENCODE_CWD = process.env.OPENCODE_CWD || process.cwd();
// Default model for `opencode_run`. Local models must be loaded at >= 12k context
// (LM Studio defaults to 8192, which fails OpenCode's ~10k-token build prompt).
const OPENCODE_DEFAULT_MODEL = process.env.OPENCODE_DEFAULT_MODEL || "lmstudio/qwen3.8-27b";

const TASK_STORE = process.env.GTQ_TASK_STORE || join(homedir(), ".agentlink", "tasks.json");
function readTaskStore() {
  try { return JSON.parse(readFileSync(TASK_STORE, "utf8")); } catch { return { tasks: {} }; }
}
function writeTaskStore(t) { writeFileSync(TASK_STORE, JSON.stringify(t, null, 2)); }

const string = { type: "string" };
const definitions = [
  ["opencode_models", "List available OpenCode models.", {}, [], false],
  ["opencode_session_list", "List OpenCode sessions.", {}, [], false],
  [
    "opencode_run",
    "Run an OpenCode task with a message and return the output. May take up to 120s.",
    { message: string, model: string, agent: string, format: { type: "string", enum: ["default", "json"] } },
    ["message"],
    true,
  ],
  ["task_status", "Get status of a task by ID from the shared task store.", { task_id: string }, ["task_id"], false],
  ["task_result", "Get the result/output of a completed task.", { task_id: string }, ["task_id"], false],
  ["task_cancel", "Request cancellation of a queued/running task.", { task_id: string }, ["task_id"], true],
  ["connection_health", "Check OpenCode + task store health.", {}, [], false],
];

const tools = definitions.map(([name, description, properties, required, write]) => ({
  name,
  description,
  inputSchema: { type: "object", properties, required, additionalProperties: false },
  annotations: { readOnlyHint: !write, destructiveHint: write, idempotentHint: false, openWorldHint: true },
}));

const output = (value) => process.stdout.write(`${JSON.stringify(value)}\n`);

function runOpencode(args, timeoutMs = 120000) {
  return new Promise((resolve, reject) => {
    const child = spawn(OPENCODE_BIN, args, { cwd: OPENCODE_CWD, shell: true, stdio: ["ignore", "pipe", "pipe"] });
    let stdout = "";
    let stderr = "";
    const timer = setTimeout(() => { child.kill(); reject(new Error("opencode timed out")); }, timeoutMs);
    child.stdout.on("data", (d) => { stdout += d; });
    child.stderr.on("data", (d) => { stderr += d; });
    child.on("close", (code) => {
      clearTimeout(timer);
      resolve({ code, stdout: redact(stdout), stderr: redact(stderr) });
    });
    child.on("error", (e) => { clearTimeout(timer); reject(e); });
  });
}

async function handle(message) {
  if (message?.jsonrpc !== "2.0" || typeof message.method !== "string")
    return output({ jsonrpc: "2.0", id: null, error: { code: -32600, message: "Invalid request" } });
  if (!Object.hasOwn(message, "id")) return;
  const reply = (result) => output({ jsonrpc: "2.0", id: message.id, result });
  switch (message.method) {
    case "initialize":
      return reply({
        protocolVersion: ["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"].includes(message.params?.protocolVersion)
          ? message.params.protocolVersion : "2025-06-18",
        capabilities: { tools: {} },
        serverInfo: { name: "opencode-mcp-server", version: "0.1.0" },
      });
    case "ping": return reply({});
    case "tools/list": return reply({ tools });
    case "tools/call": {
      try {
        const tool = tools.find((t) => t.name === message.params?.name);
        const args = message.params?.arguments ?? {};
        if (!tool) throw new Error("Unknown tool");
        let result;
        if (tool.name === "opencode_models") {
          const r = await runOpencode(["models"]);
          result = r.stdout || r.stderr;
        } else if (tool.name === "opencode_session_list") {
          const r = await runOpencode(["session", "list"]);
          result = r.stdout || r.stderr;
        } else if (tool.name === "opencode_run") {
          if (typeof args.message !== "string" || !args.message.trim()) throw new Error("message required");
          const cliArgs = ["run", "--auto"];
          if (args.model) cliArgs.push("--model", args.model);
          else if (OPENCODE_DEFAULT_MODEL) cliArgs.push("--model", OPENCODE_DEFAULT_MODEL);
          if (args.agent) cliArgs.push("--agent", args.agent);
          if (args.format) cliArgs.push("--format", args.format);
          cliArgs.push(args.message);
          const r = await runOpencode(cliArgs, 180000);
          result = (r.stdout + (r.stderr ? "\n--- stderr ---\n" + r.stderr : "")).trim();
        } else if (tool.name === "task_status" || tool.name === "task_result") {
          if (typeof args.task_id !== "string" || !args.task_id.trim()) throw new Error("task_id required");
          const store = readTaskStore();
          const t = store.tasks?.[args.task_id];
          if (!t) throw new Error("unknown task");
          result = tool.name === "task_status"
            ? `status=${t.status} repo=${t.repo} issue=${t.issue} created=${t.createdAt}` + (t.completedAt ? ` completed=${t.completedAt}` : "")
            : (t.result || t.error || "(no result yet)");
        } else if (tool.name === "task_cancel") {
          if (typeof args.task_id !== "string" || !args.task_id.trim()) throw new Error("task_id required");
          const store = readTaskStore();
          const t = store.tasks?.[args.task_id];
          if (!t) throw new Error("unknown task");
          if (t.status === "completed" || t.status === "failed") throw new Error("cannot cancel finished task");
          t.status = "cancelled";
          t.cancelledAt = new Date().toISOString();
          writeTaskStore(store);
          result = `task ${args.task_id} cancelled`;
        } else if (tool.name === "connection_health") {
          const store = readTaskStore();
          const n = Object.keys(store.tasks || {}).length;
          result = `ok; taskStore=${TASK_STORE}; tasks=${n}; opencode=available`;
        }
        return reply({ content: [{ type: "text", text: redact(result || "(no output)") }] });
      } catch (error) {
        return reply({ isError: true, content: [{ type: "text", text: redact(error.message) }] });
      }
    }
    default: return output({ jsonrpc: "2.0", id: message.id, error: { code: -32601, message: "Method not found" } });
  }
}

let pending = "";
let chain = Promise.resolve();
process.stdin.setEncoding("utf8");
process.stdin.on("data", (chunk) => {
  pending += chunk;
  for (;;) {
    const end = pending.indexOf("\n");
    if (end < 0) break;
    const line = pending.slice(0, end);
    pending = pending.slice(end + 1);
    if (Buffer.byteLength(line) > 1024 * 1024) { process.exitCode = 1; process.stdin.destroy(); return; }
    chain = chain.then(async () => {
      try { await handle(JSON.parse(line)); }
      catch { output({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } }); }
    });
  }
});