import { spawn } from "node:child_process";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { delimiter, dirname, extname, isAbsolute, join, resolve } from "node:path";
import { homedir } from "node:os";
import { pathToFileURL } from "node:url";
import { redact } from "./redact.mjs";

const OPENCODE_BIN = process.env.OPENCODE_BIN || "opencode";
const OPENCODE_CWD = process.env.OPENCODE_CWD || process.cwd();
// Default model for `opencode_run`. Local models must be loaded at >= 12k context
// (LM Studio defaults to 8192, which fails OpenCode's ~10k-token build prompt).
const OPENCODE_DEFAULT_MODEL = process.env.OPENCODE_DEFAULT_MODEL || "lmstudio/qwen3.8-27b";

const SAFE_MODEL_RE = /^[A-Za-z0-9][A-Za-z0-9._:/@-]{0,199}$/;
const SAFE_AGENT_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;
const ALLOWED_FORMATS = new Set(["default", "json"]);
const JS_EXTS = new Set([".js", ".mjs", ".cjs"]);
const SHIM_EXTS = new Set([".cmd", ".bat"]);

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

function findOnPath(name, env = process.env) {
  if (isAbsolute(name) || name.includes("/") || name.includes("\\")) {
    return existsSync(name) ? resolve(name) : null;
  }
  const pathEnv = env.PATH || env.Path || "";
  const dirs = pathEnv.split(delimiter).filter(Boolean);
  const hasExt = Boolean(extname(name));
  const exts = process.platform === "win32"
    ? (hasExt ? [""] : [".exe", ".com", ".cmd", ".bat", ".mjs", ".js", ".cjs"])
    : [""];
  for (const dir of dirs) {
    for (const ext of exts) {
      const candidate = join(dir, `${name}${ext}`);
      if (existsSync(candidate)) return candidate;
    }
  }
  return null;
}

function resolveWindowsShim(shimPath) {
  const shimDir = dirname(shimPath);
  const content = readFileSync(shimPath, "utf8");
  // Match npm-style shims pointing to "%~dp0\..." or "%dp0%\..." (.js/.mjs/.cjs/.exe)
  const re = /"%(?:~dp0|dp0%)[\\/]?([^"\r\n]+?\.(?:mjs|cjs|js|exe))"/gi;
  let nativeExe = null;
  let match;
  while ((match = re.exec(content)) !== null) {
    const candidate = resolve(shimDir, match[1].replace(/[\\/]+/g, join("a", "b").slice(1, -1)));
    if (!existsSync(candidate)) continue;
    const ext = extname(candidate).toLowerCase();
    if (JS_EXTS.has(ext)) return { command: process.execPath, prefixArgs: [candidate] };
    if (!/(?:^|[\\/])node\.exe$/i.test(candidate)) nativeExe ??= candidate;
  }
  if (nativeExe) return { command: nativeExe, prefixArgs: [] };
  // Also check for a sibling native .exe with the same stem.
  const siblingExe = shimPath.slice(0, -extname(shimPath).length) + ".exe";
  if (existsSync(siblingExe)) return { command: siblingExe, prefixArgs: [] };
  throw new Error(
    `Cannot resolve ${shimPath} to a native executable or JS entrypoint without invoking a shell; set OPENCODE_BIN to the actual binary or .js/.mjs entrypoint`,
  );
}

/**
 * Resolve an OpenCode executable/entrypoint so we always spawn with `shell: false`.
 */
export function resolveOpencodeCommand(bin = OPENCODE_BIN, env = process.env) {
  const resolved = findOnPath(bin, env) || bin;
  const ext = extname(resolved).toLowerCase();
  if (JS_EXTS.has(ext)) {
    return { command: process.execPath, prefixArgs: [resolved] };
  }
  if (SHIM_EXTS.has(ext)) {
    if (!existsSync(resolved)) {
      throw new Error(`OpenCode shim not found: ${bin}; set OPENCODE_BIN to the actual executable or JS entrypoint`);
    }
    return resolveWindowsShim(resolved);
  }
  return { command: resolved, prefixArgs: [] };
}

/**
 * Validate caller arguments for `opencode_run` and build a literal argv list.
 */
export function buildOpencodeRunArgs(args, defaultModel = OPENCODE_DEFAULT_MODEL) {
  if (typeof args?.message !== "string" || !args.message.trim() || args.message.includes("\0")) {
    throw new Error("message required");
  }
  const model = args.model !== undefined ? args.model : defaultModel;
  if (model !== undefined && model !== "") {
    if (typeof model !== "string" || !SAFE_MODEL_RE.test(model)) {
      throw new Error("invalid model");
    }
  }
  if (args.agent !== undefined) {
    if (typeof args.agent !== "string" || !SAFE_AGENT_RE.test(args.agent)) {
      throw new Error("invalid agent");
    }
  }
  if (args.format !== undefined) {
    if (typeof args.format !== "string" || !ALLOWED_FORMATS.has(args.format)) {
      throw new Error("invalid format");
    }
  }
  const cliArgs = ["run", "--auto"];
  if (model) cliArgs.push("--model", model);
  if (args.agent) cliArgs.push("--agent", args.agent);
  if (args.format) cliArgs.push("--format", args.format);
  cliArgs.push(args.message);
  return cliArgs;
}

export function runOpencode(args, timeoutMs = 120000, bin = OPENCODE_BIN, cwd = OPENCODE_CWD) {
  const { command, prefixArgs } = resolveOpencodeCommand(bin);
  return new Promise((resolvePromise, reject) => {
    const child = spawn(command, [...prefixArgs, ...args], {
      cwd,
      shell: false,
      windowsHide: true,
      stdio: ["ignore", "pipe", "pipe"],
    });
    let stdout = "";
    let stderr = "";
    const timer = setTimeout(() => { child.kill(); reject(new Error("opencode timed out")); }, timeoutMs);
    child.stdout.on("data", (d) => { stdout += d; });
    child.stderr.on("data", (d) => { stderr += d; });
    child.on("close", (code) => {
      clearTimeout(timer);
      resolvePromise({ code, stdout: redact(stdout), stderr: redact(stderr) });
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
          const cliArgs = buildOpencodeRunArgs(args);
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

function startStdioLoop() {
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
}

const isMain = process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href;
if (isMain) startStdioLoop();