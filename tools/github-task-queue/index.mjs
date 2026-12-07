// GitHub Task Queue — secondary authenticated task channel for ChatGPT.
// Polls allowed repos for issues labeled `agent-task`, validates submitters,
// dedupes by task ID, dispatches to OpenCode/OpenBot, reports results back.
import { execFileSync } from "node:child_process";
import { readFileSync, writeFileSync, appendFileSync, mkdirSync, existsSync } from "node:fs";
import { join } from "node:path";
import { homedir } from "node:os";

const CONFIG_PATH = process.env.GTQ_CONFIG || join(process.cwd(), "config.json");
const cfg = JSON.parse(readFileSync(CONFIG_PATH, "utf8").replace(/%USERPROFILE%/g, homedir()));
const TASK_STORE = cfg.taskStore;
const AUDIT_LOG = cfg.auditLog;
mkdirSync(join(TASK_STORE, ".."), { recursive: true });
if (!existsSync(TASK_STORE)) writeFileSync(TASK_STORE, JSON.stringify({ tasks: {} }, null, 2));

function loadTasks() { return JSON.parse(readFileSync(TASK_STORE, "utf8")); }
function saveTasks(t) { writeFileSync(TASK_STORE, JSON.stringify(t, null, 2)); }
function audit(entry) {
  appendFileSync(AUDIT_LOG, JSON.stringify({ ts: new Date().toISOString(), ...entry }) + "\n");
}

function gh(args) {
  return execFileSync("gh", args, { encoding: "utf8", windowsHide: true, timeout: 30000 });
}

function parseTaskId(issue) {
  // Task ID from title: "agent-task:<id>" or body line "Task-ID: <id>"
  const m1 = (issue.title || "").match(/agent-task:([A-Za-z0-9_-]{4,64})/);
  if (m1) return m1[1];
  const m2 = (issue.body || "").match(/Task-ID:\s*([A-Za-z0-9_-]{4,64})/i);
  if (m2) return m2[1];
  return `issue-${issue.number}`;
}

function listCandidateIssues(repo) {
  const out = gh(["issue", "list", "--repo", repo, "--label", cfg.taskLabel, "--state", "open", "--json",
    "number,title,body,author,labels,createdAt", "--limit", "50"]);
  return JSON.parse(out);
}

function hasLabel(issue, label) { return (issue.labels || []).some((l) => l.name === label); }

function postComment(repo, number, body) {
  gh(["issue", "comment", String(number), "--repo", repo, "--body", body]);
}

function addLabel(repo, number, label) {
  gh(["issue", "edit", String(number), "--repo", repo, "--add-label", label]);
}

function closeIssue(repo, number) {
  gh(["issue", "close", String(number), "--repo", repo]);
}

function runOpencode(message) {
  const { spawnSync } = require("node:child_process");
  const model = process.env.OPENCODE_DEFAULT_MODEL || "lmstudio/qwen3.8-27b";
  const r = spawnSync("opencode.cmd", ["run", "--auto", "--model", model, message], { encoding: "utf8", timeout: 180000, shell: true });
  return (r.stdout || "") + (r.stderr ? "\n--- stderr ---\n" + r.stderr : "");
}

async function processIssue(repo, issue) {
  const author = issue.author?.login;
  const taskId = parseTaskId(issue);
  const tasks = loadTasks();

  // authorized submitter check
  if (!cfg.allowedSubmitters.includes(author)) {
    audit({ event: "rejected", reason: "unauthorized_submitter", repo, issue: issue.number, author, taskId });
    postComment(repo, issue.number, `Task rejected: submitter \`${author}\` is not authorized.`);
    addLabel(repo, issue.number, "agent-rejected");
    return;
  }

  // duplicate prevention
  if (tasks.tasks[taskId] && tasks.tasks[taskId].status !== "cancelled") {
    audit({ event: "duplicate", repo, issue: issue.number, taskId });
    postComment(repo, issue.number, `Duplicate task ID \`${taskId}\` — already ${tasks.tasks[taskId].status}.`);
    return;
  }

  // cancellation check
  if (hasLabel(issue, cfg.cancelLabel)) {
    if (tasks.tasks[taskId]) { tasks.tasks[taskId].status = "cancelled"; saveTasks(tasks); }
    audit({ event: "cancelled", repo, issue: issue.number, taskId });
    postComment(repo, issue.number, `Task \`${taskId}\` cancelled.`);
    closeIssue(repo, issue.number);
    return;
  }

  // create task record
  tasks.tasks[taskId] = { taskId, repo, issue: issue.number, author, status: "queued", createdAt: new Date().toISOString(), result: null };
  saveTasks(tasks);
  audit({ event: "queued", repo, issue: issue.number, author, taskId });

  // dispatch
  tasks.tasks[taskId].status = "running";
  saveTasks(tasks);
  addLabel(repo, issue.number, "agent-running");
  audit({ event: "running", repo, issue: issue.number, taskId });

  let result;
  try {
    result = runOpencode(issue.body || issue.title);
    tasks.tasks[taskId].status = "completed";
    tasks.tasks[taskId].result = result.slice(0, 20000);
    tasks.tasks[taskId].completedAt = new Date().toISOString();
    saveTasks(tasks);
    audit({ event: "completed", repo, issue: issue.number, taskId });
    postComment(repo, issue.number, `Task \`${taskId}\` completed.\n\n\`\`\`\n${result.slice(0, 4000)}\n\`\`\``);
    addLabel(repo, issue.number, cfg.doneLabel);
    closeIssue(repo, issue.number);
  } catch (e) {
    tasks.tasks[taskId].status = "failed";
    tasks.tasks[taskId].error = String(e).slice(0, 2000);
    saveTasks(tasks);
    audit({ event: "failed", repo, issue: issue.number, taskId, error: String(e).slice(0, 200) });
    postComment(repo, issue.number, `Task \`${taskId}\` failed: ${String(e).slice(0, 500)}`);
    addLabel(repo, issue.number, "agent-failed");
  }
}

async function tick() {
  for (const repo of cfg.allowedRepos) {
    try {
      const issues = listCandidateIssues(repo);
      for (const issue of issues) {
        if (hasLabel(issue, cfg.doneLabel) || hasLabel(issue, "agent-failed") || hasLabel(issue, "agent-rejected")) continue;
        await processIssue(repo, issue);
      }
    } catch (e) {
      audit({ event: "poll_error", repo, error: String(e).slice(0, 300) });
    }
  }
}

console.log("GitHub Task Queue started. Polling every", cfg.pollIntervalMs, "ms");
audit({ event: "started", allowedRepos: cfg.allowedRepos, allowedSubmitters: cfg.allowedSubmitters });
setInterval(tick, cfg.pollIntervalMs);
tick();