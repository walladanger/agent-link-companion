import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync, existsSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { buildOpencodeRunArgs, resolveOpencodeCommand, runOpencode } from "./index.mjs";

const SERVER_PATH = fileURLToPath(new URL("./index.mjs", import.meta.url));

test("opencode_run passes shell metacharacters as a single literal argv without shell execution", async () => {
  const dir = mkdtempSync(join(tmpdir(), "opencode-mcp-test-"));
  try {
    const marker = join(dir, "pwned.txt");
    const fakeCli = join(dir, "fake-opencode.mjs");
    writeFileSync(
      fakeCli,
      "process.stdout.write(JSON.stringify(process.argv.slice(2)));\n",
      "utf8",
    );

    const payloadWin = `hi & echo pwned > "${marker}"`;
    const cliArgsWin = buildOpencodeRunArgs({
      message: payloadWin,
      model: "lmstudio/qwen3.8-27b",
      agent: "build_1",
      format: "json",
    });
    const rWin = await runOpencode(cliArgsWin, 10000, fakeCli, dir);
    assert.equal(rWin.code, 0);
    assert.equal(existsSync(marker), false, "shell redirection must never execute");
    const argvWin = JSON.parse(rWin.stdout);
    assert.deepEqual(argvWin, [
      "run",
      "--auto",
      "--model",
      "lmstudio/qwen3.8-27b",
      "--agent",
      "build_1",
      "--format",
      "json",
      payloadWin,
    ]);

    const payloadPosix = `hi ; echo pwned > "${marker}"`;
    const cliArgsPosix = buildOpencodeRunArgs({ message: payloadPosix, model: "ollama/llama3:8b" });
    const rPosix = await runOpencode(cliArgsPosix, 10000, fakeCli, dir);
    assert.equal(rPosix.code, 0);
    assert.equal(existsSync(marker), false);
    assert.equal(JSON.parse(rPosix.stdout).at(-1), payloadPosix);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("opencode_run over stdio JSON-RPC passes & echo pwned literally via npm .cmd shim without shell", () => {
  const dir = mkdtempSync(join(tmpdir(), "opencode-mcp-shim-"));
  try {
    const fakeCli = join(dir, "cli.mjs");
    writeFileSync(fakeCli, "process.stdout.write(JSON.stringify(process.argv.slice(2)));\n", "utf8");
    const shim = join(dir, "opencode.cmd");
    writeFileSync(shim, '@ECHO off\r\n"%~dp0\\node.exe" "%~dp0\\cli.mjs" %*\r\n', "utf8");

    const resolved = resolveOpencodeCommand(shim);
    assert.equal(resolved.command, process.execPath);
    assert.deepEqual(resolved.prefixArgs, [fakeCli]);

    const payload = "hello & echo pwned ; echo pwned";
    const req = JSON.stringify({
      jsonrpc: "2.0",
      id: 1,
      method: "tools/call",
      params: { name: "opencode_run", arguments: { message: payload, model: "lmstudio/qwen3.8-27b" } },
    });
    const proc = spawnSync(process.execPath, [SERVER_PATH], {
      input: `${req}\n`,
      encoding: "utf8",
      env: { ...process.env, OPENCODE_BIN: shim, OPENCODE_CWD: dir },
      timeout: 15000,
    });
    assert.equal(proc.status, 0, proc.stderr);
    const resp = JSON.parse(proc.stdout.trim());
    assert.equal(resp.result.isError, undefined);
    const argv = JSON.parse(resp.result.content[0].text);
    assert.equal(argv.at(-1), payload);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("opencode_run rejects invalid model, agent, format, and unresolvable .cmd shims", () => {
  for (const badModel of ["lmstudio/qwen & whoami", "m;id", "--exec=bad", "a b", "m\nnext", ""]) {
    if (badModel === "") continue;
    assert.throws(() => buildOpencodeRunArgs({ message: "hi", model: badModel }), /invalid model/);
  }
  for (const badAgent of ["build & whoami", "bot;id", "--flag", "bad agent", "a/b"]) {
    assert.throws(() => buildOpencodeRunArgs({ message: "hi", agent: badAgent }), /invalid agent/);
  }
  assert.throws(() => buildOpencodeRunArgs({ message: "hi", format: "xml" }), /invalid format/);
  assert.throws(() => buildOpencodeRunArgs({ message: "hi\0nul" }), /message required/);

  const dir = mkdtempSync(join(tmpdir(), "opencode-mcp-badshim-"));
  try {
    const badShim = join(dir, "opaque.cmd");
    writeFileSync(badShim, "@echo opaque\r\n", "utf8");
    assert.throws(() => resolveOpencodeCommand(badShim), /without invoking a shell/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
