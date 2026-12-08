import test from 'node:test';
import assert from 'node:assert/strict';
import { fileURLToPath } from 'node:url';
import { loadConfig, planAction } from './worker.mjs';

const EXAMPLE_CONFIG = fileURLToPath(new URL('./config.example.json', import.meta.url));
const verdict = { id: '0123456789abcdef', receipt: 'PONG 0123456789abcdef' };
const key = 'walladanger/agent-link-companion#42#0123456789abcdef';

test('posts a valid handshake', () => {
  assert.deepEqual(
    planAction({ receipts: {} }, key, false, verdict),
    { action: 'post', receipt: 'PONG 0123456789abcdef' },
  );
});

test('persistent duplicate prevention', () => {
  const store = { receipts: { [key]: { id: '0123456789abcdef' } } };
  assert.deepEqual(planAction(store, key, false, verdict), { action: 'skip', reason: 'duplicate' });
});

test('restart: a receipt already posted by the worker is not re-posted', () => {
  assert.deepEqual(planAction({ receipts: {} }, key, true, verdict), { action: 'skip', reason: 'already-posted' });
});

test('invalid or cancelled handshake is ignored, never executed', () => {
  assert.deepEqual(planAction({ receipts: {} }, key, false, null), { action: 'ignore' });
});

test('loadConfig parses config.example.json with a Windows backslash home path', () => {
  const cfg = loadConfig(EXAMPLE_CONFIG, 'C:\\Users\\Warwick');
  assert.equal(cfg.store, 'C:\\Users\\Warwick/.agentlink/handshake.json');
  assert.equal(cfg.auditLog, 'C:\\Users\\Warwick/.agentlink/handshake-audit.jsonl');
  assert.equal(cfg.repo, 'walladanger/agent-link-companion');
});
