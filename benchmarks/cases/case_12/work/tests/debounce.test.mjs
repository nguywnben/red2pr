import { test } from 'node:test';
import assert from 'node:assert/strict';
import { debounce } from '../src/debounce.mjs';

test('debounce trailing', async () => {
  let calls = 0;
  const bump = debounce(() => { calls += 1; }, 20);
  bump(); bump(); bump();
  assert.equal(calls, 0);
  await new Promise((r) => setTimeout(r, 60));
  assert.equal(calls, 1);
});
