import { test } from 'node:test';
import assert from 'node:assert/strict';
import { writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { add } from '../src/flakynode.mjs';

test('eventually passes', () => {
  const marker = fileURLToPath(new URL('.flaky_counter', import.meta.url));
  try {
    writeFileSync(marker, '1', { flag: 'wx' });
    assert.fail('first-run failure (simulated flake)');
  } catch (err) {
    if (err.code !== 'EEXIST') throw err;
  }
  assert.equal(add(2, 2), 4);
});
