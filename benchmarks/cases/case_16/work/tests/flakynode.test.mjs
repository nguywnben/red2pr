import { test } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { add } from '../src/flakynode.mjs';

test('eventually passes', () => {
  const marker = fileURLToPath(new URL('.flaky_counter', import.meta.url));
  if (!existsSync(marker)) { writeFileSync(marker, '1'); assert.fail('first-run failure (simulated flake)'); }
  assert.equal(add(2, 2), 4);
});
