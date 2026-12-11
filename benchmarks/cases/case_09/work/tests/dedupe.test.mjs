import { test } from 'node:test';
import assert from 'node:assert/strict';
import { dedupe } from '../src/dedupe.mjs';

test('dedupe', () => { assert.deepEqual(dedupe([3, 1, 3, 2, 1]), [3, 1, 2]); });
