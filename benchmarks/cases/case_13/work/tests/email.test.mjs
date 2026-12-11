import { test } from 'node:test';
import assert from 'node:assert/strict';
import { isValidEmail } from '../src/email.mjs';

test('email', () => { assert.equal(isValidEmail('a@b.co'), true); assert.equal(isValidEmail('a@'), false); });
