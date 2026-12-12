import assert from 'node:assert/strict';
import test from 'node:test';
import { parseAutoLoginInput } from './codexAutoLoginParser.ts';

test('parseAutoLoginInput parses valid input and strips trailing noise after 2FA key', () => {
  const res = parseAutoLoginInput(
    '  alice@example.com----P@ssw0rd!----jbswy3dpehpk3pxp  备注信息 2026\n',
  );
  assert.equal(res.ok, true);
  if (res.ok) {
    assert.deepEqual(res.data, {
      email: 'alice@example.com',
      password: 'P@ssw0rd!',
      totpSecret: 'JBSWY3DPEHPK3PXP',
    });
  }
});

test('parseAutoLoginInput rejects wrong hyphen counts, extra segments, and invalid fields', () => {
  const invalidInputs = [
    '',
    'alice@example.com---pass----JBSWY3DPEHPK3PXP',
    'alice@example.com-----pass----JBSWY3DPEHPK3PXP',
    'alice@example.com----pass---JBSWY3DPEHPK3PXP',
    'alice@example.com----pass----JBSWY3DPEHPK3PXP----extra',
    'alice@example.com----pass',
    'not-an-email----pass----JBSWY3DPEHPK3PXP',
    'alice@example.com--------JBSWY3DPEHPK3PXP',
    'alice@example.com----pass----INVALID189!',
  ];
  for (const input of invalidInputs) {
    const res = parseAutoLoginInput(input);
    assert.equal(res.ok, false, `expected failure for: ${input}`);
  }
});
