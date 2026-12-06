import test from 'node:test';
import assert from 'node:assert/strict';

// Import the real production module. Policy/calendar helpers must not make any
// network request; this suite deliberately supplies no Firestore implementation.
const originalFetch = globalThis.fetch;
globalThis.fetch = async () => { throw new Error('Unexpected network in policy test'); };
const finance = await import('../worker/src/referral-finance.js');
const {settlementAmounts, getKstMonth, getSettlementPeriod, handleFinanceCommand} = finance;
test.after(() => { globalThis.fetch = originalFetch; });

for (const [gross, deduction, net] of [
  [0, 0, 0],
  [20000, 0, 20000],
  [80000, 0, 80000],
  [100000, 0, 100000],
  [119999, 0, 119999],
  [120000, 12000, 108000],
  [120001, 12000, 108001],
  [140000, 14000, 126000],
  [200000, 20000, 180000],
  [1000000, 100000, 900000],
]) {
  test(`deduction and net for gross ${gross} won`, () => {
    assert.deepEqual(settlementAmounts(gross), {gross, deduction, net});
  });
}

for (const value of [-1, 1.5, Number.NaN, Number.POSITIVE_INFINITY,
  Number.MAX_SAFE_INTEGER + 1, '120000', null, undefined, {}, true]) {
  test(`reject invalid gross ${String(value)}`, () => {
    assert.throws(() => settlementAmounts(value));
  });
}

for (const [input, expected] of [
  ['2026-11-30T14:59:59.999Z', '2026-11'],
  ['2026-11-30T15:00:00.000Z', '2026-12'],
  ['2026-12-31T14:59:59.999Z', '2026-12'],
  ['2026-12-31T15:00:00.000Z', '2027-01'],
  ['2028-02-29T14:59:59.999Z', '2028-02'],
  ['2028-02-29T15:00:00.000Z', '2028-03'],
  [Date.parse('2027-01-31T15:00:00.000Z'), '2027-02'],
  [new Date('2027-01-31T15:00:00.000Z'), '2027-02'],
]) {
  test(`KST month boundary ${String(input)}`, () => {
    assert.equal(getKstMonth(input), expected);
  });
}

for (const input of ['invalid-date', '2026-13-99', Number.NaN, Number.POSITIVE_INFINITY,
  new Date('invalid-date')]) {
  test(`reject invalid KST month input ${String(input)}`, () => {
    assert.throws(() => getKstMonth(input));
  });
}

for (const [month, start, end, exclusive, payoutStart, payoutEnd] of [
  ['2026-12', '2026-11-30T15:00:00.000Z', '2026-12-31T14:59:59.999Z',
    '2026-12-31T15:00:00.000Z', '2026-12-31T15:00:00.000Z', '2027-01-05T14:59:59.999Z'],
  ['2027-02', '2027-01-31T15:00:00.000Z', '2027-02-28T14:59:59.999Z',
    '2027-02-28T15:00:00.000Z', '2027-02-28T15:00:00.000Z', '2027-03-05T14:59:59.999Z'],
  ['2028-02', '2028-01-31T15:00:00.000Z', '2028-02-29T14:59:59.999Z',
    '2028-02-29T15:00:00.000Z', '2028-02-29T15:00:00.000Z', '2028-03-05T14:59:59.999Z'],
  ['2026-04', '2026-03-31T15:00:00.000Z', '2026-04-30T14:59:59.999Z',
    '2026-04-30T15:00:00.000Z', '2026-04-30T15:00:00.000Z', '2026-05-05T14:59:59.999Z'],
]) {
  test(`closed calendar month and next-month payout window ${month}`, () => {
    const period = getSettlementPeriod(month);
    assert.equal(period.month, month);
    assert.equal(period.periodStart, start);
    assert.equal(period.periodEnd, end);
    assert.equal(period.periodEndExclusive, exclusive);
    assert.equal(period.payoutWindowStart, payoutStart);
    assert.equal(period.payoutWindowEnd, payoutEnd);
    assert.equal(Date.parse(period.periodEnd) + 1, Date.parse(period.periodEndExclusive));
    assert.equal(Date.parse(period.payoutWindowEnd) + 1 - Date.parse(period.payoutWindowStart), 5 * 86400000);
  });
}

for (const month of ['', '2026-1', '2026-00', '2026-13', '2026-02-01', '2026-12junk',
  '2026-12?field=x', null, undefined, 202612]) {
  test(`reject malformed settlement month ${String(month)}`, () => {
    assert.throws(() => getSettlementPeriod(month));
  });
}

test('financial commands require verified actor before data access', async () => {
  let tokenRequests = 0;
  for (const actor of [undefined, null, '', {}, 42]) {
    await assert.rejects(
      () => handleFinanceCommand({op: 'finance', action: 'summary'}, {}, async () => {
        tokenRequests++;
        return 'offline-token';
      }, actor),
      error => Boolean(error?.publicCode || error?.code)
    );
  }
  assert.equal(tokenRequests, 0);
});
