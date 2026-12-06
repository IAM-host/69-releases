/** Offline effect tests for the actual referral finance module. No live services. */
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {createHash, webcrypto} from 'node:crypto';
import {FakeFirestore} from './firestore-emulator.mjs';
import {recordDepositInbox, commitConfirmedPayment, handleFinanceCommand} from '../worker/src/referral-finance.js';

if (!globalThis.crypto) Object.defineProperty(globalThis, 'crypto', {value: webcrypto});
const originalNow = Date.now;
const originalFetch = globalThis.fetch;
const stamp = value => Date.parse(value);
let clock = stamp('2026-11-15T03:00:00Z');
Date.now = () => clock;
const hash = value => createHash('sha256').update(value).digest('hex');
const actor = 'offline-approved-admin';
let caseNumber = 0;
const passed = [];

function fixture({legacy = 0, referralPending = 0, referrer = true} = {}) {
  clock = stamp('2026-11-15T03:00:00Z');
  const db = new FakeFirestore();
  globalThis.fetch = db.fetch;
  if (referrer) db.seed('members/referrer', {
    name: '추천인', phone: '01000001111', inviteCode: 'AAA1111', product: 'eunora', status: 'paid',
    userAccount: '테스트은행 000-000', mileage: legacy, referralPending,
    expiresAt: new Date('2027-01-01T00:00:00Z'), createdAt: new Date('2026-01-01T00:00:00Z')
  });
  let sequence = 0;
  function payer(id = 'payer-' + ++sequence, extra = {}) {
    return db.seed('members/' + id, {name: '가입자', phone: '01000002222', inviteCode: 'BBB2222',
      referredBy: 'AAA1111', product: 'eunora', status: 'pending', mileage: 0, createdAt: new Date('2026-01-01T00:00:00Z'), ...extra});
  }
  async function inbox(label, extra = {}) {
    const data = {eventId: hash(label), depositName: '가입자2222', amount: 100000, product: 'eunora', ...extra};
    await recordDepositInbox('offline-oauth', data);
    return data;
  }
  const confirm = (data, member, extra = {}) => commitConfirmedPayment('offline-oauth', {...data, member, source: 'sms', ...extra});
  const command = (action, data = {}, uid = actor) => handleFinanceCommand({op: 'finance', action, ...data}, {}, async () => 'offline-oauth', uid);
  return {db, payer, inbox, confirm, command};
}
async function rejects(fn, expected) {
  let caught;
  try { await fn(); } catch (error) { caught = error; }
  assert.ok(caught, 'Expected a rejected operation');
  if (expected) assert.equal(caught.publicCode || caught.code, expected);
  return caught;
}
async function scenario(name, run) {
  caseNumber++;
  await run();
  passed.push(name);
  console.log('PASS ' + caseNumber + ': ' + name);
}
async function earn(f, count, prefix = 'award') {
  for (let n = 0; n < count; n++) {
    const member = f.payer(prefix + '-' + n);
    await f.confirm(await f.inbox(prefix + '-' + n), member);
  }
}
const bucket = (db, month = '2026-11', memberId = 'referrer') => db.getPlain('monthlyReferralAccruals/' + month + '_' + memberId);
const settlement = (db, month = '2026-11', memberId = 'referrer') => db.getPlain('referralSettlements/' + month + '_' + memberId);

try {
  await scenario('first payment atomically creates membership, payment, referral award and monthly accrual', async () => {
    const f = fixture(); const member = f.payer(); const data = await f.inbox('first');
    const result = await f.confirm(data, member);
    assert.equal(result.approved, true);
    const paid = f.db.getPlain('members/' + member.name.split('/').at(-1));
    assert.equal(paid.status, 'paid');
    assert.equal(stamp(paid.expiresAt), clock + 30 * 86400000);
    assert.equal(f.db.getPlain('depositEvents/' + data.eventId).paymentType, 'first');
    assert.equal(f.db.getPlain('referralAwards/' + data.eventId).amount, 20000);
    assert.equal(f.db.getPlain('members/referrer').mileage, 20000);
    assert.equal(f.db.getPlain('members/referrer').referralPending, 20000);
    assert.equal(bucket(f.db).gross, 20000);
  });
  await scenario('active renewal extends the prior expiry and earns another 20000', async () => {
    const f = fixture(); const prior = stamp('2026-11-25T03:00:00Z');
    const member = f.payer('renewal', {status: 'paid', expiresAt: new Date(prior)});
    const data = await f.inbox('renewal'); await f.confirm(data, member);
    assert.equal(stamp(f.db.getPlain('members/renewal').expiresAt), prior + 30 * 86400000);
    assert.equal(f.db.getPlain('depositEvents/' + data.eventId).paymentType, 'renewal');
    assert.equal(f.db.getPlain('members/referrer').mileage, 20000);
  });
  await scenario('expired and elapsed-paid reactivations start 30 days from the payment time', async () => {
    const f = fixture();
    for (const status of ['expired', 'paid']) {
      const member = f.payer('reactivation-' + status, {status, expiresAt: new Date('2026-11-01T00:00:00Z')});
      const data = await f.inbox('reactivation-' + status); await f.confirm(data, member);
      assert.equal(stamp(f.db.getPlain('members/reactivation-' + status).expiresAt), clock + 30 * 86400000);
      assert.equal(f.db.getPlain('depositEvents/' + data.eventId).paymentType, 'reactivation');
    }
    assert.equal(f.db.getPlain('members/referrer').mileage, 40000);
  });
  await scenario('same event repeated and simultaneous automatic/manual confirmation credit only once', async () => {
    const f = fixture(); const member = f.payer('same'); const data = await f.inbox('same');
    await Promise.all([f.confirm(data, member), f.command('confirmPayment', {eventId: data.eventId, memberId: 'same'})]);
    const expiry = f.db.getPlain('members/same').expiresAt;
    await f.confirm(data, member);
    assert.equal(f.db.getPlain('members/referrer').mileage, 20000);
    assert.equal(f.db.getPlain('members/same').expiresAt, expiry);
    assert.equal(f.db.listPlain('referralAwards').length, 1);
    assert.equal(f.db.listPlain('depositEvents').length, 1);
  });
  await scenario('different simultaneous payments to one referrer retain both credits and logs', async () => {
    const f = fixture(); const a = f.payer('concurrent-a'), b = f.payer('concurrent-b');
    const [ia, ib] = await Promise.all([f.inbox('concurrent-a'), f.inbox('concurrent-b')]);
    await Promise.all([f.confirm(ia, a), f.confirm(ib, b)]);
    assert.equal(f.db.getPlain('members/referrer').mileage, 40000);
    assert.equal(f.db.getPlain('members/referrer').referralPending, 40000);
    assert.equal(bucket(f.db).gross, 40000);
    assert.equal(bucket(f.db).awardCount, 2);
    assert.equal(f.db.listPlain('members/referrer/mileageLogs').length, 2);
  });
  await scenario('commit failure leaves no partial membership, payment or credit and safely retries', async () => {
    const f = fixture(); const member = f.payer('failed'), data = await f.inbox('failed');
    for (let n = 0; n < 12; n++) f.db.failNextCommit(503, 'UNAVAILABLE');
    await rejects(() => f.confirm(data, member));
    assert.equal(f.db.getPlain('members/failed').status, 'pending');
    assert.equal(f.db.getPlain('depositEvents/' + data.eventId), null);
    assert.equal(f.db.getPlain('referralAwards/' + data.eventId), null);
    assert.equal(f.db.getPlain('members/referrer').mileage, 0);
    f.db.commitFailures = [];
    await f.confirm(data, member);
    assert.equal(f.db.getPlain('members/referrer').mileage, 20000);
  });
  await scenario('lost commit response cannot cause a second extension or referral credit on replay', async () => {
    const f = fixture(); const member = f.payer('lost-response'), data = await f.inbox('lost-response');
    f.db.loseNextCommitResponse();
    try { await f.confirm(data, member); } catch {}
    const initialExpiry = f.db.getPlain('members/lost-response').expiresAt;
    await f.confirm(data, member);
    assert.equal(f.db.getPlain('members/lost-response').expiresAt, initialExpiry);
    assert.equal(f.db.getPlain('members/referrer').mileage, 20000);
    assert.equal(f.db.listPlain('referralAwards').length, 1);
  });
  await scenario('legacy confirmed deposit is duplicate without retroactive credits', async () => {
    const f = fixture(); const member = f.payer('old', {status: 'paid'}); const data = await f.inbox('old');
    f.db.seed('depositEvents/' + data.eventId, {memberId: 'old', memberName: '가입자', depositName: data.depositName,
      amount: 100000, product: 'eunora', expiresAt: new Date('2026-12-01T00:00:00Z'), paidAt: new Date('2026-11-01T00:00:00Z')});
    await f.confirm(data, member);
    assert.equal(f.db.getPlain('members/referrer').mileage, 0);
    assert.equal(f.db.listPlain('referralAwards').length, 0);
  });
  await scenario('other products retain membership payment but do not award EUNORA referral earnings', async () => {
    const f = fixture(); const member = f.payer('other', {product: 'pantyche'});
    const data = await f.inbox('other', {product: 'pantyche', amount: 50000});
    await f.confirm(data, member);
    assert.equal(f.db.getPlain('members/other').status, 'paid');
    assert.equal(f.db.getPlain('members/referrer').mileage, 0);
    assert.equal(f.db.listPlain('referralAwards').length, 0);
  });
  await scenario('missing and ambiguous referral codes approve payment with visible unresolved status', async () => {
    const f = fixture();
    const missing = f.payer('missing', {referredBy: 'NO_SUCH_CODE'}); const a = await f.inbox('missing');
    await f.confirm(a, missing);
    assert.equal(f.db.getPlain('members/missing').status, 'paid');
    assert.equal(f.db.getPlain('depositEvents/' + a.eventId).referralStatus, 'unresolved');
    f.db.seed('members/duplicate-referrer', {inviteCode: 'AAA1111', mileage: 0, name: '다른 회원'});
    const ambiguous = f.payer('ambiguous'); const b = await f.inbox('ambiguous'); await f.confirm(b, ambiguous);
    assert.equal(f.db.getPlain('depositEvents/' + b.eventId).referralStatus, 'unresolved');
    assert.equal(f.db.getPlain('members/referrer').mileage, 0);
  });
  await scenario('self-referral does not receive a financial credit', async () => {
    const f = fixture(); const member = f.payer('self', {inviteCode: 'SELF1111', referredBy: 'SELF1111'});
    await f.confirm(await f.inbox('self'), member);
    assert.equal(f.db.getPlain('members/self').mileage, 0);
    assert.equal(f.db.listPlain('referralAwards').length, 0);
  });
  await scenario('explicit unresolved referral resolution awards once', async () => {
    const f = fixture(); const member = f.payer('resolve', {referredBy: 'NO_SUCH_CODE'}); const data = await f.inbox('resolve');
    await f.confirm(data, member);
    await f.command('resolveReferral', {eventId: data.eventId, referrerMemberId: 'referrer'});
    await f.command('resolveReferral', {eventId: data.eventId, referrerMemberId: 'referrer'});
    assert.equal(f.db.getPlain('members/referrer').mileage, 20000);
    assert.equal(f.db.listPlain('referralAwards').length, 1);
  });
  for (const [count, gross, deduction, net] of [[5, 100000, 0, 100000], [6, 120000, 12000, 108000], [7, 140000, 14000, 126000]]) {
    await scenario('closed month settlement policy ' + gross + ' gross -> ' + net + ' payable', async () => {
      const f = fixture(); await earn(f, count, 'threshold-' + count); clock = stamp('2026-12-01T00:00:00Z');
      await f.command('prepareSettlement', {month: '2026-11'});
      const result = settlement(f.db);
      assert.equal(result.gross, gross); assert.equal(result.deduction, deduction); assert.equal(result.net, net);
      assert.equal(result.status, 'pending'); assert.equal(bucket(f.db).closed, true);
      await f.command('prepareSettlement', {month: '2026-11'});
      assert.equal(f.db.listPlain('referralSettlements').length, 1);
      assert.equal(settlement(f.db).net, net);
    });
  }
  await scenario('Seoul month end separates credits at UTC15:00 exactly', async () => {
    const f = fixture(); clock = stamp('2026-11-30T14:59:59.999Z');
    await f.confirm(await f.inbox('boundary-before'), f.payer('boundary-before'));
    clock = stamp('2026-11-30T15:00:00Z');
    await f.confirm(await f.inbox('boundary-after'), f.payer('boundary-after'));
    assert.equal(bucket(f.db, '2026-11').gross, 20000);
    assert.equal(bucket(f.db, '2026-12').gross, 20000);
    await rejects(() => f.command('prepareSettlement', {month: '2026-12'}));
  });
  await scenario('payout deducts the closed snapshot only, retains new credits and cannot be repeated', async () => {
    const f = fixture(); await earn(f, 6, 'payout'); clock = stamp('2026-12-02T03:00:00Z');
    await f.command('prepareSettlement', {month: '2026-11'});
    await f.confirm(await f.inbox('next-month'), f.payer('next-month'));
    await f.command('markSettlementPaid', {settlementId: '2026-11_referrer', reference: 'offline-bank-transfer'});
    assert.equal(settlement(f.db).status, 'paid');
    assert.equal(f.db.getPlain('members/referrer').mileage, 20000);
    assert.equal(f.db.getPlain('members/referrer').referralPending, 20000);
    assert.equal(bucket(f.db, '2026-12').gross, 20000);
    const logs = f.db.listPlain('members/referrer/mileageLogs');
    assert.equal(logs.filter(log => log.amount < 0).length, 1);
    await f.command('markSettlementPaid', {settlementId: '2026-11_referrer', reference: 'duplicate-click'});
    assert.equal(f.db.getPlain('members/referrer').mileage, 20000);
    assert.equal(f.db.listPlain('members/referrer/mileageLogs').filter(log => log.amount < 0).length, 1);
  });
  await scenario('opening balance import preserves total funds and cannot be credited twice', async () => {
    const f = fixture({legacy: 50000, referralPending: 20000});
    f.db.seed('monthlyReferralAccruals/2026-11_referrer', {month: '2026-11', memberId: 'referrer', gross: 20000, awardCount: 1, closed: false});
    clock = stamp('2026-12-01T03:00:00Z');
    await f.command('importOpeningBalance', {memberId: 'referrer', month: '2026-11'});
    assert.equal(f.db.getPlain('members/referrer').mileage, 50000);
    assert.equal(f.db.getPlain('members/referrer').referralPending, 50000);
    assert.equal(bucket(f.db).gross, 50000);
    assert.equal(f.db.getPlain('referralAwards/opening_referrer').amount, 30000);
    try { await f.command('importOpeningBalance', {memberId: 'referrer', month: '2026-11'}); } catch {}
    assert.equal(f.db.getPlain('members/referrer').mileage, 50000);
    assert.equal(bucket(f.db).gross, 50000);
  });
  await scenario('simultaneous payout confirmations debit the settlement exactly once', async () => {
    const f = fixture(); await earn(f, 6, 'parallel-payout'); clock = stamp('2026-12-03T00:00:00Z');
    await f.command('prepareSettlement', {month: '2026-11'});
    await Promise.all([
      f.command('markSettlementPaid', {settlementId: '2026-11_referrer', reference: 'first-tab'}),
      f.command('markSettlementPaid', {settlementId: '2026-11_referrer', reference: 'second-tab'})
    ]);
    assert.equal(f.db.getPlain('members/referrer').mileage, 0);
    assert.equal(f.db.getPlain('members/referrer').referralPending, 0);
    assert.equal(f.db.listPlain('members/referrer/mileageLogs').filter(row => row.amount < 0).length, 1);
  });
  await scenario('failed payout commit changes neither paid status, balance nor payment log', async () => {
    const f = fixture(); await earn(f, 6, 'failed-payout'); clock = stamp('2026-12-03T00:00:00Z');
    await f.command('prepareSettlement', {month: '2026-11'});
    for (let n = 0; n < 12; n++) f.db.failNextCommit(503, 'UNAVAILABLE');
    await rejects(() => f.command('markSettlementPaid', {settlementId: '2026-11_referrer'}));
    assert.equal(settlement(f.db).status, 'pending');
    assert.equal(f.db.getPlain('members/referrer').mileage, 120000);
    assert.equal(f.db.listPlain('members/referrer/mileageLogs').filter(row => row.amount < 0).length, 0);
    f.db.commitFailures = [];
    await f.command('markSettlementPaid', {settlementId: '2026-11_referrer'});
    assert.equal(settlement(f.db).status, 'paid');
    assert.equal(f.db.getPlain('members/referrer').mileage, 0);
  });
  await scenario('changed payout account blocks completion until an explicit pending-account refresh', async () => {
    const f = fixture(); await earn(f, 5, 'account-change'); clock = stamp('2026-12-03T00:00:00Z');
    await f.command('prepareSettlement', {month: '2026-11'});
    const member = f.db.getPlain('members/referrer');
    delete member._name; delete member._updateTime;
    f.db.seed('members/referrer', {...member, userAccount: '새 테스트은행 000-001'});
    await rejects(() => f.command('markSettlementPaid', {settlementId: '2026-11_referrer'}), 'settlement_account_changed');
    assert.equal(settlement(f.db).status, 'pending');
    assert.equal(f.db.getPlain('members/referrer').mileage, 100000);
    await f.command('refreshSettlementAccount', {settlementId: '2026-11_referrer'});
    await f.command('markSettlementPaid', {settlementId: '2026-11_referrer'});
    assert.equal(settlement(f.db).status, 'paid');
    await rejects(() => f.command('refreshSettlementAccount', {settlementId: '2026-11_referrer'}), 'settlement_already_paid');
  });
  await scenario('one confirmed receipt cannot be reassigned to another member', async () => {
    const f = fixture(); const first = f.payer('owner'), second = f.payer('other-owner'), data = await f.inbox('owner');
    await f.confirm(data, first);
    await rejects(() => f.confirm(data, second), 'deposit_member_mismatch');
    assert.equal(f.db.getPlain('members/other-owner').status, 'pending');
    assert.equal(f.db.getPlain('members/referrer').mileage, 20000);
  });
  await scenario('client cannot override financial policy, balance or settlement totals', async () => {
    const f = fixture(); await earn(f, 6, 'tamper'); clock = stamp('2026-12-03T00:00:00Z');
    await f.command('prepareSettlement', {month: '2026-11'});
    await rejects(() => f.command('markSettlementPaid', {settlementId: '2026-11_referrer', gross: 1, net: 1}));
    await rejects(() => f.command('prepareSettlement', {month: '2026-11', deductionPercent: 0}));
    assert.equal(settlement(f.db).gross, 120000);
    assert.equal(settlement(f.db).net, 108000);
    assert.equal(settlement(f.db).status, 'pending');
    assert.equal(f.db.getPlain('members/referrer').mileage, 120000);
  });
  await scenario('receipt identity is immutable and administrator actions require authenticated actor', async () => {
    const f = fixture(); const data = await f.inbox('immutable');
    await rejects(() => recordDepositInbox('offline-oauth', {...data, amount: 50000, product: 'pantyche'}));
    assert.equal(f.db.getPlain('depositInbox/' + data.eventId).amount, 100000);
    await rejects(() => f.command('summary', {}, ''));
    await rejects(() => f.command('confirmPayment', {eventId: hash('not-received'), memberId: 'payer'}));
    await rejects(() => f.command('markSettlementPaid', {settlementId: '../../members/referrer'}));
  });
  await scenario('account summary paginates instead of silently dropping later accounts', async () => {
    const f = fixture();
    for (let n = 0; n < 501; n++) f.payer('many-' + n);
    const result = await f.command('summary');
    assert.equal(result.accounts.length, 502);
  });
  await scenario('settlement preparation advances in bounded batches and retries skip existing snapshots', async () => {
    const f = fixture({referrer: false});
    for (let n = 0; n < 13; n++) {
      const memberId = 'batch-' + String(n).padStart(2, '0');
      f.db.seed('members/' + memberId, {name: memberId, userAccount: '테스트은행 000', mileage: 20000, referralPending: 20000});
      f.db.seed('monthlyReferralAccruals/2026-11_' + memberId, {month: '2026-11', memberId, gross: 20000, awardCount: 1, closed: false});
    }
    clock = stamp('2026-12-01T03:00:00Z');
    for (const [count, more, total] of [[5, true, 5], [5, true, 10], [3, false, 13], [0, false, 13]]) {
      const before = f.db.requests.length;
      const result = await f.command('prepareSettlement', {month: '2026-11'});
      assert.equal(result.preparedCount, count);
      assert.equal(result.hasMore, more);
      assert.equal(result.rows.length, 13);
      assert.equal(result.rows.filter(row => row.status === 'pending').length, total);
      assert.ok(f.db.requests.length - before < 40, 'Each preparation batch stays below the Workers Free subrequest limit');
    }
    assert.equal(f.db.listPlain('referralSettlements').length, 13);
  });
  await scenario('hundreds of settlement rows use paged collection reads instead of per-recipient requests', async () => {
    const f = fixture({referrer: false});
    for (let n = 0; n < 502; n++) {
      const memberId = 'scaled-' + n;
      f.db.seed('members/' + memberId, {name: memberId, mileage: 20000, referralPending: 20000});
      f.db.seed('monthlyReferralAccruals/2026-11_' + memberId, {month: '2026-11', memberId, gross: 20000, awardCount: 1, closed: false});
    }
    const before = f.db.requests.length;
    const result = await f.command('settlements', {month: '2026-11'});
    assert.equal(result.rows.length, 502);
    assert.ok(f.db.requests.length - before <= 6);
    clock = stamp('2026-12-01T03:00:00Z');
    const prepareBefore = f.db.requests.length;
    const prepared = await f.command('prepareSettlement', {month: '2026-11'});
    assert.equal(prepared.preparedCount, 5); assert.equal(prepared.hasMore, true);
    assert.equal(prepared.rows.length, 502);
    assert.ok(f.db.requests.length - prepareBefore < 40);
  });
  await scenario('maximum-length member IDs support derived settlement IDs through detail, refresh and payout', async () => {
    const f = fixture({referrer: false}), memberId = 'm'.repeat(200), settlementId = '2026-11_' + memberId;
    f.db.seed('members/' + memberId, {name: '긴 식별자', userAccount: '테스트은행 000', mileage: 20000, referralPending: 20000});
    f.db.seed('monthlyReferralAccruals/' + settlementId, {month: '2026-11', memberId, gross: 20000, awardCount: 1, closed: false});
    clock = stamp('2026-12-01T03:00:00Z');
    await f.command('prepareSettlement', {month: '2026-11'});
    assert.equal((await f.command('settlementDetail', {settlementId})).settlement.memberId, memberId);
    await f.command('refreshSettlementAccount', {settlementId});
    await f.command('markSettlementPaid', {settlementId});
    assert.equal(f.db.getPlain('members/' + memberId).mileage, 0);
    assert.equal(f.db.getPlain('referralSettlements/' + settlementId).status, 'paid');
    assert.equal((await f.command('markSettlementPaid', {settlementId})).duplicate, true);
  });
  const output = {scope: 'Actual finance module against an in-memory Firestore REST emulator. All external requests prohibited. No production data, actual TPM or bank transfers tested.',
    scenarios: passed.length, passed, policy: {reward: 20000, threshold: 120000, deduction: '10% of whole gross at threshold', timezone: 'Asia/Seoul'}};
  fs.writeFileSync(new URL('./finance-integration-results.json', import.meta.url), JSON.stringify(output, null, 2) + '\n');
  console.log('PASS: ' + passed.length + ' finance integration scenarios');
} finally {
  Date.now = originalNow;
  globalThis.fetch = originalFetch;
}
