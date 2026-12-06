/**
 * EUNORA referral accounting. The public admin entry is called only after the
 * existing Firebase + one-use TPM verification. All monetary writes are made
 * by Firestore atomic commits; the browser never supplies balances or fees.
 */
const ROOT = 'projects/eunora-host/databases/(default)/documents';
const API = 'https://firestore.googleapis.com/v1/' + ROOT;
const MONTH_MS = 30 * 24 * 60 * 60 * 1000;
const KST = 9 * 60 * 60 * 1000;
const REWARD = 20000;
const THRESHOLD = 120000;
const RETRIES = 12;
const PRODUCTS = Object.freeze({eunora: 100000, pantyche: 50000});
const COLLECTIONS = Object.freeze({inbox: 'depositInbox', payments: 'depositEvents', awards: 'referralAwards',
  buckets: 'monthlyReferralAccruals', settlements: 'referralSettlements'});

export class FinanceError extends Error {
  constructor(code, status = 400, retryable = false) {
    super(code); this.name = 'FinanceError'; this.publicCode = code; this.status = status; this.retryable = retryable;
  }
}
const fail = (code, status = 400) => { throw new FinanceError(code, status); };
const clock = () => new Date(Date.now());
const normalize = value => String(value || '').replace(/\s+/g, '').trim();
function id(value) {
  if (typeof value !== 'string' || !/^[A-Za-z0-9_-]{1,200}$/.test(value)) fail('invalid_document_id');
  return value;
}
function eventId(value) {
  if (typeof value !== 'string' || !/^[a-f0-9]{64}$/.test(value)) fail('invalid_deposit_id');
  return value;
}
function money(value, fallback = undefined) {
  if (value === undefined && fallback !== undefined) return fallback;
  if (!Number.isSafeInteger(value) || value < 0) fail('invalid_money');
  return value;
}
function text(value, max, code = 'invalid_text', empty = false) {
  if (typeof value !== 'string' || value.length > max || (!empty && !value.trim())) fail(code);
  return value.trim();
}
function monthValue(month) {
  if (typeof month !== 'string' || !/^\d{4}-(?:0[1-9]|1[0-2])$/.test(month) ||
      Number(month.slice(0, 4)) < 2000 || Number(month.slice(0, 4)) > 9998) fail('invalid_month');
  return month;
}
export function getKstMonth(value = Date.now()) {
  const millis = value instanceof Date ? value.getTime() : typeof value === 'number' ? value : Date.parse(value);
  if (!Number.isFinite(millis)) fail('invalid_date');
  return new Date(millis + KST).toISOString().slice(0, 7);
}
export function getSettlementPeriod(month) {
  monthValue(month);
  const year = Number(month.slice(0, 4)), index = Number(month.slice(5)) - 1;
  const start = Date.UTC(year, index, 1) - KST;
  const next = Date.UTC(year, index + 1, 1) - KST;
  return {month, periodStart: new Date(start).toISOString(), periodEnd: new Date(next - 1).toISOString(),
    periodEndExclusive: new Date(next).toISOString(), payoutWindowStart: new Date(next).toISOString(),
    payoutWindowEnd: new Date(Date.UTC(year, index + 1, 6) - KST - 1).toISOString()};
}
export function settlementAmounts(gross) {
  money(gross);
  const deduction = gross >= THRESHOLD ? Math.floor(gross / 10) : 0;
  return {gross, deduction, net: gross - deduction};
}
function closedMonth(month) {
  monthValue(month);
  if (month >= getKstMonth()) fail('settlement_month_not_closed', 409);
  return month;
}
function accountMonthId(month, memberId) { return monthValue(month) + '_' + id(memberId); }
function settlementKey(value) {
  if (typeof value !== 'string' || value[7] !== '_') fail('invalid_settlement_id');
  monthValue(value.slice(0, 7));
  id(value.slice(8));
  return value;
}
function name(path) { return ROOT + '/' + path; }
function pathFor(collection, key) { return collection + '/' + key; }
function valueToField(value) {
  if (value instanceof Date) return {timestampValue: value.toISOString()};
  if (value === null) return {nullValue: null};
  if (typeof value === 'string') return {stringValue: value};
  if (typeof value === 'boolean') return {booleanValue: value};
  if (Number.isSafeInteger(value)) return {integerValue: String(value)};
  fail('invalid_finance_value');
}
function fields(data) { return Object.fromEntries(Object.entries(data).map(([key, value]) => [key, valueToField(value)])); }
function fromField(field) {
  if (!field || typeof field !== 'object') return null;
  if ('stringValue' in field) return field.stringValue;
  if ('timestampValue' in field) return field.timestampValue;
  if ('integerValue' in field) return Number(field.integerValue);
  if ('doubleValue' in field) return Number(field.doubleValue);
  if ('booleanValue' in field) return field.booleanValue;
  if ('mapValue' in field) return Object.fromEntries(Object.entries(field.mapValue.fields || {}).map(([k, v]) => [k, fromField(v)]));
  if ('arrayValue' in field) return (field.arrayValue.values || []).map(fromField);
  return null;
}
function plain(doc) {
  if (!doc) return null;
  return {id: doc.name.split('/').pop(), ...Object.fromEntries(Object.entries(doc.fields || {}).map(([k, v]) => [k, fromField(v)]))};
}
function create(path, data) { return {update: {name: name(path), fields: fields(data)}, currentDocument: {exists: false}}; }
function update(doc, data, transforms = []) {
  if (!doc?.name || !doc.updateTime) fail('finance_document_version_missing', 409);
  const write = {update: {name: doc.name, fields: fields(data)}, updateMask: {fieldPaths: Object.keys(data)},
    currentDocument: {updateTime: doc.updateTime}};
  if (transforms.length) write.updateTransforms = transforms;
  return write;
}
const increment = (fieldPath, value) => ({fieldPath, increment: {integerValue: String(value)}});
async function request(oauth, url, method = 'GET', body) {
  let response;
  try {
    response = await fetch(url, {method, headers: {Authorization: 'Bearer ' + oauth,
      ...(body === undefined ? {} : {'Content-Type': 'application/json'})},
      ...(body === undefined ? {} : {body: JSON.stringify(body)})});
  } catch { throw new FinanceError('finance_service_unavailable', 503, true); }
  if (response.status === 404 && method === 'GET') return null;
  let result;
  try { result = await response.json(); } catch { result = {}; }
  if (!response.ok) {
    const code = result?.error?.status;
    const conflict = [409, 412].includes(response.status) ||
      ['FAILED_PRECONDITION', 'ABORTED', 'ALREADY_EXISTS'].includes(code);
    throw new FinanceError(conflict ? 'finance_conflict' : 'finance_service_unavailable',
      conflict ? 409 : 503, conflict || response.status >= 500);
  }
  return result;
}
const read = (oauth, path) => request(oauth, API + '/' + path);
const commit = (oauth, writes) => request(oauth, API + ':commit', 'POST', {writes});
async function list(oauth, collection) {
  let cursor = ''; const docs = [], seen = new Set();
  do {
    const query = new URLSearchParams({pageSize: '300'});
    if (cursor) query.set('pageToken', cursor);
    const page = await request(oauth, API + '/' + collection + '?' + query);
    if (!page || !Array.isArray(page.documents || [])) fail('finance_service_unavailable', 503);
    docs.push(...(page.documents || []));
    cursor = page.nextPageToken || '';
    if (cursor && seen.has(cursor)) fail('finance_pagination_error', 503);
    seen.add(cursor);
  } while (cursor);
  return docs;
}
async function retry(operation) {
  for (let attempt = 0; attempt < RETRIES; attempt++) {
    try { return await operation(); }
    catch (error) {
      if (!error.retryable || attempt === RETRIES - 1) throw error;
      await new Promise(resolve => setTimeout(resolve, Math.min(5 * (attempt + 1), 40)));
    }
  }
}
function checkDeposit(record, expected) {
  if (normalize(record.depositName) !== normalize(expected.depositName) || record.amount !== expected.amount || record.product !== expected.product)
    fail('deposit_identity_mismatch', 409);
}
function depositInput(input) {
  const result = {eventId: eventId(input.eventId), depositName: text(input.depositName, 200, 'invalid_deposit_name'),
    amount: money(input.amount), product: input.product};
  if (!Object.hasOwn(PRODUCTS, result.product) || PRODUCTS[result.product] !== result.amount) fail('invalid_payment_amount');
  return result;
}
function paymentResponse(doc, duplicate) {
  const data = plain(doc);
  return {ok: true, approved: true, duplicate, paymentId: data.id, eventId: data.id,
    paymentType: data.paymentType, product: data.product, amount: data.amount, name: data.memberName,
    phone: data.phone || '', memberId: data.memberId, expiresAt: data.expiresAt,
    referralStatus: data.referralStatus || 'legacy', referralIssue: data.referralIssue || '',
    referralAmount: data.referralAmount || 0, referrerMemberId: data.referrerMemberId || ''};
}
function memberKey(member) {
  const prefix = ROOT + '/members/';
  if (typeof member === 'string') return id(member);
  if (!member?.name?.startsWith(prefix) || member.name.slice(prefix.length).includes('/')) fail('invalid_member');
  return id(member.name.slice(prefix.length));
}
function balances(member) {
  const mileage = money(member.mileage, 0), referralPending = money(member.referralPending, 0);
  return {mileage, referralPending, legacyBalance: mileage - referralPending};
}
function bucketData(doc, month, memberId) {
  if (!doc) return {month, memberId, gross: 0, awardCount: 0, openingGross: 0, closed: false};
  const data = plain(doc);
  if (data.month !== month || data.memberId !== memberId) fail('invalid_finance_bucket', 409);
  money(data.gross); money(data.awardCount); money(data.openingGross, 0);
  return {...data, openingGross: data.openingGross || 0};
}
function bucketWrite(doc, month, memberId, amount, count, now, opening = false) {
  const bucket = bucketData(doc, month, memberId);
  if (bucket.closed) fail('settlement_period_closed', 409);
  const data = {month, memberId, gross: money(bucket.gross + amount), awardCount: money(bucket.awardCount + count),
    openingGross: money(bucket.openingGross + (opening ? amount : 0)), closed: false, updatedAt: now};
  return doc ? update(doc, data) : create(pathFor(COLLECTIONS.buckets, accountMonthId(month, memberId)), {...data, createdAt: now});
}
async function findReferrer(oauth, member) {
  const referredBy = typeof member.referredBy === 'string' ? member.referredBy.trim() : '';
  if (!referredBy) return {status: 'none', issue: '', doc: null};
  const rows = await request(oauth, API + ':runQuery', 'POST', {structuredQuery: {
    from: [{collectionId: 'members'}], where: {fieldFilter: {field: {fieldPath: 'inviteCode'}, op: 'EQUAL', value: {stringValue: referredBy}}}, limit: 2
  }});
  if (!Array.isArray(rows)) fail('finance_service_unavailable', 503);
  const docs = rows.filter(row => row.document).map(row => row.document);
  if (docs.length !== 1) return {status: 'unresolved', issue: docs.length ? 'ambiguous_referrer' : 'referrer_not_found', doc: null};
  if (memberKey(docs[0]) === member.id) return {status: 'unresolved', issue: 'self_referral', doc: null};
  balances(plain(docs[0]));
  return {status: 'credited', issue: '', doc: docs[0]};
}
function creditWrites(referrerDoc, bucketDoc, {event, referredMember, month, now, source, actorUid = ''}) {
  const recipient = plain(referrerDoc), memberId = memberKey(referrerDoc);
  const award = {kind: 'referral', paymentId: event.eventId, memberId,
    referredMemberId: referredMember.id, referredMemberName: referredMember.name || '',
    amount: REWARD, month, earnedAt: now, source, actorUid};
  return [
    create(pathFor(COLLECTIONS.awards, event.eventId), award),
    update(referrerDoc, {updatedAt: now}, [increment('mileage', REWARD), increment('referralPending', REWARD)]),
    bucketWrite(bucketDoc, month, memberId, REWARD, 1, now),
    create('members/' + memberId + '/mileageLogs/referral_' + event.eventId,
      {amount: REWARD, type: 'earn', memo: 'EUNORA 추천 결제 적립', createdAt: now, paymentId: event.eventId})
  ];
}

export async function recordDepositInbox(oauth, input) {
  const event = depositInput(input), path = pathFor(COLLECTIONS.inbox, event.eventId);
  return retry(async () => {
    const existing = await read(oauth, path);
    if (existing) { checkDeposit(plain(existing), event); return {ok: true, duplicate: true, ...plain(existing)}; }
    const now = clock();
    const received = input.receivedAt === undefined ? now : new Date(input.receivedAt);
    if (!Number.isFinite(received.getTime())) fail('invalid_received_at');
    const data = {...event, receivedAt: received, status: 'pending', createdAt: now};
    await commit(oauth, [create(path, data)]);
    return {ok: true, duplicate: false, id: event.eventId, ...data, receivedAt: received.toISOString(), createdAt: now.toISOString()};
  });
}

export async function commitConfirmedPayment(oauth, input) {
  const event = depositInput(input), requestedMember = memberKey(input.member);
  const source = input.source || 'sms';
  if (!['sms', 'automatic', 'manual', 'admin'].includes(source)) fail('invalid_payment_source');
  return retry(async () => {
    const prior = await read(oauth, pathFor(COLLECTIONS.payments, event.eventId));
    if (prior) {
      checkDeposit(plain(prior), event);
      if (plain(prior).memberId !== requestedMember) fail('deposit_member_mismatch', 409);
      return paymentResponse(prior, true);
    }
    const [memberDoc, inboxDoc] = await Promise.all([read(oauth, 'members/' + requestedMember), read(oauth, pathFor(COLLECTIONS.inbox, event.eventId))]);
    if (!memberDoc) fail('member_not_found', 404);
    if (inboxDoc) checkDeposit(plain(inboxDoc), event);
    const member = plain(memberDoc), status = member.status || 'pending';
    if (!['pending', 'paid', 'expired'].includes(status)) fail('member_not_payable', 409);
    if ((member.product || member.app) && (member.product || member.app) !== event.product) fail('payment_product_mismatch', 409);
    const now = clock(), month = getKstMonth(now);
    const oldExpiry = Date.parse(member.expiresAt || '');
    const active = status === 'paid' && Number.isFinite(oldExpiry) && oldExpiry > now.getTime();
    const expiry = new Date((active ? oldExpiry : now.getTime()) + MONTH_MS);
    const paymentType = status === 'pending' ? 'first' : active ? 'renewal' : 'reactivation';
    const referral = event.product === 'eunora' ? await findReferrer(oauth, member) : {status: 'not_applicable', issue: '', doc: null};
    const referrerMemberId = referral.doc ? memberKey(referral.doc) : '';
    const bucketDoc = referral.doc ? await read(oauth, pathFor(COLLECTIONS.buckets, accountMonthId(month, referrerMemberId))) : null;
    if (month !== getKstMonth()) throw new FinanceError('finance_conflict', 409, true);
    const confirmed = {...event, memberId: requestedMember, memberName: member.name || '', phone: member.phone || '',
      paymentType, paidAt: now, expiresAt: expiry, source, actorUid: input.actorUid || '',
      referralStatus: referral.status, referralIssue: referral.issue, referrerMemberId,
      referralAmount: referral.doc ? REWARD : 0, referralRewardMonth: referral.doc ? month : ''};
    const inboxData = {status: 'confirmed', memberId: requestedMember, memberName: member.name || '', confirmedAt: now};
    const writes = [
      update(memberDoc, {status: 'paid', paidAt: now, expiresAt: expiry, product: event.product, paidAmount: event.amount, updatedAt: now}),
      create(pathFor(COLLECTIONS.payments, event.eventId), confirmed),
      inboxDoc ? update(inboxDoc, inboxData) : create(pathFor(COLLECTIONS.inbox, event.eventId), {...event, receivedAt: now, ...inboxData})
    ];
    if (referral.doc) writes.push(...creditWrites(referral.doc, bucketDoc, {event, referredMember: member, month, now, source, actorUid: input.actorUid || ''}));
    await commit(oauth, writes);
    return paymentResponse({name: name(pathFor(COLLECTIONS.payments, event.eventId)), fields: fields(confirmed)}, false);
  });
}

async function resolveReferral(oauth, eventKey, referrerKey, actorUid) {
  eventId(eventKey); id(referrerKey);
  return retry(async () => {
    const paymentDoc = await read(oauth, pathFor(COLLECTIONS.payments, eventKey));
    if (!paymentDoc) fail('payment_not_found', 404);
    const payment = plain(paymentDoc);
    if (payment.referralStatus === 'credited') {
      if (payment.referrerMemberId !== referrerKey) fail('referral_already_credited', 409);
      return {ok: true, duplicate: true, paymentId: eventKey, referrerMemberId: referrerKey};
    }
    if (payment.product !== 'eunora' || payment.amount !== PRODUCTS.eunora || payment.referralStatus !== 'unresolved') fail('payment_not_resolvable', 409);
    if (payment.memberId === referrerKey) fail('self_referral', 409);
    const referrerDoc = await read(oauth, 'members/' + referrerKey);
    if (!referrerDoc) fail('referrer_not_found', 404);
    balances(plain(referrerDoc));
    const now = clock(), month = getKstMonth(now);
    const bucket = await read(oauth, pathFor(COLLECTIONS.buckets, accountMonthId(month, referrerKey)));
    if (month !== getKstMonth()) throw new FinanceError('finance_conflict', 409, true);
    await commit(oauth, [update(paymentDoc, {referralStatus: 'credited', referralIssue: '', referrerMemberId: referrerKey,
      referralAmount: REWARD, referralRewardMonth: month, referralResolvedAt: now, referralResolvedBy: actorUid}),
      ...creditWrites(referrerDoc, bucket, {event: {eventId: eventKey}, referredMember: {id: payment.memberId, name: payment.memberName},
        month, now, source: 'admin_resolution', actorUid})]);
    return {ok: true, duplicate: false, paymentId: eventKey, referrerMemberId: referrerKey, amount: REWARD, month};
  });
}
function account(doc) {
  const data = plain(doc);
  return {memberId: data.id, name: data.name || '', phone: data.phone || '', userAccount: data.userAccount || '',
    ...balances(data), openingImported: data.financeOpeningImported === true};
}
function settlementRow(bucketDoc, settlementDoc, memberDoc) {
  const data = plain(bucketDoc), settlement = plain(settlementDoc), member = plain(memberDoc);
  if (settlement) return {id: settlement.id, settlementId: settlement.id, ...settlement, ...getSettlementPeriod(settlement.month)};
  return {id: data.id, settlementId: data.id, month: data.month, memberId: data.memberId,
    name: member?.name || '', phone: member?.phone || '', userAccount: member?.userAccount || '',
    ...settlementAmounts(data.gross), awardCount: data.awardCount, openingGross: data.openingGross || 0,
    status: 'open', ...getSettlementPeriod(data.month)};
}
async function settlementRows(oauth, month, cached = {}) {
  monthValue(month);
  // Collection pages keep this below Workers' subrequest limit for hundreds of
  // recipients. Fetching both documents separately for every row does not.
  const [allBuckets, allSettlements, allMembers] = await Promise.all([
    cached.buckets || list(oauth, COLLECTIONS.buckets),
    cached.settlements || list(oauth, COLLECTIONS.settlements),
    cached.members || list(oauth, 'members')
  ]);
  const settlements = new Map(allSettlements.map(doc => [doc.name.split('/').pop(), doc]));
  const members = new Map(allMembers.map(doc => [doc.name.split('/').pop(), doc]));
  const rows = allBuckets.filter(doc => plain(doc).month === month).map(bucket => {
    const data = plain(bucket);
    return settlementRow(bucket, settlements.get(bucket.name.split('/').pop()), members.get(id(data.memberId)));
  });
  return rows.sort((a, b) => a.name.localeCompare(b.name, 'ko') || a.memberId.localeCompare(b.memberId));
}
function settlementSnapshot(bucket, member, now, actorUid) {
  monthValue(bucket.month); id(bucket.memberId);
  return {month: bucket.month, memberId: bucket.memberId, name: member.name || '', phone: member.phone || '',
    userAccount: member.userAccount || '', ...settlementAmounts(bucket.gross), awardCount: money(bucket.awardCount, 0),
    openingGross: money(bucket.openingGross, 0), status: 'pending', preparedAt: now, preparedBy: actorUid,
    ...getSettlementPeriod(bucket.month)};
}
async function prepareOne(oauth, key, actorUid) {
  return retry(async () => {
    const bucketDoc = await read(oauth, pathFor(COLLECTIONS.buckets, key));
    if (!bucketDoc) fail('settlement_bucket_not_found', 404);
    const bucket = plain(bucketDoc); closedMonth(bucket.month); money(bucket.gross);
    const existing = await read(oauth, pathFor(COLLECTIONS.settlements, key));
    if (existing) return plain(existing);
    if (bucket.closed) fail('settlement_snapshot_missing', 409);
    const memberDoc = await read(oauth, 'members/' + id(bucket.memberId));
    if (!memberDoc) fail('settlement_member_not_found', 409);
    const member = plain(memberDoc), now = clock();
    const value = settlementSnapshot(bucket, member, now, actorUid);
    await commit(oauth, [update(bucketDoc, {closed: true, closedAt: now}), create(pathFor(COLLECTIONS.settlements, key), value)]);
    return {id: key, ...value};
  });
}

/** Internal scheduled entry only; no public finance command dispatches here.
 * At most 25 snapshot commits, one bucket query, one private cursor read/write
 * and paged member reads per run. A persisted scan cursor lets later accounts
 * progress even when earlier buckets need manual data repair.
 */
export async function runAutomaticSettlements(env, getAccessToken) {
  const oauth = await getAccessToken(env), currentMonth = getKstMonth();
  const jobPath = 'referralSettlementJobs/automatic-close', jobDoc = await read(oauth, jobPath);
  const job = plain(jobDoc);
  let cursor = job?.scanMonth === currentMonth && typeof job.cursor === 'string' ? job.cursor : '';
  if (cursor) {
    const prefix = name(COLLECTIONS.buckets) + '/';
    try {
      const key = cursor.slice(prefix.length);
      if (!cursor.startsWith(prefix) || !key || key.includes('/') || key.length > 1500) fail('invalid_finance_cursor');
    } catch { cursor = ''; }
  }
  const result = await request(oauth, API + ':runQuery', 'POST', {structuredQuery: {
    from: [{collectionId: COLLECTIONS.buckets}],
    where: {fieldFilter: {field: {fieldPath: 'closed'}, op: 'EQUAL', value: {booleanValue: false}}},
    orderBy: [{field: {fieldPath: '__name__'}, direction: 'ASCENDING'}], limit: 25,
    ...(cursor ? {startAt: {values: [{referenceValue: cursor}], before: false}} : {})
  }});
  if (!Array.isArray(result)) fail('finance_service_unavailable', 503);
  const buckets = result.filter(row => row.document).map(row => row.document);
  const stats = {scanned: buckets.length, prepared: 0, skipped: 0, failed: 0, hasMore: buckets.length === 25};
  const eligible = []; let reachedCurrentMonth = false;
  for (const doc of buckets) {
    try {
      const bucket = plain(doc), key = doc.name.split('/').pop();
      if (key !== accountMonthId(bucket.month, bucket.memberId)) fail('invalid_finance_bucket', 409);
      if (bucket.month >= currentMonth) { stats.skipped++; reachedCurrentMonth = true; continue; }
      if (money(bucket.gross) === 0) { stats.skipped++; continue; }
      eligible.push({doc, bucket, key});
    } catch (error) {
      stats.failed++;
      console.error('referral_auto_settlement_failed', error.publicCode || 'unexpected_error');
    }
  }
  const members = eligible.length
    ? new Map((await list(oauth, 'members')).map(doc => [doc.name.split('/').pop(), plain(doc)])) : new Map();
  for (const {doc, bucket, key} of eligible) {
    try {
      const member = members.get(bucket.memberId);
      if (!member) fail('settlement_member_not_found', 409);
      const now = clock(), value = settlementSnapshot(bucket, member, now, 'system:monthly-close');
      await commit(oauth, [update(doc, {closed: true, closedAt: now}),
        create(pathFor(COLLECTIONS.settlements, key), value)]);
      stats.prepared++;
    } catch (error) {
      // Conflicts, transient failures and lost responses are retried by the next
      // minute's job. Never spend the remaining budget retrying just one member.
      stats.failed++;
      console.error('referral_auto_settlement_failed', error.publicCode || 'unexpected_error');
    }
  }
  // Revisit failures and late inserted older buckets on the next complete pass.
  // Reset at a month change so an old cursor cannot skip newly closed months.
  const nextCursor = buckets.length < 25 || reachedCurrentMonth ? '' : buckets.at(-1).name;
  stats.hasMore = nextCursor !== '';
  if (!job || job.scanMonth !== currentMonth || job.cursor !== nextCursor) {
    try {
      const value = {scanMonth: currentMonth, cursor: nextCursor, updatedAt: clock()};
      await commit(oauth, [jobDoc ? update(jobDoc, value) : create(jobPath, value)]);
    } catch (error) {
      // Another cron may already have advanced this cursor. Financial writes
      // above are independently atomic; a failed cursor save safely rescans.
      console.error('referral_auto_settlement_cursor_failed', error.publicCode || 'unexpected_error');
    }
  }
  return stats;
}
async function markPaid(oauth, key, reference, actorUid) {
  settlementKey(key); reference = text(reference || '', 300, 'invalid_payment_reference', true);
  return retry(async () => {
    const doc = await read(oauth, pathFor(COLLECTIONS.settlements, key));
    if (!doc) fail('settlement_not_found', 404);
    const data = plain(doc); closedMonth(data.month);
    if (data.status === 'paid') return {ok: true, duplicate: true, settlement: data};
    if (data.status !== 'pending') fail('settlement_not_prepared', 409);
    const memberDoc = await read(oauth, 'members/' + id(data.memberId));
    if (!memberDoc) fail('settlement_member_not_found', 409);
    const member = plain(memberDoc), balance = balances(member), gross = money(data.gross);
    if (balance.mileage < gross || balance.referralPending < gross) fail('insufficient_pending_balance', 409);
    const userAccount = text(member.userAccount || '', 1000, 'bank_account_missing');
    if (userAccount !== data.userAccount) fail('settlement_account_changed', 409);
    const now = clock();
    const change = {status: 'paid', paidAt: now, paidBy: actorUid, reference};
    await commit(oauth, [update(doc, change),
      update(memberDoc, {updatedAt: now}, [increment('mileage', -gross), increment('referralPending', -gross)]),
      create('members/' + data.memberId + '/mileageLogs/settlement_' + key,
        {amount: -gross, type: 'use', memo: data.month + ' 추천 적립금 정산 (공제 ' + data.deduction + '원, 지급 ' + data.net + '원)', createdAt: now, settlementId: key})]);
    return {ok: true, duplicate: false, settlement: {...data, ...change, paidAt: now.toISOString()}};
  });
}
async function importOpening(oauth, memberId, month, actorUid) {
  id(memberId); closedMonth(month);
  return retry(async () => {
    const openingPath = pathFor(COLLECTIONS.awards, 'opening_' + memberId);
    const existing = await read(oauth, openingPath);
    if (existing) { const data = plain(existing); return {ok: true, duplicate: true, memberId, month: data.month, amount: data.amount}; }
    const memberDoc = await read(oauth, 'members/' + memberId);
    if (!memberDoc) fail('member_not_found', 404);
    const member = plain(memberDoc), balance = balances(member);
    if (member.financeOpeningImported === true) fail('opening_record_missing', 409);
    if (balance.legacyBalance <= 0) fail('no_legacy_balance', 409);
    const now = clock(), bucket = await read(oauth, pathFor(COLLECTIONS.buckets, accountMonthId(month, memberId)));
    const amount = money(balance.legacyBalance);
    await commit(oauth, [
      create(openingPath, {kind: 'opening', paymentId: '', memberId, referredMemberId: '', referredMemberName: '이전 잔액 이월',
        amount, month, earnedAt: now, source: 'admin_legacy_import', actorUid}),
      update(memberDoc, {financeOpeningImported: true, financeOpeningImportedAt: now, updatedAt: now}, [increment('referralPending', amount)]),
      bucketWrite(bucket, month, memberId, amount, 0, now, true)
    ]);
    return {ok: true, duplicate: false, memberId, month, amount};
  });
}
async function refreshAccount(oauth, key, actorUid) {
  settlementKey(key);
  return retry(async () => {
    const doc = await read(oauth, pathFor(COLLECTIONS.settlements, key));
    if (!doc) fail('settlement_not_found', 404);
    const data = plain(doc);
    if (data.status === 'paid') fail('settlement_already_paid', 409);
    const memberDoc = await read(oauth, 'members/' + id(data.memberId));
    if (!memberDoc) fail('member_not_found', 404);
    const member = plain(memberDoc), userAccount = text(member.userAccount || '', 1000, 'bank_account_missing');
    const change = {userAccount, name: member.name || '', phone: member.phone || '', accountUpdatedAt: clock(), accountUpdatedBy: actorUid};
    await commit(oauth, [update(doc, change)]);
    return {ok: true, settlement: {...data, ...change}};
  });
}

const ACTION_FIELDS = Object.freeze({
  policy: [], summary: [], payments: [], confirmPayment: ['eventId', 'memberId'],
  resolveReferral: ['eventId', 'referrerMemberId'], settlements: ['month'], prepareSettlement: ['month'],
  markSettlementPaid: ['settlementId', 'reference'], importOpeningBalance: ['memberId', 'month'],
  refreshSettlementAccount: ['settlementId'], settlementDetail: ['settlementId', 'month', 'memberId']
});
export async function handleFinanceCommand(body, env, getAccessToken, actorUid) {
  if (typeof actorUid !== 'string' || !actorUid.trim() || actorUid.length > 128) fail('admin_required', 403);
  if (!body || typeof body !== 'object' || Array.isArray(body) || body.op !== 'finance' ||
      !Object.hasOwn(ACTION_FIELDS, body.action) || Object.keys(body).some(key => !['op', 'action', ...ACTION_FIELDS[body.action]].includes(key))) fail('invalid_finance_action');
  const oauth = await getAccessToken(env);
  if (body.action === 'policy') return {ok: true, monthlyFee: PRODUCTS.eunora, reward: REWARD, deductionThreshold: THRESHOLD,
    deductionPercent: 10, timeZone: 'Asia/Seoul', close: 'calendar-month-end', payoutStartDay: 1, payoutEndDay: 5, currentMonth: getKstMonth()};
  if (body.action === 'summary') return {ok: true, accounts: (await list(oauth, 'members')).map(account)};
  if (body.action === 'payments') {
    const [inbox, paid] = await Promise.all([list(oauth, COLLECTIONS.inbox), list(oauth, COLLECTIONS.payments)]);
    const sort = (a, b) => String(b.paidAt || b.receivedAt || '').localeCompare(String(a.paidAt || a.receivedAt || ''));
    return {ok: true, pending: inbox.map(plain).filter(data => data.status !== 'confirmed').map(data => ({eventId: data.id, ...data})).sort(sort),
      payments: paid.map(plain).map(data => ({eventId: data.id, ...data})).sort(sort)};
  }
  if (body.action === 'confirmPayment') {
    const key = eventId(body.eventId), memberId = id(body.memberId), inbox = await read(oauth, pathFor(COLLECTIONS.inbox, key));
    if (!inbox) fail('deposit_inbox_not_found', 404);
    const data = plain(inbox);
    return commitConfirmedPayment(oauth, {...data, eventId: key, member: memberId, source: 'admin', actorUid});
  }
  if (body.action === 'resolveReferral') return resolveReferral(oauth, body.eventId, body.referrerMemberId, actorUid);
  if (body.action === 'settlements') return {ok: true, month: monthValue(body.month), rows: await settlementRows(oauth, body.month)};
  if (body.action === 'prepareSettlement') {
    const month = closedMonth(body.month);
    const [allBuckets, existing] = await Promise.all([list(oauth, COLLECTIONS.buckets), list(oauth, COLLECTIONS.settlements)]);
    const existingIds = new Set(existing.map(doc => doc.name.split('/').pop()));
    const buckets = allBuckets.filter(doc => plain(doc).month === month && plain(doc).gross > 0);
    const pending = buckets.filter(doc => !existingIds.has(doc.name.split('/').pop()))
      .sort((a, b) => a.name.localeCompare(b.name));
    // One authenticated UI action may issue multiple bounded batches. Existing
    // immutable snapshots are skipped, so a retry always makes forward progress.
    const batch = pending.slice(0, 5);
    for (const bucket of batch) await prepareOne(oauth, bucket.name.split('/').pop(), actorUid);
    const updated = await list(oauth, COLLECTIONS.settlements);
    const updatedIds = new Set(updated.map(doc => doc.name.split('/').pop()));
    return {ok: true, month, hasMore: pending.some(doc => !updatedIds.has(doc.name.split('/').pop())),
      preparedCount: batch.filter(doc => updatedIds.has(doc.name.split('/').pop())).length,
      rows: await settlementRows(oauth, month, {buckets: allBuckets, settlements: updated})};
  }
  if (body.action === 'markSettlementPaid') return markPaid(oauth, body.settlementId, body.reference, actorUid);
  if (body.action === 'importOpeningBalance') return importOpening(oauth, body.memberId, body.month, actorUid);
  if (body.action === 'refreshSettlementAccount') return refreshAccount(oauth, body.settlementId, actorUid);
  if (body.action === 'settlementDetail') {
    const key = body.settlementId ? settlementKey(body.settlementId) : accountMonthId(body.month, body.memberId);
    const [bucket, settlement] = await Promise.all([read(oauth, pathFor(COLLECTIONS.buckets, key)), read(oauth, pathFor(COLLECTIONS.settlements, key))]);
    if (!bucket) fail('settlement_not_found', 404);
    const bucketInfo = plain(bucket), member = await read(oauth, 'members/' + id(bucketInfo.memberId));
    const entries = (await list(oauth, COLLECTIONS.awards)).map(plain)
      .filter(row => row.memberId === bucketInfo.memberId && row.month === bucketInfo.month)
      .sort((a, b) => String(a.earnedAt || '').localeCompare(String(b.earnedAt || '')));
    return {ok: true, settlement: settlementRow(bucket, settlement, member), entries};
  }
  fail('invalid_finance_action');
}
