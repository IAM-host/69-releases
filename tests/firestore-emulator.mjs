/** In-memory Firestore REST fixture. It never forwards a network request.
 * Preconditions are checked against one snapshot; commits are all-or-nothing.
 */
import assert from 'node:assert/strict';

export const DOCUMENTS = 'projects/eunora-host/databases/(default)/documents';
const BASE = 'https://firestore.googleapis.com/v1/' + DOCUMENTS;
const copy = value => structuredClone(value);

export function firestoreValue(value) {
  if (value === null) return {nullValue: null};
  if (value instanceof Date) return {timestampValue: value.toISOString()};
  if (typeof value === 'string') return {stringValue: value};
  if (typeof value === 'boolean') return {booleanValue: value};
  if (typeof value === 'number') return Number.isSafeInteger(value)
    ? {integerValue: String(value)} : {doubleValue: value};
  if (Array.isArray(value)) return {arrayValue: {values: value.map(firestoreValue)}};
  if (value && typeof value === 'object') return {mapValue: {fields: toFields(value)}};
  throw new TypeError('Unsupported fixture field ' + typeof value);
}
export const toFields = value => Object.fromEntries(Object.entries(value).map(([key, item]) => [key, firestoreValue(item)]));
export function plainValue(value) {
  if (value == null) return undefined;
  if ('nullValue' in value) return null;
  if ('integerValue' in value) return Number(value.integerValue);
  if ('doubleValue' in value) return Number(value.doubleValue);
  if ('stringValue' in value) return value.stringValue;
  if ('timestampValue' in value) return value.timestampValue;
  if ('booleanValue' in value) return value.booleanValue;
  if ('referenceValue' in value) return value.referenceValue;
  if ('arrayValue' in value) return (value.arrayValue.values || []).map(plainValue);
  if ('mapValue' in value) return fromFields(value.mapValue.fields || {});
  throw new TypeError('Unsupported fixture Firestore value');
}
export const fromFields = fields => Object.fromEntries(Object.entries(fields || {}).map(([key, item]) => [key, plainValue(item)]));
function getField(fields, path) {
  if (path === '__name__') return null;
  let result = {mapValue: {fields}};
  for (const part of path.replaceAll('`', '').split('.')) result = result?.mapValue?.fields?.[part];
  return result;
}
function setField(fields, path, value) {
  const parts = path.replaceAll('`', '').split('.');
  let cursor = fields;
  for (const part of parts.slice(0, -1)) cursor = (cursor[part] ||= {mapValue: {fields: {}}}).mapValue.fields;
  if (value === undefined) delete cursor[parts.at(-1)];
  else cursor[parts.at(-1)] = copy(value);
}
const error = (status, message, code = 'FAILED_PRECONDITION') => Response.json({error: {status: code, message}}, {status});

export class FakeFirestore {
  constructor() {
    this.docs = new Map();
    this.requests = [];
    this.commits = [];
    this.sequence = 0;
    this.autoId = 0;
    this.commitFailures = [];
    this.transactionId = 0;
    this.transactions = new Map();
    this.fetch = this.fetch.bind(this);
  }
  name(path) { return path.startsWith(DOCUMENTS + '/') ? path : DOCUMENTS + '/' + path.replace(/^\/+/, ''); }
  version() { return new Date(1700000000000 + ++this.sequence).toISOString(); }
  seed(path, data, options = {}) {
    const name = this.name(path);
    const existing = this.docs.get(name);
    const version = this.version();
    const doc = {name, fields: options.fields ? copy(data) : toFields(data), createTime: existing?.createTime || version, updateTime: version};
    this.docs.set(name, doc);
    return copy(doc);
  }
  get(path) { const result = this.docs.get(this.name(path)); return result ? copy(result) : null; }
  getPlain(path) { const result = this.get(path); return result ? {...fromFields(result.fields), _updateTime: result.updateTime, _name: result.name} : null; }
  list(collection) {
    const prefix = this.name(collection) + '/';
    return [...this.docs.values()].filter(doc => doc.name.startsWith(prefix) && !doc.name.slice(prefix.length).includes('/')).map(copy);
  }
  listPlain(collection) { return this.list(collection).map(doc => ({id: doc.name.split('/').at(-1), ...fromFields(doc.fields)})); }
  failNextCommit(status = 503, code = 'UNAVAILABLE') { this.commitFailures.push({status, code}); }
  loseNextCommitResponse() { this.commitFailures.push({loseResponse: true}); }
  matchFilter(doc, filter) {
    if (!filter) return true;
    if (filter.compositeFilter) {
      const {op, filters} = filter.compositeFilter;
      return op === 'OR' ? filters.some(item => this.matchFilter(doc, item)) : filters.every(item => this.matchFilter(doc, item));
    }
    if (filter.unaryFilter) {
      const value = plainValue(getField(doc.fields, filter.unaryFilter.field.fieldPath));
      return filter.unaryFilter.op === 'IS_NULL' ? value === null : Number.isNaN(value);
    }
    const {field, op, value} = filter.fieldFilter;
    const actual = field.fieldPath === '__name__' ? doc.name : plainValue(getField(doc.fields, field.fieldPath));
    const expected = plainValue(value);
    switch (op) {
      case 'EQUAL': return actual === expected;
      case 'NOT_EQUAL': return actual !== undefined && actual !== expected;
      case 'LESS_THAN': return actual !== undefined && actual < expected;
      case 'LESS_THAN_OR_EQUAL': return actual !== undefined && actual <= expected;
      case 'GREATER_THAN': return actual !== undefined && actual > expected;
      case 'GREATER_THAN_OR_EQUAL': return actual !== undefined && actual >= expected;
      case 'IN': return expected.includes(actual);
      case 'NOT_IN': return actual !== undefined && !expected.includes(actual);
      case 'ARRAY_CONTAINS': return Array.isArray(actual) && actual.includes(expected);
      default: throw new Error('Unsupported query op ' + op);
    }
  }
  query(query, parent = DOCUMENTS) {
    const from = query.from?.[0];
    assert.ok(from?.collectionId, 'Query needs a collection');
    const prefix = parent + '/' + from.collectionId + '/';
    let docs = [...this.docs.values()].filter(doc => from.allDescendants
      ? doc.name.split('/').at(-2) === from.collectionId
      : doc.name.startsWith(prefix) && !doc.name.slice(prefix.length).includes('/'));
    docs = docs.filter(doc => this.matchFilter(doc, query.where));
    const order = query.orderBy || [{field: {fieldPath: '__name__'}, direction: 'ASCENDING'}];
    docs.sort((a, b) => {
      for (const entry of order) {
        const field = entry.field.fieldPath;
        const av = field === '__name__' ? a.name : plainValue(getField(a.fields, field));
        const bv = field === '__name__' ? b.name : plainValue(getField(b.fields, field));
        const comparison = av === bv ? 0 : av === undefined ? -1 : bv === undefined ? 1 : av < bv ? -1 : 1;
        if (comparison) return entry.direction === 'DESCENDING' ? -comparison : comparison;
      }
      return a.name.localeCompare(b.name);
    });
    if (query.startAt?.values?.length) {
      const value = plainValue(query.startAt.values[0]);
      const nameOrder = order[0].field.fieldPath === '__name__';
      docs = docs.filter(doc => {
        const actual = nameOrder ? doc.name : plainValue(getField(doc.fields, order[0].field.fieldPath));
        return order[0].direction === 'DESCENDING' ? actual < value : actual > value;
      });
    }
    return docs.slice(query.offset || 0, query.limit ? (query.offset || 0) + query.limit : undefined).map(copy);
  }
  precondition(doc, current) {
    if (!current) return true;
    if ('exists' in current && Boolean(doc) !== current.exists) return false;
    if ('updateTime' in current && doc?.updateTime !== current.updateTime) return false;
    return true;
  }
  transformed(fields, transforms, at) {
    for (const transform of transforms || []) {
      const path = transform.fieldPath;
      const previous = getField(fields, path);
      if (transform.increment) setField(fields, path, firestoreValue(Number(plainValue(previous) || 0) + Number(plainValue(transform.increment))));
      else if (transform.setToServerValue === 'REQUEST_TIME') setField(fields, path, {timestampValue: at});
      else if (transform.appendMissingElements) {
        const values = previous?.arrayValue?.values || [];
        const known = new Set(values.map(item => JSON.stringify(item)));
        setField(fields, path, {arrayValue: {values: [...values, ...(transform.appendMissingElements.values || []).filter(item => !known.has(JSON.stringify(item)))]}});
      } else throw new Error('Unsupported field transform ' + JSON.stringify(transform));
    }
  }
  commit(body) {
    const fault = this.commitFailures.shift();
    if (fault && !fault.loseResponse) return error(fault.status, 'Injected commit failure', fault.code);
    const original = this.docs;
    const transaction = body.transaction ? this.transactions.get(body.transaction) : null;
    if (transaction && [...transaction.reads].some(([name, version]) => original.get(name)?.updateTime !== version)) return error(409, 'Transaction conflict', 'ABORTED');
    for (const write of body.writes || []) {
      const name = write.update?.name || write.transform?.document || write.delete;
      assert.ok(typeof name === 'string' && name.startsWith(DOCUMENTS + '/'), 'Write document belongs to fixture project');
      if (!this.precondition(original.get(name), write.currentDocument)) return error(409, 'Write precondition failed', 'FAILED_PRECONDITION');
    }
    const next = new Map([...original].map(([key, value]) => [key, copy(value)]));
    const at = this.version();
    const results = [];
    for (const write of body.writes || []) {
      const name = write.update?.name || write.transform?.document || write.delete;
      if (write.delete) { next.delete(name); results.push({}); continue; }
      const prior = next.get(name);
      let fields;
      if (write.update) {
        if (write.updateMask) {
          fields = copy(prior?.fields || {});
          for (const path of write.updateMask.fieldPaths || []) setField(fields, path, getField(write.update.fields || {}, path));
        } else fields = copy(write.update.fields || {});
      } else fields = copy(prior?.fields || {});
      this.transformed(fields, write.updateTransforms || write.transform?.fieldTransforms, at);
      next.set(name, {name, fields, createTime: prior?.createTime || at, updateTime: at});
      results.push({updateTime: at});
    }
    this.docs = next;
    this.commits.push(copy(body));
    if (fault?.loseResponse) throw new TypeError('Injected response loss after commit');
    return Response.json({writeResults: results, commitTime: at});
  }
  async fetch(resource, init = {}) {
    const request = resource instanceof Request ? resource : null;
    const url = new URL(request?.url || String(resource));
    assert.equal(url.origin, 'https://firestore.googleapis.com', 'Network is prohibited outside the Firestore fixture');
    assert.ok(url.pathname.startsWith('/v1/' + DOCUMENTS), 'Firestore fixture project and database are fixed');
    const method = init.method || request?.method || 'GET';
    let body = init.body;
    if (body === undefined && request?.body) body = await request.clone().text();
    if (typeof body === 'string') body = JSON.parse(body);
    this.requests.push({url: url.pathname + url.search, method, body: copy(body)});
    const rawPath = decodeURIComponent(url.pathname.slice(4));
    if (rawPath === DOCUMENTS + ':commit') return this.commit(body || {});
    if (rawPath === DOCUMENTS + ':beginTransaction') {
      const id = 'transaction-' + ++this.transactionId;
      this.transactions.set(id, {reads: new Map()});
      return Response.json({transaction: id});
    }
    if (rawPath.endsWith(':rollback')) return Response.json({});
    if (rawPath.endsWith(':runQuery')) {
      const docs = this.query(body.structuredQuery, rawPath.slice(0, -':runQuery'.length));
      if (body.transaction) for (const doc of docs) this.transactions.get(body.transaction)?.reads.set(doc.name, doc.updateTime);
      return Response.json(docs.map(document => ({document})));
    }
    const path = rawPath;
    if (method === 'GET') {
      const tail = path.slice(DOCUMENTS.length + 1).split('/');
      if (tail.length % 2 === 0) {
        const doc = this.docs.get(path);
        if (body?.transaction) this.transactions.get(body.transaction)?.reads.set(path, doc?.updateTime);
        return doc ? Response.json(copy(doc)) : error(404, 'No such document', 'NOT_FOUND');
      }
      const pageSize = Number(url.searchParams.get('pageSize') || 100);
      const offset = Number(url.searchParams.get('pageToken') || 0);
      let docs = this.list(path).sort((a, b) => a.name.localeCompare(b.name));
      const orderBy = url.searchParams.get('orderBy');
      if (orderBy) {
        const [field, direction] = orderBy.split(/\s+/);
        docs.sort((a, b) => {
          const av = plainValue(getField(a.fields, field)), bv = plainValue(getField(b.fields, field));
          return (av === bv ? 0 : av < bv ? -1 : 1) * (direction === 'desc' ? -1 : 1);
        });
      }
      const result = {documents: docs.slice(offset, offset + pageSize)};
      if (offset + pageSize < docs.length) result.nextPageToken = String(offset + pageSize);
      return Response.json(result);
    }
    if (method === 'PATCH') {
      const current = {};
      if (url.searchParams.has('currentDocument.exists')) current.exists = url.searchParams.get('currentDocument.exists') === 'true';
      if (url.searchParams.has('currentDocument.updateTime')) current.updateTime = url.searchParams.get('currentDocument.updateTime');
      const write = {update: {name: path, fields: body.fields || {}}, currentDocument: current};
      const paths = url.searchParams.getAll('updateMask.fieldPaths');
      if (paths.length) write.updateMask = {fieldPaths: paths};
      const response = this.commit({writes: [write]});
      return response.ok ? Response.json(this.docs.get(path)) : response;
    }
    if (method === 'POST') {
      const id = url.searchParams.get('documentId') || 'auto-' + ++this.autoId;
      const name = path + '/' + id;
      const response = this.commit({writes: [{update: {name, fields: body.fields || {}}, currentDocument: {exists: false}}]});
      return response.ok ? Response.json(this.docs.get(name)) : response;
    }
    if (method === 'DELETE') {
      const response = this.commit({writes: [{delete: path}]});
      return response.ok ? new Response(null, {status: 204}) : response;
    }
    throw new Error('Unsupported fixture operation: ' + method + ' ' + rawPath);
  }
}
