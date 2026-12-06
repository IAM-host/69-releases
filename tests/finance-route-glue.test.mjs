/** Actual Worker and admin adapter integration. Every network request is intercepted. */
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {createHash, generateKeyPairSync, webcrypto} from 'node:crypto';
import worker from '../worker/src/index.js';
import {handleAdminFirestore} from '../worker/src/pc-auth-firestore.js';
import {FakeFirestore} from './firestore-emulator.mjs';

if (!globalThis.crypto) Object.defineProperty(globalThis, 'crypto', {value: webcrypto});
const originalFetch = globalThis.fetch;
const originalNow = Date.now;
Date.now = () => Date.parse('2026-11-15T03:00:00Z');
const privateKey = generateKeyPairSync('rsa', {modulusLength: 2048}).privateKey.export({type:'pkcs8',format:'pem'});
const env = {SMS_SECRET:'offline-only-sms-secret', TELEGRAM_BOT_TOKEN:'offline-only-token', FIREBASE_CLIENT_EMAIL:'offline@fixture.invalid',
  FIREBASE_PRIVATE_KEY:Buffer.from(privateKey).toString('base64')};
const actor = 'offline-verified-admin';
const origin = 'https://eunora-host.web.app';
const passed = [];
const hash = text => createHash('sha256').update(text).digest('hex');

function fixture({creditBeforeDelete=false}={}) {
  const db = new FakeFirestore(), external = [];
  const counters={adminOAuth:0};
  globalThis.fetch = async (resource, init={}) => {
    const url = new URL(resource instanceof Request ? resource.url : String(resource));
    if (url.origin === 'https://oauth2.googleapis.com') {
      assert.equal(url.pathname, '/token');
      assert.equal(init.method, 'POST');
      assert.match(init.body, /assertion=ey/);
      external.push('offline-oauth');
      return Response.json({access_token:'offline-oauth',expires_in:3600});
    }
    if (url.origin === 'https://api.telegram.org') {
      external.push('offline-telegram');
      return Response.json({ok:true});
    }
    assert.equal(url.origin, 'https://firestore.googleapis.com', 'No actual network is permitted');
    if(init.method==='DELETE') {
      if(creditBeforeDelete) {
        const latest=db.getPlain('members/payer');
        const {_name,_updateTime,...fields}=latest;
        db.seed('members/payer',{...fields,mileage:20000,referralPending:20000});
      }
      // Emulate Firestore's REST precondition, absent from the general fixture DELETE implementation.
      const currentDocument=url.searchParams.has('currentDocument.updateTime')?
        {updateTime:url.searchParams.get('currentDocument.updateTime')}:undefined;
      const response=db.commit({writes:[{delete:decodeURIComponent(url.pathname.slice(4)),currentDocument}]});
      return response.ok?new Response(null,{status:204}):response;
    }
    return db.fetch(resource,init);
  };
  db.seed('members/referrer', {name:'추천회원',phone:'01000001111',inviteCode:'AAAA111',status:'paid',
    product:'eunora',mileage:0,referralPending:0,userAccount:'테스트은행 000-000'});
  const payer = (id='payer', extra={}) => db.seed('members/'+id, {name:'가입회원',phone:'01000002222',
    inviteCode:'BBBB222',referredBy:'AAAA111',status:'pending',product:'eunora',mileage:0,...extra});
  const sms = async (id, extra={}) => {
    const response = await worker.fetch(new Request('https://offline.invalid/deposit-sms', {method:'POST',
      headers:{'Content-Type':'application/json'}, body:JSON.stringify({secret:env.SMS_SECRET,
      name:'가입회원2222',amount:100000,eventId:hash(id),...extra})}), env, {waitUntil(){throw new Error('Unexpected background task');}});
    return {status:response.status,body:await response.json()};
  };
  const admin = async (body, uid=actor) => {
    const response=await handleAdminFirestore(new Request('https://offline.invalid/admin/pc-auth/firestore',{
      method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)}),env,async()=> {counters.adminOAuth++;return 'offline-oauth';},origin,uid);
    return {status:response.status,body:await response.json()};
  };
  return {db,payer,sms,admin,external,counters};
}
async function scenario(name,fn) {await fn();passed.push(name);console.log('PASS '+passed.length+': '+name);}

try {
  await scenario('actual /deposit-sms confirms membership, referral and monthly balance; replay has no extra effect',async()=>{
    const f=fixture();f.payer('payer',{telegramId:'offline-chat'});
    const response=await f.sms('route-first');
    assert.equal(response.status,200);assert.equal(response.body.approved,true);
    assert.equal(response.body.referralAmount,20000);
    assert.equal(f.db.getPlain('members/referrer').mileage,20000);
    assert.equal(f.db.getPlain('depositInbox/'+hash('route-first')).status,'confirmed');
    assert.equal(f.db.getPlain('monthlyReferralAccruals/2026-11_referrer').gross,20000);
    const expiry=f.db.getPlain('members/payer').expiresAt;
    const replay=await f.sms('route-first');
    assert.equal(replay.body.duplicate,true);
    assert.equal(f.db.getPlain('members/payer').expiresAt,expiry);
    assert.equal(f.db.list('referralAwards').length,1);
    assert.equal(f.db.getPlain('members/referrer').mileage,20000);
    assert.equal(f.external.filter(x=>x==='offline-telegram').length,1);
  });
  await scenario('actual SMS renewal receives another award and extends from the previous expiry',async()=>{
    const f=fixture();f.payer('payer',{status:'paid',expiresAt:new Date('2026-12-01T03:00:00Z')});
    const response=await f.sms('route-renewal');
    assert.equal(response.body.paymentType,'renewal');
    assert.equal(f.db.getPlain('members/payer').expiresAt,'2026-12-31T03:00:00.000Z');
    assert.equal(f.db.getPlain('members/referrer').mileage,20000);
  });
  await scenario('unmatched SMS stays in inbox; verified manual matching and later SMS replay share the same event',async()=>{
    const f=fixture();f.payer();
    const unmatched=await f.sms('manual-match',{name:'다른입금자2222'});
    assert.equal(unmatched.body.ok,false);
    assert.ok(f.db.getPlain('depositInbox/'+hash('manual-match')));
    assert.equal(f.db.list('depositEvents').length,0);
    const confirmed=await f.admin({op:'finance',action:'confirmPayment',eventId:hash('manual-match'),memberId:'payer'});
    assert.equal(confirmed.status,200);assert.equal(confirmed.body.approved,true);
    const expiry=f.db.getPlain('members/payer').expiresAt;
    const replay=await f.sms('manual-match',{name:'다른입금자2222'});
    assert.equal(replay.body.duplicate,true);
    assert.equal(f.db.getPlain('members/payer').expiresAt,expiry);
    assert.equal(f.db.getPlain('members/referrer').mileage,20000);
    assert.equal(f.db.list('referralAwards').length,1);
  });
  await scenario('SMS rejects an altered receipt identity and never rewards twice',async()=>{
    const f=fixture();f.payer();await f.sms('immutable');
    const response=await f.sms('immutable',{name:'조작2222'});
    assert.equal(response.body.ok,false);assert.match(response.body.error,/일치/);
    assert.equal(f.db.getPlain('members/referrer').mileage,20000);
  });
  await scenario('SMS authentication failure stops before any OAuth or Firestore access',async()=>{
    const f=fixture();const response=await f.sms('wrong-secret',{secret:'wrong'});
    assert.equal(response.status,400);assert.equal(f.external.length,0);assert.equal(f.db.requests.length,0);
  });
  await scenario('finance adapter rejects missing verified actor before any OAuth or Firestore access',async()=>{
    const f=fixture();const response=await f.admin({op:'finance',action:'summary'},'');
    assert.equal(response.status,403);assert.equal(response.body.error,'admin_required');
    assert.equal(f.db.requests.length,0);assert.equal(f.counters.adminOAuth,0);
  });
  await scenario('generic balance and mileage-log writes cannot bypass finance actions',async()=>{
    const f=fixture();f.payer();
    const balance=await f.admin({op:'update',collection:'members',id:'payer',data:{mileage:999999}});
    assert.equal(balance.status,400);assert.equal(balance.body.error,'field_not_allowed');
    const log=await f.admin({op:'create',collection:'members',parentId:'payer',subcollection:'mileageLogs',data:{amount:20000,type:'add'}});
    assert.equal(log.status,409);assert.equal(log.body.error,'use_finance_actions');
    assert.equal(f.db.getPlain('members/payer').mileage,0);assert.equal(f.db.commits.length,0);
  });
  await scenario('generic status edit cannot approve a pending payment',async()=>{
    const f=fixture();f.payer();const response=await f.admin({op:'update',collection:'members',id:'payer',data:{status:'paid'}});
    assert.equal(response.status,409);assert.equal(response.body.error,'payment_confirmation_required');
    assert.equal(f.db.getPlain('members/payer').status,'pending');assert.equal(f.db.commits.length,0);
  });
  await scenario('generic deletion blocks members with unsettled referral balances',async()=>{
    const f=fixture();f.payer('payer',{mileage:20000,referralPending:20000});
    const response=await f.admin({op:'delete',collection:'members',id:'payer'});
    assert.equal(response.status,409);assert.equal(response.body.error,'member_has_unsettled_balance');
    assert.ok(f.db.getPlain('members/payer'));
  });
  await scenario('member credit racing with deletion fails the stale delete and preserves the credited balance',async()=>{
    const f=fixture({creditBeforeDelete:true});f.payer();
    const response=await f.admin({op:'delete',collection:'members',id:'payer'});
    assert.equal(response.status,409);assert.equal(response.body.error,'conflict');
    assert.equal(f.db.getPlain('members/payer').mileage,20000);
    assert.equal(f.db.getPlain('members/payer').referralPending,20000);
  });
  const result={passed:true,scenarios:passed.length,checks:passed,scope:'Actual Worker.fetch /deposit-sms and handleAdminFirestore; generated ephemeral OAuth signing key, in-memory Firestore, all network mocked; no production calls.'};
  fs.writeFileSync(new URL('./finance-route-glue-results.json',import.meta.url),JSON.stringify(result,null,2)+'\n');
  console.log('PASS: '+passed.length+' route/glue scenarios');
} finally {globalThis.fetch=originalFetch;Date.now=originalNow;}
