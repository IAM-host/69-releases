const fs = require('node:fs');
const path = require('node:path');
const assert = require('node:assert/strict');
const {chromium} = require('playwright');
const root = path.resolve(__dirname, '..');
const publicDir = root + '/admin/public';
const site = 'https://eunora-host.web.app';
const gateway = 'https://eunora-worker.eunora.workers.dev';
const memberDocs = [
  {id:'member-a',data:{name:'일반회원',phone:'01000000001',product:'eunora',userAccount:'테스트은행 111-000',inviteCode:'A0001',mileage:100000,status:'paid',createdAt:'2026-01-01T00:00:00Z'}},
  {id:'member-b',data:{name:'결제회원',phone:'01000000002',product:'eunora',userAccount:'테스트은행 222-000',inviteCode:'B0002',referredBy:'A0001',mileage:0,status:'pending',createdAt:'2026-01-01T00:00:00Z'}},
  {id:'member-c',data:{name:'=SUM(1,2)',phone:'01000000003',product:'eunora',userAccount:'테스트은행 333-000',inviteCode:'C0003',mileage:120000,status:'paid',createdAt:'2026-01-01T00:00:00Z'}}
];
const state = {calls:[],paid:new Set(),legacy:true,pending:true,unresolved:true,holdMonth:null,hold:null,prepareCalls:0};
const row = (month,id,name,gross,net,account) => ({id:month+'_'+id,settlementId:month+'_'+id,month,memberId:id,name,phone:'01000000000',userAccount:account,gross,deduction:gross-net,net,awardCount:gross/20000,status:state.paid.has(month+'_'+id)?'paid':'pending',payoutWindowEnd:'2001-01-05T14:59:59.999Z'});
const rows = month => [row(month,'member-a','일반회원 '+month,100000,100000,'테스트은행 111-000'),row(month,'member-c','=SUM(1,2)',120000,108000,'테스트은행 333-000')];
const firebaseStub = `(() => {
 const user={uid:'BCqvBT6GEHgjpRAe5i3VPz9LrB32',email:'admin@eunora.com',getIdToken:async()=> 'offline'};
 let listener=null;
 const auth={currentUser:null,setPersistence:async()=>{},signOut:async()=>{auth.currentUser=null;if(listener)await listener(null);},onAuthStateChanged:cb=>{listener=cb;queueMicrotask(()=>{auth.currentUser=user;cb(user);});},signInWithEmailAndPassword:async()=>{auth.currentUser=user;if(listener)await listener(user);}};
 function authFn(){return auth};authFn.Auth={Persistence:{NONE:'none'}};
 window.firebase={initializeApp:()=>{},auth:authFn};
})();`;
(async()=>{
 const browser=await chromium.launch({executablePath:'/usr/bin/chromium',headless:true,args:['--no-sandbox']});
 const page=await browser.newPage({viewport:{width:1400,height:1000},acceptDownloads:true});
 page.on('dialog',dialog=>dialog.accept());
 const errors=[];page.on('pageerror',e=>errors.push(e.message));
 await page.route('**/*',async route=>{
  const request=route.request(),url=new URL(request.url());
  if(url.origin===site){
   if(url.pathname==='/pc-auth-client.js')return route.fulfill({contentType:'text/javascript',body:'window.EUNORA_PC_AUTH={verify:async()=>true,fetch:(url,init)=>fetch(url,init)};'});
   const file=path.resolve(publicDir,'.'+(url.pathname==='/'?'/index.html':url.pathname));
   if(!file.startsWith(publicDir+'/')||!fs.existsSync(file))return route.fulfill({status:404,body:'not found'});
   return route.fulfill({contentType:file.endsWith('.js')?'text/javascript':file.endsWith('.css')?'text/css':'text/html',body:fs.readFileSync(file)});
  }
  if(url.origin==='https://www.gstatic.com')return route.fulfill({contentType:'text/javascript',body:url.pathname.includes('firebase-app')?firebaseStub:''});
  if(url.origin===gateway){
   const cors={'Access-Control-Allow-Origin':site,'Access-Control-Allow-Headers':'Content-Type,Authorization','Access-Control-Allow-Methods':'GET,POST,OPTIONS'};
   if(request.method()==='OPTIONS')return route.fulfill({status:204,headers:cors});
   const body=request.postData()?JSON.parse(request.postData()):{};
   if(body.op==='finance'){
    state.calls.push(body);let result={ok:true};
    if(body.action==='settlements'){
     if(state.holdMonth===body.month){await new Promise(resolve=>{state.hold=resolve;});}
     result={ok:true,rows:rows(body.month)};
    }else if(body.action==='summary')result={ok:true,accounts:state.legacy?[{memberId:'member-a',name:'일반회원',phone:'01000000001',userAccount:'테스트은행 111-000',mileage:110000,referralPending:100000,legacyBalance:10000}]:[]};
    else if(body.action==='payments')result={ok:true,pending:state.pending?[{eventId:'a'.repeat(64),depositName:'입금자0002',amount:100000,product:'eunora',receivedAt:'2026-01-01T00:00:00Z'}]:[],payments:state.unresolved?[{eventId:'b'.repeat(64),memberId:'member-b',memberName:'결제회원',amount:100000,paymentType:'renewal',paidAt:'2026-01-01T00:00:00Z',referralStatus:'unresolved'}]:[]};
    else if(body.action==='markSettlementPaid'){await new Promise(resolve=>setTimeout(resolve,50));state.paid.add(body.settlementId);}
    else if(body.action==='prepareSettlement')result={ok:true,hasMore:++state.prepareCalls===1,preparedCount:5};
    else if(body.action==='importOpeningBalance')state.legacy=false;
    else if(body.action==='confirmPayment')state.pending=false;
    else if(body.action==='resolveReferral')state.unresolved=false;
    else if(body.action==='settlementDetail')result={ok:true,entries:[{referredMemberName:'결제회원',amount:20000,earnedAt:'2026-01-01T00:00:00Z',kind:'referral'}]};
    return route.fulfill({headers:cors,contentType:'application/json',body:JSON.stringify(result)});
   }
   const result=body.op==='list'&&body.collection==='members'?{ok:true,docs:memberDocs}:body.raw?{ok:true,documents:[]}:{ok:true,docs:[]};
   return route.fulfill({headers:cors,contentType:'application/json',body:JSON.stringify(result)});
  }
  throw new Error('Unexpected external request: '+request.url());
 });
 await page.goto(site);
 await page.locator('#app-view').waitFor({state:'visible'});
 await page.getByRole('button',{name:'월 정산',exact:true}).click();
 await page.waitForFunction(()=>!document.querySelector('#finance-refresh').disabled);
 const month=await page.locator('#finance-month').inputValue();
 assert.match(await page.locator('#finance-settlement-tbody').innerText(),/108,000원/);
 assert.match(await page.locator('#finance-settlement-tbody').innerText(),/12,000원/);
 assert.match(await page.locator('#page-finance').innerText(),/다음 달 1일~5일/);
 await page.locator('#finance-prepare').click();
 await page.waitForFunction(()=>!document.querySelector('#finance-refresh').disabled);
 assert.equal(state.calls.filter(x=>x.action==='prepareSettlement').length,2);
 await page.locator('#finance-settlement-tbody tr').first().getByRole('button',{name:'등록 계좌 갱신',exact:true}).click();
 await page.waitForFunction(()=>!document.querySelector('#finance-refresh').disabled);
 assert.equal(state.calls.filter(x=>x.action==='refreshSettlementAccount').length,1);
 const pendingText=await page.locator('#finance-payment-tbody').innerText();assert.match(pendingText,/추천인 확인 필요/);
 await page.locator('#finance-settlement-tbody tr').first().getByRole('button',{name:'내역',exact:true}).click();
 await page.locator('#finance-detail').waitFor({state:'visible'});assert.match(await page.locator('#finance-detail-body').innerText(),/결제회원/);
 await page.locator('#finance-settlement-tbody tr').first().getByRole('button',{name:'지급 완료 처리',exact:true}).click();
 assert.equal(await page.locator('#finance-payout-save').isDisabled(),true);
 await page.locator('#finance-payout-reference').fill('offline-transfer-ref');
 await page.locator('#finance-payout-confirm').check();
 assert.equal(await page.locator('#finance-payout-save').isEnabled(),true);
 await page.locator('#finance-payout-save').evaluate(el=>{el.click();el.click();});
 await page.waitForFunction(()=>document.querySelector('#finance-payout-modal').hidden&& !document.querySelector('#finance-refresh').disabled);
 assert.equal(state.calls.filter(x=>x.action==='markSettlementPaid').length,1);
 assert.equal(state.calls.find(x=>x.action==='markSettlementPaid').reference,'offline-transfer-ref');
 const downloadEvent=page.waitForEvent('download');await page.locator('#finance-export').click();const download=await downloadEvent;
 const csvPath=root+'/tests/finance-ui-export.csv';await download.saveAs(csvPath);const csv=fs.readFileSync(csvPath,'utf8');
 assert.match(csv,/"'=SUM\(1,2\)"/);assert.doesNotMatch(csv,/일반회원/);assert.match(csv,/108000/);
 await page.locator('#finance-legacy-tbody').getByRole('button',{name:'선택 월에 이월 반영'}).click();
 await page.waitForFunction(()=>!document.querySelector('#finance-refresh').disabled);
 assert.equal(state.calls.filter(x=>x.action==='importOpeningBalance').length,1);
 await page.locator('#finance-payment-tbody select').selectOption('member-a');
 await page.locator('#finance-payment-tbody').getByRole('button',{name:'추천인 연결·적립'}).click();
 await page.waitForFunction(()=>!document.querySelector('#finance-refresh').disabled);
 assert.equal(state.calls.find(x=>x.action==='resolveReferral').referrerMemberId,'member-a');
 await page.locator('#finance-deposit-tbody select').selectOption('member-b');
 await page.locator('#finance-deposit-tbody').getByRole('button',{name:'입금 확인·승인'}).click();
 await page.waitForFunction(()=>!document.querySelector('#finance-refresh').disabled);
 assert.equal(state.calls.find(x=>x.action==='confirmPayment').memberId,'member-b');
 await page.evaluate(()=>window.scrollTo(0,0));
 await page.screenshot({path:root+'/tests/finance-desktop.png',fullPage:true});
 await page.setViewportSize({width:390,height:844});
 await page.evaluate(()=>window.scrollTo(0,0));
 await page.screenshot({path:root+'/tests/finance-mobile.png',fullPage:true});
 assert.equal(await page.locator('body').evaluate(el=>el.scrollWidth<=window.innerWidth),true,'mobile page must not overflow viewport outside table scrollers');
 await page.setViewportSize({width:1400,height:1000});
 const older='2025-02';state.holdMonth=older;
 await page.locator('#finance-month').evaluate((el,val)=>{el.value=val;el.dispatchEvent(new Event('change'));},older);
 await page.waitForFunction(()=>document.querySelector('#finance-refresh').disabled);
 while(!state.hold)await new Promise(resolve=>setTimeout(resolve,10));
 await page.locator('#finance-month').evaluate((el,val)=>{el.value=val;el.dispatchEvent(new Event('change'));},month);
 await page.waitForFunction(()=>!document.querySelector('#finance-refresh').disabled);
 state.hold();state.hold=null;state.holdMonth=null;
 await page.waitForTimeout(100);
 assert.match(await page.locator('#finance-settlement-tbody').innerText(),new RegExp(month));
 assert.doesNotMatch(await page.locator('#finance-settlement-tbody').innerText(),/2025-02/);
 state.holdMonth=month;
 await page.locator('#finance-refresh').click();
 while(!state.hold)await new Promise(resolve=>setTimeout(resolve,10));
 await page.locator('#logout-btn').click();
 await page.locator('#login-view').waitFor({state:'visible'});
 state.hold();state.holdMonth=null;state.hold=null;await page.waitForTimeout(100);
 assert.equal(await page.locator('#finance-settlement-tbody').innerText(),'이 정산월에 확정된 적립금이 없습니다.');
 assert.equal(await page.locator('#finance-payout-info').innerText(),'');
 assert.equal(await page.locator('#finance-refresh').isDisabled(),true);
 assert.deepEqual(errors,[]);
 const app=fs.readFileSync(publicDir+'/app.js','utf8');
 assert.doesNotMatch(app,/current\s*\+\s*10000/);assert.doesNotMatch(app,/payload\.mileage\s*=/);
 assert.match(app,/payment|수신 입금/);
 const result={passed:true,scope:'Headless Chromium; actual admin HTML, app.js, pc-auth-store.js, finance-admin.js; all Firebase, TPM and Worker network traffic mocked.',checks:['PC-authenticated admin session initializes finance','tab opens and fetches current data','batch settlement preparation repeats until complete','pending bank snapshot refresh sends one command','server totals120000/12000/108000 rendered','monthend and1~5policy visible','settlement details rendered','payout requires actual-transfer checkbox','double-click sends one payout command','only pending payouts exported','CSV formula injection neutralized','legacy carry explicit once','unresolved referrer action uses chosenmember','manualapproval uses receiveddepositevent','desktop and390pxmobile render','stale month response rejected','logout clears personal data and rejects late response','no browser page errors','old10kRMW anddirectbalancewrites removed'],financeCommands:state.calls.length};
 fs.writeFileSync(root+'/tests/finance-ui-results.json',JSON.stringify(result,null,2)+'\n');console.log(JSON.stringify(result,null,2));
 await browser.close();
})().catch(error=>{console.error(error);process.exit(1);});
