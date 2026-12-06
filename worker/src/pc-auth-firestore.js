import { issueEunoraCode } from "./eunora-link.js";
import { handleFinanceCommand } from "./referral-finance.js";
/* Server-side Firestore adapter for the existing EUNORA administrator UI.
 * INVOCATION CONTRACT: handleAdminFirestore is called ONLY after require/verifyRequest
 * has accepted a Firebase administrator UID and consumed one TPM nonce.
 * No user-selected Firestore paths, collection names or field names are forwarded unchecked.
 * All Android OFFICIAL user-device rules remain independent.
 */
const BASE = 'https://firestore.googleapis.com/v1/projects/eunora-host/databases/(default)/documents';
const COLLECTIONS = new Set(['members','official_notices','official_inquiries','errors']);
const UPDATE_FIELDS = Object.freeze({
  members: new Set(['status','updatedAt','product','name','phone','region','userAccount','shippingAddress','deviceCode',
    'inviteCode','referredBy','paidAt','expiresAt','deviceBoundAt']),
  official_notices: new Set(['title','body','category','status','createdAt','updatedAt','publishedAt']),
  official_inquiries: new Set(['reply','status','repliedAt','updatedAt']),
  mileageLogs: new Set(['amount','type','memo','createdAt']),
});
const TIME_FIELDS = new Set(['createdAt','updatedAt','paidAt','expiresAt','deviceBoundAt','publishedAt','repliedAt']);
const DOC_ID = /^[A-Za-z0-9_-]{1,200}$/;
const MAX_RESULTS = 3000;
const nowISO = () => new Date().toISOString();
function bad(code,status=400) { const error = new Error(code); error.publicCode=code;error.status=status;throw error; }
function reply(data,status=200,origin='') {return new Response(JSON.stringify(data),{status,headers:{
  'Content-Type':'application/json; charset=utf-8','Cache-Control':'no-store',
  ...(origin==='https://eunora-host.web.app'?{'Access-Control-Allow-Origin':origin,'Vary':'Origin'}:{})
}});}
function validDocId(id) {if(typeof id!=='string'||!DOC_ID.test(id))bad('invalid_document_id');return id;}
function validCollection(name){if(typeof name!=='string'||!COLLECTIONS.has(name))bad('invalid_collection');return name;}
function cleanData(data,collection){
  if(!data||typeof data!=='object'||Array.isArray(data)||Object.keys(data).length===0||Object.keys(data).length>32)
    bad('invalid_fields');
  const allowed = UPDATE_FIELDS[collection];
  if (!allowed) bad('unsupported_operation');
  const fields = {}; const paths=[];
  for(const [key,value] of Object.entries(data)){
    if(!allowed.has(key))bad('field_not_allowed');
    if(!/^[a-zA-Z][a-zA-Z0-9]{0,40}$/.test(key))bad('invalid_field');
    paths.push(key);
    if(value && typeof value==='object' && !Array.isArray(value) && value.__pc_field_delete_v1===true && Object.keys(value).length===1){
      if(!TIME_FIELDS.has(key))bad('deletion_not_allowed');
      continue;
    }
    fields[key]=valueToFirestore(key,value);
  }
  if(collection==='members' && data.status!==undefined && !['pending','paid','expired','blocked'].includes(data.status))bad('invalid_status');
  if(collection==='official_notices' && data.status!==undefined && !['draft','published'].includes(data.status))bad('invalid_status');
  if(collection==='official_inquiries' && data.status!==undefined && !['open','answered','closed'].includes(data.status))bad('invalid_status');
  if(collection==='official_notices' && data.category!==undefined && !['notice','guide','update'].includes(data.category))bad('invalid_category');
  return {fields,paths};
}
function valueToFirestore(key,value){
  if(value===null)return {nullValue:null};
  if(value && typeof value==='object' && !Array.isArray(value) && value.__pc_server_timestamp_v1===true && Object.keys(value).length===1){
    if(!TIME_FIELDS.has(key))bad('invalid_timestamp_field');
    return {timestampValue:nowISO()};
  }
  if(TIME_FIELDS.has(key)){
    if(typeof value!=='string'||value.length>64||!/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d/.test(value)||!Number.isFinite(Date.parse(value)))bad('invalid_timestamp');
    return {timestampValue:new Date(value).toISOString()};
  }
  if(typeof value==='string'){
    const max = key==='body'?20000:key==='reply'?5000:2000;
    if(value.length>max)bad('field_too_long');
    return {stringValue:value};
  }
  if(typeof value==='boolean')return{booleanValue:value};
  if(typeof value==='number' && Number.isFinite(value) && Math.abs(value)<=1e13)
    return Number.isSafeInteger(value)?{integerValue:String(value)}:{doubleValue:value};
  bad('invalid_field_type');
}
function fromFirestore(field){
  if(!field||typeof field!=='object')return null;
  if(Object.hasOwn(field,'stringValue'))return field.stringValue;
  if(Object.hasOwn(field,'integerValue'))return Number(field.integerValue);
  if(Object.hasOwn(field,'doubleValue'))return Number(field.doubleValue);
  if(Object.hasOwn(field,'booleanValue'))return field.booleanValue;
  if(Object.hasOwn(field,'timestampValue'))return field.timestampValue;
  if(Object.hasOwn(field,'nullValue'))return null;
  if(Object.hasOwn(field,'arrayValue'))return (field.arrayValue.values||[]).map(fromFirestore);
  if(Object.hasOwn(field,'mapValue'))return Object.fromEntries(Object.entries(field.mapValue.fields||{}).map(([key,val])=>[key,fromFirestore(val)]));
  if(Object.hasOwn(field,'referenceValue'))return field.referenceValue;
  if(Object.hasOwn(field,'geoPointValue'))return field.geoPointValue;
  return null;
}
const PRIVATE_MEMBER_FIELDS = new Set(['eunoraLinkHash', 'eunoraPendingCodeHash']);
function mapDoc(doc) {
  return {
    id: doc.name?.split('/').pop(),
    data: Object.fromEntries(Object.entries(doc.fields || {})
      .filter(([key]) => !PRIVATE_MEMBER_FIELDS.has(key))
      .map(([key, value]) => [key, fromFirestore(value)]))
  };
}
async function google(oauth,url,method='GET',body=null){
  const response=await fetch(url,{method,headers:{'Authorization':'Bearer '+oauth,...(body!==null?{'Content-Type':'application/json'}:{})},
    ...(body!==null?{body:JSON.stringify(body)}:{})});
  if(!response.ok){
    console.error('pc_auth_firestore',method,response.status);
    bad(response.status===404?'not_found':response.status===409?'conflict':'firestore_unavailable',response.status===404?404:response.status===409?409:502);
  }
  if(response.status===204)return {};
  const text=await response.text();
  return text?JSON.parse(text):{};
}
async function list(oauth,body){
  const collection=validCollection(body.collection);
  if(body.orderBy !== undefined && body.orderBy!=='createdAt')bad('invalid_order');
  if(body.direction !== undefined && body.direction!=='desc')bad('invalid_order');
  const raw=body.raw === true;
  if(raw && collection!=='errors')bad('invalid_collection');
  if(collection==='errors' && !raw)bad('unsupported_operation');
  if(body.where!==undefined)bad('unsupported_query');
  const result=[];let cursor='';
  const limit=collection==='errors'?100:MAX_RESULTS;
  do{
    const params=new URLSearchParams();
    params.set('pageSize',String(Math.min(300,limit-result.length)));
    if(body.orderBy==='createdAt')params.set('orderBy','createdAt desc');
    if(cursor)params.set('pageToken',cursor);
    const page=await google(oauth,`${BASE}/${collection}?${params}`);
    result.push(...(page.documents||[]));
    cursor=page.nextPageToken||'';
    if(result.length>=limit&&cursor){if(collection==='errors')break;bad('too_many_documents',413);}
  }while(cursor);
  return raw?{ok:true,documents:result}:{ok:true,docs:result.map(mapDoc)};
}
async function query(oauth,body){
  if(body.collection!=='members'||body.field!=='inviteCode'||body.operator!=='=='||
    typeof body.value!=='string'||body.value.length>120||body.limit!==1)bad('unsupported_query');
  const response=await google(oauth,`${BASE}:runQuery`,'POST',{structuredQuery:{
    from:[{collectionId:'members'}],where:{fieldFilter:{field:{fieldPath:'inviteCode'},op:'EQUAL',value:{stringValue:body.value}}},limit:1
  }});
  if(!Array.isArray(response))bad('firestore_unavailable',502);
  return {ok:true,docs:response.filter(item=>item.document).map(item=>mapDoc(item.document))};
}
async function mutate(oauth,body){
  const op=body.op;
  if(!['create','update','delete'].includes(op))bad('unsupported_operation');
  let collection=validCollection(body.collection);
  let path=collection;
  if(collection==='errors')bad('unsupported_operation');
  if(body.subcollection!==undefined){
    if(collection!=='members'||body.subcollection!=='mileageLogs'||op!=='create')bad('unsupported_operation');
    path+='/' + encodeURIComponent(validDocId(body.parentId)) + '/mileageLogs';
    collection='mileageLogs';
  }
  const ref=op==='create'?'':('/'+encodeURIComponent(validDocId(body.id)));
  if(op==='delete'){
    if(!['members','official_notices','official_inquiries'].includes(collection))bad('unsupported_operation');
    let deleteUrl=BASE+'/'+path+ref;
    if(collection==='members'){
      const existing=await google(oauth,deleteUrl);
      if(Number(fromFirestore(existing.fields?.mileage)||0)!==0 ||
         Number(fromFirestore(existing.fields?.referralPending)||0)!==0)bad('member_has_unsettled_balance',409);
      if(!existing.updateTime)bad('conflict',409);
      deleteUrl+='?'+new URLSearchParams({'currentDocument.updateTime':existing.updateTime});
    }
    await google(oauth,deleteUrl,'DELETE');
    return {ok:true};
  }
  if(collection==='mileageLogs')bad('use_finance_actions',409);
  if(op==='create'&& !['official_notices','mileageLogs'].includes(collection))bad('unsupported_operation');
  if(op==='update'&&collection==='mileageLogs')bad('unsupported_operation');
  const {fields,paths}=cleanData(body.data,collection);
  let url=BASE+'/'+path+ref, method=op==='create'?'POST':'PATCH';
  if(op==='update'){
    let memberVersion=null;
    if(collection==='members'){
      const existing=await google(oauth,BASE+'/'+path+ref);
      if(body.data.status==='paid' && fromFirestore(existing.fields?.status)!=='paid')
        bad('payment_confirmation_required',409);
      memberVersion=existing.updateTime;
      if(!memberVersion)bad('conflict',409);
    }
    const q=new URLSearchParams();
    for(const path of paths)q.append('updateMask.fieldPaths',path);
    if(memberVersion)q.set('currentDocument.updateTime',memberVersion);
    else q.set('currentDocument.exists','true');
    url+='?'+q;
  }
  const doc=await google(oauth,url,method,{fields});
  return {ok:true,id:doc.name?.split('/').pop()||body.id};
}
export async function handleAdminFirestore(request,env,getAccessToken,origin,actorUid){
  try{
    const size=Number(request.headers.get('Content-Length')||0);
    if(!Number.isFinite(size)||size>524288)bad('request_too_large',413);
    const raw=await request.text();
    if(raw.length>524288)bad('request_too_large',413);
    let body;
    try{body=JSON.parse(raw);}catch{bad('invalid_json');}
    if(!body||typeof body!=='object'||Array.isArray(body))bad('invalid_json');
    if(body.op==='issueEunoraCode'){
      if(typeof actorUid!=='string'||!actorUid)bad('admin_required',403);
      const {op, ...params}=body;
      return reply(await issueEunoraCode(params,env,getAccessToken,actorUid),200,origin);
    }
    if(body.op==='finance'){
      if(typeof actorUid!=='string'||!actorUid)bad('admin_required',403);
      return reply(await handleFinanceCommand(body,env,getAccessToken,actorUid),200,origin);
    }
    const oauth=await getAccessToken(env);
    let result;
    if(body.op==='list')result=await list(oauth,body);
    else if(body.op==='query')result=await query(oauth,body);
    else result=await mutate(oauth,body);
    return reply(result,200,origin);
  }catch(error){
    if(error.publicCode)return reply({ok:false,error:error.publicCode,...(error.publicMessage ? {message:error.publicMessage} : {})},error.status,origin);
    console.error('pc_auth_firestore_failure',error?.name||'Error');
    return reply({ok:false,error:'firestore_unavailable'},503,origin);
  }
}
