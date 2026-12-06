/* A narrow Firestore-like adapter for the existing admin screens.
 * Unlike firebase.firestore(), this adapter never talks to Firestore directly:
 * every list/read/update/create/delete goes through a one-time TPM-signed Worker call.
 */
(() => {
  'use strict';
  const ENDPOINT='https://eunora-worker.eunora.workers.dev/admin/pc-auth/firestore';
  const active = new Set();
  const SERVER_TIME=Object.freeze({__pc_server_timestamp_v1:true});
  const DELETE_FIELD=Object.freeze({__pc_field_delete_v1:true});
  const delay=30000;
  async function command(payload){
    if(!window.EUNORA_PC_AUTH)throw new Error('PC 인증 연결이 준비되지 않았습니다.');
    const response=await window.EUNORA_PC_AUTH.fetch(ENDPOINT,{
      method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(payload)});
    let data;
    try{data=await response.json();}catch{throw new Error('관리자 데이터 서버 응답 오류');}
    if(!response.ok||data?.ok!==true)throw new Error('관리자 데이터 요청 실패: '+(data?.error||response.status));
    return data;
  }
  const serverTimestamp=()=>SERVER_TIME;
  const deleteField=()=>DELETE_FIELD;
  function docsFrom(result,collection){
    const docs=(result.docs||[]).map(item=>{
      const ref=new DocumentReference(collection,item.id);
      return {id:item.id,ref,data:()=>({...item.data})};
    });
    return {empty:docs.length===0,size:docs.length,docs};
  }
  function refreshAll(){
    for(const subscriber of active)subscriber.refresh();
  }
  class Query {
    constructor(collection,config={}){this.collectionName=collection;this.config=config;}
    orderBy(field,direction='asc'){
      if(field!=='createdAt'||direction!=='desc')throw new Error('지원하지 않는 목록 정렬 방식');
      return new Query(this.collectionName,{...this.config,orderBy:field,direction});
    }
    where(field,operator,value){
      if(this.collectionName!=='members'||field!=='inviteCode'||operator!=='==')throw new Error('지원하지 않는 검색 조건');
      return new Query(this.collectionName,{...this.config,field,operator,value});
    }
    limit(value){if(value!==1)throw new Error('지원하지 않는 조회 제한');return new Query(this.collectionName,{...this.config,limit:value});}
    doc(id){return new DocumentReference(this.collectionName,id);}
    async add(data){
      const result=await command({op:'create',collection:this.collectionName,data});
      refreshAll();
      return new DocumentReference(this.collectionName,result.id);
    }
    async get(){
      const request=this.config.field
        ? {op:'query',collection:this.collectionName,field:this.config.field,operator:this.config.operator,value:this.config.value,limit:this.config.limit}
        : {op:'list',collection:this.collectionName,...this.config};
      return docsFrom(await command(request),this.collectionName);
    }
    onSnapshot(callback,onError=()=>{}){
      let running=false,closed=false,pending=false;
      const userId=window.firebase?.auth()?.currentUser?.uid;
      async function refresh(){
        if(closed||window.firebase?.auth()?.currentUser?.uid!==userId)return;
        if(running){pending=true;return;}
        running=true;
        try{
          const snap=await query.get();
          if(!closed && window.firebase?.auth()?.currentUser?.uid===userId)callback(snap);
        }catch(error){if(!closed)onError(error);}finally{
          running=false;
          if(pending&&!closed){pending=false;queueMicrotask(refresh);}
        }
      }
      const query=this;
      const subscriber={refresh};active.add(subscriber);
      const interval=setInterval(refresh,delay);
      queueMicrotask(refresh);
      return ()=>{closed=true;clearInterval(interval);active.delete(subscriber);};
    }
  }
  class DocumentReference {
    constructor(collection,id){this.collectionName=collection;this.id=id;}
    async update(data){await command({op:'update',collection:this.collectionName,id:this.id,data});refreshAll();}
    async delete(){await command({op:'delete',collection:this.collectionName,id:this.id});refreshAll();}
    collection(name){
      if(this.collectionName!=='members'||name!=='mileageLogs')throw new Error('지원하지 않는 하위 컬렉션');
      const parentId=this.id;
      return {add:async data=>{
        const result=await command({op:'create',collection:'members',parentId,subcollection:'mileageLogs',data});
        refreshAll();return {id:result.id};
      }};
    }
  }
  const db=Object.freeze({collection:name=>new Query(name)});
  window.EUNORA_ADMIN_DB=Object.freeze({db:()=>db,serverTimestamp,deleteField,
    rawErrors:()=>command({op:'list',collection:'errors',orderBy:'createdAt',direction:'desc',raw:true})});
})();
