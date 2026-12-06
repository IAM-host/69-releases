/* 회원 상세에서 EUNORA OFFICIAL 1회 연결 코드 발급. 기존 로그인 세션 재사용. */
(() => {
  "use strict";
  const $=id=>document.getElementById(id);
  const endpoint="https://eunora-worker.eunora.workers.dev/official/link/issue";
  let currentId="";
  document.addEventListener("eunora:member-open",(event)=>{
    const member=event.detail;
    const panel=$("official-link-panel");
    currentId=member?.memberId || "";
    $("official-link-code").textContent="";
    $("official-link-code").hidden=true;
    $("official-link-message").textContent="";
    const eligible=member && member.product==="eunora";
    panel.hidden=!eligible;
    $("official-link-button").disabled=member?.status!=="paid";
  });
  $("official-link-button")?.addEventListener("click",async()=>{
    if (!currentId) return;
    const id=currentId;
    const button=$("official-link-button");
    const message=$("official-link-message");
    const codeEl=$("official-link-code");
    button.disabled=true;
    message.textContent="";
    codeEl.hidden=true;
    try {
      const user=firebase.auth().currentUser;
      if (!user) throw Error("관리자 로그인이 필요합니다.");
      const res=await window.EUNORA_PC_AUTH.fetch(endpoint,{method:"POST",headers:{
        "Authorization":`Bearer ${await user.getIdToken()}`,
        "Content-Type":"application/json"
      },body:JSON.stringify({memberId:id})});
      const result=await res.json();
      if (!res.ok || !result.ok) throw Error(result.error||"코드를 발급하지 못했습니다.");
      if (currentId!==id) return;
      codeEl.textContent=result.code;
      codeEl.hidden=false;
      message.textContent="";
    }catch(e){
      if(currentId===id) message.textContent=e.message||"연결 코드 발급 실패";
    }finally{
      if(currentId===id) button.disabled=false;
    }
  });
})();
