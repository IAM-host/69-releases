/* OFFICIAL administrator app-device enrollment. Website administrator approval required. */
(() => {
  'use strict';
  const base = 'https://eunora-worker.eunora.workers.dev';
  const $ = id => document.getElementById(id);
  const page = $('page-admin-devices');
  if (!page) return;
  const pending = $('official-devices-pending');
  const active = $('official-devices-active');
  const message = $('official-devices-message');
  let loading = false;
  function node(tag,className,text) {
    const n = document.createElement(tag);
    if (className) n.className = className;
    if (text !== undefined) n.textContent = text;
    return n;
  }
  async function call(path, method = 'GET', data = null) {
    const user = firebase.auth().currentUser;
    if (!user) throw Error('관리자 로그인이 필요합니다.');
    const response = await window.EUNORA_PC_AUTH.fetch(base + path, {
      method, headers: {'Authorization':'Bearer ' + await user.getIdToken(),
        ...(data ? {'Content-Type':'application/json'} : {})},
      ...(data ? {body:JSON.stringify(data)} : {})
    });
    const result = await response.json();
    if (!response.ok || !result.ok) throw Error(result.error || '요청 실패');
    return result;
  }
  function dateText(raw) {
    if (!raw) return '';
    const d = new Date(raw);
    return Number.isFinite(d.getTime()) ? d.toLocaleString('ko-KR') : '';
  }
  function item(label, subtitle, actions) {
    const row = node('div','official-device-row');
    const desc = node('div','official-device-details');
    desc.append(node('div','official-device-label',label),node('div','official-device-time',subtitle));
    const buttons = node('div','official-device-actions');
    for (const {title, act, dangerous} of actions) {
      const b = node('button','btn '+(dangerous?'danger':'ghost'),title);
      b.type = 'button';
      b.addEventListener('click', act);
      buttons.append(b);
    }
    row.append(desc,buttons);
    return row;
  }
  async function action(path, data, confirmText) {
    if (confirmText && !confirm(confirmText)) return;
    try {
      message.textContent='';
      await call(path,'POST',data);
      await refresh();
    } catch (e) { message.textContent = e.message || '요청 실패'; }
  }
  async function refresh() {
    if (loading || page.hidden || !firebase.auth().currentUser) return;
    loading = true;
    try {
      const result = await call('/official/admin/devices');
      pending.replaceChildren(); active.replaceChildren();
      $('official-devices-count').textContent = `(${result.devices.length}/2)`;
      if (!result.pending.length) pending.append(node('p','official-device-time','승인 대기 없음'));
      if (!result.devices.length) active.append(node('p','official-device-time','등록된 기기 없음'));
      result.pending.forEach(d => pending.append(item(d.label || 'Android 기기',dateText(d.createdAt),[
        {title:'승인',act:()=>action('/official/admin/devices/approve',{requestId:d.requestId},'이 기기를 관리자로 승인할까요?')},
        {title:'거절',dangerous:true,act:()=>action('/official/admin/devices/reject',{requestId:d.requestId})}
      ])));
      result.devices.forEach(d => active.append(item(d.label || 'Android 기기',dateText(d.createdAt),[
        {title:'인증 해제',dangerous:true,act:()=>action('/official/admin/devices/revoke',{uid:d.uid},'이 기기의 OFFICIAL 관리자 인증을 해제할까요?')}
      ])));
      message.textContent = '';
    } catch (e) { message.textContent = e.message || '기기 정보를 가져오지 못했습니다.'; }
    finally { loading = false; }
  }
  $('official-devices-refresh').addEventListener('click', refresh);
  document.querySelector('[data-page="admin-devices"]')?.addEventListener('click', () => setTimeout(refresh,0));
  // Keep approvals updated while the dashboard tab is visible.
  setInterval(() => { if (!page.hidden) refresh(); },10000);
})();
