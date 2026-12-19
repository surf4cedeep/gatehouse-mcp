(()=>{
const I18N={
pt:{nav_home:"Início",nav_ais:"IAs",nav_economy: "Economia",nav_settings:"Configurações",add_ai:"Adicionar IA",hero_title:"Suas IAs web trabalhando no seu PC",empty_home:"Nenhuma IA conectada ainda.",approve:"Aprovar",deny:"Negar",pause:"Pausar",resume:"Retomar",revoke:"Revogar acesso",simulate:"Simular",undo:"Desfazer",copy:"Copiar",copied:"Copiado!",search_ph:"Buscar ação, IA ou registro…",what_can:"O que ela pode fazer",mem_apr:"Memória e aprovação",sc_read:"Ler arquivos",sc_write:"Editar arquivos",sc_term:"Terminal",sc_ctrl:"Tela e controle"},
en:{nav_home:"Home",nav_ais:"AIs",nav_settings:"Settings",add_ai:"Add AI",hero_title:"Your web AIs working on your PC",approve:"Approve",deny:"Deny",pause:"Pause",resume:"Resume",copy:"Copy",copied:"Copied!",search_ph:"Search…"}
};
let state=null,route="home",settingsTab="geral",lastSceneKey="",selectedAI=null,sbFilter="ais",sbQuery="",lang="pt",obStep=1,obTimer=null,obNetWaitAt=0,updChecking=false;
const $=s=>document.querySelector(s),on=(t,e,fn,o)=>t?.addEventListener(e,fn,o),invoke=(c,a)=>window.__TAURI__?.core?.invoke?.(c,a);
const esc=s=>String(s??"").replace(/[&<>"']/g,m=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[m]));
const t=k=>I18N[lang]?.[k]??I18N.pt[k]??k,baseName=p=>String(p||"").split(/[\\/]/).pop()||"";
const formatAuthor=a=>a==="owner"?"Você":((state?.identities||[]).find(i=>i.name===a)?.label||a);
const avatarInfo=a=>{const l=formatAuthor(a),w=`${a} ${l}`.toLowerCase();return{cls:a==="owner"?"fam-owner":w.includes("claude")?"fam-anthropic":/gemini|google/.test(w)?"fam-google":/chatgpt|gpt|openai/.test(w)?"fam-openai":"fam-local",ini:l.split(/\s+/).map(x=>x[0]||"").join("").slice(0,2).toUpperCase()||"IA",lbl:l};};
function navigateTo(target){if(["control","economy","network","clients","memory","skills","guide"].includes(target)){route="settings";settingsTab=target;}else route=(target==="settings"||target==="more")?"settings":target;}
const TP={read_file:"leu um arquivo",read_lines:"leu trecho",read_outline:"mapeou arquivo",list_directory:"listou pasta",write_file:"salvou arquivo",edit_file:"editou arquivo",rename_file:"renomeou arquivo",delete_file:"apagou arquivo",search_code:"buscou no código",run_terminal:"rodou comando",screenshot:"capturou tela"};
function humanizeActivity(act){
if(!act)return"Pronta";
const raw=String(typeof act==="string"?act:(act.summary||"")).trim(),k=(raw.match(/^(?:usou|executar|executou)\s+([a-z0-9_]+)$/i)||[])[1]||(TP[raw]?raw:"");
const lu=x=>TP[x]||(x.startsWith("ov__")?(/write|remember|add|edit|upsert/.test(x)?"salvou na memória":"consultou a memória"):((/run_|job_|terminal/.test(x)?"rodou comando":(/mouse_|key_|type_/.test(x)?"interagiu com a tela":"executou ação"))));
if(k)return lu(k);
if(raw&&!/\b(?:read_file|write_file|edit_file|list_directory|read_lines|read_outline|search_code|run_terminal|ov__[a-z_]+)\b/.test(raw))return raw;
return lu(String(typeof act==="object"?(act.action||""):""));
}
const openSec=(ti,su,bo,ri="")=>`<section class="open-sec"><div class="open-sec-h"><div><h2 class="open-sec-title">${esc(ti)}</h2>${su?`<div class="open-sec-sub">${esc(su)}</div>`:""}</div>${ri}</div>${bo}</section>`;
const sceneWrap=(bo,key)=>{const e=key!==lastSceneKey;lastSceneKey=key;return`<div class="scene${e?" is-enter":""}">${bo}</div>`;};
const v11Head=(bg,ti,su,orb="",ex="")=>`<section class="v11-scene-head"><div class="v11-bg-word" aria-hidden="true">${esc(bg)}</div><h1 class="v11-title">${esc(ti)}</h1>${su?`<p class="v11-sub">${su}</p>`:""}${orb}${ex}</section>`;
const rowItem=(l,d,c)=>`<div class="row-item"><div><div class="row-label">${l}</div>${d?`<div class="row-desc">${d}</div>`:""}</div>${c}</div>`;
const proofStat=(l,v,n,h=0)=>`<div class="proof-stat"><div class="kpi-label">${l}</div><div class="kpi-val${h?" is-hero":""}">${v}</div><div class="kpi-note">${n}</div></div>`;
const sw=(a,on)=>`<label class="switch"><input type="checkbox" ${a} ${on?"checked":""}><span class="switch-track"></span></label>`;
const urlBox=u=>`<div class="url-box"><span class="url-text">${esc(u)}</span><button class="btn btn-sm" data-copy="${esc(u)}">${esc(t("copy"))}</button></div>`;
const v11Panel=(pa,ey,ti,su,li=0,tp="")=>`<button class="v11-panel${li?" is-lifted":""}" data-panel-act="${esc(pa)}" ><span class="v11-p-eyebrow">${esc(ey)}</span><span class="v11-p-title" title="${esc(ti)}">${esc(ti)}</span><span class="v11-p-sub" title="${esc(su+tp)}">${esc(su)}</span></button>`;
const budgetCtrl=i=>`<div class="btn-row"><input class="input" type="number" min="0" step="1000" style="width:120px" data-budget-val="${esc(i.name)}" value="${esc(i.budget_tokens_per_hour||0)}" aria-label="Orçamento de ${esc(i.name)}"><button class="btn btn-sm" data-budget-save="${esc(i.name)}" data-budget-mode="${esc(i.budget_mode||"warn")}">Salvar</button><button class="btn btn-sm" data-budget-toggle="${esc(i.name)}" data-budget-mode="${i.budget_mode==="soft_block"?"warn":"soft_block"}">${i.budget_mode==="soft_block"?"Modo: Bloqueio":"Modo: Aviso"}</button></div>`;
const showModal=(ti,bo,cl="")=>{const mb=$("#modal-box");mb.className="modal"+(cl?" "+cl:"");mb.innerHTML=`<div class="card-h"><h2 class="card-title">${ti}</h2><button class="btn btn-sm" id="m-close">✕</button></div>${bo}`;$("#modal-backdrop").hidden=false;};
const modalFoot=(ok,ca="Cancelar")=>`<div class="btn-row jfe mt14"><button class="btn" id="m-close">${ca}</button>${ok}</div>`;
const selftestRows=cs=>(cs||[]).map(c=>rowItem(`${c.ok?"✓ ":"✕ "}${esc(c.title)}`,esc(c.detail),c.fix?`<button class="btn btn-sm" data-fix="${esc(c.fix)}">${esc(c.fix_label||"Corrigir")}</button>`:`<span class="status-dot ${c.ok?"is-ok":(c.optional?"is-off":"is-alert")}"></span>`)).join("");
const guidedHtml=ss=>(ss||[]).filter(s=>s.id!=="login").map(s=>`<div class="mt8"><div class="row-label">${esc(s.title)}</div>${s.snippet?`<pre class="code-box">${esc(s.snippet)}</pre>`:""}<div class="btn-row mt8">${s.action_url?`<a class="btn btn-sm" href="${esc(s.action_url)}" target="_blank" rel="noopener">Abrir console</a>`:""}${s.snippet?`<button class="btn btn-sm" data-copy="${esc(s.snippet)}">Copiar</button>`:""}</div></div>`).join("");
const HERO_EYE=`<div class="v11-orb" aria-hidden="true"><svg class="v11-keyhole" viewBox="0 0 64 92"><circle cx="32" cy="30" r="18"/><path d="M22 40h20l6 44a4 4 0 0 1-4 4H20a4 4 0 0 1-4-4z"/></svg></div>`;
const openUpdModal=()=>{const u=state.updates||{};showModal(`Atualizar para ${esc(u.latest_version)}?`,`<p class="card-sub">${esc(u.notes||"Nova versão verificada pronta para baixar.")}</p><p class="row-desc mt8">Guardamos cópia automática da versão atual antes de aplicar. A troca ocorre ao reiniciar.</p>${modalFoot('<button class="btn btn-primary" id="btn-upd-confirm">Confirmar e atualizar</button>',"Agora não")}`);};
async function openBkpInspect(p){
const inf=await api("/api/backups/inspect","POST",{path:p}),s=inf.summary||{};
const pw=inf.includes_secrets?`<div class="form-row"><label>Senha do backup (para chaves)</label><input class="input w100" id="bkp-rest-pw" type="password" placeholder="Senha usada na criação"></div>`:`<p class="row-desc mt8">Backup sem chaves — reconecte as IAs depois.</p>`;
const det=`${s.identities_count||0} IA(s), ${s.policies_count||0} política(s)`+` e ${s.audit_entries_count||0} registro(s).`;
showModal("Confirmar restauração",`<p class="card-sub"><strong>${esc(inf.name)}</strong> · ${esc(inf.created_at)} · v${esc(inf.app_version)}</p><p class="row-desc mt8">${det}</p>${pw}<p class="row-desc">Fazemos backup automático do estado atual antes de restaurar.</p>${modalFoot(`<button class="btn btn-primary" id="btn-bkp-confirm-restore" data-bkp-path="${esc(inf.path)}">Confirmar e restaurar</button>`)}`);
}
function dd(id,val,opts,act){
const cur=opts.find(o=>o[0]===val)||opts[0];
return`<div class="gh-dd" data-dd="${esc(id)}" data-dd-action="${esc(act)}"><button class="gh-dd-btn" data-dd-toggle="${esc(id)}" aria-haspopup="listbox" aria-expanded="false"><span>${esc(cur[1])}</span><svg class="gh-dd-chev" viewBox="0 0 24 24"><path d="m6 9 6 6 6-6"/></svg></button><div class="gh-dd-menu" role="listbox" hidden>${opts.map(([v,l,s])=>`<button class="gh-dd-item${v===cur[0]?" is-selected":""}" role="option" aria-selected="${v===cur[0]}" data-dd-pick="${esc(id)}" data-val="${esc(v)}"><span>${esc(l)}${s?`<span class="gh-dd-sub">${esc(s)}</span>`:""}</span>${v===cur[0]?"<span>✓</span>":""}</button>`).join("")}</div></div>`;
}
const rateTierKey=l=>{const m=Number(l?.per_minute??60),h=Number(l?.per_hour??1200);return m===0&&h===0?"sem_limite":m<=10?"contido":m>=300?"alto":"padrao";};
const RATE_TIERS={contido:[10,200,"Contido","10/min · 200/hora"],padrao:[60,1200,"Padrão","60/min · 1200/hora"],alto:[300,6000,"Alto","300/min · 6000/hora"],sem_limite:[0,0,"Sem limite","Sem teto"]};
function toast(msg){const el=$("#toast");el.textContent=msg;el.hidden=false;clearTimeout(toast._t);toast._t=setTimeout(()=>{el.hidden=true;},3400);}
async function api(path,method="GET",body=null){
const opt={method,headers:{},cache:"no-store"};
if(body!==null||method!=="GET"){opt.headers["Content-Type"]="application/json";opt.headers["X-Gatehouse-CSRF"]=api.csrf||"";opt.body=JSON.stringify(body||{});}
let r=null;
for(let a=0;a<3;a++){
try{r=await fetch(path,opt);if(r.status===503&&a<2){await new Promise(s=>setTimeout(s,450));continue;}break;}
catch(_){if(a<2){await new Promise(s=>setTimeout(s,450));continue;}throw new Error("Sem comunicação com o servidor local do Gatehouse. Aguarde e tente novamente (GH-SRV-503).");}
}
if(r.status===401){location.replace("/login");return null;}
const d=await r.json().catch(()=>({}));
if(d&&d.csrf_token)api.csrf=d.csrf_token;
if(!r.ok){const m=[d.message||d.error_description||d.error||`Falha local (HTTP ${r.status})`,d.next_step].filter(Boolean).join(" ");throw new Error(d.code&&!m.includes(d.code)?`${m} (${d.code})`:m);}
return d;
}
async function postAct(p,b,msg="",mode=1){const r=await api(p,"POST",b);if(msg)toast(typeof msg==="function"?msg(r):msg);if(mode===1)await refresh();else if(mode===2)await renderStage();return r;}
const relTime=ts=>{if(!ts)return"";const s=Math.max(0,Math.floor(Date.now()/1000-ts));return s<60?(lang==="en"?"now":"agora"):s<3600?Math.floor(s/60)+"m":s<86400?Math.floor(s/3600)+"h":Math.floor(s/86400)+"d";};
const fmtBytes=n=>{const v=Number(n||0);return v>=1048576?(v/1048576).toFixed(2)+" MB":v>=1024?(v/1024).toFixed(1)+" KB":v+" B";};
const fmtTokens=n=>{const v=Math.max(0,Math.round(Number(n||0)));const en=lang==="en",d=x=>{const s=x.toFixed(1).replace(/\.0$/,"");return en?s:s.replace(".",",");};return v>=1e6?d(v/1e6)+(en?"M":" mi"):v>=1e4?Math.round(v/1e3)+(en?"K":" mil"):v>=1e3?d(v/1e3)+(en?"K":" mil"):String(v);};
let shellLang="";function syncLang(){const G=window.GH_I18N;if(G?.lang==="en"&&lang!=="en"){try{localStorage.setItem("gh_lang",lang);}catch{}location.reload();return;}if(G&&(G.lang!==lang||lang==="en"))G.set(lang);if(shellLang!==lang){shellLang=lang;invoke("set_ui_lang",{lang})?.catch(()=>{});}}
function applyLang(){document.querySelectorAll("[data-i18n]").forEach(e=>{e.textContent=t(e.dataset.i18n);});$("#cmd-input").placeholder=t("search_ph");}
function updateNavAndStatus(){
const tw=(state.pending_approvals?.length||0)+(state.pending_oauth?.length||0),dot=$("#tb-dot"),chip=$("#cmd-wait-chip");
if(dot){dot.classList.remove("is-ok","is-wait","is-alert","is-off");dot.classList.add(tw>0?"is-wait":"is-ok");}
if(chip){chip.hidden=tw===0;if(tw>0)chip.textContent=lang==="en"?`${tw} waiting on you`:`${tw} esperando você`;}
const an=route==="ai"?"ais":route;

document.querySelectorAll(".tn-link[data-nav]").forEach(b=>b.classList.toggle("is-active",b.dataset.nav===an));
}
const aprPg={},aprEnd={};  // aprEnd: pedidos cujo último trecho já foi visto
const aprShown=a=>!a.details?.args_blocked&&!(a.details?.scripts||[]).some(x=>x.blocked);  // só trava o que o cartão não consegue mostrar
const aprBox=(k,tx,n,l,w)=>`<pre class="apr-args" data-apr-args="${esc(k)}" data-at="${aprPg[k]?.page||0}" aria-label="${l}">${esc(aprPg[k]?.text??tx)}</pre>${n>1?aprPager(k,n,w):""}`;
const aprScripts=a=>(a.details?.scripts||[]).map((s,i)=>`<div class="apr-meta">${s.path?`<span><b>Script:</b> ${esc(s.path)}</span>`:""}${s.hash?`<span><b>Tamanho:</b> ${esc(`${s.size} bytes`)}</span><span><b>SHA-256:</b> ${esc(s.hash)}</span>`:""}</div>${s.blocked?`<div class="apr-meta apr-irrev">${esc(s.blocked)}</div>`:aprBox(`${a.id}/${i+1}`,s.text,s.pages,"Conteúdo do script",1)}`).join("");
function renderApprovalsBlock(who=null){
const card=(g,ti,bt)=>`<div class="approval-card"><div><div class="approval-tag">${g}</div><div style="font-weight:600;margin-top:2px">${ti}</div></div><div class="btn-row">${bt}</div></div>`;
const its=(state.pending_approvals||[]).filter(a=>!who||a.who===who),oas=who?[]:(state.pending_oauth||[]);
return its.map(a=>{const d=a.details||{},rv=d.rollback_supported?"Pode ser desfeito: o Gatehouse guarda uma cópia antes.":d.undo_off?"Esta ação não poderá ser desfeita: a cópia para desfazer está desligada nesta IA.":"Não pode ser desfeito pelo Gatehouse.";return card(`${esc(a.who_label||a.who)} · esperando sua decisão`,`<div class="apr-sum">${esc(a.summary)}</div><div class="apr-meta"><span><b>IA:</b> ${esc(a.who_label||a.who)}</span><span><b>Servidor:</b> ${esc(d.server||"Gatehouse")}</span><span><b>Ferramenta:</b> ${esc(d.tool||a.action)}</span><span class="${d.rollback_supported?"":"apr-irrev"}"><b>Reversível:</b> ${esc(rv)}</span></div>${a.client_gone?`<div class="apr-meta apr-irrev">A IA já desistiu de esperar. Sua decisão fica no registro, mas nada será executado.</div>`:""}${d.args_blocked?`<div class="apr-meta apr-irrev">${esc(d.args_blocked)}</div>`:aprBox(a.id,d.args_text??"{}",d.args_pages,"Argumentos completos")}${aprScripts(a)}`,`<button class="btn btn-primary"${aprShown(a)?"":" disabled"} data-apr-yes="${esc(a.id)}" data-apr-hash="${esc(a.args_hash||"")}">${esc(t("approve"))}</button><button class="btn btn-danger" data-apr-no="${esc(a.id)}">${esc(t("deny"))}</button>`);}).join("")
+oas.map(oauthCard(card)).join("");
}
const aprPager=(id,n,w)=>{const p=aprPg[id]?.page||0,b=(to,l)=>`<button class="btn btn-sm" data-apr-pg="${esc(id)}" data-pg="${to}"${to<0||to>=n?" disabled":""}>${l}</button>`;return`<div class="btn-row mt8">${b(p-1,"Trecho anterior")}${b(p+1,"Próximo trecho")}<span class="row-desc">${esc(w?`Script: trecho ${p+1} de ${n}`:`Argumentos: trecho ${p+1} de ${n}`)}</span></div>${aprEnd[id]?"":'<div class="apr-meta apr-more">Há trechos que você ainda não viu.</div>'}`;};
const ageOf=ts=>{const s=Math.max(0,Date.now()/1000-ts);return s<3600?Math.max(1,Math.ceil(s/60))+" min":s<86400?Math.floor(s/3600)+" h":Math.floor(s/86400)+" d";};
const oauthCard=card=>o=>{const m=o.match||{},id=esc(o.id),sub=s=>`<div class="row-desc">${esc(s)}</div>`,age=ageOf(m.registered_at||o.created_at),said=sub(`Fato: este cliente foi registrado há ${age} e ainda não está ligado a nenhuma IA sua.`)+sub(`Declaração dele, que o Gatehouse não tem como confirmar: o nome ${o.client_name} e o endereço ${m.from}.`),b=(c,ch,l)=>`<button class="btn ${c}" data-oa-yes="${id}" data-choice="${ch}">${esc(l)}</button>`,no=`<button class="btn btn-danger" data-oa-no="${id}">${esc(t("deny"))}</button>`;
if(m.kind==="same")return card("Reconexão",esc(`${o.client_name} quer se reconectar`)+sub(`É a mesma IA de antes (${m.identity}), vinda de ${m.from}. Continua com as permissões, a pasta, os limites e o histórico que já tem. O acesso anterior é encerrado.`),b("btn-primary","reuse",t("approve"))+b("","new","Criar nova")+no);
if(m.kind==="other_origin")return card("Você decide",esc(`Um cliente novo diz ser ${o.client_name}`)+said+sub(m.known_from?`Você já tem uma IA com esse nome (${m.identity}), vinda de ${m.known_from}. Usar a existente dá a ele as permissões dela e encerra o acesso atual. Só escolha isso se foi você quem acabou de conectar.`:`Você já tem uma IA com esse nome (${m.identity}), sem registro de onde ela veio. Usar a existente dá a ele as permissões dela e encerra o acesso atual. Só escolha isso se foi você quem acabou de conectar.`),b("btn-primary","new","Criar nova")+b("","reuse","Usar a existente")+no);
if(m.kind==="revoked")return card("Você decide",esc(`${o.client_name} quer voltar`)+said+sub(`Você revogou o acesso desta IA (${m.identity}). Usar a existente devolve o acesso com as permissões que ela tinha.`),b("btn-primary","new","Criar nova")+b("","reuse","Usar a existente")+no);
return card("Nova IA web",esc(`${o.client_name} quer se conectar`)+(m.from?sub(`Vem de ${m.from}. Registrado há ${age}. Entra com as permissões padrão.`):""),b("btn-primary","new",t("approve"))+no);};
function renderHome(){
const ids=state.identities||[],act=ids.filter(i=>!i.paused&&!i.revoked),tw=(state.pending_approvals?.length||0)+(state.pending_oauth?.length||0),nowS=Date.now()/1000;
const workingNow=act.filter(i=>i.working||(i.last_activity?.ts&&(nowS-i.last_activity.ts)<=90));
let p1="";
if(workingNow.length>1){const ns=workingNow.map(x=>x.label||x.name),top=workingNow[0];p1=v11Panel("nav:ais","TRABALHANDO AGORA",ns.length===2?`${ns[0]} e ${ns[1]}`:`${ns[0]}, ${ns[1]} +${ns.length-2}`,`${top.label||top.name}: ${humanizeActivity(top.last_activity)} · ${relTime(top.last_activity?.ts)||(lang==="en"?"now":"agora")}`);}
else if(workingNow.length===1){const w=workingNow[0];p1=v11Panel(`ai:${w.name}`,(w.label||w.name).toUpperCase(),"Trabalhando",`${humanizeActivity(w.last_activity)}${w.last_activity?.ts?" · "+relTime(w.last_activity.ts):""}`);}
else{const lw=[...ids].filter(i=>i.last_activity?.ts).sort((a,b)=>(b.last_activity.ts||0)-(a.last_activity.ts||0))[0],ld=lw||act[0]||ids[0]||null;p1=ld?v11Panel(`ai:${ld.name}`,(ld.label||ld.name).toUpperCase(),ld.paused?"Pausada":ld.revoked?"Revogada":(lw?"Última a trabalhar":"Pronta"),`${humanizeActivity(ld.last_activity)}${ld.last_activity?.ts?" · "+relTime(ld.last_activity.ts):""}`):v11Panel("add","IAS","Nenhuma IA ainda","Conecte sua primeira IA web ou local");}
const fw=(state.pending_approvals||[])[0]||(state.pending_oauth||[])[0],sn=(state.snapshots||[]).filter(s=>!s.no_undo).length;
const p2=tw>0?v11Panel("pending","PENDENTES",`${tw} esperando você`,fw?.summary||(fw?.client_name?`${fw.client_name} quer se conectar`:"Decida em 1 clique"),1):v11Panel("pending","PENDENTES","Nada esperando você",sn||act.length&&act.every(keepsUndo)?`Protegido · desfazer disponível${sn?` (${sn})`:""}`:"Protegido por aprovações",1);
const eco=state.economy||{},et=eco.session_tokens_saved_est??eco.tokens_saved_est??0;
const p3=v11Panel("nav:economy",et>0?"ECONOMIA · ESTIMATIVA":"ECONOMIA",et>0?`≈ ${fmtTokens(et)} tokens a menos`:"Silenciosa",et>0?"do que enviar cada arquivo inteiro, toda vez · estimativa pelo tamanho do texto (~4 letras por token)":"ativa em segundo plano",0,et>0?" · contra um servidor competente: mediana −27,6% (negativo = gasta mais), veja a PROVA":"");
const mig=state.pending_migration,migC=mig?`<div class="approval-card"><div><div class="approval-tag">Dados antigos encontrados</div><div style="font-weight:600;margin-top:2px">${mig.identities_count||0} IA(s) · ${mig.oauth_clients_count||0} cliente(s) web. Backup automático antes de migrar.</div></div><div class="btn-row"><button class="btn btn-primary" id="btn-migrate-yes">Migrar com backup</button><button class="btn" id="btn-migrate-no">Ignorar</button></div></div>`:"";
const u=state.updates||{},uH=u.last_rollback_notice?`<div class="upd-banner"><span>${esc(u.last_rollback_notice)}</span><button class="btn btn-sm" id="btn-home-upd">Detalhes</button></div>`:u.update_available?`<div class="upd-banner"><span>Nova versão ${esc(u.latest_version)} disponível</span><button class="btn btn-sm btn-primary" id="btn-home-upd">Atualizar</button></div>`:(u.pending_restart?`<div class="upd-banner"><span>Versão ${esc(u.pending_version)} pronta — reinicie</span><button class="btn btn-sm btn-primary" id="btn-home-upd">Ver</button></div>`:"");
return sceneWrap(`<section class="v11-stage"><div class="v11-bg-word" aria-hidden="true">GATEHOUSE</div><h1 class="v11-title">${esc(t("hero_title"))}.</h1>${HERO_EYE}<div class="v11-panels">${p1}${p2}${p3}</div></section>${uH}${migC}${renderApprovalsBlock()}<div class="v11-foot-actions"><button class="btn btn-sm" data-nav="ais">Ver todas as IAs (${ids.length})</button><button class="btn btn-sm" data-ctl="restart">${lang==="en"?"Restart":"Reiniciar"}</button><button class="btn btn-sm btn-danger" data-ctl="stop">${lang==="en"?"Turn off":"Desligar"}</button></div>`,"home");
}
function renderAIs(){
const ids=state.identities||[],ac=ids.filter(i=>!i.paused&&!i.revoked).length,tw=(state.pending_approvals?.length||0)+(state.pending_oauth?.length||0);const q = sbQuery;
let lh="";
if(sbFilter==="pending"){
const ap=(state.pending_approvals||[]).filter(a=>!q||(a.who+" "+a.summary).toLowerCase().includes(q)),oa=(state.pending_oauth||[]).filter(o=>!q||(o.client_name||"").toLowerCase().includes(q));
lh=(ap.length||oa.length)?renderApprovalsBlock():`<p class="open-sec-sub tc">Nada esperando você.</p>`;
}else{
const fl=ids.filter(i=>!q||(i.name+" "+(i.label||"")).toLowerCase().includes(q));
lh=fl.length?`<div class="open-list">${fl.map(i=>{const av=avatarInfo(i.name),st=i.paused?"Pausada":i.revoked?"Revogada":"Ativa";return`<div class="open-row"><button class="open-row-main" data-open-ai="${esc(i.name)}"><div class="avatar ${av.cls} ${i.paused||i.revoked?"is-paused":""}">${esc(av.ini)}</div><div class="ai-meta"><div class="open-row-title">${esc(i.label||i.name)}</div><div class="open-row-sub">${esc(`${i.kind==="oauth"?"IA web":"Local"} · ${humanizeActivity(i.last_activity)}`)}</div></div><span class="act-tag mla ${i.paused||i.revoked?"err":"ok"}">${st}</span></button><button class="btn btn-sm fs0" data-ai-pause="${esc(i.name)}" data-val="${i.paused?0:1}">${esc(i.paused?t("resume"):t("pause"))}</button></div>`;}).join("")}</div>`:`<p class="open-sec-sub tc">${esc(t("empty_home"))}</p>`;
}
const orb=`<div class="v11-orb is-compact" aria-hidden="true"><div class="tc"><div class="v11-orb-val">${ac}</div><div class="v11-orb-lbl">ativas</div></div></div>`;
const ctr=`<div class="sub-nav mt8"><button class="btn btn-sm ${sbFilter==="ais"?"btn-primary":""}" data-ai-tab="ais">Todas (${ids.length})</button><button class="btn btn-sm ${sbFilter==="pending"?"btn-primary":""}" data-ai-tab="pending">Pendentes ${tw?`<span class="badge">${tw}</span>`:""}</button><input id="ai-search" class="input" type="search" value="${esc(sbQuery)}" placeholder="Filtrar IAs…" style="width:210px" aria-label="Filtrar IAs"><button class="btn btn-sm" data-nav="clients">Conexões web</button></div>`;
return sceneWrap(`${v11Head("IAS","Suas IAs",`${ac} ativa(s) de ${ids.length} conectada(s) · clique para ajustar permissões`,orb,ctr)}${sbFilter==="ais"?renderApprovalsBlock():""}${openSec(sbFilter==="pending"?"Esperando sua decisão":"Conectadas","",lh)}`,"ais");
}
const keepsUndo=i=>i.undo_copies!==false,noUndoTag='<span class="act-tag err">sem desfazer</span>';
const adviceCard=i=>{const a=i.catalog_advice;return a?`<div class="approval-card"><div><div class="approval-tag">${esc(a.title)}</div><div class="row-desc">${esc(a.text)}</div><ol class="row-desc">${a.steps.map(s=>`<li>${esc(s)}</li>`).join("")}</ol></div><div class="btn-row">${a.can_open?`<button class="btn btn-primary" data-cat-open="${esc(a.client)}">Abrir configurações do ${esc(a.client_label)}</button>`:""}<button class="btn" data-cat-ok="${esc(i.name)}">Já resolvi</button></div></div>`:"";};
function renderAISettings(){
const i=(state.identities||[]).find(x=>x.name===selectedAI);if(!i){route="ais";return renderAIs();}
const sc=new Set(i.scopes||[]),mm=i.memory?.mode||"none",st=i.revoked?"revogada":i.paused?"pausada":"ativa",lk=rateTierKey(i.limits),av=avatarInfo(i.name);
const acts=(state.recent_activity||[]).filter(a=>a.who===i.name).slice(0,8),sns=(state.snapshots||[]).filter(s=>s.who===i.name&&!s.no_undo).slice(0,5),ku=keepsUndo(i);
const canDo=`<div class="open-list">${[["read",t("sc_read"),"Listar e ler na pasta aprovada"],["write",t("sc_write"),ku?"Criar e editar com desfazer":"Criar e editar, sem desfazer"],["terminal",t("sc_term"),"Rodar comandos sob sua supervisão"],["control",t("sc_ctrl"),"Tela, mouse e teclado"]].map(([k,l,d])=>rowItem(esc(l),esc(d),sw(`data-ai-scope="${k}"`,sc.has(k)))).join("")}${rowItem("Pasta aprovada",`${esc(state.root||"Não configurada")}${i.subfolder?"\\"+esc(i.subfolder):""}`,'<button class="btn btn-sm" id="btn-ai-sub">Trocar</button>')}${rowItem("Permitir fora da pasta aprovada",ku?"Mantém desfazer, aprovações e proteção dos dados do Gatehouse":"Mantém aprovações e proteção dos dados do Gatehouse",sw('id="chk-ai-outside" data-ai-outside="1"',i.allow_outside_root))}${rowItem("Guardar cópia para desfazer",`${ku?"":'<span class="apr-irrev">Sem desfazer: as alterações desta IA não podem ser revertidas.</span><br>'}Ligar guarda uma cópia antes de cada alteração de arquivo e permite desfazer. Custo: espaço em disco; as cópias ficam sem criptografia na pasta interna, até 20 por arquivo, 200 no total e 500 MB.`,sw('data-ai-undo="1" aria-label="Guardar cópia para desfazer"',ku))}</div>`;
const rules=`<div class="open-list">${rowItem("Memória","Permite consultar ou salvar lembranças",dd("dd-ai-mem",mm,[["none","Sem acesso"],["read","Somente leitura"],["readwrite","Leitura + escrita"]],"ai_mem"))}${rowItem("Aprovação humana","Quando pausar para decisão",dd("dd-ai-apr",i.approval||"sensitive",[["always","Sempre","Pausa em quase toda ação"],["sensitive","Sensível","Destrutivos pausam (padrão)"],["none","Nenhuma",ku?"Sem pausa; desfazer só para arquivos":"Sem pausa e sem desfazer"]],"ai_apr"))}${rowItem("Limite de chamadas",esc(RATE_TIERS[lk][3]),dd("dd-ai-lim",lk,Object.entries(RATE_TIERS).map(([k,o])=>[k,o[2],o[3]]),"ai_lim"))}${rowItem("Limite por hora (estimativa)",i.budget_tokens_per_hour?`≈ ${fmtTokens(i.budget_tokens_per_hour)} tokens/h · estimativa (${i.budget_mode==="soft_block"?"pausa ao atingir":"só avisa"})`:"Sem limite por hora",budgetCtrl(i))}</div>`;
const sess=`<div class="open-list">${rowItem("Conexão",i.kind==="oauth"?"IA web conectada":"Programa local com chave",i.kind==="oauth"?'<button class="btn btn-sm" data-nav="clients">Ver conexões</button>':"")}${rowItem("Ações","Simular, revogar ou remover",`<div class="btn-row"><button class="btn" id="btn-sim">${esc(t("simulate"))}</button><button class="btn btn-danger" id="btn-revoke-ai">${esc(t("revoke"))}</button><button class="btn btn-danger" id="btn-remove-ai">Remover IA</button></div>`)}<div id="sim-out"></div></div>`;
const disSk=new Set(i.disabled_skills||[]),skList=(state.skills||[]).filter(x=>x.enabled);
const skSec=skList.length?openSec("Skills desta IA","Guias sob demanda (não dão permissões extras)",`<div class="open-list">${skList.map(sk=>rowItem(esc(sk.name),esc(sk.description),sw(`data-ai-skill="${esc(sk.name)}"`,!disSk.has(sk.name)))).join("")}</div>`):"";
const hist=`<div class="open-list">${acts.length?acts.map(a=>`<div class="act-row"><div class="act-main" title="${esc(humanizeActivity(a))}">${esc(humanizeActivity(a))}</div>${a.no_undo?noUndoTag:""}<span class="ai-time">${esc(relTime(a.ts))}</span></div>`).join(""):`<p class="open-sec-sub">Nenhuma ação recente.</p>`}${sns.length?`<div class="open-sec-sub mt8">Desfazer em 1 clique</div><p class="row-desc">Cobre arquivos alterados pelas ferramentas de arquivo do Gatehouse (criar, editar, renomear, apagar). Não cobre comandos do terminal, MCPs agregados nem ações fora do PC.</p>${sns.map(s=>`<div class="act-row"><div class="act-main">${esc(baseName(s.path))}</div><button class="btn btn-sm" data-restore-snap="${esc(s.id)}">${esc(t("undo"))}</button></div>`).join("")}`:""}</div>`;
const orb=`<div class="v11-orb is-compact" aria-hidden="true"><div class="tc"><div class="v11-orb-val">${esc(av.ini)}</div><div class="v11-orb-lbl">${esc(st)}</div></div></div>`;
const btns=`<div class="btn-row mt8"><button class="btn btn-sm" data-nav="ais">← IAs</button><button class="btn btn-sm" id="btn-rename-ai">Renomear</button><button class="btn btn-sm ${i.paused?"btn-primary":""}" data-ai-pause="${esc(i.name)}" data-val="${i.paused?0:1}">${esc(i.paused?t("resume"):t("pause"))}</button></div>`;
return sceneWrap(`${v11Head((i.label||i.name).toUpperCase(),i.label||i.name,`${st} · ${i.kind==="oauth"?"IA web":"Local"}`,orb,btns)}${renderApprovalsBlock(i.name)}${adviceCard(i)}${openSec(t("what_can"),"Aplicado na hora",canDo)}${openSec(t("mem_apr"),"",rules)}${skSec}${openSec("Sessões e acesso","",sess)}${openSec("Histórico recente","",hist)}`,"ai:"+i.name);
}
function renderSparkline(bk){
const v=bk?.length?bk:new Array(24).fill(0),mx=Math.max(1,...v),w=520,h=68,p=10,st=(w-p*2)/(v.length-1);
return`<div class="spark-box"><svg class="spark-svg" viewBox="0 0 ${w} ${h}" preserveAspectRatio="none"><polyline fill="none" stroke="#17B7C8" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round" points="${v.map((x,i)=>`${(p+i*st).toFixed(1)},${(h-p-(x/mx)*(h-p*2)).toFixed(1)}`).join(" ")}"/></svg></div>`;
}
function renderControlBody(){
const m=state.metrics||{},ac=(state.identities||[]).filter(i=>!i.paused&&!i.revoked).length,all=state.snapshots||[],sn=[...all.filter(s=>!s.no_undo).slice(0,6),...all.filter(s=>s.no_undo).slice(0,3)].sort((a,b)=>b.ts-a.ts),uu=state.undo_usage||{};
const ln=m.avg_latency_ms!=null?`${m.avg_latency_ms} ms exec.${m.avg_wait_ms!=null?` · ${(m.avg_wait_ms/1000).toFixed(1)}s espera`:""}`:"sem chamadas";
return`<div class="scene-proof">${proofStat("IAs ativas",ac,`de ${(state.identities||[]).length}`,1)}${proofStat("Chamadas (24h)",m.calls_24h||0,`${m.denied_24h||0} negadas`)}${proofStat("Tempo no ar",`${Math.floor((m.uptime_s||0)/60)}m`,esc(ln))}</div>${openSec("Atividade 24h","Latência medida",renderSparkline(m.hourly_buckets))}${openSec("Sessão e pasta","",`<div class="open-list">${rowItem("Perfil de sessão","Aplica a todas as IAs",dd("dd-session-profile",state.session_profile||"escrita",[["leitura","Só leitura","Bloqueia edições"],["escrita","Escrita","Cria e edita arquivos"],["total","Total","Libera terminal/controle"]],"session_profile"))}${rowItem("Pasta raiz aprovada",esc(state.root||"Não definida"),'<div class="btn-row"><button class="btn btn-sm" id="btn-open-root">Abrir pasta</button><button class="btn btn-sm" id="btn-change-root">Alterar</button></div>')}</div>`)}${openSec("Desfazer em 1 clique","Cobre arquivos alterados pelas ferramentas de arquivo do Gatehouse (criar, editar, renomear, apagar). Não cobre comandos do terminal, MCPs agregados nem ações fora do PC.",sn.length?`<div class="open-list">${sn.map(s=>`<div class="act-row"><div class="act-main"><strong>${esc(s.who)}</strong> · ${esc(baseName(s.path))}</div>${s.no_undo?noUndoTag:`<button class="btn btn-sm" data-restore-snap="${esc(s.id)}">${esc(t("undo"))}</button>`}</div>`).join("")}</div>`:'<p class="open-sec-sub">Nenhum arquivo alterado.</p>')}<div class="open-list">${rowItem("Espaço das cópias",`${fmtBytes(uu.bytes)} em ${uu.copies||0} cópia(s) · guarda as últimas ${uu.per_file} de cada arquivo, até ${uu.max_copies} cópias e ${Math.round(uu.max_bytes/1048576)} MB no total`,uu.old?'<button class="btn btn-sm" id="btn-undo-clean">Limpar antigas</button>':"")}</div><details class="drawer"><summary><span>Processo e rede</span><span>${esc(state.network?.transport||"tsnet")} · ${esc(state.network?.backend_state||"parado")}</span></summary><p class="card-sub">Fechar o app encerra todos os processos filhos.</p></details>`;
}
async function renderClientsBody(){
const d=await api("/api/oauth")||{clients:[],pending:[]},all=d.clients||[],act=all.filter(c=>!c.revoked),rev=all.filter(c=>c.revoked);
return`${renderApprovalsBlock()}${openSec("Clientes OAuth conectados","IAs web via OAuth 2.1",`<div class="open-list">${act.length?act.map(c=>rowItem(esc(c.client_name),`${esc(c.identity||c.client_id)} · ${esc(c.token_endpoint_auth_method)}`,`<button class="btn btn-danger btn-sm" data-oa-revoke="${esc(c.client_id)}">${esc(t("revoke"))}</button>`)).join(""):'<p class="open-sec-sub">Nenhuma IA web conectada.</p>'}${rev.length?`<details class="mt8"><summary style="cursor:pointer;font-size:13px;color:var(--tx-2)">ver revogados (${rev.length})</summary><div class="mt8" style="opacity:.7">${rev.map(c=>rowItem(`${esc(c.client_name)} (revogado)`,`${esc(c.client_id)} · limpeza após 30 dias`,"")).join("")}</div></details>`:""}</div>`,rev.length?`<button class="btn btn-sm" id="btn-oa-purge">Limpar revogados (${rev.length})</button>`:"")}${openSec("Adicionar cliente manual","Client ID e segredo fixos",`<div class="col"><input class="input" id="mc-name" placeholder="Nome (ex.: Gemini)"><textarea id="mc-uris" rows="2" placeholder="https://... (uma redirect URI por linha)"></textarea>${rowItem("Cliente confidencial (gera segredo)","",sw('id="mc-conf"',false))}<div><button class="btn btn-primary" id="btn-mc-create">Criar cliente manual</button></div><div id="mc-out"></div></div>`)}`;
}
async function renderMemoryBody(){
const d=await api("/api/memory")||{memory:{online:false},servers:[]},m=d.memory||{};
const srvs=(d.servers||[]).map(s=>{
const h=s.health||{},st=s.tampered?"Alterado — reaprovar":s.pending_password_reactivation?"Reativar (sem senha)":s.status==="online"?`online${h.latency_ms?` · ${h.latency_ms} ms`:""}`:s.status==="hibernated"?"hibernado":s.status==="offline"?"fora do ar":s.status;
const tls=(s.tools||[]).length?`<details class="mt8"><summary class="row-desc" style="cursor:pointer">Ferramentas (${s.tools.length})</summary><div class="open-list mt8">${s.tools.map(tl=>`<div class="act-row"><div class="act-main"><strong>${esc(tl.full_name)}</strong> <span class="card-sub">${esc(tl.description)}</span></div><div class="btn-row"><button class="btn btn-sm" data-agg-tsc="${esc(s.prefix)}" data-tname="${esc(tl.name)}" data-val="${tl.scope==="write"?"read":"write"}">${tl.scope==="write"?"Escrita":"Leitura"}</button><button class="btn btn-sm ${tl.sensitive?"btn-primary":""}" data-agg-tsn="${esc(s.prefix)}" data-tname="${esc(tl.name)}" data-val="${tl.sensitive?0:1}">${tl.sensitive?"Sensível":"Normal"}</button>${sw(`data-agg-ten="${esc(s.prefix)}" data-tname="${esc(tl.name)}"`,tl.enabled)}</div></div>`).join("")}</div></details>`:"";
const acts=`<div class="btn-row"><button class="btn btn-sm" data-agg-test="${esc(s.prefix)}">Testar</button>${(s.tampered||s.pending_password_reactivation)?`<button class="btn btn-sm btn-primary" data-agg-reapprove="${esc(s.prefix)}">Reaprovar</button>`:""}${s.prefix!=="ov"?`<button class="btn btn-sm btn-danger" data-agg-rm="${esc(s.prefix)}">Remover</button>`:""}${sw(`data-agg-toggle="${esc(s.prefix)}"`,s.enabled)}</div>`;
return`<div class="col">${rowItem(`${esc(s.name)} (${esc(s.prefix)}__)`,`${esc(s.transport)} · ${esc(st)} · ${esc(s.url||(s.command||[]).join(" "))}`,acts)}${h.error?`<div class="upd-note is-err">${esc(h.error)} ${esc(h.next_step||"")}</div>`:""}${s.sandbox_note?`<div class="row-desc">${esc(s.sandbox_note)}</div>`:""}${tls}</div>`;
}).join("");
return`<div class="scene-proof">${proofStat("Memória das IAs (servidor OpenViking)",m.online?`${m.tools_count} ferramentas`:(m.server_up?`HTTP ${m.http_status}`:"Offline"),m.online?`online · ${m.latency_ms} ms · ov__*`:esc(m.error||"OpenViking fora do ar em 127.0.0.1:1933. Reconecta sozinho."),1)}<span class="tb-status"><span class="status-dot ${m.online?"is-ok":(m.server_up?"is-wait":"is-off")}"></span>${m.online?`online · ${m.latency_ms} ms`:(m.server_up?`HTTP ${m.http_status}`:"offline")}</span></div>${openSec("Servidores MCP agregados","Um conector para tudo, sob o mesmo envelope",`<div class="open-list">${srvs}</div>`,'<button class="btn btn-primary btn-sm" id="btn-agg-add">+ Registrar MCP</button>')}`;
}
async function renderSkillsBody(){
const d=await api("/api/skills")||{skills:[],skills_dir:""},list=d.skills||[];
const rows=list.length?list.map(s=>!s.valid?rowItem(`${esc(s.name)} (inválida)`,`${esc(s.error)} ${esc(s.next_step||"")} (${esc(s.error_code||"GH-SKL-01")})`,'<span class="act-tag err">Inválida</span>'):`<div class="col">${rowItem(esc(s.name),`${esc(s.description)} · ${esc(fmtBytes(s.core_bytes))}/${esc(fmtBytes(s.total_bytes))}${s.refs?.length?` · ${s.refs.length} ref`:""}`,`<div class="btn-row">${s.status==="needs_reapproval"?`<button class="btn btn-sm btn-primary" data-sk-reapprove="${esc(s.name)}">Reaprovar</button>`:""}${sw(`data-sk-toggle="${esc(s.name)}"`,s.enabled)}</div>`)}${s.error?`<div class="upd-note is-err">${esc(s.error)} ${esc(s.next_step||"")}</div>`:s.split_suggestion?`<div class="upd-note">${esc(s.split_suggestion)}</div>`:""}</div>`).join(""):'<p class="open-sec-sub">Nenhuma skill.</p>';
return openSec("Skills",`${d.skills_dir||".gatehouse\\skills"} · sob demanda`,`<div class="open-list">${rows}</div>`,'<div class="btn-row"><button class="btn btn-sm" id="btn-sk-open">Abrir pasta</button><button class="btn btn-primary btn-sm" id="btn-sk-add">+ Nova skill</button></div>');
}
async function renderNetworkBody(){
const n=await api("/api/network")||{},pub=(n.running&&n.public_url)?n.public_url:"",rawPriv=n.private_url||"",priv=(n.transport === "tsnet" && n.running && rawPriv&&!/127\.0\.0\.1|localhost/.test(rawPriv))?rawPriv:"";
const routeRow=n.route_guidance?`<div class="mt8">${rowItem(n.route_kind==="direct"?"Rota direta":n.route_kind==="relay"?"Rota via relay (DERP)":"Rota da rede",esc(n.route_guidance),`<span class="status-dot ${n.route_kind==="direct"?"is-ok":"is-wait"}"></span>`)}</div>`:"";
return`${openSec("Rede",n.status_explanation||"Transporte padrão: tsnet embutido",`<div class="btn-row">${[["tsnet","Embutida (padrão)"],["external","Tailscale do PC"],["local","Só neste PC"]].map(([k,l])=>`<button class="btn ${n.transport===k?"btn-primary":""}" data-net-mode="${k}">${l}</button>`).join("")}</div>${routeRow}${n.suffix_note?`<p class="row-desc mt8" style="color:var(--lav)">${esc(n.suffix_note)}</p>`:""}${n.expiry_warning?`<p class="row-desc mt8" style="color:var(--or-2)">${esc(n.expiry_warning)}</p>`:""}${(n.transport==="tsnet"&&!n.running)?`<div class="col mt8"><div class="btn-row"><button class="btn btn-primary" data-ts-login="${esc(n.auth_url||"")}">Entrar na minha rede</button><button class="btn" id="btn-net-retry">Tentar novamente</button></div>${n.auth_url?urlBox(n.auth_url):""}</div>`:""}${pub?`<div class="mt8"><div class="row-label">Endereço único para suas IAs web</div>${urlBox(pub)}</div>`:""}${priv?`<div class="mt14" style="display:flex;gap:18px;align-items:center;flex-wrap:wrap"><img class="qr-img" src="/api/qr?text=${encodeURIComponent(priv)}" alt="QR"><div style="flex:1;min-width:200px"><div class="row-label">Celular (rede privada)</div><p class="card-sub">App fechado na internet (404). Na sua rede privada:</p>${urlBox(priv)}</div></div>`:""}${n.partial?'<div class="mt8"><button class="btn btn-primary" id="btn-repair-routes">Corrigir rotas</button></div>':""}`,`<span class="tb-status"><span class="status-dot ${n.running?"is-ok":"is-wait"}"></span>${esc(n.backend_state||n.transport||"parado")}</span>`)}${(n.guided_steps||[]).some(s=>s.id!=="login")?openSec("Passos pendentes","Complete para liberar o HTTPS",guidedHtml(n.guided_steps)):""}`;
}
function renderGuideBody(){
const hr=!!state.root,ha=(state.identities||[]).length>0,no=!!state.network?.running;
return`${openSec("Primeiros passos","Estado real",`<div class="open-list">${[[hr,"1. Pasta aprovada",state.root||"Defina em Configurações"],[no,"2. Rede conectada",state.network?.public_url||"Embutida (tsnet) ou só neste PC"],[ha,"3. Primeira IA",ha?`${state.identities.length} conectada(s)`:"Use Adicionar IA"]].map(([ok,l,s])=>rowItem(`${ok?"✓ ":"○ "}${esc(l)}`,esc(s),`<span class="status-dot ${ok?"is-ok":"is-wait"}"></span>`)).join("")}</div>`)}${openSec("Autoteste","Servidor, chaves, discovery OAuth, app fechado (404), rede e memória",'<div id="selftest-out"><p class="open-sec-sub">Clique em Verificar instalação.</p></div><p class="row-desc mt8"><strong>Atualizou o Gatehouse?</strong> Reconecte seus conectores web (Claude, ChatGPT, Gemini) para recarregar ferramentas.</p><p class="row-desc mt8"><strong>Ícone nos clientes web:</strong> servimos o olho em <code>/favicon.ico</code> e <code>serverInfo.icons</code>, mas clientes web podem usar o favicon de <code>*.ts.net</code>.</p>','<button class="btn btn-primary btn-sm" id="btn-selftest">Verificar instalação</button>')}`;
}
async function renderSettings(){
const tabs=[["geral","Configurações"],["control","Controle"],["economy","Economia"],["network","Rede"],["clients","Clientes"],["memory","Memória & MCPs"],["skills","Skills"],["guide","Guia"]];
const subNav=`<div class="sub-nav" role="tablist">${tabs.map(([k,l])=>`<button class="btn btn-sm ${settingsTab===k?"btn-primary":""}" role="tab" aria-selected="${settingsTab===k}" data-settings-tab="${k}">${esc(l)}</button>`).join("")}</div>`;
let body="";
if(settingsTab==="control")body=renderControlBody();
else if (settingsTab === "economy") body = await renderEconomyBody();
else if(settingsTab==="network")body=await renderNetworkBody();
else if(settingsTab==="clients")body=await renderClientsBody();
else if(settingsTab==="memory")body=await renderMemoryBody();
else if(settingsTab==="skills")body=await renderSkillsBody();
else if(settingsTab==="guide")body=renderGuideBody();
else{
const sess=await api("/api/sessions")||{sessions:[]},u=state.updates||{},ct=!!state.prefs?.close_to_tray;
const chk=u.last_checked_ts?`Verificado ${relTime(u.last_checked_ts)}`:"Não verificado";
const uDesc=updChecking?"Verificando atualizações…":u.last_rollback_notice?u.last_rollback_notice:u.pending_restart?`Versão ${u.pending_version} pronta — reinicie`:u.update_available?`Nova versão ${u.latest_version} disponível · ${chk}`:u.status==="up_to_date"?`Você já está na versão mais recente · ${chk}`:u.status==="no_release"?`Nenhuma atualização disponível no momento. · ${chk}`:u.last_error?.message?`${u.last_error.message} ${u.last_error.next_step||""}`.trim():`v${state.version} · ${chk}`;
const uCls=u.last_rollback_notice||u.last_error?.message?"upd-note is-err":(u.update_available||u.status==="up_to_date"||updChecking?"upd-note":"row-desc");
const uBtns=`<div class="btn-row"><button class="btn btn-sm" id="btn-upd-check"${updChecking?" disabled":""}>${updChecking?"Verificando…":"Verificar atualizações"}</button>${u.update_available?`<button class="btn btn-sm btn-primary" id="btn-upd-apply">Atualizar (${esc(u.latest_version)})</button>`:""}${u.pending_restart?'<button class="btn btn-sm btn-primary" data-ctl="restart">Reiniciar</button>':""}</div>`;
const ghRow=rowItem("GitHub","Código, novas versões e relatos de problemas",'<div class="btn-row"><button class="btn btn-sm" data-gh-open="repo">Ver no GitHub</button><button class="btn btn-sm" data-gh-open="releases">Ver lançamentos</button><button class="btn btn-sm" data-gh-open="issues">Reportar um problema</button></div>');
const ctRow=rowItem("Ao fechar a janela",ct?"Esconde a janela na bandeja e mantém o Gatehouse ativo":"Encerra tudo ao fechar (padrão)",`<div class="btn-row"><button class="btn btn-sm ${!ct?"btn-primary":""}" data-close-tray="0">Encerrar o Gatehouse</button><button class="btn btn-sm ${ct?"btn-primary":""}" data-close-tray="1">Minimizar para a bandeja</button></div>`);
body=`${openSec("Atualização e backup","",`<div class="open-list"><div class="row-item"><div><div class="row-label">Versão atual · ${esc(state.version)}</div><div class="${uCls}" id="upd-result">${esc(uDesc)}</div></div>${uBtns}</div>${ghRow}${rowItem("Backup","Mantém os 5 mais recentes",'<div class="btn-row"><button class="btn btn-sm" id="btn-bkp-create">Criar backup</button><button class="btn btn-sm" id="btn-bkp-restore">Restaurar backup</button></div>')}</div>`)}${openSec("Preferências","",`<div class="open-list">${ctRow}${rowItem("Idioma","PT-BR ou EN",`<div class="btn-row"><button class="btn btn-sm ${lang==="pt"?"btn-primary":""}" data-set-lang="pt">PT-BR</button><button class="btn btn-sm ${lang==="en"?"btn-primary":""}" data-set-lang="en">EN</button></div>`)}${rowItem("Pasta aprovada",esc(state.root||".gatehouse\\workspace"),'<div class="btn-row"><button class="btn btn-sm" id="btn-open-root">Abrir pasta</button><button class="btn btn-sm" id="btn-change-root">Trocar pasta</button></div>')}${rowItem("Abrir no navegador","Padrão: janela própria",sw('id="chk-browser"',state.prefs?.open_in_browser))}${rowItem("Dados",esc(state.data_dir),'<div class="btn-row"><a class="btn btn-sm" href="/api/audit?format=csv">CSV</a><a class="btn btn-sm" href="/api/audit?format=json" target="_blank">JSON</a></div>')}${""}</div>`)}${openSec("Aviso de pendência","Quando uma IA espera sua decisão e a janela não está na frente",`<div class="open-list">${[["flash","Piscar na barra de tarefas","Até você abrir a janela"],["tray","Marca no ícone da bandeja","Um ponto amarelo enquanto houver pendência"],["toast","Notificação do Windows","Diz qual IA espera e para quê"]].map(([k,l,d])=>rowItem(l,d,sw(`data-alert="${k}"`,state.prefs?.["alert_"+k]!==false))).join("")}</div>`)}${openSec("Sessões ativas","",`<div class="open-list">${(sess.sessions||[]).map(s=>rowItem(`${esc(s.label)}${s.id===sess.current_id?" (esta)":""}`,`${esc(s.origin)} · ${esc(relTime(s.last_seen))}`,s.id===sess.current_id?"":`<button class="btn btn-sm" data-rev-sess="${esc(s.id)}">Revogar</button>`)).join("")}</div>`,'<button class="btn btn-danger btn-sm" id="btn-rev-all-sess">Encerrar outras</button>')}${openSec("Gatehouse Premium", "Em breve",'<p class="open-sec-sub">O núcleo é gratuito e completo. O Premium virá depois, com suporte e conveniência, sem travar nada essencial.</p>')}`;
}
const lbl=tabs.find(x=>x[0]===settingsTab)?.[1]||"Configurações";
return sceneWrap(`${v11Head(settingsTab==="geral"?"CONFIGURAÇÕES":lbl.toUpperCase(),lbl,"","",subNav)}${body}`,"settings:"+settingsTab);
}
function formatError(e,next="Tente novamente.",code="GH-APP-01"){
const raw=String(typeof e==="string"?e:(e?.message||e?.error||"")).trim(),low=raw.toLowerCase();
if(!raw||/failed to fetch|networkerror|load failed/.test(low))return"Sem comunicação com o servidor local. Aguarde e tente novamente (GH-NET-02).";
if(low.includes("not allowed by acl"))return"Comando bloqueado pela casca. Reabra o Gatehouse (GH-ACL-01).";
const clean=raw.replace(/\.$/,""),suf=/\(GH-[A-Z]+-\d+\)/.test(clean)?"":` (${code})`;
return low.includes("tente novamente")?`${clean}${suf}.`:`${clean}. ${next}${suf}`;
}
async function openTailscaleLogin(url){
let tg=(url||"").trim();
if(!tg){
toast("Gerando endereço de login…");
const n=await api("/api/network/retry-login","POST",{}).catch(()=>null);
if(n)state.network=n;tg=(n?.auth_url||"").trim();
for(let i=0;i<6&&!tg;i++){await new Promise(r=>setTimeout(r,900));const s=await api("/api/network").catch(()=>null);if(s){state.network=s;tg=(s.auth_url||"").trim();if(s.running){toast("Rede conectada!");return refresh();}}}
if(!tg){toast("Ainda aguardando login. Tente novamente ou use só neste PC.");return(!$("#modal-backdrop").hidden&&obStep===2)?renderOnboardingStep():(route==="settings"&&settingsTab==="network")?renderStage():undefined;}
}
if(window.__TAURI__?.core?.invoke){try{await invoke("open_tailscale_login",{url:tg});}catch(e){toast(formatError(e,"Tente novamente ou copie o link."));}}
else window.open(tg,"_blank","noopener");
}
function openAddAIModal(){
const net=state.network||{},pub=(net.running&&net.public_url)?net.public_url:"";
const wb=pub?`<p class="card-sub">Cole este endereço no Claude, ChatGPT ou Gemini (MCP remoto).</p>${urlBox(pub)}`:`<div class="card"><div class="row-label">Rede não conectada</div><p class="card-sub">${esc(net.status_explanation||"Conecte sua rede para gerar o endereço HTTPS.")}</p><button class="btn btn-primary mt8" id="btn-goto-net">Conectar minha rede</button></div>`;
showModal(esc(t("add_ai")),`<div class="tabs"><button class="tab-btn is-active" data-mtab="web">IA web</button><button class="tab-btn" data-mtab="key">Programa com chave</button></div><div id="mtab-web">${wb}</div><div id="mtab-key" hidden><div class="col"><input class="input" id="new-ai-name" placeholder="Nome (ex.: script-backup)"><input type="hidden" id="new-ai-preset" value="web">${dd("dd-new-ai-preset","web",[["web","Web trabalhando","Ler + editar + memória"],["leitura","Só leitura","Visualizar arquivos"],["dev","Programador","Arquivos + terminal"],["memoria","Só memória","Somente OpenViking"]],"new_ai_preset")}<button class="btn btn-primary" id="btn-create-key-ai">Criar em 1 clique</button><div id="new-ai-out"></div></div></div>`);
}
async function renderOnboardingStep(){
clearTimeout(obTimer);
const sb=`<div class="card-sub">Passo ${obStep} de 3 · ${["Boas-vindas","Rede","Verificação"][obStep-1]}</div>`;
if(obStep===1){$("#modal-box").innerHTML=`${sb}<div class="tc mt14"><div style="display:flex;justify-content:center;margin-bottom:12px">${HERO_EYE}</div><h2 style="font:700 26px/1.15 var(--font-display);margin:0 0 6px">${esc(t("hero_title"))}</h2><p class="card-sub">Pasta pronta. Conecte sua rede e decida cada ação sensível.</p><button class="btn btn-primary mt14" id="ob-next-2" style="min-width:160px">Começar</button></div>`;}
else if(obStep===2){
const n=await api("/api/network").catch(()=>state.network||{});state.network=n;
if(!obNetWaitAt)obNetWaitAt=Date.now();if(n.running)obNetWaitAt=0;
const to=!n.running&&n.transport==="tsnet"&&obNetWaitAt&&((Date.now()-obNetWaitAt)/1000)>=18;
const lb=(!n.running&&n.transport==="tsnet")?`<div class="col mt8"><div class="btn-row"><button class="btn btn-primary" id="ob-ts-login" data-ts-login="${esc(n.auth_url||"")}">Entrar na minha rede</button>${to?'<button class="btn" id="ob-net-retry">Tentar novamente</button>':""}</div>${n.auth_url?urlBox(n.auth_url):""}${to?'<p class="row-desc" style="color:var(--or-2)">Login pendente. Tente novamente ou use só neste PC.</p>':""}</div>`:"";
$("#modal-box").innerHTML=`${sb}<h2 class="card-title mt8">1. Conecte sua rede</h2><p class="card-sub">${esc(n.status_explanation||"Conectando… aguardando login.")}</p>${lb}${(n.running&&n.public_url)?`<div class="mt8">${urlBox(n.public_url)}</div>`:""}${guidedHtml(n.guided_steps)}<div class="btn-row jsb mt14"><button class="btn btn-sm" id="ob-local">Usar só neste PC</button><button class="btn btn-primary" id="ob-next-3">Verificar instalação</button></div>`;
if(!n.running&&n.transport==="tsnet")obTimer=setTimeout(()=>{if(!$("#modal-backdrop").hidden&&obStep===2)renderOnboardingStep();},2000);
}else{
const r=await api("/api/selftest").catch(()=>({ok:false,checks:[]}));
$("#modal-box").innerHTML=`${sb}<h2 class="card-title mt8">2. Verificação final</h2><div>${selftestRows(r.checks)}</div><div class="btn-row jsb mt14"><button class="btn btn-sm" id="ob-back-2">Voltar</button><button class="btn btn-primary" id="ob-finish">Ir para o Início</button></div>`;
}
$("#modal-backdrop").hidden=false;
}
const openOnboarding=(s=1)=>{obStep=s;renderOnboardingStep();};
async function renderEconomyBody(){
const e=await api("/api/economy?hours=24&days=7").catch(()=>state?.economy)||{calls:0,bytes_in:0,bytes_out:0,bytes_saved:0,tokens_saved_est:0,savings_pct:0,recent_savings:[]};
const ids=state?.identities||[],ss=e.session_bytes_saved??e.bytes_saved??0,sr=Math.min(100,Math.round(((e.bytes_saved||0)/Math.max(1,(e.bytes_saved||0)+(e.bytes_out||0)))*100));
const tr=e.trends||{by_identity:[],basis_label:"bytes poupados medidos vs leitura integral a cada chamada"};
const trHtml=(tr.by_identity||[]).length?`<div class="open-list">${tr.by_identity.map(x=>{const dl=x.daily||[],mx=Math.max(1,...dl.map(d=>d.bytes_saved||0));return rowItem(esc(formatAuthor(x.identity)),`Hoje: ${esc(fmtBytes(x.day_bytes_saved))} · Semana: ${esc(fmtBytes(x.week_bytes_saved))} (${x.week_calls||0} chamadas)`,`<div class="tr-bars" title="7 dias">${dl.map(d=>`<span class="tr-bar" style="height:${Math.max(10,Math.round(((d.bytes_saved||0)/mx)*100))}%"></span>`).join("")}</div>`);}).join("")}</div>`:'<p class="open-sec-sub">Sem histórico medido nos últimos 7 dias.</p>';
const bm=e.benchmark,bmHtml=bm?`<p class="row-desc">Medido em ${esc(bm.measured_at)} · ${esc(bm.method)}</p><div class="open-list mt8">${(bm.flows||[]).map(f=>`<div class="act-row"><div class="act-main"><strong>${esc(f.label)}</strong> <span class="card-sub">sem compressão ${esc(fmtBytes(f.raw_bytes??(f.req_bytes+f.resp_bytes)))} vs ${esc(fmtBytes(f.baseline_raw_bytes??f.baseline_bytes))} (${esc(f.reduction_raw_pct??f.reduction_pct)}%) · req ${esc(fmtBytes(f.req_bytes))} · resp ${esc(fmtBytes(f.resp_bytes))} · fio ${esc(fmtBytes(f.wire_bytes))} vs ${esc(fmtBytes(f.baseline_bytes))} com gzip${f.cause?` · ${esc(f.cause)}`:""}</span></div><span class="act-tag ${f.gate_required&&f.passed?"ok":""}">${f.reduction_pct>=0?"-":"+"}${esc(Math.abs(f.reduction_pct))}%</span></div>`).join("")}</div>`:'<p class="open-sec-sub">Clique em Rodar benchmark para medir todos os fluxos no corpus congelado.</p>';
const wr=e.wire_recent||[],wrHtml=`<details class="drawer"><summary><span>Inspetor de fio local (${wr.length} chamadas)</span><span>latência · antes/depois · delta</span></summary>${wr.length?`<div class="open-list mt8">${wr.slice(0,15).map(w=>`<div class="act-row"><div class="act-main"><strong>${esc(w.tool)}</strong> <span class="card-sub">${esc(w.source)} · ${w.latency_ms} ms · ${esc(fmtBytes(w.req_bytes))}→${esc(fmtBytes(w.wire_bytes))} fio</span></div><span class="act-tag ${w.delta_hit?"ok":""}">${w.delta_hit?"delta":"novo"}</span></div>`).join("")}</div>`:'<p class="row-desc mt8">Sem chamadas registradas ainda.</p>'}</details>`;
return`<div class="scene-proof">${proofStat("Economia da sessão",esc(fmtBytes(ss)),`≈ ${esc(e.session_tokens_saved_est??e.tokens_saved_est)} tok (estimativa) · baseline único`,1)}${proofStat("Taxa média",`${esc(e.savings_pct)}%`,`${esc(e.calls)} chamadas · ≈ ${esc((e.tokens_in_est||0)+(e.tokens_out_est||0))} tok (estimativa)`,1)}${proofStat("Soma por chamada (24h)",esc(fmtBytes(e.bytes_saved)),`≈ ${esc(e.tokens_saved_est)} tok (estimativa) · ${esc(e.savings_basis_label||"vs leitura integral")}`)}<p class="row-desc">Tokens: ${esc(e.tokens_estimate_basis||"estimativa por bytes ÷ bytes por token")}. Fio real (24h): ${esc(fmtBytes(e.wire_bytes||0))} em ${esc(e.wire_calls_measured||0)} chamadas, requisição + resposta como passaram pelo socket.${e.truncated_calls?` Respostas cortadas: ${esc(e.truncated_calls)} (corte não conta como economia).`:""}</p></div><div class="eco-bars"><div class="btn-row jsb" style="font-size:13px"><span>Economizado vs trafegado (24h)</span><strong>${sr}%</strong></div><div class="eco-bar-track"><div class="eco-bar-fill" style="width:${sr}%"></div></div><div class="btn-row jsb" style="font-size:12px;color:var(--tx-2)"><span>${esc(fmtBytes(e.bytes_saved))} poupados</span><span>${esc(fmtBytes(e.bytes_out))} enviados</span></div></div>${openSec("Tendências por IA (dia e semana)",esc(tr.basis_label),trHtml)}${openSec("Tabela por fluxo (medido)","Gatehouse vs servidor MCP direto · requisição + resposta · sem compressão e com gzip",bmHtml,'<button class="btn btn-sm" id="btn-bench-run">Rodar benchmark</button>')}${wrHtml}${openSec("Orçamento horário por IA","0 = sem teto",ids.length?`<div class="open-list">${ids.map(i=>rowItem(esc(i.label||i.name),i.budget_tokens_per_hour?`~${esc(i.budget_tokens_per_hour)} tok/h (${i.budget_mode==="soft_block"?"bloqueio":"aviso"})`:"sem limite",budgetCtrl(i))).join("")}</div>`:'<p class="open-sec-sub">Nenhuma IA conectada.</p>')}${openSec("Economias recentes","",(e.recent_savings||[]).length?`<div class="open-list">${e.recent_savings.map(r=>`<div class="act-row"><div class="act-main"><strong>${esc(r.identity)}</strong> · ${esc(r.tool)} <span class="card-sub">(${esc(r.economy_basis)})</span></div><span class="act-tag ok">-${esc(fmtBytes(r.bytes_saved))} (~${esc(r.tokens_saved_est)} tok)</span></div>`).join("")}</div>`:'<p class="open-sec-sub">Sem registros nas últimas 24h.</p>')}`;
}

async function renderStage(){
closeAllDropdowns();const stg=$("#stage"),rd={};stg.querySelectorAll("[data-apr-args]").forEach(e=>{rd[e.dataset.aprArgs+"#"+e.dataset.at]=e.scrollTop;});

if(route==="home")stg.innerHTML=renderHome();else if(route==="ais")stg.innerHTML=renderAIs();else if(route==="ai")stg.innerHTML=renderAISettings();

else stg.innerHTML=await renderSettings();
stg.querySelectorAll("[data-apr-args]").forEach(e=>{e.scrollTop=rd[e.dataset.aprArgs+"#"+e.dataset.at]||0;});
updateNavAndStatus();
$(".top-chrome-blur")?.classList.toggle("is-scrolled",(stg?.scrollTop||0)>8);

}
async function refresh(rr=true){const d=await api("/api/state");if(!d)return;state=d;lang=state.prefs?.lang||window.GH_I18N?.sys()||"pt";invoke("set_close_to_tray",{enabled:!!state.prefs?.close_to_tray})?.catch(()=>{});applyLang();syncLang();updateNavAndStatus();if(rr)await renderStage();if(state.onboarding_needed&&$("#modal-backdrop").hidden)openOnboarding(obStep);}
async function pickFolderNative(title="Escolha a pasta aprovada"){
if(window.__TAURI__?.core?.invoke){try{return await invoke("pick_folder",{title});}catch(e){throw new Error(`Falha ao abrir seletor (${typeof e==="string"?e:(e?.message||"erro")}). Tente novamente.`);}}
return prompt(title,state.root||"");
}
function positionDropdownMenu(btn,menu){
const dd=btn.closest(".gh-dd");const portal = $("#dd-portal");
if(portal&&menu.parentElement!==portal){menu._ownerDd=dd;if(dd)dd._menu=menu;portal.appendChild(menu);}
const r=btn.getBoundingClientRect(),pad=12,vw=innerWidth,vh=innerHeight;
const cmdRect = $(".cmd-wrap")?.getBoundingClientRect();const navR=$(".topnav")?.getBoundingClientRect();
const safeBottom=cmdRect&&cmdRect.top>80?Math.min(vh-pad,cmdRect.top-8):vh-pad;
const safeT=navR&&navR.bottom<vh-120?Math.max(pad,navR.bottom+4):pad;
menu.style.maxHeight="";menu.style.visibility="hidden";menu.hidden=false;
const mw=Math.max(220,Math.min(320,Math.max(r.width,menu.offsetWidth)));menu.style.width=mw+"px";
const natH=Math.min(320,menu.scrollHeight||menu.offsetHeight||160),spaceBelow=safeBottom-(r.bottom+6),spaceAbove=(r.top-6)-safeT;
let top,useH=natH;
if(natH<=spaceBelow)top=r.bottom+6;
else if(spaceAbove >= spaceBelow||natH<=spaceAbove){useH=Math.min(natH,Math.max(100,spaceAbove));top=Math.max(safeT,r.top-6-useH);}
else{useH=Math.min(natH,Math.max(100,spaceBelow));top=Math.max(safeT,Math.min(r.bottom+6,safeBottom-useH));}
menu.style.maxHeight=Math.round(useH)+"px";
menu.style.top=Math.round(top)+"px";
menu.style.left=Math.round(Math.max(pad,Math.min(r.left<vw/2&&(r.left+mw<=vw-pad)?r.left:(r.right-mw),vw-mw-pad)))+"px";
menu.style.visibility="";
}
function closeAllDropdowns(ex=null){
const p=$("#dd-portal");
if(p)[...p.querySelectorAll(".gh-dd-menu")].forEach(m=>{const o=m._ownerDd;if(ex&&o?.dataset?.dd===ex)return;m.hidden=true;m.style.maxHeight="";o&&o.isConnected?o.appendChild(m):m.remove();});
document.querySelectorAll(".gh-dd").forEach(d=>{if(ex&&d.dataset.dd===ex)return;d.classList.remove("is-open");const m=d._menu||d.querySelector(".gh-dd-menu");if(m){m.hidden=true;m.style.maxHeight="";}d.querySelector("[data-dd-toggle]")?.setAttribute("aria-expanded","false");});
}
const SIMPLE_DS={
aprYes:e=>postAct("/api/approvals/decide",{id:e.dataset.aprYes,approved:true,args_hash:e.dataset.aprHash||""},r=>r?.decision?.client_gone?"A IA já tinha desistido deste pedido. Nada foi executado. Peça a ela de novo.":"Aprovado"),
aprPg:async e=>{const k=e.dataset.aprPg,[id,s]=k.split("/"),r=aprPg[k]=await api(`/api/approvals/args?id=${encodeURIComponent(id)}&part=${s||0}&page=${e.dataset.pg}`);if(r.page+1>=r.pages)aprEnd[k]=1;await renderStage();},
aprNo:e=>postAct("/api/approvals/decide",{id:e.dataset.aprNo,approved:false},"Negado"),
oaYes:e=>postAct("/api/oauth/decide",{id:e.dataset.oaYes,approved:true,choice:e.dataset.choice||""},"IA web aprovada"),
oaNo:e=>postAct("/api/oauth/decide",{id:e.dataset.oaNo,approved:false},"Pedido negado"),
oaRevoke:e=>postAct("/api/oauth/revoke",{client_id:e.dataset.oaRevoke},"Revogado"),
aiPause:e=>postAct("/api/identities/pause",{name:e.dataset.aiPause,paused:e.dataset.val==="1"}),
setProfile:e=>postAct("/api/session-profile",{profile:e.dataset.setProfile},"Perfil aplicado"),
restoreSnap:e=>postAct("/api/snapshots/restore",{id:e.dataset.restoreSnap},r=>r?.action_done==="removed"?"Criação desfeita em disco":r?.verified?"Arquivo restaurado e confirmado em disco":"Restauração concluída"),
netMode:e=>postAct("/api/network/transport",{transport:e.dataset.netMode}),
setLang:e=>postAct("/api/prefs",{lang:e.dataset.setLang}),
revSess:e=>postAct("/api/sessions/revoke",{id:e.dataset.revSess}),
ctl:async e=>{const act=e.dataset.ctl;await postAct("/api/control/"+act,{},act==="stop"?"Encerrando…":"Reiniciando…",0);if(act==="stop")setTimeout(()=>invoke("win_quit")?.catch(()=>{}),250);},
ghOpen:e=>postAct("/api/github/open",{target:e.dataset.ghOpen},"Abrindo no navegador…",0),
catOpen:e=>postAct("/api/catalog/open",{client:e.dataset.catOpen},"Abrindo no navegador…",0),
catOk:e=>postAct("/api/catalog/dismiss",{name:e.dataset.catOk},"Pronto"),
closeTray:async e=>{const on=e.dataset.closeTray==="1";await postAct("/api/prefs",{close_to_tray:on},on?"Ao fechar: minimizar para a bandeja":"Ao fechar: encerrar o Gatehouse");invoke("set_close_to_tray",{enabled:on})?.catch(()=>{});},
cmdExec:e=>executeCommandItem(e.dataset.cmdExec),
bkpInspect:e=>openBkpInspect(e.dataset.bkpInspect),
aggTest:e=>postAct("/api/aggregates/test",{prefix:e.dataset.aggTest},r=>r?.test?.online?`MCP online (${r.test.tools_count} ferramentas · ${r.test.latency_ms} ms)`:`${r?.test?.error||"MCP indisponível"} ${r?.test?.next_step||""}`.trim(),2),
aggReapprove:e=>postAct("/api/aggregates/reapprove",{prefix:e.dataset.aggReapprove},"MCP reaprovado",2),
aggRm:e=>postAct("/api/aggregates/remove",{prefix:e.dataset.aggRm},"MCP removido",2),
aggTsc:e=>postAct("/api/aggregates/tool-config",{prefix:e.dataset.aggTsc,tool:e.dataset.tname,scope:e.dataset.val},`Escopo: ${e.dataset.val}`,2),
aggTsn:e=>postAct("/api/aggregates/tool-config",{prefix:e.dataset.aggTsn,tool:e.dataset.tname,sensitive:e.dataset.val==="1"},"Marca atualizada",2),
skReapprove:e=>postAct("/api/skills/reapprove",{name:e.dataset.skReapprove},"Skill reaprovada",2),
budgetToggle:e=>{const m=e.dataset.budgetMode||"warn";return postAct("/api/identities/update",{name:e.dataset.budgetToggle,budget_mode:m},m==="soft_block"?"Modo: bloqueio":"Modo: aviso");},

};
document.addEventListener("click",async ev=>{
const el=ev.target.closest("button,a");
if(!el||(!el.dataset.ddToggle&&!el.dataset.ddPick))closeAllDropdowns();
if(!ev.target.closest(".cmd-wrap")){const p=$("#cmd-palette");if(p)p.hidden=true;}

if(!el)return;
try{
if(el.dataset.ddToggle){const id=el.dataset.ddToggle,d=el.closest(".gh-dd"),m=d?._menu||d?.querySelector(".gh-dd-menu"),op=m?.hidden;closeAllDropdowns(op?id:null);if(m){if(op){positionDropdownMenu(el,m);d.classList.add("is-open");el.setAttribute("aria-expanded","true");}else closeAllDropdowns();}return;}
if(el.dataset.ddPick){
const d=el.closest(".gh-dd")||el.closest(".gh-dd-menu")?._ownerDd,act=d?.dataset.ddAction,val=el.dataset.val;closeAllDropdowns();
if(act==="ai_mem"&&selectedAI)return postAct("/api/identities/update",{name:selectedAI,memory:{mode:val,namespaces:[]}},"Memória atualizada");
if(act==="ai_apr"&&selectedAI){if(val==="none")return showModal('Ativar aprovação "Nenhuma"?',`<p class="card-sub">${keepsUndo((state.identities||[]).find(x=>x.name===selectedAI)||{})?"Ações destrutivas serão executadas sem pedir sua aprovação. Alterações de arquivos feitas pelas ferramentas do Gatehouse continuam com desfazer; comandos do terminal, MCPs agregados e ações fora do PC não têm desfazer.":"Ações destrutivas serão executadas sem pedir sua aprovação e sem cópia para desfazer: o que esta IA apagar ou sobrescrever não volta."}</p>${modalFoot('<button class="btn btn-danger" id="btn-apr-none-ok">Confirmar "Nenhuma"</button>')}`);return postAct("/api/identities/update",{name:selectedAI,approval:val},"Aprovação atualizada");}
if(act==="ai_lim"&&selectedAI&&RATE_TIERS[val]){const r=RATE_TIERS[val];return postAct("/api/identities/update",{name:selectedAI,limits:{per_minute:r[0],per_hour:r[1]}},`Limite: ${r[2]}`);}
if(act==="session_profile")return postAct("/api/session-profile",{profile:val},"Perfil aplicado");

if(act==="new_ai_preset"){const i=$("#new-ai-preset"),s=d?.querySelector(".gh-dd-btn>span");if(i)i.value=val;if(s)s.textContent=el.querySelector("span")?.childNodes[0]?.textContent||val;d?.querySelectorAll(".gh-dd-item").forEach(b=>b.classList.toggle("is-selected",b.dataset.val===val));}
return;
}
for(const k of Object.keys(SIMPLE_DS))if(el.dataset[k]!==undefined)return await SIMPLE_DS[k](el);
if(el.dataset.nav){navigateTo(el.dataset.nav);return renderStage();}
if(el.dataset.panelAct){const pa=el.dataset.panelAct;if(pa==="add")return openAddAIModal();if(pa==="pending"){route="ais";sbFilter="pending";return renderStage();}if(pa.startsWith("ai:")){selectedAI=pa.slice(3);route="ai";return renderStage();}if(pa.startsWith("nav:")){navigateTo(pa.slice(4));return renderStage();}}
if(el.dataset.settingsTab){route="settings";settingsTab=el.dataset.settingsTab;return renderStage();}
if(el.dataset.openAi){selectedAI=el.dataset.openAi;route="ai";return renderStage();}
if(el.dataset.aiTab){sbFilter=el.dataset.aiTab;return renderStage();}
if(el.id==="cmd-wait-chip"){navigateTo((state.pending_oauth?.length&&!state.pending_approvals?.length)?"clients":"home");return renderStage();}
if(el.id==="btn-add-ai"||el.dataset.openAdd)return openAddAIModal();
if(el.id==="m-close"){$("#modal-backdrop").hidden=true;$("#modal-box").className="modal";return;}
if(el.dataset.mtab){document.querySelectorAll(".tab-btn").forEach(b=>b.classList.toggle("is-active",b.dataset.mtab===el.dataset.mtab));$("#mtab-web").hidden=el.dataset.mtab!=="web";$("#mtab-key").hidden=el.dataset.mtab!=="key";return;}
if(el.dataset.copy){await navigator.clipboard?.writeText(el.dataset.copy);return toast(t("copied"));}
if(el.id==="btn-selftest"){$("#selftest-out").innerHTML='<p class="card-sub">Verificando…</p>';const r=await api("/api/selftest");$("#selftest-out").innerHTML=selftestRows(r.checks);return;}
if(el.dataset.fix){const fx=el.dataset.fix;if(fx==="set_root"){const p=await pickFolderNative();if(p){await postAct("/api/root",{root:p},"Pasta atualizada");if(!$("#modal-backdrop").hidden)renderOnboardingStep();}return;}if(fx==="open_network"){if(!$("#modal-backdrop").hidden){obStep=2;return renderOnboardingStep();}navigateTo("network");return renderStage();}await postAct("/api/selftest/fix",{fix:fx},"Correção aplicada",0);if(!$("#modal-backdrop").hidden)renderOnboardingStep();return;}
if(el.id==="btn-goto-net"){$("#modal-backdrop").hidden=true;navigateTo("network");return renderStage();}
if(el.id==="ob-next-2"){obStep=2;obNetWaitAt=Date.now();return renderOnboardingStep();}
if(el.id==="ob-back-2"){obStep=2;return renderOnboardingStep();}
if(el.dataset.tsLogin!==undefined||el.id==="ob-ts-login")return openTailscaleLogin(el.dataset.tsLogin||el.dataset.authUrl||state.network?.auth_url||"");
if(el.id==="ob-net-retry"||el.id==="btn-net-retry"){obNetWaitAt=Date.now();toast("Solicitando login…");const r=await api("/api/network/retry-login","POST",{});if(r)state.network=r;return(!$("#modal-backdrop").hidden&&obStep===2)?renderOnboardingStep():renderStage();}
if(el.id==="ob-local"){await api("/api/network/transport","POST",{transport:"local"});obStep=3;return renderOnboardingStep();}
if(el.id==="ob-next-3"){obStep=3;return renderOnboardingStep();}
if(el.id==="ob-finish"){await api("/api/onboarding/complete","POST",{});clearTimeout(obTimer);$("#modal-backdrop").hidden=true;return refresh();}
if(el.id==="btn-undo-clean"){const u=state.undo_usage||{};return showModal("Limpar cópias antigas?",`<p class="card-sub">Remove ${u.old} cópia(s) e libera ${fmtBytes(u.old_bytes)}.</p><p class="row-desc mt8">Seus arquivos atuais não mudam. A cópia mais recente de cada arquivo fica; as anteriores não voltam.</p>${modalFoot('<button class="btn btn-danger" id="btn-undo-clean-ok">Limpar antigas</button>')}`);}
if(el.id==="btn-undo-clean-ok"){$("#modal-backdrop").hidden=true;return postAct("/api/snapshots/clean",{},r=>`${r?.removed||0} cópia(s) removida(s)`);}
if(el.id==="btn-oa-purge")return postAct("/api/oauth/purge-revoked",{},r=>`${r?.purged||0} revogado(s) removido(s)`,2);

if(el.dataset.budgetSave){const n=el.dataset.budgetSave,val=Math.max(0,parseInt(document.querySelector(`[data-budget-val="${CSS.escape(n)}"]`)?.value||"0",10)||0);return postAct("/api/identities/update",{name:n,budget_tokens_per_hour:val},val?`Orçamento ~${val} tok/h`:"Orçamento removido");}
if(el.id==="btn-migrate-yes")return postAct("/api/migration/apply",{},"Backup criado e dados migrados");
if(el.id==="btn-migrate-no")return postAct("/api/migration/dismiss",{},"Aviso dispensado");
if(el.id==="btn-repair-routes")return postAct("/api/network/repair",{},"Rotas verificadas");
if(el.id==="btn-rev-all-sess")return postAct("/api/sessions/revoke",{all:true});
if(el.id==="btn-sim"){const s=await api(`/api/identities/simulate?name=${encodeURIComponent(selectedAI)}&lang=${lang}`);$("#sim-out").innerHTML=`<div class="code-box">${(s.lines||[]).map(esc).join("\n")}</div>`;return;}
if(el.id==="btn-apr-none-ok"&&selectedAI){$("#modal-backdrop").hidden=true;return postAct("/api/identities/update",{name:selectedAI,approval:"none"},"Aprovação: Nenhuma");}
if(el.id==="btn-revoke-ai")return postAct("/api/identities/revoke",{name:selectedAI},"Acesso revogado");
if(el.id==="btn-rename-ai"&&selectedAI){const cur=(state.identities||[]).find(x=>x.name===selectedAI);showModal("Renomear IA",`<p class="card-sub">Muda apenas o nome exibido (${esc(selectedAI)}).</p><input class="input w100 mt8" id="rename-ai-input" value="${esc(cur?.label||selectedAI)}" placeholder="Novo nome">${modalFoot('<button class="btn btn-primary" id="btn-rename-ai-confirm">Salvar</button>')}`);$("#rename-ai-input")?.focus();return;}
if(el.id==="btn-rename-ai-confirm"&&selectedAI){const nl=($("#rename-ai-input")?.value||"").trim();if(!nl)return toast("Informe um nome válido (GH-ID-01).");$("#modal-backdrop").hidden=true;return postAct("/api/identities/rename",{name:selectedAI,label:nl},`Renomeada para ${nl}`);}
if(el.id==="btn-remove-ai"&&selectedAI){const cur=(state.identities||[]).find(x=>x.name===selectedAI);showModal(`Remover ${esc(cur?.label||selectedAI)}?`,`<p class="card-sub"><strong>Some:</strong> acesso e conexão. <strong>Fica:</strong> cópias de desfazer e histórico.</p>${modalFoot('<button class="btn btn-danger" id="btn-remove-ai-confirm">Remover de vez</button>')}`);return;}
if(el.id==="btn-remove-ai-confirm"&&selectedAI){const d=selectedAI;$("#modal-backdrop").hidden=true;selectedAI=null;route="home";return postAct("/api/identities/remove",{name:d},"IA removida");}
if(el.id==="btn-open-root")return postAct("/api/root/open",{},r=>r?.opened?`Pasta aberta: ${r.path}`:"Não foi possível abrir a pasta (GH-SYS-01).",0);
if(el.id==="btn-change-root"){const p=await pickFolderNative();if(p)await postAct("/api/root",{root:p},"Pasta atualizada");return;}
if(el.id==="btn-ai-sub"){const s=prompt("Subpasta (vazio = raiz):","");if(s!==null)await postAct("/api/identities/update",{name:selectedAI,subfolder:s});return;}
if(el.id==="btn-create-key-ai"){const r=await api("/api/identities/create","POST",{name:$("#new-ai-name").value.trim().toLowerCase(),preset:$("#new-ai-preset").value});$("#new-ai-out").innerHTML=`<p class="card-sub">Chave única:</p>${urlBox(r.key)}`;return refresh(false);}
if(el.id==="btn-mc-create"){const r=await api("/api/oauth/manual","POST",{client_name:$("#mc-name").value.trim(),redirect_uris:$("#mc-uris").value,confidential:$("#mc-conf").checked});$("#mc-out").innerHTML=`<pre class="code-box">client_id: ${esc(r.client_id)}${r.client_secret?"\nclient_secret: "+esc(r.client_secret):""}</pre>`;return refresh(false);}
if(el.id==="btn-home-upd"){route="settings";settingsTab="geral";await renderStage();if(state.updates?.update_available)openUpdModal();return;}
if(el.id==="btn-upd-check"){if(updChecking)return;updChecking=true;await renderStage();toast("Verificando atualizações…");try{const r=await api("/api/updates/check","POST",{});toast(r?.update_available?`Nova versão ${r.latest_version} disponível!`:r?.message||"Você já está na versão mais recente.");}catch(er){toast(formatError(er,"Tente novamente mais tarde."));}finally{updChecking=false;await refresh();}return;}
if(el.id==="btn-upd-apply")return openUpdModal();
if(el.id==="btn-upd-confirm"){$("#modal-backdrop").hidden=true;return postAct("/api/updates/apply",{confirmed:true},r=>r?.message||"Atualização pronta. Reinicie o Gatehouse.");}
if(el.id==="btn-bkp-create"){const desc="Configuração, IAs, políticas"+" e auditoria.";showModal("Criar backup",`<p class="card-sub">${desc}</p><div class="form-row"><label>Senha opcional (inclui chaves)</label><input class="input w100" id="bkp-pw" type="password" placeholder="Vazio = sem chaves"></div><p class="row-desc">Sem senha, chaves ficam de fora — reconecte as IAs ao restaurar.</p>${modalFoot('<button class="btn" id="btn-bkp-save-pick">Escolher destino…</button><button class="btn btn-primary" id="btn-bkp-save-default">Salvar agora</button>')}`);return;}
if(el.id==="btn-bkp-save-default"||el.id==="btn-bkp-save-pick"){const pw=$("#bkp-pw")?.value||"";let dest="";if(el.id==="btn-bkp-save-pick"){if(!window.__TAURI__?.core?.invoke)return toast("Seletor disponível na janela do app (GH-BKP-01).");dest=await invoke("pick_backup_save_path",{defaultDir:state.backups_dir||"",defaultName:"gatehouse-backup.ghbackup"})||"";if(!dest)return;}$("#modal-backdrop").hidden=true;return postAct("/api/backups/create",{dest_path:dest,password:pw},r=>r?.notice||"Backup criado.");}
if(el.id==="btn-bkp-restore"){const res=await api("/api/backups")||{backups:[]},list=(res.backups||[]).map(b=>rowItem(esc(b.name),`${esc(b.created_at)} · ${b.summary?.identities_count||0} IA(s)`+` · ${b.includes_secrets?"com chaves":"sem chaves"}`,`<button class="btn btn-sm" data-bkp-inspect="${esc(b.path)}">Selecionar</button>`)).join("")||'<p class="row-desc">Nenhum backup na pasta padrão.</p>';showModal("Restaurar backup",`<p class="card-sub">Confira antes de restaurar.</p><div class="open-list mt8">${list}</div>${modalFoot('<button class="btn btn-primary" id="btn-bkp-pick-file">Escolher arquivo…</button>')}`);return;}
if(el.id==="btn-bkp-pick-file"){if(!window.__TAURI__?.core?.invoke)return toast("Seletor disponível na janela do app (GH-BKP-01).");const p=await invoke("pick_backup_open_file",{defaultDir:state.backups_dir||""});if(p)await openBkpInspect(p);return;}
if(el.id==="btn-bkp-confirm-restore"){const r=await api("/api/backups/restore","POST",{path:el.dataset.bkpPath||"",confirmed:true,password:$("#bkp-rest-pw")?.value||""});$("#modal-backdrop").hidden=true;toast(r.message||"Backup restaurado.");return refresh();}
if(el.id==="btn-agg-add"){showModal("Registrar MCP",`<div class="col"><input class="input" id="agg-pfx" placeholder="Prefixo (ex.: docs)"><input class="input" id="agg-name" placeholder="Nome"><div class="btn-row"><button class="btn btn-sm btn-primary" data-agg-tr="http">HTTP / Tailnet</button><button class="btn btn-sm" data-agg-tr="stdio">Stdio local</button></div><input type="hidden" id="agg-tr" value="http"><input class="input" id="agg-url" placeholder="http://127.0.0.1:8080/mcp"><input class="input" id="agg-cmd" placeholder="python meu_mcp.py" hidden><div id="agg-tn-row">${rowItem("Faixa Tailscale (100.64.0.0/10)","",sw('id="agg-tn"',false))}</div><p class="row-desc" id="agg-stdio-warn" hidden>Stdio roda com permissões do usuário; Gatehouse filtra a ponte, não faz sandbox.</p></div>${modalFoot('<button class="btn btn-primary" id="btn-agg-save">Salvar e testar</button>')}`);return;}
if(el.dataset.aggTr){const tr=el.dataset.aggTr;$("#agg-tr").value=tr;document.querySelectorAll("[data-agg-tr]").forEach(b=>b.classList.toggle("btn-primary",b.dataset.aggTr===tr));$("#agg-url").hidden=tr!=="http";$("#agg-tn-row").hidden=tr!=="http";$("#agg-cmd").hidden=tr!=="stdio";$("#agg-stdio-warn").hidden=tr!=="stdio";return;}
if(el.id==="btn-agg-save"){const tr=$("#agg-tr").value,r=await api("/api/aggregates/register","POST",{prefix:$("#agg-pfx").value.trim().toLowerCase(),name:$("#agg-name").value.trim(),transport:tr,url:$("#agg-url").value.trim(),command:$("#agg-cmd").value.trim(),allow_tailnet:!!$("#agg-tn")?.checked,test_now:true});$("#modal-backdrop").hidden=true;toast(r?.test?.online?`MCP online (${r.test.tools_count})`:`MCP salvo: ${r?.test?.error||"offline"}`);return renderStage();}
if(el.id==="btn-sk-open")return postAct("/api/skills/open-folder",{},r=>r?.opened?`Pasta aberta: ${r.path}`:"Falha ao abrir pasta (GH-SYS-01).",0);
if(el.id==="btn-sk-add"){showModal("Nova skill",`<div class="col"><input class="input" id="sk-name" placeholder="Nome (ex.: revisao-api)"><input class="input" id="sk-desc" placeholder="Descrição curta"><textarea id="sk-body" rows="5" placeholder="# Playbook"></textarea></div>${modalFoot('<button class="btn btn-primary" id="btn-sk-save">Criar</button>')}`);return;}
if(el.id==="btn-sk-save"){await api("/api/skills/create","POST",{name:$("#sk-name").value.trim().toLowerCase(),description:$("#sk-desc").value.trim(),body:$("#sk-body").value});$("#modal-backdrop").hidden=true;toast("Skill criada");return refresh();}
if(el.id==="btn-bench-run"){toast("Medindo fluxos…");const r=await api("/api/benchmark/run","POST",{});toast(r?.report?.gate_passed?"Benchmark concluído: todos os pisos atingidos":"Benchmark concluído: algum fluxo ficou abaixo do piso — veja a tabela");return renderStage();}
}catch(e){const m=formatError(e,"Verifique os dados e tente novamente.");toast(m);}
});
document.addEventListener("change",async ev=>{
const el=ev.target;
try{
if(el.dataset.aiScope&&selectedAI){const s=[...document.querySelectorAll("[data-ai-scope]:checked")].map(x=>x.dataset.aiScope);if(s.includes("control")&&!s.includes("screen"))s.push("screen");await api("/api/identities/update","POST",{name:selectedAI,scopes:s});await refresh(false);}
else if(el.dataset.aiOutside&&selectedAI){await api("/api/identities/update","POST",{name:selectedAI,allow_outside_root:el.checked});toast(el.checked?"Fora da pasta ligado (.gatehouse protegida)":"Restrita à pasta aprovada");await refresh(false);}
else if(el.dataset.aggToggle)await api("/api/aggregates/toggle","POST",{prefix:el.dataset.aggToggle,enabled:el.checked});
else if(el.dataset.aggTen)await api("/api/aggregates/tool-config","POST",{prefix:el.dataset.aggTen,tool:el.dataset.tname,enabled:el.checked});
else if(el.dataset.skToggle){await api("/api/skills/toggle","POST",{name:el.dataset.skToggle,enabled:el.checked});await refresh();}
else if(el.dataset.aiUndo&&selectedAI){await api("/api/identities/update","POST",{name:selectedAI,undo_copies:el.checked});toast(el.checked?"Cópia para desfazer ligada":"Sem desfazer a partir da próxima alteração");await refresh(false);}
else if(el.dataset.aiSkill&&selectedAI){const dis=[...document.querySelectorAll("[data-ai-skill]")].filter(x=>!x.checked).map(x=>x.dataset.aiSkill);await api("/api/identities/update","POST",{name:selectedAI,disabled_skills:dis});await refresh(false);}

else if(el.dataset.alert){await api("/api/prefs","POST",{["alert_"+el.dataset.alert]:el.checked});await refresh(false);}
else if(el.id==="chk-browser")await api("/api/prefs","POST",{open_in_browser:el.checked});
}catch(e){toast(formatError(e,"Alteração não salva; tente novamente."));}
});
let cmdResults=[],cmdIdx=0;
function buildCommandResults(raw){
const q=(raw||"").trim().toLowerCase(),out=[];
const acts=[["act:add","Adicionar IA","Web ou chave"],["act:nav:home","Abrir Início","Painel"],["act:nav:ais","Abrir IAs","Permissões"],["act:nav:economy","Abrir Economia","Bytes poupados"],["act:nav:settings","Abrir Configurações","Atualização e backup"],["act:nav:control","Abrir Controle","Métricas e desfazer"],["act:nav:network","Abrir Rede","Endereço e login"],["act:nav:clients","Abrir Clientes OAuth","IAs web"],["act:nav:memory","Abrir Memória & MCPs","OpenViking e agregados"],["act:nav:skills","Abrir Skills","Playbooks sob demanda"],["act:nav:guide","Abrir Guia","Autoteste"],["act:restart","Reiniciar","Recicla servidor"],["act:stop","Desligar","Encerra com 0 processos"]];
for(const[id,ti,su]of acts)if(!q||(ti+" "+su).toLowerCase().includes(q))out.push({id,g:"Ações",ti,su});
for(const i of(state?.identities||[])){const l=i.label||i.name;if(!q||(l+" "+i.name).toLowerCase().includes(q))out.push({id:"ai:"+i.name,g:"IAs",ti:l,su:i.name});}
for(const r of(state?.recent_activity||[]).slice(0,8)){const tx=`${r.who_label||r.who} · ${humanizeActivity(r)}`;if(!q||tx.toLowerCase().includes(q))out.push({id:"rec:"+(r.who||""),g:"Registros",ti:tx,su:relTime(r.ts)||"recente"});}
return out.slice(0,10);
}
function renderCommandPalette(){
const pal=$("#cmd-palette");if(!pal)return;const raw=$("#cmd-input")?.value||"";
if(!raw.trim()){pal.hidden=true;cmdResults=[];return;}
cmdResults=buildCommandResults(raw);if(cmdIdx>=cmdResults.length)cmdIdx=0;
if(!cmdResults.length){pal.innerHTML='<div class="sb-empty">Nada encontrado.</div>';pal.hidden=false;return;}
let lg="";pal.innerHTML=cmdResults.map((it,i)=>{const h=it.g!==lg?`<div class="cmd-grp">${esc(it.g)}</div>`:"";lg=it.g;return`${h}<button class="cmd-item ${i===cmdIdx?"is-active":""}" role="option" aria-selected="${i===cmdIdx}" data-cmd-exec="${esc(it.id)}"><span>${esc(it.ti)}</span><span class="cmd-item-sub">${esc(it.su)}</span></button>`;}).join("");
pal.hidden=false;
}
async function executeCommandItem(id){
const p=$("#cmd-palette"),i=$("#cmd-input");if(p)p.hidden=true;if(i)i.value="";cmdResults=[];
if(id==="act:add")return openAddAIModal();
if(id==="act:restart")return postAct("/api/control/restart",{},"Reiniciando…",0);
if(id==="act:stop")return postAct("/api/control/stop",{},"Encerrando…",0);
if(id.startsWith("act:nav:")){navigateTo(id.slice(8));return renderStage();}
if(id.startsWith("ai:")){selectedAI=id.slice(3);route="ai";return renderStage();}
if(id.startsWith("rec:")){const w=id.slice(4);if(w&&(state?.identities||[]).some(x=>x.name===w)){selectedAI=w;route="ai";}else navigateTo("control");return renderStage();}
}
on($("#cmd-input"),"input",()=>{cmdIdx=0;renderCommandPalette();});
on($("#cmd-input"),"keydown",async ev=>{
const p=$("#cmd-palette");
if(ev.key==="Escape"){$("#cmd-input").value="";if(p)p.hidden=true;cmdResults=[];return;}
if(!cmdResults.length)return;
if(ev.key==="ArrowDown"||ev.key==="ArrowUp"){ev.preventDefault();cmdIdx=(cmdIdx+(ev.key==="ArrowDown"?1:cmdResults.length-1))%cmdResults.length;renderCommandPalette();}
else if(ev.key==="Enter"){ev.preventDefault();if(cmdResults[cmdIdx])await executeCommandItem(cmdResults[cmdIdx].id);}
});
// A roda que está movendo a página não passa para a caixa de um pedido que chega sob o ponteiro.
let rolled=0,wheeled=0,held=false;
on($("#stage"),"wheel",e=>{const n=Date.now();held=!!e.target.closest("[data-apr-args]")&&(n-rolled<500||held&&n-wheeled<200);wheeled=n;if(held){e.preventDefault();$("#stage").scrollTop+=e.deltaY;}},{passive:false});
on($("#stage"),"scroll",()=>{rolled=Date.now();closeAllDropdowns();$(".top-chrome-blur")?.classList.toggle("is-scrolled",($("#stage")?.scrollTop||0)>8);},{passive:true});
on(window,"resize",()=>closeAllDropdowns());
const h0=(location.hash||"").replace(/^#/,"");
if(h0.startsWith("ai/")){route="ai";selectedAI=decodeURIComponent(h0.slice(3));}
else if(h0.startsWith("onboarding/"))obStep=Math.max(1,Math.min(3,parseInt(h0.slice(11),10)||1));
else if(["home","ais","more","control","clients","memory","skills","network","economy","guide","settings"].includes(h0))navigateTo(h0);
on($("#win-min"),"click",()=>invoke("win_minimize")?.catch(()=>{}));
on($("#win-max"),"click",()=>invoke("win_toggle_maximize")?.catch(()=>{}));
on($("#win-close"),"click",()=>invoke("win_close")?.catch(()=>window.close())||window.close());
on($("#win-titlebar"),"dblclick",ev=>{if(!ev.target.closest(".win-tb-controls"))invoke("win_toggle_maximize")?.catch(()=>{});});
on($("#win-titlebar"),"mousedown",ev=>{if(ev.button===0&&ev.detail===1&&!ev.target.closest(".win-tb-controls"))invoke("win_start_drag")?.catch(()=>{});});
invoke("win_is_maximized")?.then(m=>document.body.classList.toggle("is-maximized",!!m)).catch(()=>{});
refresh().then(()=>{
if(h0==="add-ai")openAddAIModal();else if(h0.startsWith("onboarding/"))openOnboarding(obStep);
setTimeout(()=>api("/api/updates/check","POST",{}).then(r=>{if(r?.update_available)refresh(route==="home");}).catch(()=>{}),1500);
});
on(window,"gatehouse:net-ready",()=>{if(!$("#modal-backdrop").hidden&&obStep===2){obStep=3;renderOnboardingStep();}else refresh();});
on(window,"gatehouse:login-closed",()=>{toast("Login cancelado — link segue disponível.");if(!$("#modal-backdrop").hidden&&obStep===2)renderOnboardingStep();else if(route==="settings"&&settingsTab==="network")renderStage();});
on(window,"contextmenu",ev=>{if(!/input|textarea/i.test(ev.target?.tagName||""))ev.preventDefault();});

on(document,"input",ev=>{
const el=ev.target;
if(el?.id==="ai-search"){sbQuery=el.value.trim().toLowerCase();if(route==="ais"){const pos=el.selectionStart;renderStage().then(()=>{const n=$("#ai-search");if(n){n.focus();n.setSelectionRange(pos,pos);}});}return;}

});

on(document,"keydown",ev=>{
if (ev.key === "Escape"){closeAllDropdowns();}

});

setInterval(()=>refresh(route==="home"),4000);
})();
