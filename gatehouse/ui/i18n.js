/* Gatehouse i18n. The Portuguese text IS the key: i18n-en.json maps it
   to English and this file translates the rendered DOM (text, placeholder, title,
   aria-label, alt, document.title, prompt()). Loaded only when English is active.
   <pre>/<code>/inputs are user data and never touched; MCP tool names and GH- codes stay. */
(()=>{
const G=window.GH_I18N={lang:"pt"},AT=["placeholder","title","aria-label","alt"];
let EX=null,TP=[],UP=null,mo=null;
const esc=s=>s.replace(/[.*+?^${}()|[\]\\]/g,"\\$&");
const tre=p=>new RegExp("^"+p.split(/(\{\d+\})/).map(x=>/^\{\d+\}$/.test(x)?"([\\s\\S]*?)":esc(x)).join("")+"$");
function one(s){
  if(!s)return null;let r=EX[s];if(r!=null)return r;let m;
  if(/[:…]$/.test(s)){r=EX[s.slice(0,-1).trimEnd()];if(r!=null)return r+s.slice(-1);}
  for(const[re,en]of TP){m=re.exec(s);if(m)return en.replace(/\{(\d+)\}/g,(_,i)=>tr(m[+i+1]).replace(/(\d),(\d)/g,"$1.$2"));}
  if((m=/^([✓✕○●•→←↑↓]\s*)([\s\S]+)$/.exec(s))){r=one(m[2]);if(r!=null)return m[1]+r;}
  if((m=/^([\s\S]*?\S)\s*(\([^()]*\))$/.exec(s))){r=one(m[1]);if(r!=null)return r+" "+tr(m[2]);}
  if(s.length>1&&s===s.toUpperCase()&&/[A-ZÀ-Ú]/.test(s)){
    if(!UP){UP={};for(const k in EX)UP[k.toUpperCase()]=EX[k].toUpperCase();}
    r=UP[s];if(r!=null)return r;
  }
  return null;
}
function parts(core,re,join){
  const ps=core.split(re);if(ps.length<2)return null;const o=[];let hit=0;
  for(let i=0;i<ps.length;){let j=ps.length,x=null;for(;j>i;j--){x=one(ps.slice(i,j).join(join).trim());if(x!=null)break;}
    if(x!=null){o.push(x);hit=1;i=j;}else{o.push(ps[i]);i++;}}
  return hit?o.join(join):null;
}
function tr(s){
  if(!EX||!s)return s;const m=/^(\s*)([\s\S]*?)(\s*)$/.exec(s),c=m[2];if(!c)return s;
  const r=one(c)??parts(c,/\s+·\s+/," · ")??parts(c,/(?<=[.!?])\s+(?=\S)/," ");
  return r==null?s:m[1]+r+m[3];
}
const skip=n=>!n||/^(SCRIPT|STYLE|TEXTAREA|PRE|CODE)$/.test(n.nodeName)||n.closest?.("pre,code,[data-no-i18n]");
const skipA=n=>n.closest?.("[data-no-i18n]");
function txt(n){const p=n.parentNode;if(skip(p))return;const v=n.nodeValue;if(!v||!/[A-Za-zÀ-ú]/.test(v))return;const t=tr(v);if(t!==v)n.nodeValue=t;}
function el(n){if(skipA(n))return;for(const a of AT){const v=n.getAttribute(a);if(v){const t=tr(v);if(t!==v)n.setAttribute(a,t);}}}
function walk(r){
  if(r.nodeType===3)return txt(r);if(r.nodeType!==1)return;el(r);
  const w=document.createTreeWalker(r,5);let n;while((n=w.nextNode()))n.nodeType===3?txt(n):el(n);
}
function title(){const t=tr(document.title);if(t!==document.title)document.title=t;}
G.tr=s=>tr(String(s??""));
G.sys=()=>(navigator.language||"").toLowerCase().startsWith("pt")?"pt":"en";
G.guess=()=>{try{return localStorage.getItem("gh_lang")||G.sys();}catch{return G.sys();}};
G.set=async l=>{
  l=l==="en"?"en":"pt";G.lang=l;document.documentElement.lang=l==="en"?"en":"pt-BR";
  try{localStorage.setItem("gh_lang",l);}catch{}
  if(l==="en"&&!EX){
    try{const d=await(await fetch("/ui/i18n-en.json",{cache:"force-cache"})).json();EX=d.exact||{};TP=(d.tpl||[]).map(([p,e])=>[tre(p),e]);}
    catch{EX=null;}
  }
  if(l==="en"&&EX&&!mo){
    walk(document.body);title();
    mo=new MutationObserver(ms=>{for(const m of ms){if(m.type==="characterData")txt(m.target);else if(m.type==="attributes")el(m.target);else m.addedNodes.forEach(walk);}title();});
    mo.observe(document.documentElement,{subtree:true,childList:true,characterData:true,attributes:true,attributeFilter:AT});
  }
  document.documentElement.classList.remove("gh-wait");
};
const P=window.prompt;window.prompt=(m,d)=>P(G.tr(m),d);
if(G.guess()==="en"){const st=document.createElement("style");st.textContent="html.gh-wait body{visibility:hidden}";document.head.append(st);document.documentElement.classList.add("gh-wait");setTimeout(()=>document.documentElement.classList.remove("gh-wait"),1500);}
})();
