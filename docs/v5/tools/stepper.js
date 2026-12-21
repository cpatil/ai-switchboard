(function(){
// Click-through for the workflow mocks: one step at a time, with Back / Next on a bar at the bottom
// (thumb-reachable on a phone). Made-up data; nothing is saved or sent anywhere.
var d=document,steps=[].slice.call(d.querySelectorAll(".step-card")),gem=steps.length>0;
if(!gem){[].slice.call(d.querySelectorAll("h2")).filter(function(h){return h.querySelector(".step");}).forEach(function(h){
  var s=d.createElement("section");s.className="step-card";h.parentNode.insertBefore(s,h);s.appendChild(h);
  var n=s.nextSibling;while(n&&n.nodeName!=="H2"){s.appendChild(n);n=s.nextSibling;}steps.push(s);});}
if(!steps.length)return;
var st=d.createElement("style");st.textContent=".cbar{position:fixed;left:0;right:0;bottom:0;z-index:20;display:flex;align-items:center;gap:8px;padding:8px 10px calc(8px + env(safe-area-inset-bottom));background:var(--surface,var(--bg,#fff));color:var(--text,var(--fg,#1d2330));border-top:1px solid var(--border,var(--line,#d9dde4));font:14px/1.3 system-ui,-apple-system,'Segoe UI',Roboto,sans-serif}"+
".cbar button,.cbar a{min-height:40px;padding:0 12px;border:1px solid var(--border,var(--line,#d9dde4));border-radius:6px;background:none;color:inherit;font:inherit;text-decoration:none;display:inline-flex;align-items:center;cursor:pointer}"+
".cbar .nx{background:var(--accent,var(--pri,#2457c5));border-color:transparent;color:var(--surface,var(--bg,#fff));font-weight:600}.cbar button:disabled{opacity:.4}"+
".cbar button,.cbar a{flex:0 0 auto}@media (max-width:360px){.cbar .dots{display:none}.cbar{gap:5px}.cbar button,.cbar a{padding:0 9px}}.cbar .mid{flex:1;min-width:0;text-align:center}.cbar .mid b{display:block;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}.cbar .dots{font-size:11px;letter-spacing:3px;color:var(--muted,#535e70)}"+
"body{padding-bottom:76px!important}.ctoast{position:fixed;left:50%;bottom:72px;transform:translateX(-50%);max-width:92vw;background:var(--text,var(--fg,#1d2330));color:var(--surface,var(--bg,#fff));padding:8px 12px;border-radius:6px;font-size:13px;z-index:21;display:none}"+
".cpop{position:absolute;z-index:22;background:var(--surface,var(--bg,#fff));border:1px solid var(--border,var(--line,#d9dde4));border-radius:6px;padding:6px;display:flex;flex-wrap:wrap;gap:6px;max-width:260px;box-shadow:0 4px 16px rgba(0,0,0,.15)}.cpop span{padding:4px 8px;border:1px solid var(--border,var(--line,#d9dde4));border-radius:12px;cursor:pointer}"+
".step-card.cflash{outline:2px solid var(--accent,var(--pri,#2457c5));outline-offset:2px}";
d.head.appendChild(st);
var bar=d.createElement("div");bar.className="cbar";bar.setAttribute("role","navigation");bar.setAttribute("aria-label","Steps");
function mk(t,c,txt){var e=d.createElement(t);if(c)e.className=c;if(txt)e.textContent=txt;return e;}
var home=mk("a",null,"☰");home.href="index.html";home.setAttribute("aria-label","All mocks");home.title="All mocks";
var back=mk("button",null,"‹ Back"),next=mk("button","nx","Next ›"),mid=mk("div","mid"),title=mk("b"),dots=mk("div","dots");
var all=mk("button",null,"All");all.title="Show every step on one page";
mid.appendChild(title);mid.appendChild(dots);[home,back,mid,next,all].forEach(function(e){bar.appendChild(e);});d.body.appendChild(bar);
var toastEl=d.querySelector(".toast")||(function(){var t=mk("div","ctoast");t.setAttribute("role","status");d.body.appendChild(t);return t;})();
function toast(t){toastEl.textContent=t;toastEl.style.display="block";clearTimeout(toast.t);toast.t=setTimeout(function(){toastEl.style.display="none";},2600);}
var cur=0,one=true,m=/step-(\d+)/.exec(location.hash);if(m)cur=Math.min(steps.length-1,Math.max(0,+m[1]-1));
function name(s){var h=s.querySelector("h2");return h?h.textContent.replace(/^\s*\d+\s*/,"").trim():"";}
function show(scroll){steps.forEach(function(s,i){s.style.display=(!one||i===cur)?"":"none";});
  title.textContent=one?("Step "+(cur+1)+" of "+steps.length+" · "+name(steps[cur])):"All steps";
  dots.textContent=steps.map(function(_,i){return i===cur?"●":"○";}).join("");
  back.disabled=one&&cur===0;next.textContent=one&&cur===steps.length-1?"↺ Again":"Next ›";all.textContent=one?"All":"One";
  try{history.replaceState(null,"","#step-"+(cur+1));}catch(e){}
  if(scroll){steps[cur].scrollIntoView({block:"start"});steps[cur].classList.add("cflash");setTimeout(function(){steps[cur].classList.remove("cflash");},700);}}
function go(i){cur=(i+steps.length)%steps.length;one=true;show(true);}window.mockGo=function(n){go(n-1);};
back.onclick=function(){go(cur-1);};next.onclick=function(){go(cur===steps.length-1?0:cur+1);};
all.onclick=function(){one=!one;show(false);if(one)steps[cur].scrollIntoView({block:"start"});};
d.addEventListener("keydown",function(e){if(e.target.closest&&e.target.closest("input,textarea,[contenteditable=true]"))return;if(e.key==="ArrowRight")next.onclick();if(e.key==="ArrowLeft"&&!back.disabled)back.onclick();});
show(false);
if(!gem)return; // W2/W3/W7 buttons are handled by live.js
// Gemini-style mocks: make every control respond.
var LABELS=["#house","#deck","#permits","#garden","+ New label…"],pop=null;
function closePop(){if(pop){pop.remove();pop=null;}}
d.addEventListener("click",function(e){
  if(pop&&pop.contains(e.target)){var t=e.target.closest("span");if(!t)return;var tx=t.textContent;closePop();
    if(tx.charAt(0)==="+"){toast("Opens a box to type a new label (mock)");return;}
    var chip=mk("span","chip",tx+" ×");chip.style.cssText="display:inline-block;padding:2px 8px;border:1px solid currentColor;border-radius:12px;margin:0 4px;font-size:12px;cursor:pointer";
    chip.onclick=function(ev){ev.stopPropagation();chip.remove();toast("Removed "+tx);};pop_anchor.parentNode.insertBefore(chip,pop_anchor);toast("Added label "+tx);return;}
  var x=e.target.closest(".btn,a[href='#'],.post");closePop();if(!x||x.closest(".cbar"))return;
  if(x.matches("a[href='#']"))e.preventDefault();
  var txt=(x.textContent||"").trim(),step=x.closest(".step-card"),si=steps.indexOf(step);
  if(x.matches(".plus")||txt==="+"){pop=mk("div","cpop");LABELS.forEach(function(l){pop.appendChild(mk("span",null,l));});
    var r=x.getBoundingClientRect();pop.style.left=Math.max(8,Math.min(r.left+scrollX,innerWidth-270))+"px";pop.style.top=(r.bottom+scrollY+4)+"px";d.body.appendChild(pop);pop_anchor=x;e.stopPropagation();return;}
  if(x.matches(".danger")){toast("Asks you to confirm, then: "+txt+" (mock)");return;}
  if(x.matches(".primary")&&si>=0){var ps=[].slice.call(step.querySelectorAll(".btn.primary"));
    if(x===ps[ps.length-1]){toast(txt+" ✓ (mock)");if(si<steps.length-1)setTimeout(function(){go(si+1);},500);else toast(txt+" ✓ — that's the end of this flow");return;}}
  if(x.matches(".post")){return;}
  if(/^copy/i.test(txt)){toast("Copied (mock: nothing is on your clipboard)");return;}
  toast(txt+" (mock)");});
var pop_anchor=null;
})();
