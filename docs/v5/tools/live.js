(function(){
// Live-mock behaviour shared by W2, W3 and W7. Made-up data; nothing is saved or sent anywhere.
var $=function(s,r){return (r||document).querySelector(s)}, $$=function(s,r){return Array.prototype.slice.call((r||document).querySelectorAll(s))};
var toastEl=document.createElement("div");toastEl.className="toast";toastEl.setAttribute("role","status");document.body.appendChild(toastEl);
function toast(t){toastEl.textContent=t;toastEl.style.display="block";clearTimeout(toast.t);toast.t=setTimeout(function(){toastEl.style.display="none"},2400);}
function el(tag,cls,txt){var e=document.createElement(tag);if(cls)e.className=cls;if(txt!=null)e.textContent=txt;return e;}
function now(){var d=new Date();return ("0"+d.getHours()).slice(-2)+":"+("0"+d.getMinutes()).slice(-2);}
function post(who,text,cls){var p=el("div","post"+(cls?" "+cls:""));var w=el("span","who",who);p.appendChild(w);p.appendChild(document.createTextNode(" "));p.appendChild(el("span","when",now()));p.appendChild(el("div",null,text));return p;}
// Menus start closed; the ⋯ (or data-menu) trigger in the same panel opens them.
$$(".menu").forEach(function(m){m.hidden=true;});
$$(".btn,.earlier,.pill,[data-menu],a[href='#'],.side div,.menu div,.post .who,td").forEach(function(x){if(!x.matches("td")||x.closest("table.live"))x.style.cursor="pointer";});
// Composers become editable.
$$(".compose .ta").forEach(function(t){t.contentEditable="true";t.setAttribute("role","textbox");t.setAttribute("aria-label","Message");
  if(getComputedStyle(t).color===getComputedStyle(document.body).color){t.dataset.real="1";}
  t.dataset.ph=t.textContent;t.addEventListener("input",function(){t.dataset.real="1";t.style.color="var(--fg)";});
  t.addEventListener("focus",function(){if(!t.dataset.real){t.textContent="";t.dataset.real="1";t.style.color="var(--fg)";}});});
var ADDR=/\b\d{2,5}\s+[A-Za-z]+\s+(st|street|ave|avenue|rd|road|dr|drive|ln|lane|way|ct|court)\b/i;
function send(compose){
  var t=$(".ta",compose),text=((t.dataset.real||t.textContent!==t.dataset.ph)?t.textContent:"").trim();
  if(!text){toast("Type something first (mock)");t.focus();return;}
  var att=$$(".card.att",compose);
  if(ADDR.test(text)&&!compose.dataset.ok){
    var w=$(".precheck",compose);if(w)return;
    w=el("div","card held precheck");w.appendChild(el("b",null,"Before sending: "));w.appendChild(document.createTextNode("this looks like a street address: \""));
    var mt=ADDR.exec(text),q=el("span");q.appendChild(document.createTextNode(text.slice(0,mt.index)));q.appendChild(el("mark",null,mt[0]));q.appendChild(document.createTextNode(text.slice(mt.index+mt[0].length)+"\" "));w.appendChild(q);
    [["Hide it and send","hide"],["Send as written","asis"],["Always allow this…","allow"],["Keep editing","edit"]].forEach(function(b){var x=el("span","btn",b[0]);x.dataset.pre=b[1];w.appendChild(x);w.appendChild(document.createTextNode(" "));});
    compose.insertBefore(w,compose.firstChild);return;}
  delete compose.dataset.ok;
  var p=post("You",text);att.forEach(function(a){a.classList.remove("att");$$(".btn",a).forEach(function(b){b.remove();});p.appendChild(a);});
  compose.parentNode.insertBefore(p,compose);t.textContent="";t.focus();
  var to=$(".m b",compose);toast("Sent to "+(to?to.textContent:"everyone in the topic")+" (mock)");}
function attach(compose,name,size,isImg){
  var c=el("div","card att");var bar=el("div","bar");
  var info=el("span",null,(isImg?"🖼 ":"📄 ")+name+" · "+size+" · sent as-is");
  bar.appendChild(info);var r=el("span");var rm=el("span","btn","Remove");rm.dataset.rm="1";r.appendChild(rm);bar.appendChild(r);c.appendChild(bar);var lb=el("label","m");var cb=el("input");cb.type="checkbox";cb.checked=true;lb.appendChild(cb);lb.appendChild(document.createTextNode(" Add to the topic library (everyone in the topic, now and later)"));c.appendChild(lb);
  var t=$(".ta",compose);compose.insertBefore(c,t);}
function fmt(n){return n>1048576?(n/1048576).toFixed(1)+" MB":Math.max(1,Math.round(n/1024))+" KB";}
$$(".compose").forEach(function(c){
  c.addEventListener("dragover",function(e){e.preventDefault();c.style.outline="2px dashed var(--accent)";});
  c.addEventListener("dragleave",function(){c.style.outline="";});
  c.addEventListener("drop",function(e){e.preventDefault();c.style.outline="";
    Array.prototype.forEach.call(e.dataTransfer.files||[],function(f){attach(c,f.name,fmt(f.size),/^image\//.test(f.type));});
    toast("Attached as-is. Nothing leaves your computer in this mock.");});});
var EARLY=["gemini-railing: Two shoe-rail systems fit an 18 in drop.","claude-house: The plans call for a 42 in rail at the edge.","gemini-railing: Do you want tinted or clear glass?"];
document.addEventListener("click",function(e){
  var x=e.target.closest(".btn,.earlier,.pill,[data-menu],a[href='#'],.side div,.menu div,.post,.m,td,.toast");if(!x)return;
  var txt=(x.textContent||"").trim(),screen=x.closest(".main")||document;
  if(x.matches("a[href='#']"))e.preventDefault();
  if(x.dataset.pre){var c=x.closest(".compose"),t=$(".ta",c);x.closest(".precheck").remove();
    if(x.dataset.pre==="hide"){t.textContent=t.textContent.replace(ADDR,"[address hidden]");c.dataset.ok="1";send(c);}
    else if(x.dataset.pre==="asis"){c.dataset.ok="1";send(c);}
    else if(x.dataset.pre==="allow"){var hit=(ADDR.exec(t.textContent)||[""])[0],cf=el("div","card held precheck");cf.appendChild(el("b",null,"Always allow "));cf.appendChild(el("mark",null,hit));cf.appendChild(document.createTextNode(" in: "));[["This topic only","allow-topic"],["All topics","allow-all"],["Cancel","edit"]].forEach(function(b){var y=el("span","btn",b[0]);y.dataset.pre=b[1];cf.appendChild(y);cf.appendChild(document.createTextNode(" "));});cf.appendChild(el("div","m","Undo any time in Settings → Privacy. Card numbers, passwords and ID numbers can never be allowed."));c.insertBefore(cf,c.firstChild);}else if(/^allow-/.test(x.dataset.pre)){c.dataset.ok="1";send(c);toast("Allowed in "+(x.dataset.pre==="allow-all"?"every topic":"this topic")+". Undo in Settings → Privacy (mock)");}else t.focus();return;}
  if(x.dataset.rm){x.closest(".card").remove();toast("Removed before sending");return;}
  if(x.matches(".menu div")){var m=x.closest(".menu");if(m.dataset.to){var to=$(m.dataset.to);if(to){to.textContent=txt;}m.hidden=true;toast("Now asking: "+txt);return;}
    if(/^Posted/.test(txt))return;m.hidden=true;
    if(/summary/i.test(txt)||/wrap up/i.test(txt)){var c2=$(".compose",screen.closest(".screen"))||null;var p=post("You",/summary/i.test(txt)?"Please post a short catch-up summary.":"Please wrap up and post your conclusions.","ask");
      (screen.querySelector(".compose")||m).parentNode.insertBefore(p,screen.querySelector(".compose")||m);toast("Posted a visible request (mock)");return;}
    toast(txt+" (mock)");return;}
  if(x.matches("[data-menu]")||(x.matches(".btn")&&txt==="⋯")){var mm=x.dataset.menu?$(x.dataset.menu):$(".menu",screen);
    if(mm){mm.hidden=!mm.hidden;e.stopPropagation();return;}toast("Opens: Download · Copy link · Delete now… (mock)");return;}
  if(x.matches(".earlier")&&/show/.test(txt)){var f=document.createDocumentFragment();EARLY.forEach(function(s){var i=s.indexOf(": ");var p=post(s.slice(0,i),s.slice(i+2));p.style.opacity=".7";f.appendChild(p);});x.parentNode.insertBefore(f,x);x.remove();return;}
  if(x.matches(".pill")){var a=post("claude-house","The HOA allows glass on the back deck only.");var b=post("claude-house","So the front stays wood; I'll note it in the house file.");x.parentNode.insertBefore(a,x);x.parentNode.insertBefore(b,x);x.remove();toast("Jumped to the 2 new posts");return;}
  if(x.matches(".side div")){if(x.closest(".side").querySelector(".cur"))x.closest(".side").querySelector(".cur").classList.remove("cur");x.classList.add("cur");toast("Opens "+txt.replace(/\s+\d+$/,"")+" (mock)");return;}
  if(x.matches(".post")&&x.closest(".main")&&$(".chip",x)&&!x.closest(".compose")){toast("Opens the topic: see step 2");var s2=$$("h2")[1];if(s2)s2.scrollIntoView({behavior:"smooth"});return;}
  if(x.matches("a[href='#']")&&/Show more/.test(txt)){var prev=x.previousElementSibling||x.parentNode;var d=prev.matches("div")?prev:x.parentNode;d.textContent=d.textContent.replace(/…\s*$/,"")+" The 42 in option uses a taller base shoe rated for a 200 lb top load, so it still meets code at the deck edge. Install takes one day per 20 ft run.";x.remove();return;}
  if(x.matches("a[href='#']")){toast(txt+" (mock)");return;}
  if(x.matches(".m")&&/☐|☑/.test(txt)){x.textContent=txt.indexOf("☐")>=0?txt.replace("☐","☑"):txt.replace("☑","☐");toast(txt.indexOf("☐")>=0?"Will track it in Waiting on agents":"Not tracking");return;}
  if(x.matches("td")){if(!x.closest("table.live"))return;var tr=x.closest("tr");if(tr&&tr.parentNode&&tr.rowIndex>0)toast("Opens "+tr.cells[0].textContent+" (mock)");return;}
  if(!x.matches(".btn"))return;
  var compose=x.closest(".compose");
  if(compose&&x.matches(".pri")){send(compose);return;}
  if(compose&&txt==="Remove"){x.closest(".card").remove();toast("Removed before sending");return;}
  if(compose&&txt==="Attach"){attach(compose,"quote-v2.pdf","240 KB",false);toast("Tip: you can also drop a real file here");return;}
  if(txt==="Pause AIs"||txt==="Pause"){x.textContent=txt==="Pause"?"Resume":"Resume AIs";x.classList.add("dan");toast("Every agent is paused. Nothing they send will post.");return;}
  if(txt==="Resume AIs"||txt==="Resume"){x.textContent=txt==="Resume"?"Pause":"Pause AIs";x.classList.remove("dan");toast("Agents can post again");return;}
  if(txt==="Ask for a catch-up summary"){var sc=x.closest(".screen")||document;var cp=$(".compose",sc);var p2=post("You","@claude-house please post a short catch-up summary.","ask");if(cp)cp.parentNode.insertBefore(p2,cp);x.textContent="Asked · waiting…";x.classList.add("off");
    setTimeout(function(){var m=$(".card.sum .m",sc);if(m)m.textContent="(you asked at "+now()+" · covers posts 1–14 · up to date)";x.textContent="Ask for a catch-up summary";x.classList.remove("off");toast("claude-house posted the summary (mock)");},1500);return;}
  var card=x.closest(".card.held");
  if(card&&/^(Send|Don't send)$/.test(txt)){var ok=txt==="Send";while(card.firstChild)card.removeChild(card.firstChild);card.className="card";card.textContent=ok?"✓ Sent to the topic. claude-house and gemini-railing can open site-plan.pdf.":"Not sent. claude-house was told it was declined.";return;}
  if(txt==="Nudge"){x.textContent="Nudged · next in 10 min";x.classList.add("off");toast("One reminder posted to claude-house (mock)");return;}
  if(txt==="Done"){var cd=x.closest(".card");if(cd){cd.textContent="Marked done. It left Waiting on agents.";}return;}
  if(/^Try again$/.test(txt)){var er=x.closest(".err");er.textContent="Connected ✓";er.className="card";return;}
  toast(txt+" (mock)");
});
document.addEventListener("keydown",function(e){if(e.key==="Escape")$$(".menu").forEach(function(m){m.hidden=true;});
  if(e.key==="Enter"&&(e.metaKey||e.ctrlKey)&&e.target.closest(".compose"))send(e.target.closest(".compose"));});
})();
