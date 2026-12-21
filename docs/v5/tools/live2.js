(function(){
// v2 additions: hover/tap cards, multi-select To, paste images, Add agent rows, Extend, edit-photo, group scope.
var d=document,$=function(s,r){return (r||d).querySelector(s)},$$=function(s,r){return [].slice.call((r||d).querySelectorAll(s))};
function toast(t){var e=$(".toast");if(!e)return;e.textContent=t;e.style.display="block";clearTimeout(toast.t);toast.t=setTimeout(function(){e.style.display="none"},2600);}
function el(t,c,x){var e=d.createElement(t);if(c)e.className=c;if(x!=null)e.textContent=x;return e;}
$$(".pop").forEach(function(p){p.hidden=true;});
var openPop=null,stack=[],pinned=false,hoverT=null,hoverMute=0,canHover=matchMedia("(hover:hover)").matches;
function place(p,a,r0){var r=r0||a.getBoundingClientRect();d.body.appendChild(p);p.hidden=false;var w=Math.min(280,innerWidth-16);p.style.width=w+"px";
  p.style.left=Math.max(8,Math.min(r.left+scrollX,scrollX+innerWidth-w-8))+"px";p.style.top=(r.bottom+scrollY+6)+"px";stack.push(p);p.style.zIndex=30+stack.length;openPop=p;}
function cardOf(t){for(var i=stack.length-1;i>=0;i--)if(stack[i].contains(t))return i;return -1;}
function closeFrom(i){while(stack.length>i){var q=stack.pop();q.hidden=true;q.classList.remove("pinned","under");unback(q);}openPop=stack[stack.length-1]||null;if(openPop)openPop.classList.remove("under");if(!stack.length)pinned=false;}
function closePop(){closeFrom(0);}
function titleOf(c){var h=c.querySelector("h4");return h?h.childNodes[0].textContent.trim():"Back";}
function unback(c){var b=c.querySelector(".pop-back");if(b)b.parentNode.removeChild(b);}
function goBack(){var q=stack.pop();q.hidden=true;q.classList.remove("pinned");unback(q);var t=stack[stack.length-1];if(t){t.hidden=false;t.classList.remove("under");openPop=t;}else{openPop=null;pinned=false;}}
function drill(p,prev,a){var j=stack.indexOf(p);if(j>=0){while(stack[stack.length-1]!==p)goBack();return;}
  prev.classList.add("under");place(p,a,a.getBoundingClientRect());pin(p);unback(p);var b=el("a","pop-back","‹ "+titleOf(prev));b.href="#";
  b.onclick=function(e){e.preventDefault();};var x=p.querySelector(".pop-x");p.insertBefore(b,x?x.nextSibling:p.firstChild);}
function pin(p){pinned=true;p.classList.add("pinned");if(!p.querySelector(".pop-x")){var x=el("button","pop-x","✕");x.type="button";x.setAttribute("aria-label","Close");x.onclick=function(e){e.stopPropagation();closePop();};p.insertBefore(x,p.firstChild);}}
d.addEventListener("keydown",function(e){if(e.key==="Escape"&&stack.length)goBack();});
d.addEventListener("pointerdown",function(e){if(!stack.length)return;var i=cardOf(e.target);if(i<0){if(!e.target.closest("[data-pop]"))closePop();}else if(!e.target.closest("[data-pop]"))closeFrom(i+1);},true);
$$("[data-pop]").forEach(function(a){var p=$(a.dataset.pop);if(!p)return;a.style.cursor="pointer";a.setAttribute("tabindex","0");
  a.addEventListener("mouseenter",function(){if(canHover&&!pinned&&Date.now()>hoverMute){clearTimeout(hoverT);var r=a.getBoundingClientRect();closePop();place(p,a,r);}});
  a.addEventListener("mouseleave",function(){if(canHover&&!pinned)hoverT=setTimeout(function(){if(!pinned&&!p.matches(":hover"))closePop();},250);});
  p.addEventListener("mouseleave",function(){if(canHover&&!pinned)closePop();});});
d.addEventListener("click",function(e){var g=e.target.closest("[data-goto]");if(!g)return;e.preventDefault();e.stopPropagation();closePop();hoverMute=Date.now()+900;
  var pg=g.dataset.page;if(pg&&d.title.indexOf(pg)!==0){toast("Opens the full summary page (see "+pg+", step "+g.dataset.goto+")");return;}
  if(window.mockGo)window.mockGo(+g.dataset.goto);},true);
d.addEventListener("click",function(e){
  if(e.target.closest("[data-goto]"))return;
  if(e.target.closest(".pop-back")){e.preventDefault();e.stopPropagation();goBack();return;}
  var a=e.target.closest("[data-pop]");
  if(a){e.preventDefault();e.stopPropagation();var p=$(a.dataset.pop);clearTimeout(hoverT);var ci=cardOf(a);if(ci>=0){if(p!==stack[ci])drill(p,stack[ci],a);return;}if(openPop===p&&pinned){closePop();return;}if(openPop===p){pin(p);return;}var r=a.getBoundingClientRect();closePop();place(p,a,r);pin(p);return;}
  if(openPop&&e.target.closest("a[href='#']")&&openPop.contains(e.target)){e.preventDefault();e.stopPropagation();toast("Opens "+e.target.textContent.trim()+" (mock)");closePop();return;}
  if(stack.length&&cardOf(e.target)<0)closePop();
  var x=e.target.closest("[data-extend]");
  if(x){e.stopPropagation();var row=x.closest("[data-row]")||x.parentNode;var st=$(".status",row);if(st){st.textContent="Active · 7 days left";st.className="status chip ok";}
    x.textContent="Extended ✓";x.classList.add("off");toast("Extended 1 week. Same agent, same connection, nothing for it to set up.");return;}
  x=e.target.closest("[data-edit]");
  if(x){e.stopPropagation();var card=x.closest(".card"),info=$(".fx",card),k=x.dataset.edit,done={resize:"resized to 0.9 MB",loc:"location removed",blur:"one area blurred"}[k];
    if(info)info.textContent=(info.textContent?info.textContent+" · ":"")+done;var m=x.closest(".menu");if(m)m.hidden=true;
    if(k==="loc"){var c=$(".locchip",card);if(c)c.parentNode.removeChild(c);}toast(k==="blur"?"You'd drag a box over the part to blur (mock)":"Done: "+done);return;}
  x=e.target.closest("[data-rmrow]");
  if(x){e.stopPropagation();var rw=x.closest("[data-row]");rw.parentNode.removeChild(rw);return;}
  x=e.target.closest(".btn,.menu div");
  if(x&&/^Summarize$/.test(x.textContent.trim())){e.stopPropagation();var sc=x.closest(".screen,.phone")||d,sb=$(".sumbar",sc),m=x.closest(".menu");if(m)m.hidden=true;
    if(sb){var w=$(".m",sb);if(w)w.textContent="· updating…";setTimeout(function(){if(w)w.textContent="· updated just now · covers 20 posts";toast("Summary updated (mock)");},900);}
    else toast("Summary posted at the top of the topic (mock)");return;}
  x=e.target.closest("[data-say]");
  if(x&&!x.matches("input")){e.stopPropagation();toast(x.dataset.say);return;}
},true);
// Multi-select "To" menus: <div class="menu tomenu" data-to="#target"> with checkboxes.
$$(".tomenu").forEach(function(m){m.addEventListener("click",function(e){e.stopPropagation();});m.addEventListener("change",function(e){var cb=e.target;if(cb.type!=="checkbox")return;
  var all=$("input[value=everyone]",m),boxes=$$("input:not([value=everyone])",m);
  if(cb===all&&all.checked)boxes.forEach(function(b){b.checked=false;});else if(cb!==all&&cb.checked)all.checked=false;
  var picked=boxes.filter(function(b){return b.checked;}).map(function(b){return b.value;});if(!picked.length)all.checked=true;
  var t=$(m.dataset.to);if(t)t.textContent=picked.length?picked.join(", "):"Everyone in this topic";});});
// Paste an image or file into any composer.
d.addEventListener("paste",function(e){var c=e.target.closest&&e.target.closest(".compose");if(!c)return;var fs=[].slice.call((e.clipboardData&&e.clipboardData.files)||[]);if(!fs.length)return;e.preventDefault();
  fs.forEach(function(f){var card=el("div","card att"),bar=el("div","bar");bar.appendChild(el("span",null,(/^image\//.test(f.type)?"🖼 ":"📄 ")+(f.name||"pasted-image.png")+" · sent as-is"));var lb=el("label","m");var cb=el("input");cb.type="checkbox";cb.checked=true;lb.appendChild(cb);lb.appendChild(d.createTextNode(" Add to the topic library"));card.appendChild(lb);
    var r=el("span"),rm=el("span","btn","Remove");rm.dataset.rm="1";r.appendChild(rm);bar.appendChild(r);card.appendChild(bar);c.insertBefore(card,$(".ta",c));});
  toast("Pasted. Encrypted automatically when sent; nothing leaves your computer in this mock.");});
// "+ Add agent" dropdown adds a row from a template.
/* Add agent: a small menu of chips instead of the phone's full-screen picker. The hidden select keeps the logic. */
$$("select.addagent").forEach(function(s){var w=document.createElement("span");w.className="am-wrap";s.parentNode.insertBefore(w,s);w.appendChild(s);s.hidden=true;
  var b=document.createElement("button");b.type="button";b.className="btn am-btn";b.textContent="+ Add agent";b.setAttribute("aria-expanded","false");w.insertBefore(b,s);
  var p=document.createElement("div");p.className="am-pop";p.hidden=true;p.setAttribute("role","menu");
  $$("optgroup",s).forEach(function(g){var h=document.createElement("div");h.className="am-h";h.textContent=g.label;p.appendChild(h);var r=document.createElement("div");r.className="am-row";
    $$("option",g).forEach(function(o){var c=document.createElement("button");c.type="button";c.className="chip am-chip";c.setAttribute("role","menuitem");c.textContent=o.textContent;
      c.onclick=function(){s.value=o.value||o.textContent;s.dispatchEvent(new Event("change"));close();};r.appendChild(c);});p.appendChild(r);});
  w.appendChild(p);function close(){p.hidden=true;b.setAttribute("aria-expanded","false");}
  b.onclick=function(e){e.stopPropagation();p.hidden=!p.hidden;b.setAttribute("aria-expanded",String(!p.hidden));};
  document.addEventListener("click",function(e){if(!w.contains(e.target))close();});document.addEventListener("keydown",function(e){if(e.key==="Escape")close();});});
$$("select.addagent").forEach(function(s){s.addEventListener("change",function(){var k=s.value;if(!k)return;s.value="";
  var list=$(s.dataset.list),tpl=$(s.dataset.tpl);if(!list||!tpl){toast("Adds "+k+" (mock)");return;}var row=tpl.content.firstElementChild.cloneNode(true);if(/^existing:/.test(k)){var nm=k.slice(9);row.dataset.kind="Existing";$(".kind",row).textContent="Existing";$(".nm",row).value=nm;$(".nm",row).readOnly=true;list.appendChild(row);toast(nm+" keeps its session; it just joins this topic.");return;}
  var n=$$("[data-kind='"+k+"']",list).length,base={Claude:"claude",ChatGPT:"chatgpt",Gemini:"gemini",Codex:"codex",Cursor:"cursor",Antigravity:"antigravity"}[k]||"agent";
  row.dataset.kind=k;$(".kind",row).textContent=k;$(".nm",row).value=base+"-"+["deck","glass","stain","quotes"][n%4];list.appendChild(row);
  toast("Added a "+k+" session. Add as many of the same kind as you like.");});});
// Group scope radios update the summary line.
$$("input[name=scope]").forEach(function(r){r.addEventListener("change",function(){var t=$("#scopeline");if(t)t.textContent=r.dataset.line;});});
})();
