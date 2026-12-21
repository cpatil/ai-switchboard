# Bundle every mock and document into one self-contained HTML page (no network, no other files).
import base64, html, json, re, sys
S="/private/tmp/claude-501/s/757308607715/scratchpad"; D=S+"/wt/docs/v5/mocks"; V=S+"/wt/docs/v5/visuals"
def svg_uri(m):
    data=open(V+"/"+m.group(1),"rb").read()
    return 'src="data:image/svg+xml;base64,'+base64.b64encode(data).decode()+'"'
HOOK="""<script>document.addEventListener("click",function(e){var a=e.target.closest&&e.target.closest("a[href]");if(!a)return;var m=/^([\\w-]+)\\.html/.exec(a.getAttribute("href")||"");if(m){e.preventDefault();e.stopPropagation();parent.postMessage({sbOpen:m[1]},"*");}},true);</script>"""
def load(name, path):
    t=open(path).read()
    t=re.sub(r'src="(?:\.\./visuals/|visuals/)([\w-]+\.svg)"', svg_uri, t)
    t=t.replace("</head>", HOOK+"</head>",1) if "</head>" in t else HOOK+t
    return base64.b64encode(t.encode()).decode()
idx=open(D+"/index.html").read()
cards=re.findall(r'<a class="card" href="([\w-]+)\.html"><span class="k">([^<]*)</span><b>([^<]*)</b><p>(.*?)</p>.*?</a>', idx, re.S)
groups=[("Workflows",["w1","w2","w3","w5","w6","w7","w10","w12","w13"]),("Overview",["main","visuals"]),("For your approval",["ux-review","decisions","model"])]
meta={c[0]:{"k":html.unescape(c[1]),"t":html.unescape(c[2]),"d":html.unescape(re.sub("<[^>]+>","",c[3]))} for c in cards}
meta.update({"ux-review":{"k":"Document","t":"UX review","d":"What was reviewed, findings, owner direction, bugs fixed."},
 "decisions":{"k":"Document","t":"Decisions","d":"About 35 decisions with status, plus the questions open for you."},
 "model":{"k":"Document","t":"Data model","d":"Objects, the access rule, notifications, 4.x migration."}})
docs={}
for g,ids in groups:
    for i in ids:
        p=(S+"/art/"+i+".html") if i in ("ux-review","decisions","model") else (D+"/"+i+".html")
        docs[i]=load(i,p)
order=[i for g,ids in groups for i in ids]
missing=[i for i in order if i not in meta]; assert not missing, missing
page="""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<title>Switchboard v5 mocks (one page)</title><style>
:root{--bg:#fff;--fg:#1d2330;--muted:#535e70;--line:#d9dde4;--sel:#f3f5f8;--pri:#2457c5;--ok:#167336}
@media (prefers-color-scheme:dark){:root{--bg:#14171c;--fg:#e8ebf0;--muted:#b2bbc9;--line:#383f4b;--sel:#1e232c;--pri:#8dafff;--ok:#6edc8a}}
*{box-sizing:border-box}html,body{margin:0;height:100%;background:var(--bg);color:var(--fg);font:14px/1.4 system-ui,-apple-system,"Segoe UI",Roboto,Helvetica,Arial,sans-serif}
header{position:sticky;top:0;z-index:5;display:flex;gap:8px;align-items:center;padding:8px 10px;border-bottom:1px solid var(--line);background:var(--bg)}
header b{white-space:nowrap}header select{flex:1;min-width:0;height:36px;border:1px solid var(--line);border-radius:6px;background:var(--bg);color:var(--fg);font:inherit;padding:0 8px}
header button{height:36px;min-width:36px;border:1px solid var(--line);border-radius:6px;background:none;color:inherit;font:inherit;cursor:pointer}
#home{max-width:960px;margin:0 auto;padding:10px 12px 24px}#home h2{font-size:13px;text-transform:uppercase;letter-spacing:.04em;color:var(--muted);margin:16px 0 6px}
.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(260px,1fr));gap:8px}
.c{display:block;text-align:left;width:100%;border:1px solid var(--line);border-radius:6px;padding:10px 12px;background:none;color:inherit;font:inherit;cursor:pointer}
.c:hover,.c:focus-visible{background:var(--sel)}.c .k{font-size:12px;color:var(--muted)}.c .k i{font-style:normal;color:var(--ok);font-weight:600}.c b{display:block;margin:2px 0}.c p{margin:0;color:var(--muted);font-size:13px}
.note{color:var(--muted);font-size:13px;margin:0 0 4px}
#view{display:none;width:100%;border:0;height:calc(100dvh - 53px)}
body.open #home{display:none}body.open #view{display:block}
</style></head><body>
<header><button id="hm" aria-label="All mocks" title="All mocks">☰</button><b>v5 mocks</b><select id="pick" aria-label="Choose a mock"></select><button id="pv" aria-label="Previous mock">‹</button><button id="nx" aria-label="Next mock">›</button></header>
<main id="home"><p class="note">Every mock and document on one page. Tap a card. Inside a workflow, use Back / Next at the bottom; ☰ at the top returns here. Made-up examples; nothing is saved or sent anywhere.</p><div id="groups"></div></main>
<iframe id="view" title="Mock"></iframe>
<script>
var DOCS=__DOCS__,META=__META__,GROUPS=__GROUPS__,ORDER=__ORDER__;
function el(t,c,x){var e=document.createElement(t);if(c)e.className=c;if(x!=null)e.textContent=x;return e;}
function dec(b){var s=atob(b),u=new Uint8Array(s.length);for(var i=0;i<s.length;i++)u[i]=s.charCodeAt(i);return new TextDecoder().decode(u);}
var pick=document.getElementById("pick"),view=document.getElementById("view"),cur=null;
var o0=el("option",null,"Choose…");o0.value="";pick.appendChild(o0);
GROUPS.forEach(function(g){var og=document.createElement("optgroup");og.label=g[0];var h=el("h2",null,g[0]),gr=el("div","grid");
  g[1].forEach(function(id){var m=META[id],o=el("option",null,m.t+(/LIVE/.test(m.k)?" · live":""));o.value=id;og.appendChild(o);
    var c=el("button","c"),k=el("div","k",m.k.replace(/ · LIVE/,""));if(/LIVE/.test(m.k)){k.appendChild(document.createTextNode(" · "));k.appendChild(el("i",null,"LIVE"));}
    c.appendChild(k);c.appendChild(el("b",null,m.t));c.appendChild(el("p",null,m.d));c.onclick=function(){open(id);};gr.appendChild(c);});
  pick.appendChild(og);var g2=document.getElementById("groups");g2.appendChild(h);g2.appendChild(gr);});
function open(id){if(!DOCS[id]){home();return;}cur=id;view.srcdoc=dec(DOCS[id]);view.title=META[id].t;pick.value=id;document.body.classList.add("open");try{history.replaceState(null,"","#"+id);}catch(e){}window.scrollTo(0,0);}
function home(){cur=null;pick.value="";view.removeAttribute("srcdoc");document.body.classList.remove("open");try{history.replaceState(null,"","#");}catch(e){}}
function step(d){var i=cur?ORDER.indexOf(cur):-1;open(ORDER[(i+d+ORDER.length)%ORDER.length]);}
pick.onchange=function(){pick.value?open(pick.value):home();};
document.getElementById("hm").onclick=home;document.getElementById("pv").onclick=function(){step(-1);};document.getElementById("nx").onclick=function(){step(1);};
window.addEventListener("message",function(e){if(e.source!==view.contentWindow)return;var id=e.data&&e.data.sbOpen;if(typeof id!=="string")return;id==="index"?home():open(id);});
var h=(location.hash||"").slice(1);if(h&&DOCS[h])open(h);
</script></body></html>"""
page=page.replace("__DOCS__",json.dumps(docs)).replace("__META__",json.dumps(meta)).replace("__GROUPS__",json.dumps(groups)).replace("__ORDER__",json.dumps(order))
open(sys.argv[1],"w").write(page); print(len(page)//1024,"KB,",len(order),"pages")
