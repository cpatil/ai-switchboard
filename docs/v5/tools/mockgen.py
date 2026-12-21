import sys,os
CSS=r"""
:root{--bg:#fff;--fg:#1d2330;--muted:#535e70;--line:#d9dde4;--soft:#f3f5f8;--accent:#2457c5;--danger:#b42318;--held:#9a6700;--ok:#167336;}
@media (prefers-color-scheme:dark){:root{--bg:#14171c;--fg:#e8ebf0;--muted:#b2bbc9;--line:#383f4b;--soft:#1e232c;--accent:#8dafff;--danger:#ff8a80;--held:#e3b341;--ok:#6edc8a;}}
*{box-sizing:border-box}body{margin:0;font:14px/1.4 system-ui,-apple-system,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;background:var(--bg);color:var(--fg)}
a{color:var(--accent)}.wrap{max-width:1100px;margin:0 auto;padding:16px}
h1{font-size:18px;margin:8px 0}h2{font-size:15px;margin:20px 0 6px}.lede{color:var(--muted)}
.step{display:inline-block;min-width:26px;height:26px;border-radius:13px;background:var(--accent);color:#fff;text-align:center;font-weight:700;margin-right:8px;line-height:26px}
.screen{border:1px solid var(--line);border-radius:12px;overflow:hidden;margin:10px 0 6px}
.top{display:flex;gap:10px;align-items:center;padding:8px 12px;border-bottom:1px solid var(--line);flex-wrap:wrap}
.top .space{font-weight:600}.top .grow{flex:1}
.body{display:grid;grid-template-columns:200px minmax(0,1fr) 220px}
.body.two{grid-template-columns:200px minmax(0,1fr)}.body.one{grid-template-columns:minmax(0,1fr)}
.side{border-right:1px solid var(--line);padding:10px;font-size:14px}.side h3,.det h3{font-size:11px;letter-spacing:.06em;color:var(--muted);margin:10px 0 4px}
.side div{display:flex;justify-content:space-between;padding:3px 6px;border-radius:6px}.side .cur{background:var(--soft);font-weight:600}
.det{border-left:1px solid var(--line);padding:10px;font-size:14px}.main{padding:12px;min-width:0}
.btn{display:inline-block;border:1px solid var(--line);background:var(--soft);border-radius:6px;padding:4px 10px;font-size:13px;line-height:20px}
.btn.pri{background:var(--accent);border-color:var(--accent);color:#fff}.btn.dan{border-color:var(--danger);color:var(--danger);background:transparent}
.post{padding:8px 0;border-bottom:1px solid var(--line)}.who{font-weight:600}.when,.m{color:var(--muted);font-size:13px}
.card{border:1px solid var(--line);border-radius:10px;padding:10px;margin:8px 0}.card.held{border-color:var(--held)}.card.sum{background:var(--soft)}
.chip{font-size:12px;border-radius:999px;padding:1px 8px;border:1px solid var(--line);white-space:nowrap}.chip.held{border-color:var(--held);color:var(--held)}.chip.ok{border-color:var(--ok);color:var(--ok)}
.bar{display:flex;flex-wrap:wrap;gap:8px;align-items:center;justify-content:space-between}
.earlier{text-align:center;color:var(--muted);border:1px dashed var(--line);border-radius:8px;padding:6px;margin:8px 0}
.compose{border:1px solid var(--line);border-radius:10px;padding:8px;margin-top:10px}.compose .ta{min-height:44px;color:var(--muted);padding:4px}
.pill{position:relative;margin:8px auto;width:max-content;background:var(--accent);color:#fff;border-radius:999px;padding:3px 12px;font-size:13px}
.note{color:var(--muted);font-size:13px;margin:4px 0 0}
.err{border:1px solid var(--danger);color:var(--danger);border-radius:8px;padding:6px 10px;margin:6px 0;font-size:14px}
.menu{border:1px solid var(--line);border-radius:8px;padding:4px;width:220px;background:var(--bg);box-shadow:0 4px 14px rgba(0,0,0,.12);font-size:14px}.menu div{padding:4px 8px}
table{border-collapse:collapse;width:100%;font-size:14px;margin:6px 0}th,td{border:1px solid var(--line);padding:5px 8px;text-align:left;vertical-align:top}th{background:var(--soft)}
.toast{position:fixed;left:50%;bottom:16px;transform:translateX(-50%);background:var(--fg);color:var(--bg);padding:6px 12px;border-radius:6px;font-size:13px;display:none;z-index:9}
.btn.off{opacity:.6;pointer-events:none}.post.ask{color:var(--muted)}.compose .ta[contenteditable]{outline:none;border-radius:6px}.compose .ta[contenteditable]:focus{box-shadow:0 0 0 2px var(--accent)}
.pop{position:absolute;z-index:30;background:var(--bg);border:1px solid var(--line);border-radius:8px;padding:10px;box-shadow:0 6px 20px rgba(0,0,0,.16);font-size:13px}.pop h4{margin:0 0 4px;font-size:14px}.pop dl{display:grid;grid-template-columns:auto 1fr;gap:2px 10px;margin:6px 0}.pop dt{color:var(--muted)}.pop dd{margin:0}
.ag{display:inline-block;font:600 11px/18px system-ui,sans-serif;letter-spacing:.04em;padding:0 6px;border-radius:4px;border:1px solid var(--line);background:var(--soft)}.ag.on{border-color:var(--ok);color:var(--ok)}
.grp{font-weight:600;font-size:13px;margin-top:6px}.side .t{padding-left:14px}.cnt{font-size:12px;background:var(--accent);color:#fff;border-radius:999px;padding:0 7px}
.sumbar{display:flex;gap:8px;align-items:flex-start;justify-content:space-between;flex-wrap:wrap;background:var(--soft);border:1px solid var(--line);border-radius:8px;padding:8px 10px;margin-bottom:8px}.sumbar p{margin:2px 0 0;flex:1 1 240px}
.tldr{border-left:3px solid var(--accent);padding:2px 8px;margin:4px 0;background:var(--soft)}mark{background:#fff1a8;color:#1d2330;border-radius:3px;padding:0 2px}
.in{border:1px solid var(--line);border-radius:6px;height:30px;padding:0 8px;background:var(--bg);color:var(--fg);font:inherit;min-width:0;max-width:100%}.lab{display:block;font-size:12px;color:var(--muted);margin:6px 0 2px}
.pop h4 a.pop-title{color:inherit;text-decoration:none}.pop h4 a.pop-title:hover{text-decoration:underline}.pop-more summary{cursor:pointer;color:var(--accent)}.jump{cursor:pointer;text-decoration:none}.jump:hover{text-decoration:underline}.newdiv{margin:10px 0 4px;padding:2px 8px;font-size:12px;font-weight:600;color:var(--accent);border-top:2px solid var(--accent)}.post.newpost{box-shadow:inset 3px 0 0 var(--accent);background:color-mix(in srgb,var(--accent) 9%,transparent)}.post.heldpost{box-shadow:inset 3px 0 0 var(--held);background:color-mix(in srgb,var(--held) 10%,transparent)}.fullsum h4{margin:12px 0 4px;font-size:13px}.fullsum ul{margin:0;padding-left:18px}.fullsum li{margin:2px 0}.fullsum dl.who-does{display:grid;grid-template-columns:auto 1fr;gap:2px 10px;margin:0}.fullsum .ref{font-size:12px}.pop{max-height:min(70vh,520px);overflow:auto;overscroll-behavior:contain}.pop.pinned{box-shadow:0 0 0 2px var(--accent),0 6px 20px rgba(0,0,0,.2)}.pop-x{float:right;margin:-4px -4px 0 6px;min-width:32px;min-height:32px;border:0;background:none;color:var(--muted);font-size:16px;cursor:pointer}.pop-x:hover{color:var(--fg,inherit)}.pop-back{display:block;margin:0 0 6px;font-size:12px;color:var(--accent);text-decoration:none}.pop-back:hover{text-decoration:underline}.pop.under{cursor:pointer;box-shadow:0 6px 20px rgba(0,0,0,.16)}.pop.under>*{filter:blur(2px);opacity:.4;pointer-events:none}.am-wrap{display:block}.am-pop{margin-top:6px;max-width:340px;padding:8px 10px;background:var(--bg);border:1px solid var(--line);border-radius:12px;box-shadow:0 8px 24px rgba(0,0,0,.35)}.am-pop[hidden]{display:none}.am-h{font-size:11.5px;color:var(--muted);margin:4px 0}.am-row{display:flex;flex-wrap:wrap;gap:6px;margin-bottom:6px}.am-chip{cursor:pointer;font:inherit;font-size:13px}.row2{display:grid;grid-template-columns:80px minmax(0,1fr) minmax(0,1.4fr) 150px 28px;gap:6px;align-items:center;margin:6px 0}@media (max-width:620px){.row2{grid-template-columns:minmax(0,1fr) auto;gap:6px 8px;padding:8px 10px;border:1px solid var(--line);border-radius:12px}.row2 .kind{grid-column:1;justify-self:start;background:none;border:0;padding:0;font-weight:600}.row2 [data-rmrow]{grid-column:2;grid-row:1;min-width:44px;min-height:44px;display:inline-flex;align-items:center;justify-content:center}.row2 .in{grid-column:1/-1;width:100%}}
.prop{font-size:11px;border:1px dashed var(--held);color:var(--held);border-radius:4px;padding:0 5px;margin-left:6px}.spark{font-family:ui-monospace,Menlo,monospace;letter-spacing:1px}
.phone{width:min(320px,100%);border:1px solid var(--line);border-radius:18px;overflow:hidden;margin:10px 0}
@media (max-width:900px){.body,.body.two{grid-template-columns:minmax(0,1fr)}.side,.det{display:none}}
"""
LIVE=open(os.path.join(os.path.dirname(os.path.abspath(__file__)),"live.js")).read()+"\n"+open(os.path.join(os.path.dirname(os.path.abspath(__file__)),"live2.js")).read()+"\n"+open(os.path.join(os.path.dirname(os.path.abspath(__file__)),"stepper.js")).read()
def page(title, lede, body):
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title}</title><style>{CSS}</style></head>
<body><div class="wrap"><p class="note">Live mock for review, not the product: click, type and send. Names and content are made-up examples, and nothing is saved or sent anywhere.</p>
<h1>{title}</h1><p class="lede">{lede}</p>
{body}
</div><script>{LIVE}</script></body></html>
"""
if __name__=="__main__":
    src,out=sys.argv[1],sys.argv[2]
    ns={}; exec(open(os.path.join(os.path.dirname(os.path.abspath(__file__)),"common.py")).read(),ns); exec(open(src).read(),ns)
    open(out,"w").write(page(ns["TITLE"],ns["LEDE"],ns["BODY"])); print("wrote",out)
