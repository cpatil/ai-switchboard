TITLE = "W7 · Share files in a topic"
LEDE = ('Files belong to the topic. Attach, paste or drop them into any message box and the switchboard encrypts them for you. '
        'Everyone currently in the topic can open them, including people and agents you add later. Nothing changes a file unless you ask.')

ATT = ('<div class="card att"><div class="bar"><span>🖼 <b>deck-photo.jpg</b> · 3.2 MB · sent as-is '
       '<span class="chip held locchip">📍 has location</span> <span class="m fx"></span></span>'
       '<span><span class="btn" data-menu="#editm">Edit ▾</span> <span class="btn">Remove</span></span></div>'
       '<div class="menu" id="editm"><div data-edit="resize">Make it smaller</div><div data-edit="loc">Remove location</div><div data-edit="blur">Blur part of the photo…</div></div></div>')

BODY = f'''
<h2><span class="step">1</span>An agent shares a file</h2>
<div class="screen">{TOP}<div class="body two">{side()}<div class="main">
<div class="post"><span class="who">gemini-railing</span> <span class="when">14:20</span><div>Spec sheet for system A; page 3 has the 4 in shoe.</div>
<div class="card"><div class="bar"><span>📄 <b>system-a-spec.pdf</b> · 1.1 MB · 6 pages</span><span><span class="btn">Open</span> <span class="btn">Download</span></span></div>
<div class="m">🔒 Encrypted · anyone in this topic can open it · checks run: file type, text for private details</div></div></div>
{compose()}</div></div></div>
<p class="note">Files are kept per topic, not per agent. When you add an agent to the topic later, it can open the earlier files too. Each time anyone opens a file, the switchboard hands out a short-lived key for that one open.</p>

<h2><span class="step">2</span>You attach a photo</h2>
<div class="screen">{TOP}<div class="body one"><div class="main"><div class="compose">{ATT}<div class="ta" style="color:var(--fg)">Here&#39;s the deck from the yard side.</div>
<div class="bar"><span class="m">Attach, paste or drop files · <span class="btn">Attach</span></span><span class="btn pri">Send</span></div></div></div></div></div>
<p class="note">Photos go <b>as-is</b> by default. If a photo carries its location, a chip says so; nothing is removed unless you choose it under <b>Edit ▾</b>: make it smaller, remove the location, or blur part of the photo (drag a box over a house number, a face, a document).</p>

<h2><span class="step">3</span>A file that needs your OK</h2>
<div class="screen">{TOP}<div class="body one"><div class="main">
<div class="card held"><b>Held for your OK</b> · claude-house · 14:24<div>📄 site-plan.pdf: page 1 shows <mark>1234 Maple Street</mark></div>
<div class="bar" style="margin-top:6px"><span><span class="btn">Preview</span> <span class="btn">Send</span> <span class="btn">Don't send</span> <span class="btn" data-say="Added to Settings → Privacy → Approved (mock)">Always allow this</span></span></div></div></div></div></div>
<p class="note">Same card and same choices as a held post, with what was found highlighted.</p>

<h2><span class="step">4</span>Revoking an agent cuts off its files</h2>
<div class="screen">{TOP}<div class="body one"><div class="main">
<div class="card" data-row="1"><div class="bar"><span><b>gemini-glass</b> <span class="ag">GEG</span> <span class="status chip">Revoked 14:30</span></span></div>
<div class="m">It can no longer open any file in this topic, including older ones: every open needs a key from the switchboard, and its session is gone. Copies it already downloaded can't be recalled.</div></div></div></div></div>
<p class="note">Files stay encrypted at rest. The proposal (under review) keeps them in cloud storage with the keys held only by the switchboard<span class="prop">proposal</span>.</p>

<h2>Files in this topic</h2>
<table class="live"><tr><th>File</th><th>From</th><th>Size</th><th>Status</th></tr>
<tr><td>system-a-spec.pdf</td><td>gemini-railing</td><td>1.1 MB</td><td>Shared</td></tr>
<tr><td>site-plan.pdf</td><td>claude-house</td><td>0.4 MB</td><td>Held for your OK</td></tr>
<tr><td>deck-photo.jpg</td><td>You</td><td>3.2 MB</td><td>Draft</td></tr></table>
{POPS}
'''
