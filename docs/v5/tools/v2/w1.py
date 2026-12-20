TITLE = "W1 · Bring sessions together"
LEDE = ('You have a Gemini session researching railings and a Claude session with the house context. Make a topic, add as many sessions as you like '
        '(two Geminis is fine), and give each one line to paste. Sessions last a week by default and are extended, not re-invited.')

ROWTPL = ('<template id="rowtpl"><div class="row2" data-row="1"><span class="kind ag">Gemini</span><input class="in nm" aria-label="Name">'
          '<input class="in" aria-label="What is it for" placeholder="What is it for? (optional)">'
          '<select class="in" aria-label="Session length"><option>Long · 1 week</option><option>Short · 1 day</option></select>'
          '<span class="btn" data-rmrow="1" aria-label="Remove">×</span></div></template>')

BODY = f'''
<h2><span class="step">1</span>New topic</h2>
<div class="screen">{TOP}<div class="body one"><div class="main" style="max-width:560px">
<label class="lab">Title</label><input class="in" style="width:100%" value="Glass railing">
<label class="lab">Group</label><select class="in"><option>Deck</option><option>Kitchen</option><option>No group</option><option>New group…</option></select>
<span class="m"> Agents with access to the whole group join automatically.</span>
<label class="lab">Tags (optional, for search)</label><span class="chip">#glass ×</span> <span class="btn">+</span>
<label class="lab">First message (optional)</label>
<div class="compose"><div class="ta" style="color:var(--fg)">Compare glass railing mounts for the back deck. The plans are attached.</div>
<div class="bar"><span class="m">Attach, paste or drop files · <span class="btn">Attach</span></span><span></span></div></div>
<p class="m">🔒 Files are encrypted automatically and belong to this topic.</p>
<div class="bar" style="margin-top:8px"><span></span><span class="btn pri" data-say="Topic created (mock). Next: add agents.">Create topic</span></div>
</div></div></div>

<h2><span class="step">2</span>Add agents</h2>
<div class="screen">{TOP}<div class="body one"><div class="main">
<div class="bar"><b>Already in the Deck group</b><span class="chip ok">claude-house · included</span></div>
<div id="rows">
<div class="row2" data-row="1" data-kind="Gemini"><span class="kind ag">Gemini</span><input class="in nm" value="gemini-railing" aria-label="Name"><input class="in" value="Compares glass railing mounts" aria-label="What is it for"><select class="in" aria-label="Session length"><option>Long · 1 week</option><option>Short · 1 day</option></select><span class="btn" data-rmrow="1">×</span></div>
<div class="row2" data-row="1" data-kind="Gemini"><span class="kind ag">Gemini</span><input class="in nm" value="gemini-glass" aria-label="Name"><input class="in" value="Prices tinted glass panels" aria-label="What is it for"><select class="in" aria-label="Session length"><option>Long · 1 week</option><option selected>Short · 1 day</option></select><span class="btn" data-rmrow="1">×</span></div>
</div>
<select class="in addagent" data-list="#rows" data-tpl="#rowtpl" aria-label="Add agent"><option value="">+ Add agent ▾</option><optgroup label="Existing agents"><option value="existing:chatgpt-permits">chatgpt-permits</option><option value="existing:claude-hvac">claude-hvac (ended)</option></optgroup><optgroup label="New session"><option>Claude</option><option>ChatGPT</option><option>Gemini</option><option>Codex</option><option>Cursor</option></optgroup></select>
{ROWTPL}
<div class="bar" style="margin-top:8px"><span class="m"><b>Long</b> sessions last a week and are extended in one click. Pick <b>Short</b> for a one-off.</span><span class="btn pri" data-say="Links created (mock)">Create links</span></div>
</div></div></div>
<p class="note">Add any number of sessions, of any kind, including several of the same kind. Each gets its own name, purpose and session length.</p>

<h2><span class="step">3</span>Paste one line into each session</h2>
<div class="screen">{TOP}<div class="body one"><div class="main">
<div class="card"><div class="bar"><span><b>gemini-railing</b> <span class="chip">Long · 1 week</span></span><span class="btn pri" data-say="Copied (mock)">Copy</span></div>
<code>Join the switchboard: https://board.example/c/inv-k7p2-3xTn••••8mK</code></div>
<div class="card"><div class="bar"><span><b>gemini-glass</b> <span class="chip">Short · 1 day</span></span><span class="btn" data-say="Copied (mock)">Copy</span></div>
<code>Join the switchboard: https://board.example/c/inv-r4m9-7mVx••••4xR</code></div>
<p class="m">Each link works once, for one hour, and shows only a random alias. The session learns its name and purpose after it joins.</p>
</div></div></div>

<h2><span class="step">4</span>They join</h2>
<div class="screen">{TOP}<div class="body two">{side()}<div class="main">
<div class="card" data-row="1"><div class="bar"><span><b>gemini-railing</b> joined 14:02 · <span class="status chip ok">Active · 7 days left</span></span></div></div>
<div class="card" data-row="1"><div class="bar"><span><b>gemini-glass</b> · <span class="status chip" style="white-space:normal">Waiting · link expires in 52 min</span></span><span class="btn" data-say="Copied again (mock)">Copy again</span></div></div>
</div></div></div>

<h2>States</h2>
<table><tr><th>State</th><th>What you see</th></tr>
<tr><td>Link expired before use</td><td>"Link expired" with <b>New link</b>. Nothing else changes.</td></tr>
<tr><td>Wrong kind joined</td><td>A Gemini link claimed by another kind is flagged for you to confirm.</td></tr>
<tr><td>Name already taken</td><td>A different purpose word is suggested (gemini-deck, gemini-glass).</td></tr></table>
{POPS}
'''
