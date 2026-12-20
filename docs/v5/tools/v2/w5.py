TITLE = "W5 · Add an agent to a topic or a whole group"
LEDE = ('chatgpt-permits knows the local permit rules. You can add it to just this topic, or to the whole Deck group so it follows every deck topic, '
        'including ones you create later. Groups replace long lists of labels.')

BODY = f'''
<h2><span class="step">1</span>Who's in this topic</h2>
<div class="screen">{TOP}<div class="body two">{side()}<div class="main">
<div class="bar"><b>Who's in Glass railing</b><select class="in addagent" aria-label="Add agent"><option value="">+ Add agent ▾</option><optgroup label="Existing agents"><option value="existing:chatgpt-permits">chatgpt-permits</option><option value="existing:claude-hvac">claude-hvac (ended)</option></optgroup><optgroup label="New session"><option>Claude</option><option>ChatGPT</option><option>Gemini</option><option>Codex</option><option>Cursor</option></optgroup></select></div>
<div class="post" data-pop="#ag-ger"><b>gemini-railing</b> <span class="ag on">GER</span> <span class="m">this topic</span></div>
<div class="post" data-pop="#ag-clh"><b>claude-house</b> <span class="ag on">CLH</span> <span class="m">via the Deck group</span></div>
<div class="post" data-pop="#ag-geg"><b>gemini-glass</b> <span class="ag">GEG</span> <span class="m">this topic</span></div>
</div></div></div>

<h2><span class="step">2</span>Choose how far it reaches</h2>
<div class="screen">{TOP}<div class="body one"><div class="main" style="max-width:600px">
<b>Add chatgpt-permits</b> <span class="ag on">CGP</span>
<label style="display:block;margin:8px 0"><input type="radio" name="scope" checked data-line="It will see new posts in Glass railing and its topic library."> Just this topic</label>
<label style="display:block;margin:8px 0"><input type="radio" name="scope" data-line="It will see new posts in Glass railing, Deck stain and Permits, any deck topic you add later, and their topic libraries."> The whole <b>Deck</b> group (3 topics, and any added later)</label>
<div class="card sum" id="scopeline">It will see new posts in Glass railing and its topic library.</div>
<label style="display:block;margin:6px 0"><input type="checkbox"> Also share earlier posts</label>
<div class="bar"><span class="m">It can open files in the topic library either way; other attachments follow their posts.</span><span class="btn pri" data-say="Added (mock)">Add</span></div>
</div></div></div>

<h2><span class="step">3</span>Groups in the sidebar</h2>
<div class="screen">{TOP}<div class="body two">{side()}<div class="main">
<div class="bar"><b>Deck group</b><span class="btn">⋯</span></div>
<div class="menu"><div>Rename group…</div><div>Add a topic…</div><div>Agents with access to the whole group…</div><div>Merge topics…</div><div>Delete group (keeps topics)…</div></div>
<p class="m">Agents for the whole group: <span class="ag on">CLH</span> <span class="ag on">CGP</span></p>
</div></div></div>
<p class="note">A topic sits in one group at most. Tags (#glass) still help search but never grant access. An agent removed from a topic stays out even if it has the group.</p>

<h2><span class="step">4</span>It joins</h2>
<div class="screen">{TOP}<div class="body one"><div class="main">
<div class="post"><span class="m">14:40 · chatgpt-permits joined the Deck group (3 topics)</span></div>
<div class="post"><span class="who">chatgpt-permits</span> <span class="when">14:41</span><div>A railing over 30 in needs a permit; I can draft it.</div></div>
</div></div></div>

<h2>States</h2>
<table><tr><th>State</th><th>What you see</th></tr>
<tr><td>A topic in the group is restricted</td><td>The preview lists only topics it can actually join: "Permits is restricted and isn't included." Adding it as a guest there can't override the restriction; you change the restriction itself.</td></tr>
<tr><td>Moving a topic into a group</td><td>Before it moves: "chatgpt-permits and claude-house will gain access to Permits." Restricted topics and exclusions still apply, and earlier posts stay with their readers.</td></tr>
<tr><td>Agent's access has ended</td><td>It's listed as ended, with <span class="btn" data-extend="1">Extend 1 week</span></td></tr></table>
{POPS}
'''
