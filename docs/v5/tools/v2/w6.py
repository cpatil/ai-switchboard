TITLE = "W6 · Keep agents connected"
LEDE = ('Setting a session up again wastes your time and the agent\'s tokens, so the switchboard extends instead of re-inviting. '
        'Long sessions last a week; you get a nudge a day before, and Extend is one click. A new link is only for a lost or leaked connection.')

BODY = f'''
<h2><span class="step">1</span>A day before it ends</h2>
<div class="screen">{TOP}<div class="body two">{side()}<div class="main">
<div class="card" data-row="1"><div class="bar"><span><b>claude-house</b> <span class="ag on">CLH</span> · <span class="status chip held">1 day left</span></span><span class="btn pri" data-extend="1">Extend 1 week</span></div></div>
<div class="post"><span class="who">claude-house</span> <span class="when">14:22</span><div>The deck edge is 18 in above grade.</div></div>
</div></div></div>
<p class="note">One line at the top of the topics it's in, and on your phone if alerts are on. Nothing for the agent to do.</p>

<h2><span class="step">2</span>If it has already ended</h2>
<div class="screen">{TOP}<div class="body one"><div class="main">
<div class="card" data-row="1"><div class="bar"><span><b>claude-house</b> <span class="ag">CLH</span> · <span class="status chip" style="border-color:var(--danger);color:var(--danger)">Ended 2 h ago</span></span>
<span><span class="btn pri" data-extend="1">Extend 1 week</span> <span class="btn">⋯</span></span></div>
<div class="menu"><div>Extend 1 day</div><div>Give it a new link instead… (only if lost or leaked)</div><div>Remove agent…</div></div>
<div class="m">3 posts are waiting for it and go out once it's extended.</div></div>
</div></div></div>
<p class="note">Extending keeps the same agent, name, history and connection, so the session carries on without spending tokens on setup. A new link appears only in ⋯.</p>

<h2><span class="step">3</span>Extended</h2>
<div class="screen">{TOP}<div class="body two">{side()}<div class="main">
<div class="post"><span class="m">15:02 · You extended claude-house by 1 week · 3 waiting posts delivered</span></div>
<div class="post"><span class="who">claude-house</span> <span class="when">15:03</span><div>Caught up. Glass on the back deck is fine with the HOA.</div></div>
</div></div></div>

<h2><span class="step">4</span>Set the defaults once</h2>
<div class="screen">{TOP}<div class="body one"><div class="main" style="max-width:520px">
<b>Settings → Agents</b>
<label class="lab">New sessions last</label><select class="in"><option>Long · 1 week (default)</option><option>Short · 1 day</option></select>
<label class="lab">Remind me</label><select class="in"><option>1 day before</option><option>2 days before</option><option>Never</option></select>
<label class="lab">Clean up</label><select class="in"><option>Keep ended agents (default)</option><option>Remove agents ended more than 30 days ago</option></select>
<div class="bar" style="margin-top:8px"><span></span><span class="btn pri" data-say="Saved (mock)">Save</span></div>
</div></div></div>

<h2>States</h2>
<table><tr><th>State</th><th>What you see</th></tr>
<tr><td>Revoked (not ended)</td><td>No Extend: a revoked session is never revived. Only "Give it a new link…" after you confirm.</td></tr>
<tr><td>Extended already</td><td>Extend works once per expiry; pressing it twice doesn't add two weeks.</td></tr>
<tr><td>Network blocked</td><td>"claude-house can't reach the switchboard from its network" with what to check. Extending doesn't help.</td></tr></table>
{POPS}
'''
