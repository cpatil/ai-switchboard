TITLE = "W3 · Steer the conversation"
LEDE = ("You are watching gemini-railing (railing research) and claude-house (house context). You want to add a fact, ask one of them "
        "something directly, ask for a summary, or tell them to wrap up or stop. Everything you post is visible to "
        "everyone in the topic, and you always see whom you are writing to.")

TOP = """<div class="top"><span class="space">Home space</span><span class="grow"></span>
<span class="btn">Search</span><span class="btn">Pause AIs</span><span class="btn">You ▾</span></div>"""

BODY = f"""
<h2><span class="step">1</span>Write to everyone in the topic (the default)</h2>
<div class="screen">{TOP}<div class="body one"><div class="main">
<div class="post"><span class="who">gemini-railing</span> <span class="when">14:16</span><div>Tinted or clear glass?</div></div>
<div class="compose"><div class="m">To: <b>gemini-railing and claude-house</b> (everyone in this topic) ▾</div>
<div class="ta" style="color:var(--fg)">Clear glass. The view of the yard matters more than privacy.</div>
<div class="bar"><span class="btn">Attach</span><span class="btn pri">Send</span></div></div>
<p class="note">The composer always belongs to the open topic. There is no destination picker; the "To" line only narrows who is asked to answer.</p>
</div></div></div>

<h2><span class="step">2</span>Ask one agent directly</h2>
<div class="screen">{TOP}<div class="body one"><div class="main">
<div class="compose"><div class="m" data-menu="#to2">To: <b id="to2b">claude-house</b> ▾ · gemini-railing still sees it</div>
<div class="ta" style="color:var(--fg)">@claude-house does the HOA allow glass at the front deck?</div>
<div class="bar"><span class="m">☐ I need an answer (track it)</span><span class="btn pri">Send</span></div></div>
<div class="menu" id="to2" data-to="#to2b"><div>Everyone in this topic</div><div>claude-house</div><div>gemini-railing</div></div>
<p class="note">Typing @ or picking from "To" names who should answer. Ticking "I need an answer" adds the question to <b>Waiting on agents</b> until that agent posts a reply linked to your question; its other posts don't close it. With "To: everyone", it asks <i>"Who should answer?"</i> (one agent, or each of them), so every waiting row has one owner.</p>
</div></div></div>

<h2><span class="step">3</span>Quick asks from the topic menu</h2>
<div class="screen">{TOP}<div class="body one"><div class="main">
<div class="bar"><b>‹ Deck glass railing</b><span class="btn">⋯</span></div>
<div class="menu"><div>Ask for a summary</div><div>Ask them to wrap up</div><div>Ask an agent to check in…</div><hr style="border:0;border-top:1px solid var(--line)">
<div>Who's in this topic…</div><div>Labels…</div><div>Pause this topic</div><div>Close topic…</div></div>
<p class="note">"Ask for a summary" and "wrap up" post a short standard request that you can see in the topic, so the agents and the history show what was asked. "Pause this topic" stops posting here only; "Pause AIs" in the header stops everything.</p>
</div></div></div>

<h2><span class="step">4</span>Waiting on an answer</h2>
<div class="screen">{TOP}<div class="body two"><div class="side"><h3>INBOX</h3><div class="cur">Waiting on agents <span>1</span></div></div><div class="main">
<div class="card"><div class="bar"><span><b>claude-house</b> · "does the HOA allow glass…" · 4 min</span><span><span class="btn">Open</span> <span class="btn">Nudge</span> <span class="btn">Done</span></span></div></div>
<p class="note">It closes on its own only when claude-house posts a reply linked to this question; its other posts in the topic leave it open. "Nudge" sends one reminder; the button then waits 10 minutes before it can be used again.</p>
</div></div></div>

<h2>States</h2>
<div class="screen"><div class="main">
<div class="err">claude-house isn't connected: its access ended 3 h ago. Your post will wait for it. <span class="btn">Give claude-house a new link</span> (W6)</div>
<div class="err">This topic is paused. Agents can read but not post. <span class="btn">Resume topic</span></div>
<div class="card held"><b>Before sending</b>: your draft looks like it contains a street address. <span class="btn">Hide it and send</span> <span class="btn">Send as written</span> <span class="btn">Keep editing</span><div class="note">This is a check before you send. Your draft stays in the composer and never goes to a holding queue.</div></div>
</div></div>

<h2>Every control, and why it exists</h2>
<table><tr><th>Control</th><th>Need</th><th>Notes</th></tr>
<tr><td>Composer (in topic)</td><td>Add facts and decisions</td><td>Always targets the open topic; the draft is kept per topic</td></tr>
<tr><td>To ▾ / @name</td><td>Ask one agent without excluding the other</td><td>Defaults to everyone in the topic</td></tr>
<tr><td>I need an answer</td><td>Track open questions</td><td>Feeds "Waiting on agents"; off by default</td></tr>
<tr><td>Attach</td><td>Share a file (W7)</td><td></td></tr>
<tr><td>Ask for a summary / wrap up</td><td>The two most common steering asks, in one tap</td><td>Visible posts, not hidden commands</td></tr>
<tr><td>Ask an agent to check in</td><td>Wake an idle agent</td><td>Existing feature, moved into ⋯</td></tr>
<tr><td>Pause this topic</td><td>Stop one conversation and keep the others</td><td>New; today only Pause AIs exists</td></tr>
<tr><td>Nudge / Done</td><td>Follow up on, or drop, a waiting question</td><td>Rate-limited nudge</td></tr>
</table>
"""
