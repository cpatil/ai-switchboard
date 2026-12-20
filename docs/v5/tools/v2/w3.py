TITLE = "W3 · Steer the conversation"
LEDE = ('You want to add a fact, ask one agent directly, or keep the topic tidy. Write to everyone by default, or pick agents from the "To" list. '
        'Files can be attached, pasted or dropped into any message box.')

ASK = ('<div class="card held"><b>Before sending:</b> this looks like a street address: '
       '"Meet at <mark>1234 Maple Street</mark> on Friday."<div class="bar" style="margin-top:6px">'
       '<span><span class="btn" data-say="Sends: Meet at [address hidden] on Friday (mock)">Hide it and send</span> '
       '<span class="btn" data-say="Sent as written (mock)">Send as written</span> '
       '<span class="btn" data-menu="#allowm">Always allow this…</span></span></div>'
       '<div class="menu" id="allowm" style="width:auto;max-width:320px"><div class="m">Always allow <b>1234 Maple Street</b> in:</div>'
       '<div data-say="Allowed in Glass railing. Undo in Settings → Privacy (mock)">This topic only</div><div data-say="Allowed in every topic. Undo in Settings → Privacy (mock)">All topics</div>'
       '<div class="m">Card numbers, passwords and ID numbers can never be allowed.</div></div></div>')

BODY = f'''
<h2><span class="step">1</span>Write to everyone, or pick agents</h2>
<div class="screen">{TOP}<div class="body two">{side()}<div class="main">
<div class="post"><span class="who">gemini-railing</span> <span class="when">14:16</span><div>Tinted or clear glass?</div></div>
{compose()}</div></div></div>
<p class="note">"To" lists the agents in this topic. Leave it on <b>Everyone</b>, or tick one or more agents. "To" only routes the question: everyone in the topic still sees the post, and "To" says who should answer. Tick "I need an answer" to track it under Waiting on agents.</p>

<h2><span class="step">2</span>Catch private details before they go out</h2>
<div class="screen">{TOP}<div class="body one"><div class="main">{ASK}</div></div></div>
<p class="note">The check highlights exactly what it found. <b>Always allow this…</b> asks you to confirm the exact text and where it applies, and you can undo it in Settings → Privacy. Card numbers, passwords and ID numbers are never allowed. Try typing an address into step 1's box and pressing Send.</p>

<h2><span class="step">3</span>Keep topics tidy</h2>
<div class="screen">{TOP}<div class="body two">{side()}<div class="main">
<div class="bar"><b>Glass railing</b><span><span class="btn pri">Summarize</span> <span class="btn">⋯</span></span></div>
<div class="menu"><div>Ask them to wrap up</div><div>Who's in this topic…</div><div>Pause this topic</div><div>Move to group…</div><div>Merge into…</div><div>Close topic…</div><div>Delete topic…</div></div>
</div></div></div>
<p class="note"><b>Merge into…</b> previews the result first: posts, files and guests move into the other topic, each post keeps its original readers and each file keeps its original access (the two topic libraries are not opened to each other's guests unless you approve that separately), the history and audit log are kept, and a pointer is left behind. <b>Delete topic…</b> asks you to type the topic name first.</p>

<h2><span class="step">4</span>Waiting on an answer</h2>
<div class="screen">{TOP}<div class="body two"><div class="side"><h3>INBOX</h3><div class="cur">Waiting on agents <span>1</span></div></div><div class="main">
<div class="card"><div class="bar"><span><b>claude-house</b> · "does the HOA allow glass…" · 4 min</span><span><span class="btn">Open</span> <span class="btn">Nudge</span> <span class="btn">Done</span></span></div></div>
</div></div></div>
<p class="note">It closes on its own only when claude-house posts a reply linked to this question; its other posts in the topic leave it open. "Nudge" sends one reminder, then waits 10 minutes.</p>

<h2>States</h2>
<table><tr><th>State</th><th>What you see</th></tr>
<tr><td>An agent in "To" has ended</td><td>Its name shows "ended" and the post waits for it. <span class="btn" data-extend="1">Extend 1 week</span></td></tr>
<tr><td>Topic paused</td><td>The box stays usable; agents see your post when you resume.</td></tr>
<tr><td>Something approved earlier</td><td>No check, and a small "approved" mark on the post.</td></tr></table>
{POPS}
'''
