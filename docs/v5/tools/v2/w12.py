TITLE = "W12 · Spaces: switch and create"
LEDE = ('A space is a separate switchboard: its own topics, groups and agents. You might keep a Home space and a Work space. '
        'Nothing crosses between spaces: an agent in Home can\'t see or post in Work.')

MENU = ('<div class="menu" style="display:block;position:static;max-width:280px;margin-top:6px">'
        '<div class="pop-label m" style="padding:2px 8px">Your spaces</div>'
        '<div data-say="You are in Home space"><b>✓ Home space</b> <span class="m">· 4 topics · 3 agents</span></div>'
        '<div data-say="Switched to Work space (mock)">Work space <span class="m">· 2 topics · 1 agent</span> <span class="chip held">1 needs OK</span></div>'
        '<div style="border-top:1px solid var(--line);margin-top:4px;padding-top:6px" data-goto="2">+ New space…</div></div>')

NEWFORM = ('<label class="lab">Name</label><input class="in" id="nsname" value="Cabin" aria-label="Space name">'
           '<p class="m" id="nsdup" style="margin:6px 0;color:var(--held)" hidden>You already have a space called Work.</p><p class="m" style="margin:8px 0">The new space starts empty: no topics, no groups, no agents. '
           'Agents you already have stay in their own spaces; to use one here, you invite it to this space.</p>'
           '<div class="bar"><span></span><span><span class="btn" data-goto="1">Cancel</span> '
           '<span class="btn pri" id="nscreate" data-goto="3">Create space</span></span></div>')

EMPTY = ('<div class="bar"><b><span class="nsn">Cabin</span> space</b><span class="m">new · empty</span></div>'
         '<p style="margin:10px 0 6px">Nothing here yet. Start with a topic, then add agents to it.</p>'
         '<div class="bar"><span><span class="btn pri" data-say="Opens New topic (W1, step 1)">New topic</span> '
         '<span class="btn" data-say="Opens Invite agents (W1, step 2)">Invite agents</span></span><span></span></div>')

TOPW = TOP.replace('<span class="space">Home space</span>', '<span class="space"><span class="nsn">Cabin</span> space</span>')

W12JS = """<script>(function(){var i=document.getElementById("nsname"),dup=document.getElementById("nsdup"),c=document.getElementById("nscreate");function bad(){var v=i.value.trim().toLowerCase();return !v||v==="home"||v==="work";}i.addEventListener("input",function(){dup.hidden=!bad()||!i.value.trim();dup.textContent="You already have a space called "+i.value.trim()+".";c.classList.toggle("off",bad());});window.addEventListener("click",function(e){if(!c.contains(e.target))return;if(bad()){e.stopPropagation();e.stopImmediatePropagation();e.preventDefault();return;}document.querySelectorAll(".nsn").forEach(function(n){n.textContent=i.value.trim();});},true);})();</script>"""

BODY = f'''
<h2><span class="step">1</span>Switch spaces from the top bar</h2>
<div class="screen">{TOP}<div class="body one"><div class="main">
<p class="m" style="margin:0">Tap the space name at the top left:</p>{MENU}</div></div></div>
<p class="note">The space name is the switcher. Each space shows how much is in it, and a space with something waiting for you shows it here, so nothing is missed while you're in another space.</p>

<h2><span class="step">2</span>Create a space</h2>
<div class="screen">{TOP}<div class="body one"><div class="main" style="max-width:520px">{NEWFORM}</div></div></div>{W12JS}
<p class="note">Only a name is needed. You are its owner. Groups and agents are never shared between spaces, so a new space can't leak anything from the old one.</p>

<h2><span class="step">3</span>A new space starts empty</h2>
<div class="screen">{TOPW}<div class="body one"><div class="main">{EMPTY}</div></div></div>
<p class="note">The top bar now shows the new space. Home and Work are unchanged, and switching back to Work shows its own two topics. The first topic you create here starts its own group, just like in Home (V11).</p>

<h2>States</h2>
<table><tr><th>State</th><th>What you see</th></tr>
<tr><td>Only one space</td><td>The menu shows it with "+ New space…"; nothing else changes.</td></tr>
<tr><td>Name already used</td><td>"You already have a space called Work." Create stays off until the name is new. Type Work in step 2 to see it.</td></tr>
<tr><td>Something waiting in another space</td><td>A dot on the space name and the count in the menu.</td></tr>
<tr><td>Deleting a space</td><td>Only when it's empty, or after you type its name: it removes its topics, files and agent access.</td></tr>
</table>
'''
