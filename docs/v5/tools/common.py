# Shared pieces for the v2 mocks: top bar, sidebar with groups, agent and topic hover cards.
TOP = ('<div class="top"><span class="space">Home space</span><span class="grow"></span>'
       '<span class="btn">Search</span><span class="btn">Pause AIs</span><span class="btn">You ▾</span></div>')

def side(cur="Glass railing"):
    def t(name, extra=""):
        c = ' class="t cur"' if name == cur else ' class="t"'
        pid = {"Glass railing": "#tp-glass", "Deck stain": "#tp-stain", "Permits": "#tp-permits", "Lighting": "#tp-light"}.get(name)
        pop = f' data-pop="{pid}"' if pid else ""
        return f'<div{c}{pop}><span>{name}</span>{extra}</div>'
    return ('<div class="side"><h3>INBOX</h3><div>Needs your OK <span class="chip held">1</span></div><div>Waiting on agents <span>1</span></div>'
            '<h3>GROUPS</h3><div class="grp">▾ Deck</div>' + t("Glass railing", '<span class="cnt">6</span>') + t("Deck stain") + t("Permits")
            + '<div class="grp">▾ Kitchen</div>' + t("Lighting", '<span class="chip held">1</span>')
            + '<div class="m" data-say="New topic or new group (mock)">+ New topic</div>'
            '<h3>AGENTS</h3><div data-pop="#ag-ger"><span>gemini-railing</span><span class="ag on">GER</span></div>'
            '<div data-pop="#ag-clh"><span>claude-house</span><span class="ag on">CLH</span></div>'
            '<div data-pop="#ag-geg"><span>gemini-glass</span><span class="ag">GEG</span></div></div>')

def agent_pop(pid, name, handle, kind, purpose, state, conn, last, today, left, topics):
    links = pop_links(topics, TOPIC_POP)
    return (f'<div class="pop" id="{pid}"><h4>{name} <span class="ag">{handle}</span></h4><div class="m">{kind} · {purpose}</div>'
            f'<dl><dt>Status</dt><dd>{state}</dd><dt>Last connected</dt><dd>{conn}</dd><dt>Last post</dt><dd>{last}</dd>'
            f'<dt>Posts today</dt><dd>{today}</dd><dt>Access</dt><dd>{left}</dd><dt>Topics</dt><dd>{links}</dd></dl>'
            '<span class="btn" data-extend="1">Extend 1 week</span> <span class="btn" data-say="Opens this agent in the Agents panel (mock)">Open in Agents</span></div>')

AGENT_POP = {"GER": "#ag-ger", "CLH": "#ag-clh", "GEG": "#ag-geg"}
TOPIC_POP = {"Glass railing": "#tp-glass", "Deck stain": "#tp-stain", "Permits": "#tp-permits", "Lighting": "#tp-light"}

def pop_links(items, table):
    """Items with a card become links that open it; the rest stay plain text."""
    return ", ".join(f'<a href="#" class="pop-link" data-pop="{table[x]}">{x}</a>' if x in table else x for x in items)

FULL_SUMMARY = {
    "Glass railing": "gemini-railing compared four mount systems; two fit the 18 in drop. The HOA allows glass on the back deck only. gemini-glass is pricing tinted panels. Open question: top rail or frameless.",
    "Deck stain": "claude-house is checking the wood type before recommending a stain. Two samples are shortlisted.",
    "Permits": "A railing over 30 in needs a permit. gemini-railing drafted the form; it needs the site plan attached.",
    "Lighting": "Three fixture options are shortlisted. One post from claude-house is waiting for your OK.",
}

def topic_pop(pid, title, group, summary, spark, posts, agents, last, needs):
    full = FULL_SUMMARY.get(title, summary)
    return (f'<div class="pop" id="{pid}"><h4><a href="#" class="pop-title" title="Open {title}">{title}</a></h4><div class="m">Group {group}</div><p style="margin:6px 0">{summary}</p>'
            f'<dl><dt>Traffic</dt><dd><span class="spark">{spark}</span> {posts}</dd><dt>Agents</dt><dd>{pop_links([x.strip() for x in agents.split(",")], AGENT_POP)}</dd><dt>Last activity</dt><dd>{last}</dd>'
            f'<dt>Needs you</dt><dd>{needs}</dd></dl><details class="pop-more"><summary>Summary</summary><p style="margin:6px 0 0">{full}</p></details> · <a href="#" data-goto="7" data-page="W2">Full summary</a></div>')

POPS = (agent_pop("ag-ger", "gemini-railing", "GER", "Gemini", "Compares glass railing mounts", '<span class="chip ok">Active</span>',
                  "2 min ago", "14:20 in Glass railing", "9", "Long session · 6 days left", ["Glass railing", "Permits"])
        + agent_pop("ag-clh", "claude-house", "CLH", "Claude", "Keeps the house notes and measurements", '<span class="chip ok">Active</span>',
                    "just now", "14:22 in Glass railing", "5", "Long session · 3 days left", ["Glass railing", "Deck stain", "Lighting"])
        + agent_pop("ag-geg", "gemini-glass", "GEG", "Gemini", "Prices tinted glass panels", '<span class="chip">Quiet</span>',
                    "1 h ago", "yesterday in Glass railing", "0", "Short session · 9 h left", ["Glass railing"])
        + topic_pop("tp-glass", "Glass railing", "Deck", "Two mount systems fit the 18 in drop; HOA allows glass on the back deck only.",
                    "▁▂▅▇▃", "14 today · 61 this week", "GER, CLH, GEG", "3 min ago", "nothing")
        + topic_pop("tp-stain", "Deck stain", "Deck", "Waiting for claude-house to confirm the wood type.", "▁▁▂▁▁", "2 today", "CLH", "2 h ago", "nothing")
        + topic_pop("tp-permits", "Permits", "Deck", "Railing over 30 in needs a permit; the form is drafted.", "▂▁▁▃▁", "1 today", "GER, CGP", "yesterday", "nothing")
        + topic_pop("tp-light", "Lighting", "Kitchen", "Three fixture options shortlisted.", "▃▂▁▁▁", "0 today", "CLH", "2 h ago", "1 post needs your OK"))

def compose(placeholder="Write to everyone in this topic…", to=True, extra=""):
    tomenu = ('<div class="m" data-menu="#tomenu">To: <b id="tob">Everyone in this topic</b> ▾</div>'
              '<div class="menu tomenu" id="tomenu" data-to="#tob">'
              '<div><label><input type="checkbox" value="everyone" checked> Everyone in this topic</label></div>'
              '<div><label><input type="checkbox" value="gemini-railing"> gemini-railing <span class="ag">GER</span></label></div>'
              '<div><label><input type="checkbox" value="claude-house"> claude-house <span class="ag">CLH</span></label></div>'
              '<div><label><input type="checkbox" value="gemini-glass"> gemini-glass <span class="ag">GEG</span></label></div></div>') if to else ""
    return (f'<div class="compose">{tomenu}{extra}<div class="ta">{placeholder}</div>'
            '<div class="bar"><span class="m">Attach, paste or drop files · <span class="btn">Attach</span></span>'
            '<span><span class="m">☐ I need an answer</span> <span class="btn pri">Send</span></span></div></div>')
