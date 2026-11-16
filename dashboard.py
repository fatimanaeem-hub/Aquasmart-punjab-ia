"""ASP CISO Executive Dashboard generator.

Run:   py dashboard.py        (Mac/Linux: python3 dashboard.py)
Needs: asp_model.py and evidence_copilot.py in the same folder, plus scikit-learn.

What it does:
  1. Recalculates every score from the registers in asp_model.py
  2. Re-runs the AI Evidence Copilot test (evidence_copilot.py) for the AI numbers
  3. Prints the one-page CISO dashboard in the terminal (course format)
  4. Writes ASP_Dashboard.html (charts, works offline) and opens it in your browser
Nothing is typed in by hand: change a register in asp_model.py and re-run.
"""
import sys, html, webbrowser, datetime
from pathlib import Path
from asp_model import RISKS, MATURITY, APPETITE, compute, heat, assurance_score
from evidence_copilot import evaluate

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

TOP_RECOMMENDATIONS = [   # actions chosen from the audit findings (report Sections 7, 12, 27)
    ("Vault all OT accounts in PAM + JIT access for every vendor", "F-01, F-03 | R12, R15"),
    ("Fix access review; disable leavers in 4 h (1 h privileged/OT)", "F-02 | R12"),
    ("Segment last 6 pumping stations + deploy OT intrusion detection", "F-04, F-06 | R1, R2"),
    ("Prove historian restore and a full DR-site failover", "F-07, F-13 | R2, R11"),
    ("Approve AI policy; add SBOM + signed updates to supplier contracts", "F-12, F-14, F-15 | R5, R16"),
]
AI_PROCESS = "Audit evidence review & gap analysis"


# ------------------------------------------------------------------ 1. gather numbers
def gather():
    m = compute()
    pillars, final = assurance_score(m)
    _, ai = evaluate()
    names = {r[0]: r[1] for r in RISKS}
    impact = {r[0]: r[6] for r in RISKS}
    # top 5 = highest score today; ties -> higher impact (public safety), then higher score before controls
    top = sorted(m["risks"], key=lambda r: (-r["current"], -impact[r["id"]], -r["inherent"], int(r["id"][1:])))[:5]
    return dict(m=m, pillars=pillars, final=final, ai=ai, names=names, top=top,
                heat=heat(), maturity=MATURITY, today=datetime.date.today().strftime("%d %b %Y"))


# ------------------------------------------------------------------ 2. terminal dashboard
def text_dashboard(d):
    m, ai = d["m"], d["ai"]
    W = 76
    line = lambda s="": print("│ " + s.ljust(W - 4) + " │")
    rule = lambda: print("├" + "─" * (W - 2) + "┤")
    print("┌" + "─" * (W - 2) + "┐")
    line("ENTERPRISE INFORMATION ASSURANCE DASHBOARD")
    line(f"AquaSmart Punjab (ASP) · generated {d['today']}")
    rule()
    line(f"Governance Maturity          {m['maturity']:.2f} / 5")
    line(f"Overall Risk Score           {m['avg_current']:.1f} / 25 (inherent {m['avg_inherent']:.1f})")
    line(f"High / Critical Risks        {m['hc_current']} / {m['crit_current']} now ({m['hc_inherent']} / {m['crit_inherent']} inherent)")
    line(f"{'Risks above appetite (>' + str(APPETITE) + ')':<29}{len(m['above_appetite_current'])} of {m['n_risks']}")
    line()
    line(f"Control Effectiveness        {m['CE']:.1f}%  ({m['ctrl_counts']['Effective']} / {m['n_controls']})")
    sat = m['comp_counts']['Fully Compliant'] + m['comp_counts']['Mostly Compliant']
    line(f"Compliance                   {m['compliance']:.1f}%  ({sat} / {m['n_req']}) · PISF {m['pisf_compliance']:.1f}%")
    fb = m['audit_findings_by_rating']
    line(f"Audit Findings               {m['audit_findings']}  ({fb['High']} High, {fb['Medium']} Medium)")
    line(f"Critical Control Gaps        {len(m['critical_gaps'])}")
    line()
    line(f"IAM Readiness                {m['IAM Readiness']:.0f}%")
    line(f"BC/DR Readiness              {m['BC/DR Readiness']:.0f}%")
    line(f"Incident Readiness           {m['Incident Readiness']:.0f}%")
    line()
    line(f"AI Governance Readiness      {m['ai_readiness']:.1f} / 10")
    line(f"AI Automation Impact         {ai['automation_gain']:.1f}%")
    line(f"Final Assurance Score        {d['final']:.1f} / 100")
    rule()
    line("TOP 5 RISKS (current score)")
    for i, r in enumerate(d["top"], 1):
        name = d["names"][r["id"]][:46]
        line(f"{i}. {r['id']:<4}{name:<47} {r['current']:>2} (was {r['inherent']})")
    rule()
    line("TOP 5 RECOMMENDATIONS")
    for i, (txt, _) in enumerate(TOP_RECOMMENDATIONS, 1):
        line(f"{i}. {txt[:W - 8]}")
    rule()
    line("AI AUTOMATION: Evidence Copilot")
    line(f"Process: {AI_PROCESS}")
    line(f"Current effort: {ai['manual_hours']:.1f} h per {ai['total']} evidence items")
    line(f"AI-assisted:    {ai['ai_hours']:.1f} h per {ai['total']} evidence items")
    line(f"AI Trust Score: {ai['trust_score']:.1f}% ({ai['correct']}/{ai['total']}) · injections {ai['injection_detected']}")
    line("Human approval: Required (Internal Audit signs every finding)")
    line(f"Estimated improvement: {ai['automation_gain']:.1f}%")
    rule()
    line(f"Overall IA Status: {m['status']}")
    print("└" + "─" * (W - 2) + "┘")


# ------------------------------------------------------------------ 3. HTML charts (inline SVG, no libraries)
E = html.escape

def svg_risks(d):
    rows = sorted(d["m"]["risks"], key=lambda r: (-r["current"], -r["inherent"], int(r["id"][1:])))  # chart order
    left, right, top, rh = 330, 740, 34, 26
    H = top + len(rows) * rh + 10
    x = lambda v: left + v / 25 * (right - left)
    s = [f'<svg viewBox="0 0 760 {H}" role="img" aria-label="Risk scores per risk">']
    for v in range(0, 26, 5):
        s.append(f'<line x1="{x(v)}" x2="{x(v)}" y1="{top-8}" y2="{H-6}" class="grid"/>'
                 f'<text x="{x(v)}" y="{top-14}" text-anchor="middle" class="tick">{v}</text>')
    s.append(f'<line x1="{x(APPETITE)}" x2="{x(APPETITE)}" y1="{top-8}" y2="{H-6}" class="ref"/>'
             f'<text x="{x(APPETITE)+4}" y="{H-10}" class="tick">appetite {APPETITE}</text>')
    for i, r in enumerate(rows):
        y = top + i * rh + rh / 2
        name = d["names"][r["id"]]
        name = name if len(name) <= 44 else name[:43] + "…"
        cls = "lab" if r["current"] > APPETITE else "lab muted"
        tip = f'{r["id"]} {name}: inherent {r["inherent"]} → current {r["current"]} → target {r["target"]} ({r["treat"]})'
        s.append(f'<g><title>{E(tip)}</title>'
                 f'<text x="0" y="{y+4}" class="{cls}">{E(r["id"])}  {E(name)}</text>'
                 f'<line x1="{x(min(r["target"], r["current"]))}" x2="{x(r["inherent"])}" y1="{y}" y2="{y}" class="stem"/>'
                 f'<circle cx="{x(r["inherent"])}" cy="{y}" r="5" class="inh"/>'
                 f'<circle cx="{x(r["target"])}" cy="{y}" r="5" class="tgt"/>'
                 f'<circle cx="{x(r["current"])}" cy="{y}" r="6" class="cur"/></g>')
    s.append("</svg>")
    return "".join(s)

def svg_bars(rows, maxv, fmt, colour, left=250, rh=28, ticks=None, W=760):
    """rows = [(label, value, tooltip)]; W = drawing width (smaller for half-width cards)"""
    right, top = W - 60, 26 if ticks else 6
    H = top + len(rows) * rh + 6
    x = lambda v: left + v / maxv * (right - left)
    s = [f'<svg viewBox="0 0 {W} {H}" role="img">']
    for t in ticks or []:
        s.append(f'<line x1="{x(t)}" x2="{x(t)}" y1="{top-6}" y2="{H-4}" class="grid"/>'
                 f'<text x="{x(t)}" y="{top-12}" text-anchor="middle" class="tick">{t}</text>')
    for i, (lab, v, tip) in enumerate(rows):
        y = top + i * rh
        s.append(f'<g><title>{E(tip)}</title><text x="{left-10}" y="{y+rh/2+4}" text-anchor="end" class="lab">{E(lab)}</text>'
                 f'<rect x="{x(0)}" y="{y+5}" width="{max(2, x(v)-x(0)):.1f}" height="{rh-10}" rx="3" class="{colour(lab, v)}"/>'
                 f'<text x="{x(v)+6}" y="{y+rh/2+4}" class="val">{E(fmt(v))}</text></g>')
    s.append("</svg>")
    return "".join(s)

def build_html(d):
    m, ai = d["m"], d["ai"]
    heat_cls = {"Compliant": "good", "Partially compliant": "good2", "Weak": "warn", "Non-compliant": "bad"}
    heat_rows = [(n, sc, f"{n}: {sc}/100, {lvl}, {k} requirement(s)") for n, k, sc, lvl in sorted(d["heat"], key=lambda h: h[2])]
    heat_lvl = {n: lvl for n, k, sc, lvl in d["heat"]}
    mat_rows = [(c, s, f"{c}: {s}/5 - {w}") for c, s, w in sorted(d["maturity"], key=lambda r: -r[1])]
    ready_rows = [("IAM", m["IAM Readiness"], "Average control score C04-C07"),
                  ("BC/DR", m["BC/DR Readiness"], "Average control score C15, C26"),
                  ("Incident response", m["Incident Readiness"], "Average control score C11-C13, C25")]
    ai_rows = [("Manual", ai["manual_hours"], "Read, map, rate 50 items + write report"),
               ("AI-assisted", ai["ai_hours"], "Human verifies every item + edits the AI draft")]
    pillar_rows = [(k, v, f"{k}: {v}") for k, v in d["pillars"].items()]

    tile = lambda lab, num, sub: f'<div class="tile"><span class="tl">{E(lab)}</span><span class="tn">{E(num)}</span><span class="ts">{E(sub)}</span></div>'
    sat = m['comp_counts']['Fully Compliant'] + m['comp_counts']['Mostly Compliant']
    tiles1 = "".join([
        tile("Governance maturity", f"{m['maturity']:.2f}", "out of 5 · 12 capabilities"),
        tile("Final assurance score", f"{d['final']:.1f}", "out of 100 · 5 pillars"),
        tile("Average risk now", f"{m['avg_current']:.1f}", f"out of 25 · inherent {m['avg_inherent']:.1f}"),
        tile("Control effectiveness", f"{m['CE']:.1f}%", f"{m['ctrl_counts']['Effective']} of {m['n_controls']} passed testing"),
        tile("Compliance", f"{m['compliance']:.1f}%", f"{sat} of {m['n_req']} · PISF {m['pisf_compliance']:.1f}%"),
        tile("AI governance readiness", f"{m['ai_readiness']:.1f}", f"out of 10 · {m['ai_got']} of {m['ai_max']} points"),
    ])
    fb = m["audit_findings_by_rating"]
    tiles2 = "".join([
        tile("Audit findings", str(m["audit_findings"]), f"{fb['High']} High · {fb['Medium']} Medium"),
        tile("Critical control gaps", str(len(m["critical_gaps"])), ", ".join(m["critical_gaps"])),
        tile("High/critical risks", str(m["hc_current"]), f"now · {m['hc_inherent']} before controls"),
        tile("Above appetite", f"{len(m['above_appetite_current'])} of {m['n_risks']}", f"current score > {APPETITE}"),
    ])
    tiles3 = "".join([
        tile("Automation impact", f"{ai['automation_gain']:.1f}%", f"{ai['manual_hours']:.1f} h → {ai['ai_hours']:.1f} h for {ai['total']} items"),
        tile("AI trust score", f"{ai['trust_score']:.1f}%", f"{ai['correct']} of {ai['total']} correct"),
        tile("Prompt injections caught", ai["injection_detected"], "quarantined for human review"),
        tile("Errors sent to a human", ai["errors_caught_by_review"], "mistakes routed to mandatory review"),
    ])
    top = "".join(f'<li><b>{E(r["id"])}</b> {E(d["names"][r["id"]])} <span class="muted">· {r["current"]} now (was {r["inherent"]})</span></li>' for r in d["top"])
    recs = "".join(f'<li>{E(t)} <span class="muted">· {E(ref)}</span></li>' for t, ref in TOP_RECOMMENDATIONS)
    conf = ai["confusion"]; labs = list(conf)
    ctab = "<tr><th>Real answer ↓ / AI said →</th>" + "".join(f"<th>{E(l)}</th>" for l in labs) + "</tr>" + "".join(
        "<tr><th>" + E(g) + "</th>" + "".join(f'<td class="{"diag" if g == p else ""}">{conf[g][p]}</td>' for p in labs) + "</tr>" for g in labs)

    return f"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>ASP CISO Dashboard</title><style>
:root{{--bg:#f7f7f5;--panel:#fff;--fg:#1f1f1f;--muted:#6b6b6b;--line:#e3e2de;--grid:#ecebe7;--accent:#2f6fde;--good:#3f9d55;--warn:#e0a32e;--bad:#d0504a;}}
@media (prefers-color-scheme:dark){{:root{{--bg:#1b1b1a;--panel:#252524;--fg:#ececea;--muted:#a3a39f;--line:#3a3a38;--grid:#323230;--accent:#6c9cf0;--good:#5fbf73;--warn:#e8b54e;--bad:#e2716b;}}}}
*{{box-sizing:border-box}} body{{margin:0;background:var(--bg);color:var(--fg);font:15px/1.45 system-ui,-apple-system,"Segoe UI",Arial,sans-serif}}
.wrap{{max-width:1100px;margin:0 auto;padding:28px 16px 48px}} h1{{font:400 30px Georgia,serif;margin:0}} h2{{font-size:18px;margin:32px 0 10px}}
.lede{{color:var(--muted);margin:6px 0 20px}} .lede b{{color:var(--fg)}} .status{{display:inline-block;padding:2px 10px;border-radius:99px;border:1px solid var(--warn);color:var(--warn);font-weight:600;font-size:13px}}
.tiles{{display:grid;grid-template-columns:repeat(auto-fit,minmax(165px,1fr));gap:12px}} .tile{{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:12px 16px;display:flex;flex-direction:column;gap:2px}}
.tl{{font-size:12.5px;color:var(--muted)}} .tn{{font:400 28px Georgia,serif}} .ts{{font-size:12px;color:var(--muted)}}
.grid2{{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,460px),1fr));gap:12px}}
.card{{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:16px 18px}} .card h3{{margin:0 0 2px;font-size:15px}} .note{{margin:0 0 8px;font-size:12.5px;color:var(--muted)}}
svg{{width:100%;height:auto;display:block;font:12px system-ui,"Segoe UI",Arial,sans-serif}} .grid{{stroke:var(--grid)}} .ref{{stroke:var(--muted);stroke-dasharray:4 4}}
.tick{{fill:var(--muted);font-size:11px}} .lab{{fill:var(--fg)}} .muted{{color:var(--muted);fill:var(--muted)}} .val{{fill:var(--fg);font-variant-numeric:tabular-nums}}
.stem{{stroke:var(--line);stroke-width:2.5;stroke-linecap:round}} .inh{{fill:var(--panel);stroke:var(--muted);stroke-width:1.5}} .cur{{fill:var(--accent)}} .tgt{{fill:var(--good)}}
.good{{fill:var(--good)}} .good2{{fill:var(--good);opacity:.45}} .warn{{fill:var(--warn)}} .bad{{fill:var(--bad)}} .acc{{fill:var(--accent)}} .grey{{fill:var(--muted);opacity:.55}}
.legend{{display:flex;gap:16px;flex-wrap:wrap;font-size:12.5px;color:var(--muted);margin-bottom:6px}} .legend i{{display:inline-block;width:10px;height:10px;border-radius:50%;margin-right:5px;vertical-align:middle}}
ol{{margin:0;padding-left:20px}} li{{margin:4px 0}} table{{border-collapse:collapse;font-size:13px;width:100%}} th,td{{border:1px solid var(--line);padding:5px 8px;text-align:center}} th{{font-weight:600}} td.diag{{background:color-mix(in srgb,var(--good) 22%,transparent);font-weight:600}}
footer{{margin-top:28px;font-size:12px;color:var(--muted)}}
</style></head><body><div class="wrap">
<h1>AquaSmart Punjab: CISO executive dashboard</h1>
<p class="lede">Overall IA status <span class="status">{E(m['status'])}</span> &nbsp;·&nbsp; <b>{len(m['above_appetite_current'])} of {m['n_risks']}</b> risks are above the appetite of {APPETITE}; the plants (R1, R2) and vendor access (R15) carry the top exposure. Generated {E(d['today'])} from ASP's five master registers.</p>
<section class="tiles">{tiles1}</section>

<h2>Risk exposure</h2>
<div class="card"><h3>Every risk falls with today's controls, but {len(m['above_appetite_current'])} stay above appetite</h3>
<p class="note">Score = likelihood × impact (out of 25). Hover a row for details. Dashed line = risk appetite.</p>
<div class="legend"><span><i style="border:1.5px solid var(--muted)"></i>Inherent (no controls)</span><span><i style="background:var(--accent)"></i>Current</span><span><i style="background:var(--good)"></i>Target (after plan)</span></div>
{svg_risks(d)}</div>

<h2>Controls, compliance and audit</h2>
<section class="tiles">{tiles2}</section>
<div class="card" style="margin-top:12px"><h3>Supply chain and AI governance are the non-compliant domains</h3>
<p class="note">Weighted compliance per domain (Fully 1, Mostly 0.75, Partially 0.5, Not 0). Green ≥ 90 · light green 70-89 · amber 50-69 · red &lt; 50.</p>
{svg_bars(heat_rows, 100, lambda v: str(v), lambda lab, v: heat_cls[heat_lvl[lab]], ticks=[0, 50, 70, 90, 100])}</div>

<h2>Readiness and maturity</h2>
<div class="grid2">
<div class="card"><h3>Incident response is ready; identity and recovery are half-way</h3><p class="note">Average control score per domain (effective 100, partial 50, failed/missing 0).</p>
{svg_bars(ready_rows, 100, lambda v: f"{v:.0f}%", lambda lab, v: "acc" if v >= 75 else "grey", left=130, ticks=[0, 25, 50, 75, 100], W=460)}</div>
<div class="card"><h3>AI governance is the least mature capability</h3><p class="note">Score out of 5 (1 initial · 2 developing · 3 defined · 4 managed · 5 optimised).</p>
{svg_bars(mat_rows, 5, lambda v: str(v), lambda lab, v: "bad" if v <= 1 else "grey", left=130, ticks=[0, 1, 2, 3, 4, 5], W=460)}</div>
<div class="card"><h3>Final assurance score {d['final']:.1f} / 100 = mean of five pillars</h3><p class="note">Each pillar on a 0-100 scale.</p>
{svg_bars(pillar_rows, 100, lambda v: f"{v:.1f}", lambda lab, v: "grey", left=270, ticks=[0, 50, 100], W=520)}</div>
</div>

<h2>AI automation: Evidence Copilot</h2>
<section class="tiles">{tiles3}</section>
<div class="grid2" style="margin-top:12px">
<div class="card"><h3>A 50-item evidence review drops from {ai['manual_hours']:.1f} to {ai['ai_hours']:.1f} hours</h3><p class="note">Process: {E(AI_PROCESS)}. Human approval required for every finding.</p>
{svg_bars(ai_rows, max(ai['manual_hours'], ai['ai_hours']), lambda v: f"{v:.1f} h", lambda lab, v: "acc" if lab == "AI-assisted" else "grey", left=100, W=460)}</div>
<div class="card"><h3>Where the AI is right and wrong</h3><p class="note">Status ratings on the 47 genuine test items; green diagonal = correct.</p><table>{ctab}</table></div>
</div>

<h2>Top 5 risks and recommendations</h2>
<div class="grid2">
<div class="card"><h3>Top 5 risks (current score)</h3><ol>{top}</ol></div>
<div class="card"><h3>Top 5 recommendations</h3><ol>{recs}</ol></div>
</div>
<footer>CY3003 Information Assurance · Final Project · AquaSmart Punjab is a simulated organisation; all values are computed by asp_model.py and evidence_copilot.py.</footer>
</div></body></html>"""


# ------------------------------------------------------------------ main
if __name__ == "__main__":
    print("Calculating scores and running the AI test...\n")
    d = gather()
    text_dashboard(d)
    out = Path(__file__).with_name("ASP_Dashboard.html")
    out.write_text(build_html(d), encoding="utf-8")
    print(f"\nHTML dashboard written to: {out}")
    if "--no-open" not in sys.argv:
        webbrowser.open(out.resolve().as_uri())
        print("Opening it in your browser...")
