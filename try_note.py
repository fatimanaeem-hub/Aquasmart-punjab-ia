"""Type your own evidence sentence and watch the ASP Evidence Copilot answer.
Run:  python try_note.py      (type 'exit' to stop)
Needs evidence_copilot.py and asp_model.py in the same folder.
"""
from evidence_copilot import Copilot

cp = Copilot()
print("ASP Evidence Copilot - type an evidence sentence (or 'exit')\n")
while True:
    note = input("Evidence> ").strip()
    if note.lower() in ("exit", "quit", ""):
        break
    r = cp.analyse(note)
    print(f"  1. After hiding private info : {r['input']}  (items hidden: {r['pii_redacted']})")
    print(f"  2. Matched control           : {r['control']} - {r['control_name']}")
    print(f"     Top 3 guesses             : {r['top3']}  (match score {r['map_conf']})")
    print(f"  3. Status                    : {r['status']}  (decided by {r['status_source']}, confidence {r['st_conf']})")
    print(f"  4. Priority / linked risks   : {r['priority']} / {r['linked_risks']}")
    print(f"  5. Recommendation            : {r['recommendation']}")
    print(f"  6. Human review              : {r['human_review']}\n")
