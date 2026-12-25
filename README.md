# AquaSmart Punjab: Enterprise IA, GRC & AI-Assisted Cybersecurity Program

CY3003 Information Assurance, Final Project, NUCES FAST Islamabad (Fall 2026)
Fatima Binte Naeem (23i-2046) · Rumaisah Haroon (23i-2106) · Ahmed Bhatti (23i-4586)

A complete Information Assurance and GRC program for **AquaSmart Punjab (ASP)**, a hypothetical smart water utility
(6 treatment plants, ~40 pumping stations, 400,000+ smart meters, Lahore / Rawalpindi / Faisalabad).
It covers assets, risks, controls, PISF 2026 compliance, audit, IAM, BC/DR, incident response, cloud/IoT/OT security,
AI governance, post-quantum readiness, a 3-year roadmap and an AI tool that automates audit evidence review.

**Stack:** Python, scikit-learn, Excel

## Headline results

| Measure | Result |
|---|---|
| Governance maturity | 2.42 / 5 (DEVELOPING) |
| Average risk (inherent → current → target) | 14.7 → 10.6 → 7.6 / 25 |
| Control effectiveness | 50.0% (16 / 32) |
| Compliance / PISF 2026 | 63.2% / 69.2% |
| Audit findings | 16 (5 High, 11 Medium) |
| AI trust score / time saved | 74.0% / 67.7% |
| Final assurance score | 54.0 / 100 |

## What is in this repository

| File | What it does |
|---|---|
| `asp_model.py` | The calculator: holds the five registers (assets, risks, controls, compliance, evidence) and works out every score |
| `evidence_copilot.py` | The AI prototype (Evidence Copilot): reads audit evidence, maps it to a control, rates it, links risks, drafts the gap report; tested on 50 labelled notes |
| `try_note.py` | Type one evidence sentence in the terminal and see the AI's answer |
| `dashboard.py` | Prints the one-page CISO dashboard and creates `ASP_Dashboard.html` |
| `explorer.py` | Local browser app to browse every register, the AI's 50 answers, and try the AI live |
| `ASP_Master_Registers.xlsx` | The five registers + live Scoring sheet (change a status and the scores recalculate) |
| `copilot_output.csv`, `copilot_gap_report.md`, `copilot_metrics.json` | AI outputs (recreated each time `evidence_copilot.py` runs) |
| `ASP_Dashboard.html` | Dashboard page (recreated by `dashboard.py`) |
| [`ASP_Final_Project_Report.pdf`](ASP_Final_Project_Report.pdf) | Final report |

## The automated task

**Audit evidence review and control gap analysis.** Manual: ~6 min per evidence note + 3 h report writing (8.0 h for 50 notes).
AI-assisted: 2.6 h, because the Copilot drafts the mapping, rating and recommendations and a human auditor approves every finding.
It runs fully offline (no external AI service), hides CNIC/phone/email, and quarantines prompt-injection attempts.

### How well the AI did

On 50 labelled evidence notes, the Copilot got 37 fully right (74%). It caught all 3 prompt-injection attempts. Of its 13 mistakes, 10 were in notes it had already flagged for human review, which is why an auditor approves every result.

## How to run

Requires Python 3.10+.

```bash
pip install -r requirements.txt
python asp_model.py          # print every score
python evidence_copilot.py   # run the AI on the 50-item test (writes the output files)
python try_note.py           # try the AI on your own sentence (type 'exit' to stop)
python dashboard.py          # one-page CISO dashboard + ASP_Dashboard.html
python explorer.py           # opens http://localhost:8000 (Ctrl+C to stop)
```

On Windows you can use `py` instead of `python`.

## Note

AquaSmart Punjab is a simulated organisation created for coursework; all figures are illustrative.
