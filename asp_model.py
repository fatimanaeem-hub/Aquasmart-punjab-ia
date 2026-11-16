"""AquaSmart Punjab (ASP) - master data model and scoring engine.
Single source of truth for the five registers and every score in the report,
workbook, dashboard and explorer. Aligned with Assignments 1-3:
  A1: organisation facts, governance roles, assets A1-A14 (owners, criticality), risks R1-R15 (L x I)
  A2: treatment options and residual (target) L x I, framework choices, control status at the time
  A3: IAM design, data classification, RTO/RPO, WTP-3 incident
New in the final project: assets A15-A16, risks R16-R18, controls C01-C32, compliance Q01-Q38, evidence E01-E32.
Run: python asp_model.py  -> prints every score and writes asp_metrics.json
"""
import json, statistics

# ---------------------------------------------------------------- ORGANISATION (Assignment 1, Section A)
ORG = {
    "name": "AquaSmart Punjab (ASP)",
    "cities": "Lahore, Rawalpindi, Faisalabad",
    "connections": "~1.2 million household & commercial connections",
    "employees": "~1,800 (engineering, IT, customer service, field operations)",
    "water_daily": "~180 million litres/day",
    "wtps": 6, "wtp_sites": "WTP-1, WTP-2, WTP-3 (Lahore); WTP-4, WTP-5 (Rawalpindi); WTP-6 (Faisalabad)",
    "pumping_stations": 40, "sites": 46,
    "meters": "400,000+ smart water meters",
    "hosting": "Billing, CRM and customer-facing apps on a local Tier-3 data-centre cloud provider",
    "vendors": "SCADA/OT equipment vendor, smart meter vendor, cloud hosting provider, payment gateway provider",
}

# Risk bands as used in the A1 and A2 tables (15 = High, 16 = Critical, 10 = Medium)
BANDS = [(16, "Critical"), (11, "High"), (6, "Medium"), (1, "Low")]
def band(s):
    for lo, name in BANDS:
        if s >= lo: return name
APPETITE = 10   # A2: every residual risk was brought to Medium (<= 10); anything above 10 must be treated

HOT, CIO, CISO, HIT, CO, IA, CEO = ("Head of OT / Engineering", "CIO", "CISO", "Head of IT",
                                    "Compliance Officer", "Internal Audit", "CEO")

# ---------------------------------------------------------------- ASSETS (A1 Section C + A15-A16 new)
# id, name, domain/type, owner, location, PISF CIIP class, C, I, A (1-5), criticality (A1), data class
ASSETS = [
 ("A1","SCADA - water treatment plants (dosing & filtration control)","OT / ICS",HOT,"6 WTPs","Most Critical",3,5,5,5,"Critical"),
 ("A2","SCADA - pumping stations & reservoir control","OT / ICS",HOT,"~40 pumping stations & reservoirs","Most Critical",3,5,5,5,"Critical"),
 ("A3","Smart water meter network (400,000+ units)","IoT",HOT,"Distribution network + head-end","Highly Critical",4,4,4,4,"Confidential"),
 ("A4","Leak detection sensor network","IoT",HOT,"Distribution network","Highly Critical",2,4,4,4,"Confidential"),
 ("A5","AI leak detection & predictive maintenance engine","AI / ML",HOT,"Tier-3 cloud","Highly Critical",3,4,3,4,"Restricted"),
 ("A6","AI demand forecasting engine","AI / ML",CIO,"Tier-3 cloud","Critical",2,3,3,3,"Confidential"),
 ("A7","Customer mobile app","IT - Application",CIO,"App stores + Tier-3 cloud API","Critical",3,3,3,3,"Confidential"),
 ("A8","Customer self-service web portal","IT - Application",CIO,"Tier-3 cloud","Critical",3,3,3,3,"Confidential"),
 ("A9","Billing & CRM system (cloud-hosted)","Cloud - Application",CIO,"Local Tier-3 data-centre provider","Most Critical",4,5,5,5,"Confidential"),
 ("A10","Customer database (billing, contact & consumption records)","IT - Data","CISO / Business Owner (Billing)","Local Tier-3 data-centre provider","Most Critical",5,5,4,5,"Restricted"),
 ("A11","Cloud hosting infrastructure (local Tier-3 provider)","Cloud - Infrastructure",CIO,"Local Tier-3 data-centre provider","Highly Critical",4,4,4,4,"Confidential"),
 ("A12","Identity & Access Management (IAM) system incl. PAM","IT - Security",CISO,"HQ Lahore + Tier-3 cloud","Highly Critical",4,4,4,4,"Restricted"),
 ("A13","Corporate email & communication system","IT",HIT,"Tier-3 cloud","Critical",3,3,3,3,"Internal"),
 ("A14","Payment gateway integration (mobile bill payments)","Cloud - Third-Party",CIO,"Payment service provider","Highly Critical",4,4,4,4,"Restricted"),
 ("A15","OT remote-access gateway (vendor VPN + jump host)","OT / IT boundary",HOT,"OT DMZ (Purdue Level 3.5)","Most Critical",4,5,3,5,"Restricted"),
 ("A16","SOC platform (SIEM, SOAR, OT monitoring)","IT - Security",CISO,"HQ Lahore SOC","Highly Critical",4,5,4,4,"Restricted"),
]

# ---------------------------------------------------------------- DATA INVENTORY (A3 Section B.2)
# id, data set, class, owner, assets, location, PII?, retention, at rest, in transit
DATA = [
 ("D1","Customer billing, contact & consumption records","Confidential","Business Owner (Billing)","A9, A10","Tier-3 DC (Pakistan)","Yes","Account life + 7 yrs","AES-256 TDE","TLS 1.3"),
 ("D2","CNIC numbers & customer authentication data","Restricted","CISO","A10, A7, A8","Tier-3 DC (Pakistan)","Yes","Account life + 7 yrs","AES-256 + masking","TLS 1.3"),
 ("D3","Payment tokens & gateway API keys","Restricted",CIO,"A14","PAM vault / PSP","Yes (tokenised)","Rotated every 90 days","Vault encryption; no card data stored","mTLS"),
 ("D4","SCADA process data & control commands","Critical",HOT,"A1, A2","Plant OT network","No","Historian 5 yrs","Integrity-signed","Segmented OT zone"),
 ("D5","PLC logic, firmware & safety configuration","Critical",HOT,"A1, A2","OT recovery server","No","Last 10 versions","Signed baseline, hash-verified","Jump host only"),
 ("D6","SCADA golden images & offline backups","Critical",HOT,"A1, A2","Offline vault","No","Last 10 versions","Offline, hash-verified","Manual transfer"),
 ("D7","Meter readings & leak-sensor telemetry","Confidential",HOT,"A3, A4","Head-end / Tier-3 cloud","Yes (occupancy)","3 yrs","AES-256","Mutual TLS (target); legacy mesh keys"),
 ("D8","Device keys & certificates","Restricted",CISO,"A3, A4","HSM","No","Device life","HSM","Mutual TLS"),
 ("D9","Leak-detection AI model & training data","Restricted",HOT,"A5","Tier-3 cloud","No","5 yrs","AES-256","TLS 1.3"),
 ("D10","Demand-forecast model & data","Confidential",CIO,"A6","Tier-3 cloud","No","5 yrs","AES-256","TLS 1.3"),
 ("D11","Directory, PAM vault, security logs, audit reports, network diagrams","Restricted",CISO,"A12, A16","HQ SOC (WORM logs)","Partial (user IDs)","Logs 12 months + 3 yrs archive","AES-256, WORM","TLS 1.3"),
 ("D12","HR records, contracts & financial reports","Confidential",CEO,"-","HQ","Yes","Employment/contract + 7 yrs","AES-256","TLS 1.2+"),
 ("D13","Email & SOPs","Internal",HIT,"A13","Tier-3 cloud","Partial","5 yrs","Provider encryption","TLS 1.2+"),
 ("D14","Public reports, tariffs & notices","Public",CO,"A7, A8","Website","No","10 yrs","Integrity check before publishing","TLS 1.2+"),
]

# ---------------------------------------------------------------- RISKS
# Inherent L, I from A1; treatment and residual (target) L, I from A2; current = with today's controls (final audit).
# id, title, asset(s), threat, vulnerability, L, I, why L, why I, treatment, controls,
#   current L, current I, target L, target I, owner
RISKS = [
 ("R1","Unauthorized SCADA access","A1","Attacker or insider reaching treatment-plant SCADA","Legacy protocols without authentication; partial OT PAM",3,5,
  "Possible: SCADA is a valuable target, but it is isolated from corporate IT and access is limited (A1)",
  "Severe: manipulated dosing or filtration can make water unsafe and shut plants (A1)",
  "Mitigate","C04,C05,C08,C09,C10,C11,C12",3,4,2,4,HOT),
 ("R2","Disruption of pumping and reservoir control","A2","Malware, ransomware or network attack on pumping control","~40 interdependent sites; 6 stations not segmented; historian restore unproven",4,5,
  "Likely: many sites, heavy reliance on digital control (A1)",
  "Severe: loss of pumping interrupts supply to ~1.2M connections (A1)",
  "Mitigate","C08,C10,C11,C15,C26",3,5,2,5,HOT),
 ("R3","Smart meter compromise","A3","Attack on meters, firmware or head-end","Legacy static keys and unsigned firmware on older meters",4,4,
  "Likely: 400,000+ devices make patching and monitoring hard (A1)",
  "Major: false readings, billing errors, loss of trust (A1)",
  "Mitigate","C14,C19,C20",3,4,2,4,HOT),
 ("R4","Manipulation of leak detection sensors","A4","Tampering, weak credentials, spoofed packets","Sensors in public places; weak join keys on early batch",4,4,
  "Likely: physical tampering, old firmware and network attacks (A1)",
  "Major: hidden real leaks or wasted crews (A1)",
  "Mitigate","C11,C20,C29",4,3,3,3,HOT),
 ("R5","AI leak detection model manipulation","A5","Poisoned sensor data or insider","No training-data validation or drift monitoring",3,4,
  "Possible: needs access to sensors or the data pipeline (A1)",
  "Major: pipe failures missed or needless maintenance (A1)",
  "Mitigate","C27,C28",3,3,2,3,HOT),
 ("R6","Incorrect AI demand forecasting","A6","Bad or manipulated data, model failure","No formal validation or retraining schedule",3,4,
  "Possible: several conditions must combine (A1)",
  "Major: wrong reservoir release and pumping schedules (A1)",
  "Mitigate","C27,C28",3,3,2,3,CIO),
 ("R7","Customer mobile app compromise","A7","Credential attacks, insecure APIs","Hard-coded API key in an older build",3,4,
  "Possible: internet-facing app handling payments (A1)",
  "Major: account takeover, fraud (A1)",
  "Mitigate","C04,C21",2,4,2,4,CIO),
 ("R8","Customer web portal vulnerability","A8","Web attacks (injection, broken access control)","Legacy modules; pentest found IDOR",4,4,
  "Likely: internet-facing, scanned constantly (A1)",
  "Major: exposure of personal and account data (A1)",
  "Mitigate","C14,C21,C22",3,4,2,4,CIO),
 ("R9","Billing and CRM ransomware","A9","Ransomware via phishing, credentials or third parties","Flat IT segments; ransomware actively targets utilities",4,5,
  "Likely: billing/CRM is an attractive ransomware target (A1)",
  "Severe: billing and customer service stop (A1)",
  "Mitigate + Transfer","C13,C15,C16,C17,C26,C31",2,5,2,5,CIO),
 ("R10","Customer database breach","A10","External attacker or insider misuse","Broad DBA access; DLP not on database exports",4,5,
  "Likely: high-value billing, contact and consumption data (A1)",
  "Severe: ~1.2M customer records, regulatory action (A1)",
  "Mitigate","C05,C06,C18,C19",2,5,2,4,"CISO / Business Owner (Billing)"),
 ("R11","Cloud hosting failure or compromise","A11","Provider outage, compromise or misconfiguration","14 open CSPM findings; DR failover not fully tested",3,5,
  "Possible: third-party dependence on a Tier-3 provider (A1)",
  "Severe: billing, CRM and customer apps stop together (A1)",
  "Transfer + Mitigate","C22,C23,C26",3,4,2,4,CIO),
 ("R12","IAM compromise","A12","Credential theft, phishing, compromised admin","Access review failing (orphaned accounts); OT accounts outside PAM",4,5,
  "Likely: phishing and password attacks on many accounts (A1)",
  "Severe: one admin account opens many critical systems (A1)",
  "Mitigate","C04,C05,C06",3,5,2,5,CISO),
 ("R13","Phishing through corporate email","A13","Phishing and business email compromise","Human factor across ~1,800 staff",4,4,
  "Likely: email is the most common attack route (A1)",
  "Major: stolen credentials and a foothold (A1)",
  "Mitigate","C04,C16,C17",2,4,2,4,HIT),
 ("R14","Payment gateway compromise","A14","Attack on the payment provider or integration","Dependence on the third-party gateway",3,4,
  "Possible: third-party service outside ASP's control (A1)",
  "Major: fraudulent payments, loss of confidence (A1)",
  "Transfer","C23,C31",2,4,2,4,CIO),
 ("R15","Third-party SCADA/OT remote access compromise","A15, A1, A2","Compromised vendor engineer credentials","3 SCADA-vendor accounts still on standing VPN",3,5,
  "Possible: vendor remote access is a known entry route (A1); proven in the WTP-3 exercise (A3)",
  "Severe: direct path to PLCs and public safety (A1)",
  "Mitigate","C04,C05,C07,C23",3,5,2,5,HOT),
 ("R16","SCADA / meter software supply-chain compromise","A1, A3","Trojanised vendor update","No signed-update verification or SBOM",2,5,
  "Unlikely: rare but observed globally",
  "Severe: malicious code inside trusted OT software",
  "Mitigate","C23,C24",2,5,1,5,CIO),
 ("R17","Harvest-now-decrypt-later on long-life crypto (quantum)","A3, A12, A15","Future quantum-capable adversary","RSA/ECC in VPN, PKI and meter firmware signing; 15-yr meter life",2,4,
  "Unlikely: no cryptographically relevant quantum computer yet",
  "Major: forged firmware or decrypted archives later",
  "Mitigate","C19,C32",2,4,1,4,CISO),
 ("R18","GRC AI assistant data leakage / prompt injection","GRC repository","Malicious evidence file or external LLM","AI tool reads untrusted documents",3,3,
  "Possible: the new AI tool processes many documents",
  "Moderate: wrong compliance status or leaked audit data",
  "Avoid","C27,C28",2,3,1,3,CISO),
]

# ---------------------------------------------------------------- CONTROLS
# id, name, domain, type, ISO 27001:2022, NIST CSF 2.0, CIS v8.1, IEC 62443 / OT / AI ref, PISF ref, owner, status, test result, evidence
E, P, I, N = "Effective", "Partially effective", "Ineffective", "Not implemented"
CONTROLS = [
 ("C01","Information security policy set approved by the Risk Committee and Board","Governance","Directive","5.2, A.5.1","GV.PO-01","-","IEC 62443-2-1 (CSMS)","GOV §19-20",
  CISO,E,"Policies v3.0 approved 2026-08-14; staff acknowledgment 97%","E01"),
 ("C02","CISO alongside the CIO, reporting to the CEO; cross-functional Risk Committee; RACI","Governance","Directive","5.3, A.5.2","GV.RR-02","-","-","GOV §8-12; CIIP §4-8",
  CEO,E,"CISO reports to CEO; Risk Committee met 4 times in 2026","E02"),
 ("C03","Integrated asset inventory (IT/OT/IoT/AI) with CII criticality","Asset & Risk","Identify","A.5.9","ID.AM-01/02","1.1","IEC 62443-2-1","ARM; CIIP §16",
  "CIO / Head of OT",E,"16 critical assets reconciled to CMDB; 0 unknown in OT walk-down sample","E03"),
 ("C04","Tiered MFA: SSO + app MFA for staff, FIDO2 for admins, MFA for every vendor account (A3 A.2)","IAM","Preventive","A.8.5","PR.AA-03","6.3, 6.4, 6.5","IEC 62443-3-3 SR 1.1","IAM §5",
  CISO,E,"100% staff and all 11 vendor engineer accounts (4 vendors) enrolled after WTP-3 lessons learned","E04"),
 ("C05","PAM: no standing admin, just-in-time check-out (max 4 h, 8 h OT), recorded sessions (A3 A.4)","IAM","Preventive","A.8.2","PR.AA-05","5.4, 6.5","IEC 62443-3-3 SR 1.2/2.1","IAM §10-11",
  CISO,P,"IT admins 100% in vault; OT engineering accounts 40%","E05"),
 ("C06","Access review + leavers disabled within 4 h (1 h privileged/OT) (A3 A.1, A.6)","IAM","Detective","A.5.18","PR.AA-05","5.3, 6.1, 6.2","IEC 62443-2-1","IAM §4, §7",
  CISO,I,"Q3 review: 37 orphaned accounts still active, 6 with privileged rights","E06"),
 ("C07","Vendor access: named account, approved time window, OT jump host, live-supervised session (A3 A.5)","IAM / Supply chain","Preventive","A.5.20, A.8.2","GV.SC-05, PR.AA-05","6.5, 15.4","NIST SP 800-82r3; IEC 62443-2-4","SCP §4(d); IAM §11",
  HOT,P,"Just-in-time for 8 of 11 vendor accounts; 3 SCADA-vendor accounts still on standing VPN","E07"),
 ("C08","IT/OT segmentation per Purdue (industrial firewalls, OT DMZ Level 3.5)","OT security","Preventive","A.8.22","PR.IR-01","12.2, 13.4","IEC 62443-3-2 zones & conduits","SCP §4(b),(f)",
  HIT,P,"6 WTPs + 34 of 40 pumping stations segmented; 6 stations pending","E08"),
 ("C09","PLC/HMI hardening: no default credentials, role-based HMI accounts, run-mode keys","OT security","Preventive","A.8.9","PR.PS-01","4.7","IEC 62443-3-3 SR 1.5","CIIP §19",
  HOT,E,"Default passwords removed at all 6 WTPs; daily policy-as-code check passes","E09"),
 ("C10","OT change management: signed PLC baseline + change ticket + two-person setpoint approval","OT security","Preventive","A.8.32","PR.PS-01","4.1","IEC 62443-2-1","GOV §22-24",
  HOT,P,"Signed baselines at 6 WTPs; pumping stations not yet ticketed","E10"),
 ("C11","Central logging to SIEM incl. IAM, PAM, VPN and SCADA logs (12-month retention, NTP)","Detection","Detective","A.8.15, A.8.17","DE.CM-01, DE.AE-03","8.2, 8.9, 8.10","IEC 62443-3-3 SR 6.1","SCP §8(a)-(e)",
  CISO,E,"All 6 WTPs + 40 stations forwarding; A3 A.7 use cases live; retention verified","E11"),
 ("C12","Passive OT network intrusion detection (ICS-protocol aware)","Detection","Detective","A.8.16","DE.CM-01","13.3","IEC 62443-3-3 SR 6.2","SCP §8(b); CIIP §19",
  CISO,N,"Not deployed; budgeted FY2027","E12"),
 ("C13","EDR on servers/workstations + application allow-listing on OT workstations","Endpoint","Preventive","A.8.7","DE.CM-09","10.1, 2.5","IEC 62443-3-3 SR 3.2","SCP §6(a)",
  HIT,E,"EDR coverage 98.7%; allow-listing on all engineering workstations","E13"),
 ("C14","Risk-based vulnerability & patch management (IT, apps, meters)","Endpoint","Corrective","A.8.8","ID.RA-01","7.1-7.4","IEC 62443-2-3","SCP §14-16",
  HIT,E,"Critical IT patches within 14 days: 94%; OT via vendor-approved windows","E14"),
 ("C15","Immutable/offline backups + quarterly restore tests (incl. PLC configs, historian)","BC/DR","Corrective","A.8.13","PR.DS-11, RC.RP-03","11.2-11.5","IEC 62443-3-3 SR 7.3","SCP §9-13; CIIP §28",
  HIT,P,"CRM restore met RPO; historian restore failed integrity check","E15"),
 ("C16","Email filtering + sandbox + SPF/DKIM/DMARC p=reject","Email","Preventive","A.8.23","PR.PS-05","9.6, 9.7","-","DC §7(a),(e)",
  HIT,E,"DMARC reject live; sandbox blocked 1,284 malicious mails in Q3","E16"),
 ("C17","Security awareness, phishing simulation, role-based OT training","People","Preventive","A.6.3","PR.AT-01/02","14.1-14.9","IEC 62443-2-1","TRN §4-10",
  CISO,E,"Phish click rate 17% -> 4.8%; OT staff 100% trained","E17"),
 ("C18","Data classification (5 levels, A3 B.1) + DLP on email/endpoint","Data protection","Preventive","A.5.12, A.8.12","PR.DS-01","3.2, 3.7, 3.13","-","DPP §9-11",
  CO,E,"Labels on 100% of Restricted repositories; DLP in blocking mode","E18"),
 ("C19","Encryption & key management (TLS 1.2+, AES-256, HSM) + crypto inventory","Data protection","Preventive","A.8.24","PR.DS-01/02","3.10, 3.11","IEC 62443-3-3 SR 4.1","DPP §12",
  CISO,P,"Databases and backups encrypted; older meters still on static batch keys","E19"),
 ("C20","IoT device security: per-device certificates, mutual TLS, signed firmware (A3 A.2, A.5)","IoT","Preventive","A.8.9","PR.PS-02","4.1, 16.1","IEC 62443-4-2 CR 3.4","CIIP §19, §21",
  HOT,P,"Meters installed after 2024 compliant (62%); older batches not","E20"),
 ("C21","Web/app security: WAF + secure API gateway + SSDLC (SAST/DAST/SCA) + annual pentest","Application","Preventive","A.8.25-A.8.29","PR.PS-06","16.1-16.13","-","SSDLC §4; DC §9",
  CIO,E,"WAF blocking; Q3 pentest IDOR fixed and retested","E21"),
 ("C22","Cloud posture management (CSPM, CIS benchmarks) on the Tier-3 cloud tenant","Cloud","Detective","A.5.23","PR.PS-01, ID.RA-01","4.1, 4.2","-","DC §10-11; SC §7",
  CIO,P,"14 open misconfigurations (3 high)","E22"),
 ("C23","Third-party risk management: tiering, due diligence, 24-h incident clause, right-to-audit","Supply chain","Directive","A.5.19-A.5.22","GV.SC-01..10","15.1-15.7","IEC 62443-2-4","SC §8-10, §14, §20",
  CO,P,"4 strategic vendors assessed; 12 of 18 suppliers in total; 2 legacy contracts lack incident clause","E23"),
 ("C24","Software supply-chain integrity: signed updates, hash check, SBOM","Supply chain","Preventive","A.8.30","GV.SC-07","16.4","IEC 62443-4-1 SM-6","SC §12; CIIP §29",
  CO,N,"Meter firmware is hash-checked (A3) but no SBOM or signature check for SCADA software","E24"),
 ("C25","Incident response plan, 24/7 SOC, OT playbooks, 72-h nCERT reporting, drills","Incident response","Corrective","A.5.24-A.5.28","RS.MA-01, RS.CO-02","17.1-17.9","NIST SP 800-82r3 §6","IR §3-10; CIIP §32-37",
  CISO,E,"WTP-3 tabletop: detected 55 min after first malicious login; report drafted in 20 h","E25"),
 ("C26","BCP/DR: DR site, manual plant operation procedures, annual exercise","BC/DR","Corrective","A.5.29, A.5.30","RC.RP-01","11.1","IEC 62443-2-1","IR §11-17; CIIP §24-27",
  "CIO / Head of OT",P,"Manual operation drill passed; DR failover met RTO for billing only","E26"),
 ("C27","AI governance: AI inventory, risk assessment, model cards, human-in-the-loop","AI governance","Directive","ISO/IEC 42001 6.1, 8.4","GV.OC-03","-","NIST AI RMF GOVERN 1.1, MAP 1.1","GOV §21",
  CISO,P,"AI inventory of 3 systems exists; human review in place; AI policy still a draft","E27"),
 ("C28","AI data & model security: input validation, drift monitoring, adversarial tests","AI governance","Detective","ISO/IEC 42001 A.7","-","-","NIST AI RMF MEASURE 2.7, MANAGE 4.1","-",
  HOT,N,"No data validation or drift monitoring (A2 gap still open)","E28"),
 ("C29","Physical security: plant access control, CCTV, sensor and RTU tamper alarms","Physical","Preventive","A.7.1-A.7.4","PR.AA-06","-","IEC 62443-2-1","PHY §4",
  HOT,E,"All 46 sites badge + CCTV; tamper alarm test passed","E29"),
 ("C30","Annual risk-driven internal IS audit + control self-assessment","Audit","Detective","9.2, A.5.35","ID.IM-02","-","-","AUD §3-4, §8-13",
  IA,E,"FY2026 audit plan approved; self-assessment quarterly","E30"),
 ("C31","Payment provider: PCI DSS, tokenisation, liability clause + cyber insurance","Supply chain","Transfer","A.5.20","GV.SC-05","15.4","-","SC §10-11",
  CIO,E,"PSP PCI DSS AoC valid to 2027-03; cyber policy PKR 200M cover","E31"),
 ("C32","Post-quantum readiness: crypto inventory + crypto-agility plan","Cryptography","Directive","A.8.24","GV.RM-06","-","NIST FIPS 203/204/205","DPP §12",
  CISO,N,"No PQC plan yet","E32"),
]

# ---------------------------------------------------------------- COMPLIANCE REGISTER
FC, MC, PC, NC = "Fully Compliant", "Mostly Compliant", "Partially Compliant", "Not Compliant"
COMPLIANCE = [
 ("Q01","PISF 2026 - Governance §8-10","Independent IS function led by a CISO; steering committee","C02",FC,""),
 ("Q02","PISF 2026 - Governance §12","RACI for all data, systems and processes","C02",MC,"RACI missing for 2 AI systems"),
 ("Q03","PISF 2026 - Governance §19-20","Approved and disseminated IS policies","C01",FC,""),
 ("Q04","PISF 2026 - Governance §22-24","Formal change management incl. security review","C10",PC,"Pumping-station PLC changes not ticketed"),
 ("Q05","PISF 2026 - Asset & Risk / CIIP §16","Asset classification Most/Highly/Critical/Non-critical","C03",FC,""),
 ("Q06","PISF 2026 - Training §4-6","Awareness before access; role-based training for privileged roles","C17",FC,""),
 ("Q07","PISF 2026 - Sys & Comms §4(b),(f)","Network segregation; internet systems separated from critical systems","C08",PC,"6 pumping stations not segmented"),
 ("Q08","PISF 2026 - Sys & Comms §4(d)","Remote connectivity on need basis, VPN, monitored, MFA","C04,C07",MC,"3 SCADA-vendor accounts on standing VPN"),
 ("Q09","PISF 2026 - Sys & Comms §8","Central logging, 12-month retention, NTP, tamper protection","C11",FC,""),
 ("Q10","PISF 2026 - Sys & Comms §10-12","RTO/RPO defined and restore tested with integrity checks","C15",PC,"Historian restore failed"),
 ("Q11","PISF 2026 - Sys & Comms §14-16","Vulnerability & patch lifecycle with rollback","C14",FC,""),
 ("Q12","PISF 2026 - IAM §5","Strong authentication with MFA","C04",FC,""),
 ("Q13","PISF 2026 - IAM §7","Regular access review; prompt revocation","C06",NC,"37 orphaned accounts"),
 ("Q14","PISF 2026 - IAM §10-11","PAM: vault, JIT, session monitoring; time-limited third-party access","C05,C07",PC,"OT accounts 40% in PAM"),
 ("Q15","PISF 2026 - Data Protection §9, §12","Data classification; encryption of critical data in transit","C18,C19",MC,"Older meters on static keys"),
 ("Q16","PISF 2026 - Data Protection §19","Breach reporting within 72 h (CII) to regulator and nCERT","C25",FC,""),
 ("Q17","PISF 2026 - Incident Response §3-9","IR policy, severity classes, SOC, drills, 72-h reporting","C25",FC,""),
 ("Q18","PISF 2026 - Incident Response §12-15","Annual BIA, BCP, annual exercise","C26",MC,"DR site test incomplete"),
 ("Q19","PISF 2026 - Physical §4","Access control, CCTV, perimeter for sensitive areas","C29",FC,""),
 ("Q20","PISF 2026 - Data Centre & Web §10","Hosting of government/CII services inside Pakistan","C22",FC,""),
 ("Q21","PISF 2026 - SSDLC §4","Security testing (SAST/DAST/SCA) before release","C21",FC,""),
 ("Q22","PISF 2026 - Supply Chain §8-10","Supplier classification, due diligence, security clauses in SLAs","C23",PC,"6 of 18 suppliers unassessed"),
 ("Q23","PISF 2026 - Supply Chain §12","Verify origin and integrity of software components","C24",NC,"No SBOM/signature check for SCADA software"),
 ("Q24","PISF 2026 - Audit §3-4","Annual independent internal audit + control self-assessment","C30",FC,""),
 ("Q25","PISF 2026 - CIIP §5","Notify regulator of material CII change within 30 days","C10",MC,"Process exists, used once"),
 ("Q26","PISF 2026 - CIIP §28","Identify and mitigate single points of failure","C26",PC,"Single SCADA server at 9 pumping stations"),
 ("Q27","ISO 27001:2022 Cl. 6.1.3","Statement of Applicability + risk treatment plan","C30",FC,""),
 ("Q28","ISO 27001:2022 A.5.19-5.22","Supplier security","C23",PC,"As Q22"),
 ("Q29","ISO 27001:2022 A.8.16","Monitoring activities","C11,C12",MC,"No OT network monitoring"),
 ("Q30","IEC 62443-3-2","Zones & conduits defined with security levels","C08",MC,"SL-A below SL-T at 6 stations"),
 ("Q31","IEC 62443-3-3 SR 1.1-1.5","Identification & authentication of OT users","C05,C09",MC,"OT engineering accounts not all in PAM"),
 ("Q32","IEC 62443-2-4","Service-provider (integrator) security requirements","C07,C23",PC,"Not in the SCADA vendor's legacy contract"),
 ("Q33","NIST CSF 2.0 DE.CM","Continuous monitoring of networks and assets","C11,C12,C13",MC,"OT IDS missing"),
 ("Q34","NIST CSF 2.0 GV.SC","Cyber supply-chain risk management programme","C23,C24",PC,"No C-SCRM for software"),
 ("Q35","NIST AI RMF GOVERN 1","AI policies, accountability and roles","C27",PC,"AI policy draft only"),
 ("Q36","NIST AI RMF MEASURE 2","AI systems evaluated for validity, robustness, drift","C28",NC,"Not done"),
 ("Q37","NIST AI RMF MANAGE 4","AI incident response and monitoring","C25,C28",NC,"No AI incident playbook"),
 ("Q38","PECA 2016","Protect CII systems and preserve evidence of unauthorised access","C04,C05,C08",MC,"Residual OT gaps"),
]

# ---------------------------------------------------------------- EVIDENCE REGISTER
EVIDENCE = [
 ("E01","C01","Signed policy set v3.0 + acknowledgment report","Document",CISO,"2026-10-02","Sufficient"),
 ("E02","C02","Org chart, CISO appointment letter, Risk Committee minutes Q1-Q3","Document",CEO,"2026-10-02","Sufficient"),
 ("E03","C03","CMDB export reconciled with OT walk-down sample (40 items)","System export",CIO,"2026-10-09","Sufficient"),
 ("E04","C04","IdP MFA enrolment report + vendor FIDO2 issue log","System export",CISO,"2026-10-12","Sufficient"),
 ("E05","C05","PAM vault account coverage report","System export",CISO,"2026-10-12","Sufficient"),
 ("E06","C06","Q3 access review workbook + HR leaver list comparison","Test result",IA,"2026-10-15","Sufficient"),
 ("E07","C07","Jump-host session recordings + maintenance-window approvals","Log sample",HOT,"2026-10-16","Sufficient"),
 ("E08","C08","Firewall rule exports + Purdue zone diagram","Configuration",HIT,"2026-10-16","Sufficient"),
 ("E09","C09","Policy-as-code daily PLC credential scan output (30 days)","Automated test",HOT,"2026-10-20","Sufficient"),
 ("E10","C10","Signed PLC logic hashes + change tickets sample (25)","Test result",HOT,"2026-10-20","Insufficient"),
 ("E11","C11","SIEM source inventory + retention setting + use-case list","Configuration",CISO,"2026-10-21","Sufficient"),
 ("E12","C12","(none - control not implemented)","-",CISO,"-","Missing"),
 ("E13","C13","EDR console coverage report + allow-list policy export","System export",HIT,"2026-10-21","Sufficient"),
 ("E14","C14","Patch compliance report Q3 + OT patch approval forms","System export",HIT,"2026-10-22","Sufficient"),
 ("E15","C15","Restore test reports (CRM, historian)","Test result",HIT,"2026-10-22","Sufficient"),
 ("E16","C16","DMARC aggregate reports + sandbox quarterly summary","System export",HIT,"2026-10-23","Sufficient"),
 ("E17","C17","Phishing simulation results Q1-Q3 + OT training attendance","Test result",CISO,"2026-10-23","Sufficient"),
 ("E18","C18","Sensitivity label coverage + DLP incident report","System export",CO,"2026-10-26","Sufficient"),
 ("E19","C19","Crypto/TLS scan + key management procedure","Test result",CISO,"2026-10-26","Insufficient"),
 ("E20","C20","Meter fleet firmware/certificate report","System export",HOT,"2026-10-27","Sufficient"),
 ("E21","C21","Pentest report + retest letter + WAF policy","Test result",CIO,"2026-10-27","Sufficient"),
 ("E22","C22","CSPM findings export","System export",CIO,"2026-10-28","Sufficient"),
 ("E23","C23","Supplier tiering register + 12 assessment questionnaires","Document",CO,"2026-10-28","Insufficient"),
 ("E24","C24","(none - control not implemented)","-",CO,"-","Missing"),
 ("E25","C25","IR plan v2.1 + WTP-3 tabletop after-action report","Document",CISO,"2026-10-29","Sufficient"),
 ("E26","C26","Manual operation drill record + DR failover report","Test result","CIO / Head of OT","2026-10-29","Sufficient"),
 ("E27","C27","AI system inventory (3 systems) + draft AI policy","Document",CISO,"2026-10-30","Insufficient"),
 ("E28","C28","(none - control not implemented)","-",HOT,"-","Missing"),
 ("E29","C29","Badge access logs + CCTV coverage map + tamper test","Test result",HOT,"2026-10-30","Sufficient"),
 ("E30","C30","Approved FY2026 audit plan + self-assessment results","Document",IA,"2026-11-02","Sufficient"),
 ("E31","C31","PSP PCI DSS AoC + insurance schedule","Document",CIO,"2026-11-02","Sufficient"),
 ("E32","C32","(none - control not implemented)","-",CISO,"-","Missing"),
]

# ---------------------------------------------------------------- MATURITY (/5) with justification
MATURITY = [
 ("Governance",3,"Policies, CISO beside CIO, cross-functional Risk Committee (C01, C02); RACI incomplete for AI"),
 ("Risk Management",3,"Integrated registers and L x I scoring since A1; treatment and residual risk tracked since A2"),
 ("IAM",3,"Tiered MFA everywhere (C04) but OT PAM 40% and access review failing (C05, C06)"),
 ("Data Protection",3,"5-level classification + DLP effective; legacy meter keys (C18, C19)"),
 ("Incident Response",3,"Tested IR plan, 24/7 SOC, WTP-3 exercise (C25); no OT IDS (C12)"),
 ("BC/DR",2,"Manual operations proven; historian restore and DR failover not proven (C15, C26)"),
 ("AI Governance",1,"Inventory and human review only; no policy, testing or AI incident process (C27, C28)"),
 ("OT Security",2,"Default credentials fixed; segmentation, OT PAM and station change control incomplete (C08-C10)"),
 ("Supply Chain",2,"Strategic vendors assessed; no software integrity checks (C23, C24)"),
 ("Audit",3,"Annual risk-driven audit + quarterly self-assessment (C30)"),
 ("Cloud Security",2,"Local Tier-3 hosting with SLA, but 14 open CSPM findings (C22)"),
 ("IoT Security",2,"62% of meters meet the device baseline (C20)"),
]

# ---------------------------------------------------------------- AI READINESS checklist (0-2 each)
AI_READINESS = [
 ("AI inventory maintained",2,"3 AI systems listed with owners"),
 ("AI risk assessment per system",1,"Done for A5 only"),
 ("AI policy & accountable owner",1,"Owner named; policy draft"),
 ("Data privacy for AI (PIA, minimisation)",1,"No PIA for meter data used in AI"),
 ("Model security (poisoning, adversarial tests)",0,"None"),
 ("Human oversight of AI decisions",2,"All AI outputs advisory; humans approve (A1 human-verification step)"),
 ("AI incident management",0,"No AI playbook"),
 ("Monitoring & drift detection",1,"Manual monthly accuracy check for A6"),
 ("Third-party AI vendor controls",1,"Cloud AI service in contract, no AI clauses"),
 ("Explainability & documentation (model cards)",1,"Model card for A5 only"),
]

# ---------------------------------------------------------------- BIA / RTO / RPO (RTO, RPO from A3 C.1)
# asset, service, health, service, financial, regulatory, reputation, tier, MTD, RTO, RPO
BIA = [
 ("A2","SCADA - pumping & reservoirs",4,5,3,4,5,0,"4 h","1.5 h","5 min"),
 ("A1","SCADA - treatment plants",5,5,3,5,5,0,"4 h","2 h","5 min"),
 ("A12","IAM & PAM",3,5,3,3,3,1,"4 h","2 h","15 min"),
 ("A9","Billing & CRM",1,3,5,3,4,1,"24 h","4 h","15 min"),
 ("A10","Customer database",1,4,4,4,4,1,"24 h","4 h","15 min"),
 ("A11","Cloud hosting",1,4,4,3,3,1,"24 h","4 h","15 min"),
 ("A16","SOC platform (new)",3,3,2,4,3,1,"8 h","4 h","1 h"),
 ("A14","Payment gateway",1,4,4,3,4,2,"24 h","8 h","15 min"),
 ("A7","Mobile app",1,3,2,2,3,2,"48 h","8 h","1 h"),
 ("A8","Web portal",1,4,3,3,4,2,"48 h","8 h","1 h"),
 ("A13","Corporate email",1,3,2,2,2,2,"48 h","8 h","1 h"),
 ("A3","Smart meter head-end",1,3,4,3,3,2,"72 h","12 h","1 h"),
 ("A4","Leak sensor network",2,2,3,1,2,3,"7 days","24 h","1 h"),
 ("A5","AI leak detection",2,2,3,1,2,3,"7 days","48 h","24 h"),
 ("A6","AI demand forecasting",1,2,2,1,1,3,"14 days","48 h","24 h"),
 ("A15","OT remote-access gateway (new)",1,2,1,1,1,3,"7 days","24 h","n/a (kept off in incidents)"),
]

# ---------------------------------------------------------------- RBAC (A3 A.3: eleven roles)
RBAC_ROLES = ["OT Operator","OT Engineer","OT/SCADA Administrator","IT/Cloud Administrator","Database Administrator",
              "IAM Administrator","SOC Analyst","Customer Service Agent","Billing Analyst","Data Scientist / AI Engineer","Internal Auditor"]
RBAC_COLS = ["SCADA A1-A2","IoT A3-A4","AI A5-A6","Apps A7-A8","Billing A9","Cust DB A10","Cloud A11","IAM A12","SIEM"]
RBAC = [
 ["O*","V","V","-","-","-","-","-","-"],
 ["C","C","V","-","-","-","-","-","-"],
 ["A","A","-","-","-","-","-","-","-"],
 ["-","-","A","A","A","-","A","-","-"],
 ["-","-","-","-","-","A","-","-","-"],
 ["-","-","-","-","-","-","-","A","-"],
 ["V","V","V","V","-","-","V","V","O"],
 ["-","-","-","-","M","-","-","-","-"],
 ["-","-","-","-","O","M","-","-","-"],
 ["-","V","C","-","-","-","-","-","-"],
 ["V","V","V","V","V","M","V","V","V"],
]

STATUS_PTS = {E:100, P:50, I:0, N:0}
DOMAIN_GROUPS = {
 "IAM Readiness": ["C04","C05","C06","C07"],
 "BC/DR Readiness": ["C15","C26"],
 "Incident Readiness": ["C11","C12","C13","C25"],
}

# ---------------------------------------------------------------- HEAT MAP domains (course 4-level scale)
HEAT_DOMAINS = [
 ("Governance & policy",["Q01","Q02","Q03","Q04","Q25"]),
 ("Asset & risk management",["Q05","Q27"]),
 ("Training & awareness",["Q06"]),
 ("Network & OT segmentation",["Q07","Q30","Q31"]),
 ("Identity & access",["Q08","Q12","Q13","Q14"]),
 ("Logging & monitoring",["Q09","Q29","Q33"]),
 ("Backup, BC/DR & resilience",["Q10","Q18","Q26"]),
 ("Vulnerability & secure development",["Q11","Q21"]),
 ("Data protection & privacy",["Q15","Q16","Q38"]),
 ("Incident response",["Q17"]),
 ("Physical security",["Q19"]),
 ("Cloud & hosting",["Q20"]),
 ("Supply chain",["Q22","Q23","Q28","Q32","Q34"]),
 ("Audit",["Q24"]),
 ("AI governance",["Q35","Q36","Q37"]),
]
W_COMP = {FC:1, MC:0.75, PC:0.5, NC:0}


def heat():
    q = {x[0]: x for x in COMPLIANCE}
    out = []
    for name, ids in HEAT_DOMAINS:
        s = round(sum(W_COMP[q[i][4]] for i in ids) / len(ids) * 100)
        lvl = "Compliant" if s >= 90 else "Partially compliant" if s >= 70 else "Weak" if s >= 50 else "Non-compliant"
        out.append((name, len(ids), s, lvl))
    return out


def compute():
    m = {}
    rr = []
    for r in RISKS:
        (rid, title, asset, threat, vuln, L, Iv, lj, ij, treat, ctrls, cL, cI, tL, tI, owner) = r
        rr.append(dict(id=rid, title=title, inherent=L*Iv, current=cL*cI, target=tL*tI, impact=Iv,
                       band=band(L*Iv), cband=band(cL*cI), tband=band(tL*tI), treat=treat))
    m["risks"] = rr
    m["n_risks"] = len(rr)
    m["avg_inherent"] = round(statistics.mean(x["inherent"] for x in rr), 2)
    m["avg_current"] = round(statistics.mean(x["current"] for x in rr), 2)
    m["avg_target"] = round(statistics.mean(x["target"] for x in rr), 2)
    m["band_counts_inherent"] = {b: sum(x["band"] == b for x in rr) for b in ("Critical", "High", "Medium", "Low")}
    m["band_counts_current"] = {b: sum(x["cband"] == b for x in rr) for b in ("Critical", "High", "Medium", "Low")}
    m["hc_inherent"] = sum(x["inherent"] >= 11 for x in rr)
    m["crit_inherent"] = sum(x["inherent"] >= 16 for x in rr)
    m["hc_current"] = sum(x["current"] >= 11 for x in rr)
    m["crit_current"] = sum(x["current"] >= 16 for x in rr)
    m["above_appetite_current"] = [x["id"] for x in rr if x["current"] > APPETITE]
    m["above_appetite_target"] = [x["id"] for x in rr if x["target"] > APPETITE]
    m["risk_reduction_pct"] = round((sum(x["inherent"] for x in rr) - sum(x["current"] for x in rr)) / sum(x["inherent"] for x in rr) * 100, 1)
    # controls
    st = [c[10] for c in CONTROLS]
    m["n_controls"] = len(CONTROLS)
    m["ctrl_counts"] = {s: st.count(s) for s in (E, P, I, N)}
    m["CE"] = round(st.count(E) / len(CONTROLS) * 100, 1)
    m["CE_weighted"] = round(sum(STATUS_PTS[s] for s in st) / len(CONTROLS), 1)
    for k, ids in DOMAIN_GROUPS.items():
        m[k] = round(sum(STATUS_PTS[c[10]] for c in CONTROLS if c[0] in ids) / len(ids), 1)
    # critical gaps = non-effective control that mitigates an inherent Critical-band risk (score >= 16)
    gaps = set()
    for r in RISKS:
        if r[5] * r[6] >= 16:
            for cid in r[10].split(","):
                c = next(x for x in CONTROLS if x[0] == cid)
                if c[10] != E: gaps.add(cid)
    m["critical_gaps"] = sorted(gaps)
    # audit findings = every control not rated Effective
    m["audit_findings"] = sum(1 for c in CONTROLS if c[10] != E)
    m["audit_findings_by_rating"] = {"High": sum(1 for c in CONTROLS if c[10] in (I, N)),
                                     "Medium": sum(1 for c in CONTROLS if c[10] == P)}
    # compliance (satisfied = Fully or Mostly: PISF "effectively applied")
    cs = [q[4] for q in COMPLIANCE]
    m["n_req"] = len(COMPLIANCE)
    m["comp_counts"] = {s: cs.count(s) for s in (FC, MC, PC, NC)}
    m["compliance"] = round(sum(x in (FC, MC) for x in cs) / len(cs) * 100, 1)
    m["compliance_strict"] = round(cs.count(FC) / len(cs) * 100, 1)
    m["compliance_weighted"] = round(sum(W_COMP[s] for s in cs) / len(cs) * 100, 1)
    pisf = [q for q in COMPLIANCE if q[1].startswith("PISF")]
    m["pisf_n"] = len(pisf)
    m["pisf_satisfied"] = sum(q[4] in (FC, MC) for q in pisf)
    m["pisf_compliance"] = round(m["pisf_satisfied"] / len(pisf) * 100, 1)
    m["pisf_weighted"] = round(sum(W_COMP[q[4]] for q in pisf) / len(pisf) * 100, 1)
    ev = [e[6] for e in EVIDENCE]
    m["evidence_counts"] = {s: ev.count(s) for s in ("Sufficient", "Insufficient", "Missing")}
    m["maturity"] = round(statistics.mean(x[1] for x in MATURITY), 2)
    got = sum(x[1] for x in AI_READINESS); mx = 2 * len(AI_READINESS)
    m["ai_readiness"] = round(got / mx * 10, 1); m["ai_got"] = got; m["ai_max"] = mx
    m["status"] = ("INITIAL" if m["maturity"] < 2 else "DEVELOPING" if m["maturity"] < 3
                   else "DEFINED" if m["maturity"] < 4 else "MANAGED")
    return m


def assurance_score(m):
    """Final assurance score /100 = mean of five normalised pillars."""
    parts = {
     "Governance maturity (M/5 x 100)": round(m["maturity"] / 5 * 100, 1),
     "Control effectiveness": m["CE"],
     "Compliance": m["compliance"],
     "Operational readiness (avg IAM, BC/DR, IR)": round((m["IAM Readiness"] + m["BC/DR Readiness"] + m["Incident Readiness"]) / 3, 1),
     "AI governance readiness (x10)": round(m["ai_readiness"] * 10, 1),
    }
    return parts, round(sum(parts.values()) / len(parts), 1)


if __name__ == "__main__":
    m = compute()
    json.dump(m, open("asp_metrics.json", "w"), indent=1)
    for k, v in m.items():
        if k != "risks": print(k, "=", v)
    print("final assurance score =", assurance_score(m)[1])
