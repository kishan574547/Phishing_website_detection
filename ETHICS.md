# Defensive Cybersecurity & Ethical Scope Agreement (ETHICS.md)

**Project Title:** Machine Learning-Based Phishing Website Detection as a Countermeasure to Social Engineering Attacks  
**Dual Submission:** Capstone Project & Ethical Hacking Course  
**Standard of Conduct:** Strictly Defensive, Offline-First, and Non-Adversarial Against Real Targets  

---

## 1. Executive Statement & Ethical Mandate
This software suite is developed exclusively for **defensive security engineering**, security telemetry, and academic research. The primary objective is to defend end-users and organizational networks from credential harvesting, brand impersonation, and social engineering vectors delivered through deceptive URLs and messages.

Under no circumstances may any part of this software, its associated tooling, or its models be employed for offensive targeting, credential harvesting, harassment, denial-of-service, or unauthorized reconnaissance against third-party systems.

---

## 2. Strict Defensive Scope & Prohibitions
To ensure strict adherence to cybersecurity ethics and legal boundaries:

1. **No Phishing Page or Kit Generation:** This repository does not host, generate, clone, or facilitate the deployment of deceptive web pages, login portals, phishing kits, or credential capture mechanisms.
2. **No Real Domain Reconnaissance or Scanning:** The detector operates under an **offline-first paradigm**. It does not perform active probing, scanning, port knocking, fuzzing, or contact against external real-world servers, domains, or infrastructure.
3. **No Execution or Rendering of Unsafe Content:** The system never executes JavaScript, renders browser DOMs, or downloads binary payloads from suspected or untrusted URLs. Network interactions (e.g. WHOIS and static HTML inspection) are strictly sandboxed behind opt-in configuration flags (`OFFLINE_MODE=True` by default) with rigid size caps and timeouts.
4. **String-Level Adversarial Testing Only:** All adversarial evasion robustness testing performed by the "Red Team Test Lab" is conducted **strictly at the string and syntactical level**. URL mutations (e.g., character swapping, homoglyph punycode generation, subdomain stuffing, and octal IP encodings) are synthesized in-memory purely as offline test inputs to stress-test and harden the detection boundaries of our own machine learning algorithms. No synthetic URL is ever registered, hosted, or resolved over the internet.

---

## 3. Legal and Regulatory Compliance
The design, testing, and deployment of this project comply with ethical norms and governing statutory frameworks:
- **Computer Fraud and Abuse Act (CFAA, 18 U.S.C. § 1030):** Zero unauthorized access, transmission of code causing impairment, or damage to protected computers.
- **UK Computer Misuse Act 1990:** Zero unauthorized access to computer material or creation of unauthorized acts with intent to impair computer operations.
- **Institutional Review & Academic Honor Codes:** Designed to demonstrate technical mastery in machine learning, explainable AI, secure API architectures, and threat modeling while upholding the highest ethical standards of cybersecurity research.

---

## 4. Responsible Disclosure and Reporting
If any vulnerability is identified within the detector, backend API, or feature extraction pipeline, findings must be reported through controlled, internal administrative channels. Remediation guidance is provided in `SECURITY_REVIEW.md` and `THREAT_MODEL.md`.

---
*Authorized for academic capstone evaluation and defensive cybersecurity laboratory coursework.*

