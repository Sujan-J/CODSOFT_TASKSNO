# CyberShield – Phishing Awareness and Education Platform

## 1. Project Title
**CyberShield – Phishing Awareness and Education Platform**

---

## 2. Project Overview
CyberShield is an interactive, defensive cybersecurity web application built to help students and everyday internet users understand phishing attacks, recognize suspicious emails and spoofed websites, resist social engineering tactics, and build safe digital habits. Designed with a modern dark cybersecurity dashboard interface, the platform runs 100% locally in any web browser without requiring a backend server, database, or paid APIs.

---

## 3. Problem Statement
Phishing remains one of the most common entry points for account takeovers, financial fraud, and organizational data breaches. Attackers rarely rely on breaking encryption directly; instead, they exploit human psychology—urgency, fear, authority, and curiosity—combined with lookalike domains and deceptive emails. Many beginners and students lack hands-on, risk-free environments where they can practice inspecting suspicious messages and URLs before encountering real threats.

---

## 4. Project Objectives
- Educate users on what phishing is, why people fall victim to it, and how the 5-stage phishing attack lifecycle works.
- Explain six major phishing types (`Email Phishing`, `Spear Phishing`, `Smishing`, `Vishing`, `Clone Phishing`, and `Website Spoofing`) using clear definitions and clearly marked fictional examples.
- Provide a safe, interactive **Spot the Phishing Email** lab with realistic fictional email simulations.
- Teach URL anatomy and HTTPS limitations alongside a **100% local URL Inspection Exercise** that parses entered text without ever visiting or fetching the submitted URL.
- Summarize documented real-world phishing case studies alongside practical defense rules, a 12-question assessment quiz, and a daily cyber hygiene checklist.

---

## 5. Features
- **Responsive Dark Cybersecurity Dashboard**: Sticky navigation bar, reading progress indicator, mobile hamburger menu, and module exploration tracker (`Modules Explored: X / 10`).
- **Interactive Phishing Lifecycle Explorer**: Visual 5-stage flow diagram plus interactive stage tabs showing attacker actions and defensive breakpoints.
- **Channel-Filterable Phishing Types**: Filter cards across *All Types*, *Email & SMS*, *Targeted & Voice*, and *Website Spoofing*.
- **Spot the Phishing Email Lab (3 Scenarios)**: Interactive inbox preview where learners click suspicious sender addresses, urgent wording, link previews, and attachments to reveal analyst explanations.
- **Local-Only URL Inspector**: Parses protocol, subdomain(s), registered domain owner, path/query, `@` tricks, raw IP hosts, Punycode (`xn--`), typosquatting digits/hyphens, and lure keywords completely offline in browser memory.
- **12-Question Interactive Quiz**: Enforces answer submission before revealing feedback/explanations, tracks live score, renders a final tier + question-by-question review, and supports clean retakes.
- **Personal Cyber Hygiene Checklist**: Interactive 8-item readiness tracker with live completion counter and reset button.
- **Accessible Semantic Markup**: Skip-to-content link, keyboard focus outlines, `aria-live` status updates, and `prefers-reduced-motion` support.

---

## 6. Technology Stack
- **HTML5**: Semantic structure (`header`, `nav`, `main`, `section`, `article`, `figure`, `footer`) and ARIA accessibility attributes.
- **CSS3**: Custom properties (CSS variables), CSS Grid & Flexbox responsive layouts, subtle gradients, and media queries for desktop, tablet, and mobile viewports.
- **Vanilla JavaScript (ES6+)**: Modular DOM rendering, `IntersectionObserver` scroll tracking, local string/URL parser, interactive email simulation engine, and quiz state machine.
- **Local SVG Graphics**: Custom vector illustrations stored in `images/` with zero external CDN dependencies.

---

## 7. Folder Structure
```text
Task2_Phishing_Awareness/
|-- index.html              # Semantic 10-module web interface
|-- style.css               # Dark cybersecurity theme & responsive styles
|-- script.js               # Interactive labs, URL parser, quiz & checklist logic
|-- images/
|   |-- favicon.svg               # Brand shield icon
|   |-- hero-shield.svg           # Module 1 hero cybersecurity illustration
|   |-- lifecycle-flow.svg        # Module 2 five-stage phishing lifecycle diagram
|   |-- url-anatomy.svg           # Module 5 legitimate vs. deceptive URL diagram
|   |-- screenshot-hero.png       # Captured screenshot: Hero Dashboard
|   |-- screenshot-email-lab.png  # Captured screenshot: Interactive Email Lab
|   |-- screenshot-url-inspector.png # Captured screenshot: Local URL Inspector
|   |-- screenshot-quiz.png       # Captured screenshot: Quiz Final Results
|-- README.md                     # Project documentation
```

---

## 8. Installation Instructions
No package installation (`npm install` or `pip install`) or external dependencies are required.

1. Clone or download the repository:
   ```bash
   git clone <your-CODSOFT_TASKSNO-repo-url>
   cd CODSOFT_TASKSNO/Task2_Phishing_Awareness
   ```

---

## 9. How to Run Locally
### Option A: Open Directly in a Browser
Double-click `index.html` inside `Task2_Phishing_Awareness/` or open it with Chrome, Edge, or Firefox.

### Option B: Run Using a Local HTTP Server (Recommended for Demos)
If Python 3 is installed:
```bash
cd Task2_Phishing_Awareness
python -m http.server 8000
```
Then open `http://localhost:8000` in your web browser.

---

## 10. Module Explanations
1. **Module 1 – Home / Hero Dashboard**: Introduces CyberShield ("Think Before You Click!"), highlights platform metrics, displays the hero illustration, and provides direct navigation cards to all modules.
2. **Module 2 – What Is Phishing?**: Explains impersonation, human psychology, credential/data theft, and the 5-stage phishing lifecycle with interactive defensive breakpoints.
3. **Module 3 – Types of Phishing**: Covers Email Phishing, Spear Phishing, Smishing, Vishing, Clone Phishing, and Website Spoofing with category filters and fictional `.example` scenarios.
4. **Module 4 – Spot the Phishing Email**: Lets learners inspect three fictional emails (Bank Alert, IT Helpdesk, Parcel Invoice), identify red flags, read analyst notes, reveal all flags, or reset.
5. **Module 5 – Fake Website Awareness**: Explains URL anatomy, lookalike domains, HTTPS padlock limitations, and fake login traps with a local-only URL inspection tool.
6. **Module 6 – Social Engineering**: Breaks down Urgency, Fear & Panic, Authority Impersonation, Rewards & Fake Offers, and Trust Manipulation with safe response guidelines.
7. **Module 7 – Real-World Case Studies**: Summarizes documented incidents (2013 Target / Fazio Mechanical Services, 2016 John Podesta spear-phishing, 2020 Twitter VIP vishing attack) plus one clearly labeled fictional student scenario.
8. **Module 8 – Cybersecurity Safety Tips**: Presents eight daily protective practices including sender verification, MFA, password managers, attachment safety, and reporting.
9. **Module 9 – Interactive Phishing Quiz**: Delivers 12 multiple-choice questions with hidden answers until submission, instant explanations, score tiers, and retake support.
10. **Module 10 – Final Learning Summary**: Reinforces key takeaways and provides an interactive 8-item Personal Cyber Hygiene Checklist.

---

## 11. Testing Instructions
Automated live-browser verification was performed against a local HTTP server (`http://127.0.0.1:8123` and `http://127.0.0.1:8124` after final bug-fix verification) covering:
- **Asset & Console Check**: Confirmed 0 console errors and all local resources (`index.html`, `style.css`, `script.js`, and all 4 SVG files) returned HTTP `200 OK` and rendered visibly.
- **Navigation & Responsiveness**: Verified desktop (`1280x800`) and mobile (`390x844`) layouts, scroll reading progress indicator (`0%` at top increasing while scrolling), mobile hamburger toggle (`aria-expanded`), and zero unintended horizontal page overflow.
- **Interactive Modules**:
  - Module 2 lifecycle stage tabs (`Stage 1` -> `Stage 3` -> `Stage 5`)
  - Module 3 type filter counts (`6` -> `3` -> `6`)
  - Module 4 all three fictional email scenarios (`Email 1`, `Email 2`, `Email 3`), `Reveal All Flags` (`5/5` on Email 1; `6/6` on Email 3), and `Reset Email` (`0/5` and `0/6`)
  - Module 5 local URL inspector across all 5 presets, empty/whitespace/missing-domain invalid inputs (rejecting spaces and non-domain strings cleanly), and XSS payload inputs (`<script>alert('xss')</script>` and `https://test.example/<img src=x onerror=alert(1)>` rendered safely with 0 alert dialogs and no navigation)
  - Modules 6–8 card visibility (5 social engineering cards, 4 case studies, 8 safety tips)
  - Module 9 12-question quiz (answer hidden before Submit, instant feedback + explanation after Submit, all 12 questions scored to `12 / 12` / `100%` `Cyber Defender Tier`, and `Retake Quiz` reset to `Question 1 of 12`, `Score: 0`)
  - Module 10 hygiene checklist counter (`0/8` -> `2/8` -> `Reset Checklist` -> `0/8`).

### Manual Verification Checklist for Evaluators
1. Open `index.html` in a desktop browser and resize down to mobile width (~390px) to verify responsive cards and hamburger menu.
2. Click through Modules 2–8 and test every filter, tab, email clue button, and URL preset.
3. Enter a custom fictional text string into the URL Inspector and confirm no external webpage is opened.
4. Complete the 12-question quiz and verify **Retake Quiz** resets the score to `0`.

---

## 12. Screenshots

### 1. CyberShield Home Dashboard
![CyberShield Home Dashboard](images/screenshot-hero.png)

### 2. Interactive Phishing Email Lab
![CyberShield Interactive Email Lab](images/screenshot-email-lab.png)

### 3. Local-Only URL Inspector Results
![CyberShield URL Inspector Results](images/screenshot-url-inspector.png)

### 4. Interactive Quiz Final Results
![CyberShield Quiz Final Results](images/screenshot-quiz.png)

---

## 13. Learning Outcomes
- Understanding how social engineering and domain spoofing work together in real phishing campaigns.
- Building clean, accessible, zero-dependency HTML5/CSS3/Vanilla JS web applications.
- Designing safe client-side security tools (parsing URLs strictly as local strings without navigation or execution).
- Managing interactive application state across tabs, filters, checklists, and multi-step quizzes.

---

## 14. Future Enhancements
- Add optional `localStorage` persistence for quiz high scores and checklist progress (with a clear privacy toggle).
- Add more interactive SMS (smishing) and chat simulation scenarios in Module 4.
- Add printable/exportable completion summary certificates for classroom workshops.
- Add light/high-contrast accessibility theme toggle.

---

## 15. Ethical and Security Considerations
CyberShield is strictly a **defensive cybersecurity education project**.
- It **never** collects passwords, OTPs, emails, or personal user data.
- It **never** sends emails, hosts credential-harvesting pages, or executes external scripts.
- All simulated examples use reserved `.example` fictional domains, and the URL inspection tool parses input locally in memory without making network requests.

---

## 16. CodSoft Internship Task Reference
- **Organization**: CodSoft
- **Domain**: Cyber Security
- **Intern**: J Sujan
- **Batch**: DEC BATCH C42
- **Task**: Task 2 – Phishing Awareness Program
- **Repository**: `CODSOFT_TASKSNO`
