'use strict';

/**
 * CyberShield – Interactive Phishing Awareness & Education Platform
 * Runs 100% locally in the browser with zero backend or credential collection.
 */

/* =====================================================
   1. MODULE DATA DEFINITIONS
   ===================================================== */

const LIFECYCLE_STAGES = [
  {
    title: 'Stage 1: Reconnaissance & Bait Preparation',
    description:
      'Attackers select a trusted organization (bank, university, delivery courier, or IT team) and research targets via public websites or social media. They prepare fake sender names, lookalike domains, and convincing message templates.',
    defense:
      'Defense Breakpoint: Limit sensitive personal details shared publicly online and use separate emails for critical financial or academic accounts.'
  },
  {
    title: 'Stage 2: Deceptive Delivery',
    description:
      'The attacker delivers the lure through bulk email, targeted spear-phishing, SMS text messages (smishing), phone calls (vishing), or cloned messages containing modified links or files.',
    defense:
      'Defense Breakpoint: Inspect the full sender email address or caller identity carefully—never rely solely on display names or caller ID.'
  },
  {
    title: 'Stage 3: Human Trigger (Social Engineering)',
    description:
      'The message pushes emotional buttons—urgency ("act in 30 minutes"), fear ("account suspended"), authority ("from your manager"), or excitement ("claim your reward")—to rush you past careful verification.',
    defense:
      'Defense Breakpoint: Pause whenever a message pressures you to act immediately. Urgency is the single most common phishing signal.'
  },
  {
    title: 'Stage 4: Action / Credential or Malware Trap',
    description:
      'If the victim clicks the link, opens an unexpected attachment, or shares an OTP code over the phone, the attacker captures login credentials on a fake site or deploys malware onto the device.',
    defense:
      'Defense Breakpoint: Never enter passwords through email or SMS links. Open a saved bookmark or type the official domain manually, and avoid unexpected attachments.'
  },
  {
    title: 'Stage 5: Account Compromise & Impact',
    description:
      'Using stolen passwords or session tokens, attackers take over accounts, steal money or private data, read internal emails, or launch follow-up phishing messages to the victim’s contacts.',
    defense:
      'Defense Breakpoint: Enable Multi-Factor Authentication (ideally authenticator apps or hardware security keys) and immediately report suspicious attempts to protect others.'
  }
];

const EMAIL_SCENARIOS = [
  {
    id: 0,
    windowTitle: 'Inbox • Message Preview (Fictional Simulation 1 of 3)',
    fromLabel: 'NorthStar Bank Security <alerts@northstar-verify-login.example>',
    fromIsDanger: true,
    fromNote:
      'Spoofed Sender Domain: Although the display name says "NorthStar Bank Security", the actual email domain is "northstar-verify-login.example" instead of the official "northstarbank.example".',
    toLabel: 'student.user@campus.example',
    subject: 'URGENT ACTION REQUIRED: Account Suspended Within 2 Hours!',
    subjectIsDanger: true,
    subjectNote:
      'Artificial Urgency & Fear: Words like "URGENT ACTION REQUIRED" and a 2-hour threat are classic social engineering pressure tactics.',
    greeting: 'Dear Valued Customer,',
    greetingIsDanger: false,
    greetingNote:
      'Generic Greeting (Minor Clue / Context): Many bulk phishing emails say "Dear Valued Customer" rather than your name, though some legitimate newsletters do too—always verify stronger technical clues like sender domain and URLs.',
    paragraphs: [
      {
        id: 'e1-p1',
        text: 'We detected unauthorized login attempts on your online banking profile. Your account access has been temporarily restricted to protect your balance.',
        isDanger: false,
        note: 'Fear-Based Context: Notice how the message creates anxiety about losing account access without giving verifiable reference details.'
      },
      {
        id: 'e1-p2',
        text: 'Reply to this email with your 6-digit OTP code or confirm your password immediately so our team can unlock your funds.',
        isDanger: true,
        note: 'Credential & OTP Request: Legitimate banks never ask you to reply with passwords, PINs, or one-time verification codes.'
      }
    ],
    ctaButton: {
      id: 'e1-cta',
      label: 'Verify Account Immediately',
      previewUrl: 'https://northstarbank.com.session-check.example/login',
      isDanger: true,
      note: 'Deceptive Subdomain URL: The visible text hides the real owner. Look right before the first "/"—the actual domain is "session-check.example", NOT "northstarbank.com".'
    },
    attachment: {
      id: 'e1-att',
      name: 'Account_Unlock_Form.html',
      isDanger: true,
      note: 'Suspicious HTML Attachment: Attackers often attach ".html" files containing local fake login forms to bypass link scanners.'
    }
  },
  {
    id: 1,
    windowTitle: 'Inbox • Message Preview (Fictional Simulation 2 of 3)',
    fromLabel: 'ApexTech IT Helpdesk <support-desk@apextech-portal-reset.example>',
    fromIsDanger: true,
    fromNote:
      'Lookalike IT Domain: Official internal IT emails come from the company’s verified domain (e.g., "@apextech.example"), not a newly invented "-portal-reset" domain.',
    toLabel: 'intern@apextech.example',
    subject: 'Mandatory: Reset Your VPN Password Before 5:00 PM Today',
    subjectIsDanger: true,
    subjectNote:
      'Authority + Deadline Pressure: Impersonating internal IT with a same-day cutoff pressures interns and employees into obeying without checking.',
    greeting: 'Hello Team Member,',
    greetingIsDanger: false,
    greetingNote:
      'Context Check: An impersonal greeting combined with an internal IT request is worth questioning, especially if your IT department normally addresses staff by name.',
    paragraphs: [
      {
        id: 'e2-p1',
        text: 'All employees and interns must migrate to the updated VPN gateway today. Failure to verify your corporate password will deactivate your workstation access.',
        isDanger: true,
        note: 'Threat of Access Revocation: Threatening sudden job or workstation lockout is a common authority-impersonation tactic.'
      },
      {
        id: 'e2-p2',
        text: 'Please sign in below using your current corporate username and password to synchronize your MFA token.',
        isDanger: false,
        note: 'Verify Process Out-of-Band: Real IT teams announce major VPN migrations through official internal portals, not surprise credential links.'
      }
    ],
    ctaButton: {
      id: 'e2-cta',
      label: 'Synchronize Corporate Login',
      previewUrl: 'https://sso.apextech-verify-auth.example/vpn-sync',
      isDanger: true,
      note: 'External Lookalike Portal: The URL points to "apextech-verify-auth.example", an external lookalike domain rather than the official "apextech.example" SSO server.'
    },
    attachment: {
      id: 'e2-att',
      name: 'VPN_Update_Patch.zip',
      isDanger: true,
      note: 'Unexpected Archive Attachment: IT departments do not distribute urgent security patches as unsolicited ".zip" attachments via email.'
    }
  },
  {
    id: 2,
    windowTitle: 'Inbox • Message Preview (Fictional Simulation 3 of 3)',
    fromLabel: 'SwiftParcel Delivery <billing@swiftparce1-express.example>',
    fromIsDanger: true,
    fromNote:
      'Typosquatted Domain: Look closely at "swiftparce1"—the letter "l" was replaced with the number "1" to deceive quick readers.',
    toLabel: 'jsujan.demo@mail.example',
    subject: 'Package Held at Customs — Unpaid Fee Notice (#SP-8841)',
    subjectIsDanger: true,
    subjectNote:
      'Curiosity & Delivery Lure: Unexpected parcel-held notices exploit routine online shopping habits to make victims act fast.',
    greeting: 'Dear Recipient,',
    greetingIsDanger: false,
    greetingNote:
      'Vague Recipient Details: Notice there is no real delivery address, merchant name, or verified tracking history matching anything you ordered.',
    paragraphs: [
      {
        id: 'e3-p1',
        text: 'Your express parcel could not be delivered because an import handling fee of ₹75 remains unpaid. Confirm payment within 12 hours or the package will be returned.',
        isDanger: true,
        note: 'Small-Fee Urgency Trick: Requesting a tiny fee with a 12-hour deadline lowers suspicion while harvesting full card or login details.'
      },
      {
        id: 'e3-p2',
        text: 'Enter your card PIN or net-banking password on the next screen to release your shipment immediately.',
        isDanger: true,
        note: 'Abnormal Payment Request: Legitimate courier payments never ask for your card PIN or net-banking password directly inside a form.'
      }
    ],
    ctaButton: {
      id: 'e3-cta',
      label: 'Pay Handling Fee Now',
      previewUrl: 'http://203.0.113.77/swiftparcel/pay-fee',
      isDanger: true,
      note: 'Raw IP + Unencrypted HTTP: No legitimate courier sends payment links using unencrypted "http://" and a raw IP address instead of a verified company domain.'
    },
    attachment: {
      id: 'e3-att',
      name: 'Customs_Receipt_Invoice.docm',
      isDanger: true,
      note: 'Macro-Enabled Document (.docm): Files ending in ".docm" or ".xlsm" can execute malicious macros if opened and enabled.'
    }
  }
];

const QUIZ_QUESTIONS = [
  {
    topic: 'Phishing Fundamentals',
    question: 'What is the primary goal of most phishing attacks?',
    options: [
      'To improve a website’s search engine ranking',
      'To deceive users into revealing sensitive information or running malicious files',
      'To encrypt server traffic using SSL/TLS certificates',
      'To back up user passwords in an online vault'
    ],
    correctIndex: 1,
    explanation:
      'Phishing relies on impersonation and social engineering to trick victims into handing over credentials, OTPs, payment details, or opening malware.'
  },
  {
    topic: 'Types of Phishing',
    question: 'Which term describes a phishing attack customized for a specific individual using details from their public profile or workplace?',
    options: ['Vishing', 'Smishing', 'Spear phishing', 'Domain parking'],
    correctIndex: 2,
    explanation:
      'Spear phishing targets a specific person or organization with tailored details, making the message look far more believable than mass phishing.'
  },
  {
    topic: 'Types of Phishing',
    question: 'An attacker calls you pretending to be from your bank’s fraud team and asks you to read out an SMS OTP. What type of phishing is this?',
    options: ['Vishing', 'Clone phishing', 'Website defacement', 'SQL injection'],
    correctIndex: 0,
    explanation:
      'Vishing (voice phishing) uses phone calls or VoIP—often with urgent stories—to manipulate victims over voice communication.'
  },
  {
    topic: 'URL Inspection',
    question: 'In the fictional URL "https://northstarbank.com.verify-login.example/auth", who actually owns the website?',
    options: [
      'northstarbank.com',
      'https',
      'verify-login.example',
      '/auth'
    ],
    correctIndex: 2,
    explanation:
      'Always read the registered domain immediately to the left of the first single "/". Here, "northstarbank.com" is merely a deceptive subdomain of "verify-login.example".'
  },
  {
    topic: 'HTTPS Limitations',
    question: 'What does the HTTPS padlock icon in a browser address bar guarantee?',
    options: [
      'The website belongs to a verified, trustworthy company',
      'The connection between your browser and that server is encrypted in transit',
      'The webpage is completely free from phishing or scams',
      'Your password manager will automatically trust the page'
    ],
    correctIndex: 1,
    explanation:
      'HTTPS only means traffic is encrypted. Attackers routinely enable free TLS certificates on fake login sites, so a padlock alone never proves legitimacy.'
  },
  {
    topic: 'Email Red Flags',
    question: 'Which email attachment extension should raise an immediate red flag when received unexpectedly?',
    options: [
      '.txt (plain text note)',
      '.png (standard image)',
      '.docm or .html (macro-enabled document or local login script)',
      '.pdf from a verified internal syllabus portal'
    ],
    correctIndex: 2,
    explanation:
      'Unexpected ".docm" files can contain dangerous macros, and ".html" attachments are commonly used to render offline phishing login pages.'
  },
  {
    topic: 'Social Engineering',
    question: 'Why do attackers frequently include 30-minute or 2-hour countdown threats in phishing messages?',
    options: [
      'To reduce email server storage costs',
      'To trigger panic and stop you from verifying the request calmly',
      'Because encryption keys expire after two hours',
      'To comply with banking regulations'
    ],
    correctIndex: 1,
    explanation:
      'Artificial urgency rushes decision-making so victims skip checking sender addresses, URLs, or official channels.'
  },
  {
    topic: 'Clone Phishing',
    question: 'How does clone phishing work?',
    options: [
      'Attackers copy a real, previously sent email and replace its safe link or attachment with a malicious one',
      'Attackers install two copies of an antivirus program on a laptop',
      'Attackers guess your Wi-Fi password using brute force',
      'Attackers send blank text messages to test mobile signal strength'
    ],
    correctIndex: 0,
    explanation:
      'Clone phishing exploits familiarity by duplicating a legitimate message and claiming an updated link or file is attached.'
  },
  {
    topic: 'Real-World Case Lessons',
    question: 'In the 2016 John Podesta spear-phishing incident, how was the real destination of the fake Google alert link disguised inside the email?',
    options: [
      'Inside an encrypted ZIP archive',
      'Behind a shortened Bitly link redirecting to a lookalike domain',
      'Through a Bluetooth pairing request',
      'Via an official Google Play Store update'
    ],
    correctIndex: 1,
    explanation:
      'The email used a shortened Bitly URL that hid the spoofed domain "myaccount.google.com-securitysettingpage.tk", showing why shortened links in alerts should not be trusted.'
  },
  {
    topic: 'Defensive Controls',
    question: 'Why does a password manager help defend against website spoofing?',
    options: [
      'It blocks all incoming emails automatically',
      'It only auto-fills credentials when the exact registered domain matches',
      'It disables HTTPS on suspicious websites',
      'It converts SMS messages into voice calls'
    ],
    correctIndex: 1,
    explanation:
      'Password managers match exact domains—so if you land on a lookalike domain like "c1oudbox.example", your saved password will not auto-fill, alerting you immediately.'
  },
  {
    topic: 'Multi-Factor Authentication',
    question: 'Which MFA method provides the strongest protection against real-time adversary-in-the-middle phishing proxies?',
    options: [
      'Reusing the same security question across sites',
      'SMS text message codes only',
      'Phishing-resistant hardware security keys / FIDO2 passkeys',
      'Writing OTP codes in an email draft'
    ],
    correctIndex: 2,
    explanation:
      'FIDO2/WebAuthn hardware keys and passkeys cryptographically bind authentication to the genuine domain, preventing fake proxy sites from relaying them.'
  },
  {
    topic: 'Safe Response',
    question: 'You receive an urgent email claiming your university portal password was leaked and telling you to click a button to reset it. What is the safest response?',
    options: [
      'Click the link quickly before your account is locked',
      'Reply to the email asking if it is genuine',
      'Ignore the email link, open your saved university bookmark directly, and report the email',
      'Forward the email link to friends so they can test it first'
    ],
    correctIndex: 2,
    explanation:
      'Never click links or reply to suspicious alerts. Navigate independently via a trusted bookmark or official website and report the attempt.'
  }
];

/* =====================================================
   2. NAVIGATION, SCROLLSPY & MODULE TRACKING
   ===================================================== */

function initNavigationAndProgress() {
  const navToggle = document.getElementById('nav-toggle');
  const primaryNav = document.getElementById('primary-nav');
  const navLinks = Array.from(document.querySelectorAll('.nav-link'));
  const progressFill = document.getElementById('reading-progress-fill');
  const exploredCountEl = document.getElementById('explored-count');
  const moduleCards = Array.from(document.querySelectorAll('.module-card[data-module-link]'));
  const sections = Array.from(document.querySelectorAll('main > section[id]'));

  const exploredModules = new Set(['home']);

  function setMenuOpen(isOpen) {
    primaryNav.classList.toggle('open', isOpen);
    navToggle.setAttribute('aria-expanded', String(isOpen));
  }

  navToggle.addEventListener('click', () => {
    const isCurrentlyOpen = primaryNav.classList.contains('open');
    setMenuOpen(!isCurrentlyOpen);
  });

  navLinks.forEach((link) => {
    link.addEventListener('click', () => {
      setMenuOpen(false);
    });
  });

  document.addEventListener('keydown', (event) => {
    if (event.key === 'Escape' && primaryNav.classList.contains('open')) {
      setMenuOpen(false);
      navToggle.focus();
    }
  });

  function updateReadingProgress() {
    const scrollTop = window.scrollY;
    const docHeight = document.documentElement.scrollHeight - window.innerHeight;
    const ratio = docHeight > 0 ? Math.min(100, Math.max(0, (scrollTop / docHeight) * 100)) : 0;
    progressFill.style.width = `${ratio.toFixed(1)}%`;
  }

  window.addEventListener('scroll', updateReadingProgress, { passive: true });
  updateReadingProgress();

  function markSectionExplored(sectionId) {
    if (!sectionId) return;
    exploredModules.add(sectionId);
    exploredCountEl.textContent = String(Math.min(10, exploredModules.size));

    moduleCards.forEach((card) => {
      if (exploredModules.has(card.dataset.moduleLink)) {
        card.classList.add('explored');
      }
    });

    navLinks.forEach((link) => {
      const targetId = link.getAttribute('href').replace('#', '');
      link.classList.toggle('active', targetId === sectionId);
    });
  }

  if ('IntersectionObserver' in window) {
    const observer = new IntersectionObserver(
      (entries) => {
        entries.forEach((entry) => {
          if (entry.isIntersecting) {
            markSectionExplored(entry.target.id);
          }
        });
      },
      { rootMargin: '-25% 0px -55% 0px', threshold: 0.05 }
    );

    sections.forEach((section) => observer.observe(section));
  }
}

/* =====================================================
   3. MODULE 2: LIFECYCLE EXPLORER
   ===================================================== */

function initLifecycleExplorer() {
  const tabs = Array.from(document.querySelectorAll('.stage-tab'));
  const detailBox = document.getElementById('stage-detail');

  function renderStage(index) {
    const stage = LIFECYCLE_STAGES[index];
    if (!stage) return;

    tabs.forEach((tab, idx) => {
      const isSelected = idx === index;
      tab.classList.toggle('active', isSelected);
      tab.setAttribute('aria-selected', String(isSelected));
    });

    detailBox.replaceChildren();

    const heading = document.createElement('h4');
    heading.textContent = stage.title;

    const desc = document.createElement('p');
    desc.textContent = stage.description;

    const defense = document.createElement('div');
    defense.className = 'stage-defense';
    defense.textContent = stage.defense;

    detailBox.append(heading, desc, defense);
  }

  tabs.forEach((tab) => {
    tab.addEventListener('click', () => {
      const stageIndex = Number(tab.dataset.stage);
      renderStage(stageIndex);
    });
  });

  renderStage(0);
}

/* =====================================================
   4. MODULE 3: PHISHING TYPES FILTER
   ===================================================== */

function initTypesFilter() {
  const filterBtns = Array.from(document.querySelectorAll('.filter-btn'));
  const typeCards = Array.from(document.querySelectorAll('#phishing-types-grid .type-card'));

  filterBtns.forEach((btn) => {
    btn.addEventListener('click', () => {
      const selected = btn.dataset.filter;

      filterBtns.forEach((b) => b.classList.toggle('active', b === btn));

      typeCards.forEach((card) => {
        const matches = selected === 'all' || card.dataset.category === selected;
        card.classList.toggle('hidden', !matches);
      });
    });
  });
}

/* =====================================================
   5. MODULE 4: INTERACTIVE EMAIL ANALYSIS LAB
   ===================================================== */

function initEmailLab() {
  const scenarioBtns = Array.from(document.querySelectorAll('.scenario-btn'));
  const clientView = document.getElementById('email-client-view');
  const flagCounterEl = document.getElementById('email-flag-counter');
  const inspectorTitle = document.getElementById('inspector-title');
  const inspectorBody = document.getElementById('inspector-body');
  const foundFlagsList = document.getElementById('found-flags-list');
  const revealAllBtn = document.getElementById('reveal-email-flags-btn');
  const resetBtn = document.getElementById('reset-email-lab-btn');

  let activeEmailIndex = 0;
  // Store found flag clues per email index
  const discoveredByScenario = EMAIL_SCENARIOS.map(() => new Map());

  function countDangerZones(scenario) {
    let total = 0;
    if (scenario.fromIsDanger) total += 1;
    if (scenario.subjectIsDanger) total += 1;
    if (scenario.greetingIsDanger) total += 1;
    scenario.paragraphs.forEach((p) => {
      if (p.isDanger) total += 1;
    });
    if (scenario.ctaButton.isDanger) total += 1;
    if (scenario.attachment.isDanger) total += 1;
    return total;
  }

  function updateSidebarSummary() {
    const scenario = EMAIL_SCENARIOS[activeEmailIndex];
    const discoveredMap = discoveredByScenario[activeEmailIndex];
    const totalDanger = countDangerZones(scenario);

    flagCounterEl.textContent = `Red Flags Found: ${discoveredMap.size} / ${totalDanger}`;
    foundFlagsList.replaceChildren();

    if (discoveredMap.size === 0) {
      const emptyLi = document.createElement('li');
      emptyLi.className = 'empty-note';
      emptyLi.textContent = 'No red flags flagged yet. Start inspecting the email on the left!';
      foundFlagsList.appendChild(emptyLi);
      return;
    }

    discoveredMap.forEach((noteText) => {
      const li = document.createElement('li');
      li.textContent = noteText;
      foundFlagsList.appendChild(li);
    });
  }

  function showAnalystFeedback(isDanger, titleText, bodyText) {
    inspectorTitle.textContent = titleText;
    inspectorBody.className = `inspector-body inspector-feedback-box ${isDanger ? 'danger' : 'neutral'}`;
    inspectorBody.textContent = bodyText;
  }

  function handleClueSelection(clueId, isDanger, labelTitle, noteText, buttonEl) {
    const discoveredMap = discoveredByScenario[activeEmailIndex];

    if (isDanger) {
      buttonEl.classList.add('flagged-danger');
      discoveredMap.set(clueId, noteText);
      showAnalystFeedback(true, `Red Flag Detected: ${labelTitle}`, noteText);
    } else {
      buttonEl.classList.add('flagged-neutral');
      showAnalystFeedback(false, `Context Check: ${labelTitle}`, noteText);
    }

    updateSidebarSummary();
  }

  function createClueButton(clueId, text, isDanger, labelTitle, noteText, extraClass = '') {
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = `email-clue-btn ${extraClass}`.trim();
    btn.dataset.clueId = clueId;
    btn.textContent = text;

    const discoveredMap = discoveredByScenario[activeEmailIndex];
    if (isDanger && discoveredMap.has(clueId)) {
      btn.classList.add('flagged-danger');
    }

    btn.addEventListener('click', () => {
      handleClueSelection(clueId, isDanger, labelTitle, noteText, btn);
    });

    return btn;
  }

  function renderEmailScenario() {
    const scenario = EMAIL_SCENARIOS[activeEmailIndex];
    clientView.replaceChildren();

    // Window header bar
    const windowBar = document.createElement('div');
    windowBar.className = 'email-window-bar';
    const dots = document.createElement('div');
    dots.className = 'window-dots';
    dots.setAttribute('aria-hidden', 'true');
    dots.append(document.createElement('span'), document.createElement('span'), document.createElement('span'));
    const barTitle = document.createElement('span');
    barTitle.textContent = scenario.windowTitle;
    windowBar.append(dots, barTitle);

    // Email metadata header
    const metaHeader = document.createElement('div');
    metaHeader.className = 'email-header-meta';

    const fromRow = document.createElement('div');
    fromRow.className = 'email-meta-row';
    const fromLabel = document.createElement('span');
    fromLabel.className = 'email-meta-label';
    fromLabel.textContent = 'From:';
    fromRow.append(
      fromLabel,
      createClueButton('from', scenario.fromLabel, scenario.fromIsDanger, 'Sender Address', scenario.fromNote)
    );

    const toRow = document.createElement('div');
    toRow.className = 'email-meta-row';
    const toLabel = document.createElement('span');
    toLabel.className = 'email-meta-label';
    toLabel.textContent = 'To:';
    const toVal = document.createElement('span');
    toVal.textContent = scenario.toLabel;
    toRow.append(toLabel, toVal);

    const subjRow = document.createElement('div');
    subjRow.className = 'email-meta-row';
    const subjLabel = document.createElement('span');
    subjLabel.className = 'email-meta-label';
    subjLabel.textContent = 'Subject:';
    subjRow.append(
      subjLabel,
      createClueButton('subject', scenario.subject, scenario.subjectIsDanger, 'Subject Line', scenario.subjectNote)
    );

    metaHeader.append(fromRow, toRow, subjRow);

    // Email body
    const body = document.createElement('div');
    body.className = 'email-body';

    body.appendChild(
      createClueButton('greeting', scenario.greeting, scenario.greetingIsDanger, 'Greeting', scenario.greetingNote)
    );

    scenario.paragraphs.forEach((p, idx) => {
      body.appendChild(
        createClueButton(p.id, p.text, p.isDanger, `Message Paragraph ${idx + 1}`, p.note)
      );
    });

    // Safe simulated CTA button (never navigates!)
    const ctaBtn = document.createElement('button');
    ctaBtn.type = 'button';
    ctaBtn.className = 'email-cta-mock';
    ctaBtn.dataset.clueId = scenario.ctaButton.id;
    const ctaLabelSpan = document.createElement('span');
    ctaLabelSpan.textContent = scenario.ctaButton.label;
    const ctaPreviewSpan = document.createElement('span');
    ctaPreviewSpan.className = 'email-cta-preview';
    ctaPreviewSpan.textContent = `Simulated Link Preview -> ${scenario.ctaButton.previewUrl}`;
    ctaBtn.append(ctaLabelSpan, ctaPreviewSpan);

    if (scenario.ctaButton.isDanger && discoveredByScenario[activeEmailIndex].has(scenario.ctaButton.id)) {
      ctaBtn.classList.add('flagged-danger');
    }

    ctaBtn.addEventListener('click', () => {
      handleClueSelection(
        scenario.ctaButton.id,
        scenario.ctaButton.isDanger,
        'Call-to-Action Link',
        scenario.ctaButton.note,
        ctaBtn
      );
    });
    body.appendChild(ctaBtn);

    // Attachment simulation
    body.appendChild(
      createClueButton(
        scenario.attachment.id,
        `Attachment: ${scenario.attachment.name}`,
        scenario.attachment.isDanger,
        'Email Attachment',
        scenario.attachment.note,
        'attachment-chip'
      )
    );

    clientView.append(windowBar, metaHeader, body);
    updateSidebarSummary();
  }

  function resetAnalystPrompt() {
    inspectorTitle.textContent = 'Click any highlighted area in the email';
    inspectorBody.className = 'inspector-body';
    inspectorBody.textContent =
      'Select a field inside the fictional email (such as the sender address, urgent sentence, link button, or attachment) to check whether it is a phishing red flag or a normal detail.';
  }

  scenarioBtns.forEach((btn) => {
    btn.addEventListener('click', () => {
      activeEmailIndex = Number(btn.dataset.emailId);
      scenarioBtns.forEach((b) => b.classList.toggle('active', b === btn));
      resetAnalystPrompt();
      renderEmailScenario();
    });
  });

  revealAllBtn.addEventListener('click', () => {
    const scenario = EMAIL_SCENARIOS[activeEmailIndex];
    const discoveredMap = discoveredByScenario[activeEmailIndex];

    if (scenario.fromIsDanger) discoveredMap.set('from', scenario.fromNote);
    if (scenario.subjectIsDanger) discoveredMap.set('subject', scenario.subjectNote);
    if (scenario.greetingIsDanger) discoveredMap.set('greeting', scenario.greetingNote);
    scenario.paragraphs.forEach((p) => {
      if (p.isDanger) discoveredMap.set(p.id, p.note);
    });
    if (scenario.ctaButton.isDanger) discoveredMap.set(scenario.ctaButton.id, scenario.ctaButton.note);
    if (scenario.attachment.isDanger) discoveredMap.set(scenario.attachment.id, scenario.attachment.note);

    renderEmailScenario();
    showAnalystFeedback(
      true,
      'All Red Flags Revealed',
      'Review every highlighted zone in the email and the complete breakdown list below.'
    );
  });

  resetBtn.addEventListener('click', () => {
    discoveredByScenario[activeEmailIndex].clear();
    resetAnalystPrompt();
    renderEmailScenario();
  });

  renderEmailScenario();
}

/* =====================================================
   6. MODULE 5: LOCAL-ONLY URL INSPECTOR
   ===================================================== */

function analyzeUrlLocally(rawInput) {
  const trimmed = rawInput.trim();
  if (!trimmed) {
    return { error: 'Please enter a fictional URL string to inspect locally.' };
  }

  const signals = [];
  let riskScore = 0;

  // Reject or flag unsafe non-HTTP schemes immediately
  const lower = trimmed.toLowerCase();
  if (lower.startsWith('javascript:') || lower.startsWith('data:') || lower.startsWith('vbscript:')) {
    return {
      protocol: lower.split(':')[0] + ':',
      subdomain: 'N/A',
      registeredDomain: 'None (Script Scheme)',
      path: trimmed,
      verdictClass: 'badge-rose',
      verdictText: 'High Risk: Executable / Script URI Scheme',
      signals: [
        'Uses a script or data URI scheme rather than a web domain. Never trust links beginning with javascript: or data:.'
      ]
    };
  }

  let normalized = trimmed;
  let hadMissingScheme = false;
  if (!/^[a-zA-Z][a-zA-Z\d+\-.]*:\/\//.test(normalized)) {
    normalized = `https://${normalized}`;
    hadMissingScheme = true;
  }

  let parsed;
  try {
    if (/\s/.test(trimmed)) {
      throw new Error('Whitespace in URL');
    }
    parsed = new URL(normalized);
  } catch {
    return {
      error: 'The entered text could not be parsed as a valid URL format. Try including a domain without spaces, such as https://portal.northstarbank.example/login.'
    };
  }

  const protocol = hadMissingScheme ? 'Not specified (assumed web URL)' : parsed.protocol;
  const hostname = parsed.hostname.toLowerCase();
  if (!hostname || (!hostname.includes('.') && hostname !== 'localhost')) {
    return {
      error: 'The entered text does not contain a valid domain name (for example, northstarbank.example).'
    };
  }
  const pathAndQuery = `${parsed.pathname}${parsed.search}${parsed.hash}` || '/';

  // 1. Check protocol
  if (!hadMissingScheme && parsed.protocol === 'http:') {
    riskScore += 2;
    signals.push('Uses unencrypted HTTP (http://). Never enter passwords or payment details on plain HTTP pages.');
  } else if (!hadMissingScheme && parsed.protocol === 'https:') {
    signals.push('Uses HTTPS encryption—remember that attackers can also get free HTTPS certificates, so always verify the domain name too.');
  }

  // 2. Check @ credential trick in authority section
  if (parsed.username || parsed.password || trimmed.includes('@')) {
    riskScore += 3;
    signals.push('Contains "@" in the URL authority. Browsers ignore text before "@" as a username and navigate to the domain AFTER "@".');
  }

  // 3. Check raw IPv4 host
  const isIpv4 = /^(\d{1,3}\.){3}\d{1,3}$/.test(hostname);
  let subdomain = 'None';
  let registeredDomain = hostname;

  if (isIpv4) {
    riskScore += 3;
    registeredDomain = hostname;
    signals.push('Uses a raw IP address instead of a recognizable organization domain name.');
  } else {
    const labels = hostname.split('.').filter(Boolean);
    if (labels.length >= 2) {
      registeredDomain = labels.slice(-2).join('.');
      if (labels.length > 2) {
        subdomain = labels.slice(0, -2).join('.');
      }
    }
  }

  // 4. Non-standard port
  if (parsed.port) {
    riskScore += 2;
    signals.push(`Specifies a custom port (:${parsed.port}), which is uncommon for official public login portals.`);
  }

  // 5. Subdomain tricks & excessive labels
  const subdomainLabels = subdomain === 'None' ? [] : subdomain.split('.');
  if (subdomainLabels.length >= 2) {
    riskScore += 2;
    signals.push(`Multiple nested subdomains ("${subdomain}"). Verify that "${registeredDomain}" is truly the organization you trust.`);
  }
  if (subdomain.includes('.com') || subdomain.includes('.org') || subdomain.includes('bank') || subdomain.includes('google') || subdomain.includes('paypal')) {
    riskScore += 3;
    signals.push(`A brand or domain-like word appears inside the subdomain ("${subdomain}"), while the actual owner is "${registeredDomain}".`);
  }

  // 6. URL Shorteners
  const shorteners = ['bit.ly', 'tinyurl.com', 't.co', 'ow.ly', 'rb.gy', 'is.gd', 'goo.gl'];
  if (shorteners.includes(registeredDomain)) {
    riskScore += 2;
    signals.push('URL shortener detected. Shortened links hide the true destination domain until clicked.');
  }

  // 7. Punycode homograph check
  if (hostname.includes('xn--')) {
    riskScore += 3;
    signals.push('Contains Punycode ("xn--"), which can indicate lookalike international characters (homograph attack).');
  }

  // 8. Typosquatting / hyphen / digit-swap heuristics
  const hyphenCount = (hostname.match(/-/g) || []).length;
  if (hyphenCount >= 2) {
    riskScore += 2;
    signals.push(`Hostname contains ${hyphenCount} hyphens, a frequent trait in deceptive lookalike domains.`);
  }
  if (/[a-z][01][a-z]|[01][a-z]{2}/.test(registeredDomain)) {
    riskScore += 2;
    signals.push('Contains digits ("0" or "1") inside letters—watch for typosquatting substitutions (like "1" for "l" or "0" for "o").');
  }

  // 9. Urgent/security lure words inside hostname
  const lureWords = ['verify', 'urgent', 'suspend', 'security', 'login', 'signin', 'update', 'confirm', 'alert', 'reset'];
  const matchedLures = lureWords.filter((word) => hostname.includes(word));
  if (matchedLures.length > 0) {
    riskScore += 2;
    signals.push(`Hostname includes lure/action keyword(s): ${matchedLures.join(', ')}. Verify carefully if this belongs to the official organization.`);
  }

  let verdictClass = 'badge-green';
  let verdictText = 'Low Structural Risk Indicators (Still Confirm Official Domain)';
  if (riskScore >= 4) {
    verdictClass = 'badge-rose';
    verdictText = 'High Phishing Risk Signals Detected';
  } else if (riskScore >= 2) {
    verdictClass = 'badge-amber';
    verdictText = 'Caution — Verify Domain Ownership Before Trusting';
  }

  return {
    protocol,
    subdomain,
    registeredDomain,
    path: pathAndQuery,
    verdictClass,
    verdictText,
    signals
  };
}

function initUrlInspector() {
  const form = document.getElementById('url-inspector-form');
  const input = document.getElementById('url-input');
  const clearBtn = document.getElementById('url-clear-btn');
  const resultBox = document.getElementById('url-result');
  const presetBtns = Array.from(document.querySelectorAll('.preset-btn'));

  function renderAnalysis(rawText) {
    const analysis = analyzeUrlLocally(rawText);
    resultBox.replaceChildren();

    if (analysis.error) {
      const errP = document.createElement('p');
      errP.className = 'muted-text';
      errP.textContent = analysis.error;
      resultBox.appendChild(errP);
      return;
    }

    const verdictBadge = document.createElement('span');
    verdictBadge.className = `badge ${analysis.verdictClass}`;
    verdictBadge.textContent = analysis.verdictText;

    const grid = document.createElement('div');
    grid.className = 'url-breakdown-grid';

    const parts = [
      ['Protocol', analysis.protocol],
      ['Subdomain(s)', analysis.subdomain],
      ['Registered Domain (Owner)', analysis.registeredDomain],
      ['Path & Query', analysis.path]
    ];

    parts.forEach(([label, value]) => {
      const box = document.createElement('div');
      box.className = 'url-part-box';

      const lbl = document.createElement('span');
      lbl.className = 'url-part-label';
      lbl.textContent = label;

      const val = document.createElement('span');
      val.className = 'url-part-val';
      val.textContent = value;

      box.append(lbl, val);
      grid.appendChild(box);
    });

    const listTitle = document.createElement('h4');
    listTitle.textContent = 'Educational Inspection Findings';

    const ul = document.createElement('ul');
    ul.className = 'url-signals-list';
    analysis.signals.forEach((sig) => {
      const li = document.createElement('li');
      li.textContent = sig;
      ul.appendChild(li);
    });

    resultBox.append(verdictBadge, grid, listTitle, ul);
  }

  form.addEventListener('submit', (event) => {
    event.preventDefault();
    renderAnalysis(input.value);
  });

  presetBtns.forEach((btn) => {
    btn.addEventListener('click', () => {
      const sample = btn.dataset.url || '';
      input.value = sample;
      renderAnalysis(sample);
    });
  });

  clearBtn.addEventListener('click', () => {
    input.value = '';
    resultBox.replaceChildren();
    const p = document.createElement('p');
    p.className = 'muted-text';
    p.textContent =
      'Enter a sample URL above or click one of the fictional presets to see a breakdown of protocol, subdomain, registered domain, path, and phishing risk indicators.';
    resultBox.appendChild(p);
    input.focus();
  });
}

/* =====================================================
   7. MODULE 9: INTERACTIVE 12-QUESTION PHISHING QUIZ
   ===================================================== */

function initQuiz() {
  const activeView = document.getElementById('quiz-active-view');
  const resultsView = document.getElementById('quiz-results-view');

  const progressText = document.getElementById('quiz-progress-text');
  const liveScoreEl = document.getElementById('quiz-live-score');
  const barFill = document.getElementById('quiz-bar-fill');
  const topicBadge = document.getElementById('quiz-topic-badge');
  const questionText = document.getElementById('quiz-question-text');
  const optionsFieldset = document.getElementById('quiz-options');

  const submitBtn = document.getElementById('quiz-submit-btn');
  const nextBtn = document.getElementById('quiz-next-btn');
  const feedbackBox = document.getElementById('quiz-feedback');

  const resultsTierBadge = document.getElementById('results-tier-badge');
  const resultsScoreValue = document.getElementById('results-score-value');
  const resultsPercent = document.getElementById('results-percent');
  const resultsSummaryText = document.getElementById('results-summary-text');
  const resultsReviewList = document.getElementById('results-review-list');
  const retakeBtn = document.getElementById('quiz-retake-btn');

  let currentIndex = 0;
  let score = 0;
  let selectedOption = null;
  let questionSubmitted = false;
  let answerHistory = [];

  function renderQuestion() {
    const q = QUIZ_QUESTIONS[currentIndex];
    selectedOption = null;
    questionSubmitted = false;

    progressText.textContent = `Question ${currentIndex + 1} of ${QUIZ_QUESTIONS.length}`;
    liveScoreEl.textContent = `Score: ${score}`;
    barFill.style.width = `${((currentIndex + 1) / QUIZ_QUESTIONS.length) * 100}%`;
    topicBadge.textContent = q.topic;
    questionText.textContent = q.question;

    submitBtn.disabled = true;
    submitBtn.classList.remove('hidden');
    nextBtn.classList.add('hidden');
    nextBtn.textContent = currentIndex === QUIZ_QUESTIONS.length - 1 ? 'View Final Results' : 'Next Question';

    feedbackBox.className = 'quiz-feedback hidden';
    feedbackBox.replaceChildren();

    optionsFieldset.replaceChildren();
    const legend = document.createElement('legend');
    legend.className = 'sr-only';
    legend.textContent = 'Answer choices';
    optionsFieldset.appendChild(legend);

    q.options.forEach((optText, idx) => {
      const label = document.createElement('label');
      label.className = 'quiz-option-label';
      label.dataset.optionIndex = String(idx);

      const radio = document.createElement('input');
      radio.type = 'radio';
      radio.name = 'quiz-choice';
      radio.value = String(idx);

      const textSpan = document.createElement('span');
      textSpan.textContent = optText;

      radio.addEventListener('change', () => {
        if (questionSubmitted) return;
        selectedOption = idx;
        submitBtn.disabled = false;

        Array.from(optionsFieldset.querySelectorAll('.quiz-option-label')).forEach((lbl) => {
          lbl.classList.toggle('selected', Number(lbl.dataset.optionIndex) === idx);
        });
      });

      label.append(radio, textSpan);
      optionsFieldset.appendChild(label);
    });
  }

  submitBtn.addEventListener('click', () => {
    if (selectedOption === null || questionSubmitted) return;
    questionSubmitted = true;

    const q = QUIZ_QUESTIONS[currentIndex];
    const isCorrect = selectedOption === q.correctIndex;
    if (isCorrect) {
      score += 1;
    }

    answerHistory.push({
      question: q.question,
      topic: q.topic,
      isCorrect,
      chosenText: q.options[selectedOption],
      correctText: q.options[q.correctIndex]
    });

    liveScoreEl.textContent = `Score: ${score}`;

    // Lock inputs and reveal correct/incorrect styling ONLY after submission
    const optionLabels = Array.from(optionsFieldset.querySelectorAll('.quiz-option-label'));
    optionLabels.forEach((lbl) => {
      const idx = Number(lbl.dataset.optionIndex);
      const radio = lbl.querySelector('input[type="radio"]');
      radio.disabled = true;

      if (idx === q.correctIndex) {
        lbl.classList.add('correct-answer');
      } else if (idx === selectedOption && !isCorrect) {
        lbl.classList.add('wrong-answer');
      }
    });

    feedbackBox.className = `quiz-feedback ${isCorrect ? 'correct' : 'incorrect'}`;
    feedbackBox.replaceChildren();

    const statusHeading = document.createElement('strong');
    statusHeading.textContent = isCorrect ? 'Correct! ' : 'Not Quite. ';
    const explanationSpan = document.createElement('span');
    explanationSpan.textContent = q.explanation;

    feedbackBox.append(statusHeading, explanationSpan);

    submitBtn.classList.add('hidden');
    nextBtn.classList.remove('hidden');
    nextBtn.focus();
  });

  nextBtn.addEventListener('click', () => {
    if (currentIndex < QUIZ_QUESTIONS.length - 1) {
      currentIndex += 1;
      renderQuestion();
    } else {
      showFinalResults();
    }
  });

  function showFinalResults() {
    activeView.classList.add('hidden');
    resultsView.classList.remove('hidden');

    const total = QUIZ_QUESTIONS.length;
    const percent = Math.round((score / total) * 100);

    resultsScoreValue.textContent = `${score} / ${total}`;
    resultsPercent.textContent = `${percent}%`;

    if (percent >= 85) {
      resultsTierBadge.className = 'badge badge-green';
      resultsTierBadge.textContent = 'Cyber Defender Tier';
      resultsSummaryText.textContent =
        'Excellent work! You consistently identified deceptive domains, social engineering lures, HTTPS myths, and strong MFA defenses.';
    } else if (percent >= 60) {
      resultsTierBadge.className = 'badge badge-cyan';
      resultsTierBadge.textContent = 'Phishing Spotter Tier';
      resultsSummaryText.textContent =
        'Solid foundation! Review the missed topics below and try the Email Lab or URL Inspector again to sharpen your instincts.';
    } else {
      resultsTierBadge.className = 'badge badge-amber';
      resultsTierBadge.textContent = 'Keep Practicing Tier';
      resultsSummaryText.textContent =
        'Good start—phishing relies on subtle tricks. Walk through Modules 2–8 and retake the quiz to build strong defense habits.';
    }

    resultsReviewList.replaceChildren();
    answerHistory.forEach((entry, idx) => {
      const li = document.createElement('li');
      const prefix = entry.isCorrect ? '✓' : '✕';
      li.textContent = `${prefix} Q${idx + 1} (${entry.topic}): ${entry.isCorrect ? 'Correct' : `Your choice: "${entry.chosenText}" | Correct answer: "${entry.correctText}"`}`;
      resultsReviewList.appendChild(li);
    });
  }

  retakeBtn.addEventListener('click', () => {
    currentIndex = 0;
    score = 0;
    answerHistory = [];
    resultsView.classList.add('hidden');
    activeView.classList.remove('hidden');
    renderQuestion();
  });

  renderQuestion();
}

/* =====================================================
   8. MODULE 10: PERSONAL CYBER HYGIENE CHECKLIST
   ===================================================== */

function initHygieneChecklist() {
  const checkboxes = Array.from(document.querySelectorAll('.hygiene-check'));
  const progressBadge = document.getElementById('checklist-progress');
  const encouragementEl = document.getElementById('checklist-encouragement');
  const resetBtn = document.getElementById('reset-checklist-btn');

  function updateChecklistState() {
    const checkedCount = checkboxes.filter((cb) => cb.checked).length;
    const total = checkboxes.length;
    progressBadge.textContent = `${checkedCount} / ${total} Ready`;

    if (checkedCount === 0) {
      encouragementEl.textContent =
        'Start checking off habits above to track your daily phishing readiness!';
    } else if (checkedCount < total) {
      encouragementEl.textContent =
        `Great progress—you have adopted ${checkedCount} of ${total} defensive habits. Keep going!`;
    } else {
      encouragementEl.textContent =
        'All 8 habits checked! Stay consistent and help friends and family stay safe from phishing too.';
    }
  }

  checkboxes.forEach((cb) => {
    cb.addEventListener('change', updateChecklistState);
  });

  resetBtn.addEventListener('click', () => {
    checkboxes.forEach((cb) => {
      cb.checked = false;
    });
    updateChecklistState();
  });

  updateChecklistState();
}

/* =====================================================
   9. INITIALIZE PLATFORM ON DOM READY
   ===================================================== */

document.addEventListener('DOMContentLoaded', () => {
  initNavigationAndProgress();
  initLifecycleExplorer();
  initTypesFilter();
  initEmailLab();
  initUrlInspector();
  initQuiz();
  initHygieneChecklist();
});
