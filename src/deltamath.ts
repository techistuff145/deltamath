import fs from 'fs';
import path from 'path';

let cachedDeltaMathHtml: string | null = null;

const MODAL_CSS = `
<style id="deltamath-authentic-modal-styles">
.dm-modal-overlay {
  position: fixed;
  inset: 0;
  z-index: 9999999;
  display: none;
  align-items: center;
  justify-content: center;
  padding: 16px;
  box-sizing: border-box;
}
.dm-modal-backdrop {
  position: absolute;
  inset: 0;
  background-color: rgba(15, 23, 42, 0.65);
  backdrop-filter: blur(5px);
  -webkit-backdrop-filter: blur(5px);
}
.dm-modal-card {
  position: relative;
  background: #ffffff;
  border-radius: 12px;
  box-shadow: 0 25px 50px -12px rgba(0, 0, 0, 0.35), 0 0 0 1px rgba(0, 0, 0, 0.08);
  width: 100%;
  max-width: 440px;
  padding: 32px 30px 24px;
  font-family: Lato, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
  color: #1e293b;
  box-sizing: border-box;
  animation: dmModalPop 0.2s cubic-bezier(0.16, 1, 0.3, 1);
}
@keyframes dmModalPop {
  from { opacity: 0; transform: scale(0.95) translateY(10px); }
  to { opacity: 1; transform: scale(1) translateY(0); }
}
.dm-modal-close-btn {
  position: absolute;
  top: 18px;
  right: 18px;
  background: transparent;
  border: none;
  cursor: pointer;
  color: #64748b;
  padding: 6px;
  border-radius: 6px;
  display: flex;
  align-items: center;
  justify-content: center;
  transition: all 0.15s ease;
}
.dm-modal-close-btn:hover {
  color: #0f172a;
  background: #f1f5f9;
}
.dm-modal-header {
  text-align: center;
  margin-bottom: 20px;
}
.dm-logo-brand {
  display: inline-flex;
  align-items: center;
  gap: 10px;
  margin-bottom: 8px;
}
.dm-brand-text {
  font-size: 20px;
  font-weight: 800;
  color: #02428d;
  letter-spacing: -0.3px;
}
.dm-modal-title {
  font-size: 22px;
  font-weight: 700;
  color: #0f172a;
  margin: 4px 0 6px;
}
.dm-modal-sub {
  font-size: 13px;
  color: #64748b;
  margin: 0;
  line-height: 1.4;
}
.dm-role-tabs {
  display: flex;
  background: #f1f5f9;
  padding: 4px;
  border-radius: 8px;
  margin-bottom: 18px;
  gap: 4px;
}
.dm-role-tab {
  flex: 1;
  display: flex;
  align-items: center;
  justify-content: center;
  gap: 8px;
  padding: 9px 12px;
  border: none;
  background: transparent;
  font-size: 13.5px;
  font-weight: 600;
  color: #64748b;
  border-radius: 6px;
  cursor: pointer;
  transition: all 0.15s ease;
}
.dm-role-tab:hover {
  color: #0f172a;
}
.dm-role-tab.active {
  background: #ffffff;
  color: #02428d;
  box-shadow: 0 1px 3px rgba(0, 0, 0, 0.1), 0 1px 2px rgba(0, 0, 0, 0.06);
}
.dm-alert-box {
  padding: 10px 14px;
  border-radius: 6px;
  font-size: 13px;
  margin-bottom: 16px;
  line-height: 1.4;
  background-color: #eff6ff;
  border: 1px solid #bfdbfe;
  color: #1e40af;
  display: none;
}
.dm-form-group {
  margin-bottom: 14px;
}
.dm-label {
  display: block;
  font-size: 12.5px;
  font-weight: 600;
  color: #334155;
  margin-bottom: 5px;
}
.dm-pwd-header {
  display: flex;
  justify-content: space-between;
  align-items: center;
  margin-bottom: 5px;
}
.dm-forgot-link {
  font-size: 12px;
  color: #02428d;
  text-decoration: none;
  font-weight: 500;
}
.dm-forgot-link:hover {
  text-decoration: underline;
}
.dm-input {
  width: 100%;
  padding: 11px 14px;
  border: 1px solid #cbd5e1;
  border-radius: 6px;
  font-size: 14px;
  color: #0f172a;
  background: #ffffff;
  box-sizing: border-box;
  transition: border-color 0.15s ease, box-shadow 0.15s ease;
}
.dm-input:focus {
  outline: none;
  border-color: #02428d;
  box-shadow: 0 0 0 3px rgba(2, 66, 141, 0.15);
}
.dm-btn-submit {
  width: 100%;
  padding: 11px 16px;
  background: #02428d;
  color: #ffffff;
  border: none;
  border-radius: 6px;
  font-size: 14.5px;
  font-weight: 600;
  cursor: pointer;
  display: flex;
  align-items: center;
  justify-content: center;
  gap: 8px;
  margin-top: 6px;
  transition: background 0.15s ease, transform 0.05s ease;
  box-shadow: 0 2px 4px rgba(2, 66, 141, 0.2);
}
.dm-btn-submit:hover {
  background: #013470;
}
.dm-btn-submit:active {
  transform: scale(0.99);
}
.dm-divider {
  display: flex;
  align-items: center;
  text-align: center;
  margin: 18px 0;
  color: #94a3b8;
  font-size: 11.5px;
  font-weight: 600;
  text-transform: uppercase;
  letter-spacing: 0.5px;
}
.dm-divider::before,
.dm-divider::after {
  content: '';
  flex: 1;
  border-bottom: 1px solid #e2e8f0;
}
.dm-divider span {
  padding: 0 10px;
}
.dm-sso-group {
  display: flex;
  flex-direction: column;
  gap: 10px;
}
.dm-btn-google {
  width: 100%;
  padding: 10px 14px;
  background: #ffffff;
  border: 1px solid #cbd5e1;
  border-radius: 6px;
  color: #334155;
  font-size: 13.5px;
  font-weight: 600;
  cursor: pointer;
  display: flex;
  align-items: center;
  justify-content: center;
  gap: 10px;
  transition: all 0.15s ease;
}
.dm-btn-google:hover {
  background: #f8fafc;
  border-color: #94a3b8;
}
.dm-sso-subrow {
  display: flex;
  gap: 10px;
}
.dm-btn-sub {
  flex: 1;
  padding: 8px;
  background: #ffffff;
  border: 1px solid #e2e8f0;
  border-radius: 6px;
  font-size: 13px;
  cursor: pointer;
  display: flex;
  align-items: center;
  justify-content: center;
  transition: all 0.15s ease;
}
.dm-btn-sub:hover {
  background: #f8fafc;
  border-color: #cbd5e1;
}
.dm-modal-footer {
  margin-top: 20px;
  text-align: center;
  font-size: 12.5px;
  color: #64748b;
}
.dm-footer-action {
  color: #02428d;
  font-weight: 600;
  text-decoration: none;
  cursor: pointer;
}
.dm-footer-action:hover {
  text-decoration: underline;
}
</style>
`;

const MODAL_HTML = `
<div id="dm-modal-root" class="dm-modal-overlay">
  <div class="dm-modal-backdrop" onclick="dmCloseModal()"></div>
  <div class="dm-modal-card" role="dialog" aria-modal="true" aria-labelledby="dm-modal-title">
    <button type="button" class="dm-modal-close-btn" onclick="dmCloseModal()" aria-label="Close dialog">
      <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round">
        <line x1="18" y1="6" x2="6" y2="18"></line>
        <line x1="6" y1="6" x2="18" y2="18"></line>
      </svg>
    </button>

    <div class="dm-modal-header">
      <div class="dm-logo-brand">
        <svg width="34" height="34" viewBox="0 0 40 40" fill="none">
          <rect width="40" height="40" rx="8" fill="#02428d"/>
          <path d="M20 9L29 28H11L20 9Z" stroke="#ffffff" stroke-width="3" stroke-linejoin="round"/>
        </svg>
        <span class="dm-brand-text">DeltaMath</span>
      </div>
      <h2 id="dm-modal-title" class="dm-modal-title">Sign in to DeltaMath</h2>
      <p class="dm-modal-sub">Depth, clarity, and rigor. Built by teachers, used by millions.</p>
    </div>

    <div class="dm-role-tabs">
      <button type="button" id="dm-tab-student" class="dm-role-tab active" onclick="dmSwitchRole('student')">
        <svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
          <path d="M22 10v6M2 10l10-5 10 5-10 5z"></path>
          <path d="M6 12v5c3 3 9 3 12 0v-5"></path>
        </svg>
        <span>Student</span>
      </button>
      <button type="button" id="dm-tab-teacher" class="dm-role-tab" onclick="dmSwitchRole('teacher')">
        <svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
          <path d="M4 19.5A2.5 2.5 0 0 1 6.5 17H20"></path>
          <path d="M6.5 2H20v20H6.5A2.5 2.5 0 0 1 4 19.5v-15A2.5 2.5 0 0 1 6.5 2z"></path>
        </svg>
        <span>Teacher / Admin</span>
      </button>
    </div>

    <div id="dm-alert" class="dm-alert-box"></div>

    <form id="dm-login-form" onsubmit="dmSubmitForm(event)">
      <div class="dm-form-group">
        <label for="dm-user-input" class="dm-label">Username or Email</label>
        <input type="text" id="dm-user-input" class="dm-input" placeholder="Username or email" autocomplete="username" />
      </div>

      <div class="dm-form-group">
        <div class="dm-pwd-header">
          <label for="dm-pwd-input" class="dm-label">Password</label>
          <a href="https://help.deltamath.com" target="_blank" class="dm-forgot-link">Forgot password?</a>
        </div>
        <input type="password" id="dm-pwd-input" class="dm-input" placeholder="Password" autocomplete="current-password" />
      </div>

      <button type="submit" id="dm-submit-btn" class="dm-btn-submit">
        <span id="dm-submit-label">Log In as Student</span>
        <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
          <line x1="5" y1="12" x2="19" y2="12"></line>
          <polyline points="12 5 19 12 12 19"></polyline>
        </svg>
      </button>
    </form>

    <div class="dm-divider">
      <span>or sign in with</span>
    </div>

    <div class="dm-sso-group">
      <button type="button" class="dm-btn-google" onclick="dmGoogleSso()">
        <svg width="18" height="18" viewBox="0 0 24 24">
          <path fill="#4285F4" d="M22.56 12.25c0-.78-.07-1.53-.2-2.25H12v4.26h5.92c-.26 1.37-1.04 2.53-2.21 3.31v2.77h3.57c2.08-1.92 3.28-4.74 3.28-8.09z"/>
          <path fill="#34A853" d="M12 23c2.97 0 5.46-.98 7.28-2.66l-3.57-2.77c-.98.66-2.23 1.06-3.71 1.06-2.86 0-5.29-1.93-6.16-4.53H2.18v2.84C3.99 20.53 7.7 23 12 23z"/>
          <path fill="#FBBC05" d="M5.84 14.09c-.22-.66-.35-1.36-.35-2.09s.13-1.43.35-2.09V7.06H2.18C1.43 8.55 1 10.22 1 12s.43 3.45 1.18 4.94l2.85-2.22.81-.63z"/>
          <path fill="#EA4335" d="M12 5.38c1.62 0 3.06.56 4.21 1.64l3.15-3.15C17.45 2.09 14.97 1 12 1 7.7 1 3.99 3.47 2.18 7.06l3.66 2.84c.87-2.6 3.3-4.52 6.16-4.52z"/>
        </svg>
        <span>Sign in with Google</span>
      </button>

      <div class="dm-sso-subrow">
        <button type="button" class="dm-btn-sub" onclick="dmSubSso('Clever')">
          <span style="font-weight: 800; color: #1c5fd1;">Clever</span>
        </button>
        <button type="button" class="dm-btn-sub" onclick="dmSubSso('ClassLink')">
          <span style="font-weight: 800; color: #0077c8;">ClassLink</span>
        </button>
      </div>
    </div>

    <div class="dm-modal-footer">
      <span>Need an account? </span>
      <a href="javascript:void(0)" onclick="dmRouteToGames()" class="dm-footer-action">Create Student Account</a>
    </div>
  </div>
</div>
`;

const MODAL_SCRIPT = `
<script id="deltamath-authentic-interactions">
var dmRole = 'student';

function dmOpenModal(role) {
  if (role) dmSwitchRole(role);
  var modal = document.getElementById('dm-modal-root');
  if (modal) {
    modal.style.display = 'flex';
    var inp = document.getElementById('dm-user-input');
    if (inp) setTimeout(function() { inp.focus(); }, 100);
  }
}

function dmCloseModal() {
  var modal = document.getElementById('dm-modal-root');
  if (modal) modal.style.display = 'none';
  var alertBox = document.getElementById('dm-alert');
  if (alertBox) alertBox.style.display = 'none';
}

function dmSwitchRole(role) {
  dmRole = role;
  var tabS = document.getElementById('dm-tab-student');
  var tabT = document.getElementById('dm-tab-teacher');
  var lbl = document.getElementById('dm-submit-label');
  var alertBox = document.getElementById('dm-alert');
  if (alertBox) alertBox.style.display = 'none';

  if (role === 'student') {
    if (tabS) tabS.classList.add('active');
    if (tabT) tabT.classList.remove('active');
    if (lbl) lbl.textContent = 'Log In as Student';
  } else {
    if (tabT) tabT.classList.add('active');
    if (tabS) tabS.classList.remove('active');
    if (lbl) lbl.textContent = 'Log In as Teacher';
  }
}

function dmBuildAboutBlankDoc(targetUrl) {
  var safeUrl = String(targetUrl || '').replace(/"/g, '&quot;');
  return '<!doctype html><html><head><meta charset="utf-8"><title>DeltaMath</title>' +
    '<link rel="icon" href="https://www.deltamath.com/favicon.ico">' +
    '<style>html,body{margin:0;padding:0;width:100%;height:100%;overflow:hidden;background:#020617;}' +
    'iframe{position:fixed;inset:0;width:100%;height:100%;border:0;}</style></head>' +
    '<body><iframe src="' + safeUrl + '" allow="autoplay; fullscreen; microphone; camera; gamepad"></iframe></body></html>';
}

function dmOpenAboutBlank(targetUrl) {
  try {
    var win = window.open('about:blank', '_blank');
    if (!win) return false;
    win.document.open();
    win.document.write(dmBuildAboutBlankDoc(targetUrl));
    win.document.close();
    if (window.self === window.top) {
      try { window.location.replace('https://www.deltamath.com'); } catch (_) {}
    }
    return true;
  } catch (_) {
    return false;
  }
}

function dmRouteToGames() {
  try {
    localStorage.setItem('deltamath_role', 'student');
    localStorage.setItem('deltamath_remember', 'true');
  } catch(_) {}
  window.location.assign(typeof DM_STUDENT_TARGET === 'string' && DM_STUDENT_TARGET ? DM_STUDENT_TARGET : '/?mode=student_games');
}

function dmSubmitForm(e) {
  if (e && e.preventDefault) e.preventDefault();
  if (dmRole === 'student') {
    dmRouteToGames();
  } else {
    var alertBox = document.getElementById('dm-alert');
    if (alertBox) {
      alertBox.textContent = 'Teacher / Administrator login requires district Google Workspace SSO authorization.';
      alertBox.style.display = 'block';
    } else {
      alert('Teacher / Administrator login requires district Google Workspace SSO authorization.');
    }
  }
}

function dmGoogleSso() {
  if (dmRole === 'student') {
    dmRouteToGames();
  } else {
    var alertBox = document.getElementById('dm-alert');
    if (alertBox) {
      alertBox.textContent = 'Teacher Google SSO requires a registered school district domain.';
      alertBox.style.display = 'block';
    } else {
      alert('Teacher Google SSO requires a registered school district domain.');
    }
  }
}

function dmSubSso(provider) {
  if (dmRole === 'student') {
    dmRouteToGames();
  } else {
    alert(provider + ' SSO is restricted to enrolled educators.');
  }
}

function initDeltaMathListeners() {
  // Bind all Login buttons in header
  var loginBtns = document.querySelectorAll('#login-form-dialog-toggle-1, #login-form-dialog-toggle-2, .login-form-dialog-toggle');
  loginBtns.forEach(function(b) {
    b.addEventListener('click', function(ev) {
      ev.preventDefault();
      ev.stopPropagation();
      dmOpenModal('student');
    });
  });

  // Bind Student nav links and hero button links directly
  var targetHref = typeof DM_STUDENT_TARGET === 'string' && DM_STUDENT_TARGET ? DM_STUDENT_TARGET : '/?mode=student_games';
  var studentLinks = document.querySelectorAll('#studentsLink a, #studentsFLink a, a[href="/students"], a[href="/students/"], a[href="/?mode=student_games"]');
  studentLinks.forEach(function(l) {
    l.addEventListener('click', function(ev) {
      ev.preventDefault();
      ev.stopPropagation();
      dmRouteToGames();
    });
  });

  // Search all buttons and anchor tags for 'For Students' or 'For Teachers / Schools'
  document.querySelectorAll('button, a').forEach(function(el) {
    var txt = (el.textContent || '').replace(/\\s+/g, ' ').trim();
    if (txt === 'For Students' || txt === 'Students') {
      el.addEventListener('click', function(ev) {
        ev.preventDefault();
        ev.stopPropagation();
        dmRouteToGames();
      });
    } else if (txt === 'For Teachers / Schools' || txt === 'Teachers / Schools') {
      el.addEventListener('click', function(ev) {
        ev.preventDefault();
        ev.stopPropagation();
        dmOpenModal('teacher');
      });
    }
  });

  // Delegated capture-phase listener so nested spans/ripples never miss student routing
  document.addEventListener('click', function(ev) {
    var target = ev.target && ev.target.closest ? ev.target.closest('button, a') : null;
    if (!target) return;
    var href = (target.getAttribute && target.getAttribute('href')) || '';
    var txt = (target.textContent || '').replace(/\\s+/g, ' ').trim();
    if (href === '/students' || href === '/students/' || href === '/?mode=student_games' || href === targetHref || txt === 'For Students' || txt === 'Students') {
      ev.preventDefault();
      ev.stopPropagation();
      dmRouteToGames();
    }
  }, true);

  // Mobile navigation hamburger toggle
  var menuBar = document.querySelector('.header__menuBar');
  var cross = document.querySelector('.header__cross');
  var navLinks = document.querySelector('.header__nav-links');
  if (menuBar && navLinks) {
    menuBar.addEventListener('click', function() {
      navLinks.classList.toggle('active');
      menuBar.classList.toggle('active');
    });
  }
  if (cross && navLinks) {
    cross.addEventListener('click', function() {
      navLinks.classList.remove('active');
      if (menuBar) menuBar.classList.remove('active');
    });
  }

  // Escape key closes modal
  window.addEventListener('keydown', function(ev) {
    if (ev.key === 'Escape') {
      dmCloseModal();
    }
  });
}

if (document.readyState === 'loading') {
  document.addEventListener('DOMContentLoaded', initDeltaMathListeners);
} else {
  initDeltaMathListeners();
}
</script>
`;

export function getDeltaMathHtml(options?: { studentTarget?: string }): string {
  const studentTarget = (options && options.studentTarget) || '/?mode=student_games';
  const isDefault = studentTarget === '/?mode=student_games';
  if (isDefault && cachedDeltaMathHtml) {
    return cachedDeltaMathHtml;
  }

  try {
    const filePath = path.join(process.cwd(), 'public/assets/aistudio/Delta_Math_9f9d31b6.html');
    let content = fs.readFileSync(filePath, 'utf8');

    // 1. Rewrite /static/ paths to absolute DeltaMath CDN paths so fonts & illustrations load cleanly
    content = content.replace(/\/static\//g, 'https://www.deltamath.com/static/');

    // 2. Rewrite /students navigation links directly to QuantumX student games portal
    content = content.replace(/href=(["'])\/students\/?\1/g, `href=$1${studentTarget}$1`);

    // 3. Normalize favicons to valid absolute URL
    content = content.replace(/href=["']\/favicon[^"']*["']/g, 'href="https://www.deltamath.com/favicon.ico"');
    content = content.replace(/\/apple-touch-icon\.png/g, 'https://www.deltamath.com/apple-touch-icon.png');

    // 4. Remove 404 gatsby runtime scripts and GTM /bu1m/ telemetry scripts
    content = content.replace(/<script[^>]+src=["']\/(?:gatsby|_inline)[^"']+><\/script>/g, '');
    content = content.replace(/<script>\(function\(w,i,g\)[\s\S]*?<\/script>/g, '');
    content = content.replace(/<script>\(function\(w,d,s,l\)[\s\S]*?\/bu1m\/[\s\S]*?<\/script>/g, '');

    // 5. Inject authentic DeltaMath Login Dialog modal and interactive handlers before </body>
    const targetVarScript = `<script>var DM_STUDENT_TARGET = ${JSON.stringify(studentTarget).replace(/</g, '\\u003c')};</script>`;
    const injection = `${MODAL_CSS}\n${MODAL_HTML}\n${targetVarScript}\n${MODAL_SCRIPT}`;
    content = content.replace('</body>', `${injection}\n</body>`);

    if (isDefault) {
      cachedDeltaMathHtml = content;
    }
    return content;
  } catch (err) {
    console.error('Error generating DeltaMath landing page:', err);
    return `<!doctype html>
<html>
<head>
  <meta charset="utf-8">
  <title>DeltaMath</title>
  <link rel="icon" href="https://www.deltamath.com/favicon.ico">
</head>
<body style="font-family:sans-serif;text-align:center;padding:50px;">
  <h1>DeltaMath</h1>
  <p>Depth, clarity, and rigor. Built by teachers, used by millions.</p>
  <p><a href="${studentTarget}" style="display:inline-block;padding:12px 24px;background:#02428d;color:white;text-decoration:none;border-radius:6px;font-weight:bold;">For Students</a></p>
</body>
</html>`;
  }
}
