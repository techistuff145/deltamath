import fs from 'fs';
import path from 'path';
import { getDeltaMathHtml } from '../src/deltamath';

const ROOT_DIR = process.cwd();
const OUT_DIR = path.join(ROOT_DIR, 'docs');

function ensureDir(dirPath: string) {
  fs.mkdirSync(dirPath, { recursive: true });
}

function copyDirRecursive(src: string, dest: string) {
  if (!fs.existsSync(src)) return;
  ensureDir(dest);
  for (const entry of fs.readdirSync(src, { withFileTypes: true })) {
    const srcPath = path.join(src, entry.name);
    const destPath = path.join(dest, entry.name);
    if (entry.isDirectory()) {
      copyDirRecursive(srcPath, destPath);
    } else {
      fs.copyFileSync(srcPath, destPath);
    }
  }
}

function buildGnMathPlayerHtml(): string {
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Loading Game...</title>
  <link rel="icon" href="https://www.deltamath.com/favicon.ico">
  <style>
    html, body {
      margin: 0;
      padding: 0;
      width: 100%;
      height: 100%;
      background: #020617;
      color: #e2e8f0;
      font-family: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      display: flex;
      align-items: center;
      justify-content: center;
    }
    .card {
      max-width: 420px;
      width: 90%;
      padding: 24px;
      border-radius: 16px;
      background: #0f172a;
      border: 1px solid #1e293b;
      text-align: center;
      box-shadow: 0 20px 50px rgba(0,0,0,0.45);
    }
    .btn {
      margin-top: 14px;
      display: inline-block;
      padding: 10px 18px;
      border-radius: 10px;
      background: #4f46e5;
      color: #ffffff;
      font-weight: 700;
      font-size: 13px;
      border: 0;
      cursor: pointer;
    }
    .btn:hover { background: #6366f1; }
  </style>
</head>
<body>
  <div class="card">
    <h2 id="title" style="margin:0 0 8px;font-size:18px;font-weight:800;">Loading Game...</h2>
    <p id="status" style="margin:0;font-size:13px;color:#94a3b8;">Fetching game bundle for browser playback.</p>
    <button id="blankBtn" type="button" class="btn" style="display:none;" onclick="openBlockedBlank()">Redirect to about:blank</button>
  </div>
  <script>
    var params = new URLSearchParams(window.location.search);
    var file = String(params.get('file') || '').trim();
    var targetRaw = file ? ('https://raw.githubusercontent.com/gn-math/html/main/' + encodeURIComponent(file)) : '';

    function openBlockedBlank() {
      try {
        var win = window.open('about:blank', '_blank');
        if (!win) return false;
        win.document.open();
        win.document.write(
          '<!doctype html><html><head><meta charset="utf-8"><title>DeltaMath</title>' +
          '<link rel="icon" href="https://www.deltamath.com/favicon.ico">' +
          '<style>html,body{margin:0;padding:0;width:100%;height:100%;overflow:hidden;background:#020617;}iframe{position:fixed;inset:0;width:100%;height:100%;border:0;}</style></head>' +
          '<body><iframe src="' + window.location.href.replace(/"/g, '&quot;') + '" allow="autoplay; fullscreen; microphone; camera; gamepad"></iframe></body></html>'
        );
        win.document.close();
        return true;
      } catch (_) {
        return false;
      }
    }

    function reportBlocked(reason) {
      document.documentElement.setAttribute('data-portal-blocked', '1');
      var t = document.getElementById('title');
      var s = document.getElementById('status');
      var b = document.getElementById('blankBtn');
      if (t) t.textContent = 'Blocked or Unavailable';
      if (s) s.textContent = reason || 'Network filter blocked this asset.';
      if (b) b.style.display = 'inline-block';
      try {
        if (window.parent && window.parent !== window) {
          window.parent.postMessage({ type: '__PORTAL_PAGE_BLOCKED__', reason: reason, url: window.location.href }, '*');
        }
      } catch (_) {}
    }

    if (!file || !/^[a-zA-Z0-9._-]+$/.test(file)) {
      reportBlocked('Missing or invalid game asset name.');
    } else {
      fetch(targetRaw)
        .then(function(res) {
          if (!res.ok) throw new Error('HTTP ' + res.status);
          return res.text();
        })
        .then(function(html) {
          document.open();
          document.write(html);
          document.close();
        })
        .catch(function(err) {
          reportBlocked('Could not load game asset: ' + (err && err.message ? err.message : String(err)));
        });
    }
  </script>
</body>
</html>`;
}

function buildGtaPlayerRouterHtml(
  gtaTitles: Record<string, any>,
  renderGtaPlayerHtmlFn: (entry: any, opts?: { staticMode?: boolean }) => string
): string {
  const pagesBySlug: Record<string, string> = {};
  for (const [slug, entry] of Object.entries(gtaTitles)) {
    pagesBySlug[slug] = renderGtaPlayerHtmlFn(entry, { staticMode: true });
  }
  const serialized = JSON.stringify(pagesBySlug).replace(/</g, '\\u003c');
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>GTA Collection Player</title>
  <style>html,body{margin:0;padding:0;width:100%;height:100%;background:#05070c;color:#e2e8f0;font-family:system-ui,sans-serif;display:flex;align-items:center;justify-content:center;}</style>
</head>
<body>
  <div id="msg">Loading GTA Collection...</div>
  <script>
    var GTA_PAGES = ${serialized};
    var params = new URLSearchParams(window.location.search);
    var slug = String(params.get('slug') || '').trim();
    var html = GTA_PAGES[slug];
    if (html) {
      document.open();
      document.write(html);
      document.close();
    } else {
      document.getElementById('msg').textContent = 'Unknown GTA title: ' + (slug || 'none');
    }
  </script>
</body>
</html>`;
}

function buildStudentRedirectHtml(): string {
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>DeltaMath</title>
  <link rel="icon" href="https://www.deltamath.com/favicon.ico">
  <meta http-equiv="refresh" content="0; url=../portal.html?mode=student_games">
</head>
<body style="background:#020617;color:#e2e8f0;font-family:system-ui,sans-serif;display:flex;align-items:center;justify-content:center;height:100vh;margin:0;">
  <script>
    try {
      localStorage.setItem('deltamath_role', 'student');
      localStorage.setItem('deltamath_remember', 'true');
    } catch (_) {}
    window.location.replace('../portal.html?mode=student_games');
  </script>
  <a href="../portal.html?mode=student_games" style="color:#38bdf8;font-weight:700;">Continue to Student Games...</a>
</body>
</html>`;
}

function build404Html(): string {
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>DeltaMath</title>
  <link rel="icon" href="https://www.deltamath.com/favicon.ico">
</head>
<body style="background:#020617;color:#e2e8f0;font-family:system-ui,sans-serif;display:flex;align-items:center;justify-content:center;height:100vh;margin:0;">
  <script>
    (function() {
      var p = window.location.pathname || '';
      var segs = p.split('/').filter(Boolean);
      var last = (segs[segs.length - 1] || '').toLowerCase();
      var baseDir = p.slice(0, p.lastIndexOf('/') + 1);
      if (last === 'students') {
        try {
          localStorage.setItem('deltamath_role', 'student');
          localStorage.setItem('deltamath_remember', 'true');
        } catch (_) {}
        window.location.replace('../portal.html?mode=student_games');
        return;
      }
      if (last === 'deltamath') {
        window.location.replace(baseDir || './');
        return;
      }
      window.location.replace('./');
    })();
  </script>
</body>
</html>`;
}

async function main() {
  process.env.QX_EXPORT_ONLY = '1';
  const {
    GTA_TITLES,
    renderGtaCoverSvg,
    renderGtaPlayerHtml,
    renderPortalAppHtml,
    renderYtNoCookieHtml
  } = await import('../index');

  if (fs.existsSync(OUT_DIR)) {
    fs.rmSync(OUT_DIR, { recursive: true, force: true });
  }
  ensureDir(OUT_DIR);
  ensureDir(path.join(OUT_DIR, 'deltamath'));
  ensureDir(path.join(OUT_DIR, 'students'));
  ensureDir(path.join(OUT_DIR, 'gta-covers'));
  ensureDir(path.join(OUT_DIR, 'assets', 'images'));

  // 1. Disable Jekyll on GitHub Pages
  fs.writeFileSync(path.join(OUT_DIR, '.nojekyll'), '', 'utf8');

  // 2. Copy static favicon and movie artwork assets
  const favSrc = path.join(ROOT_DIR, 'favicon.ico');
  if (fs.existsSync(favSrc)) {
    fs.copyFileSync(favSrc, path.join(OUT_DIR, 'favicon.ico'));
  }
  copyDirRecursive(path.join(ROOT_DIR, 'src', 'assets', 'images'), path.join(OUT_DIR, 'assets', 'images'));

  // 3. DeltaMath authentic landing pages
  const landingRootHtml = getDeltaMathHtml({ studentTarget: './portal.html?mode=student_games' });
  fs.writeFileSync(path.join(OUT_DIR, 'index.html'), landingRootHtml, 'utf8');
  fs.writeFileSync(path.join(OUT_DIR, 'deltamath.html'), landingRootHtml, 'utf8');

  const landingSubHtml = getDeltaMathHtml({ studentTarget: '../portal.html?mode=student_games' });
  fs.writeFileSync(path.join(OUT_DIR, 'deltamath', 'index.html'), landingSubHtml, 'utf8');

  // 4. Student route redirect page
  fs.writeFileSync(path.join(OUT_DIR, 'students', 'index.html'), buildStudentRedirectHtml(), 'utf8');

  // 5. QuantumX static portal
  fs.writeFileSync(path.join(OUT_DIR, 'portal.html'), renderPortalAppHtml({ staticMode: true }), 'utf8');

  // 6. YouTube No-Cookie static player
  fs.writeFileSync(
    path.join(OUT_DIR, 'yt-nocookie.html'),
    renderYtNoCookieHtml('jfKfPfyJRdk', '', false, { staticMode: true }),
    'utf8'
  );

  // 7. GN Math static CORS HTML runner
  fs.writeFileSync(path.join(OUT_DIR, 'gn-math-player.html'), buildGnMathPlayerHtml(), 'utf8');

  // 8. GTA static covers and player
  for (const [slug, entry] of Object.entries(GTA_TITLES)) {
    fs.writeFileSync(path.join(OUT_DIR, 'gta-covers', `${slug}.svg`), renderGtaCoverSvg(entry), 'utf8');
  }
  fs.writeFileSync(path.join(OUT_DIR, 'gta-player.html'), buildGtaPlayerRouterHtml(GTA_TITLES, renderGtaPlayerHtml), 'utf8');

  // 9. GitHub Pages 404 fallback
  fs.writeFileSync(path.join(OUT_DIR, '404.html'), build404Html(), 'utf8');

  console.log(`Built GitHub Pages static site in ${OUT_DIR}`);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
