#!/usr/bin/env python3
import html
import http.server
import os
import urllib.parse

PROPS_FILE  = "/config/ddptohue.properties"
STATS_FILE  = "/tmp/ddptohue-stats"
PORT        = int(os.environ.get("INGRESS_PORT", 8099))

PAGE = """\
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>ddptohue</title>
<style>
  *, *::before, *::after {{ box-sizing: border-box; }}
  :root {{
    --bg: #fafafa; --fg: #212121; --border: #ccc;
    --btn-bg: #03a9f4; --btn-fg: #fff;
    --ok: #388e3c; --err: #d32f2f;
    --stat-bg: #e8f5e9; --stat-fg: #1b5e20;
    --mono: 'Courier New', monospace;
  }}
  @media (prefers-color-scheme: dark) {{
    :root {{
      --bg: #111; --fg: #e0e0e0; --border: #444;
      --btn-bg: #0288d1; --ok: #66bb6a; --err: #ef5350;
      --stat-bg: #1b2e1b; --stat-fg: #a5d6a7;
    }}
  }}
  body {{ background: var(--bg); color: var(--fg); font-family: sans-serif;
          padding: 1.5rem 2rem; margin: 0; }}
  h2 {{ margin: 0 0 .25rem; }}
  .sub {{ color: #888; font-size: .85rem; margin-bottom: .75rem; font-family: var(--mono); }}
  .stat {{ display: inline-block; background: var(--stat-bg); color: var(--stat-fg);
           font-family: var(--mono); font-size: .9rem; padding: .3rem .75rem;
           border-radius: 4px; margin-bottom: 1rem; min-width: 10rem; }}
  textarea {{ width: 100%; height: 420px; font-family: var(--mono); font-size: .88rem;
              padding: .5rem; border: 1px solid var(--border); border-radius: 4px;
              background: var(--bg); color: var(--fg); resize: vertical; }}
  .row {{ display: flex; align-items: center; gap: 1rem; margin-top: .75rem; }}
  button {{ padding: .45rem 1.4rem; font-size: .95rem; cursor: pointer;
            background: var(--btn-bg); color: var(--btn-fg);
            border: none; border-radius: 4px; }}
  button:hover {{ opacity: .85; }}
  .msg {{ font-size: .9rem; }}
  .ok  {{ color: var(--ok); }}
  .err {{ color: var(--err); }}
  .empty {{ font-style: italic; color: #888; margin-top: 1rem; }}
</style>
</head>
<body>
<h2>ddptohue</h2>
<div class="sub">ddptohue.properties</div>
<div class="stat" id="stat">DDP: ...</div>
{msg}
{body}
<script>
(function() {{
  var el = document.getElementById('stat');
  function refresh() {{
    fetch('stats').then(function(r) {{ return r.text(); }}).then(function(t) {{
      t = t.trim();
      el.textContent = t === '--' ? 'DDP: idle' : 'DDP: ' + t + ' pkts/sec';
    }}).catch(function() {{}});
  }}
  refresh();
  setInterval(refresh, 1000);
}})();
</script>
</body>
</html>"""

NO_FILE = '<p class="empty">No properties file yet — run the add-on in <strong>init</strong> mode first.</p>'

FORM = """\
<form method="post">
  <textarea name="content">{content}</textarea>
  <div class="row">
    <button type="submit">Save</button>
  </div>
</form>"""


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def _page(self, msg=""):
        try:
            with open(PROPS_FILE) as f:
                content = f.read()
            body = FORM.format(content=html.escape(content))
        except FileNotFoundError:
            body = NO_FILE
        page = PAGE.format(msg=msg, body=body).encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", len(page))
        self.end_headers()
        self.wfile.write(page)

    def _stats(self):
        try:
            with open(STATS_FILE) as f:
                data = f.read().strip().encode()
        except FileNotFoundError:
            data = b"--"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", len(data))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path.rstrip("/").endswith("/stats"):
            self._stats()
        else:
            self._page()

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        params = urllib.parse.parse_qs(self.rfile.read(length).decode())
        content = params.get("content", [""])[0].replace("\r\n", "\n").replace("\r", "\n")
        try:
            with open(PROPS_FILE, "w") as f:
                f.write(content)
            msg = '<p class="msg ok">Saved.</p>'
        except Exception as e:
            msg = f'<p class="msg err">Error saving: {html.escape(str(e))}</p>'
        self._page(msg)


if __name__ == "__main__":
    http.server.HTTPServer(("0.0.0.0", PORT), Handler).serve_forever()
