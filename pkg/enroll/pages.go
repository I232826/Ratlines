package enroll

import "html/template"

const pageHead = `<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Ratlines enrollment</title>
<style>
:root{--bg:#1a1a18;--card:#23231f;--border:#3a3a32;--text:#e8e4da;--dim:#9e9a8e;--accent:#d4c9a8}
@media (prefers-color-scheme: light){:root{--bg:#f4f1e8;--card:#fffdf7;--border:#d8d2c0;--text:#23231f;--dim:#6b675d;--accent:#4a4636}}
*{box-sizing:border-box}
body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;padding:16px;
 background:var(--bg);color:var(--text);font-family:'SF Mono',Consolas,'Liberation Mono',Menlo,monospace}
main{background:var(--card);border:1px solid var(--border);padding:2rem 1.6rem;width:100%;max-width:420px;
 clip-path:polygon(12px 0,calc(100% - 12px) 0,100% 12px,100% calc(100% - 12px),calc(100% - 12px) 100%,12px 100%,0 calc(100% - 12px),0 12px)}
.brand{letter-spacing:.15em;font-weight:700;font-size:.85rem}.tag{color:var(--dim);font-size:.6rem;letter-spacing:.25em;margin:.2rem 0 1.5rem}
h1{font-size:1rem;letter-spacing:.06em;margin:0 0 .8rem}p,li{font-size:.85rem;line-height:1.5}
.code{font-size:1.8rem;letter-spacing:.2em;text-align:center;padding:.8rem;border:1px dashed var(--border);margin:1rem 0}
.btn{display:block;width:100%;text-align:center;padding:.7rem;margin:.5rem 0;border:1px solid var(--border);color:var(--text);
 background:none;font:inherit;font-size:.8rem;letter-spacing:.08em;text-transform:uppercase;text-decoration:none;cursor:pointer}
.btn:hover,.btn.primary{border-color:var(--accent);color:var(--accent)}
.dim{color:var(--dim);font-size:.75rem}code{word-break:break-all}
</style></head><body><main><div class="brand">— RATLINES —</div><div class="tag">SAFE NOT SECRET</div>`

const pageFoot = `</main></body></html>`

var loginTmpl = template.Must(template.New("login").Parse(pageHead + `
<h1>Enroll device “{{.Name}}”</h1>
<p>Check that the device shows this code:</p>
<div class="code">{{.Code}}</div>
<p class="dim">If it doesn't, or you didn't just start this on a device of yours, close this page.</p>
{{range .Providers}}<a class="btn" href="/v1/enroll/login/{{$.ID}}/{{.}}">Sign in with {{.}}</a>{{end}}
` + pageFoot))

var confirmTmpl = template.Must(template.New("confirm").Parse(pageHead + `
<h1>Approve “{{.Name}}”?</h1>
<p>Signed in as <strong>{{.Who}}</strong>.</p>
<p>The device must be showing:</p>
<div class="code">{{.Code}}</div>
<p>It will get the roles: <strong>{{.Roles}}</strong></p>
<form method="post" action="/v1/enroll/confirm">
<input type="hidden" name="id" value="{{.ID}}"><input type="hidden" name="token" value="{{.Token}}">
<button class="btn primary" type="submit">Yes, this is my device</button></form>
<p class="dim">Only approve if the code matches exactly. Someone else's device would get access as you.</p>
` + pageFoot))

var messageTmpl = template.Must(template.New("message").Parse(pageHead + `
<h1>{{.Title}}</h1><p>{{.Msg}}</p>
{{if .List}}<ul>{{range .List}}<li><code>{{.}}</code></li>{{end}}</ul>{{end}}
` + pageFoot))
