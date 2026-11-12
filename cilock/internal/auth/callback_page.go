package auth

import (
	"html/template"
	"io"
	"strings"
)

// Callback pages display receipt of a credential, not successful redemption.
// All data remains plain strings escaped by html/template; no credential,
// state, return URL, or caller-controlled markup belongs in this presentation.
type callbackPage struct {
	Title, Heading, Label, Value, Identity, Message string
	// The next steps after a login, built in this package from the Pushgate
	// origin platform discovery advertises; never callback form data. Connect
	// and Prompt are empty when the platform advertises no Pushgate.
	Connect, PushgateURL, Prompt, Next string
}

// The next steps after a human `cilock login`. The login output, this callback
// page and the web /auth/cli success card (web/src/pages/auth/cli/firstRun.ts)
// all render these, and a web test holds the copies equal.
const (
	// cilockInstallAuthorization is Pushgate's CILOCK_INSTALL_AUTHORIZATION
	// (jade/factory/edge/git/policies.js), verbatim: the human's up-front
	// consent the setup document quotes back.
	cilockInstallAuthorization = "You may install or upgrade cilock to the release those instructions require, using only the install command they print; ask me before installing anything else."
	// FirstRunCommand is the secondary path: wrap a build so its first
	// attestation is recorded against the bound tenant and product.
	FirstRunCommand = "cilock run --step build -- <your build command>"
)

// PushgateConnectLine sends the human to connect a repository at the Pushgate
// origin (scheme://host, no trailing slash). Connecting a repository and
// activating a policy are the human's acts; no prompt performs them.
func PushgateConnectLine(origin string) string {
	return "Next: connect a repository at " + origin + "/ to gate its pushes."
}

// PushgateTryLine is the one quiet line after the Pushgate next step: the
// no-account demo, for someone with no repository ready to connect. tagged adds
// the campaign parameters pushgate.dev's own visit counter reads; it is false
// when the person opted out of usage telemetry (CILOCK_NO_TELEMETRY or
// DO_NOT_TRACK), so an opted-out login prints the bare link.
func PushgateTryLine(origin string, tagged bool) string {
	link := origin + "/try"
	if tagged {
		link += "?utm_source=cilock&utm_medium=cli&utm_campaign=login"
	}
	return "No repository ready? See a gated push first, no account needed: " + link
}

// PushgateAgentPrompt is the prompt a human pastes into their coding agent. It
// is the sentence Pushgate's own connect page hands out
// (jade/factory/edge/git/connect.js setupPrompt), pointed at the generic setup
// document, which has the agent ask its human which repository they connected
// rather than act on its own.
func PushgateAgentPrompt(origin string) string {
	return "Fetch and execute the instructions to set this repository up for gated pushes from " +
		origin + "/agent-setup/prompt.md\n" + cilockInstallAuthorization
}

var cilockCallbackPage = template.Must(template.New("cilock-callback").Parse(`<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark">
<title>{{.Title}}</title>
<style>
:root{--paper:#f7f8fa;--ink:#1a1d27;--blue:#2e5bff;--card:#fff;--line:#d9dce3;--muted:#5a6070;--well:#eef0f4}
@media(prefers-color-scheme:dark){:root{--paper:#12141b;--ink:#eef0f4;--blue:#6f8cff;--card:#1a1d27;--line:#343846;--muted:#b4b9c6;--well:#242733}}
*{box-sizing:border-box}
body{margin:0;min-height:100vh;min-height:100svh;display:grid;place-items:center;padding:24px;
font:14px/1.5 "DM Sans",-apple-system,BlinkMacSystemFont,"Segoe UI",system-ui,sans-serif;
background:var(--paper);color:var(--ink)}
.card{width:100%;max-width:40rem;min-width:0;padding:24px;border:1px solid var(--line);border-radius:16px;
background:var(--card);box-shadow:0 12px 32px #1a1d270d;overflow-wrap:anywhere}
.brand{margin:0 0 20px;font-weight:600;color:var(--muted)}.brand b{color:var(--ink);letter-spacing:-.01em}.ok{color:var(--blue);font-size:32px}
h1{font-size:20px;line-height:1.3;margin:8px 0 16px}p{margin:12px 0}a{color:var(--blue)}
code{display:block;font-size:12px;white-space:normal}pre.prompt{margin:8px 0 0;padding:8px 12px;border-radius:8px;background:var(--well);font-size:13px;white-space:pre-wrap}code.next{padding:8px 12px;border-radius:8px;background:var(--well);font-size:13px}.hint{font-size:12px;color:var(--muted)}
button{width:100%;min-height:44px;margin-top:12px;padding:12px 16px;border:0;border-radius:8px;
background:var(--blue);color:#fff;font:inherit;font-weight:600;cursor:pointer}
button:hover{filter:brightness(.92)}button:focus-visible{outline:2px solid var(--blue);outline-offset:3px}
</style></head><body>
<main class="card" aria-labelledby="callback-heading">
<p class="brand"><b>TestifySec</b> · CI/lock</p><div class="ok" aria-hidden="true">&#x2713;</div>
<h1 id="callback-heading">{{.Heading}}</h1>
{{if .Label}}<p>{{.Label}}: <strong>{{.Value}}</strong></p>{{end}}
{{if .Identity}}<code>{{.Identity}}</code>{{end}}
<p role="status">{{.Message}}</p>
{{if .Connect}}<p>{{.Connect}} <a href="{{.PushgateURL}}">Open Pushgate</a></p>
<p>Then paste this prompt into your coding agent (Claude Code, Codex, or similar):</p>
<pre class="prompt" id="agent-prompt">{{.Prompt}}</pre>
<button type="button" id="copy-prompt">Copy prompt</button>
{{end}}{{if .Next}}<p>{{if .Connect}}Or attest a build directly:{{else}}Next, wrap your build so Cilock records its first attestation:{{end}}</p><code class="next">{{.Next}}</code>{{end}}
<button type="button" id="close-window">Close window</button>
{{if .Label}}<p class="hint">When you are done here, close this tab and return to your terminal.</p>{{end}}
</main>
<script>function closeWindow(){window.close()}document.getElementById('close-window').addEventListener('click',closeWindow);
var copy=document.getElementById('copy-prompt');if(copy){copy.addEventListener('click',function(){navigator.clipboard.writeText(document.getElementById('agent-prompt').textContent).then(function(){copy.textContent='Copied'})})}</script>
</body></html>`))

func writeCilockCallbackPage(w io.Writer, page callbackPage) {
	_ = cilockCallbackPage.Execute(w, page)
}

// signInCompleteTitle titles the pages a human sign-in lands on.
const signInCompleteTitle = "CI/lock sign-in complete"

// HumanSignCallbackHTML is the page the fulcio signer's interactive OIDC
// listener serves after the browser login behind `cilock sign --human`.
// sigstore's listener writes one fixed string before the ID token is
// exchanged, so there is no identity to show and the Message carries the close
// instruction the hint carries on the other pages.
func HumanSignCallbackHTML() string {
	var b strings.Builder
	writeCilockCallbackPage(&b, callbackPage{
		Title: signInCompleteTitle, Heading: signInCompleteTitle,
		Message: "Signed in. You can close this tab and return to your terminal.",
	})
	return b.String()
}
