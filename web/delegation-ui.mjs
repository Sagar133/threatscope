import { NETWORKS, ZERO, checkNetwork, findAddress, revokeCommands } from "./delegation.mjs";

const $ = (id) => document.getElementById(id);
const esc = (x) => String(x ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
const cmd = (text) => `<div class="cmd"><pre tabindex="0">${esc(text)}</pre><button type="button" class="btn ghost" data-copy="${esc(text)}">Copy</button></div>`;

async function contractName(chainId, address) {
  try {
    const r = await fetch(`https://sourcify.dev/server/v2/contract/${chainId}/${address}?fields=compilation`, { signal: AbortSignal.timeout(6000) });
    if (r.status === 404) return { found: false };
    return r.ok ? { found: true, name: (await r.json()).compilation?.name } : null;
  } catch { return null; }
}

function revokeHtml(r, address) {
  const c = revokeCommands(r.net, address, r.nonce);
  return `<details><summary>Remove this delegation</summary>
  <h3>In your wallet (easiest)</h3>
  <p>Look for "smart account", "remove delegation" or "switch to a standard account" in the wallet's own settings. In the MetaMask extension: Account details, then Smart account, then turn off ${esc(r.net.name)}. <a href="https://support.metamask.com/configure/accounts/switch-to-or-revert-from-a-smart-account/">MetaMask's steps</a></p>
  <h3>With a type-4 transaction</h3>
  <p>For accounts whose key you hold. It needs <a href="https://getfoundry.sh">Foundry</a>. Run it in your own terminal, where <code>cast</code> asks for the key. Never type a key into a website, including this one.</p>
  ${cmd(c.self)}
  <p><code>cast</code> warns that it will send a signed authorization and asks whether to continue. Check that the command still shows <code>--auth 0x0000…0000</code>, then type <code>y</code>.</p>
  <div class="tw"><table><tbody>
    <tr><th scope="row">Type</th><td>4 (set code, <code>0x04</code>)</td></tr>
    <tr><th scope="row">Network</th><td>${esc(r.net.name)}, chain ID ${r.net.id}</td></tr>
    <tr><th scope="row">From and to</th><td><code>${esc(address)}</code></td></tr>
    <tr><th scope="row">Value and data</th><td>0 and empty</td></tr>
    <tr><th scope="row">Authorization</th><td>delegate to <code>${ZERO}</code>, which clears the code</td></tr>
  </tbody></table></div>
  <details><summary>Pay the gas from another account</summary>
    <p>1. Sign the authorization with the delegated account's key. It uses the current nonce, ${r.nonce}, and stops working if that account sends anything first.</p>
    ${cmd(c.sign)}
    <p>2. Send it from the account that pays, replacing <code>SIGNED_AUTHORIZATION</code> with the output of step 1.</p>
    ${cmd(c.send)}
  </details>
  <p>Afterwards, check again here, or run this. <code>0x</code> means the delegation is gone.</p>
  ${cmd(c.verify)}
  </details>`;
}

function row(r, address) {
  const at = (a) => `<a href="${r.net.explorer}/address/${esc(a)}"><code>${esc(a)}</code></a>`;
  if (r.kind === "delegated") return `<li class="del"><p><strong>${esc(r.net.name)}: delegated</strong></p>
    <p>Runs the code of ${at(r.target)}<br><small>${!r.source ? "Could not look up its source code on Sourcify." : r.source.found ? `Verified source on Sourcify, contract name "${esc(r.source.name || "unknown")}". A name is not proof that it is safe.` : "No verified source found on Sourcify. That alone does not mean it is harmful."}</small></p>${revokeHtml(r, address)}</li>`;
  const text = { none: "no delegation", contract: "a smart contract, not a wallet delegation", error: `could not check (${esc(r.why)})` }[r.kind];
  return `<li><strong>${esc(r.net.name)}:</strong> ${text}</li>`;
}

let run = 0;
$("dform").addEventListener("submit", async (e) => {
  e.preventDefault();
  const id = ++run, status = $("dstatus"), out = $("dresult"), address = findAddress($("daddr").value);
  out.innerHTML = "";
  status.className = "status" + (address ? "" : " err");
  if (!address) { status.textContent = "Enter a full address: 0x followed by 40 characters. ENS names are not supported."; return; }
  status.textContent = `Checking ${NETWORKS.length} networks…`;
  $("drun").disabled = true;
  const all = await Promise.all(NETWORKS.map(async (n) => {
    const r = await checkNetwork(n, address);
    if (r.kind === "delegated") r.source = await contractName(n.id, r.target);
    return r;
  }));
  $("drun").disabled = false;
  if (id !== run) return;
  const of = (k) => all.filter((r) => r.kind === k), del = of("delegated"), bad = of("error");
  const s = (n) => `${n} network${n === 1 ? "" : "s"}`;
  status.className = "status" + (bad.length === all.length ? " err" : "");
  status.textContent = "Done.";
  const head = bad.length === all.length ? "Could not check any network"
    : del.length ? `Delegated on ${s(del.length)}`
    : `No delegation found on the ${s(all.length - bad.length)} checked`;
  out.innerHTML = `<h3>${head}</h3><p class="note"><code>${esc(address)}</code></p>
    ${bad.length && bad.length < all.length ? `<p class="note">${s(bad.length)} did not answer, so the result there is unknown. Try again.</p>` : ""}
    ${del.length ? `<p>A delegation is not bad by itself: wallets use it for smart account features. Remove it if you don't recognize it or no longer want it.</p>` : ""}
    <ul class="nets">${[...del, ...bad, ...of("contract"), ...of("none")].map((r) => row(r, address)).join("")}</ul>`;
  out.scrollIntoView({ behavior: matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth", block: "start" });
});
$("dresult").addEventListener("click", async (e) => {
  const b = e.target.closest("[data-copy]");
  if (!b) return;
  try { await navigator.clipboard.writeText(b.dataset.copy); b.textContent = "Copied"; } catch { b.textContent = "Select and copy"; }
  setTimeout(() => { b.textContent = "Copy"; }, 1800);
});
