import { capture } from './tab.js'
go.onclick = async () => {
  if (!dev.checked) { o.textContent = 'Attested receivers need the attestation check (not built yet).'; return }
  const [t] = await chrome.tabs.query({ active: true, currentWindow: true })
  const b = await capture(t)
  const r = await fetch(document.getElementById('b').value + '/teleport',
    { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(b) })
  o.textContent = `${r.status} ${await r.text()}`
}
