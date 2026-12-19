// Container side: poll the loopback bridge for commands and run them in one working tab.
import { apply, capture, go, inPage, probe } from './tab.js'
const B = 'http://127.0.0.1:7900'

// After a trait restart the worker can start polling before the first window opens; the working tab is made then.
async function tab() { const [t] = await chrome.tabs.query({ active: true, windowType: 'normal' }); return t || chrome.tabs.create({}) }
const ops = {
  apply: async a => apply(a, (await tab()).id),
  navigate: async a => { const t = await tab(); await go(t.id, a.url); return probe(t.id) },
  capture: async () => capture(await tab()),
  probe: async () => probe((await tab()).id),
  // Where the page's viewport sits on the X screen, so the bridge can turn page coordinates into real input.
  viewport: async () => (await chrome.scripting.executeScript({ target: { tabId: (await tab()).id },
    func: () => ({ x: screenX + (outerWidth - innerWidth) / 2, y: screenY + outerHeight - innerHeight, w: innerWidth, h: innerHeight }) }))[0].result,
  screenshot: async () => ({ png: await chrome.tabs.captureVisibleTab({ format: 'png' }) }),
  // A recording's page: its whole text and a JPEG of the viewport, and no cookies.
  snap: async () => { const t = await tab()
    return { url: t.url, title: t.title, text: await inPage(t.id, () => document.body.innerText),
      jpeg: await chrome.tabs.captureVisibleTab({ format: 'jpeg', quality: 70 }) } },
}

async function loop() {
  for (;;) {
    const r = await fetch(B + '/cmd')
    if (r.status === 204) continue
    const c = await r.json(); let out
    try { out = { id: c.id, ok: true, result: await ops[c.op](c.args) } }
    catch (e) { out = { id: c.id, ok: false, error: String(e?.stack || e) } }
    await fetch(B + '/result', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(out) })
  }
}
chrome.alarms.create('keepalive', { periodInMinutes: 0.5 })
chrome.alarms.onAlarm.addListener(() => {})
loop()
