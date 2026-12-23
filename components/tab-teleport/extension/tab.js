// Capture a tab into a bundle and apply a bundle; shared by the sender popup and the container's receiver.
const site = host => host.split('.').slice(-2).join('.')

export const inPage = (tabId, func, args = []) =>
  chrome.scripting.executeScript({ target: { tabId }, func, args }).then(r => r[0].result)

function pageTraits() {
  return { userAgent: navigator.userAgent, languages: [...navigator.languages],
    timeZone: Intl.DateTimeFormat().resolvedOptions().timeZone, screen: [screen.width, screen.height],
    devicePixelRatio, platform: navigator.platform, hardwareConcurrency: navigator.hardwareConcurrency }
}

export async function capture(tab) {
  const u = new URL(tab.url)
  const storage = await inPage(tab.id, () => ({ local: { ...localStorage }, session: { ...sessionStorage } }))
  return { url: tab.url, origin: u.origin, cookies: await chrome.cookies.getAll({ domain: site(u.hostname) }),
    storage, traits: await inPage(tab.id, pageTraits) }
}

const loaded = tabId => new Promise(ok => {
  const f = (id, info) => { if (id === tabId && info.status === 'complete') { chrome.tabs.onUpdated.removeListener(f); ok() } }
  chrome.tabs.onUpdated.addListener(f)
})
export async function go(tabId, url) { const l = loaded(tabId); await chrome.tabs.update(tabId, { url }); await l }

export async function apply(b, tabId) {
  for (const c of b.cookies) {
    const s = { url: `http${c.secure ? 's' : ''}://${c.domain.replace(/^\./, '')}${c.path}`, name: c.name, value: c.value,
      path: c.path, secure: c.secure, httpOnly: c.httpOnly, sameSite: c.sameSite }
    if (!c.hostOnly) s.domain = c.domain
    if (!c.session) s.expirationDate = c.expirationDate
    if (!await chrome.cookies.set(s)) throw new Error(`cookie ${c.name} on ${c.domain}: ${chrome.runtime.lastError?.message}`)
  }
  await go(tabId, b.origin)
  await inPage(tabId, (st) => { Object.assign(localStorage, st.local); Object.assign(sessionStorage, st.session) }, [b.storage])
  await go(tabId, b.url)
  return { cookies: b.cookies.length, local: Object.keys(b.storage.local).length, session: Object.keys(b.storage.session).length }
}

export async function probe(tabId) {
  const t = await chrome.tabs.get(tabId)
  return { url: t.url, title: t.title, traits: await inPage(tabId, pageTraits),
    text: await inPage(tabId, () => document.body.innerText.slice(0, 4000)),
    focused: await inPage(tabId, () => document.activeElement?.value ?? null),
    cookies: await chrome.cookies.getAll({ domain: site(new URL(t.url).hostname) }) }
}
