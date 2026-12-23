// <dsmack-proof src="card.tar" expect='{"answer":"alice"}'></dsmack-proof>: verifies a proof bundle in the browser with
// verify.mjs and shows one line, linking to the full report on the verifier site. Import this module from the site.
import { verifyCard, headline } from "./verify.mjs";
import { unpack } from "./bundle.mjs";

const site = new URL("site/", import.meta.url);
customElements.define("dsmack-proof", class extends HTMLElement {
  async connectedCallback() {
    const src = new URL(this.getAttribute("src"), document.baseURI).href, expect = this.getAttribute("expect");
    const a = Object.assign(document.createElement("a"), { textContent: "Checking proof…",
      href: `${site}?url=${encodeURIComponent(src)}${expect ? "&expect=" + encodeURIComponent(expect) : ""}` });
    this.replaceChildren(a);
    try {
      const res = await fetch(src, { credentials: "omit" });
      if (!res.ok) throw Error(`${src}: HTTP ${res.status}`);
      const files = unpack(new Uint8Array(await res.arrayBuffer()));
      const r = await verifyCard(async (n) => { if (!files.has(n)) throw Error(`the bundle has no ${n}`); return files.get(n); },
        { expect: expect ? JSON.parse(expect) : undefined });
      this.dataset.result = r.result;
      a.textContent = `${headline(r)} · “${r.request.prompt}” · ${r.head}`;
    } catch (e) {
      this.dataset.result = "error";
      a.textContent = `Could not check: ${e.message}`;
    }
  }
});
