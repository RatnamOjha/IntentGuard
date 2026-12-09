import assert from "node:assert/strict";
import test from "node:test";

async function render() {
  const workerUrl = new URL("../dist/server/index.js", import.meta.url);
  workerUrl.searchParams.set("test", `${process.pid}-${Date.now()}`);
  const { default: worker } = await import(workerUrl.href);

  return worker.fetch(
    new Request("http://localhost/", {
      headers: { accept: "text/html" },
    }),
    {
      ASSETS: {
        fetch: async () => new Response("Not found", { status: 404 }),
      },
    },
    {
      waitUntil() {},
      passThroughOnException() {},
    },
  );
}

test("server-renders the IntentGuard governed storefront", async () => {
  const response = await render();
  assert.equal(response.status, 200);
  assert.match(response.headers.get("content-type") ?? "", /^text\/html\b/i);

  const html = await response.text();
  assert.match(html, /<title>IntentGuard \| Governed Shopping<\/title>/i);

  assert.match(html, /Shop/);
  assert.match(html, /Cart/);
  assert.match(html, /Orders/);
  assert.match(html, /Help/);
  assert.match(html, /Find the thing/i);
  assert.match(html, /Ask IntentGuard/);
  assert.match(html, /A navy kurta under ₹2,000 that I can return/i);
  assert.match(html, /CONTROLLED DEMO CATALOGUE · NO PURCHASES YET/i);
  assert.match(html, /Illustrative demo photography/i);
  assert.match(html, /Operator/);

  assert.doesNotMatch(html, /Your site is taking shape/);
  assert.doesNotMatch(html, /react-loading-skeleton/);
});
