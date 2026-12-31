import test from "node:test";
import assert from "node:assert";
import { readFileSync } from "node:fs";
const src = readFileSync(new URL("../js/admin-page.js", import.meta.url), "utf8");
const m = src.match(/function esc\(t\)\{[^}]+\}[^}]+\}/);
assert.ok(m, "esc function found");
const esc = eval("(" + m[0].replace("function esc", "function") + ")");
test("esc escapes quotes and angle brackets for attribute contexts", () => {
  assert.equal(esc(`<a href="x" onclick='y'>&`), "&lt;a href=&quot;x&quot; onclick=&#39;y&#39;&gt;&amp;");
});
