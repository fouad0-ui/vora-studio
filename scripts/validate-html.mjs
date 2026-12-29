import { readFileSync } from "node:fs";
import assert from "node:assert/strict";

const files = ["index.html", "pricing.html", "admin.html", "demo-clinic.html", "demo-cafe.html", "demo-shop.html", "demo-gym.html"];
for (const path of files) {
  const html = readFileSync(path, "utf8");
  const ids = [...html.matchAll(/\bid=["']([^"']+)["']/g)].map((m) => m[1]);
  const duplicates = [...new Set(ids.filter((id, index) => ids.indexOf(id) !== index))];
  assert.deepEqual(duplicates, [], path + ": duplicate HTML ids");

  const idSet = new Set(ids);
  const brokenAnchors = [...html.matchAll(/href=["']#([^"']+)["']/g)]
    .map((m) => m[1])
    .filter((id) => !idSet.has(id));
  assert.deepEqual(brokenAnchors, [], path + ": broken in-page links");

  const scripts = [...html.matchAll(/<script([^>]*)>([\s\S]*?)<\/script>/gi)];
  for (let index = 0; index < scripts.length; index++) {
    const code = scripts[index][2].replace(/^\s*import\s+[\s\S]*?;\s*/m, "");
    try {
      new Function("return async function(){\n" + code + "\n}");
    } catch (error) {
      throw new Error(path + ": JavaScript block " + (index + 1) +
        " failed syntax validation: " + error.message);
    }
  }
  console.log("Validated " + path + ": " + ids.length +
    " unique ids, " + scripts.length + " script blocks.");
}
