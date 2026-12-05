// Copied from readme-kit/check.cjs in the forkthis repo. Change it there first, then copy it to every public repo.
// Checks a README against the forkthis template. Usage: node readme-kit/check.cjs <repo-dir> [...]
const fs = require("node:fs");
const path = require("node:path");

const ORDER = ["What it can do", "See it", "Quickstart", "How it’s built", "One design decision",
  "Make it yours", "Known limits", "FAQ", "Credits and license"];
const REQUIRED = ["What it can do", "Quickstart", "How it’s built", "One design decision", "Credits and license"];
const COVERS = ["cover-light.jpg", "cover-dark.jpg", "cover-mobile-light.jpg", "cover-mobile-dark.jpg", "fork.svg"];

let failed = 0;
for (const dir of process.argv.slice(2)) {
  const md = fs.readFileSync(path.join(dir, "README.md"), "utf8");
  const problems = [];
  const prose = md.replace(/```[\s\S]*?```/g, "");
  const h2 = [...prose.matchAll(/^## (.+)$/gm)].map(m => m[1].trim());

  if (!/^<h1 id="[a-z0-9-]+">\s*<picture>/.test(md)) problems.push("starts with the cover <picture> inside <h1>");
  for (const f of COVERS) {
    if (!fs.existsSync(path.join(dir, "docs/readme", f))) problems.push(`docs/readme/${f} exists`);
    else if (f !== "fork.svg" && !md.includes(`docs/readme/${f}`)) problems.push(`the cover uses docs/readme/${f}`);
  }
  if (!/^\*\*[^*]+\*\*/m.test(md.split("## ")[0])) problems.push("opens with one bold sentence");
  if (!/^\| Stage \| Runs on \| Tested \| License \|$/m.test(md.split("## ")[0])) problems.push("has the fact strip (Stage | Runs on | Tested | License) before the first section");
  for (const r of REQUIRED) if (!h2.includes(r)) problems.push(`has a "${r}" section`);
  const unknown = h2.filter(h => !ORDER.includes(h));
  if (unknown.length) problems.push(`uses only template sections (found: ${unknown.join(", ")})`);
  const known = h2.filter(h => ORDER.includes(h)).map(h => ORDER.indexOf(h));
  if (known.some((v, i) => i && v <= known[i - 1])) problems.push(`keeps the template order (found: ${h2.join(" → ")})`);
  for (const m of md.matchAll(/<img\b[^>]*>/g)) {
    if (!/\balt="/.test(m[0])) problems.push(`gives every image alt text (${m[0].slice(0, 60)}…)`);
  }
  for (const m of md.matchAll(/!\[\]\(/g)) problems.push("gives every markdown image alt text");
  if (/\bLicence\b/.test(prose)) problems.push('spells it "License"');
  if (/img\.shields\.io/.test(md)) problems.push("uses the fact strip instead of badges");
  if (/\p{Extended_Pictographic}/u.test(prose.replace(/[→·—✓]/g, ""))) problems.push("has no emoji in the prose");
  const tail = md.trim().split("\n").slice(-1)[0];
  if (!/docs\/readme\/fork\.svg/.test(tail) || !/https:\/\/forkthis\.ai\/[a-z0-9-]+\//.test(tail)) problems.push("ends with the forkthis footer linking the build note");

  const name = path.basename(path.resolve(dir));
  if (problems.length) { failed++; console.log(`✗ ${name}`); problems.forEach(p => console.log(`    should: ${p}`)); }
  else console.log(`✓ ${name}: ${h2.join(" → ")}`);
}
process.exit(failed ? 1 : 0);
