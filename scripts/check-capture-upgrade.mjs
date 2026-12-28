import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const revisions = {
  tagged: "4c846a0888237bb5d255af8c4f21b62acf30b82e", // OpenClaw v2026.12.22
  candidate: "23b2a53f2164c7d8f3bd75c21f86461346f35985",
};
const [tagged, candidate] = process.argv.slice(2).map(p => fs.realpathSync.native(p));
assert.ok(tagged && candidate && tagged !== candidate, "expected the tagged and candidate checkouts");
for (const [role, cwd] of Object.entries({ tagged, candidate })) {
  const head = execFileSync("git", ["rev-parse", "HEAD"], { cwd, encoding: "utf8" }).trim();
  assert.equal(head, revisions[role], role + " source revision");
  execFileSync("git", ["diff", "--quiet", "HEAD", "--", "src", "scripts", "packages"], { cwd });
}
const root = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), "oc-capture-upgrade-")));
try {
  const home = path.join(root, "profile");
  const temp = path.join(root, "temp");
  const local = path.join(home, "AppData", "Local");
  const roaming = path.join(home, "AppData", "Roaming");
  for (const dir of [temp, local, roaming]) fs.mkdirSync(dir, { recursive: true });
  const env = {};
  for (const [key, value] of Object.entries(process.env)) {
    if (/^(?:path|pathext|systemroot|windir|comspec|programfiles(?:\(x86\))?|programdata|number_of_processors|processor_architecture)$/i.test(key)) env[key] = value;
  }
  Object.assign(env, {
    HOME: home, USERPROFILE: home, LOCALAPPDATA: local, APPDATA: roaming,
    TMPDIR: temp, TEMP: temp, TMP: temp, OPENCLAW_STATE_DIR: path.join(root, "default-state"),
    XDG_CONFIG_HOME: path.join(home, "config"), XDG_CACHE_HOME: path.join(home, "cache"),
  });
  const worker = fileURLToPath(new URL("./fixtures/capture-upgrade.mjs", import.meta.url));
  const observed = [];
  const captures = [];
  // A fresh process must read each predecessor's SQLite index at its original paths.
  // Moving or reconstructing the database would discard the directory identities.
  for (const [phase, cwd] of [
    ["seed-release", tagged], ["upgrade", candidate], ["replace", candidate],
    ["superseded", candidate], ["verify-final", candidate],
  ]) {
    const output = execFileSync(process.execPath, [
      "--disable-warning=ExperimentalWarning", "--import", "./scripts/tsx.mjs", worker, phase, root,
    ], { cwd, env, input: JSON.stringify(captures), encoding: "utf8", stdio: ["pipe", "pipe", "inherit"], timeout: 240_000 });
    const lines = output.split(/\r?\n/).filter(line => line.startsWith("[capture-phase] "));
    assert.equal(lines.length, 1, phase + " must emit one terminal receipt");
    const { capture, ...row } = JSON.parse(lines[0].slice("[capture-phase] ".length));
    assert.equal(row.phase, phase);
    if (capture) {
      const vendor = path.join(root, "superseded", "package", "vendor-data");
      assert.equal(path.dirname(capture.witness.root), vendor);
      assert(fs.realpathSync.native(capture.member).startsWith(capture.witness.root + path.sep));
      captures.push(capture);
    }
    observed.push(row);
  }
  assert.deepEqual(captures.map(c => c.name), ["first.node", "second.node", "third.node"]);
  for (const { member, name } of captures) {
    assert.equal(fs.readFileSync(member, "utf8"), "synthetic native member " + name + "\n");
  }
  console.log(JSON.stringify({ revisions, platform: process.platform, arch: process.arch, observed }));
} finally {
  fs.rmSync(root, { recursive: true, maxRetries: 4, retryDelay: 250 });
}
