import assert from "node:assert/strict";
import {execFileSync, spawn, spawnSync} from "node:child_process";
import {once} from "node:events";
import {closeSync, existsSync, mkdirSync, mkdtempSync, openSync, readFileSync,
  readdirSync, realpathSync, rmSync, symlinkSync, writeFileSync, writeSync} from "node:fs";
import {tmpdir} from "node:os";
import {basename, join} from "node:path";
import {fileURLToPath} from "node:url";

const [binary, gitArg, ...sizes] = process.argv.slice(2);
const localPlan = sizes[0] === "--local-plan";
if (localPlan) sizes.shift();
assert.ok(binary && gitArg && sizes.length, "expected native binary, Git, and MiB per side");
const native = realpathSync(binary), git = realpathSync(gitArg);
const root = mkdtempSync(join(tmpdir(), "autoreview-scale-"));
const repo = join(root, "repo"), bin = join(root, "bin"), scratch = join(root, "runtime");
const receipts = join(root, "receipts"), report = join(root, "report"), status = join(root, "status");
const fixture = join(bin, "scale-review");

// Linux exposes independent high-water marks for the reviewer driver and its
// children. Short-lived children may exit between samples. Report sampled peaks.
function memory(pid, peak, parent = true) {
  try {
    const state = readFileSync(`/proc/${pid}/status`, "utf8");
    const rss = Number(state.match(/^VmHWM:\s*(\d+) kB$/m)?.[1]) * 1024;
    const key = parent ? "parent" : "child";
    if (rss > peak[key]) peak[key] = rss;
    const children = readFileSync(`/proc/${pid}/task/${pid}/children`, "utf8").trim();
    if (children) for (const child of children.split(/\s+/)) memory(Number(child), peak, false);
  } catch (error) {
    if (!["ENOENT", "ESRCH"].includes(error.code)) throw error;
  }
}

function writeSide(label, mib) {
  const row = label.padEnd(127, "x") + "\n";
  const block = Buffer.from(row.repeat(8192));
  const fd = openSync(join(repo, "source.txt"), "w");
  try {
    for (let i = 0; i < mib; i++) {
      let offset = 0;
      while (offset < block.length) offset += writeSync(fd, block, offset, block.length - offset);
    }
  } finally {closeSync(fd);}
}

async function measure(args, env) {
  const start = performance.now();
  const child = spawn(native, args, {env,cwd:repo,stdio:["ignore","ignore","pipe"]});
  let stderr = "", firstMs = null;
  const peak = {parent:0, child:0};
  child.stderr.setEncoding("utf8").on("data", text => {stderr += text;});
  const timer = setInterval(() => {
    if (process.platform === "linux") memory(child.pid, peak);
    if (localPlan && process.platform === "darwin") {
      const ps = spawnSync("/bin/ps", ["-o","rss=","-p",String(child.pid)], {encoding:"utf8"});
      if (ps.status === 0) peak.parent = Math.max(peak.parent, Number(ps.stdout.trim()) * 1024);
    }
    if (firstMs === null && existsSync(receipts)) firstMs = Math.round(performance.now() - start);
  }, 10);
  let code;
  try { [code] = await once(child,"close"); } finally {clearInterval(timer);}
  assert.equal(code, 0, stderr);
  return {stderr, peak, firstMs, elapsedMs:Math.round(performance.now()-start)};
}

try {
  for (const dir of [repo, bin, scratch, join(root, "home")]) mkdirSync(dir);
  symlinkSync(git, join(bin, basename(gitArg)));
  execFileSync("rustc", ["--crate-name", "scale_review",
    fileURLToPath(new URL("./fixtures/scale-review-cli.rs", import.meta.url)), "-O", "-o", fixture],
    {env:{...process.env, SCALE_RECEIPTS:receipts}});
  const env = {PATH:bin, HOME:join(root,"home"), TMPDIR:scratch, LANG:"C",
    GIT_CONFIG_NOSYSTEM:"1", GIT_CONFIG_GLOBAL:"/dev/null", CODEX_API_KEY:"fixture"};
  const runGit = (...args) => execFileSync(git, ["-c","user.name=Fixture",
    "-c","user.email=fixture@example.invalid","-c","commit.gpgSign=false",...args],
    {cwd:repo, env, encoding:"utf8"}).trim();
  runGit("init", "--quiet", "--template=");
  writeFileSync(join(repo, "evidence.txt"), "Synthetic contract: preserve every changed source line.\n");
  runGit("add", "--", "evidence.txt");
  for (const size of sizes.map(Number)) {
    assert.ok(Number.isInteger(size) && size >= 1 && size <= 64);
    writeSide("before ", size);
    runGit("add","--","source.txt"); runGit("commit","-qm","base");
    const base = runGit("rev-parse", "HEAD");
    writeSide("after ", size);
    rmSync(receipts,{force:true}); rmSync(report,{force:true}); rmSync(status,{force:true});
    if (localPlan) {
      runGit("add", "--", "source.txt");
      const index = readFileSync(join(repo, ".git", "index"));
      const oid = runGit("hash-object", "--", "source.txt");
      const prior = "previous review\n";
      for (const file of [report, status]) writeFileSync(file, prior);
      const {stderr, peak, elapsedMs} = await measure(["--mode","local","--engine","codex",
        "--codex-bin",fixture,"--dry-run","--max-prompt-bytes",String(size*3*1048576+65536),
        "--max-review-passes","1","--json-output",report,"--status-output",status], env);
      const planned = stderr.match(/(\d+) frozen bytes, (\d+) review pass\(es\)/);
      assert.ok(planned, stderr);
      assert.equal(Number(planned[2]), 1);
      assert.ok(Number(planned[1]) >= size*2*1048576, "frozen patch omitted source bytes");
      assert.ok(!existsSync(receipts), "dry run started a reviewer");
      assert.deepEqual(readFileSync(join(repo, ".git", "index")), index);
      assert.equal(runGit("hash-object", "--", "source.txt"), oid);
      for (const file of [report, status]) assert.equal(readFileSync(file,"utf8"), prior);
      assert.deepEqual(readdirSync(scratch), []);
      console.log(JSON.stringify({scope:"staged local dry run", source_bytes:size*2*1048576,
        frozen_bytes:Number(planned[1]), passes:1, reviewer_calls:0, elapsed_ms:elapsedMs,
        sampled_parent_peak_rss_bytes:peak.parent || null, sampled_child_peak_rss_bytes:peak.child || null}));
      runGit("commit", "-qm", "candidate");
      continue;
    }
    runGit("commit", "-qam", "candidate");
    if (size === 8) {
      const dry = (...limits) => spawnSync(native, ["--mode","branch","--base",base,
        "--engine","codex","--codex-bin",fixture,"--dry-run","--max-prompt-bytes","3000",...limits],
        {env,cwd:repo,encoding:"utf8",timeout:120000});
      const unlimited = dry();
      assert.equal(unlimited.status,0,unlimited.stderr);
      const count = Number(unlimited.stderr.match(/(\d+) review pass\(es\)/)?.[1]);
      assert.ok(count > 4096,"scale fixture must cross the former pass ceiling");
      const exact = dry("--max-review-passes",String(count));
      assert.equal(exact.status,0,exact.stderr);
      const refused = dry("--max-review-passes",String(count-1));
      assert.equal(refused.status,1,refused.stderr);
      assert.match(refused.stderr,/exceeds --max-review-passes/);
      assert.ok(!existsSync(receipts),"planning started a reviewer pass");
      assert.deepEqual(readdirSync(scratch), []);
      console.log(JSON.stringify({planned_passes:count,reviewer_calls:0,rejected_pass_limit:count-1}));
    }
    const {stderr, peak, firstMs, elapsedMs} = await measure(["--mode","branch","--base",base,"--engine","codex",
      "--codex-bin",fixture,"--dataset","evidence.txt","--json-output",report,"--status-output",status], env);
    const passes = readFileSync(receipts,"utf8").trim().split("\n").map(row => row.split(" ").map(Number));
    const result = JSON.parse(readFileSync(report));
    assert.equal(result.review_status,"scoped-clean");
    const terminal = JSON.parse(readFileSync(status));
    assert.equal(terminal.report_produced,true);
    assert.equal(terminal.usage.attempts,passes.length);
    const sum = col => passes.reduce((n, p) => n + p[col], 0);
    const perSide = size * 1048576;
    assert.equal(sum(1) * 128, perSide); assert.equal(sum(2) * 128, perSide);
    assert.deepEqual(readdirSync(scratch), []);
    if (process.platform === "linux") {
      assert.ok(peak.parent > 0 && peak.child > 0);
      // The original six x64 Linux measurements peaked below 4.5 MB for
      // the native parent. Allow allocator and toolchain variation. Git's
      // independently reported working set grows with the size of its diff.
      assert.ok(peak.parent <= 16 * 1024 * 1024,`native parent peak RSS ${peak.parent} exceeds 16 MiB`);
    }
    console.log(JSON.stringify({source_bytes:perSide * 2, spool_bytes:Number(stderr.match(/(\d+) frozen bytes/)[1]),
      delivered_bytes:sum(0), passes:passes.length, first_receipt_ms:firstMs, elapsed_ms:elapsedMs,
      sampled_parent_peak_rss_bytes:peak.parent || null, sampled_child_peak_rss_bytes:peak.child || null,
      scope:"ordinary branch review with a deterministic consumer and one intact dataset"}));
  }
} finally {rmSync(root,{force:true,recursive:true});}
