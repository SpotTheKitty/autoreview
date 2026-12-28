// Run from the pinned OpenClaw source checkout through its own TypeScript loader.
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";

const [phase, root] = process.argv.slice(2);
const previousCaptures = JSON.parse(fs.readFileSync(0, "utf8"));
assert.equal(path.dirname(process.env.OPENCLAW_STATE_DIR), root);
assert.equal(process.env.HOME, path.join(root, "profile"));
assert.equal(fs.realpathSync.native(root), root);
const load = (module) => import(pathToFileURL(path.resolve("src", module + ".ts")).href);
const { createPluginCache, withPluginCache } = await load("plugins/plugin-cache");
const { nativeAdmissionStateFor, preparePluginNativeAdmissions, settlePluginNativeAdmissions } = await load("plugins/plugin-native-admission-state");
const { createPluginNativeAdmission } = await load("plugins/plugin-native-admission");
const { pluginSourceIdentityChangedOnlyByCtime, pluginSourceStatIdentity } = await load("plugins/plugin-source-file");
const { withPluginSourceAdmissionPublisher } = await load("plugins/plugin-source-admission-context");
const { createPluginSourceAdmissionPublisher } = await load("plugins/plugin-source-admission-store");
const { resolvePluginInstallRoots, withPluginInstallRoots } = await load("plugins/install-root-context");
const { withPluginSourceCaptureStorage } = await load("plugins/plugin-source-capture-context");
const { retainPluginSourceCaptureInstance } = await load("plugins/plugin-source-capture-directory");
const { readCurrentInstalledPluginIndex } = await load("plugins/installed-plugin-index-store");
const { refreshPersistedInstalledPluginIndex } = await load("plugins/installed-plugin-index-store-write");
const { recordPluginCandidateInstallOwner } = await load("plugins/candidate-install-owner");
const { closeOpenClawStateDatabaseAsync } = await load("state/openclaw-state-db");

const id = "capture-upgrade-fixture";
const notice = "operator-supplied neighboring companion\n";
const memberBytes = (ordinal) => "synthetic native member " + ordinal + "\n";
const hash = (bytes) => createHash("sha256").update(bytes).digest("hex");
const first = "first.node";
const second = "second.node";
const third = "third.node";
const recovery = /Reinstall the plugin from a clean source directory outside the configured capture storage/;

const readIndex = stateDir => readCurrentInstalledPluginIndex({ stateDir, requireValidIfPresent: true });

function locations(label, clean = false) {
  const base = path.join(root, label);
  const stateDir = path.join(base, "state");
  const pkg = path.join(base, clean ? "clean-package" : "package");
  return { stateDir, pkg, vendor: path.join(pkg, "vendor-data"), captures: path.join(stateDir, "tmp", "plugin-captures") };
}

async function install(site) {
  const { stateDir, pkg } = site;
  const source = path.join(pkg, "index.js");
  const candidate = recordPluginCandidateInstallOwner({ idHint: id, source, rootDir: pkg, origin: "global" }, id);
  await refreshPersistedInstalledPluginIndex({
    stateDir, reason: "manual", candidates: [candidate],
    installRecords: { [id]: { source: "path", sourcePath: pkg, installPath: pkg } },
  });
  const index = await readIndex(stateDir);
  assert.equal(index?.plugins.length, 1);
  assert.equal(index.plugins[0].rootDir, pkg);
}

async function seed(label) {
  const site = locations(label);
  fs.mkdirSync(site.vendor, { recursive: true });
  fs.mkdirSync(path.dirname(site.captures), { recursive: true });
  if (label !== "ordinary") fs.symlinkSync(site.vendor, site.captures, "junction");
  fs.writeFileSync(path.join(site.vendor, "notice.txt"), notice);
  fs.writeFileSync(path.join(site.pkg, "package.json"), JSON.stringify({ name: id }));
  fs.writeFileSync(path.join(site.pkg, "openclaw.plugin.json"), JSON.stringify({ id, configSchema: { type: "object" } }));
  fs.writeFileSync(path.join(site.pkg, "index.js"), "export default {};\n");
  await install(site);
  return site;
}

async function receipt(site, filename) {
  const index = await readIndex(site.stateDir);
  const records = index?.plugins.filter(p => p.pluginId === id);
  assert.equal(records?.length, 1);
  const admissions = records[0].sourceAdmissions;
  const key = site.pkg + "\0";
  assert.deepEqual(Object.keys(admissions ?? {}), [key]);
  const saved = admissions[key];
  const source = path.join(site.pkg, filename);
  const artifact = saved.nativeArtifacts[source];
  assert.ok(artifact);
  assert.equal(fs.readFileSync(artifact.capturedPath, "utf8"), memberBytes(filename));
  const namespace = saved.nativeNamespaces[artifact.namespace];
  assert.ok(namespace && namespace.capturedRoot === artifact.namespace);
  const generation = path.dirname(path.dirname(namespace.capturedRoot));
  assert.equal(path.dirname(generation), fs.realpathSync.native(site.captures));
  assert(fs.lstatSync(path.join(generation, "owner.sqlite")).isFile());
  if (namespace.redirectedGeneration) {
    assert.equal(generation, namespace.redirectedGeneration.root);
    await assertGenerationIdentity(namespace.redirectedGeneration);
  }
  return { index, saved, namespace, generation, artifact };
}

async function assertGenerationIdentity(witness) {
  // The tagged source predates both the witness and its identity format.
  const { readSqliteDatabaseAdmissionIdentity } = await load("infra/sqlite-worker-identity");
  const directory = fs.lstatSync(witness.root, { bigint: true });
  const owner = fs.lstatSync(path.join(witness.root, "owner.sqlite"), { bigint: true });
  assert(directory.isDirectory() && owner.isFile());
  assert.equal(owner.nlink, 1n);
  assert.equal(readSqliteDatabaseAdmissionIdentity(directory), witness.directoryIdentity);
  assert.equal(readSqliteDatabaseAdmissionIdentity(owner), witness.tokenIdentity);
}

function capture(site, filename, releasedArtifact) {
  // The native publisher only commits generations in this installation's state root.
  const roots = resolvePluginInstallRoots({ ...process.env, OPENCLAW_STATE_DIR: site.stateDir });
  return withPluginInstallRoots(roots, () => captureMember(site, filename, releasedArtifact));
}

async function captureMember(site, filename, releasedArtifact) {
  const { stateDir, pkg } = site;
  const source = path.join(pkg, filename);
  if (!releasedArtifact) fs.writeFileSync(source, memberBytes(filename), { flag: "wx" });
  const index = await readIndex(stateDir);
  assert.equal(index?.plugins[0]?.rootDir, pkg);
  const publish = createPluginSourceAdmissionPublisher({ stateDir });
  assert.equal(typeof publish, "function");
  const instance = retainPluginSourceCaptureInstance(stateDir, "state");
  const cache = createPluginCache();
  let acknowledgements = 0;
  let selected;
  try {
    const directory = instance.createDirectory("probe-");
    await withPluginSourceCaptureStorage({ stateDir, placement: "state" }, () =>
      withPluginCache(cache, () => withPluginSourceAdmissionPublisher(async (publication) => {
        const acknowledged = await publish(publication);
        assert.equal(acknowledged, true);
        acknowledgements++;
        return acknowledged;
      }, async () => {
        preparePluginNativeAdmissions(index, cache);
        if (releasedArtifact) assert.deepEqual(nativeAdmissionStateFor(cache).files.get(source), releasedArtifact);
        const admission = createPluginNativeAdmission(pkg, directory, undefined, undefined, instance.managedRoot);
        const bytes = fs.readFileSync(source);
        const digest = hash(bytes);
        const target = path.join(directory, filename);
        const stat = fs.statSync(source, { bigint: true });
        const member = admission.materialize(source, pkg, target, stat);
        assert.ok(member);
        if (releasedArtifact) {
          assert.equal(digest, releasedArtifact.contentHash);
          assert.equal(bytes.length, releasedArtifact.sizeBytes);
          assert.deepEqual(fs.readFileSync(target), bytes);
          assert.deepEqual(fs.readFileSync(member.path), bytes);
          // Linking the selection can update ctime. The source file identity and
          // content survive even when admission chooses a new capture directory.
          for (const identity of [pluginSourceStatIdentity(stat), member.fact.sourceIdentity]) {
            assert(pluginSourceIdentityChangedOnlyByCtime(releasedArtifact.sourceIdentity, identity));
          }
        }
        member.record({ contentHash: digest, sizeBytes: bytes.length });
        admission.finish({ sourceDigest: digest, signature: digest });
        await settlePluginNativeAdmissions(cache);
        selected = member.fact;
      })),
    );
    // The native publisher skips a write when the installed receipt already matches.
    if (!releasedArtifact || acknowledgements) assert.equal(acknowledgements, 1);
  } finally {
    try { await cache[Symbol.asyncDispose](); } finally { await instance.releaseAsync(); }
  }
  const result = await receipt(site, filename);
  assert.deepEqual(result.artifact, selected);
  return result;
}

function assertNeighbor(site, namespace) {
  const sentinel = path.join(site.vendor, "notice.txt");
  assert.equal(fs.readFileSync(sentinel, "utf8"), notice);
  const members = Object.entries(namespace.members).filter(([, m]) => m.source === fs.realpathSync.native(sentinel));
  assert.equal(members.length, 1);
  assert.equal(fs.readFileSync(path.join(namespace.capturedRoot, "content", members[0][0]), "utf8"), notice);
}

function captureRecord(name, current) {
  return { name, namespace: current.namespace.capturedRoot, witness: current.namespace.redirectedGeneration,
    member: current.artifact.capturedPath };
}

async function assertSelection(site, filename, current, prior) {
  // The parent holds the publications from earlier processes. A rewritten index
  // and matching replacement files cannot become their own expected values.
  assert.deepEqual(current.saved.priorGenerationOutputs ?? {},
    Object.fromEntries(prior.map(c => [c.namespace, c.witness])));
  const source = path.join(site.pkg, filename);
  assert.deepEqual(Object.keys(current.saved.nativeArtifacts), [source]);
  assert.deepEqual(Object.keys(current.saved.nativeNamespaces), [current.namespace.capturedRoot]);
  assert.equal(current.namespace.redirectedGeneration?.root, current.generation);
  const cache = createPluginCache();
  try {
    const roots = resolvePluginInstallRoots({ ...process.env, OPENCLAW_STATE_DIR: site.stateDir });
    withPluginInstallRoots(roots, () => withPluginSourceCaptureStorage({ stateDir: site.stateDir, placement: "state" }, () => {
      preparePluginNativeAdmissions(current.index, cache);
      const state = nativeAdmissionStateFor(cache);
      assert.deepEqual([...state.files], [[source, current.artifact]]);
      assert.deepEqual([...state.namespaces.keys()], [current.namespace.capturedRoot]);
    }));
  } finally {
    await cache[Symbol.asyncDispose]();
  }
  for (const { witness, member: earlierMember, name } of prior) {
    const priorRoot = witness.root;
    assert.notEqual(current.generation, priorRoot);
    await assertGenerationIdentity(witness);
    assert.equal(fs.readFileSync(earlierMember, "utf8"), memberBytes(name));
    for (const member of Object.values(current.namespace.members)) {
      const relative = path.relative(priorRoot, member.source);
      assert(relative === ".." || relative.startsWith(".." + path.sep) || path.isAbsolute(relative),
        "a previous capture was copied as package input");
    }
  }
  assertNeighbor(site, current.namespace);
}

async function relocate(label, filename) {
  const old = locations(label), clean = locations(label, true);
  fs.mkdirSync(clean.vendor, { recursive: true });
  for (const name of ["index.js", "package.json", "openclaw.plugin.json", "vendor-data/notice.txt"]) {
    fs.copyFileSync(path.join(old.pkg, name), path.join(clean.pkg, name));
  }
  // Reinstall from the original clean package bytes. The installed index writer
  // owns the change in installation identity and retention of admission facts.
  await install(clean);
  const result = await capture(clean, filename);
  assertNeighbor(clean, result.namespace);
  assert.equal(fs.readFileSync(path.join(old.vendor, "notice.txt"), "utf8"), notice);
}

async function qualify() {
  if (phase === "seed-release") {
    for (const label of ["ordinary", "redirected"]) {
      const site = await seed(label);
      const prior = await capture(site, first);
      assert.equal(prior.namespace.redirectedGeneration, undefined);
      assert.equal(fs.readFileSync(path.join(site.vendor, "notice.txt"), "utf8"), notice);
    }
    return { taggedIndexes: 2, legacyWitnessAbsent: true };
  }
  if (phase === "upgrade") {
    const ordinary = locations("ordinary");
    const original = await receipt(ordinary, first);
    const replay = await capture(ordinary, first, original.artifact);
    const next = await capture(ordinary, second);
    assertNeighbor(ordinary, next.namespace);
    const redirected = locations("redirected");
    const prior = await receipt(redirected, first);
    assert.equal(prior.namespace.redirectedGeneration, undefined);
    await assert.rejects(capture(redirected, second), recovery);
    assert.deepEqual((await receipt(redirected, first)).saved, prior.saved);
    await relocate("redirected", second);
    assert.equal(fs.readFileSync(prior.artifact.capturedPath, "utf8"), memberBytes(first));
    const site = await seed("superseded");
    const current = await capture(site, first);
    await assertSelection(site, first, current, []);
    return {
      capture: captureRecord(first, current),
      taggedMember: {
        name: first, sha256: replay.artifact.contentHash, bytes: replay.artifact.sizeBytes,
        sourceIdentityPreserved: true, sameCapturePath: replay.artifact.capturedPath === original.artifact.capturedPath,
      },
      ordinaryReload: true, taggedRedirectedRefused: true, cleanReload: true,
    };
  }
  const site = locations("superseded");
  const names = [first, second, third];
  const count = ["replace", "superseded", "verify-final"].indexOf(phase) + 1;
  assert(count > 0);
  assert.deepEqual(previousCaptures.map(c => c.name), names.slice(0, count));
  const previous = previousCaptures.at(-1);
  const before = await receipt(site, previous.name);
  assert.deepEqual(captureRecord(previous.name, before), previous);
  await assertSelection(site, previous.name, before, previousCaptures.slice(0, -1));
  if (phase === "verify-final") return { coldReload: true, priorGenerations: 2, activeGrants: 1 };
  const filename = names[count];
  const current = await capture(site, filename);
  await assertSelection(site, filename, current, previousCaptures);
  return { capture: captureRecord(filename, current), priorGenerations: count, adjacentCompanionRetained: true };
}

try {
  console.log("[capture-phase] " + JSON.stringify({ phase, ...await qualify() }));
} finally {
  await closeOpenClawStateDatabaseAsync();
}
