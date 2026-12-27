import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import fs from "node:fs/promises";
import path from "node:path";
import { parseArgs } from "node:util";

const sdkVersion = "0.9.0";
const expectedDigest = "fd841de2824d6ff39f52c80dad25f0491a9124d55ba70bf0ad1856c0516d25c5";
const expectedBytes = 6241080;
const filename = "wxc-exec.exe";
const deepLength = 318;
const supportedTiers = new Set(["base-container", "appcontainer-bfs", "appcontainer-dacl"]);

function deepDirectory(root) {
  let dir = path.join(root, "deep");
  let remaining = deepLength - path.join(dir, filename).length;
  assert.ok(remaining > 1);
  while (remaining > 0) {
    let added = Math.min(remaining, 80);
    if (remaining - added === 1) added--;
    dir = path.join(dir, "d".repeat(added - 1));
    remaining -= added;
  }
  return dir;
}

async function fileIdentity(file) {
  const stat = await fs.stat(file, { bigint: true });
  assert.ok(stat.isFile() && stat.ino !== 0n);
  return [stat.dev, stat.ino];
}

function probe(file, cwd) {
  const result = spawnSync(file, ["--probe"], {
    cwd,
    encoding: "utf8",
    stdio: ["ignore", "pipe", "pipe"],
    timeout: 15_000,
    killSignal: "SIGKILL",
    maxBuffer: 128 * 1024,
    windowsHide: true,
  });
  if (result.error) {
    return result.error.code === "ENOENT" ? "ENOENT" : "spawn-error";
  }
  if (result.status !== 0 || result.signal !== null) return "probe-failed";
  try {
    const data = JSON.parse(result.stdout);
    if (
      !supportedTiers.has(data?.tier) ||
      (data.error !== undefined && typeof data.error !== "string") ||
      (data.warnings !== undefined &&
        !(Array.isArray(data.warnings) && data.warnings.every((item) => typeof item === "string")))
    ) {
      return "invalid-probe";
    }
    return data.tier;
  } catch {
    return "invalid-probe";
  }
}

let stage = "input";
// The SDK includes nested manifests; keep its complete tree beside both aliases.
async function mirrorSdkTree(source, short, deep) {
  stage = "specimen-directory";
  await fs.mkdir(short);
  await fs.mkdir(deep, { recursive: true });
  const inventory = { files: 0, directories: 0 };
  for (const entry of await fs.readdir(source, { withFileTypes: true })) {
    const original = path.join(source, entry.name);
    const copy = path.join(short, entry.name);
    const link = path.join(deep, entry.name);
    if (entry.isDirectory()) {
      const nested = await mirrorSdkTree(original, copy, link);
      inventory.files += nested.files;
      inventory.directories += nested.directories + 1;
      continue;
    }
    stage = "specimen-file";
    assert.ok(entry.isFile());
    await fs.copyFile(original, copy);
    await fs.link(copy, link);
    stage = "specimen-identity";
    assert.deepEqual(await fileIdentity(link), await fileIdentity(copy));
    inventory.files++;
  }
  return inventory;
}

async function main() {
  const { values } = parseArgs({
    options: {
      "sdk-root": { type: "string" },
      "temp-parent": { type: "string" },
      report: { type: "string" },
    },
  });
  assert.equal(process.platform, "win32");
  assert.equal(process.arch, "arm64");
  assert.equal(process.versions.node, "24.24.0");
  for (const value of [values["sdk-root"], values["temp-parent"], values.report]) {
    assert.ok(value && path.isAbsolute(value));
  }
  stage = "sdk";
  const sdk = await fs.realpath(values["sdk-root"]);
  const manifest = JSON.parse(await fs.readFile(path.join(sdk, "package.json"), "utf8"));
  assert.equal(manifest.name, "@microsoft/mxc-sdk");
  assert.equal(manifest.version, sdkVersion);
  const source = path.join(sdk, "bin", "arm64");
  const image = await fs.readFile(path.join(source, filename));
  assert.equal(image.length, expectedBytes);
  assert.equal(createHash("sha256").update(image).digest("hex"), expectedDigest);
  assert.equal(image.readUInt16LE(0), 0x5a4d);
  const peOffset = image.readUInt32LE(0x3c);
  assert.equal(image.readUInt32LE(peOffset), 0x00004550);
  assert.equal(image.readUInt16LE(peOffset + 4), 0xaa64);
  stage = "specimen-directory";
  const parent = await fs.realpath(values["temp-parent"]);
  const root = await fs.mkdtemp(path.join(parent, "mxc-"));
  let receipt;
  try {
    stage = "specimen-path";
    const short = path.join(root, "short");
    const deep = deepDirectory(root);
    const shortImage = path.join(short, filename);
    const deepImage = path.join(deep, filename);
    assert.ok(shortImage.length < 260 && !shortImage.startsWith("\\\\?\\"));
    assert.equal(deepImage.length, deepLength);
    const inventory = await mirrorSdkTree(source, short, deep);
    stage = "specimen-identity";
    const aliases = {
      shortPlain: shortImage,
      shortNamespaced: path.toNamespacedPath(shortImage),
      deepPlain: deepImage,
      deepNamespaced: path.toNamespacedPath(deepImage),
    };
    assert.notEqual(aliases.shortPlain, aliases.shortNamespaced);
    assert.notEqual(aliases.deepPlain, aliases.deepNamespaced);
    const expectedIdentity = await fileIdentity(shortImage);
    for (const file of Object.values(aliases)) {
      assert.deepEqual(await fileIdentity(file), expectedIdentity);
      const bytes = await fs.readFile(file);
      assert.equal(createHash("sha256").update(bytes).digest("hex"), expectedDigest);
    }
    stage = "probe";
    const rows = Object.fromEntries(
      Object.entries(aliases).map(([key, file]) => [key, probe(file, root)]),
    );
    const tier = rows.shortPlain;
    const shortReady = supportedTiers.has(tier) && rows.shortNamespaced === tier;
    const disposition =
      shortReady && rows.deepNamespaced === tier && rows.deepPlain === "ENOENT"
        ? "namespace-restores-readiness"
        : shortReady && rows.deepNamespaced === tier && rows.deepPlain === tier
          ? "ordinary-deep-ready"
          : "unresolved";
    receipt = {
      schema: "mxc-sdk-path-v1",
      sdkVersion,
      arch: "arm64",
      node: process.versions.node,
      sha256: expectedDigest,
      bytes: expectedBytes,
      shortLength: shortImage.length,
      deepLength,
      sameFile: true,
      siblingFiles: inventory.files,
      directories: inventory.directories,
      rows,
      disposition,
    };
  } finally {
    try {
      await fs.rm(path.toNamespacedPath(root), { recursive: true, force: true });
    } catch (error) {
      stage = "specimen-cleanup";
      throw error;
    }
  }
  stage = "receipt";
  await fs.writeFile(values.report, JSON.stringify(receipt) + "\n", { flag: "wx" });
  console.log(JSON.stringify(receipt));
  assert.notEqual(receipt.disposition, "unresolved");
}

main().catch((error) => {
  const allowedCodes = new Set([
    "ENOENT", "EACCES", "EPERM", "EEXIST", "EINVAL", "ENAMETOOLONG",
    "ERR_ASSERTION", "ERR_OUT_OF_RANGE", "ERR_INVALID_ARG_TYPE",
  ]);
  const code = allowedCodes.has(error?.code) ? error.code : "other";
  process.stderr.write(`[mxc-sdk-path] ${stage} failed (${code}, exit 1)\n`);
  process.exitCode = 1;
});
