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

function processExit(result) {
  return {
    status: Number.isInteger(result.status) ? result.status >>> 0 : null,
    signal: result.signal === null || result.signal === undefined ? null
      : ["SIGKILL", "SIGTERM", "SIGABRT", "SIGINT", "SIGSEGV"].includes(result.signal)
        ? result.signal : "other",
  };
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
  const outcome = classifyProbe(result);
  return { outcome, ...processExit(result) };
}

function classifyProbe(result) {
  if (result.error) return result.error.code === "ENOENT" ? "ENOENT" : "spawn-error";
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

// Query existing aliases only. Paths cross this private pipe, never the receipt.
const shortPathCommand = String.raw`
$ErrorActionPreference = 'Stop'
Add-Type -TypeDefinition @'
using System.Runtime.InteropServices;
using System.Text;
public static class ExistingShortPath {
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern uint GetShortPathNameW(string path, StringBuilder buffer, uint size);
}
'@
$files = ConvertFrom-Json -InputObject ([Console]::In.ReadToEnd())
$rows = @(foreach ($file in $files) {
    $buffer = [Text.StringBuilder]::new(32768)
    $length = [ExistingShortPath]::GetShortPathNameW($file, $buffer, 32768)
    if ($length -eq 0) {
        [pscustomobject]@{ path = $null; error = [Runtime.InteropServices.Marshal]::GetLastWin32Error() }
    } elseif ($length -ge 32768) {
        [pscustomobject]@{ path = $null; error = 122 }
    } else {
        [pscustomobject]@{ path = $buffer.ToString(); error = 0 }
    }
})
ConvertTo-Json -InputObject $rows -Compress
`;

function ordinaryPath(file) {
  if (file.startsWith("\\\\?\\UNC\\")) return "\\\\" + file.slice(8);
  if (file.startsWith("\\\\?\\")) return file.slice(4);
  return file;
}

async function existingShortPath(powershell, deep, short, relativeFiles, cwd) {
  const files = relativeFiles.map((file) => path.toNamespacedPath(path.join(deep, file)));
  const result = spawnSync(powershell, ["-NoLogo", "-NoProfile", "-NonInteractive", "-Command", shortPathCommand], {
    input: JSON.stringify(files), cwd, encoding: "utf8",
    timeout: 15_000, killSignal: "SIGKILL", maxBuffer: 128 * 1024, windowsHide: true,
  });
  if (result.error || result.status !== 0 || result.signal !== null) {
    return { availability: "query-failed", ...processExit(result) };
  }
  const rows = JSON.parse(result.stdout);
  assert.ok(Array.isArray(rows) && rows.length === files.length);
  for (const row of rows) {
    assert.ok(Number.isInteger(row.error) && row.error >= 0 && row.error <= 0xffffffff);
    assert.ok(row.error === 0 ? typeof row.path === "string" && path.isAbsolute(row.path) : row.path === null);
  }
  if (rows.some((row) => row.error !== 0)) {
    return { availability: "unavailable", errors: [...new Set(rows.map((row) => row.error))].filter(Boolean) };
  }
  for (let i = 0; i < rows.length; i++) {
    assert.deepEqual(await fileIdentity(rows[i].path), await fileIdentity(path.join(short, relativeFiles[i])));
  }
  const alias = ordinaryPath(rows[relativeFiles.indexOf(filename)].path);
  const bytes = await fs.readFile(alias);
  assert.equal(createHash("sha256").update(bytes).digest("hex"), expectedDigest);
  if (alias === path.join(deep, filename)) return { availability: "unchanged", sameFile: true };
  return { availability: "available", sameFile: true, length: alias.length, ...probe(alias, cwd) };
}

async function compactDirectory(root) {
  const captures = path.join(root, "captures");
  await fs.mkdir(captures);
  const preparation = await fs.mkdtemp(path.join(captures, "p-"));
  const build = await fs.mkdtemp(path.join(preparation, "openclaw-plugin-build-"));
  return path.join(build, "package-0", "node_modules", "@openclaw", "mxc-sandbox",
    "node_modules", "@microsoft", "mxc-sdk", "bin", "arm64");
}

let stage = "input";
// Every specimen keeps the complete SDK tree, with identical file identities.
async function mirrorSdkTree(source, short, aliases, relative = "") {
  stage = "specimen-directory";
  await fs.mkdir(short);
  for (const alias of aliases) await fs.mkdir(alias, { recursive: true });
  const inventory = { files: 0, directories: 0, relativeFiles: [] };
  for (const entry of await fs.readdir(source, { withFileTypes: true })) {
    const original = path.join(source, entry.name);
    const copy = path.join(short, entry.name);
    const links = aliases.map((alias) => path.join(alias, entry.name));
    const relativeFile = path.join(relative, entry.name);
    if (entry.isDirectory()) {
      const nested = await mirrorSdkTree(original, copy, links, relativeFile);
      inventory.files += nested.files;
      inventory.directories += nested.directories + 1;
      inventory.relativeFiles.push(...nested.relativeFiles);
      continue;
    }
    stage = "specimen-file";
    assert.ok(entry.isFile());
    await fs.copyFile(original, copy);
    for (const link of links) {
      await fs.link(copy, link);
      stage = "specimen-identity";
      assert.deepEqual(await fileIdentity(link), await fileIdentity(copy));
    }
    inventory.files++;
    inventory.relativeFiles.push(relativeFile);
  }
  return inventory;
}

async function main() {
  const { values } = parseArgs({
    options: {
      "sdk-root": { type: "string" },
      "temp-parent": { type: "string" },
      powershell: { type: "string" },
      report: { type: "string" },
    },
  });
  assert.equal(process.platform, "win32");
  assert.equal(process.arch, "arm64");
  assert.equal(process.versions.node, "24.24.0");
  for (const value of [values["sdk-root"], values["temp-parent"], values.powershell, values.report]) {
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
  assert.equal(parent, await fs.realpath(process.env.TEMP));
  const root = await fs.mkdtemp(path.join(parent, "mxc-"));
  let compactRoot;
  let receipt;
  try {
    stage = "specimen-path";
    const short = path.join(root, "short");
    const deep = deepDirectory(root);
    const shortImage = path.join(short, filename);
    const deepImage = path.join(deep, filename);
    // Match the producer's state-identity key and physical capture layout exactly.
    const stateKey = createHash("sha256").update(await fs.realpath(root)).digest("hex").slice(0, 32);
    compactRoot = await fs.mkdtemp(path.join(parent, `ocpc-${stateKey}-`));
    const compact = await compactDirectory(compactRoot);
    const compactImage = path.join(compact, filename);
    const compactRelativeLength = path.relative(parent, compactImage).length;
    assert.equal(compactRelativeLength, 191);
    assert.ok(shortImage.length < 260 && !shortImage.startsWith("\\\\?\\"));
    assert.equal(deepImage.length, deepLength);
    const inventory = await mirrorSdkTree(source, short, [deep, compact]);
    assert.equal(inventory.files, 25);
    assert.equal(inventory.directories, 2);
    stage = "specimen-identity";
    const aliases = {
      shortPlain: shortImage,
      shortNamespaced: path.toNamespacedPath(shortImage),
      deepPlain: deepImage,
      deepNamespaced: path.toNamespacedPath(deepImage),
      compactPlain: compactImage,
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
    const results = Object.fromEntries(
      Object.entries(aliases).map(([key, file]) => [key, probe(file, root)]),
    );
    const rows = Object.fromEntries(Object.entries(results).map(([key, value]) => [key, value.outcome]));
    const tier = rows.shortPlain;
    const shortReady = supportedTiers.has(tier) && rows.shortNamespaced === tier;
    const disposition =
      shortReady && rows.deepNamespaced === tier && rows.deepPlain === "ENOENT"
        ? "namespace-restores-readiness"
        : shortReady && rows.deepNamespaced === tier && rows.deepPlain === tier
          ? "ordinary-deep-ready"
          : "unresolved";
    stage = "existing-short-path";
    const shortPath = await existingShortPath(values.powershell, deep, short, inventory.relativeFiles, root);
    receipt = {
      schema: "mxc-sdk-path-v2",
      sdkVersion,
      arch: "arm64",
      node: process.versions.node,
      sha256: expectedDigest,
      bytes: expectedBytes,
      shortLength: shortImage.length,
      deepLength,
      parentLength: parent.length,
      compactLength: compactImage.length,
      compactRelativeLength,
      compactMaximumFileLength: Math.max(...inventory.relativeFiles.map((file) => path.join(compact, file).length)),
      sameFile: true,
      siblingFiles: inventory.files,
      directories: inventory.directories,
      rows,
      deepNamespacedExit: processExit(results.deepNamespaced),
      shortPath,
      disposition,
      compactDisposition: shortReady && rows.compactPlain === tier ? "compact-layout-ready" : "unresolved",
    };
  } finally {
    const failures = [];
    for (const directory of [compactRoot, root].filter(Boolean)) {
      try { await fs.rm(path.toNamespacedPath(directory), { recursive: true, force: true }); }
      catch (error) { failures.push(error); }
    }
    if (failures.length) {
      stage = "specimen-cleanup";
      throw failures[0];
    }
  }
  stage = "receipt";
  await fs.writeFile(values.report, JSON.stringify(receipt) + "\n", { flag: "wx" });
  console.log(JSON.stringify(receipt));
  assert.equal(receipt.compactDisposition, "compact-layout-ready");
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
