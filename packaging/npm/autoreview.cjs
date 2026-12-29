#!/usr/bin/env node
const { spawn } = require("node:child_process");
const { dirname, join } = require("node:path");

function fail(message) {
  process.stderr.write(`autoreview: ${message}\n`);
  process.exit(1);
}

const manifest = require("./package.json");
const target = process.platform + "-" + process.arch;
const platformPackage = "@openclaw/autoreview-" + target;
if (!Object.prototype.hasOwnProperty.call(manifest.optionalDependencies, platformPackage)) {
  fail(`npm release ${manifest.version} has no binary for ${target}.`);
}
let executable;
try {
  const entry = require.resolve(platformPackage + "/package.json");
  const installedVersion = require(entry).version;
  if (installedVersion !== manifest.version) {
    fail(`installed ${platformPackage}@${installedVersion} does not match wrapper version ${manifest.version}. Reinstall @openclaw/autoreview@${manifest.version} with optional dependencies enabled.`);
  }
  executable = join(dirname(entry), "bin", process.platform === "win32" ? "autoreview.exe" : "autoreview");
} catch (error) {
  if (error.code !== "MODULE_NOT_FOUND") fail(`cannot load ${platformPackage} metadata: ${error.message}`);
  const hint = process.platform === "linux"
    ? "Linux npm binaries require glibc 2.36 or newer. On a supported host, install with optional dependencies enabled."
    : "Install with optional dependencies enabled or use a matching native archive.";
  fail(`missing ${platformPackage}@${manifest.version}. ${hint}`);
}

const child = spawn(executable, process.argv.slice(2), { stdio: "inherit" });
const signalListeners = new Map();
const windows = process.platform === "win32";
for (const signal of windows ? ["SIGINT", "SIGBREAK"] : ["SIGINT", "SIGTERM"]) {
  // Windows delivers the console event to both attached processes. Wait for
  // the native exit status; child.kill() would terminate it during cleanup.
  const listener = () => {
    if (!windows) child.kill(signal);
  };
  signalListeners.set(signal, listener);
  process.on(signal, listener);
}
child.on("error", (error) => {
  process.stderr.write(`autoreview: ${error.message}\n`);
  process.exitCode = 1;
});
child.on("exit", (code, signal) => {
  for (const [name, listener] of signalListeners) process.removeListener(name, listener);
  if (signal) process.kill(process.pid, signal);
  else process.exitCode = code ?? 1;
});
