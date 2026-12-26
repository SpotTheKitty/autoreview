#!/usr/bin/env node
const { spawn } = require("node:child_process");
const { dirname, join } = require("node:path");

const manifest = require("./package.json");
const platformPackage = "@openclaw/autoreview-" + process.platform + "-" + process.arch;
let executable;
try {
  const entry = require.resolve(platformPackage + "/package.json");
  if (require(entry).version !== manifest.version) {
    throw new Error("version mismatch");
  }
  executable = join(dirname(entry), "bin", process.platform === "win32" ? "autoreview.exe" : "autoreview");
} catch {
  process.stderr.write(`autoreview: matching ${platformPackage}@${manifest.version} is missing; install with optional dependencies enabled or use a matching native archive.\n`);
  process.exit(1);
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
