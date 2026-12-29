import assert from "node:assert/strict";
import {spawn, spawnSync} from "node:child_process";
import {createHash} from "node:crypto";
import {copyFileSync, createReadStream, existsSync, mkdirSync, mkdtempSync, readFileSync, symlinkSync, unlinkSync, writeFileSync} from "node:fs";
import {createServer} from "node:http";
import {basename, delimiter, dirname, join, resolve} from "node:path";

function npmOutput(args, cwd, env) {
  const win = process.platform === "win32";
  const cmd = win ? process.execPath : (process.env.PATH || "").split(delimiter)
    .map(dir => resolve(dir, "npm")).find(existsSync);
  assert.ok(cmd, "installed npm client required");
  const argv = win ? [join(dirname(process.execPath), "node_modules/npm/bin/npm-cli.js"), ...args] : args;
  return new Promise((resolve, reject) => {
    const proc = spawn(cmd, argv, {cwd, env, stdio:["ignore", "pipe", "pipe"]});
    let stdout = "", stderr = "";
    proc.stdout.on("data", v => { stdout += v; });
    proc.stderr.on("data", v => { stderr = (stderr + v).slice(-1500); });
    proc.once("error", reject);
    proc.once("close", code => code === 0 ? resolve(stdout.trim()) : reject(Error("npm exited " + code + ": " + stderr)));
  });
}

function firstUseConsumer(root, registry, expectedBuild) {
  const project = join(root, "project"), bin = join(root, "bin");
  mkdirSync(project);
  mkdirSync(bin);
  writeFileSync(join(project, "package.json"), '{"private":true}\n');
  const config = join(root, "npmrc");
  writeFileSync(config, `registry=${registry}\n@openclaw:registry=${registry}\n`);
  // An installed autoreview on the operator PATH could hide a missing npm bin.
  const env = Object.fromEntries(Object.entries(process.env).filter(([key]) =>
    ["SYSTEMROOT", "WINDIR", "PATHEXT", "TMP", "TEMP", "TMPDIR"].includes(key.toUpperCase())));
  if (process.platform === "win32") {
    copyFileSync(process.execPath, join(bin, "node.exe"));
    env.ComSpec = join(process.env.SystemRoot, "System32", "cmd.exe");
  } else {
    symlinkSync(process.execPath, join(bin, "node"));
    env.npm_config_script_shell = "/bin/sh";
  }
  Object.assign(env, {HOME:root, USERPROFILE:root, PATH:bin, npm_config_cache:join(root, "cache"),
    npm_config_userconfig:config, npm_config_update_notifier:"false"});
  const spec = "--package=@openclaw/autoreview@" + expectedBuild.version;
  return async (...flags) => {
    const output = await npmOutput(["exec", "--yes", "--ignore-scripts", ...flags, spec, "--", "autoreview", "--build-info"], project, env);
    assert.deepEqual(JSON.parse(output), expectedBuild, "npm exec selected a different build");
    assert.ok(!existsSync(join(project, "node_modules")), "npm exec installed in the consumer project");
    console.log(JSON.stringify({npm_exec:flags.includes("--offline") ? "offline-cache" : "first-use", target:expectedBuild.target}));
  };
}

function checkLauncherDiagnostics(launcher, consumer, wrapper, platform) {
  const platformPath = join(consumer, "node_modules", ...platform.name.split("/"), "package.json");
  const wrapperPath = join(dirname(launcher), "package.json");
  const platformBytes = readFileSync(platformPath);
  const wrapperBytes = readFileSync(wrapperPath);
  function expectFailure(message, args = [launcher, "--version"]) {
    const result = spawnSync(process.execPath, args, {cwd: consumer, encoding: "utf8"});
    assert.ifError(result.error);
    assert.equal(result.status, 1, result.stderr);
    assert.equal(result.stdout, "");
    assert.ok(result.stderr.includes(message), result.stderr);
  }
  try {
    writeFileSync(platformPath, JSON.stringify({...platform, version: "0.0.0-mismatch"}));
    expectFailure(`installed ${platform.name}@0.0.0-mismatch does not match wrapper version ${wrapper.version}`);
    writeFileSync(platformPath, "{");
    expectFailure(`cannot load ${platform.name} metadata`);
    unlinkSync(platformPath);
    const linuxHint = process.platform === "linux" ? " Linux npm binaries require glibc 2.36 or newer." : "";
    expectFailure(`missing ${platform.name}@${wrapper.version}.${linuxHint}`);

    // A leftover platform package cannot enable a target omitted from the release.
    writeFileSync(platformPath, platformBytes);
    const withoutHost = JSON.parse(wrapperBytes);
    delete withoutHost.optionalDependencies[platform.name];
    writeFileSync(wrapperPath, JSON.stringify(withoutHost));
    // The published launcher also runs on Node releases before Object.hasOwn.
    expectFailure(`npm release ${wrapper.version} has no binary for ${process.platform}-${process.arch}.`,
      ["-e", "delete Object.hasOwn; require(process.argv[1])", launcher, "--version"]);
  } finally {
    writeFileSync(platformPath, platformBytes);
    writeFileSync(wrapperPath, wrapperBytes);
  }
}

export async function installWrapper({consumer,cache,wrapper,platform,artifacts,runDir}) {
  const name = wrapper.name, arch = platform.name;
  const tara = new Map([[name,artifacts.wrapper],[arch,artifacts.platform]]);
  const integrity = new Map([...tara].map(([n,file]) => [n,"sha512-"+createHash("sha512").update(readFileSync(file)).digest("base64")]));
  const downloaded = new Set();
  const server = createServer((req,res)=>{
    try {
      const route = decodeURIComponent(new URL(req.url,"http://localhost").pathname.slice(1));
      if (route.startsWith("tar/")) {
        const key=route.slice(4);
        if (!tara.has(key)) {res.writeHead(404).end(); return;}
        downloaded.add(key);
        res.writeHead(200,{"Content-Type":"application/octet-stream"});
        createReadStream(tara.get(key)).pipe(res);
        return;
      }
      let pkg;
      if (route===name) pkg=wrapper;
      else if (route===arch) pkg=platform;
      else if (Object.hasOwn(wrapper.optionalDependencies,route)) {
        const [os,cpu]=route.slice((name+"-").length).split("-");
        pkg={...platform,name:route,os:[os],cpu:[cpu]};
        if(os!=="linux") delete pkg.libc;
      } else {res.writeHead(404).end();return}
      const version=pkg.version;
      const base="http://127.0.0.1:"+server.address().port;
      res.writeHead(200,{"Content-Type":"application/json"}).end(JSON.stringify({name:route,
        "dist-tags":{latest:version},versions:{[version]:{...pkg,dist:{
          tarball:base+"/tar/"+encodeURIComponent(route),integrity:integrity.get(route)}}}}));
    } catch {res.writeHead(500).end();}
  });
  mkdirSync(consumer,{recursive:true});
  writeFileSync(join(consumer,"package.json"),JSON.stringify({name:"offline-consumer",version:"0.0.0",private:true}));
  const firstUseRoot = mkdtempSync(join(runDir, "first-use-"));
  await new Promise((resolve,reject)=>{server.once("error",reject);server.listen(0,"127.0.0.1",resolve)});
  const url="http://127.0.0.1:"+server.address().port+"/";
  const invocation=(args,cwd=consumer,offline=false)=>npmOutput(args,cwd,{...process.env,npm_config_cache:cache,npm_config_registry:url,
    npm_config_userconfig:join(consumer,".npmrc"),npm_config_offline:String(offline),npm_config_update_notifier:"false"});
  let firstUse;
  try {
    writeFileSync(join(consumer,".npmrc"),"registry="+url+"\n@openclaw:registry="+url+"\n");
    firstUse = firstUseConsumer(firstUseRoot, url, artifacts.build);
    await firstUse();
    assert.deepEqual([...downloaded].sort(), [arch, name].sort());
    downloaded.clear();
    await invocation(["install","--no-audit","--no-fund","--ignore-scripts",name+"@"+wrapper.version]);
    assert.deepEqual([...downloaded].sort(),[arch,name].sort());
  } finally {
    server.closeAllConnections();
    await new Promise(yes=>server.close(yes));
  }
  // No registry is listening now. Enter through the user-facing npm command.
  await firstUse("--offline");
  const info=JSON.parse(await invocation(["exec","--offline","--","autoreview","--build-info"],consumer,true));
  assert.deepEqual(info,artifacts.build);
  const skillDir=join(runDir,"npm installed skill");
  await invocation(["exec","--offline","--","autoreview","skill","export","--dir",skillDir],consumer,true);
  const selection=JSON.parse(await invocation(["exec","--offline","--","autoreview","skill","verify","--dir",skillDir],consumer,true));
  assert.deepEqual(selection.build,artifacts.build);
  const launcher = join(consumer,"node_modules",...name.split("/"),basename(wrapper.bin.autoreview));
  checkLauncherDiagnostics(launcher, consumer, wrapper, platform);
  return {launcher, firstUseRoot};
}

if (import.meta.main) {
  const [version, buildPath, root] = process.argv.slice(2);
  const build = JSON.parse(readFileSync(buildPath, "utf8"));
  assert.equal(build.version, version);
  mkdirSync(root, {mode:0o700});
  const firstUse = firstUseConsumer(root, "https://registry.npmjs.org/", build);
  await firstUse();
  await firstUse("--offline");
}
