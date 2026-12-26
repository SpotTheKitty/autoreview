import assert from "node:assert/strict";
import {execFileSync} from "node:child_process";
import {createHash} from "node:crypto";
import {existsSync,mkdirSync,mkdtempSync,readFileSync,readdirSync,rmSync,writeFileSync} from "node:fs";
import {tmpdir} from "node:os";
import {join,resolve} from "node:path";
import {fileURLToPath,pathToFileURL} from "node:url";
import {targets} from "./manifest.mjs";

export function verifyCargoArchive(home,crate,version) {
  assert.equal(crate.filename,"openclaw-autoreview-"+version+".crate");
  assert.match(crate.sha256,/^[a-f0-9]{64}$/);
  const cache=join(home,"registry","cache");
  const files=readdirSync(cache,{withFileTypes:true}).filter(entry=>entry.isDirectory())
    .map(entry=>join(cache,entry.name,crate.filename)).filter(existsSync);
  assert.equal(files.length,1,"one cached canonical crate required");
  const digest=createHash("sha256").update(readFileSync(files[0])).digest("hex");
  assert.equal(digest,crate.sha256,"public crate differs from the signed canonical source");
  return digest;
}

export function verifyCargoBuild(info,manifest,{revision,version,platform,target,digest}) {
  assert.deepEqual([manifest.schema_version,manifest.repository,manifest.source_revision,manifest.version,manifest.tag],
    [1,"openclaw/autoreview",revision,version,"v"+version]);
  const selected=manifest.targets.filter(t=>t.platform===platform);
  assert.equal(selected.length,1,"one signed native target required");
  assert.equal(target,targets.find(t=>t[1]===platform)?.[2],"Rust host must match the native runner");
  assert.equal(selected[0].target,target);
  const [os,arch]=platform.split("-");
  assert.deepEqual(info,{name:"autoreview",version,source_revision:revision,target,executable_sha256:digest,
    os:{darwin:"macos",linux:"linux",win32:"windows"}[os],arch:{arm64:"aarch64",x64:"x86_64"}[arch]});
  return selected[0];
}

export function installCargo(manifestFile,revision,version,vendor,git) {
  assert.ok(Boolean(vendor)===Boolean(git),"supply both Codex and Git for installed reviews");
  const manifest=JSON.parse(readFileSync(manifestFile));
  const root=mkdtempSync(join(tmpdir(),"autoreview-public-cargo-"));
  // Fresh Cargo configuration and an allowlisted environment keep registry
  // credentials, source replacements and build overrides out of the consumer.
  const env=Object.fromEntries(Object.entries(process.env).filter(([key])=>
    /^(PATH|HOME|USERPROFILE|RUSTUP_HOME|SystemRoot|WINDIR|SystemDrive|COMSPEC|PATHEXT|TEMP|TMP|TMPDIR|LOCALAPPDATA|APPDATA|ProgramFiles|ProgramFiles\(x86\)|ProgramW6432|SDKROOT|DEVELOPER_DIR|INCLUDE|LIB|LIBPATH|VCINSTALLDIR|VCToolsInstallDir|VSINSTALLDIR|WindowsSdkDir|WindowsSDKVersion|UniversalCRTSdkDir|UCRTVersion)$/i.test(key)));
  const exec=(command,args)=>execFileSync(command,args,{cwd:root,env,encoding:"utf8",stdio:["ignore","pipe","inherit"]});
  try {
    env.CARGO_HOME=join(root,"cargo-home");
    mkdirSync(env.CARGO_HOME);
    writeFileSync(join(env.CARGO_HOME,"config.toml"),"");
    const target=exec("rustc",["+stable","-vV"]).match(/^host: (.+)$/m)?.[1];
    const platform=process.platform+"-"+process.arch;
    assert.equal(target,targets.find(t=>t[1]===platform)?.[2],"Rust host must match the native runner");
    const install=join(root,"install");
    exec("cargo",["+stable","install","--locked","--profile","release","--registry","crates-io",
      "--version","="+version,"--target",target,"--target-dir",join(root,"target"),"--root",install,"openclaw-autoreview"]);
    const crateDigest=verifyCargoArchive(env.CARGO_HOME,manifest.crate,version);
    const exe=join(install,"bin",process.platform==="win32"?"autoreview.exe":"autoreview");
    const info=JSON.parse(exec(exe,["--build-info"]));
    const digest=createHash("sha256").update(readFileSync(exe)).digest("hex");
    // A registry build has its own executable bytes, not the archive's digest.
    const selected=verifyCargoBuild(info,manifest,{revision,version,platform,target,digest});
    const skill=join(root,"skill");
    exec(exe,["skill","export","--dir",skill]);
    const receipt=JSON.parse(exec(exe,["skill","verify","--dir",skill]));
    assert.equal(receipt.schema_version,1);
    assert.equal(receipt.entrypoint,"scripts/"+(process.platform==="win32"?"autoreview.exe":"autoreview"));
    assert.deepEqual(receipt.build,info);
    assert.deepEqual(receipt.files,{...selected.skill,[receipt.entrypoint]:digest});
    if(vendor) {
      const smoke=fileURLToPath(new URL("../check-native-review.mjs",import.meta.url));
      process.stdout.write(exec(process.execPath,[smoke,"--installed-smoke",exe,resolve(vendor),resolve(git)]));
    }
    console.log(JSON.stringify({cargo_registry:"crates-io",crate_sha256:crateDigest,...info,skill_verified:true}));
  } finally {
    rmSync(root,{recursive:true,force:true});
  }
}

if(process.argv[1] && import.meta.url===pathToFileURL(resolve(process.argv[1])).href) {
  const [manifest,revision,version,vendor,git]=process.argv.slice(2);
  assert.ok(manifest && revision && version,"expected signed manifest, source revision and version");
  installCargo(manifest,revision,version,vendor,git);
}
