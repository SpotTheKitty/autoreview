import assert from "node:assert/strict";
import {createHash} from "node:crypto";
import {mkdirSync,mkdtempSync,rmSync,writeFileSync} from "node:fs";
import {tmpdir} from "node:os";
import {join} from "node:path";
import {verifyCargoArchive,verifyCargoBuild} from "./install-cargo.mjs";
import {targets} from "./manifest.mjs";

for(const [,platform,target] of targets) {
  const [os,arch]=platform.split("-");
  const expected={revision:"a".repeat(40),version:"1.2.3",platform,target,digest:"b".repeat(64)};
  const manifest={schema_version:1,repository:"openclaw/autoreview",source_revision:expected.revision,
    version:expected.version,tag:"v"+expected.version,targets:[{platform,target,executable:{sha256:"c".repeat(64)}}]};
  const info={name:"autoreview",version:expected.version,source_revision:expected.revision,target,
    executable_sha256:expected.digest,os:{darwin:"macos",linux:"linux",win32:"windows"}[os],arch:{arm64:"aarch64",x64:"x86_64"}[arch]};
  assert.equal(verifyCargoBuild(info,manifest,expected),manifest.targets[0]);
  for(const key of ["version","source_revision","target","executable_sha256","os","arch"]) {
    assert.throws(()=>verifyCargoBuild({...info,[key]:"wrong"},manifest,expected));
  }
  assert.throws(()=>verifyCargoBuild({...info,executable_sha256:manifest.targets[0].executable.sha256},manifest,expected));
  assert.throws(()=>verifyCargoBuild(info,manifest,{...expected,target:"wrong"}));
  for(const key of ["version","source_revision","tag"]) {
    assert.throws(()=>verifyCargoBuild(info,{...manifest,[key]:"wrong"},expected));
  }
  assert.throws(()=>verifyCargoBuild(info,{...manifest,targets:[{platform,target:"wrong"}]},expected));
  assert.throws(()=>verifyCargoBuild(info,{...manifest,targets:[]},expected));
  assert.throws(()=>verifyCargoBuild(info,{...manifest,targets:[...manifest.targets,...manifest.targets]},expected));
}
const home=mkdtempSync(join(tmpdir(),"autoreview-cargo-cache-test-"));
try {
  const version="1.2.3", bytes=Buffer.from("canonical source crate");
  const crate={filename:"openclaw-autoreview-"+version+".crate",sha256:createHash("sha256").update(bytes).digest("hex")};
  const cache=join(home,"registry","cache","registry-identity");
  mkdirSync(cache,{recursive:true});
  assert.throws(()=>verifyCargoArchive(home,crate,version));
  writeFileSync(join(cache,crate.filename),bytes);
  assert.equal(verifyCargoArchive(home,crate,version),crate.sha256);
  assert.throws(()=>verifyCargoArchive(home,crate,"1.2.4"));
  assert.throws(()=>verifyCargoArchive(home,{...crate,filename:"other.crate"},version));
  writeFileSync(join(cache,crate.filename),"changed source");
  assert.throws(()=>verifyCargoArchive(home,crate,version),/differs from the signed canonical source/);
  writeFileSync(join(cache,crate.filename),bytes);
  const duplicate=join(home,"registry","cache","other-registry");
  mkdirSync(duplicate);
  writeFileSync(join(duplicate,crate.filename),bytes);
  assert.throws(()=>verifyCargoArchive(home,crate,version),/one cached canonical crate/);
} finally {rmSync(home,{recursive:true,force:true});}
console.log("Cargo canonical bytes, consumer identity, six native targets and own executable digest checks passed");
