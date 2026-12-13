import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { test } from "node:test";
import { pathToFileURL } from "node:url";

// Import an exact copy in isolation. Even a broken entry guard cannot compile
// the workspace sources or clear the artifacts used by parallel tests.
async function fixture(t) {
  const root = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), "chio compile ")));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const script = path.join(root, "scripts", "compile.mjs");
  fs.mkdirSync(path.dirname(script));
  fs.copyFileSync(new URL("../scripts/compile.mjs", import.meta.url), script);
  const dir = path.join(root, "artifacts");
  const sentinel = path.join(root, "keep.txt");
  fs.writeFileSync(sentinel, "keep");
  const { clearArtifacts } = await import(pathToFileURL(script).href);
  assert.equal(fs.existsSync(dir), false, "import must not create artifacts");
  return { root, dir, sentinel, clearArtifacts };
}

test("clearArtifacts creates an empty directory and removes stale files at every depth", async (t) => {
  const { dir, sentinel, clearArtifacts } = await fixture(t);
  clearArtifacts(dir);
  assert.deepEqual(fs.readdirSync(dir), []);
  fs.writeFileSync(path.join(dir, "stray.json"), "stale");
  fs.mkdirSync(path.join(dir, "mocks"));
  fs.writeFileSync(path.join(dir, "mocks", "stray.json"), "stale");
  clearArtifacts(dir);
  assert.deepEqual(fs.readdirSync(dir), []);
  assert.equal(fs.readFileSync(sentinel, "utf8"), "keep");
});

test("clearArtifacts refuses other names, traversal and a file named artifacts", async (t) => {
  const { root, dir, sentinel, clearArtifacts } = await fixture(t);
  const other = path.join(root, "old-artifacts");
  fs.mkdirSync(other);
  fs.writeFileSync(dir, "keep");
  assert.throws(() => clearArtifacts(root), /ending in artifacts/);
  assert.throws(() => clearArtifacts(other), /ending in artifacts/);
  const traversal = [other, "..", "artifacts"].join(path.sep);
  assert.throws(() => clearArtifacts(traversal), /normalized path/);
  assert.throws(() => clearArtifacts(dir), /Unsafe artifacts directory/);
  assert.equal(fs.readFileSync(dir, "utf8"), "keep");
  assert.equal(fs.readFileSync(sentinel, "utf8"), "keep");
  assert.ok(fs.statSync(other).isDirectory());
});

test("clearArtifacts refuses a linked output root or parent", async (t) => {
  const { root, dir, clearArtifacts } = await fixture(t);
  const target = path.join(root, "target");
  fs.mkdirSync(path.join(target, "artifacts"), { recursive: true });
  const sentinel = path.join(target, "artifacts", "keep.txt");
  fs.writeFileSync(sentinel, "keep");
  fs.symlinkSync(target, dir, "junction");
  assert.throws(() => clearArtifacts(dir), /Unsafe artifacts directory/);
  assert.throws(() => clearArtifacts(path.join(dir, "artifacts")), /Unsafe artifacts parent/);
  assert.ok(fs.lstatSync(dir).isSymbolicLink());
  assert.equal(fs.readFileSync(sentinel, "utf8"), "keep");
});

test("clearArtifacts refuses a nested link before removing any files", async (t) => {
  const { root, dir, clearArtifacts } = await fixture(t);
  const mocks = path.join(dir, "mocks");
  fs.mkdirSync(mocks, { recursive: true });
  const before = path.join(dir, "first.json");
  fs.writeFileSync(before, "preserve");
  const outside = path.join(root, "outside");
  fs.mkdirSync(outside);
  const sentinel = path.join(outside, "keep.txt");
  fs.writeFileSync(sentinel, "keep");
  fs.symlinkSync(outside, path.join(mocks, "linked"), "junction");
  assert.throws(() => clearArtifacts(dir), /Unsafe artifact entry/);
  assert.equal(fs.readFileSync(before, "utf8"), "preserve");
  assert.equal(fs.readFileSync(sentinel, "utf8"), "keep");
});
