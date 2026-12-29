const test = require("node:test");
const assert = require("node:assert");
const {
  minDetectCryptoCLIVersion,
  validateInput,
  anyTrue,
  cbomPathFor,
  detectCryptoSupport,
} = require("../lib");

test("detect-crypto requires cyclonedx-json", () => {
  assert.throws(
    () => validateInput("spdx-json", "syft", "false", "true"),
    /`detect-crypto` requires `cyclonedx-json`/
  );
  assert.doesNotThrow(() =>
    validateInput("cyclonedx-json", "syft", "true", "true")
  );
  assert.doesNotThrow(() => validateInput("spdx-json", "syft", "false", "false"));
});

test("a boolean input is on when any of its names is true", () => {
  assert.strictEqual(anyTrue("false", "true"), "true");
  assert.strictEqual(anyTrue("TRUE", "false"), "true");
  assert.strictEqual(anyTrue("false", "false"), "false");
  assert.strictEqual(anyTrue("", undefined), "false");
});

test("the CBOM path is the one manifest-cli writes", () => {
  assert.strictEqual(cbomPathFor("./bom.json"), "./bom.cbom.json");
  assert.strictEqual(cbomPathFor("out/app.cdx.json"), "out/app.cdx.cbom.json");
  assert.strictEqual(cbomPathFor("bom"), "bom.cbom.json");
  assert.strictEqual(cbomPathFor("bom.JSON"), "bom.JSON.cbom.json");
});

test("detect-crypto needs a manifest-cli that leaves its assets out of the upload", () => {
  const [major, minor, patch] = minDetectCryptoCLIVersion.split(".").map(Number);
  const at = (v) => detectCryptoSupport(`manifest-cli v${v}\n`);
  assert.strictEqual(at(minDetectCryptoCLIVersion).supported, true);
  assert.strictEqual(at(`${major}.${minor}.${patch + 1}`).supported, true);
  assert.strictEqual(at(`${major}.${minor + 1}.0`).supported, true);
  assert.strictEqual(at(`${major + 1}.0.0`).supported, true);
  assert.strictEqual(at("0.40.5").supported, false);
  assert.strictEqual(at("0.40.5").version, "0.40.5");
  assert.strictEqual(detectCryptoSupport("").supported, false);
  assert.strictEqual(detectCryptoSupport("unknown flag: --version").supported, false);
  const local = at("0.0.0-dev");
  assert.strictEqual(local.supported, true);
  assert.strictEqual(local.localBuild, true);
});
