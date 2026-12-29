// The first manifest-cli release whose publish command leaves the cryptographic
// assets of --detect-crypto out of the upload. Older releases either ignore the
// flag or upload those assets, which Manifest does not ingest yet.
const minDetectCryptoCLIVersion = "0.41.0";

function validateInput(output, generator, detectAI, detectCrypto) {
  const validOutput = ["spdx-json", "cyclonedx-json"];
  const validGenerator = [
    "syft",
    "trivy",
    "cdxgen",
    "sigstore-bom",
    "spdx-sbom-generator",
    "docker-sbom",
    "csbom",
  ];
  if (output && !validOutput.includes(output)) {
    throw new Error(
      `Invalid output format: ${output}, expected one of ${validOutput}`
    );
  }
  if (generator && !validGenerator.includes(generator)) {
    throw new Error(
      `Invalid generator: ${generator}, expected one of ${validGenerator}`
    );
  }
  if (detectAI === "true" && output && output !== "cyclonedx-json") {
    throw new Error("`detect-ai` requires `cyclonedx-json` output format.");
  }
  if (detectCrypto === "true" && output && output !== "cyclonedx-json") {
    throw new Error("`detect-crypto` requires `cyclonedx-json` output format.");
  }
}

// anyTrue reads a boolean input given under several names. GitHub fills every
// name that has a default, so the first non-empty value is not the one the
// user set.
function anyTrue(...values) {
  return values.some((v) => (v || "").toLowerCase() === "true")
    ? "true"
    : "false";
}

// cbomPathFor mirrors where manifest-cli writes the CBOM: next to the SBOM, with
// `.cbom.json` in place of `.json`.
function cbomPathFor(sbomPath) {
  const withExtension = sbomPath.endsWith(".json")
    ? sbomPath
    : `${sbomPath}.json`;
  return `${withExtension.slice(0, -".json".length)}.cbom.json`;
}

// detectCryptoSupport reads the output of `manifest-cli --version`. A local
// build (v0.0.0) is accepted, because its version says nothing about its code.
function detectCryptoSupport(versionOutput) {
  const match = /manifest-cli v(\d+)\.(\d+)\.(\d+)/.exec(versionOutput || "");
  if (!match) {
    return { supported: false, version: "" };
  }
  const version = match.slice(1, 4).map(Number);
  if (version.every((n) => n === 0)) {
    return { supported: true, version: "0.0.0", localBuild: true };
  }
  const minimum = minDetectCryptoCLIVersion.split(".").map(Number);
  for (let i = 0; i < 3; i++) {
    if (version[i] !== minimum[i]) {
      return {
        supported: version[i] > minimum[i],
        version: version.join("."),
      };
    }
  }
  return { supported: true, version: version.join(".") };
}

module.exports = {
  minDetectCryptoCLIVersion,
  validateInput,
  anyTrue,
  cbomPathFor,
  detectCryptoSupport,
};
