# Manifest Github Action

Use this action to generate and/or upload a generated SBOM to your Manifest account. **Requires a Manifest API key.**

This action will also install all required dependencies including generators, signers etc.

---

## Getting Started

### Generating an SBOM

The [examples/generate.yml](examples/generate.yml) file shows how you can use this action to generate an SBOM in your workflow.
To use this template, copy the contents of the file into your workflow directory `.github/workflows/` and then modify the template to match your needs.

By default, if the template is left unmodified, then an SBOM will be generated using [syft](https://github.com/anchore/syft) as the generator and [CycloneDX](https://github.com/CycloneDX/specification) as the format.

### Uploading an SBOM

The [examples/publish.yml](examples/publish.yml) file shows how you can use this action to transmit an SBOM to your Manifest account.
This template should only be used if some other third-party tool is generating the SBOM for you, and you want to transmit it to your Manifest account.

Note: the SBOM generation must occur prior to the SBOM upload.

### Generating and Uploading an SBOM

The [examples/generate-and-publish.yml](examples/generate-and-publish.yml) file shows how you can use this action to generate and transmit an SBOM to your Manifest account.

---

## Inputs

Note that any empty value provided to the input will result in a using the default values. Also note, that for some values, if they already exists in the generated SBOM, the values from the SBOM will be used.

### Required Inputs (Publish)

### `apiKey`

**REQUIRED FOR UPLOADING** `{STRING}`

Your Manifest API key. Generate this key in the Manifest Cyber app (https://app.manifestcyber.com), and then store it in your Github repository secrets.

Alternative parameter name: `apikey`

### `bomFilePath`

**REQUIRED FOR UPLOADING BUT NOT GENERATING** `{STRING}`

The path of the SBOM to upload. This is useful if you are generating the SBOM in a different step (not using this action), and want to upload it (using this action) in a later step.

Accepts CycloneDX or SPDX SBOMs in JSON (recommended), XML, or SPDX tag:value format.

Alternative parameter names: `sbomFilePath`

### `path`

**Optional**
`{STRING}`

Sets the root path of the source code to generate the SBOM for. This is needed if you are using this action to generate an SBOM and use a non-default checkout path.

### `relationship`

**Optional**
`{STRING}`

Sets the relationship of the SBOM. Must be either "first" or "third" with most cases being "first" for SBOMs generated using the GitHub action.
Default: `first`.

### `source`

**Optional**
`{STRING}`

The source of the uploaded SBOM. This will be visible to you in the Manifest app and is intended for tracking/analytics purposes. We generally recommend not to change this, but you do you :)

Accepts any string. Default: `github-action`.

### `sbomName`

**Optional**
`{STRING}`

The SBOM name, defaults to repository name.

Alternative parameter names: `bomName`, `name`

### `sbomVersion`

**Optional**
`{STRING}`

The SBOM version, defaults to environment variable tag, or commit hash.

Alternative parameter names: `bomVersion`, `version`

### `sbomOutput`

**Optional**
`{STRING}`

The SBOM output format, this is needed when passing spdx-json SBOM files.

Default: `cyclonedx-json`.

Alternative parameter names: `sbom-output`, `bomOutput`

### `sbomGenerator`

**Optional**
`{STRING}`

The SBOM generator, defaults to syft. Supports: syft | trivy | cdxgen | sigstore-bom | spdx-sbom-generator | docker-sbom | csbom.
Default: `syft`.

Alternative parameter names: `bomGenerator`, `generator`

### `generator-version`

**Optional**
`{STRING}`

Specific SBOM generator version to install.

Default: `latest`.

### `generator-preset`

**Optional**
`{STRING}`

Manifest-provided presets for generators to choose from.

Options: `none|recommended`
Default: `recommended`.

### `generator-config`

**Optional**
`{STRING}`

Path to custom config file for generator, if supported.

### `sbomPublish`

**Optional**
`{STRING}`

Boolean to publish the SBOM to the Manifest Cyber platform. Expects either `true` or `false`. When unset, the action will upload if an API Key is present.

Alternative parameter names: `bomPublish`, `publish`

### `sbomLabels`

[DEPREACTED: use `asset-labels` instead]
**Optional**
`{STRING}`

A comma separated list of labels to apply to the SBOM.

Alternative parameter names: `bomLabels`, `asset-labels`

### `asset-labels`

**Optional**
`{STRING}`

A comma separated list of labels to apply to the SBOM product.

### `product-id`

**Optional**
`{STRING}`

The product ID to associate the SBOM with.

### `product-labels`

**Optional**
`{STRING}`

A comma separated list of labels to apply to the SBOM product, will only be applied if the product-id is set.

### `deactivate-older`

**Optional**
`{STRING}`

Mark previous versions of this asset as inactive when publishing this SBOM. Expects either `true` or `false`.

### `deactivate-label`

**Optional**
`{STRING}`

A comma separated list of labels that scopes `deactivate-older`. When set, only previous versions of this asset carrying one of these labels are deactivated; versions with other labels stay active. Requires `deactivate-older` to be `true`.

### `replace-in-product`

**Optional**
`{STRING}`

After upload, replace the asset's prior version in the product inventory with this version. Requires `product-id` to be set. Expects either `true` or `false`.

### `sbomGeneratorFlags`

**Optional**
`{STRING}`

ADVANCED USERS: Flags the Manifest CLI passes through to the generator.

Alternative parameter names: `bomGeneratorFlags`, `generator-flags`

### `sbomArtifact`

**Optional**
`{STRING}`

Boolean to upload the SBOM as a GitHub artifact. Expects either `true` or `false`.
Default: `true`.

Alternative parameter names: `bomArtifact`

### `sbomArtifactName`

**Optional**
`{STRING}`

Custom name for the GitHub artifact when uploading the SBOM. This allows you to specify a unique name to prevent artifact name collisions in your workflow.
Default: `sbom`.

Alternative parameter names: `bomArtifactName`

### `manifestCLIVersion`

**Optional**
`{STRING}`

Use a specific Manifest CLI version.

Default: `latest`.

Alternative parameter names: `manifest-cli-version`

### `apiURI`

**Optional**
`{STRING}`

The URI of the Manifest API. This is useful if you need to use a specific API endpoint.

### `active`

**Optional**
`{STRING}`

set the SBOM as active. Expects either `true` or `false`. If no value is provided, the SBOM will default to the organization's default behavior, which is typically `true`.

### `enrich`

ECOSYSTEMS
**Optional**
`{NONE|ECOSYSTEMS}`

Optionally enrich the SBOM with additional data. Expects either `NONE` or `ECOSYSTEMS`. If no value is provided, the SBOM will default to the organization's default behavior.

### `detect-ai`

**Optional**
`{STRING}`

Detect AI models and add them to the SBOM. Requires `cyclonedx-json` output and opengrep (see `install-dependencies`). Expects either `true` or `false`.
Default: `false`.

Alternative parameter names: `detectAI`

### `detect-crypto`

**Optional**
`{STRING}`

Detect cryptography in the source: algorithms, protocols, certificates, keys and crypto libraries. They are added to the SBOM, and a CBOM (`<sbom name>.cbom.json`) is written next to it and uploaded as the `<sbomArtifactName>-cbom` artifact. Requires `cyclonedx-json` output and manifest-cli v0.41.0 or later. Expects either `true` or `false`.
Default: `false`.

When the SBOM is published, the cryptographic assets are left out of the upload, because Manifest does not ingest them yet. Crypto libraries are uploaded as any other component. Go source, certificates and keys are read without opengrep; Python, JavaScript and TypeScript need it (see `install-dependencies`) and are reported as not inspected without it. Has no effect when `bomFilePath` points to an SBOM that already exists.

Alternative parameter names: `detectCrypto`

### `install-dependencies`

**Optional**
`{STRING}`

Allow manifest-cli to install what `detect-ai` and `detect-crypto` need, such as opengrep. Expects either `true` or `false`.
Default: `false`.

Alternative parameter names: `installDependencies`

### Environment Variable - `GITHUB_TOKEN`

**Optional**
`{STRING}`

The action fetches necessary Github releases from the Github Releases API. If you run into rate limit warnings from Github, the action can use a Github API token with authenticating (which may increase your rate limit beyond public limits). See usage examples for more.

---

## Usage

### Basic

```
- uses: actions/checkout@v2
- name: Generate SBOM
    uses: manifest-cyber/manifest-github-action@main
    id: generate
  with:
    apiKey: ${{ secrets.MANIFEST_API_KEY }}
```

In this example, all depedencies would be installed by the action, generating an SBOM from source code and publishing to Manifest platform.

### Publish only

```
- name: Build SBOM
  uses: CycloneDX/gh-node-module-generatebom@master
  with:
    path: ./
    output: ./bom.json
- name: Transmit own SBOM
  uses: manifest-cyber/manifest-github-action@main
  id: transmit
  with:
    apiKey: ${{ secrets.MANIFEST_API_KEY }}
    bomFilePath: ./bom.json
```

### Usage with arguments passthrough

```
- uses: actions/checkout@v4
- name: generate SBOM
    uses: manifest-cyber/manifest-github-action@main
  with:
    apiKey: ${{ secrets.MANIFEST_API_KEY }}
    sbomGenerator: syft
    sbomGeneratorFlags: --exclude=**/testdata/**
```

### Using custom values for name and version

```
- name: Set version
  id: set-date
  run: echo "date=$(date '+%Y-%m-%d')" >> $GITHUB_OUTPUT
- name: Set short sha
  id: set-sha
  run: echo "sha=$(git rev-parse --short $GITHUB_SHA)" >> $GITHUB_OUTPUT
- name: generate SBOM
  uses: manifest-cyber/manifest-github-action@main
  id: transmit
  with:
    apiKey: ${{ secrets.MANIFEST_API_KEY }}
    sbomName: ${{ env.GITHUB_JOB }}-${{ env.GITHUB_REPOSITORY_OWNER }}
    sbomVersion: v1.0.0-${{ steps.set-date.outputs.date }}-${{ steps.set-sha.outputs.sha }}
    sbomOutput: cyclonedx-json
```

### Using your own Github API token

```
- name: Set version
  id: set-date
  run: echo "date=$(date '+%Y-%m-%d')" >> $GITHUB_OUTPUT
- name: Set short sha
  id: set-sha
  run: echo "sha=$(git rev-parse --short $GITHUB_SHA)" >> $GITHUB_OUTPUT
- name: generate SBOM
  uses: manifest-cyber/manifest-github-action@main
  id: transmit
  with:
    apiKey: ${{ secrets.MANIFEST_API_KEY }}
    sbomName: ${{ env.GITHUB_JOB }}-${{ env.GITHUB_REPOSITORY_OWNER }}
    sbomVersion: v1.0.0-${{ steps.set-date.outputs.date }}-${{ steps.set-sha.outputs.sha }}
    sbomOutput: cyclonedx-json
  env:
    GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}
```

### Using custom artifact name

```
- uses: actions/checkout@v4
- name: Generate SBOM
  uses: manifest-cyber/manifest-github-action@main
  id: generate
  with:
    apiKey: ${{ secrets.MANIFEST_API_KEY }}
    sbomArtifactName: ${{ github.repository_owner }}-${{ github.repository }}-sbom
```

In this example, the artifact name will include the repository owner and repository name to ensure uniqueness.

### Detecting cryptography

```
- uses: actions/checkout@v4
- name: Generate SBOM and CBOM
  uses: manifest-cyber/manifest-github-action@main
  id: generate
  with:
    apiKey: ${{ secrets.MANIFEST_API_KEY }}
    detect-crypto: true
    install-dependencies: true
- name: Show the CBOM
  if: steps.generate.outputs.cbom-path != ''
  run: cat "${{ steps.generate.outputs.cbom-path }}"
```

The SBOM is uploaded as the `sbom` artifact and the CBOM as `sbom-cbom`.

---

## Outputs

### `cbom-path`

Path of the CBOM written by `detect-crypto`. Empty when no CBOM was written.

## Local Testing

An example SBOM `test-sbom-example.json` is included, as well as a `dev` script in `package.json` for local testing. Run the unit tests with `npm test`.
