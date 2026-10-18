"use strict";
/**
 * Byte-level tarball provenance verification for npm-based CVE experiments.
 *
 * Why this exists:
 *   Checking `integrity` in package-lock.json only asserts what npm recorded at
 *   install time. It does not prove that the dist file actually being imported
 *   by the test is the same bytes the registry publishes. This helper closes
 *   that gap:
 *
 *     1. fetch the registry metadata for <pkg>@<version>
 *     2. download the published tarball
 *     3. verify the tarball's own sha512 against the registry `integrity`
 *     4. unpack it and byte-compare the specific dist file under test
 *
 * A `byte_identical: true` result means the file the test imported is
 * byte-for-byte the published artifact.
 */

const fs = require("fs");
const os = require("os");
const path = require("path");
const crypto = require("crypto");
const { execFileSync } = require("child_process");

function sha256Hex(buf) {
  return crypto.createHash("sha256").update(buf).digest("hex");
}

function sha512Integrity(buf) {
  return "sha512-" + crypto.createHash("sha512").update(buf).digest("base64");
}

function fetchRegistryMeta(pkgName, version) {
  const url = `https://registry.npmjs.org/${pkgName}/${version}`;
  const raw = execFileSync("curl", ["-sS", "--retry", "2", "--max-time", "60", url], {
    maxBuffer: 16 * 1024 * 1024,
  }).toString();
  return JSON.parse(raw);
}

/**
 * Verify that `testedFile` is byte-identical to `distRelPath` inside the
 * published tarball for `pkgName@version`.
 *
 * @returns {object} provenance record; `.match` is the overall verdict.
 */
function verifyTarballByteLevel(opts) {
  const {
    pkgName,
    version,
    testedFile,
    distRelPath,
    expectedIntegrity = null,
    cacheDir = path.join(os.tmpdir(), "tg_tarball_cache"),
  } = opts;

  const record = {
    package: pkgName,
    version,
    tested_file: testedFile,
    dist_rel_path: distRelPath,
    method: "registry tarball download + sha512 integrity + unpack + byte compare",
  };

  try {
    if (!fs.existsSync(testedFile)) {
      return { ...record, error: `tested file not found: ${testedFile}`, match: false };
    }
    const testedBuf = fs.readFileSync(testedFile);
    record.tested_file_sha256 = sha256Hex(testedBuf);

    fs.mkdirSync(cacheDir, { recursive: true });

    const meta = fetchRegistryMeta(pkgName, version);
    const tarUrl = meta && meta.dist && meta.dist.tarball;
    if (!tarUrl) {
      return { ...record, error: "registry metadata had no dist.tarball", match: false };
    }
    record.tarball_url = tarUrl;
    record.registry_integrity =
      (meta.dist && meta.dist.integrity) ||
      (meta.dist && meta.dist.shasum ? `sha1-${meta.dist.shasum}` : null);

    const tarPath = path.join(cacheDir, `${pkgName.replace(/[^\w.-]/g, "_")}-${version}.tgz`);
    if (!fs.existsSync(tarPath)) {
      execFileSync("curl", ["-sSL", "--retry", "2", "--max-time", "120", "-o", tarPath, tarUrl], {
        stdio: "ignore",
      });
    }
    const tarBuf = fs.readFileSync(tarPath);
    record.tarball_sha512 = sha512Integrity(tarBuf);
    record.tarball_sha256 = sha256Hex(tarBuf);

    // The registry integrity field is authoritative; fall back to a caller-pinned value.
    const reference = record.registry_integrity || expectedIntegrity;
    record.integrity_reference = reference;
    record.integrity_match =
      reference && reference.startsWith("sha512-")
        ? record.tarball_sha512 === reference
        : null;
    if (record.integrity_match === null) {
      record.integrity_note =
        "registry published a non-sha512 digest; byte comparison below is the authoritative check";
    }

    // Unpack and locate the dist file (npm tarballs root everything under "package/").
    const outDir = path.join(cacheDir, `${pkgName.replace(/[^\w.-]/g, "_")}-${version}-unpacked`);
    fs.rmSync(outDir, { recursive: true, force: true });
    fs.mkdirSync(outDir, { recursive: true });
    execFileSync("tar", ["xzf", tarPath, "-C", outDir], { stdio: "ignore" });

    const candidate = path.join(outDir, "package", distRelPath);
    if (!fs.existsSync(candidate)) {
      return {
        ...record,
        error: `dist path '${distRelPath}' not present inside published tarball`,
        match: false,
      };
    }
    const tarFileBuf = fs.readFileSync(candidate);
    record.tarball_file_sha256 = sha256Hex(tarFileBuf);
    record.byte_identical = Buffer.compare(testedBuf, tarFileBuf) === 0;

    record.match = Boolean(record.byte_identical) && record.integrity_match !== false;
    return record;
  } catch (e) {
    return { ...record, error: e.message, match: false };
  }
}

module.exports = { verifyTarballByteLevel, sha256Hex, sha512Integrity };
