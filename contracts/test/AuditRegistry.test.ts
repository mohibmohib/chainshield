import { expect } from "chai";
import { ethers } from "hardhat";

describe("AuditRegistry", function () {
  const auditId = ethers.keccak256(ethers.toUtf8Bytes("audit-1"));
  const reportHash = ethers.keccak256(ethers.toUtf8Bytes("report-pdf-bytes"));
  const sourceHash = ethers.keccak256(ethers.toUtf8Bytes("contract-sol-bytes"));
  const wrongHash = ethers.keccak256(ethers.toUtf8Bytes("tampered-pdf-bytes"));

  async function deployFixture() {
    const [admin, issuer, outsider] = await ethers.getSigners();
    const Factory = await ethers.getContractFactory("AuditRegistry");
    const registry = await Factory.deploy(admin.address, issuer.address);
    await registry.waitForDeployment();
    return { registry, admin, issuer, outsider };
  }

  it("allows ISSUER_ROLE to register and verify a valid audit", async function () {
    const { registry, issuer } = await deployFixture();

    await expect(registry.connect(issuer).registerAudit(auditId, reportHash, sourceHash))
      .to.emit(registry, "AuditRegistered");

    expect(await registry.verifyAudit(auditId, reportHash)).to.equal(true);
    expect(await registry.verifyAudit(auditId, wrongHash)).to.equal(false);

    const record = await registry.getAudit(auditId);
    expect(record.reportHash).to.equal(reportHash);
    expect(record.sourceHash).to.equal(sourceHash);
    expect(record.issuer).to.equal(issuer.address);
    expect(record.revoked).to.equal(false);
    expect(record.exists).to.equal(true);
  });

  it("rejects unauthorized callers", async function () {
    const { registry, outsider } = await deployFixture();
    await expect(
      registry.connect(outsider).registerAudit(auditId, reportHash, sourceHash)
    ).to.be.reverted;
  });

  it("rejects zero hashes, zero auditId, and duplicate auditIds", async function () {
    const { registry, issuer } = await deployFixture();
    const zero = ethers.ZeroHash;

    await expect(
      registry.connect(issuer).registerAudit(zero, reportHash, sourceHash)
    ).to.be.revertedWithCustomError(registry, "ZeroAuditId");

    await expect(
      registry.connect(issuer).registerAudit(auditId, zero, sourceHash)
    ).to.be.revertedWithCustomError(registry, "ZeroHash");

    await expect(
      registry.connect(issuer).registerAudit(auditId, reportHash, zero)
    ).to.be.revertedWithCustomError(registry, "ZeroHash");

    await registry.connect(issuer).registerAudit(auditId, reportHash, sourceHash);
    await expect(
      registry.connect(issuer).registerAudit(auditId, reportHash, sourceHash)
    ).to.be.revertedWithCustomError(registry, "AuditAlreadyExists");
  });

  it("supports revocation while preserving historical record", async function () {
    const { registry, issuer } = await deployFixture();
    await registry.connect(issuer).registerAudit(auditId, reportHash, sourceHash);

    await expect(registry.connect(issuer).revokeAudit(auditId))
      .to.emit(registry, "AuditRevoked");

    expect(await registry.verifyAudit(auditId, reportHash)).to.equal(false);
    const record = await registry.getAudit(auditId);
    expect(record.exists).to.equal(true);
    expect(record.revoked).to.equal(true);
    expect(record.reportHash).to.equal(reportHash);
  });
});
