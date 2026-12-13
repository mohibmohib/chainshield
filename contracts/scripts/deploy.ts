import { ethers } from "hardhat";

async function main() {
  const [deployer] = await ethers.getSigners();
  const initialIssuer = process.env.INITIAL_ISSUER_ADDRESS || deployer.address;

  console.log("Deploying AuditRegistry with account:", deployer.address);
  const Factory = await ethers.getContractFactory("AuditRegistry");
  const registry = await Factory.deploy(deployer.address, initialIssuer);
  await registry.waitForDeployment();

  const address = await registry.getAddress();
  console.log("AuditRegistry deployed to:", address);
}

main().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
