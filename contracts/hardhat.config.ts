import { HardhatUserConfig } from "hardhat/config";
import "@nomicfoundation/hardhat-toolbox";

const sepoliaRpcUrl = process.env.SEPOLIA_RPC_URL || "";
const deployerKey = process.env.ISSUER_PRIVATE_KEY || "";

const config: HardhatUserConfig = {
  solidity: {
    version: "0.8.24",
    settings: {
      optimizer: {
        enabled: true,
        runs: 200,
      },
    },
  },
  networks: {
    hardhat: {},
    ...(sepoliaRpcUrl && deployerKey
      ? {
          sepolia: {
            url: sepoliaRpcUrl,
            accounts: [deployerKey],
            chainId: 11155111,
          },
        }
      : {}),
  },
};

export default config;
