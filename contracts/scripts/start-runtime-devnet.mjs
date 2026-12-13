import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { ethers } from "ethers";
import ganache from "ganache";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, "..");
const artifactsDir = path.join(rootDir, "artifacts");
const deploymentsDir = process.env.CHIO_RUNTIME_DEPLOYMENT_DIR
  ? path.resolve(process.env.CHIO_RUNTIME_DEPLOYMENT_DIR)
  : path.join(rootDir, "deployments");

const PORT = Number(process.env.CHIO_DEVNET_PORT ?? "8547");
const RPC_URL = `http://127.0.0.1:${PORT}`;
const CHAIN_ID = 31337;
const USDC_UNITS = 10n ** 6n;
const DEPLOYMENT_NAME = process.env.CHIO_RUNTIME_DEPLOYMENT_NAME ?? "runtime-devnet.json";
const RUNTIME_ACCOUNT_NAMES = new Set(["admin", "beneficiary", "depositor", "principal", "outsider"]);

if (!Number.isInteger(PORT) || PORT < 1 || PORT > 65535) {
  throw new Error("Invalid CHIO_DEVNET_PORT");
}
if (!/^runtime-devnet(?:-[A-Za-z0-9_-]+)?\.json$/.test(DEPLOYMENT_NAME)) {
  throw new Error("Invalid CHIO_RUNTIME_DEPLOYMENT_NAME");
}

const ACCOUNT_CONFIG = [
  { name: "admin", privateKey: "0x1000000000000000000000000000000000000000000000000000000000000001" },
  { name: "operator", privateKey: "0x1000000000000000000000000000000000000000000000000000000000000002" },
  { name: "delegate", privateKey: "0x1000000000000000000000000000000000000000000000000000000000000003" },
  { name: "beneficiary", privateKey: "0x1000000000000000000000000000000000000000000000000000000000000004" },
  { name: "depositor", privateKey: "0x1000000000000000000000000000000000000000000000000000000000000005" },
  { name: "principal", privateKey: "0x1000000000000000000000000000000000000000000000000000000000000006" },
  { name: "outsider", privateKey: "0x1000000000000000000000000000000000000000000000000000000000000007" },
];

function ensureDir(dirPath) {
  fs.mkdirSync(dirPath, { recursive: true });
}

function artifactPath(name) {
  return path.join(artifactsDir, `${name}.json`);
}

function readArtifact(name) {
  return JSON.parse(fs.readFileSync(artifactPath(name), "utf8"));
}

async function deploy(name, signer, ...args) {
  const artifact = readArtifact(name);
  const factory = new ethers.ContractFactory(artifact.abi, artifact.bytecode, signer);
  const contract = await factory.deploy(...args);
  await contract.waitForDeployment();
  return contract;
}

function toHexBalance(amount) {
  return ethers.toBeHex(amount);
}

function normalizeBigints(value) {
  if (typeof value === "bigint") {
    return value.toString();
  }
  if (Array.isArray(value)) {
    return value.map((item) => normalizeBigints(item));
  }
  if (value && typeof value === "object") {
    return Object.fromEntries(
      Object.entries(value).map(([key, nested]) => [key, normalizeBigints(nested)]),
    );
  }
  return value;
}

let server;
let provider;

async function main() {
  const accounts = ACCOUNT_CONFIG.filter(({ name }) => RUNTIME_ACCOUNT_NAMES.has(name));
  if (
    accounts.length !== RUNTIME_ACCOUNT_NAMES.size ||
    new Set(accounts.map(({ name }) => name)).size !== accounts.length
  ) {
    throw new Error("Invalid runtime devnet account set");
  }
  ensureDir(deploymentsDir);

  server = ganache.server({
    logging: { quiet: true },
    // Advance one second per block independently of host time.
    chain: { chainId: CHAIN_ID, hardfork: "shanghai", time: new Date("2026-01-01T00:00:00Z") },
    miner: { timestampIncrement: 1 },
    wallet: {
      accounts: accounts.map((account) => ({
        secretKey: account.privateKey,
        balance: toHexBalance(ethers.parseEther("1000")),
      })),
    },
  });

  await new Promise((resolve, reject) => {
    server.listen(PORT, "127.0.0.1", (error) => (error ? reject(error) : resolve()));
  });

  provider = new ethers.JsonRpcProvider(RPC_URL);
  if ((await provider.getNetwork()).chainId !== BigInt(CHAIN_ID)) {
    throw new Error("Unexpected runtime devnet chain");
  }
  const wallets = Object.fromEntries(
    accounts.map((account) => {
      const rawWallet = new ethers.Wallet(account.privateKey, provider);
      const signer = new ethers.NonceManager(rawWallet);
      signer.address = rawWallet.address;
      return [account.name, signer];
    }),
  );

  const mockUsdc = await deploy("mocks/MockERC20", wallets.admin, "Mock USD Coin", "mUSDC", 6);
  const sequencerFeed = await deploy(
    "mocks/MockAggregatorV3",
    wallets.admin,
    0,
    "Base Sequencer Uptime",
    0,
  );
  const ethUsdFeed = await deploy(
    "mocks/MockAggregatorV3",
    wallets.admin,
    8,
    "ETH / USD",
    3000n * 10n ** 8n,
  );
  const anchorRegistry = await deploy("ChioAnchorRegistry", wallets.admin);
  const priceResolver = await deploy(
    "ChioPriceResolver",
    wallets.admin,
    wallets.admin.address,
    await sequencerFeed.getAddress(),
  );
  const escrow = await deploy("ChioEscrow", wallets.admin, wallets.admin.address);
  const bondVault = await deploy("ChioBondVault", wallets.admin, wallets.admin.address);

  await (await escrow.setTokenAllowed(await mockUsdc.getAddress(), true)).wait();
  await (await bondVault.setTokenAllowed(await mockUsdc.getAddress(), true)).wait();

  await (await mockUsdc.mint(wallets.depositor.address, 5_000_000n * USDC_UNITS)).wait();
  await (await mockUsdc.mint(wallets.principal.address, 5_000_000n * USDC_UNITS)).wait();
  const setupReceipt = await (
    await priceResolver.registerFeed(
      ethers.keccak256(ethers.toUtf8Bytes("ETH")),
      ethers.keccak256(ethers.toUtf8Bytes("USD")),
      await ethUsdFeed.getAddress(),
      3600,
    )
  ).wait();
  const setupBlock = await setupReceipt.getBlock();

  const deploymentPath = path.join(deploymentsDir, DEPLOYMENT_NAME);
  const deployment = {
    manifest_id: "chio.web3-deployment.runtime-devnet.v1",
    network_name: "Ganache Runtime Devnet",
    chain_id: `eip155:${CHAIN_ID}`,
    rpc_url: RPC_URL,
    deployed_at: new Date(setupBlock.timestamp * 1000).toISOString(),
    settlement_token_symbol: "mUSDC",
    settlement_token_address: await mockUsdc.getAddress(),
    contracts: {
      anchor_registry: await anchorRegistry.getAddress(),
      escrow: await escrow.getAddress(),
      bond_vault: await bondVault.getAddress(),
      price_resolver: await priceResolver.getAddress(),
    },
    mocks: {
      eth_usd_feed: await ethUsdFeed.getAddress(),
      sequencer_uptime_feed: await sequencerFeed.getAddress(),
    },
    accounts: Object.fromEntries(
      Object.entries(wallets).map(([name, wallet]) => [name, wallet.address]),
    ),
  };

  // The Rust harness reads as soon as the final path appears.
  const temporaryPath = `${deploymentPath}.${process.pid}.tmp`;
  fs.writeFileSync(temporaryPath, `${JSON.stringify(normalizeBigints(deployment), null, 2)}\n`, {
    flag: "wx",
  });
  fs.renameSync(temporaryPath, deploymentPath);
  console.log(`CHIO_DEVNET_READY ${deploymentPath}`);
}

// Register before READY so a caller can stop as soon as the manifest exists.
// Ganache 7.9 returns a promise from close(). Let a rejected close fail the run.
const stopped = new Promise((resolve) => {
  process.once("SIGINT", resolve);
  process.once("SIGTERM", resolve);
});

try {
  await main();
  await stopped;
} finally {
  try {
    provider?.destroy?.();
  } finally {
    await server?.close();
  }
}
