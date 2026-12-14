import { readFileSync } from "node:fs";

import { BrowserProvider, ContractFactory } from "ethers";
import ganache from "ganache";

export async function startDevnet() {
  const engine = ganache.provider({
    chain: { chainId: 31337 },
    wallet: { deterministic: true },
    logging: { quiet: true },
  });
  // Ganache mines synchronously. Do not reuse an earlier block or nonce.
  const provider = new BrowserProvider(engine, undefined, { cacheTimeout: -1 });
  const stop = async () => {
    provider.destroy();
    await engine.disconnect();
  };
  try {
    const wallets = await provider.listAccounts();
    return { provider, wallets, stop };
  } catch (error) {
    await stop();
    throw error;
  }
}

export function artifact(name) {
  const file = new URL("../../artifacts/" + name + ".json", import.meta.url);
  return JSON.parse(readFileSync(file, "utf8"));
}

export async function deploy(name, signer, args = []) {
  const { abi, bytecode } = artifact(name);
  const factory = new ContractFactory(abi, "0x" + bytecode, signer);
  const instance = await factory.deploy(...args);
  await instance.waitForDeployment();
  return instance;
}
