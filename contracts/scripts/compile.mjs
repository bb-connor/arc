import fs from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const root = fileURLToPath(new URL("..", import.meta.url));
const srcDir = path.join(root, "src");
const artifactsDir = path.join(root, "artifacts");

function walkSolidityFiles(dir) {
  const entries = fs.readdirSync(dir, { withFileTypes: true });
  const files = [];
  for (const entry of entries) {
    const fullPath = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      files.push(...walkSolidityFiles(fullPath));
      continue;
    }
    if (entry.isFile() && entry.name.endsWith(".sol")) {
      files.push(fullPath);
    }
  }
  return files;
}

function toSourceKey(filePath) {
  return path.relative(root, filePath).replaceAll(path.sep, "/");
}

function ensureDir(dirPath) {
  fs.mkdirSync(dirPath, { recursive: true });
}

// Inspect the whole tree before removing anything. Never traverse links or
// descend into a different filesystem mounted below the output directory.
function checkDirectory(dir, device) {
  for (const entry of fs.readdirSync(dir)) {
    const child = path.join(dir, entry);
    const stat = fs.lstatSync(child);
    if (stat.dev !== device || (!stat.isFile() && !stat.isDirectory())) {
      throw new Error("Unsafe artifact entry " + child);
    }
    if (stat.isDirectory()) checkDirectory(child, device);
  }
}

export function clearArtifacts(dir) {
  if (
    typeof dir !== "string" ||
    !path.isAbsolute(dir) ||
    path.resolve(dir) !== dir ||
    path.basename(dir) !== "artifacts" ||
    path.dirname(dir) === path.parse(dir).root
  ) {
    throw new Error("Expected an absolute, normalized path ending in artifacts");
  }
  const parent = path.dirname(dir);
  if (fs.realpathSync.native(parent) !== parent) {
    throw new Error("Unsafe artifacts parent " + parent);
  }
  const current = fs.lstatSync(dir, { throwIfNoEntry: false });
  if (current) {
    if (!current.isDirectory() || current.dev !== fs.statSync(parent).dev) {
      throw new Error("Unsafe artifacts directory " + dir);
    }
    checkDirectory(dir, current.dev);
    fs.rmSync(dir, { recursive: true });
  }
  fs.mkdirSync(dir);
}

async function compile() {
  const { keccak256 } = await import("ethers");
  const { default: solc } = await import("solc");

  function hashBytecode(bytecode) {
    if (!bytecode) {
      return "";
    }
    return keccak256(`0x${bytecode}`);
  }

  const sourceFiles = walkSolidityFiles(srcDir).sort();
  if (!sourceFiles.length) throw new Error("No Solidity sources found");
  clearArtifacts(artifactsDir);
  const sources = Object.fromEntries(
    sourceFiles.map((filePath) => [
      toSourceKey(filePath),
      { content: fs.readFileSync(filePath, "utf8") },
    ]),
  );

  const input = {
    language: "Solidity",
    sources,
    settings: {
      optimizer: { enabled: true, runs: 200 },
      evmVersion: "paris",
      outputSelection: {
        "*": {
          "*": [
            "abi",
            "evm.bytecode.object",
            "evm.deployedBytecode.object",
            "evm.deployedBytecode.immutableReferences",
            "metadata",
          ],
        },
      },
    },
  };

  const output = JSON.parse(solc.compile(JSON.stringify(input)));
  if (output.errors) {
    let hasError = false;
    for (const error of output.errors) {
      const line = `${error.severity}: ${error.formattedMessage}`;
      if (error.severity === "error") {
        hasError = true;
        console.error(line);
      } else {
        console.warn(line);
      }
    }
    if (hasError) {
      process.exit(1);
    }
  }

  for (const [sourceName, contracts] of Object.entries(output.contracts ?? {})) {
    if (!Object.hasOwn(sources, sourceName)) throw new Error("Unknown output source " + sourceName);
    for (const [contractName, artifact] of Object.entries(contracts)) {
      if (!/^[a-zA-Z_$][a-zA-Z0-9_$]*$/.test(contractName)) {
        throw new Error("Unsafe artifact name " + contractName);
      }
      const sourceStem = sourceName.replace(/^src\//, "").replace(/\.sol$/, "");
      const outDir = path.join(artifactsDir, path.dirname(sourceStem));
      const bytecode = artifact.evm?.bytecode?.object ?? "";
      const deployedBytecode = artifact.evm?.deployedBytecode?.object ?? "";
      const immutableReferences = artifact.evm?.deployedBytecode?.immutableReferences ?? {};
      ensureDir(outDir);
      fs.writeFileSync(
        path.join(outDir, `${contractName}.json`),
        `${JSON.stringify(
          {
            contractName,
            sourceName,
            abi: artifact.abi,
            bytecode,
            deployedBytecode,
            immutableReferences,
            creationBytecodeHash: hashBytecode(bytecode),
            deployedRuntimeCodehash: hashBytecode(deployedBytecode),
            metadata: artifact.metadata,
          },
          null,
          2,
        )}\n`,
        { flag: "wx" },
      );
    }
  }

  console.log(`Compiled ${sourceFiles.length} Solidity sources.`);
}

if (import.meta.main ?? (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url)) {
  await compile();
}
