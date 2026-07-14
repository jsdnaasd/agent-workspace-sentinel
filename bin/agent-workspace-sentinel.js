#!/usr/bin/env node
import { scanPath } from "../src/nodeScan.js";
import { formatMarkdownReport, toSarif } from "../src/scanner.js";

const args = parseArgs(process.argv.slice(2));
const target = args.target || ".";
const json = args.flags.has("json");
const sarif = args.flags.has("sarif");
const failOn = args.options["fail-on"] || "block";
const maxFileBytes = Number(args.options["max-file-bytes"] || "262144");

try {
  const result = await scanPath(target, { maxFileBytes });
  if (sarif) {
    console.log(JSON.stringify(toSarif(result), null, 2));
  } else if (json) {
    console.log(JSON.stringify(result, null, 2));
  } else {
    console.log(formatMarkdownReport(result));
  }

  process.exitCode = shouldFail(result.status, failOn) ? 2 : 0;
} catch (error) {
  console.error(`agent-workspace-sentinel: ${error.message}`);
  process.exitCode = 1;
}

function shouldFail(status, failOn) {
  if (failOn === "none") return false;
  if (failOn === "review") return status === "review" || status === "block";
  return status === "block";
}

function parseArgs(argv) {
  const options = {};
  const flags = new Set();
  let targetPath;

  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index];
    if (!arg.startsWith("--")) {
      targetPath ||= arg;
      continue;
    }

    const [rawName, inlineValue] = arg.slice(2).split("=", 2);
    if (rawName === "json" || rawName === "sarif") {
      flags.add(rawName);
      continue;
    }

    if (inlineValue !== undefined) {
      options[rawName] = inlineValue;
      continue;
    }

    if (argv[index + 1] && !argv[index + 1].startsWith("--")) {
      options[rawName] = argv[index + 1];
      index += 1;
    }
  }

  return { target: targetPath, flags, options };
}
