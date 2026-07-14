import { lstat, readdir, readFile, readlink } from "node:fs/promises";
import path from "node:path";
import { scanWorkspace, shouldReadText } from "./scanner.js";

const DEFAULT_IGNORES = new Set([".git", "node_modules", "dist", "coverage", ".next", ".cache"]);

export async function scanPath(rootPath, options = {}) {
  const root = path.resolve(rootPath);
  const entries = await collectEntries(root, options);
  return scanWorkspace(entries, { generatedAt: options.generatedAt });
}

export async function collectEntries(root, options = {}) {
  const maxFileBytes = options.maxFileBytes || 256 * 1024;
  const entries = [];

  async function walk(current) {
    const stats = await lstat(current);
    const relative = normalizeRelative(path.relative(root, current)) || ".";
    const name = path.basename(current);

    if (relative !== "." && DEFAULT_IGNORES.has(name)) return;

    if (stats.isSymbolicLink()) {
      entries.push({
        type: "symlink",
        path: relative,
        target: await readlink(current)
      });
      return;
    }

    if (stats.isDirectory()) {
      entries.push({ type: "directory", path: relative });
      const children = await readdir(current);
      children.sort();
      for (const child of children) {
        await walk(path.join(current, child));
      }
      return;
    }

    if (!stats.isFile()) return;

    const entry = {
      type: "file",
      path: relative,
      size: stats.size
    };

    if (stats.size <= maxFileBytes && shouldReadText(relative)) {
      const content = await readFile(current);
      if (!content.includes(0)) {
        entry.content = content.toString("utf8");
      }
    }

    entries.push(entry);
  }

  await walk(root);
  return entries;
}

function normalizeRelative(value) {
  return value.replaceAll(path.sep, "/");
}
