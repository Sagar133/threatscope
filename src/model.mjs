// Node entry for parsing: read files from disk, then hand them to parse.mjs.
import fs from "node:fs";
import path from "node:path";
import { loadSources } from "./parse.mjs";

export function loadProject(files, root, depFiles = [], isDep = () => false) {
  const read = (f) => ({ file: path.relative(root, f), src: fs.readFileSync(f, "utf8") });
  const units = files.map((f) => ({ ...read(f), dep: isDep(f) }));
  // dependency files are read lazily: only their text is indexed for names
  const deps = depFiles.map(read);
  return loadSources(units, deps);
}
