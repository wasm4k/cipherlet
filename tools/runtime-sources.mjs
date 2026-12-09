import { readdirSync } from 'node:fs';
import { join } from 'node:path';

// Stable names for the handwritten sources used by the package and benchmarks.
export function runtimeSources(root) {
  function visit(folder) {
    return readdirSync(join(root, folder), { withFileTypes: true }).flatMap(entry => {
      const name = folder + '/' + entry.name;
      if (entry.isDirectory()) return visit(name);
      return /\.(?:js|c|h)$/.test(name) ? [name] : [];
    });
  }
  return [...visit('src'), ...visit('wasm')].sort();
}
