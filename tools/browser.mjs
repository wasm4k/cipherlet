// Shared browser selection for development tests and benchmarks only.
import assert from 'node:assert/strict';
import { mkdirSync } from 'node:fs';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

export async function launchBrowser(tmp) {
  const engine = process.env.BROWSER_ENGINE || 'chromium';
  assert(['chromium', 'firefox', 'webkit'].includes(engine), 'Unknown BROWSER_ENGINE');
  assert(process.env.PLAYWRIGHT, 'Set PLAYWRIGHT to the installed module entry');
  const executablePath = process.env.BROWSER_EXECUTABLE || process.env[engine.toUpperCase()];
  // Without an explicit path, use the browser installed by this Playwright package.
  mkdirSync(tmp, { recursive: true });
  const playwright = await import(pathToFileURL(resolve(process.env.PLAYWRIGHT)));
  return playwright[engine].launch({ executablePath, headless: true,
    env: { ...process.env, TMPDIR: tmp, XDG_CONFIG_HOME: tmp, XDG_CACHE_HOME: tmp, XDG_RUNTIME_DIR: tmp } });
}
