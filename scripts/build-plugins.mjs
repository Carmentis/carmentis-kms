// Bundles each plugin under plugins-src/<id> into catalog/<id>: ONE self-contained index.mjs
// (SDKs inlined), because the plugin sandbox can only read the plugin's own folder and archives are
// limited to 2000 entries. Run with `pnpm build:plugins`; the output is committed.
import { build } from 'esbuild';
import { mkdirSync, readdirSync, readFileSync, writeFileSync, copyFileSync, existsSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const only = process.argv[2];

for (const id of readdirSync(join(root, 'plugins-src'))) {
  if (only && id !== only) continue;
  const src = join(root, 'plugins-src', id);
  const out = join(root, 'catalog', id);
  mkdirSync(out, { recursive: true });

  await build({
    entryPoints: [join(src, 'src', 'index.ts')],
    outfile: join(out, 'index.mjs'),
    bundle: true,
    platform: 'node',
    format: 'esm',
    target: 'node22',
    legalComments: 'none',
    // CommonJS dependencies inside an ES module bundle need require().
    banner: { js: "import { createRequire as __createRequire } from 'node:module'; const require = __createRequire(import.meta.url);" },
    logLevel: 'warning',
  });

  const manifest = JSON.parse(readFileSync(join(src, 'manifest.json'), 'utf8'));
  writeFileSync(join(out, 'package.json'), JSON.stringify({ name: `jwk-plugin-${id}`, main: 'index.mjs', ...manifest }, null, 2) + '\n');
  if (existsSync(join(src, 'icon.svg'))) copyFileSync(join(src, 'icon.svg'), join(out, 'icon.svg'));
  console.log(`built catalog/${id}`);
}
