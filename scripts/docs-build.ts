import { buildPluginDocsSite } from '@mnaoumov/obsidian-dev-toolkit/docs-site/plugin-docs-site';
import { wrapCliTask } from '@mnaoumov/typescript-dev-toolkit/cli-utils';

import { DOCS_SITE_CONFIG } from './docs-site-config.ts';

await wrapCliTask(async () => {
  await buildPluginDocsSite(DOCS_SITE_CONFIG);
});
