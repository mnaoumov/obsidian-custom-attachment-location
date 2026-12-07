import { wrapCliTask } from '@mnaoumov/typescript-dev-toolkit/cli-utils';
import { execFromRoot } from '@mnaoumov/typescript-dev-toolkit/root';
import { test } from '@mnaoumov/typescript-dev-toolkit/test-runners/vitest';

// Record first, then encode: the suite writes PNG frames into `demo-films/`, and the encoder turns each
// complete film into the GIF, MP4 and poster under `images/films/`. A film whose suite failed half way
// is still marked incomplete, so the encoder skips it and the committed files stay as they were.
await wrapCliTask(async () => {
  await test({
    projects: ['capture-films:desktop']
  });
  await execFromRoot([
    'npx',
    'encode-demo-films',
    '--films=demo-films',
    '--out=images/films',
    '--gif-width=1000',
    '--warn-kb=2048',
    '--fail-kb=2048',
    '--loop=fail'
  ]);
});
