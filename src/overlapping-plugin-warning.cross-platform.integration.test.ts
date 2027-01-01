import { evalInObsidian } from 'obsidian-integration-testing';
import {
  describe,
  expect,
  it
} from 'vitest';

/*
 * The overlap guard driven end to end: with a plugin installed that has the same attachment collecting
 * commands as this one, this one says so and BOTH keep running.
 *
 * That is the whole distinction being tested. A rename/delete overlap corrupts a vault and is answered by
 * refusing to load; a duplicated command merely doubles a palette entry, so refusing would cost the user
 * more than the overlap does. The observable difference is that this plugin is still loaded afterwards.
 *
 * A stub is installed under the overlapping plugin's id at a version that collects, and this plugin
 * is then reloaded so its load-time read of the manifests runs with the stub present. The intermediate
 * state is reported rather than awaited, so a setup that did not take (the stub never registering, say)
 * fails as a readable expectation instead of an opaque timeout.
 *
 * Cross-platform: an overlapping plugin is just as installable on a phone, and the manifest declares
 * `isDesktopOnly: false`.
 */

const PLUGIN_ID = 'obsidian-custom-attachment-location';
const OVERLAPPING_PLUGIN_ID = 'consistent-attachments-and-links';
const OVERLAPPING_PLUGIN_NAME = 'Consistent Attachments and Links';
const OVERLAPPING_PLUGIN_VERSION = '7.5.1';

interface OverlapWarningResult {
  readonly enableError: null | string;
  readonly isLoadedAfter: boolean;
  readonly isLoadedBefore: boolean;
  readonly isOverlapEnabled: boolean;
  readonly isOverlapRegistered: boolean;
  readonly isWarningNoticeShown: boolean;
}

describe('A plugin that has the same attachment collecting commands', () => {
  it('is announced as an overlap, with both plugins left running', async () => {
    const result = await evalInObsidian({
      async callback({
        app,
        overlappingPluginId,
        overlappingPluginName,
        overlappingPluginVersion,
        pluginId
      }): Promise<OverlapWarningResult> {
        const pluginFolder = `${app.vault.configDir}/plugins/${overlappingPluginId}`;
        const adapter = app.vault.adapter;

        const isLoadedBefore = Object.hasOwn(app.plugins.plugins, pluginId);
        let enableError: null | string = null;

        /*
         * On Android an awaited `adapter.write` now and then leaves a 0-byte file that stays empty: measured at about
         * 1 write in 100 on the emulator, while the file written straight after it came through whole. A lost
         * manifest is skipped by `loadManifests`, which logs the JSON parse error and moves on, so the stub silently
         * never registers. Reading each write back and rewriting it on a mismatch recovered every loss measured.
         */
        async function writeVerified(path: string, content: string): Promise<void> {
          const MAX_ATTEMPTS = 5;
          for (let attempt = 1; attempt <= MAX_ATTEMPTS; attempt++) {
            await adapter.write(path, content);
            if (await adapter.read(path) === content) {
              return;
            }
          }
          throw new Error(`${path} did not read back as written after ${String(MAX_ATTEMPTS)} attempts.`);
        }

        try {
          await adapter.mkdir(pluginFolder);
          await writeVerified(
            `${pluginFolder}/manifest.json`,
            JSON.stringify({
              author: 'test',
              description: 'A stub standing in for a version that collects attachments.',
              id: overlappingPluginId,
              minAppVersion: '0.0.1',
              name: overlappingPluginName,
              version: overlappingPluginVersion
            })
          );
          // A plugin Obsidian can actually load, which does nothing.
          await writeVerified(
            `${pluginFolder}/main.js`,
            'module.exports = class extends require("obsidian").Plugin {};'
          );

          await app.plugins.loadManifests();
          const isOverlapRegistered = Object.hasOwn(app.plugins.manifests, overlappingPluginId);

          try {
            await app.plugins.enablePluginAndSave(overlappingPluginId);
          } catch (error) {
            enableError = error instanceof Error ? error.message : String(error);
          }

          // Reload this plugin so its load-time overlap check runs with the stub present.
          await app.plugins.disablePlugin(pluginId);
          await app.plugins.enablePlugin(pluginId);

          let isWarningNoticeShown = false;
          const noticeDeadline = Date.now() + 5000;
          while (Date.now() < noticeDeadline && !isWarningNoticeShown) {
            isWarningNoticeShown = document.body.textContent.includes('overlap, and both are running');
            if (!isWarningNoticeShown) {
              await sleep(200);
            }
          }

          return {
            enableError,
            // The point of the whole test: a warning leaves the plugin running, where a refusal would not.
            isLoadedAfter: Object.hasOwn(app.plugins.plugins, pluginId),
            isLoadedBefore,
            isOverlapEnabled: app.plugins.enabledPlugins.has(overlappingPluginId),
            isOverlapRegistered,
            isWarningNoticeShown
          };
        } finally {
          try {
            await app.plugins.disablePluginAndSave(overlappingPluginId);
          } catch {
            // Already off, or never on.
          }
          await adapter.rmdir(pluginFolder, true);
          await app.plugins.loadManifests();
          await app.plugins.enablePlugin(pluginId);
        }
      },
      input: {
        overlappingPluginId: OVERLAPPING_PLUGIN_ID,
        overlappingPluginName: OVERLAPPING_PLUGIN_NAME,
        overlappingPluginVersion: OVERLAPPING_PLUGIN_VERSION,
        pluginId: PLUGIN_ID
      }
    });

    expect(result.enableError).toBeNull();
    expect(result.isOverlapRegistered).toBe(true);
    expect(result.isOverlapEnabled).toBe(true);
    expect(result.isLoadedBefore).toBe(true);
    expect(result.isWarningNoticeShown).toBe(true);
    expect(result.isLoadedAfter).toBe(true);
  });
});
