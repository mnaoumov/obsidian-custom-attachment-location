import { castTo } from '@mnaoumov/typescript-lib/object-utils';
import { evalInObsidian } from 'obsidian-integration-testing';
import {
  describe,
  expect,
  it
} from 'vitest';

import { findPluginSettingsComponent } from '../../scripts/helpers/plugin-settings-component-finder.ts';

/*
 * End-to-end coverage for issue #115: a `data.json` that exists but cannot be read was taken for a missing one, and
 * the defaults were saved over the user's settings.
 *
 * Every read of the file fails inside the real adapter, once with the timeout a busy vault answers and once with the
 * error a locked file gives, for a plugin start and for a reload followed by a save. No stored value may change. The
 * release runs this suite, so a build that loses settings again is not released.
 *
 * Desktop-only: the failures are injected into the desktop adapter's `fsPromises`.
 */

const PLUGIN_ID = 'obsidian-custom-attachment-location';
// Under the transport's ~30s per-closure cap. A start on a busy vault retries the read for about 8 seconds first.
const WAIT_TIMEOUT_IN_MILLISECONDS = 8000;

const FAILURES = [
  { errorMessage: 'File system operation timed out.', isTimeout: true },
  { errorMessage: 'EPERM: operation not permitted', isTimeout: false }
];

// What the reporter had saved. Every value differs from its default.
const CUSTOMIZED_SETTINGS = {
  collectAttachmentUsedByMultipleNotesMode: 'Prompt',
  shouldFollowObsidianAttachmentLocation: false,
  shouldSkipCollectingAttachmentsReferencedByRawPath: true
};

interface RunParams {
  readonly errorMessage: string;
  readonly isReload: boolean;
  readonly isTimeout: boolean;
}

interface UnreadableDataJsonResult {
  readonly contentAfterFailure: string;
  readonly contentAfterSave: string;
  readonly contentBeforeFailure: string;
  readonly failedReadCount: number;
  readonly isPluginRestored: boolean;
  readonly noticeTexts: string[];
}

interface UnreadableSettings {
  // eslint-disable-next-line typescript-dev-toolkit/readonly-interface-members -- This member is reassigned by settings editors or mutable test fixtures.
  attachmentFolderPath: string;
  readonly shouldFollowObsidianAttachmentLocation: boolean;
}

describe('A data.json that cannot be read', () => {
  it.each(FAILURES)('is left byte-identical by a plugin start, which says so: $errorMessage', async ({ errorMessage, isTimeout }) => {
    const result = await run({ errorMessage, isReload: false, isTimeout });

    expect(result.failedReadCount).toBeGreaterThan(0);
    expect(result.contentAfterFailure).toBe(result.contentBeforeFailure);
    expect(result.noticeTexts.some((text) => text.includes(`${PLUGIN_ID}/data.json`))).toBe(true);
    expect(result.isPluginRestored).toBe(true);
  });

  it.each(FAILURES)('does not reach a save after a reload, which changes the edited setting alone: $errorMessage', async ({ errorMessage, isTimeout }) => {
    const result = await run({ errorMessage, isReload: true, isTimeout });

    expect(result.failedReadCount).toBeGreaterThan(0);
    expect(result.contentAfterFailure).toBe(result.contentBeforeFailure);
    expect(JSON.parse(result.contentBeforeFailure)).toMatchObject(CUSTOMIZED_SETTINGS);
    expect(JSON.parse(result.contentAfterSave)).toStrictEqual({
      ...(JSON.parse(result.contentBeforeFailure) as Record<string, unknown>),
      attachmentFolderPath: './edited'
    });
    expect(result.isPluginRestored).toBe(true);
  });
});

/**
 * Makes every read of this plugin's `data.json` fail while the plugin starts, or while it reloads its settings and
 * then saves an edit, and puts the vault back.
 *
 * @param params - The parameters.
 * @returns What was on disk at each step, and the notices shown.
 */
async function run(params: RunParams): Promise<UnreadableDataJsonResult> {
  return await evalInObsidian({
    async callback(
      { app, castToType, customizedSettings, errorMessage, findSettingsComponent, isReload, isTimeout, lib: { waitUntil }, pluginId, waitTimeoutInMilliseconds }
    ): Promise<UnreadableDataJsonResult> {
      type FileCall = (...$arguments: unknown[]) => Promise<unknown>;
      type FileCalls = Record<string, FileCall>;

      const adapter = app.vault.adapter;
      const dataPath = `${app.vault.configDir}/plugins/${pluginId}/data.json`;
      const originalData = await adapter.read(dataPath);

      // Obsidian rejects a timed-out call as a whole, from its queue. Any other failure comes from the file system
      // underneath, where the adapter's own `exists` and `readJson` swallow it.
      const holder = castToType<Record<'fsPromises', FileCalls>>(adapter);
      const originalFsPromises = holder.fsPromises;
      const target = isTimeout ? castToType<FileCalls>(adapter) : originalFsPromises;
      const methodNames = isTimeout ? ['exists', 'read', 'stat'] : ['access', 'readFile', 'stat'];
      const failedReadPaths: string[] = [];

      function breakReads(): void {
        const overrides: FileCalls = {};
        for (const name of methodNames) {
          const originalCall = target[name];
          overrides[name] = async (...$arguments): Promise<unknown> => {
            if (String($arguments[0]).replaceAll('\\', '/').endsWith(dataPath)) {
              failedReadPaths.push(dataPath);
              throw Object.assign(new Error(errorMessage), isTimeout ? {} : { code: 'EPERM' });
            }
            return await originalCall?.apply(target, $arguments);
          };
        }
        if (isTimeout) {
          Object.assign(adapter, overrides);
        } else {
          holder.fsPromises = Object.assign(castToType<FileCalls>(Object.create(originalFsPromises)), overrides);
        }
      }

      function restoreReads(): void {
        if (isTimeout) {
          for (const name of methodNames) {
            Reflect.deleteProperty(adapter, name);
          }
        } else {
          holder.fsPromises = originalFsPromises;
        }
      }

      function isUnreadableSettings(value: unknown): value is UnreadableSettings {
        return typeof value === 'object' && value !== null
          && typeof (value as Record<string, unknown>)['attachmentFolderPath'] === 'string'
          && typeof (value as Record<string, unknown>)['shouldFollowObsidianAttachmentLocation'] === 'boolean';
      }

      async function checkPluginStarts(): Promise<boolean> {
        await app.plugins.enablePlugin(pluginId);
        try {
          await waitUntil({
            message: 'the plugin did not record its version, which it does on every start',
            predicate: async () => {
              const { version } = JSON.parse(await adapter.read(dataPath)) as Record<string, unknown>;
              return version === app.plugins.manifests[pluginId]?.version;
            },
            timeoutInMilliseconds: waitTimeoutInMilliseconds
          });
          return true;
        } catch {
          return false;
        }
      }

      function getNoticeEls(): HTMLElement[] {
        return [...activeDocument.querySelectorAll<HTMLElement>('.notice')];
      }

      const noticesBefore = new Set(getNoticeEls());
      let contentAfterFailure: string;
      let contentAfterSave = '';
      let contentBeforeFailure: string;
      let noticeTexts: string[];
      let isPluginRestored: boolean;

      try {
        await app.plugins.disablePlugin(pluginId);
        await adapter.write(dataPath, JSON.stringify(customizedSettings));

        if (isReload) {
          await checkPluginStarts();
        }
        contentBeforeFailure = await adapter.read(dataPath);

        breakReads();
        try {
          await (isReload ? app.plugins.getPlugin(pluginId)?.onExternalSettingsChange?.() : app.plugins.enablePlugin(pluginId));
        } catch {
          // Refusing to load is a legitimate answer; what is on disk afterwards is what the test is about.
        } finally {
          restoreReads();
        }
        contentAfterFailure = await adapter.read(dataPath);
        noticeTexts = getNoticeEls().filter((noticeEl) => !noticesBefore.has(noticeEl)).map((noticeEl) => noticeEl.textContent);

        if (isReload) {
          const settingsComponent = findSettingsComponent(app.plugins.getPlugin(pluginId), isUnreadableSettings);
          await settingsComponent?.editAndSave((settings) => {
            settings.attachmentFolderPath = './edited';
          });
          contentAfterSave = await adapter.read(dataPath);
        }
      } finally {
        // Every later suite shares this instance, so its settings and a live plugin are restored.
        await app.plugins.disablePlugin(pluginId);
        await adapter.write(dataPath, originalData);
        isPluginRestored = await checkPluginStarts();
        for (const noticeEl of getNoticeEls()) {
          if (!noticesBefore.has(noticeEl)) {
            noticeEl.click();
          }
        }
      }

      return { contentAfterFailure, contentAfterSave, contentBeforeFailure, failedReadCount: failedReadPaths.length, isPluginRestored, noticeTexts };
    },
    input: {
      castToType: castTo,
      customizedSettings: CUSTOMIZED_SETTINGS,
      errorMessage: params.errorMessage,
      findSettingsComponent: findPluginSettingsComponent,
      isReload: params.isReload,
      isTimeout: params.isTimeout,
      pluginId: PLUGIN_ID,
      waitTimeoutInMilliseconds: WAIT_TIMEOUT_IN_MILLISECONDS
    }
  });
}
