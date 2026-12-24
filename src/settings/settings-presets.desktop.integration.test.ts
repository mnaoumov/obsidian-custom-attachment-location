import { evalInObsidian } from 'obsidian-integration-testing';
import {
  describe,
  expect,
  it
} from 'vitest';

/*
 * End-to-end coverage for the presets and the first-run notice (issue #115), on this plugin's real start, its real
 * `data.json` and its real settings tab, with trusted clicks.
 *
 * The defaults follow Obsidian's own attachment location, so a new user is told so once, and one click switches to a
 * folder per note. An existing `data.json` is somebody's settings, so its owner sees no notice.
 *
 * The preset mechanism itself, and the notice after a failed read, are covered by `@mnaoumov/obsidian-lib`.
 */

const PLUGIN_ID = 'obsidian-custom-attachment-location';
// The waits of the closure add up to less than the transport's ~30s cap: two plugin starts and nine short waits.
const START_TIMEOUT_IN_MILLISECONDS = 5000;
const WAIT_TIMEOUT_IN_MILLISECONDS = 2000;

const FOLDER_PER_NOTE = { attachmentFolderPath: './assets/{{noteFileName}}', shouldFollowObsidianAttachmentLocation: false };

interface LocationSettings {
  readonly attachmentFolderPath: string;
  readonly shouldFollowObsidianAttachmentLocation: boolean;
}

type Scenario = 'firstInstall' | 'quickSetup' | 'storedSettings';

interface ScenarioResult {
  readonly appliedPath: string;
  readonly appliedSettings: LocationSettings | null;
  readonly changesText: string;
  readonly firstRunNoticeTexts: readonly string[];
  readonly initialPath: string;
  readonly initialSettings: LocationSettings;
  readonly presetNames: readonly string[];
  readonly undoneSettings: LocationSettings | null;
}

describe('Settings presets', () => {
  it('should tell a new user where attachments go, switch to a folder per note in one click, and undo it', async () => {
    const result = await run('firstInstall');

    expect(result.firstRunNoticeTexts).toHaveLength(1);
    expect(result.firstRunNoticeTexts[0]).toContain('./assets/{{noteFileName}}');
    expect(result.initialSettings).toStrictEqual({ ...FOLDER_PER_NOTE, shouldFollowObsidianAttachmentLocation: true });
    expect(result.initialPath).not.toContain('assets/preset-note/');
    expect(result.changesText).toContain('Follow Obsidian attachment location: on → off');
    expect(result.appliedSettings).toStrictEqual(FOLDER_PER_NOTE);
    expect(result.appliedPath).toBe('assets/preset-note/image.png');
    expect(result.undoneSettings).toStrictEqual(result.initialSettings);
  });

  it('should say nothing to a user who already has settings', async () => {
    const result = await run('storedSettings');

    expect(result.initialSettings.attachmentFolderPath).toBe('mine');
    expect(result.firstRunNoticeTexts).toEqual([]);
  });

  it('should show what a preset in the settings tab changes before applying it, and undo it', async () => {
    const result = await run('quickSetup');

    expect(result.presetNames).toEqual(['A folder per note', 'Same place as Obsidian']);
    expect(result.changesText).toContain('Location for new attachments: mine → ./assets/{{noteFileName}}');
    expect(result.changesText).toContain('Follow Obsidian attachment location: on → off');
    expect(result.appliedSettings).toStrictEqual(FOLDER_PER_NOTE);
    expect(result.undoneSettings).toStrictEqual({ attachmentFolderPath: 'mine', shouldFollowObsidianAttachmentLocation: true });
  });
});

/**
 * Restarts the plugin with no `data.json`, or with stored settings, applies the recommended preset and undoes it, and
 * puts the vault back.
 *
 * @param scenario - Where the preset is applied: from the first-run notice, from the settings tab, or not at all.
 * @returns What was shown and stored at each step.
 */
async function run(scenario: Scenario): Promise<ScenarioResult> {
  return await evalInObsidian({
    async callback({ app, lib: { clickElement, pressKey, waitUntil }, pluginId, scenario: currentScenario, startTimeoutInMilliseconds, waitTimeoutInMilliseconds }): Promise<ScenarioResult> {
      const APPLIED_TEXT = 'These settings were changed';
      const FIRST_RUN_TEXT = 'New attachments still go where Obsidian puts them';
      const NOTE_PATH = 'preset-note.md';
      const SETTLE_DELAY_IN_MILLISECONDS = 500;

      const adapter = app.vault.adapter;
      const dataPath = `${app.vault.configDir}/plugins/${pluginId}/data.json`;
      const originalData = await adapter.read(dataPath);
      const note = await app.vault.create(NOTE_PATH, '');

      async function restartPlugin(data: null | string): Promise<void> {
        await app.plugins.disablePlugin(pluginId);
        await (data === null ? adapter.remove(dataPath) : adapter.write(dataPath, data));
        await app.plugins.enablePlugin(pluginId);
        await waitUntil({
          message: 'the plugin records its version, which it does on every start',
          predicate: async () => {
            if (!await adapter.exists(dataPath)) {
              return false;
            }
            const { version } = JSON.parse(await adapter.read(dataPath)) as Record<string, unknown>;
            return version === app.plugins.manifests[pluginId]?.version;
          },
          timeoutInMilliseconds: startTimeoutInMilliseconds
        });
      }

      async function readSettings(): Promise<LocationSettings> {
        const { attachmentFolderPath, shouldFollowObsidianAttachmentLocation } = JSON.parse(await adapter.read(dataPath)) as LocationSettings;
        return { attachmentFolderPath, shouldFollowObsidianAttachmentLocation };
      }

      function findNotices(text: string): HTMLElement[] {
        return [...activeDocument.querySelectorAll<HTMLElement>('.notice')].filter((noticeEl) => noticeEl.textContent.includes(text));
      }

      function removeNotices(): void {
        for (const noticeEl of activeDocument.querySelectorAll('.notice')) {
          noticeEl.remove();
        }
      }

      async function click(findElement: () => HTMLElement | null, name: string): Promise<void> {
        await waitUntil({
          message: `${name} is on top`,
          predicate: () => {
            const element = findElement();
            if (!element) {
              return false;
            }
            const rect = element.getBoundingClientRect();
            const hitEl = element.doc.elementFromPoint(rect.left + rect.width / 2, rect.top + rect.height / 2);
            return hitEl !== null && element.contains(hitEl);
          },
          timeoutInMilliseconds: waitTimeoutInMilliseconds
        });
        const element = findElement();
        if (element) {
          await clickElement({ element });
        }
      }

      function findButton(parentEl: HTMLElement | null, text: string): HTMLElement | null {
        return parentEl?.findAll('button').find((el) => el.textContent === text) ?? null;
      }

      function findQuickSetupRow(): HTMLElement | null {
        return app.setting.modalEl.findAll('.vertical-tab-content .setting-item')
          .find((el) => el.querySelector('.setting-item-name')?.textContent === 'Quick setup') ?? null;
      }

      async function waitForFollowMode(isFollowing: boolean): Promise<void> {
        await waitUntil({
          message: `following Obsidian is saved as ${String(isFollowing)}`,
          predicate: async () => {
            const { shouldFollowObsidianAttachmentLocation } = await readSettings();
            return shouldFollowObsidianAttachmentLocation === isFollowing;
          },
          timeoutInMilliseconds: waitTimeoutInMilliseconds
        });
      }

      removeNotices();
      try {
        await restartPlugin(currentScenario === 'firstInstall' ? null : JSON.stringify({ attachmentFolderPath: 'mine' }));
        await sleep(SETTLE_DELAY_IN_MILLISECONDS);

        const firstRunNoticeTexts = findNotices(FIRST_RUN_TEXT).map((noticeEl) => noticeEl.textContent);
        const initialSettings = await readSettings();
        const initialPath = await app.vault.getAvailablePathForAttachments('image', 'png', note);
        let presetNames: string[] = [];
        let changesText: string;

        if (currentScenario === 'storedSettings') {
          return { appliedPath: '', appliedSettings: null, changesText: '', firstRunNoticeTexts, initialPath, initialSettings, presetNames, undoneSettings: null };
        }

        if (currentScenario === 'firstInstall') {
          await click(() => findButton(findNotices(FIRST_RUN_TEXT)[0] ?? null, 'Use recommended settings'), 'the notice button');
          await waitForFollowMode(false);
          await waitUntil({
            // The old notice moves the new one while it slides away, and a click aimed before that misses.
            message: 'the changes are listed and the first-run notice is gone',
            predicate: () => findNotices(APPLIED_TEXT).length === 1 && findNotices(FIRST_RUN_TEXT).length === 0,
            timeoutInMilliseconds: waitTimeoutInMilliseconds
          });
          changesText = findNotices(APPLIED_TEXT)[0]?.textContent ?? '';
        } else {
          removeNotices();
          app.setting.open();
          app.setting.openTabById(pluginId);
          await click(() => findButton(findQuickSetupRow(), 'Apply'), 'the Apply button');
          presetNames = findQuickSetupRow()?.find('select').findAll('option').map((el) => el.textContent) ?? [];
          await waitUntil({
            message: 'the changes are shown',
            predicate: () => activeDocument.querySelector(':scope .confirm-modal .ok-button') !== null,
            timeoutInMilliseconds: waitTimeoutInMilliseconds
          });
          changesText = activeDocument.querySelector('.confirm-modal')?.textContent ?? '';
          await click(() => activeDocument.querySelector<HTMLElement>(':scope .confirm-modal .ok-button'), 'the OK button');
          await waitForFollowMode(false);
          removeNotices();
        }

        const appliedSettings = await readSettings();
        const appliedPath = await app.vault.getAvailablePathForAttachments('image', 'png', note);
        await click(() => findButton(currentScenario === 'firstInstall' ? findNotices(APPLIED_TEXT)[0] ?? null : findQuickSetupRow(), 'Undo'), 'the Undo button');
        await waitForFollowMode(true);
        return { appliedPath, appliedSettings, changesText, firstRunNoticeTexts, initialPath, initialSettings, presetNames, undoneSettings: await readSettings() };
      } finally {
        if (activeDocument.querySelector('.confirm-modal')) {
          await pressKey({ key: 'Escape' });
        }
        app.setting.close();
        // Every later suite shares this instance, so its settings and a live plugin are restored.
        await restartPlugin(originalData);
        removeNotices();
        await app.fileManager.trashFile(note);
        if (await adapter.exists('assets/preset-note')) {
          await adapter.rmdir('assets/preset-note', true);
        }
      }
    },
    input: { pluginId: PLUGIN_ID, scenario, startTimeoutInMilliseconds: START_TIMEOUT_IN_MILLISECONDS, waitTimeoutInMilliseconds: WAIT_TIMEOUT_IN_MILLISECONDS }
  });
}
