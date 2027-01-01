import { evalInObsidian } from 'obsidian-integration-testing';
import {
  describe,
  expect,
  it
} from 'vitest';

import { findPluginSettingsComponent } from '../../scripts/helpers/plugin-settings-component-finder.ts';

/*
 * End-to-end coverage for issue #68: the settings tab used to be one long scroll of nine groups.
 * `Core` now stays inline on the parent tab and the other eight groups are `SettingDefinitionPage`
 * sub-pages, so a section is reached by clicking its entry instead of scrolling to it.
 *
 * Only a real Obsidian can prove the three things that matter here, because all of them live in
 * Obsidian's own rendering of the definitions rather than in the definitions the plugin returns:
 *   - the parent tab renders the eight entries as navigable rows, not as ordinary settings;
 *   - clicking one pushes a titled sub-page holding exactly that section's rows, and the back
 *     button pops it again;
 *   - Obsidian's settings search still finds a row that now lives INSIDE a sub-page. That last one
 *     is the regression that would quietly make the split a downgrade: the rows would still be
 *     there, just unreachable for anyone who searches instead of navigating.
 */

const PLUGIN_ID = 'obsidian-custom-attachment-location';
const SETTLE_TIMEOUT_IN_MILLISECONDS = 600;
const SEARCH_SETTLE_TIMEOUT_IN_MILLISECONDS = 1200;

// No `Deletion` page since 12.0.0: every row it held belonged to the rename/delete handler this plugin
// stopped registering, so the page emptied and was dropped rather than left as a bare label.
const EXPECTED_PAGE_NAMES = [
  'Original name storage',
  'Move/renames',
  'Templates by operation',
  'Special characters',
  'Collected attachments',
  'Images',
  'Path',
  'Custom tokens',
  'Advanced'
];

// The `Commands and menus` group `obsidian-lib` appends after the sub-page entries: its heading, the submenu toggle,
// the `All commands` buttons, and one show-or-hide switch per context-menu command, in registration order.
const EXPECTED_COMMAND_SWITCH_ROW_NAMES = [
  'Commands and menus',
  'Group commands into a submenu',
  'All commands',
  'Collect attachments in current note',
  'Delete unused attachments in current note',
  'Move attachment to proper folder',
  'Download network images in current note',
  'Rename attachments in current note',
  'Go to attachment folder',
  'Go to owning note',
  'Remember current name as original'
];

// The `Commands in the command palette` group `obsidian-lib` appends next: its heading, one switch per command of this
// plugin, then a second heading with the commands every plugin built on the library shares.
const EXPECTED_PALETTE_SWITCH_ROW_NAMES = [
  'Commands in the command palette',
  'Unlock active note',
  'Collect attachments in current note',
  'Delete unused attachments in current note',
  'Collect attachments in current folder',
  'Collect attachments in entire vault',
  'Delete unused attachments in entire vault',
  'Move attachment to proper folder',
  'Download network images in current note',
  'Rename attachments in current note',
  'Go to attachment folder',
  'Go to owning note',
  'Show original attachment names',
  'Prune original attachment names',
  'Copy original file name',
  'Remember current name as original',
  'Undo a bulk operation...',
  'Open demo vault',
  'Community commands in the command palette',
  'Report a bug',
  'Request a feature',
  'Start a discussion'
];

// The `Updates` group `obsidian-lib` appends last, for its changelog notice.
const EXPECTED_UPDATES_ROW_NAMES = [
  'Updates',
  'Show changelog on',
  'Changelog'
];

const EXPECTED_IMAGES_PAGE_ROW_NAMES = [
  'Default image size',
  'Convert images to JPEG mode',
  'JPEG Quality',
  'Should preserve image metadata'
];

const EXPECTED_OPERATION_PAGE_NAMES = [
  'Pasted screenshot',
  'Pasted file',
  'Dropped file',
  'Other new attachment',
  'Downloaded network image',
  'Collect attachments',
  'Note renamed or moved',
  'Rename attachments command'
];

const EXPECTED_COLLECT_PAGE_ROW_NAMES = [
  'Should rename collected attachments',
  'Collected attachment file name',
  'Collected attachment folder path'
];

interface NavigableEntry {
  readonly description: string;
  readonly name: string;
}

interface ProbeResult {
  readonly collectPageNames: readonly string[];
  readonly collectPageStackDepth: number;
  readonly navigableEntries: readonly NavigableEntry[];
  readonly operationEntryTexts: readonly string[];
  readonly operationEntryTextsAfterEdit: readonly string[];
  readonly pageStackDepthAfterBack: number;
  readonly pageStackDepthOnSubPage: number;
  readonly parentTabNames: readonly string[];
  readonly parentTabNamesAfterBack: readonly string[];
  readonly searchResultText: string;
  readonly subPageNames: readonly string[];
  readonly subPageTitle: string;
}

describe('Settings sub-pages (issue #68)', () => {
  it('navigates into a sub-page, back out again, and keeps sub-page rows searchable', async () => {
    const result = await evalInObsidian({
      async callback({ app, findSettingsComponent, pluginId, searchSettleTimeoutInMilliseconds, settleTimeoutInMilliseconds }): Promise<ProbeResult> {
        const setting = app.setting;

        function text(el: Element | null): string {
          return (el?.textContent ?? '').trim();
        }

        function navigableEntryEls(): HTMLElement[] {
          return [...setting.modalEl.querySelectorAll<HTMLElement>(':scope .vertical-tab-content .setting-item.mod-navigable')];
        }

        function rowName(el: Element): string {
          return text(el.querySelector(':scope .setting-item-name'));
        }

        // Obsidian 1.16 gives each sub-page a title bar with a back button of its own, and no longer has `backButtonEl`.
        function goBack(): void {
          const backButtonEl = setting.modalEl.findAll('.setting-page-back-button').find((el) => el.isShown());
          if (!backButtonEl) {
            throw new Error('The open sub-page has no back button.');
          }
          backButtonEl.click();
        }

        function tabRowNames(): string[] {
          return [...setting.modalEl.querySelectorAll(':scope .vertical-tab-content .setting-item-name')]
            .map((el) => text(el))
            .filter(Boolean);
        }

        setting.open();
        setting.openTabById(pluginId);
        await sleep(settleTimeoutInMilliseconds);

        const parentTabNames = tabRowNames();
        const navigableEntries = navigableEntryEls().map((entry) => ({
          description: text(entry.querySelector(':scope .setting-item-description')),
          name: rowName(entry)
        }));

        navigableEntryEls().find((entry) => rowName(entry) === 'Images')?.click();
        await sleep(settleTimeoutInMilliseconds);

        const subPageNames = tabRowNames();
        const subPageTitle = text(setting.titleTextEl);
        const pageStackDepthOnSubPage = setting.pageStack.length;

        goBack();
        await sleep(settleTimeoutInMilliseconds);

        const parentTabNamesAfterBack = tabRowNames();
        const pageStackDepthAfterBack = setting.pageStack.length;

        // One level further down: each operation is a page nested in `Templates by operation`, whose entry shows
        // whether the operation departs from the default.
        navigableEntryEls().find((entry) => rowName(entry) === 'Templates by operation')?.click();
        await sleep(settleTimeoutInMilliseconds);
        const operationEntryTexts = navigableEntryEls().map((entry) => text(entry));

        navigableEntryEls().find((entry) => rowName(entry) === 'Collect attachments')?.click();
        await sleep(settleTimeoutInMilliseconds);
        const collectPageNames = tabRowNames();
        const collectPageStackDepth = setting.pageStack.length;

        // An edit made on the operation's page shows on its entry once the user goes back.
        interface CollectTemplateSettings {
          // eslint-disable-next-line typescript-dev-toolkit/readonly-interface-members -- This member is reassigned by settings editors.
          collectedAttachmentFileName: string;
        }

        function isCollectTemplateSettings(value: unknown): value is CollectTemplateSettings {
          const record = value as null | Record<string, unknown>;
          return typeof value === 'object' && record !== null && typeof record['collectedAttachmentFileName'] === 'string';
        }

        const settingsComponent = findSettingsComponent(app.plugins.getPlugin(pluginId), isCollectTemplateSettings);
        if (!settingsComponent) {
          throw new Error('The plugin settings component was not found.');
        }

        const previousFileName = settingsComponent.settings.collectedAttachmentFileName;
        await settingsComponent.editAndSave((settings) => {
          settings.collectedAttachmentFileName = '{{noteFileName}}';
        });
        goBack();
        await sleep(settleTimeoutInMilliseconds);
        const operationEntryTextsAfterEdit = navigableEntryEls().map((entry) => text(entry));
        await settingsComponent.editAndSave((settings) => {
          settings.collectedAttachmentFileName = previousFileName;
        });

        goBack();
        await sleep(settleTimeoutInMilliseconds);

        // `JPEG Quality` lives on the `Images` sub-page, so a search that finds it proves Obsidian
        // indexes nested definitions rather than only the parent tab's own rows.
        setting.searchComponent.setValue('JPEG Quality');
        setting.searchComponent.onChanged();
        await sleep(searchSettleTimeoutInMilliseconds);

        const searchResultText = text(setting.searchResultsEl);

        /*
         * Close what this opened. Everything above is read off a LIVE settings dialog, and this suite
         * shares one Obsidian instance with every other one — leaving the dialog up leaks it for the
         * rest of the run. Measured: with this suite running immediately before
         * `link-update-progress`, that suite failed 3/3 (its rename produced no progress notice at
         * all), against 0/3 when run on its own. Closing here is what makes the two independent.
         */
        setting.close();
        await sleep(settleTimeoutInMilliseconds);

        return {
          collectPageNames,
          collectPageStackDepth,
          navigableEntries,
          operationEntryTexts,
          operationEntryTextsAfterEdit,
          pageStackDepthAfterBack,
          pageStackDepthOnSubPage,
          parentTabNames,
          parentTabNamesAfterBack,
          searchResultText,
          subPageNames,
          subPageTitle
        };
      },
      input: {
        findSettingsComponent: findPluginSettingsComponent,
        pluginId: PLUGIN_ID,
        searchSettleTimeoutInMilliseconds: SEARCH_SETTLE_TIMEOUT_IN_MILLISECONDS,
        settleTimeoutInMilliseconds: SETTLE_TIMEOUT_IN_MILLISECONDS
      }
    });

    expect(result.parentTabNames).toEqual([
      'Quick setup',
      'Core',
      'Follow Obsidian attachment location',
      'Location for new attachments',
      'Generated attachment file name',
      'Preview',
      'Sidecar extensions',
      'Warn when an original attachment name is unknown',
      ...EXPECTED_PAGE_NAMES,
      ...EXPECTED_COMMAND_SWITCH_ROW_NAMES,
      ...EXPECTED_PALETTE_SWITCH_ROW_NAMES,
      ...EXPECTED_UPDATES_ROW_NAMES
    ]);
    expect(result.navigableEntries.map((entry) => entry.name)).toEqual(EXPECTED_PAGE_NAMES);
    for (const entry of result.navigableEntries) {
      expect(entry.description, `Sub-page entry '${entry.name}' should carry a description`).not.toBe('');
    }

    expect(result.subPageTitle).toBe('Images');
    expect(result.pageStackDepthOnSubPage).toBe(1);
    expect(result.subPageNames).toEqual(EXPECTED_IMAGES_PAGE_ROW_NAMES);

    expect(result.pageStackDepthAfterBack).toBe(0);
    expect(result.parentTabNamesAfterBack).toEqual(result.parentTabNames);

    expect(result.operationEntryTexts.map((entryText) => EXPECTED_OPERATION_PAGE_NAMES.find((name) => entryText.startsWith(name)))).toEqual(EXPECTED_OPERATION_PAGE_NAMES);
    for (const entryText of result.operationEntryTexts) {
      expect(entryText).toContain('Default');
    }
    expect(result.collectPageStackDepth).toBe(2);
    expect(result.collectPageNames).toEqual(EXPECTED_COLLECT_PAGE_ROW_NAMES);
    const collectEntryAfterEdit = result.operationEntryTextsAfterEdit.find((entryText) => entryText.startsWith('Collect attachments'));
    expect(collectEntryAfterEdit).toContain('Custom');

    expect(result.searchResultText).toContain('JPEG Quality');
    expect(result.searchResultText).toContain('Images');
  });
});
