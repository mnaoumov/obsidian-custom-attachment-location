import { evalInObsidian } from 'obsidian-integration-testing';
import { getTemporaryVault } from 'obsidian-integration-testing/vitest-global-setup-plugin';
import {
  afterAll,
  beforeAll,
  describe,
  expect,
  it
} from 'vitest';

import { installReleasedPlugin } from '../../scripts/helpers/download-released-plugin.ts';
import { findPluginSettingsComponent } from '../../scripts/helpers/plugin-settings-component-finder.ts';

/*
 * `Collect attachments automatically` beside the REAL `Consistent Attachments and Links`, whose own setting of
 * the same name is on too. That plugin takes the attachment folder from this one, and it collects about a second
 * after the note last changed, so this plugin has usually finished by then. Two phases:
 *
 *   - sameFolder -> collected attachments go where new ones go, so the other plugin finds the attachment in
 *     place, and it moves once;
 *   - separateFolder -> `collectedAttachmentFolderPath` names another folder, which the other plugin does not
 *     know about. It takes the attachment out of there, and this plugin puts it back on the next edit. This is
 *     what the overlap warning tells the user about. The other plugin moves one attachment of a note only once
 *     per session, so it ends there.
 *
 * The other plugin is its pinned RELEASE, enabled with `enablePlugin` (never `enablePluginAndSave`, since the
 * vault is shared by every suite) and removed at the end.
 */

const PLUGIN_ID = 'obsidian-custom-attachment-location';
const OTHER_PLUGIN_ID = 'consistent-attachments-and-links';
const OTHER_PLUGIN_REPO = 'dy-sh/obsidian-consistent-attachments-and-links';
const OTHER_PLUGIN_VERSION = '7.5.1';
const WAIT_TIMEOUT_IN_MILLISECONDS = 8000;
// The other plugin collects a second after the last change, and every move is such a change.
const SETTLE_IN_MILLISECONDS = 5000;

type Phase = 'sameFolder' | 'separateFolder';

interface PhaseResult {
  readonly isOtherPluginLoaded: boolean;
  /**
   * Where the attachment was after each move, relative to the phase's own folder.
   */
  readonly moves: readonly string[];
  readonly settingsFound: boolean;
}

async function runPhase(phase: Phase): Promise<PhaseResult> {
  return await evalInObsidian({
    async callback({
      app,
      findPluginSettingsComponent: findSettingsComponent,
      lib: { waitUntil },
      otherPluginId,
      phaseName,
      pluginId,
      settleInMilliseconds,
      waitTimeoutInMilliseconds
    }): Promise<PhaseResult> {
      interface AutoCollectSettings {
        // eslint-disable-next-line typescript-dev-toolkit/readonly-interface-members -- This member is reassigned by settings editors or mutable test fixtures.
        attachmentFolderPath: string;
        // eslint-disable-next-line typescript-dev-toolkit/readonly-interface-members -- This member is reassigned by settings editors or mutable test fixtures.
        collectedAttachmentFolderPath: string;
        // eslint-disable-next-line typescript-dev-toolkit/readonly-interface-members -- This member is reassigned by settings editors or mutable test fixtures.
        shouldCollectAttachmentsAutomatically: boolean;
        // eslint-disable-next-line typescript-dev-toolkit/readonly-interface-members -- This member is reassigned by settings editors or mutable test fixtures.
        shouldRenameCollectedAttachments: boolean;
      }

      function isAutoCollectSettings(value: unknown): value is AutoCollectSettings {
        const record = value as null | Record<string, unknown>;
        return typeof value === 'object' && record !== null
          && typeof record['attachmentFolderPath'] === 'string'
          && typeof record['collectedAttachmentFolderPath'] === 'string'
          && typeof record['shouldCollectAttachmentsAutomatically'] === 'boolean'
          && typeof record['shouldRenameCollectedAttachments'] === 'boolean';
      }

      const isOtherPluginLoaded = Object.hasOwn(app.plugins.plugins, otherPluginId);
      const settingsComponent = findSettingsComponent(app.plugins.getPlugin(pluginId), isAutoCollectSettings);
      if (!settingsComponent) {
        return { isOtherPluginLoaded, moves: [], settingsFound: false };
      }

      const prior = { ...settingsComponent.settings };
      const stamp = `${String(Date.now())}-${String(Math.floor(performance.now()))}`;
      const rootPath = `both-collect-${stamp}`;
      const notePath = `${rootPath}/note.md`;
      const attachmentPath = `${rootPath}/misplaced.png`;
      const moves: string[] = [];

      await app.vault.createFolder(rootPath);
      const attachment = await app.vault.createBinary(attachmentPath, new ArrayBuffer(5));
      const renameRef = app.vault.on('rename', (file) => {
        if (file === attachment) {
          moves.push(file.path.replace(`${rootPath}/`, ''));
        }
      });
      const leaf = app.workspace.getLeaf(true);

      try {
        await settingsComponent.editAndSave((settings) => {
          settings.attachmentFolderPath = `${rootPath}/attachments`;
          settings.collectedAttachmentFolderPath = phaseName === 'separateFolder' ? `${rootPath}/collected` : '';
          settings.shouldCollectAttachmentsAutomatically = true;
          settings.shouldRenameCollectedAttachments = false;
        });
        const note = await app.vault.create(notePath, 'Empty.\n');
        await leaf.openFile(note);
        // The other plugin collects only for a note the user has just typed into.
        document.dispatchEvent(new Event('input', { bubbles: true }));
        await app.vault.modify(note, `![[${attachmentPath}]]\n`);

        await waitUntil({
          message: 'the misplaced attachment was not collected automatically',
          predicate: () => moves.length > 0,
          timeoutInMilliseconds: waitTimeoutInMilliseconds
        });
        await sleep(settleInMilliseconds);

        // A second edit, far from the link.
        document.dispatchEvent(new Event('input', { bubbles: true }));
        await app.vault.append(note, '\nMore text.\n');
        await sleep(settleInMilliseconds);
        return { isOtherPluginLoaded, moves, settingsFound: true };
      } finally {
        app.vault.offref(renameRef);
        leaf.detach();
        await settingsComponent.editAndSave((settings) => {
          settings.attachmentFolderPath = prior.attachmentFolderPath;
          settings.collectedAttachmentFolderPath = prior.collectedAttachmentFolderPath;
          settings.shouldCollectAttachmentsAutomatically = prior.shouldCollectAttachmentsAutomatically;
          settings.shouldRenameCollectedAttachments = prior.shouldRenameCollectedAttachments;
        });
        const folder = app.vault.getFolderByPath(rootPath);
        if (folder) {
          await app.fileManager.trashFile(folder);
        }
      }
    },
    input: {
      findPluginSettingsComponent,
      otherPluginId: OTHER_PLUGIN_ID,
      phaseName: phase,
      pluginId: PLUGIN_ID,
      settleInMilliseconds: SETTLE_IN_MILLISECONDS,
      waitTimeoutInMilliseconds: WAIT_TIMEOUT_IN_MILLISECONDS
    },
    vaultPath: getTemporaryVault().path
  });
}

describe('Collect attachments automatically in two plugins', () => {
  beforeAll(async () => {
    await installReleasedPlugin({
      data: { shouldCollectAttachmentsAutomatically: true, shouldShowBackupWarning: false, wasReturnNoticeShown: true },
      pluginId: OTHER_PLUGIN_ID,
      repo: OTHER_PLUGIN_REPO,
      vaultPath: getTemporaryVault().path,
      version: OTHER_PLUGIN_VERSION
    });
    await evalInObsidian({
      async callback({ app, otherPluginId }) {
        await app.plugins.loadManifests();
        await app.plugins.enablePlugin(otherPluginId);
      },
      input: { otherPluginId: OTHER_PLUGIN_ID },
      vaultPath: getTemporaryVault().path
    });
  }, 60_000);

  afterAll(async () => {
    await evalInObsidian({
      async callback({ app, otherPluginId }) {
        await app.plugins.disablePlugin(otherPluginId);
        await app.vault.adapter.rmdir(`${app.vault.configDir}/plugins/${otherPluginId}`, true);
        await app.plugins.loadManifests();
      },
      input: { otherPluginId: OTHER_PLUGIN_ID },
      vaultPath: getTemporaryVault().path
    });
  }, 60_000);

  it('moves an attachment once when both plugins collect into the same folder', async () => {
    const result = await runPhase('sameFolder');

    expect(result.settingsFound).toBe(true);
    expect(result.isOtherPluginLoaded).toBe(true);
    expect(result.moves).toEqual(['attachments/misplaced.png']);
  }, 60_000);

  it('moves it out and back when this plugin collects into a folder of its own', async () => {
    const result = await runPhase('separateFolder');

    expect(result.settingsFound).toBe(true);
    expect(result.isOtherPluginLoaded).toBe(true);
    expect(result.moves).toEqual(['collected/misplaced.png', 'attachments/misplaced.png', 'collected/misplaced.png']);
  }, 60_000);
});
