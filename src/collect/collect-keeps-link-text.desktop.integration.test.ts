import { evalInObsidian } from 'obsidian-integration-testing';
import { getTemporaryVault } from 'obsidian-integration-testing/vitest-global-setup-plugin';
import {
  describe,
  expect,
  it
} from 'vitest';

import { ADVANCED_RENAME_AND_DELETE_HANDLER_PLUGIN_ID } from '../../scripts/helpers/advanced-rename-and-delete-handler-seed.ts';
import { findPluginSettingsComponent } from '../../scripts/helpers/plugin-settings-component-finder.ts';

/*
 * A file name template that generates a name must not take the old one out of the links.
 *
 * Whoever updates the links after a rename takes a link text equal to the old file name for a copy of that name and
 * writes the new name instead. Obsidian does it for a text with the extension, and `Advanced Rename and Delete Handler`
 * for both spellings. So a collect with a `{{random}}` template turned `[Statement A](<Statement A.pdf>)` into
 * `[x7k2m9q4t1w8](<x7k2m9q4t1w8.pdf>)`, and nothing said any more what the file was. Each scenario therefore runs with
 * the handler's link updates off and on.
 */

interface LinkTextResult {
  /**
   * The note's lines once the links settled, each link target written as `<target>`.
   */
  readonly lines: readonly string[];

  /**
   * What `{{originalAttachmentFileName}}` inserts for the first attachment afterwards.
   */
  readonly originalNameLink: string;
}

interface RunScenarioParams {
  readonly insertedLinkText: string;
  readonly shouldHandlerUpdateLinks: boolean;

  /**
   * Whether the attachments get their names from a note rename rather than from a collect.
   */
  readonly shouldRenameNote?: boolean;
}

const PLUGIN_ID = 'obsidian-custom-attachment-location';
// Three waits and one settle delay share the transport's 30 s cap per closure.
const WAIT_TIMEOUT_IN_MILLISECONDS = 7000;
const TEST_TIMEOUT_IN_MILLISECONDS = 120_000;

const KEPT_LINES = [
  '- [Statement A](<target>)',
  '- [Statement B.pdf](<target>)',
  '- [[<target>|Statement C]]',
  '- [my own text](<target>)',
  '- [[<target>|Statement E.pdf]]'
];

describe('A generated attachment name and the texts of the links', () => {
  it.each([false, true])('should keep the texts when a collect renames the attachments (handler updates links: %s)', async (shouldHandlerUpdateLinks) => {
    const result = await runScenario({ insertedLinkText: '{{originalAttachmentFileName}}', shouldHandlerUpdateLinks });
    expect(result.lines).toStrictEqual(KEPT_LINES);
    expect(result.originalNameLink).toContain('Statement A');
  }, TEST_TIMEOUT_IN_MILLISECONDS);

  it('should keep the texts when Inserted link text is blank', async () => {
    const result = await runScenario({ insertedLinkText: '', shouldHandlerUpdateLinks: true });
    expect(result.lines).toStrictEqual(KEPT_LINES);
  }, TEST_TIMEOUT_IN_MILLISECONDS);

  it('should let the texts follow the generated name when Inserted link text shows the current name', async () => {
    const result = await runScenario({ insertedLinkText: '{{attachmentFileName}}', shouldHandlerUpdateLinks: true });
    expect(result.lines.join('\n')).not.toContain('Statement');
    expect(result.lines).toContain('- [my own text](<target>)');
  }, TEST_TIMEOUT_IN_MILLISECONDS);

  it('should keep the texts when a note rename renames its attachments', async () => {
    const result = await runScenario({ insertedLinkText: '{{originalAttachmentFileName}}', shouldHandlerUpdateLinks: true, shouldRenameNote: true });
    expect(result.lines).toStrictEqual(KEPT_LINES);
    expect(result.originalNameLink).toContain('Statement A');
  }, TEST_TIMEOUT_IN_MILLISECONDS);
});

async function runScenario(params: RunScenarioParams): Promise<LinkTextResult> {
  return await evalInObsidian({
    async callback({
      app,
      findPluginSettingsComponent: findSettingsComponent,
      handlerPluginId,
      insertedLinkText,
      lib: { waitUntil },
      pluginId,
      shouldHandlerUpdateLinks,
      shouldRenameNote,
      waitTimeoutInMilliseconds
    }): Promise<LinkTextResult> {
      interface LocationSettings {
        // eslint-disable-next-line typescript-dev-toolkit/readonly-interface-members -- This member is reassigned by settings editors or mutable test fixtures.
        attachmentFolderPath: string;
        // eslint-disable-next-line typescript-dev-toolkit/readonly-interface-members -- This member is reassigned by settings editors or mutable test fixtures.
        collectedAttachmentFileName: string;
        // eslint-disable-next-line typescript-dev-toolkit/readonly-interface-members -- This member is reassigned by settings editors or mutable test fixtures.
        collectedAttachmentFolderPath: string;
        // eslint-disable-next-line typescript-dev-toolkit/readonly-interface-members -- This member is reassigned by settings editors or mutable test fixtures.
        insertedLinkText: string;
        // eslint-disable-next-line typescript-dev-toolkit/readonly-interface-members -- This member is reassigned by settings editors or mutable test fixtures.
        renamedAttachmentFileName: string;
        // eslint-disable-next-line typescript-dev-toolkit/readonly-interface-members -- This member is reassigned by settings editors or mutable test fixtures.
        shouldRenameCollectedAttachments: boolean;
      }

      interface PluginWithCollect {
        readonly collectAttachmentsInAbstractFiles: (abstractFiles: unknown[]) => void;
      }

      interface HandlerSettings {
        // eslint-disable-next-line typescript-dev-toolkit/readonly-interface-members -- This member is reassigned by settings editors or mutable test fixtures.
        shouldHandleRenames: boolean;
        // eslint-disable-next-line typescript-dev-toolkit/readonly-interface-members -- This member is reassigned by settings editors or mutable test fixtures.
        shouldRenameAttachmentFiles: boolean;
        // eslint-disable-next-line typescript-dev-toolkit/readonly-interface-members -- This member is reassigned by settings editors or mutable test fixtures.
        shouldRenameAttachmentFolder: boolean;
        // eslint-disable-next-line typescript-dev-toolkit/readonly-interface-members -- This member is reassigned by settings editors or mutable test fixtures.
        shouldUpdateFileNameAliases: boolean;
      }

      const SETTLE_DELAY_IN_MILLISECONDS = 2000;
      const RANDOM_NAME_TEMPLATE = '{{random:{length:12,letterCase:\'lower\'}}}';
      const ATTACHMENT_LETTERS = ['A', 'B', 'C', 'D', 'E'];

      function isLocationSettings(value: unknown): value is LocationSettings {
        const record = value as null | Partial<LocationSettings>;
        return typeof record?.collectedAttachmentFileName === 'string' && typeof record.renamedAttachmentFileName === 'string' && typeof record.insertedLinkText === 'string';
      }

      function isHandlerSettings(value: unknown): value is HandlerSettings {
        const record = value as null | Partial<HandlerSettings>;
        return typeof record?.shouldHandleRenames === 'boolean' && typeof record.shouldUpdateFileNameAliases === 'boolean';
      }

      const plugin = app.plugins.getPlugin(pluginId);
      const settingsComponent = findSettingsComponent(plugin, isLocationSettings);
      const handlerSettingsComponent = findSettingsComponent(app.plugins.getPlugin(handlerPluginId), isHandlerSettings);
      const collectAttachments = (plugin as null | PluginWithCollect)?.collectAttachmentsInAbstractFiles;
      if (!settingsComponent || !handlerSettingsComponent || !collectAttachments) {
        throw new Error('the settings of the two plugins were not found');
      }

      const stamp = `${String(Date.now())}-${String(Math.floor(performance.now()))}`;
      const folderPath = `klt-${stamp}`;
      const priorSettings = { ...settingsComponent.settings };
      const priorHandlerSettings = { ...handlerSettingsComponent.settings };

      function listAttachmentPaths(): string[] {
        return app.vault.getFiles().map((file) => file.path).filter((path) => path.startsWith(`${folderPath}/`) && path.endsWith('.pdf'));
      }

      try {
        await settingsComponent.editAndSave((settings) => {
          settings.attachmentFolderPath = './{{noteFileName}} files';
          settings.collectedAttachmentFileName = RANDOM_NAME_TEMPLATE;
          settings.collectedAttachmentFolderPath = '';
          settings.insertedLinkText = insertedLinkText;
          settings.renamedAttachmentFileName = RANDOM_NAME_TEMPLATE;
          settings.shouldRenameCollectedAttachments = true;
        });
        await handlerSettingsComponent.editAndSave((settings) => {
          settings.shouldHandleRenames = shouldHandlerUpdateLinks;
          settings.shouldRenameAttachmentFiles = true;
          settings.shouldRenameAttachmentFolder = true;
          settings.shouldUpdateFileNameAliases = true;
        });

        const attachmentFolderPath = `${folderPath}/note files`;
        await app.vault.createFolder(folderPath);
        await app.vault.createFolder(attachmentFolderPath);
        // Different bytes each, so none is merged into another as an identical attachment.
        const attachments = await Promise.all(
          ATTACHMENT_LETTERS.map((letter) => app.vault.createBinary(`${attachmentFolderPath}/Statement ${letter}.pdf`, new TextEncoder().encode(letter + stamp).buffer))
        );
        const note = await app.vault.create(
          `${folderPath}/note.md`,
          [
            '- [Statement A](<./note files/Statement A.pdf>)',
            '- [Statement B.pdf](<./note files/Statement B.pdf>)',
            `- [[${attachmentFolderPath}/Statement C.pdf|Statement C]]`,
            '- [my own text](<./note files/Statement D.pdf>)',
            `- [[${attachmentFolderPath}/Statement E.pdf|Statement E.pdf]]`
          ].join('\n')
        );
        await waitUntil({
          message: 'the links of the note were not indexed',
          predicate: () => Object.keys(app.metadataCache.resolvedLinks[note.path] ?? {}).length === ATTACHMENT_LETTERS.length,
          timeoutInMilliseconds: waitTimeoutInMilliseconds
        });

        if (shouldRenameNote) {
          await app.fileManager.renameFile(note, `${folderPath}/renamed.md`);
        } else {
          collectAttachments.call(plugin, [note]);
        }

        await waitUntil({
          message: 'the attachments did not get generated names',
          predicate: () => listAttachmentPaths().length === ATTACHMENT_LETTERS.length && listAttachmentPaths().every((path) => !path.includes('Statement')),
          timeoutInMilliseconds: waitTimeoutInMilliseconds
        });
        await waitUntil({
          message: 'the links do not point at the renamed attachments',
          predicate: async () => {
            const content = await app.vault.read(note);
            return attachments.every((attachment) => content.includes(attachment.name));
          },
          timeoutInMilliseconds: waitTimeoutInMilliseconds
        });
        // A text that is put back is written after the link itself, so the last write has no state of its own to wait for.
        await sleep(SETTLE_DELAY_IN_MILLISECONDS);

        const content = await app.vault.read(note);
        const [firstAttachment] = attachments;
        if (!firstAttachment) {
          throw new Error('no attachment was created');
        }
        return {
          lines: content.split('\n').map((line) => line.replace(/\]\(.*\)$/, '](<target>)').replace(/\[\[[^|]*\|/, '[[<target>|')),
          originalNameLink: app.fileManager.generateMarkdownLink(firstAttachment, note.path)
        };
      } finally {
        await settingsComponent.editAndSave((settings) => {
          settings.attachmentFolderPath = priorSettings.attachmentFolderPath;
          settings.collectedAttachmentFileName = priorSettings.collectedAttachmentFileName;
          settings.collectedAttachmentFolderPath = priorSettings.collectedAttachmentFolderPath;
          settings.insertedLinkText = priorSettings.insertedLinkText;
          settings.renamedAttachmentFileName = priorSettings.renamedAttachmentFileName;
          settings.shouldRenameCollectedAttachments = priorSettings.shouldRenameCollectedAttachments;
        });
        await handlerSettingsComponent.editAndSave((settings) => {
          settings.shouldHandleRenames = priorHandlerSettings.shouldHandleRenames;
          settings.shouldRenameAttachmentFiles = priorHandlerSettings.shouldRenameAttachmentFiles;
          settings.shouldRenameAttachmentFolder = priorHandlerSettings.shouldRenameAttachmentFolder;
          settings.shouldUpdateFileNameAliases = priorHandlerSettings.shouldUpdateFileNameAliases;
        });
        const folder = app.vault.getAbstractFileByPath(folderPath);
        if (folder) {
          await app.fileManager.trashFile(folder);
        }
      }
    },
    input: {
      ...params,
      findPluginSettingsComponent,
      handlerPluginId: ADVANCED_RENAME_AND_DELETE_HANDLER_PLUGIN_ID,
      pluginId: PLUGIN_ID,
      waitTimeoutInMilliseconds: WAIT_TIMEOUT_IN_MILLISECONDS
    },
    vaultPath: getTemporaryVault().path
  });
}
