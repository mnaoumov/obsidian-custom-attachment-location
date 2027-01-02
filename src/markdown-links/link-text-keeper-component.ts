import type { PluginNoticeComponent } from '@mnaoumov/obsidian-lib/components/plugin-notice-component';
import type { ResourceLockComponent } from '@mnaoumov/obsidian-lib/resource-lock';
import type {
  App,
  Reference,
  TAbstractFile
} from 'obsidian';

import { ComponentEx } from '@mnaoumov/obsidian-lib/components/component-ex';
import {
  editReferences,
  extractReferenceFile,
  replaceLinkCaption
} from '@mnaoumov/obsidian-lib/link';
import {
  getBacklinksForFileOrPath,
  getReferences
} from '@mnaoumov/obsidian-lib/metadata-cache';
import { parseLink } from '@mnaoumov/obsidian-lib/parse-link';
import { addToQueueAndWait } from '@mnaoumov/obsidian-lib/queue';
import {
  getReferenceLinkText,
  isCanvasTextNodeReference
} from '@mnaoumov/obsidian-lib/reference';
import { invokeAsyncSafely } from '@mnaoumov/typescript-lib/async';
import {
  noop,
  noopAsync
} from '@mnaoumov/typescript-lib/function';
import {
  basename,
  extname
} from '@mnaoumov/typescript-lib/path';
import { TFile } from 'obsidian';

import type { OriginalAttachmentNamesComponent } from '../original-attachment-names/original-attachment-names-component.ts';
import type { PluginSettingsComponent } from '../settings/plugin-settings-component.ts';
import type { TemplateRename } from './template-rename-registry.ts';

import { shouldLinkTextFollowGeneratedName } from './link-text-policy.ts';
import { templateRenameRegistry } from './template-rename-registry.ts';

/**
 * The size an embed's text may end in: `photo|532`, `photo|532x400`.
 */
const SIZE_SUFFIX_REG_EXP = /\|\d+(?:x\d+)?$/;

interface LinkTextKeeperComponentConstructorParams {
  readonly app: App;
  readonly originalAttachmentNamesComponent: OriginalAttachmentNamesComponent;
  readonly pluginNoticeComponent: PluginNoticeComponent;
  readonly pluginSettingsComponent: PluginSettingsComponent;
  readonly resourceLockComponent: null | ResourceLockComponent;
}

/**
 * The link texts of one attachment that wait to be put back.
 */
interface PendingLinkTexts {
  /**
   * The notes and canvases that showed the old name.
   */
  readonly holderFiles: Set<TFile>;

  /**
   * Every generated name the attachment got since. A second rename can come before the first one's links are settled.
   */
  readonly newFileNames: Set<string>;

  /**
   * The name the texts showed.
   */
  readonly oldFileName: string;

  /**
   * How many queued operations still need this record.
   */
  // eslint-disable-next-line typescript-dev-toolkit/readonly-interface-members -- Counted down as the queued operations end.
  operationCount: number;
}

/**
 * Keeps what a link says when a file name template renames the attachment it points at.
 *
 * Whoever updates the links after a rename, Obsidian itself or `Advanced Rename and Delete Handler`, takes a link text
 * equal to the old file name for a copy of that name and writes the new name instead. That is right for a name a person
 * typed, and it loses the file's only readable name when a collect template such as `{{random}}` generated the new one.
 * Neither updater can be told which rename is which, so the texts are put back once it is done. The original name is
 * recorded too, because a template that never reads `{{originalAttachmentFileName}}` records nothing by itself.
 */
export class LinkTextKeeperComponent extends ComponentEx {
  private readonly app: App;
  private readonly originalAttachmentNamesComponent: OriginalAttachmentNamesComponent;
  private readonly pendingLinkTexts = new Map<TFile, PendingLinkTexts>();
  private readonly pluginNoticeComponent: PluginNoticeComponent;
  private readonly pluginSettingsComponent: PluginSettingsComponent;
  private readonly resourceLockComponent: null | ResourceLockComponent;

  public constructor(params: LinkTextKeeperComponentConstructorParams) {
    super();
    this.app = params.app;
    this.originalAttachmentNamesComponent = params.originalAttachmentNamesComponent;
    this.pluginNoticeComponent = params.pluginNoticeComponent;
    this.pluginSettingsComponent = params.pluginSettingsComponent;
    this.resourceLockComponent = params.resourceLockComponent;
  }

  public override onload(): void {
    this.registerEvent(this.app.vault.on('rename', this.handleRename.bind(this)));
  }

  /**
   * Finds the notes and canvases with a link text that shows the old name. One that already shows the new name in some
   * link is left out, because after the update that text could not be told from a replaced one.
   *
   * @param rename - The announced rename.
   * @param newFileName - The name the attachment really got.
   * @returns The files.
   */
  private findHolderFiles(rename: TemplateRename, newFileName: string): TFile[] {
    // Synchronous, inside the vault's `rename` event: nothing has rewritten a link yet.
    const backlinks = getBacklinksForFileOrPath(this.app, rename.oldPath);
    const referencesByPath = new Map<string, Reference[]>(backlinks.keys().map((path) => [path, backlinks.get(path) ?? []]));

    const noteCache = this.app.metadataCache.getCache(rename.notePath);
    if (noteCache) {
      referencesByPath.set(rename.notePath, getReferences({ cache: noteCache }));
    }

    const oldFileName = basename(rename.oldPath);
    const holderFiles: TFile[] = [];
    for (const [path, references] of referencesByPath) {
      const holderFile = this.app.vault.getFileByPath(path);
      const linkTexts = references.map((reference) => getLinkText(reference));
      if (holderFile && linkTexts.some((linkText) => isFileName(linkText, oldFileName)) && linkTexts.every((linkText) => !isFileName(linkText, newFileName))) {
        holderFiles.push(holderFile);
      }
    }
    return holderFiles;
  }

  private handleRename(file: TAbstractFile, oldPath: string): void {
    const rename = templateRenameRegistry.find({ newPath: file.path, oldPath });
    templateRenameRegistry.delete(oldPath);
    if (!rename || !(file instanceof TFile)) {
      return;
    }

    const oldFileName = basename(oldPath);
    this.originalAttachmentNamesComponent.rememberFormerName({ fileName: oldFileName, newPath: file.path, oldPath });

    if (shouldLinkTextFollowGeneratedName(this.pluginSettingsComponent.settings)) {
      return;
    }

    const pending = this.pendingLinkTexts.get(file) ?? {
      holderFiles: new Set<TFile>(),
      newFileNames: new Set<string>(),
      oldFileName,
      operationCount: 0
    };
    for (const holderFile of this.findHolderFiles(rename, file.name)) {
      pending.holderFiles.add(holderFile);
    }
    if (pending.holderFiles.size === 0) {
      return;
    }

    pending.newFileNames.add(file.name);
    pending.operationCount++;
    this.pendingLinkTexts.set(file, pending);

    invokeAsyncSafely(async () => {
      try {
        /*
         * `Advanced Rename and Delete Handler` queues its link update from this same event, in whichever order the two
         * plugins listen. Queuing after the event is over puts this operation behind it.
         */
        await noopAsync();
        await addToQueueAndWait({
          operationFunction: async () => {
            // Obsidian's own link update runs inside this queue, so an empty task ends after it.
            await this.app.fileManager.updateQueue.queue(noop);
            await this.restoreLinkTexts(file, pending);
          },
          operationName: `Keep link texts of ${file.path}`
        });
      } finally {
        pending.operationCount--;
        if (pending.operationCount === 0) {
          this.pendingLinkTexts.delete(file);
        }
      }
    });
  }

  private async restoreLinkTexts(file: TFile, pending: PendingLinkTexts): Promise<void> {
    for (const holderFile of pending.holderFiles) {
      if (this.app.vault.getFileByPath(holderFile.path) !== holderFile) {
        continue;
      }

      await editReferences({
        app: this.app,
        pathOrFile: holderFile,
        pluginNoticeComponent: this.pluginNoticeComponent,
        referenceConverter: (reference) => extractReferenceFile({ app: this.app, reference, sourcePathOrFile: holderFile }) === file ? restoreLinkText(reference, pending) : null,
        resourceLockComponent: this.resourceLockComponent
      });
    }
  }
}

function getLinkText(reference: Reference): string {
  const parseLinkResult = parseLink(getRawLink(reference));
  return parseLinkResult?.unescapedAlias ?? parseLinkResult?.alias ?? '';
}

function getRawLink(reference: Reference): string {
  return getReferenceLinkText(isCanvasTextNodeReference(reference) ? reference.originalReference : reference);
}

function isFileName(linkText: string, fileName: string): boolean {
  const name = linkText.replace(SIZE_SUFFIX_REG_EXP, '');
  return name === fileName || name === basename(fileName, extname(fileName));
}

function restoreLinkText(reference: Reference, pending: PendingLinkTexts): null | string {
  const linkText = getLinkText(reference);
  const newFileName = [...pending.newFileNames].find((fileName) => isFileName(linkText, fileName));
  if (newFileName === undefined) {
    return null;
  }

  const sizeSuffix = SIZE_SUFFIX_REG_EXP.exec(linkText)?.[0] ?? '';
  const hasExtension = linkText === newFileName + sizeSuffix;
  const oldName = hasExtension ? pending.oldFileName : basename(pending.oldFileName, extname(pending.oldFileName));
  return replaceLinkCaption({ link: getRawLink(reference), newCaption: oldName + sizeSuffix, oldCaption: linkText });
}
