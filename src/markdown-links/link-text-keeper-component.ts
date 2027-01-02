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
  replaceLinkCaption,
  splitSubpath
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
import { ensureNonNullable } from '@mnaoumov/typescript-lib/type-guards';
import { TFile } from 'obsidian';

import type { OriginalAttachmentNamesComponent } from '../original-attachment-names/original-attachment-names-component.ts';
import type { PluginSettingsComponent } from '../settings/plugin-settings-component.ts';
import type { TemplateRename } from './template-rename-registry.ts';

import { shouldLinkTextFollowGeneratedName } from './link-text-policy.ts';
import { templateRenameRegistry } from './template-rename-registry.ts';

/**
 * The size an embed's text may end in: `photo|532`, `photo|532x400`, and `photo\|532` in a table.
 */
const SIZE_SUFFIX_REG_EXP = /\\?\|\d+(?:x\d+)?$/;

/**
 * A note or a canvas that showed the old name.
 */
interface Holder {
  readonly file: TFile;

  /**
   * Whether a wikilink with no text lost it in the update. A text equal to the whole link, `[[x1.pdf|x1.pdf]]`, is
   * written as `[[x1.pdf]]`. It is known only when every wikilink to the attachment had a text before.
   */
  readonly isMissingTextLost: boolean;
}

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
  readonly holders: Map<TFile, Holder>;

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

interface RestoreLinkTextParams {
  readonly holder: Holder;
  readonly pending: PendingLinkTexts;
  readonly reference: Reference;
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
   * @returns The notes and canvases.
   */
  private findHolders(rename: TemplateRename, newFileName: string): Holder[] {
    const oldFileName = basename(rename.oldPath);
    // Synchronous, inside the vault's `rename` event: nothing has rewritten a link yet.
    const backlinks = getBacklinksForFileOrPath(this.app, rename.oldPath);
    const referencesByPath = new Map<string, Reference[]>(backlinks.keys().map((path) => [path, ensureNonNullable(backlinks.get(path))]));

    const noteCache = this.app.metadataCache.getCache(rename.notePath);
    if (noteCache) {
      referencesByPath.set(rename.notePath, getReferences({ cache: noteCache }).filter((reference) => basename(splitSubpath(reference.link).linkPath) === oldFileName));
    }

    const holders: Holder[] = [];
    for (const [path, references] of referencesByPath) {
      const file = this.app.vault.getFileByPath(path);
      const linkTexts = references.map((reference) => getLinkText(reference));
      if (file && linkTexts.some((linkText) => isFileName(linkText, oldFileName)) && linkTexts.every((linkText) => !isFileName(linkText, newFileName))) {
        holders.push({ file, isMissingTextLost: linkTexts.includes(oldFileName) && references.every((reference) => !isWikilinkWithoutText(reference)) });
      }
    }
    return holders;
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
      holders: new Map<TFile, Holder>(),
      newFileNames: new Set<string>(),
      oldFileName,
      operationCount: 0
    };
    for (const holder of this.findHolders(rename, file.name)) {
      if (!pending.holders.has(holder.file)) {
        pending.holders.set(holder.file, holder);
      }
    }
    if (pending.holders.size === 0) {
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
    for (const holder of pending.holders.values()) {
      const holderFile = holder.file;
      if (this.app.vault.getFileByPath(holderFile.path) !== holderFile) {
        continue;
      }

      await editReferences({
        app: this.app,
        pathOrFile: holderFile,
        pluginNoticeComponent: this.pluginNoticeComponent,
        referenceConverter: (reference) => extractReferenceFile({ app: this.app, reference, sourcePathOrFile: holderFile }) === file ? restoreLinkText({ holder, pending, reference }) : null,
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

function isWikilinkWithoutText(reference: Reference): boolean {
  const parseLinkResult = parseLink(getRawLink(reference));
  return !!parseLinkResult?.isWikilink && parseLinkResult.alias === undefined;
}

function restoreLinkText(params: RestoreLinkTextParams): null | string {
  const { holder, pending, reference } = params;
  if (isWikilinkWithoutText(reference)) {
    return holder.isMissingTextLost ? getRawLink(reference).replace(/\]\]$/, () => `|${pending.oldFileName}]]`) : null;
  }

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
