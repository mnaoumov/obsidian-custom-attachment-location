import type { AbortSignalComponent } from '@mnaoumov/obsidian-lib/components/abort-signal-component';
import type { ConsoleDebugComponent } from '@mnaoumov/obsidian-lib/components/console-debug-component';
import type { PluginNoticeComponent } from '@mnaoumov/obsidian-lib/components/plugin-notice-component';
import type { FileChange } from '@mnaoumov/obsidian-lib/file-change';
import type { CanvasReference } from '@mnaoumov/obsidian-lib/reference';
import type { ResourceLockComponent } from '@mnaoumov/obsidian-lib/resource-lock';
import type { MaybeReturn } from '@mnaoumov/typescript-lib/type';
import type {
  Reference,
  TAbstractFile
} from 'obsidian';

import {
  findAttachmentUnitFolderPath,
  rebasePathOntoFolder
} from '@mnaoumov/obsidian-lib/attachment-unit-folder';
import { getCanvasReferences } from '@mnaoumov/obsidian-lib/canvas';
import { PluginNoticeMode } from '@mnaoumov/obsidian-lib/components/plugin-notice-component';
import { applyFileChanges } from '@mnaoumov/obsidian-lib/file-change';
import {
  isCanvasFile,
  isFile,
  isFolder,
  isNote
} from '@mnaoumov/obsidian-lib/file-system';
import { retryOnFileSystemTimeout } from '@mnaoumov/obsidian-lib/file-system-timeout';
import { t } from '@mnaoumov/obsidian-lib/i18n/i18n';
import {
  editReferences,
  extractReferenceFile,
  updateLink
} from '@mnaoumov/obsidian-lib/link';
import { loop } from '@mnaoumov/obsidian-lib/loop';
import { renderInternalLink } from '@mnaoumov/obsidian-lib/markdown';
import {
  getBacklinksForFileSafe,
  getCacheSafe,
  getReferences
} from '@mnaoumov/obsidian-lib/metadata-cache';
import { confirm } from '@mnaoumov/obsidian-lib/modals/confirm';
import {
  addToQueue,
  addToQueueAndWait
} from '@mnaoumov/obsidian-lib/queue';
import {
  isCanvasTextNodeReference,
  referenceToFileChange
} from '@mnaoumov/obsidian-lib/reference';
import {
  cleanupEmptyFolders,
  renameSafe
} from '@mnaoumov/obsidian-lib/vault';
import { abortSignalAny } from '@mnaoumov/typescript-lib/abort-controller';
import { noop } from '@mnaoumov/typescript-lib/function';
import {
  createElAsync,
  createFragmentAsync
} from '@mnaoumov/typescript-lib/html-element';
import {
  basename,
  dirname,
  join
} from '@mnaoumov/typescript-lib/path';
import { ensureNonNullable } from '@mnaoumov/typescript-lib/type-guards';
import {
  App,
  setIcon,
  TFile,
  Vault
} from 'obsidian';

import type { HandedOverSettingsComponent } from '../advanced-rename-and-delete-handler/handed-over-settings-component.ts';
import type { AttachmentPathManager } from '../attachment-location/attachment-path-manager.ts';
import type { NetworkImageDownloader } from '../network-images/network-image-downloader.ts';
import type { PluginSettingsComponent } from '../settings/plugin-settings-component.ts';
import type {
  CollectPlan,
  CollectPlanEntry
} from './collect-plan.ts';

import {
  findIdenticalAttachmentFile,
  mergeIntoIdenticalAttachment
} from '../attachment-location/identical-attachment.ts';
import {
  codeNode,
  translateFragment
} from '../i18n/translate-fragment.ts';
import { shouldLinkTextFollowGeneratedName } from '../markdown-links/link-text-policy.ts';
import { CollectAttachmentUsedByMultipleNotesMode } from '../settings/plugin-settings.ts';
import { selectMode } from '../shared-attachments/collect-attachment-used-by-multiple-notes-modal.ts';
import { NoteOwnerResolver } from '../shared-attachments/note-owner-resolver.ts';
import { copyWithSidecars } from '../sidecars/sidecar-group.ts';
import { ActionContext } from '../tokens/token-evaluator-context.ts';
import {
  buildCollectPlanMessage,
  classifyCollectMove,
  CollectPlanEntryKind,
  CollectPlanSkipReason,
  createSkippedCollectPlanEntry,
  findCollectPlanConflicts,
  removeRepeatedCollectPlanEntries
} from './collect-plan.ts';
import { isReferencedByRawPath } from './raw-path-reference.ts';

interface AttachmentCollectorCollectAttachmentsParams {
  readonly abortSignal: AbortSignal;
  readonly context: CollectAttachmentContext;
  readonly note: TFile;
}

interface AttachmentCollectorConstructorParams {
  readonly abortSignalComponent: AbortSignalComponent;
  readonly app: App;
  readonly attachmentPathManager: AttachmentPathManager;
  readonly consoleDebugComponent: ConsoleDebugComponent;
  readonly handedOverSettingsComponent: HandedOverSettingsComponent;
  readonly networkImageDownloader: NetworkImageDownloader;
  readonly pluginNoticeComponent: PluginNoticeComponent;
  readonly pluginSettingsComponent: PluginSettingsComponent;
  readonly resourceLockComponent: null | ResourceLockComponent;
}

type AttachmentCollectorFindNoteReferencingByRawPathParams = AttachmentCollectorSkipAttachmentReferencedByRawPathParams;

interface AttachmentCollectorPlanAttachmentParams {
  readonly abortSignal: AbortSignal;
  readonly movedUnitFolderPaths: Map<string, string>;
  readonly note: TFile;
  readonly oldAttachmentPaths: Set<string>;
  readonly reference: Reference;
  readonly sequenceNumberByAttachmentPath: ReadonlyMap<string, number>;
}

interface AttachmentCollectorPlanMoveParams {
  readonly movedUnitFolderPaths: Map<string, string>;
  readonly moveResult: AttachmentMoveResult;
  readonly notePath: string;
  readonly ownerNotePath: null | string;
}

interface AttachmentCollectorPrepareAttachmentToMoveForNoteParams {
  readonly actionContext: ActionContext;
  readonly attachmentMoveResult: AttachmentMoveResult;
  readonly newNotePath: string;
  readonly reference: Reference;
  readonly sequenceNumberByAttachmentPath: ReadonlyMap<string, number>;
}

interface AttachmentCollectorPrepareAttachmentToMoveParams {
  readonly actionContext: ActionContext;
  readonly movedUnitFolderPaths: ReadonlyMap<string, string>;
  readonly newNotePath: string;
  readonly oldAttachmentPaths: Set<string>;
  readonly oldNotePath: string;
  readonly reference: Reference;
  readonly sequenceNumberByAttachmentPath: ReadonlyMap<string, number>;
}

interface AttachmentCollectorReportNothingCollectedParams {
  readonly alreadyInPlaceAttachmentPaths: ReadonlySet<string>;
  readonly context: CollectAttachmentContext;
  readonly examinedAttachmentPaths: ReadonlySet<string>;
  readonly notePath: string;
}

interface AttachmentCollectorRewriteMovedCanvasReferencesParams {
  readonly abortSignal: AbortSignal;
  readonly canvasReferenceTargets: readonly CanvasReferenceTarget[];
  readonly movedAttachments: ReadonlyMap<string, MovedAttachment>;
  readonly note: TFile;
}

interface AttachmentCollectorSkipAttachmentReferencedByRawPathParams {
  readonly abortSignal: AbortSignal;
  readonly attachmentPath: string;
  readonly indexedBacklinkPaths: ReadonlySet<string>;
}

interface AttachmentMoveResult {
  readonly newAttachmentPath: null | string;
  readonly oldAttachmentPath: string;
  /**
   * Set when the attachment sits inside a folder the user designated as a single unit, in which case
   * the whole folder travels and this attachment simply comes along inside it.
   */
  readonly unitFolderPath: null | string;
}

interface CanvasReferenceTarget {
  readonly oldTargetPath: string | undefined;
  readonly reference: CanvasReference;
}

interface CollectAttachmentContext {
  // eslint-disable-next-line typescript-dev-toolkit/readonly-interface-members -- This member is reassigned by settings editors or mutable test fixtures.
  collectAttachmentUsedByMultipleNotesMode?: CollectAttachmentUsedByMultipleNotesMode;
  // eslint-disable-next-line typescript-dev-toolkit/readonly-interface-members -- This member is reassigned by settings editors or mutable test fixtures.
  isAborted?: boolean;

  /**
   * Whether this run was started by an edit to the note rather than by the user, which happens when
   * `Collect attachments automatically` is on.
   *
   * Such a run shows no progress notice, because it repeats on every save of the note.
   */
  readonly isAutomaticRun?: boolean;

  /**
   * Whether this run targets a single note - the `Collect attachments in current note` command.
   *
   * It is the condition every per-note REPORT hangs off, rather than a flag per report, because they
   * all answer the same question the same way: the user singled out one note and is owed an answer
   * about it, while a folder-wide or vault-wide run visits notes they never named, where the same
   * report would be a box per attachment. Two reports read it today - the higher-priority notes the
   * list handed an attachment to (issue #75), and a run that moved nothing at all (issue #81).
   */
  readonly isSingleNoteRun?: boolean;
}

interface MovedAttachment {
  readonly newAttachmentPath: string;
  readonly wasCopied: boolean;
}

export class AttachmentCollector {
  private readonly abortSignalComponent: AbortSignalComponent;
  private readonly app: App;
  private readonly attachmentPathManager: AttachmentPathManager;
  private readonly consoleDebugComponent: ConsoleDebugComponent;
  private readonly handedOverSettingsComponent: HandedOverSettingsComponent;
  private readonly networkImageDownloader: NetworkImageDownloader;
  private readonly noteOwnerResolver: NoteOwnerResolver;
  private readonly pluginNoticeComponent: PluginNoticeComponent;
  private readonly pluginSettingsComponent: PluginSettingsComponent;
  private readonly resourceLockComponent: null | ResourceLockComponent;

  public constructor(params: AttachmentCollectorConstructorParams) {
    this.abortSignalComponent = params.abortSignalComponent;
    this.app = params.app;
    this.attachmentPathManager = params.attachmentPathManager;
    this.consoleDebugComponent = params.consoleDebugComponent;
    this.handedOverSettingsComponent = params.handedOverSettingsComponent;
    this.networkImageDownloader = params.networkImageDownloader;
    this.resourceLockComponent = params.resourceLockComponent;
    this.pluginNoticeComponent = params.pluginNoticeComponent;
    this.pluginSettingsComponent = params.pluginSettingsComponent;
    this.noteOwnerResolver = new NoteOwnerResolver({
      app: params.app,
      handedOverSettingsComponent: params.handedOverSettingsComponent,
      pluginSettingsComponent: params.pluginSettingsComponent
    });
  }

  /**
   * Collects the attachments of a note that has just changed, for `Collect attachments automatically`.
   *
   * Queued like the commands, so it cannot interleave with a collect the user started. A note this plugin
   * leaves alone is skipped without the notice the command shows, since nobody asked for this run.
   *
   * @param note - The note that changed.
   */
  public collectAttachmentsAutomatically(note: TFile): void {
    if (this.handedOverSettingsComponent.isPathIgnored(note.path)) {
      return;
    }

    addToQueue({
      abortSignal: this.abortSignalComponent.abortSignal,
      operationFunction: (abortSignal) =>
        this.collectAttachments({
          abortSignal,
          context: { isAutomaticRun: true },
          note
        }),
      operationName: t(($) => $.menuItems.collectAttachmentsInFile),
      timeoutInMilliseconds: this.pluginSettingsComponent.settings.getTimeoutInMilliseconds()
    });
  }

  /**
   * Collects the attachments of every note in the vault, settling once the queued collect has finished, so the command
   * can record the whole run as one bulk-operation commit.
   *
   * @returns A promise that settles once the collect has finished.
   */
  public async collectAttachmentsEntireVault(): Promise<void> {
    await addToQueueAndWait({
      abortSignal: this.abortSignalComponent.abortSignal,
      operationFunction: (abortSignal) =>
        this.collectAttachmentsInAbstractFilesImpl(
          [this.app.vault.getRoot()],
          abortSignal
        ),
      operationName: t(($) => $.commands.collectAttachmentsEntireVault),
      timeoutInMilliseconds: this.pluginSettingsComponent.settings.getTimeoutInMilliseconds()
    });
  }

  public collectAttachmentsInAbstractFiles(abstractFiles: TAbstractFile[]): void {
    addToQueue({
      abortSignal: this.abortSignalComponent.abortSignal,
      operationFunction: (abortSignal) => this.collectAttachmentsInAbstractFilesImpl(abstractFiles, abortSignal),
      operationName: t(($) => $.menuItems.collectAttachmentsInFile),
      timeoutInMilliseconds: this.pluginSettingsComponent.settings.getTimeoutInMilliseconds()
    });
  }

  /**
   * The same queued collect as {@link collectAttachmentsInAbstractFiles}, settling once it has finished — the
   * shape the published API hands another plugin, so it can sequence on the collect.
   *
   * @param abstractFiles - The notes, or folders of notes, to collect attachments for.
   * @returns A promise that settles once the collect has finished.
   */
  public async collectAttachmentsInAbstractFilesAndWait(abstractFiles: TAbstractFile[]): Promise<void> {
    await addToQueueAndWait({
      abortSignal: this.abortSignalComponent.abortSignal,
      operationFunction: (abortSignal) => this.collectAttachmentsInAbstractFilesImpl(abstractFiles, abortSignal),
      operationName: t(($) => $.menuItems.collectAttachmentsInFile),
      timeoutInMilliseconds: this.pluginSettingsComponent.settings.getTimeoutInMilliseconds()
    });
  }

  /**
   * Builds the notice naming the notes that outrank the one being collected, so the user can open the
   * note that really owns the attachment instead of only being told that one exists (issue #75).
   *
   * @param attachmentPath - The shared attachment's vault-relative path.
   * @param notePaths - The higher-priority notes' vault-relative paths.
   * @returns The notice content.
   */
  private buildHigherPriorityNotesNoticeMessage(attachmentPath: string, notePaths: readonly string[]): Promise<DocumentFragment> {
    return createFragmentAsync(async (f) => {
      const attachmentLink = await renderInternalLink({
        app: this.app,
        pathOrAbstractFile: attachmentPath
      });
      f.append(translateFragment(($) => $.notice.attachmentReferencedByHigherPriorityNotes, { attachment: attachmentLink }));
      f.append(
        // The class carries no styling; it is how an integration test addresses the list.
        await createElAsync('ul', { cls: 'custom-attachment-location-higher-priority-notes-list' }, async (ul) => {
          for (const notePath of notePaths) {
            ul.append(
              await createElAsync('li', {}, async (li) => {
                li.append(
                  await renderInternalLink({
                    app: this.app,
                    pathOrAbstractFile: notePath
                  })
                );
              })
            );
          }
        })
      );
    });
  }

  /**
   * Explains a `Collect attachments in current note` run that moved nothing (issue #81).
   *
   * The command legitimately does nothing when every attachment already sits where this note would
   * put it, and it used to say so only to the console - the reporter read the run as inert and filed
   * a bug against it. The second half names the one configuration that makes the outcome inevitable
   * rather than incidental: renaming collected attachments is ON while the template that would give
   * them a new name is EMPTY, which pins each name to the one it already has, leaving the folder as
   * the only thing that could ever differ.
   *
   * @param notePath - The note the run was over.
   * @returns The notice content.
   */
  private buildNothingToCollectNoticeMessage(notePath: string): DocumentFragment {
    const settings = this.pluginSettingsComponent.settings;
    return createFragment((f) => {
      f.appendText(t(($) => $.notice.nothingToCollect.message, { noteFilePath: notePath }));

      if (!settings.shouldRenameCollectedAttachments || settings.collectedAttachmentFileName) {
        return;
      }

      f.createEl('br');
      f.append(translateFragment(($) => $.notice.nothingToCollect.emptyFileNameTemplate, {
        settingName: codeNode(t(($) => $.pluginSettingsTab.collectedAttachmentFileName.name))
      }));
    });
  }

  private async collectAttachments(params: AttachmentCollectorCollectAttachmentsParams): Promise<void> {
    const app = this.app;
    const pluginNoticeComponent = this.pluginNoticeComponent;
    const attachmentPathManager = this.attachmentPathManager;
    const pluginSettingsComponent = this.pluginSettingsComponent;
    const resourceLockComponent = this.resourceLockComponent;

    params.abortSignal.throwIfAborted();
    if (params.context.isAborted) {
      return;
    }

    const hideCollectingNotice = this.showCollectingNotice(params.context, params.note.path);

    try {
      const isCanvas = isCanvasFile(params.note);

      const oldAttachmentPaths = new Set<string>();

      const cache = await getCacheSafe(app, params.note);
      params.abortSignal.throwIfAborted();

      // eslint-disable-next-line @typescript-eslint/no-unnecessary-condition -- Could be changed in await call.
      if (params.context.isAborted || !cache) {
        return;
      }

      const links = isCanvas ? await getCanvasReferences(app, params.note) : getReferences({ cache });
      params.abortSignal.throwIfAborted();

      // Snapshot the attachment numbering from the pristine note, before any move rewrites its links.
      const sequenceNumberByAttachmentPath = await this.attachmentPathManager.getSequenceNumberMap(params.note.path);
      params.abortSignal.throwIfAborted();

      // Folders vacated by moving attachments out of them; cleaned up after the loop honoring emptyFolderBehavior.
      const oldParentFolderPaths = new Set<string>();

      // Canvas references resolved to their pre-move target paths.
      // Obsidian does not index canvas into the metadata cache, so canvas embeds cannot be rewritten via `editReferences`.
      // After the loop we rewrite every canvas reference pointing to a moved attachment.
      // File-node moves are additionally rewritten by Obsidian core on rename (see below).
      const canvasReferenceTargets = isCanvas
        ? (links as CanvasReference[]).map((reference) => ({
          oldTargetPath: extractReferenceFile({
            app,
            reference,
            shouldAllowNonExistingFile: true,
            sourcePathOrFile: params.note
          })?.path,
          reference
        }))
        : [];

      // Attachments relocated during this note's collection: old path -> new path + whether it was copied.
      // Obsidian core rewrites a canvas file-node prop when the attachment is moved (renamed) but not when copied.
      const movedAttachments = new Map<string, MovedAttachment>();

      // Attachment unit folders already carried away during this note's collection: old path -> new path.
      // One folder holds many attachments, so the remaining links into it are already satisfied.
      const movedUnitFolderPaths = new Map<string, string>();

      // The attachments this note examined, and those of them left exactly where they already were.
      // `shouldReportNothingCollected` compares the two at the end of the run.
      const examinedAttachmentPaths = new Set<string>();
      const alreadyInPlaceAttachmentPaths = new Set<string>();

      for (const link of links) {
        // eslint-disable-next-line @typescript-eslint/no-unnecessary-condition -- Could be changed in await call.
        if (params.context.isAborted) {
          return;
        }

        let attachmentMoveResult = await this.prepareAttachmentToMove({
          actionContext: ActionContext.CollectAttachments,
          movedUnitFolderPaths,
          newNotePath: params.note.path,
          oldAttachmentPaths,
          oldNotePath: params.note.path,
          reference: link,
          sequenceNumberByAttachmentPath
        });
        params.abortSignal.throwIfAborted();
        if (!attachmentMoveResult) {
          continue;
        }

        examinedAttachmentPaths.add(attachmentMoveResult.oldAttachmentPath);

        if (this.pluginSettingsComponent.settings.isExcludedFromAttachmentCollecting(attachmentMoveResult.oldAttachmentPath)) {
          console.warn(`Skipping collecting attachment ${attachmentMoveResult.oldAttachmentPath} as it is excluded from attachment collecting.`);
          continue;
        }

        const backlinks = await getBacklinksForFileSafe({
          app: this.app,
          pathOrFile: attachmentMoveResult.oldAttachmentPath,
          timeoutInMilliseconds: this.pluginSettingsComponent.settings.getTimeoutInMilliseconds()
        });
        params.abortSignal.throwIfAborted();
        if (
          await this.skipAttachmentReferencedByRawPath({
            abortSignal: params.abortSignal,
            attachmentPath: attachmentMoveResult.oldAttachmentPath,
            indexedBacklinkPaths: new Set(backlinks.keys())
          })
        ) {
          params.abortSignal.throwIfAborted();
          continue;
        }
        params.abortSignal.throwIfAborted();

        const relevantBacklinks = backlinks.keys().filter((backlink) => !pluginSettingsComponent.settings.isExcludedFromMultipleNotesCheck(backlink));

        if (this.needsMultipleNotesHandling(attachmentMoveResult.oldAttachmentPath, relevantBacklinks.length)) {
          const backlinksSorted = relevantBacklinks.sort((a, b) => a.localeCompare(b));

          /*
           * A configured priority answers "which of these notes owns it" outright, so the mode
           * dispatch below never runs. Note this can move the attachment into a note OTHER than the
           * one being collected — that is the point of the setting, and why it is empty by default.
           *
           * The ambiguity that mode exists for is "several notes at the HIGHEST rank", not "several
           * notes". So a named winner short-circuits unconditionally, including when it turns out
           * there is nothing to move because the winner already holds the attachment (issue #73):
           * an unambiguous collect must stay as quiet as a singly-referenced one.
           */
          const priorityWinnerNotePath = this.noteOwnerResolver.pickOwnerNotePath(backlinksSorted);
          if (priorityWinnerNotePath) {
            const priorityResult = await this.prepareAttachmentToMoveForNote({
              actionContext: ActionContext.CollectAttachments,
              attachmentMoveResult,
              newNotePath: priorityWinnerNotePath,
              reference: link,
              sequenceNumberByAttachmentPath
            });
            params.abortSignal.throwIfAborted();
            if (priorityResult) {
              // eslint-disable-next-line require-atomic-updates -- Matches how the surrounding code reassigns this; a single note's links are collected in sequence.
              attachmentMoveResult = priorityResult;
              this.consoleDebugComponent.consoleDebug(
                attachmentMoveResult.newAttachmentPath
                  ? `Collecting attachment ${attachmentMoveResult.oldAttachmentPath} into ${priorityWinnerNotePath} as the highest-priority referencing note.`
                  : `Leaving attachment ${attachmentMoveResult.oldAttachmentPath} where it is,`
                    + ` as the highest-priority referencing note ${priorityWinnerNotePath} already holds it.`
              );
              await registerMoveAttachment();
              params.abortSignal.throwIfAborted();

              /*
               * The list settling the ownership does not mean the user can see who won. Collecting
               * from a note the list ranked below the others hands the attachment away in silence, so
               * name the notes that outrank this one (issue #75). Both branches of the message above
               * report it: an attachment the winner already holds is the reporter's own case.
               *
               * Every note ranked above the collected one is named, not only the winner, because the
               * question being answered is "who outranks me?" rather than "who won?".
               */
              const higherPriorityNotePaths = params.context.isSingleNoteRun
                ? this.noteOwnerResolver.filterHigherPriorityNotePaths(backlinksSorted, params.note.path)
                : [];
              if (higherPriorityNotePaths.length > 0) {
                // The log names exactly the notes the notice does, so the two can never disagree.
                const higherPriorityNotePathsString = higherPriorityNotePaths.map((notePath) => `- ${notePath}`).join('\n');
                this.consoleDebugComponent.consoleDebug(
                  `Attachment ${attachmentMoveResult.oldAttachmentPath} is also referenced by notes ranked above ${params.note.path}:\n${higherPriorityNotePathsString}`
                );
                pluginNoticeComponent.showNotice(
                  await this.buildHigherPriorityNotesNoticeMessage(attachmentMoveResult.oldAttachmentPath, higherPriorityNotePaths),
                  // One run can report several attachments, so none replaces another.
                  { mode: PluginNoticeMode.Separate }
                );
                params.abortSignal.throwIfAborted();
              }
            } else {
              // The winner is settled either way; the attachment itself is what went missing.
              console.warn(`Skipping collecting attachment ${attachmentMoveResult.oldAttachmentPath} as it could not be resolved.`);
            }
            continue;
          }

          // Reaching here means the list named nobody, so there is always a reason to report.
          const noPriorityWinnerReason = this.noteOwnerResolver.findNoPriorityWinnerReason(backlinksSorted);

          /*
           * The DECISION above is made over every referencing note; only the REPORT below narrows.
           * The notes tying for the best rank are the whole of the ambiguity, so a note the list
           * ranked beneath them cannot resolve anything and is left out of both the dialog and the
           * log (issue #74). When the list decides nothing — empty, or matching no note — every note
           * ties and the list is unchanged.
           */
          const topRankBacklinks = this.noteOwnerResolver.filterTopRankNotePaths(backlinksSorted);
          const backlinksString = topRankBacklinks.map((backlink) => `- ${backlink}`).join('\n');

          async function shouldCollectWithMode(
            collectAttachmentUsedByMultipleNotesMode: CollectAttachmentUsedByMultipleNotesMode
          ): Promise<boolean> {
            params.abortSignal.throwIfAborted();
            let result = ensureNonNullable(attachmentMoveResult);

            switch (collectAttachmentUsedByMultipleNotesMode) {
              case CollectAttachmentUsedByMultipleNotesMode.Cancel: {
                console.error(
                  `Cancelling collecting attachments, as attachment ${result.oldAttachmentPath} is referenced by multiple notes.\n${backlinksString}`
                );
                if (pluginSettingsComponent.settings.collectAttachmentUsedByMultipleNotesMode === CollectAttachmentUsedByMultipleNotesMode.Cancel) {
                  await selectMode({
                    app,
                    attachmentPath: result.oldAttachmentPath,
                    backlinks: topRankBacklinks,
                    isCancelMode: true,
                    noPriorityWinnerReason
                  });
                }
                // eslint-disable-next-line require-atomic-updates -- Cannot avoid.
                params.context.isAborted = true;
                return false;
              }
              case CollectAttachmentUsedByMultipleNotesMode.Copy: {
                if (!result.newAttachmentPath) {
                  alreadyInPlaceAttachmentPaths.add(result.oldAttachmentPath);
                  console.warn(`Skipping collecting attachment ${result.oldAttachmentPath} as it is already in the destination folder.`);
                  return false;
                }
                if (result.unitFolderPath) {
                  // Copying the lone file out of a unit folder produces exactly the broken attachment
                  // the unit designation exists to prevent, and copying the whole tree behind the
                  // other notes' backs is worse. Leave it where every note can still reach it.
                  console.warn(
                    `Skipping collecting attachment ${result.oldAttachmentPath} as it belongs to the attachment unit folder ${result.unitFolderPath}`
                      + ` and is referenced by multiple notes.\n${backlinksString}`
                  );
                  pluginNoticeComponent.showNotice(t(($) => $.notice.attachmentUnitFolderUsedByMultipleNotes, {
                    attachmentPath: result.oldAttachmentPath,
                    unitFolderPath: result.unitFolderPath
                  }));
                  return false;
                }
                /*
                 * A destination already holding the same bytes is that copy, made earlier (discussion #96). The
                 * other notes still use the original, so it stays; this note is simply pointed at the copy.
                 */
                const identicalFile = await findIdenticalAttachmentFile({
                  app,
                  attachmentPathOrFile: result.oldAttachmentPath,
                  destinationPath: result.newAttachmentPath,
                  pluginSettingsComponent
                });
                // eslint-disable-next-line require-atomic-updates -- Ignore possible race condition.
                result = {
                  ...result,
                  newAttachmentPath: await copyWithSidecars({
                    app,
                    existingFile: identicalFile,
                    extensions: pluginSettingsComponent.settings.sidecarExtensions,
                    newPath: result.newAttachmentPath,
                    oldPathOrFile: result.oldAttachmentPath
                  })
                };
                const copiedAttachmentPath = ensureNonNullable(result.newAttachmentPath);
                // A file that was already there has a history of its own.
                if (!identicalFile) {
                  attachmentPathManager.originalAttachmentNamesComponent.rememberFormerName({
                    fileName: basename(result.oldAttachmentPath),
                    newPath: copiedAttachmentPath,
                    oldPath: result.oldAttachmentPath
                  });
                }
                movedAttachments.set(result.oldAttachmentPath, {
                  newAttachmentPath: copiedAttachmentPath,
                  wasCopied: true
                });
                await editReferences({
                  app,
                  pathOrFile: params.note,
                  pluginNoticeComponent,
                  referenceConverter: (link2): MaybeReturn<string> => {
                    const linkFile = extractReferenceFile({
                      app,
                      reference: link2,
                      sourcePathOrFile: params.note
                    });
                    return linkFile?.path === result.oldAttachmentPath
                      ? updateLink({
                        app,
                        newSourcePathOrFile: params.note,
                        newTargetPathOrFile: ensureNonNullable(result.newAttachmentPath),
                        oldSourcePathOrFile: params.note,
                        oldTargetPathOrFile: result.oldAttachmentPath,
                        reference: link2,
                        shouldUpdateFileNameAlias: shouldLinkTextFollowGeneratedName(pluginSettingsComponent.settings)
                      })
                      : undefined;
                  },
                  resourceLockComponent
                });
                break;
              }
              case CollectAttachmentUsedByMultipleNotesMode.Move: {
                if (!result.newAttachmentPath) {
                  alreadyInPlaceAttachmentPaths.add(result.oldAttachmentPath);
                  console.warn(`Skipping collecting attachment ${result.oldAttachmentPath} as it is already in the destination folder.`);
                  return false;
                }
                await registerMoveAttachment();
                params.abortSignal.throwIfAborted();
                break;
              }
              case CollectAttachmentUsedByMultipleNotesMode.Prompt: {
                const { mode, shouldUseSameActionForOtherProblematicAttachments } = await selectMode({
                  app,
                  attachmentPath: result.oldAttachmentPath,
                  backlinks: topRankBacklinks,
                  noPriorityWinnerReason
                });
                if (shouldUseSameActionForOtherProblematicAttachments) {
                  // eslint-disable-next-line require-atomic-updates -- Cannot avoid.
                  params.context.collectAttachmentUsedByMultipleNotesMode = mode;
                }
                // eslint-disable-next-line unicorn/no-useless-recursion -- A single re-dispatch after the user picks a mode in the modal; a loop would obscure the switch.
                return shouldCollectWithMode(mode);
              }
              case CollectAttachmentUsedByMultipleNotesMode.Skip: {
                console.warn(
                  `Skipping collecting attachment ${result.oldAttachmentPath} as it is referenced by multiple notes.\n${backlinksString}`
                );
                return false;
              }
              default: {
                throw new Error(
                  `Unknown collect attachment used by multiple notes mode: ${pluginSettingsComponent.settings.collectAttachmentUsedByMultipleNotesMode}`
                );
              }
            }

            return true;
          }

          if (
            !await shouldCollectWithMode(
              params.context.collectAttachmentUsedByMultipleNotesMode ?? pluginSettingsComponent.settings.collectAttachmentUsedByMultipleNotesMode
            )
          ) {
            params.abortSignal.throwIfAborted();
            continue;
          }
        } else {
          params.abortSignal.throwIfAborted();
          this.reportAttachmentAlreadyInPlace(attachmentMoveResult, alreadyInPlaceAttachmentPaths);
          await registerMoveAttachment();
          params.abortSignal.throwIfAborted();
        }

        async function registerMoveAttachment(): Promise<void> {
          params.abortSignal.throwIfAborted();
          if (!attachmentMoveResult?.newAttachmentPath) {
            return;
          }

          /*
           * When the attachment travels inside its unit folder, the folder VACATED is the unit folder's
           * own parent: the attachment's own parent is carried away with the tree and no longer exists
           * to be cleaned up, so recording it leaves the real parent unswept (issue #69).
           */
          oldParentFolderPaths.add(dirname(attachmentMoveResult.unitFolderPath ?? attachmentMoveResult.oldAttachmentPath));

          if (await didMergeIntoIdenticalFile(attachmentMoveResult, attachmentMoveResult.newAttachmentPath)) {
            return;
          }

          const newAttachmentPath = attachmentMoveResult.unitFolderPath
            ? await moveUnitFolder(attachmentMoveResult.unitFolderPath, attachmentMoveResult.oldAttachmentPath, attachmentMoveResult.newAttachmentPath)
            : await renameSafe({
              app,
              newPath: attachmentMoveResult.newAttachmentPath,
              oldPathOrAbstractFile: attachmentMoveResult.oldAttachmentPath
            });

          if (!newAttachmentPath) {
            return;
          }

          attachmentMoveResult = {
            ...attachmentMoveResult,
            newAttachmentPath
          };
          movedAttachments.set(attachmentMoveResult.oldAttachmentPath, {
            newAttachmentPath,
            wasCopied: false
          });
        }

        /**
         * Merges the attachment into a byte-identical file already at its destination, instead of moving it
         * beside that file under a duplicate-name suffix (discussion #96). A unit folder travels whole, so
         * none of its files is merged.
         *
         * The canvas being collected is left to {@link rewriteMovedCanvasReferences}, which rewrites it from
         * this run's snapshot of its references after the loop. Recorded as a copy, because Obsidian core
         * rewrites a canvas file node on a rename only, and nothing was renamed.
         */
        async function didMergeIntoIdenticalFile(result: AttachmentMoveResult, destinationPath: string): Promise<boolean> {
          const attachmentFile = app.vault.getFileByPath(result.oldAttachmentPath);
          if (result.unitFolderPath || !attachmentFile) {
            return false;
          }

          const identicalFile = await findIdenticalAttachmentFile({
            app,
            attachmentPathOrFile: attachmentFile,
            destinationPath,
            pluginSettingsComponent
          });
          if (!identicalFile) {
            return false;
          }

          await mergeIntoIdenticalAttachment({
            app,
            attachmentFile,
            identicalFile,
            pluginNoticeComponent,
            pluginSettingsComponent,
            resourceLockComponent,
            skippedCanvasPaths: new Set([params.note.path])
          });
          attachmentMoveResult = {
            ...result,
            newAttachmentPath: identicalFile.path
          };
          movedAttachments.set(result.oldAttachmentPath, {
            newAttachmentPath: identicalFile.path,
            wasCopied: true
          });
          return true;
        }

        /**
         * Moves the whole designated folder and reports where the linked attachment ended up inside
         * it. The folder lands in the note's attachment folder — the same folder the lone file would
         * have gone to — under its own name, so the tree's internal shape is untouched and the
         * relative links inside it keep working.
         */
        async function moveUnitFolder(unitFolderPath: string, oldAttachmentPath: string, plannedAttachmentPath: string): Promise<null | string> {
          const unitFolder = app.vault.getFolderByPath(unitFolderPath);
          if (!unitFolder) {
            console.warn(`Skipping collecting attachment ${oldAttachmentPath} as its attachment unit folder ${unitFolderPath} could not be resolved.`);
            return null;
          }

          const newUnitFolderPath = await renameSafe({
            app,
            newPath: join(dirname(plannedAttachmentPath), basename(unitFolderPath)),
            oldPathOrAbstractFile: unitFolder
          });
          movedUnitFolderPaths.set(unitFolderPath, newUnitFolderPath);

          // The whole tree moved, so the attachment is wherever it was inside it, only rebased.
          return rebasePathOntoFolder({
            newFolderPath: newUnitFolderPath,
            oldFolderPath: unitFolderPath,
            path: oldAttachmentPath
          });
        }
      }

      if (isCanvas) {
        await this.rewriteMovedCanvasReferences({
          abortSignal: params.abortSignal,
          canvasReferenceTargets,
          movedAttachments,
          note: params.note
        });
      }

      await cleanupEmptyFolders({
        app,
        emptyFolderBehavior: this.handedOverSettingsComponent.settings.emptyFolderBehavior,
        folderPaths: [...oldParentFolderPaths]
      });

      await this.networkImageDownloader.downloadNetworkImagesForNote(params.note);

      /*
       * A run that moved nothing reported itself only to the console, which is what made the command
       * read as inert (issue #81). The notice does not hide on click, because a message explaining an
       * absence of change, and naming a setting to check, is worth more than the few seconds an
       * ordinary notice lasts.
       */
      this.reportNothingCollected({
        alreadyInPlaceAttachmentPaths,
        context: params.context,
        examinedAttachmentPaths,
        notePath: params.note.path
      });
    } finally {
      hideCollectingNotice();
    }
  }

  private async collectAttachmentsInAbstractFilesImpl(abstractFiles: TAbstractFile[], abortSignal: AbortSignal): Promise<void> {
    abortSignal.throwIfAborted();
    const singleFile: null | TFile = abstractFiles.length === 1 && isFile(abstractFiles[0]) ? abstractFiles[0] : null;

    if (singleFile && this.handedOverSettingsComponent.isPathIgnored(singleFile.path)) {
      this.pluginNoticeComponent.showNotice(t(($) => $.notice.notePathIsIgnored));
      console.warn(`Cannot collect attachments in the note as note path is ignored: ${singleFile.path}.`);
      return;
    }

    const noteFiles = this.getNoteFilesToCollect(abstractFiles);

    /*
     * A folder or vault run shows its whole plan before anything moves, and the user applies or cancels it. A single
     * note keeps its one-step run: it never asked a confirm, and it is also the run `Collect attachments automatically`
     * makes on every save, where a dialog would interrupt typing.
     */
    if (!singleFile && !await this.confirmCollectPlan(abstractFiles, noteFiles, abortSignal)) {
      abortSignal.throwIfAborted();
      return;
    }
    this.consoleDebugComponent.consoleDebug(`Collect attachments in files:\n${abstractFiles.map((abstractFile) => abstractFile.path).join('\n')}`);
    const context: CollectAttachmentContext = { isSingleNoteRun: !!singleFile };
    const abortController = new AbortController();

    const combinedAbortSignal = abortSignalAny(abortController.signal, this.abortSignalComponent.abortSignal);

    await loop({
      abortSignal: combinedAbortSignal,
      buildNoticeMessage: ({ item, iterationString }) => t(($) => $.attachmentCollector.progressBar.message, { iterationString, noteFilePath: item.path }),
      items: noteFiles,
      pluginNoticeComponent: this.pluginNoticeComponent,
      processItem: async (noteFile) => {
        combinedAbortSignal.throwIfAborted();
        if (this.handedOverSettingsComponent.isPathIgnored(noteFile.path)) {
          console.warn(`Cannot collect attachments in the note as note path is ignored: ${noteFile.path}.`);
          return;
        }
        await this.collectAttachments({
          abortSignal: combinedAbortSignal,
          context,
          note: noteFile
        });
        combinedAbortSignal.throwIfAborted();
        if (context.isAborted) {
          abortController.abort();
        }
      },
      progressBarTitle: t(($) => $.attachmentCollector.progressBar.title),
      shouldContinueOnError: true,
      shouldShowProgressBar: true
    });
  }

  /**
   * Plans a folder or vault collect, shows the plan, and asks the user to apply it.
   *
   * @param abstractFiles - The folders and notes the user asked to collect.
   * @param noteFiles - The notes the collect would visit, in its order.
   * @param abortSignal - The abort signal.
   * @returns Whether the user applied the plan.
   */
  private async confirmCollectPlan(abstractFiles: readonly TAbstractFile[], noteFiles: readonly TFile[], abortSignal: AbortSignal): Promise<boolean> {
    const planningNotice = this.pluginNoticeComponent.showNotice(t(($) => $.attachmentCollector.plan.planningNotice, { count: noteFiles.length }), {
      isPermanent: true
    });
    let plan: CollectPlan;
    try {
      plan = await this.planCollectAttachments(noteFiles, abortSignal);
    } finally {
      planningNotice.hide();
    }

    this.consoleDebugComponent.consoleDebug('Collect plan:', plan);

    return await confirm({
      app: this.app,
      cancelButtonText: t(($) => $.obsidianLib.buttons.cancel),
      cssClasses: ['custom-attachment-location-collect-plan-modal'],
      message: buildCollectPlanMessage({
        abstractFilePaths: abstractFiles.map((abstractFile) => abstractFile.path),
        plan
      }),
      okButtonText: t(($) => $.buttons.applyPlan),
      title: createFragment((f) => {
        setIcon(f.createSpan(), 'lucide-alert-triangle');
        f.appendText(' ');
        f.appendText(t(($) => $.attachmentCollector.plan.title));
      })
    });
  }

  /**
   * Finds a note naming the attachment by a raw path the metadata cache does not index (issue #46), when
   * `shouldSkipCollectingAttachmentsReferencedByRawPath` is on.
   *
   * @param params - The attachment and the notes already known to link it.
   * @returns The first such note's path, or `null`.
   */
  private async findNoteReferencingByRawPath(params: AttachmentCollectorFindNoteReferencingByRawPathParams): Promise<null | string> {
    if (!this.pluginSettingsComponent.settings.shouldSkipCollectingAttachmentsReferencedByRawPath) {
      return null;
    }

    for (const noteFile of this.app.vault.getMarkdownFiles()) {
      params.abortSignal.throwIfAborted();
      // Notes with an indexed link to the attachment are already accounted for by the backlink-based checks.
      if (params.indexedBacklinkPaths.has(noteFile.path)) {
        continue;
      }

      const content = await retryOnFileSystemTimeout({
        abortSignal: params.abortSignal,
        operationFunction: () => this.app.vault.cachedRead(noteFile),
        operationName: `Read '${noteFile.path}'`
      });
      if (isReferencedByRawPath({ attachmentPath: params.attachmentPath, content })) {
        return noteFile.path;
      }
    }

    return null;
  }

  /**
   * The notes a collect over these files and folders visits, sorted by path.
   *
   * @param abstractFiles - The notes and folders.
   * @returns The notes, each once.
   */
  private getNoteFilesToCollect(abstractFiles: readonly TAbstractFile[]): TFile[] {
    const noteFilesSet = new Set<TFile>();

    for (const abstractFile of abstractFiles) {
      if (isFile(abstractFile) && isNote(abstractFile)) {
        noteFilesSet.add(abstractFile);
      }

      if (isFolder(abstractFile)) {
        Vault.recurseChildren(abstractFile, (child) => {
          if (isFile(child) && isNote(child)) {
            noteFilesSet.add(child);
          }
        });
      }
    }

    const noteFiles = [...noteFilesSet];
    noteFiles.sort((a, b) => a.path.localeCompare(b.path));
    return noteFiles;
  }

  /**
   * Whether this attachment has to go through the multiple-notes mode at all.
   *
   * Two independent reasons to say no, and they are different axes on purpose. The backlink count has already had
   * the excluded NOTES filtered out of it by the caller — notes that do not count as a second referrer. This adds
   * the other half: a file type the user has declared deliberately shared never asks the question, however many
   * notes reference it (issue #80). Exempt, it takes the same branch a singly-referenced attachment takes —
   * collected, with Obsidian rewriting every note that points at it.
   *
   * A method of its own rather than a second operand in the caller's `if`, because `collectAttachments` sits on the
   * complexity ceiling and this keeps the reason for each half readable.
   *
   * @param attachmentPath - The vault-relative path of the attachment being collected.
   * @param relevantBacklinkCount - How many notes still count as referring to it.
   * @returns `true` when the configured multiple-notes mode should run.
   */
  private needsMultipleNotesHandling(attachmentPath: string, relevantBacklinkCount: number): boolean {
    return !this.pluginSettingsComponent.settings.isExtensionExcludedFromMultipleNotesCheck(attachmentPath) && relevantBacklinkCount > 1;
  }

  /**
   * Plans one reference of a note the way {@link collectAttachments} would collect it, writing nothing.
   *
   * It follows the collect's decisions in its order: unresolved and ignored attachments yield no entry (the collect
   * says nothing to the user about them either), then exclusion, raw paths, the priority list and the multiple-notes
   * mode. A unit folder is planned as the whole folder, and recorded in `movedUnitFolderPaths` so the folder's other
   * attachments add nothing, as they add nothing to the collect.
   *
   * @param params - The reference and the plan's running state.
   * @returns The entry, or `null` when the collect would pass the reference by.
   */
  private async planAttachment(params: AttachmentCollectorPlanAttachmentParams): Promise<CollectPlanEntry | null> {
    const settings = this.pluginSettingsComponent.settings;
    const moveResult = await this.prepareAttachmentToMove({
      actionContext: ActionContext.PlanCollectAttachments,
      movedUnitFolderPaths: params.movedUnitFolderPaths,
      newNotePath: params.note.path,
      oldAttachmentPaths: params.oldAttachmentPaths,
      oldNotePath: params.note.path,
      reference: params.reference,
      sequenceNumberByAttachmentPath: params.sequenceNumberByAttachmentPath
    });
    params.abortSignal.throwIfAborted();
    if (!moveResult) {
      return null;
    }

    if (settings.isExcludedFromAttachmentCollecting(moveResult.oldAttachmentPath)) {
      return createSkippedCollectPlanEntry({ attachmentPath: moveResult.oldAttachmentPath, notePath: params.note.path, skipReason: CollectPlanSkipReason.Excluded });
    }

    const backlinks = await getBacklinksForFileSafe({
      app: this.app,
      pathOrFile: moveResult.oldAttachmentPath,
      timeoutInMilliseconds: settings.getTimeoutInMilliseconds()
    });
    params.abortSignal.throwIfAborted();

    if (settings.shouldSkipCollectingAttachmentsReferencedByRawPath) {
      const rawPathNotePath = await this.findNoteReferencingByRawPath({
        abortSignal: params.abortSignal,
        attachmentPath: moveResult.oldAttachmentPath,
        indexedBacklinkPaths: new Set(backlinks.keys())
      });
      if (rawPathNotePath !== null) {
        return createSkippedCollectPlanEntry({ attachmentPath: moveResult.oldAttachmentPath, notePath: params.note.path, skipReason: CollectPlanSkipReason.RawPath });
      }
    }

    const relevantBacklinks = backlinks.keys().filter((backlink) => !settings.isExcludedFromMultipleNotesCheck(backlink));
    if (!this.needsMultipleNotesHandling(moveResult.oldAttachmentPath, relevantBacklinks.length)) {
      return this.planMove({ movedUnitFolderPaths: params.movedUnitFolderPaths, moveResult, notePath: params.note.path, ownerNotePath: null });
    }

    const backlinksSorted = relevantBacklinks.sort((a, b) => a.localeCompare(b));
    const priorityWinnerNotePath = this.noteOwnerResolver.pickOwnerNotePath(backlinksSorted);
    if (priorityWinnerNotePath) {
      const priorityResult = await this.prepareAttachmentToMoveForNote({
        actionContext: ActionContext.PlanCollectAttachments,
        attachmentMoveResult: moveResult,
        newNotePath: priorityWinnerNotePath,
        reference: params.reference,
        sequenceNumberByAttachmentPath: params.sequenceNumberByAttachmentPath
      });
      params.abortSignal.throwIfAborted();
      if (!priorityResult) {
        return null;
      }
      return this.planMove({
        movedUnitFolderPaths: params.movedUnitFolderPaths,
        moveResult: priorityResult,
        notePath: params.note.path,
        ownerNotePath: priorityWinnerNotePath === params.note.path ? null : priorityWinnerNotePath
      });
    }

    switch (settings.collectAttachmentUsedByMultipleNotesMode) {
      case CollectAttachmentUsedByMultipleNotesMode.Copy: {
        if (moveResult.unitFolderPath) {
          return createSkippedCollectPlanEntry({ attachmentPath: moveResult.oldAttachmentPath, notePath: params.note.path, skipReason: CollectPlanSkipReason.UnitFolderShared });
        }
        if (!moveResult.newAttachmentPath) {
          return this.planMove({ movedUnitFolderPaths: params.movedUnitFolderPaths, moveResult, notePath: params.note.path, ownerNotePath: null });
        }
        return {
          attachmentPath: moveResult.oldAttachmentPath,
          isUnitFolder: false,
          kind: CollectPlanEntryKind.Copy,
          notePath: params.note.path,
          ownerNotePath: null,
          skipReason: null,
          targetPath: moveResult.newAttachmentPath
        };
      }
      case CollectAttachmentUsedByMultipleNotesMode.Move: {
        return this.planMove({ movedUnitFolderPaths: params.movedUnitFolderPaths, moveResult, notePath: params.note.path, ownerNotePath: null });
      }
      case CollectAttachmentUsedByMultipleNotesMode.Skip: {
        return createSkippedCollectPlanEntry({ attachmentPath: moveResult.oldAttachmentPath, notePath: params.note.path, skipReason: CollectPlanSkipReason.Shared });
      }
      default: {
        // `Prompt` and `Cancel` both decide when the collect reaches the attachment, so the plan cannot.
        return {
          attachmentPath: moveResult.oldAttachmentPath,
          isUnitFolder: false,
          kind: CollectPlanEntryKind.Shared,
          notePath: params.note.path,
          ownerNotePath: null,
          skipReason: null,
          targetPath: moveResult.newAttachmentPath
        };
      }
    }
  }

  /**
   * Plans a folder or vault collect without writing anything: every note the collect would visit, in its order.
   *
   * @param noteFiles - The notes, sorted as the collect sorts them.
   * @param abortSignal - The abort signal.
   * @returns The plan.
   */
  private async planCollectAttachments(noteFiles: readonly TFile[], abortSignal: AbortSignal): Promise<CollectPlan> {
    const entries: CollectPlanEntry[] = [];
    const movedUnitFolderPaths = new Map<string, string>();

    for (const note of noteFiles) {
      abortSignal.throwIfAborted();
      if (this.handedOverSettingsComponent.isPathIgnored(note.path)) {
        continue;
      }

      const cache = await getCacheSafe(this.app, note);
      abortSignal.throwIfAborted();
      if (!cache) {
        continue;
      }

      const references = isCanvasFile(note) ? await getCanvasReferences(this.app, note) : getReferences({ cache });
      const sequenceNumberByAttachmentPath = await this.attachmentPathManager.getSequenceNumberMap(note.path);
      abortSignal.throwIfAborted();
      const oldAttachmentPaths = new Set<string>();

      for (const reference of references) {
        const entry = await this.planAttachment({
          abortSignal,
          movedUnitFolderPaths,
          note,
          oldAttachmentPaths,
          reference,
          sequenceNumberByAttachmentPath
        });
        if (entry) {
          entries.push(entry);
        }
      }
    }

    const uniqueEntries = removeRepeatedCollectPlanEntries(entries);
    return {
      conflicts: findCollectPlanConflicts(uniqueEntries, (path) => this.app.vault.getAbstractFileByPath(path) !== null),
      entries: uniqueEntries
    };
  }

  /**
   * Plans an attachment the collect moves: kept, merged into an identical file, moved or renamed, or carried inside
   * its unit folder.
   *
   * @param params - The move result and who it is collected for.
   * @returns The entry.
   */
  private async planMove(params: AttachmentCollectorPlanMoveParams): Promise<CollectPlanEntry> {
    const { moveResult } = params;
    const base = {
      notePath: params.notePath,
      ownerNotePath: params.ownerNotePath,
      skipReason: null
    };

    if (!moveResult.newAttachmentPath) {
      return { ...base, attachmentPath: moveResult.oldAttachmentPath, isUnitFolder: false, kind: CollectPlanEntryKind.Keep, targetPath: null };
    }

    if (moveResult.unitFolderPath) {
      const targetPath = join(dirname(moveResult.newAttachmentPath), basename(moveResult.unitFolderPath));
      params.movedUnitFolderPaths.set(moveResult.unitFolderPath, targetPath);
      return {
        ...base,
        attachmentPath: moveResult.unitFolderPath,
        isUnitFolder: true,
        kind: classifyCollectMove(moveResult.unitFolderPath, targetPath),
        targetPath
      };
    }

    const identicalFile = await findIdenticalAttachmentFile({
      app: this.app,
      attachmentPathOrFile: moveResult.oldAttachmentPath,
      destinationPath: moveResult.newAttachmentPath,
      pluginSettingsComponent: this.pluginSettingsComponent
    });
    if (identicalFile) {
      return { ...base, attachmentPath: moveResult.oldAttachmentPath, isUnitFolder: false, kind: CollectPlanEntryKind.Merge, targetPath: identicalFile.path };
    }

    return {
      ...base,
      attachmentPath: moveResult.oldAttachmentPath,
      isUnitFolder: false,
      kind: classifyCollectMove(moveResult.oldAttachmentPath, moveResult.newAttachmentPath),
      targetPath: moveResult.newAttachmentPath
    };
  }

  private async prepareAttachmentToMove(params: AttachmentCollectorPrepareAttachmentToMoveParams): Promise<AttachmentMoveResult | null> {
    const oldAttachmentFile = extractReferenceFile({
      app: this.app,
      reference: params.reference,
      shouldAllowNonExistingFile: true,
      sourcePathOrFile: params.oldNotePath
    });

    if (!oldAttachmentFile || this.pluginSettingsComponent.isNoteEx(oldAttachmentFile) || this.handedOverSettingsComponent.isPathIgnored(oldAttachmentFile.path) || params.oldAttachmentPaths.has(oldAttachmentFile.path)) {
      return null;
    }

    params.oldAttachmentPaths.add(oldAttachmentFile.path);

    // An earlier link in this same note may have already carried this attachment away inside its unit
    // folder. The link snapshot still names the old path, so without this the file reads as
    // unresolvable and would be reported as a broken link rather than as work already done.
    for (const movedUnitFolderPath of params.movedUnitFolderPaths.keys()) {
      if (oldAttachmentFile.path.startsWith(`${movedUnitFolderPath}/`)) {
        return null;
      }
    }

    if (oldAttachmentFile.deleted) {
      console.warn(`Skipping collecting attachment ${params.reference.link} as it could not be resolved.`);
      return null;
    }

    const newAttachmentPath = await this.attachmentPathManager.getProperAttachmentPath({
      actionContext: params.actionContext,
      attachmentFile: oldAttachmentFile,
      noteFilePath: params.newNotePath,
      reference: params.reference,
      sequenceNumber: params.sequenceNumberByAttachmentPath.get(oldAttachmentFile.path) ?? 0
    });

    return {
      newAttachmentPath,
      oldAttachmentPath: oldAttachmentFile.path,
      /*
       * Read back through the published designation rather than straight off the settings, so the
       * collecting commands and the plugin that owns the delete interception decide from one answer.
       * Two plugins deciding separately what a single attachment is would leave a folder kept whole
       * by one and torn apart by the other.
       */
      unitFolderPath: findAttachmentUnitFolderPath({
        app: this.app,
        attachmentPath: oldAttachmentFile.path
      })
    };
  }

  /**
   * Recomputes where an attachment belongs when a note other than the one being collected has won it
   * on priority. Only the destination changes; the attachment and its unit folder are untouched.
   *
   * A `null` RESULT means the attachment file itself could not be resolved — the only real failure
   * here. A null `newAttachmentPath` inside the result is not one: it says the winner already holds
   * the attachment, so the collect is done rather than stuck. Conflating the two is what made an
   * unambiguous collect report the shared-attachment ambiguity (issue #73).
   */
  private async prepareAttachmentToMoveForNote(params: AttachmentCollectorPrepareAttachmentToMoveForNoteParams): Promise<AttachmentMoveResult | null> {
    const attachmentFile = this.app.vault.getFileByPath(params.attachmentMoveResult.oldAttachmentPath);
    if (!attachmentFile) {
      return null;
    }

    const newAttachmentPath = await this.attachmentPathManager.getProperAttachmentPath({
      actionContext: params.actionContext,
      attachmentFile,
      noteFilePath: params.newNotePath,
      reference: params.reference,
      sequenceNumber: params.sequenceNumberByAttachmentPath.get(attachmentFile.path) ?? 0
    });

    return {
      ...params.attachmentMoveResult,
      newAttachmentPath
    };
  }

  /**
   * Records, and reports to the console, an attachment left exactly where it already was.
   *
   * The singly-referenced path used to say NOTHING here - not even a console line, while both
   * multiple-notes branches warned (issue #81). It is the commonest attachment of all, so a user
   * reading the console to find out why the command did nothing met the one case that had never
   * reported itself.
   *
   * @param result - The attachment's move result; a null `newAttachmentPath` is what says it stays.
   * @param alreadyInPlaceAttachmentPaths - The run's set of attachments left where they were.
   */
  private reportAttachmentAlreadyInPlace(result: AttachmentMoveResult, alreadyInPlaceAttachmentPaths: Set<string>): void {
    if (result.newAttachmentPath) {
      return;
    }

    alreadyInPlaceAttachmentPaths.add(result.oldAttachmentPath);
    console.warn(`Skipping collecting attachment ${result.oldAttachmentPath} as it is already in the destination folder.`);
  }

  /**
   * Tells the user a finished run collected nothing, when that is the whole story (issue #81).
   *
   * Reported only when EVERY attachment the note examined was left exactly where it already was, and
   * only for a run the user singled this note out for - the same reasoning every other per-note
   * report here follows, see {@link CollectAttachmentContext.isSingleNoteRun}. Any other skip reason
   * - excluded from collecting, referenced by a raw path, shared with several notes, handed to a
   * higher-priority one - leaves the two sets different sizes, and a message claiming everything is
   * already in place would then be false; each of those reasons reports itself anyway. A note holding
   * no attachment at all says nothing either: there the command found none rather than declining to
   * move one.
   *
   * @param params - The parameters.
   */
  private reportNothingCollected(params: AttachmentCollectorReportNothingCollectedParams): void {
    if (!params.context.isSingleNoteRun || params.alreadyInPlaceAttachmentPaths.size === 0 || params.alreadyInPlaceAttachmentPaths.size !== params.examinedAttachmentPaths.size) {
      return;
    }

    this.pluginNoticeComponent.showNotice(this.buildNothingToCollectNoticeMessage(params.notePath));
  }

  private async rewriteMovedCanvasReferences(params: AttachmentCollectorRewriteMovedCanvasReferencesParams): Promise<void> {
    // Rewrite every canvas reference pointing to a moved attachment.
    // Text-node embeds always need rewriting (Obsidian core never touches them).
    // File-node props need it only for copies (moves are rewritten by Obsidian core).
    const changes: FileChange[] = [];
    for (const { oldTargetPath, reference } of params.canvasReferenceTargets) {
      if (oldTargetPath === undefined) {
        continue;
      }

      const moved = params.movedAttachments.get(oldTargetPath);
      if (!moved) {
        continue;
      }

      if (isCanvasTextNodeReference(reference)) {
        const newContent = updateLink({
          app: this.app,
          newSourcePathOrFile: params.note,
          newTargetPathOrFile: moved.newAttachmentPath,
          oldSourcePathOrFile: params.note,
          oldTargetPathOrFile: oldTargetPath,
          reference: reference.originalReference,
          shouldUpdateFileNameAlias: shouldLinkTextFollowGeneratedName(this.pluginSettingsComponent.settings)
        });
        changes.push(referenceToFileChange(reference, newContent));
      } else if (moved.wasCopied) {
        // Canvas file-node prop: Obsidian core rewrites it on rename (move) but not on copy.
        changes.push(referenceToFileChange(reference, moved.newAttachmentPath));
      }
    }

    if (changes.length === 0) {
      return;
    }

    await applyFileChanges({
      app: this.app,
      changesProvider: changes,
      pathOrFile: params.note,
      pluginNoticeComponent: this.pluginNoticeComponent,
      resourceLockComponent: this.resourceLockComponent
    });
    params.abortSignal.throwIfAborted();
  }

  /**
   * Opt-in safety net for issue #46: when enabled, scans every note's raw text for a non-indexed
   * reference to the attachment (e.g. another plugin's custom syntax or raw HTML). If one is found,
   * warns, shows a notice, and returns `true` so the caller skips relocating the attachment - erring
   * toward NOT moving, since a false positive merely leaves it un-collected while a false negative
   * could relocate a still-used attachment and lose it. Does NOT rewrite the non-standard reference.
   */
  /**
   * Shows the notice that stays up while a note is being collected.
   *
   * An automatic run shows none. It fires on every save of the note, so a permanent notice would flash on each
   * one, and the user did not ask for this run and is not waiting for it.
   *
   * @param context - The run's context.
   * @param notePath - The note being collected.
   * @returns What hides the notice again.
   */
  private showCollectingNotice(context: CollectAttachmentContext, notePath: string): () => void {
    if (context.isAutomaticRun) {
      return noop;
    }

    const notice = this.pluginNoticeComponent.showNotice(t(($) => $.notice.collectingAttachments, { noteFilePath: notePath }), {
      isPermanent: true
    });
    return () => {
      notice.hide();
    };
  }

  private async skipAttachmentReferencedByRawPath(params: AttachmentCollectorSkipAttachmentReferencedByRawPathParams): Promise<boolean> {
    const noteFilePath = await this.findNoteReferencingByRawPath(params);
    if (noteFilePath === null) {
      return false;
    }

    console.warn(
      `Skipping collecting attachment ${params.attachmentPath} as it is referenced by a raw path (not an indexed link) in ${noteFilePath}.`
    );
    this.pluginNoticeComponent.showNotice(t(($) => $.notice.attachmentReferencedByRawPath, {
      attachmentPath: params.attachmentPath,
      noteFilePath
    }));
    return true;
  }
}
