import { PathSettings } from '@mnaoumov/obsidian-lib/path-settings';
import { INFINITE_TIMEOUT } from '@mnaoumov/typescript-lib/abort-controller';
import { escapeRegExp } from '@mnaoumov/typescript-lib/reg-exp';

import type { MigratableSettings } from '../advanced-rename-and-delete-handler/advanced-rename-and-delete-handler.ts';
import type { NewAttachmentOperation } from '../attachment-saving/new-attachment-operation.ts';

import { DEFAULT_PLUGIN_DATA_FOLDER } from '../original-attachment-names/plugin-data-folder.ts';
import {
  ATTACHMENT_OPERATION_TEMPLATE_KEYS,
  AttachmentOperation,
  getAttachmentOperation
} from './attachment-operation.ts';

/**
 * The folder of the `A folder per note` preset, which the first-run notice names. It is also the default pattern, which
 * a fresh install does not use, because it follows Obsidian's own location.
 */
export const FOLDER_PER_NOTE_ATTACHMENT_FOLDER_PATH = './assets/{{noteFileName}}';

export const SAMPLE_CUSTOM_TOKENS = String.raw`registerCustomToken('foo', (ctx) => {
  const formatValue = ctx.format?.formatKey ?? 'defaultFormatValue';
  return ctx.noteFileName + ctx.app.appId + formatValue + ctx.obsidian.apiVersion;
});

registerCustomToken('bar', async (ctx) => {
  await sleep(100);
  const formatValue = ctx.format?.formatKey ?? 'defaultFormatValue';
  const filledTemplate = await ctx.fillTemplate('qux {{quux}} corge {{grault:{garply:\'waldo\'}}} fred');
  return ctx.noteFileName + ctx.app.appId + formatValue + ctx.obsidian.apiVersion + filledTemplate;
});`;

export enum AttachmentRenameMode {
  None = 'None',

  OnlyPastedImages = 'Only pasted images',
  // eslint-disable-next-line perfectionist/sort-enums -- Need to keep enum order.
  All = 'All'
}

export enum CollectAttachmentUsedByMultipleNotesMode {
  Cancel = 'Cancel',
  Copy = 'Copy',
  Move = 'Move',
  Prompt = 'Prompt',
  Skip = 'Skip'
}

export enum ConvertImagesToJpegMode {
  AllImages = 'All images',
  AllImagesExceptAlreadyJpegFiles = 'All images except already JPEG files',
  None = 'None',
  OnlyPastedClipboardPngImages = 'Only pasted clipboard PNG images'
}

export enum DefaultImageSizeDimension {
  Height = 'height',
  Width = 'width'
}

export enum MoveAttachmentToProperFolderUsedByMultipleNotesMode {
  Cancel = 'Cancel',
  CopyAll = 'CopyAll',
  Prompt = 'Prompt',
  Skip = 'Skip'
}

/**
 * Which attachments the vault sweep judges WITHOUT going through an owning note.
 *
 * The note-driven sweep reaches an attachment folder only through the note that owns it, so a folder whose
 * note is gone — removed by a sync client rather than by Obsidian, say — is never visited and its files sit
 * there forever. This mode adds a second, attachment-driven pass for exactly that case.
 *
 * The scope has to be NAMED rather than derived. `attachmentFolderPath` is a per-note template and cannot be
 * run backwards — `{{prompt}}` and `{{random}}` throw away the very value the folder name was built from, and
 * two notes can resolve to one folder — so there is no vault-wide attachment root to enumerate. See the file
 * comment of `note-owner-resolver.ts`, which settles the same point for the other direction.
 *
 * {@link None} is the default, because the two list modes delete files no note points at, which is a file
 * the user may be keeping deliberately.
 */
export enum OrphanAttachmentScanMode {
  EntireVault = 'Entire vault',
  ListedPaths = 'Listed paths',
  None = 'None'
}

/**
 * Which properties of a note the network image download reads image URLs from (issue #112).
 *
 * {@link Off} is the default: a property URL is often a page link (`source`, `url`) rather than an image, and
 * replacing a property value is a change the user should ask for.
 */
export enum PropertyImageDownloadsMode {
  AllProperties = 'All properties',
  Off = 'Off',
  OnlyListedProperties = 'Only listed properties'
}

/**
 * Which of the attachments OTHER plugins create get this plugin's folder and file-name templates applied.
 *
 * The two list modes are the two polarities issue #77 asks for: name the plugins it applies to, or name the
 * plugins it skips. They both need the creating plugin to be identified, which is best-effort — the id is
 * read off the call stack at the write, and no id is recovered for a file Obsidian core, a sync client or
 * raw `fs` wrote. An attachment whose creator cannot be identified is simply not a member of the list, so
 * {@link OnlyListedPlugins} leaves it alone and {@link AllExceptListedPlugins} renames it.
 */
export enum RenameAttachmentsCreatedByOtherPluginsMode {
  All = 'All',
  AllExceptListedPlugins = 'All except listed plugins',
  None = 'None',
  OnlyListedPlugins = 'Only listed plugins'
}

export class PluginSettings {
  public attachmentFolderPath = FOLDER_PER_NOTE_ATTACHMENT_FOLDER_PATH;
  public attachmentRenameMode: AttachmentRenameMode = AttachmentRenameMode.OnlyPastedImages;
  public collectAttachmentUsedByMultipleNotesMode: CollectAttachmentUsedByMultipleNotesMode = CollectAttachmentUsedByMultipleNotesMode.Skip;
  public collectedAttachmentFileName = '';

  /**
   * Where the `Collect attachments` commands put an attachment, when that is not where a NEW attachment goes.
   *
   * The folder twin of {@link collectedAttachmentFileName}, and empty means the same thing there as here:
   * fall back to the setting that governs new attachments, so a user who never opens this sees the behavior
   * they always had. The two destinations are decoupled for the export workflow issue #78 describes — a
   * shared `_Attachments` folder while a note is being worked on, and a portable `./{{noteFileName}}.assets`
   * beside the note once it is collected for export — which until now needed the one setting flipped before
   * each export and flipped back afterwards.
   *
   * Only the collecting commands read it. `Move attachment to proper folder` deliberately keeps
   * {@link attachmentFolderPath}: it answers where an attachment BELONGS, which is the new-attachment
   * location by definition.
   */
  public collectedAttachmentFolderPath = '';

  public convertImagesToJpegMode: ConvertImagesToJpegMode = ConvertImagesToJpegMode.None;
  public defaultImageSize = '';
  public defaultImageSizeDimension: DefaultImageSizeDimension = DefaultImageSizeDimension.Width;
  /**
   * The file name template for a downloaded network image, from a note body or a property. Empty means
   * {@link generatedAttachmentFileName}. See {@link getNewAttachmentFileName}.
   */
  public downloadedNetworkImageAttachmentFileName = '';

  /**
   * The folder template for a downloaded network image. Empty means the default folder. See {@link getNewAttachmentFolderPath}.
   */
  public downloadedNetworkImageAttachmentFolderPath = '';

  public downloadNetworkImages = false;

  /**
   * The file name template for a file dropped into a note, a canvas, the file explorer or a base. Empty means
   * {@link generatedAttachmentFileName}. See {@link getNewAttachmentFileName}.
   */
  public droppedFileAttachmentFileName = '';

  /**
   * The folder template for a dropped file. Empty means the default folder. See {@link getNewAttachmentFolderPath}.
   */
  public droppedFileAttachmentFolderPath = '';

  public duplicateNameSeparator = ' ';

  /**
   * Attachment file types that are SHARED on purpose, so the multiple-notes check never runs for them.
   *
   * The file-type twin of {@link excludePathsFromMultipleNotesCheck}, which answers the other axis: that one names
   * the NOTES that do not count as a second referrer, this one names the ATTACHMENTS that are expected to have
   * several (issue #80 — the reporter's `.af` files, which every note in a project points at by design). Without it
   * the only way to stop the prompt is to list every note, which is the whole vault.
   *
   * A plain array rather than the {@link PathSettings} pair the path lists use: an extension has nothing to
   * prefix-match and no include half, the same reasoning as {@link otherPluginIdsForAttachmentRename}. Matching is
   * done by {@link isExtensionExcludedFromMultipleNotesCheck}, which spells out the normalization.
   *
   * Read by the two commands that RELOCATE — `Collect attachments` and `Move attachment to proper folder` — and
   * deliberately NOT by `Delete unused attachments`. There the same question is asked in the opposite polarity: the
   * remover uses the multiple-notes exclusion to DROP notes from an attachment's backlink set, and an attachment
   * with nothing left in that set is trashed. Honoring an extension list there would delete exactly the shared files
   * this setting exists to leave alone, so the asymmetry is deliberate rather than an oversight.
   */
  public excludeExtensionsFromMultipleNotesCheck: string[] = [];

  public generatedAttachmentFileName = 'file-{{date:{momentJsFormat:\'YYYYMMDDHHmmssSSS\'}}}';

  public insertedLinkText = '';

  // eslint-disable-next-line no-magic-numbers -- Magic numbers are OK in settings.
  public jpegQuality = 0.8;

  /**
   * The name pattern the `Rename attachments in current note` command gives each attachment of the note.
   *
   * Empty means {@link generatedAttachmentFileName}, the name a new attachment would get, which is what makes the
   * command useful with no configuration: it renames attachments that kept a pasted or dropped name to the generated
   * one. Only the name changes; the attachment stays in its folder.
   */
  public manuallyRenamedAttachmentFileName = '';

  public markdownUrlFormat = '';

  public moveAttachmentToProperFolderUsedByMultipleNotesMode: MoveAttachmentToProperFolderUsedByMultipleNotesMode = MoveAttachmentToProperFolderUsedByMultipleNotesMode.CopyAll;
  // eslint-disable-next-line no-magic-numbers -- Magic numbers are OK in settings.
  public networkImageDownloadTimeoutInSeconds = 30;
  public orphanAttachmentScanMode: OrphanAttachmentScanMode = OrphanAttachmentScanMode.None;

  /**
   * The file name template for a new attachment saved with no paste or drop: another plugin, or a core feature such
   * as the audio recorder. Empty means {@link generatedAttachmentFileName}.
   */
  public otherNewAttachmentFileName = '';

  /**
   * The folder template for a new attachment saved with no paste or drop. Empty means the default folder.
   */
  public otherNewAttachmentFolderPath = '';

  /**
   * The plugin ids the two list modes of {@link renameAttachmentsCreatedByOtherPluginsMode} are scoped to.
   *
   * Ids, not paths — a plain array rather than the {@link PathSettings} pair the path lists use, since
   * there is nothing here to match by prefix or regular expression. `readonly` so it binds straight to the
   * multi-select, whose value is a `readonly string[]`, with no converter pair in between.
   */
  public otherPluginIdsForAttachmentRename: readonly string[] = [];

  /**
   * The file name template for a pasted file that is not a screenshot. Empty means {@link generatedAttachmentFileName}.
   */
  public pastedFileAttachmentFileName = '';

  /**
   * The folder template for a pasted file that is not a screenshot. Empty means the default folder.
   */
  public pastedFileAttachmentFolderPath = '';

  /**
   * The file name template for a pasted screenshot. Empty means {@link generatedAttachmentFileName}.
   */
  public pastedImageAttachmentFileName = '';

  /**
   * The folder template for a pasted screenshot. Empty means the default folder.
   */
  public pastedImageAttachmentFolderPath = '';

  /**
  Static vault-relative transport parent; applied only through the explicit relocation action.
  */
  public pluginDataFolder = DEFAULT_PLUGIN_DATA_FOLDER;

  /**
   * The properties {@link PropertyImageDownloadsMode.AllProperties} leaves alone. Matched by exact property name.
   */
  public propertyImageDownloadsExcludedProperties: string[] = ['source', 'url'];

  /**
   * The properties {@link PropertyImageDownloadsMode.OnlyListedProperties} reads. Matched by exact property name.
   */
  public propertyImageDownloadsIncludedProperties: string[] = [];

  public propertyImageDownloadsMode: PropertyImageDownloadsMode = PropertyImageDownloadsMode.Off;

  /**
   * The rename/delete values this plugin held before 12.0.0, waiting to be offered to
   * `Advanced Rename and Delete Handler`.
   *
   * Non-`null` means an offer is still pending; `null` means there is nothing to offer, which is also what a
   * fresh install has. ONE nullable object rather than a flag plus values, so a fresh install can never be
   * told it has a migration waiting, and so a user who has not installed the other plugin yet does not lose
   * what they configured.
   */
  public proposedRenameDeleteSettings: MigratableSettings | null = null;

  public renameAttachmentsCreatedByOtherPluginsMode: RenameAttachmentsCreatedByOtherPluginsMode = RenameAttachmentsCreatedByOtherPluginsMode.None;

  public renamedAttachmentFileName = '';
  /**
   * Where screenshot tools leave the files they copy, so a paste of such a file counts as a pasted image.
   *
   * Consulted only while {@link shouldKeepNamesOfPastedNonScreenshotFiles} is on; otherwise every pasted image
   * file counts as pasted.
   *
   * Some screenshot tools put the capture on the clipboard as a FILE rather than as image data: PixPin with
   * `Copy images as files`, and the Windows 11 Snipping Tool, whose clipboard is backed by a file in its
   * `TempState\ScreenClip` folder. Obsidian keeps the name of a pasted file, so without this list such a capture
   * looks exactly like a real file copied in a file manager. A file written in the last minute counts as a
   * screenshot anyway (see `pasted-image-classifier.ts`), so this list is what catches one pasted later than that.
   *
   * Same vocabulary as the path settings, except that the paths are the operating system's, not the vault's: an
   * entry wrapped in `/` is a regular expression tested against the full path, and any other entry is a folder.
   * A plain array rather than a {@link PathSettings} pair, because it has no include half and must not be scoped to
   * the vault. Read by `isScreenshotFilePath`.
   */
  public screenshotFilePaths: string[] = [
    String.raw`/[\\/](?:PixPin|Snipaste)_[^\\/]*$/`,
    String.raw`/[\\/]Screenshot[^\\/]*$/`,
    String.raw`/[\\/]TempState[\\/]ScreenClip[\\/]/`,
    String.raw`/[\\/]AppData[\\/]Local[\\/]Temp[\\/]/`,
    String.raw`/^\/tmp\//`,
    String.raw`/^\/var\/folders\//`
  ];

  /**
  Whether a hidden transport parent is allowed for externally managed synchronization.
  */
  public shouldAllowHiddenPluginDataFolder = false;

  /**
   * Whether a note's attachments are collected each time the note changes, as if
   * `Collect attachments in current note` had been run on it.
   *
   * Off by default. Collecting moves files, and with this on it happens on every save of a note, without being
   * asked. It is the setting `Consistent Attachments and Links` offered before it handed collecting over to this
   * plugin, and it is migrated from there.
   */
  public shouldCollectAttachmentsAutomatically = false;

  /**
   * Whether each bulk command (collect, delete unused, move to proper folder, prune original names) is recorded as
   * its own git commit, so `git revert` undoes it. Desktop only, and only for a vault inside a git work tree.
   */
  public shouldCommitBulkOperations = false;

  /**
   * Whether an attachment moved onto a path already holding a byte-identical file is merged into that file
   * instead of being placed beside it under a duplicate-name suffix (discussion #96).
   *
   * On, every reference to the incoming attachment is repointed at the file already there, and the incoming
   * file goes to the trash. Different bytes, or a comparison that fails, keep the suffix. The match is by
   * CONTENT, never by name: several common setups resolve unrelated attachments to one name, so a name match
   * would silently point a note at a different image.
   *
   * Off by default, because it trashes a file.
   */
  public shouldDeduplicateIdenticalAttachments = false;

  /**
   * Whether a new attachment goes wherever Obsidian's own *Default location for new attachments* says.
   *
   * On, {@link attachmentFolderPath} is not consulted at all: the folder is Obsidian's setting, resolved the
   * way Obsidian resolves it, and Obsidian's setting page stays the one place that decides. It is kept rather
   * than cleared, so turning the mode off again restores the template the user had.
   *
   * A flag rather than a sentinel value inside the template, so a template can never be mistaken for the mode
   * and the mode can never destroy the template. Only the FOLDER follows Obsidian; the file-name settings
   * still apply. An explicit {@link collectedAttachmentFolderPath} still wins for the collecting commands, as
   * it does over the template.
   *
   * On by default since 13.0.0, so a fresh install changes nothing about where attachments land until the user
   * picks a pattern. The template default stays `./assets/{{noteFileName}}`, the default of every earlier
   * release, so a user whose attachments moved on the upgrade switches this off and has the old behavior back.
   */
  public shouldFollowObsidianAttachmentLocation = true;

  /**
   * Whether `Only pasted images` keeps the name of a pasted image FILE that does not look like a screenshot.
   *
   * Off, every image that is pasted counts as pasted, whether the clipboard held image data or a file. On, a
   * pasted file counts only when it was written in the last minute or matches {@link screenshotFilePaths}, so an
   * old image copied in a file manager keeps its name. Off by default: capture tools that copy as a
   * file are too many for any list to name, and on 15.1.0, where this was the only behavior, a capture from an
   * unlisted tool kept its own name (issue #97). A drop keeps its name either way.
   */
  public shouldKeepNamesOfPastedNonScreenshotFiles = false;

  public shouldPreserveImageMetadata = false;
  public shouldRenameCollectedAttachments = false;
  public shouldSkipCollectingAttachmentsReferencedByRawPath = false;

  /**
   * Whether a template that reads `{{originalAttachmentFileName}}` for an attachment with no recorded original warns
   * that the current name was used instead. One notice per operation, never one per file.
   */
  public shouldWarnWhenOriginalAttachmentNameIsUnknown = true;
  /**
  File types named after a base attachment. An empty list disables companion handling.
  */
  public sidecarExtensions: string[] = ['p7s', 'sig', 'asc', 'srt', 'vtt'];
  public specialCharacters = String.raw`#^[]|*\<>:?/"`;
  public specialCharactersReplacement = '-';
  // eslint-disable-next-line no-magic-numbers -- Magic numbers are OK in settings.
  public timeoutInSeconds = 5;
  public version = '';
  /**
   * Folders whose whole hierarchy travels as one attachment.
   *
   * Same vocabulary as the include / exclude path settings (`@mnaoumov/obsidian-lib/path-settings`), all
   * matched case-insensitively: a plain entry is a path from the vault root, an entry holding `*`, `?` or
   * `[` is a glob, and an entry shaped `/pattern/flags` is a regular expression. A glob with no `/` matches
   * a folder *name* wherever it appears, e.g. `*_files`.
   */
  public get attachmentUnitFolderPaths(): string[] {
    return this._attachmentUnitFolderPaths.excludePaths;
  }

  public set attachmentUnitFolderPaths(value: string[]) {
    this._attachmentUnitFolderPaths.excludePaths = value;
  }

  // eslint-disable-next-line unicorn/name-replacements -- `customTokensStr` is a persisted `data.json` settings key; renaming it would silently drop the user's custom tokens.
  public get customTokensStr(): string {
    return this._customTokensStr;
  }

  // eslint-disable-next-line unicorn/name-replacements -- `customTokensStr` is a persisted `data.json` settings key; renaming it would silently drop the user's custom tokens.
  public set customTokensStr(value: string) {
    // eslint-disable-next-line unicorn/name-replacements -- `customTokensStr` is a persisted `data.json` settings key; renaming it would silently drop the user's custom tokens.
    this._customTokensStr = value;
  }

  public get excludePathsFromAttachmentCollecting(): string[] {
    return this._attachmentCollectingPaths.excludePaths;
  }

  public set excludePathsFromAttachmentCollecting(value: string[]) {
    this._attachmentCollectingPaths.excludePaths = value;
  }

  public get excludePathsFromMultipleNotesCheck(): string[] {
    return this._multipleNotesCheckPaths.excludePaths;
  }

  public set excludePathsFromMultipleNotesCheck(value: string[]) {
    this._multipleNotesCheckPaths.excludePaths = value;
  }

  /**
   * The folders {@link OrphanAttachmentScanMode.ListedPaths} confines the attachment-driven pass to.
   *
   * Same vocabulary as {@link attachmentUnitFolderPaths}: a plain entry is a path from the vault root, a
   * glob that opens with a `**` segment reaches a folder *name* wherever it appears (`!!files` alone holds no
   * glob character, so it is a plain path), and `/pattern/flags` is a regular expression.
   */
  public get orphanAttachmentScanPaths(): string[] {
    return this._orphanAttachmentScanPaths.excludePaths;
  }

  public set orphanAttachmentScanPaths(value: string[]) {
    this._orphanAttachmentScanPaths.excludePaths = value;
  }

  public get specialCharactersRegExp(): RegExp {
    return new RegExp(`[${escapeRegExp(this.specialCharacters)}]+`, 'gu');
  }

  private readonly _attachmentCollectingPaths = new PathSettings();
  // Only the exclude half is exposed: `isPathIgnored` then reduces to "matches one of these
  // patterns", which is what a designation list needs. Same shape as `_attachmentCollectingPaths`.
  private readonly _attachmentUnitFolderPaths = new PathSettings();
  // eslint-disable-next-line unicorn/name-replacements -- `customTokensStr` is a persisted `data.json` settings key; renaming it would silently drop the user's custom tokens.
  private _customTokensStr = '';
  private readonly _multipleNotesCheckPaths = new PathSettings();
  // Exclude half only, same as `_attachmentUnitFolderPaths` — a scope list, not an include/exclude pair.
  private readonly _orphanAttachmentScanPaths = new PathSettings();

  public getNetworkImageDownloadTimeoutInMilliseconds(): number {
    const MILLISECONDS_IN_SECOND = 1000;
    return this.networkImageDownloadTimeoutInSeconds * MILLISECONDS_IN_SECOND;
  }

  /**
   * The file name template of one new-attachment operation, before the fallback to the default.
   *
   * Only the TEMPLATE is per operation. Whether a new attachment is renamed at all is still
   * {@link attachmentRenameMode}'s decision, so a dropped file keeps its name under `Only pasted images` whatever
   * {@link droppedFileAttachmentFileName} says.
   *
   * @param operation - How the attachment arrived.
   * @returns The operation's template, or an empty string when it has none.
   */
  public getNewAttachmentFileName(operation: NewAttachmentOperation): string {
    return this.getOperationFileName(getAttachmentOperation(operation));
  }

  /**
   * The folder template of one new-attachment operation, before the fallback to the default folder.
   *
   * A non-empty template wins over {@link shouldFollowObsidianAttachmentLocation}, as
   * {@link collectedAttachmentFolderPath} does for the collecting commands.
   *
   * @param operation - How the attachment arrived.
   * @returns The operation's template, or an empty string when it has none.
   */
  public getNewAttachmentFolderPath(operation: NewAttachmentOperation): string {
    return this.getOperationFolderPath(getAttachmentOperation(operation));
  }

  /**
   * The file name template of one operation, before the fallback to whatever its empty value means.
   *
   * @param operation - The operation.
   * @returns The template, or an empty string when the operation has none.
   */
  public getOperationFileName(operation: AttachmentOperation): string {
    return this[ATTACHMENT_OPERATION_TEMPLATE_KEYS[operation].fileName];
  }

  /**
   * The folder template of one operation, before the fallback to the default folder.
   *
   * @param operation - The operation.
   * @returns The template, or an empty string when the operation has none or never moves a file.
   */
  public getOperationFolderPath(operation: AttachmentOperation): string {
    const key = ATTACHMENT_OPERATION_TEMPLATE_KEYS[operation].folderPath;
    return key === null ? '' : this[key];
  }

  public getTimeoutInMilliseconds(): number {
    const MILLISECONDS_IN_SECOND = 1000;
    return this.timeoutInSeconds === 0 ? INFINITE_TIMEOUT : this.timeoutInSeconds * MILLISECONDS_IN_SECOND;
  }

  public isAttachmentUnitFolder(path: string): boolean {
    // The path is always a folder's, so a folder-only glob (`*_files/`) matches the folder itself, not just its contents.
    return this._attachmentUnitFolderPaths.isPathIgnored(path, true);
  }

  public isExcludedFromAttachmentCollecting(path: string): boolean {
    return this._attachmentCollectingPaths.isPathIgnored(path);
  }

  public isExcludedFromMultipleNotesCheck(path: string): boolean {
    return this._multipleNotesCheckPaths.isPathIgnored(path);
  }

  /**
   * Whether an attachment's file type is one of the deliberately shared ones.
   *
   * The whole matching rule of {@link excludeExtensionsFromMultipleNotesCheck} lives here, so there is one place
   * that says what an entry means:
   *
   * - **One optional leading dot.** `af` and `.af` are the same entry, because a user types what they see in the
   *   file name and both spellings are what they see.
   * - **Case-insensitive on both sides.** A vault that has passed through Windows, macOS and a sync client holds
   *   `.af`, `.AF` and `.Af` for one file type.
   * - **A literal suffix test, not a glob.** `foo.af` matches the entry `af` because it ends with `.af`. That is a
   *   superset of comparing only the last dotted segment, which is what lets a compound suffix be named outright —
   *   `excalidraw.md` matches `Drawing.excalidraw.md` and nothing else. No regular-expression form: the path
   *   setting beside it already carries `/…/` for anything more elaborate, and a closed one-word value does not
   *   need a second vocabulary.
   *
   * An entry that is blank, or is nothing but dots, matches nothing — otherwise an accidental empty line in the
   * text area would turn the check off for the entire vault.
   *
   * @param path - The vault-relative path of the attachment.
   * @returns `true` when the multiple-notes check should be skipped for it.
   */
  public isExtensionExcludedFromMultipleNotesCheck(path: string): boolean {
    const lowerCasePath = path.toLowerCase();
    return this.excludeExtensionsFromMultipleNotesCheck.some((extension) => {
      const normalizedExtension = extension.trim().replace(/^\./, '').toLowerCase();
      return normalizedExtension !== '' && !/^\.*$/.test(normalizedExtension) && lowerCasePath.endsWith(`.${normalizedExtension}`);
    });
  }

  /**
   * Whether an attachment is in scope for the attachment-driven pass, which needs no owning note.
   *
   * The mode's whole meaning lives here rather than being spread through the sweep, so there is one place
   * that says what each mode admits.
   *
   * @param path - The vault-relative path of the attachment.
   * @returns `true` when the pass may judge it.
   */
  public isOrphanAttachmentScanCandidate(path: string): boolean {
    const mode = this.orphanAttachmentScanMode;

    /*
     * Comparisons rather than an exhaustive `switch`: `default-case` demands a branch no enum value can reach,
     * and an unreachable branch is exactly what the coverage bar forbids.
     */
    return mode !== OrphanAttachmentScanMode.None
      && (mode === OrphanAttachmentScanMode.EntireVault || this._orphanAttachmentScanPaths.isPathIgnored(path));
  }

  /**
   * Whether the creating plugin has to be identified before an externally created attachment can be judged.
   *
   * `false` for both non-list modes, which is what keeps the stack capture off the hot path for a user who never
   * opts into a list. The one write it still runs for is one into a path this plugin resolved for an outside
   * caller, which `WriteAttributionPatchComponent` checks separately.
   *
   * @returns `true` when the current mode consults the plugin id.
   */
  public needsCreatingPluginAttribution(): boolean {
    return this.renameAttachmentsCreatedByOtherPluginsMode === RenameAttachmentsCreatedByOtherPluginsMode.OnlyListedPlugins
      || this.renameAttachmentsCreatedByOtherPluginsMode === RenameAttachmentsCreatedByOtherPluginsMode.AllExceptListedPlugins;
  }

  /**
   * Whether the path list scoping the attachment-driven pass is in play.
   *
   * Phrased as a question about the domain rather than as an enum comparison, so the settings tab's
   * visibility predicate reads as what it means. Mirrors {@link needsCreatingPluginAttribution}.
   *
   * @returns `true` when the current mode consults {@link orphanAttachmentScanPaths}.
   */
  public needsOrphanAttachmentScanPaths(): boolean {
    return this.orphanAttachmentScanMode === OrphanAttachmentScanMode.ListedPaths;
  }

  /**
   * Whether the network image download reads image URLs from a note's property.
   *
   * @param propertyName - The top-level property name, matched exactly.
   * @returns `true` when the current {@link propertyImageDownloadsMode} admits the property.
   */
  public shouldDownloadImagesFromProperty(propertyName: string): boolean {
    const mode = this.propertyImageDownloadsMode;
    if (mode === PropertyImageDownloadsMode.Off) {
      return false;
    }

    // Ifs rather than an exhaustive `switch`, for the same reason as `shouldRenameAttachmentCreatedByPlugin`.
    return mode === PropertyImageDownloadsMode.OnlyListedProperties
      ? this.propertyImageDownloadsIncludedProperties.includes(propertyName)
      : !this.propertyImageDownloadsExcludedProperties.includes(propertyName);
  }

  /**
   * Decides whether an attachment a foreign plugin created gets this plugin's templates applied.
   *
   * `null` — the creator could not be identified — is deliberately treated as "not one of the listed
   * plugins" rather than as its own case: it is skipped under {@link RenameAttachmentsCreatedByOtherPluginsMode.OnlyListedPlugins}
   * and renamed under {@link RenameAttachmentsCreatedByOtherPluginsMode.AllExceptListedPlugins}, which is the
   * literal reading of both modes.
   *
   * @param pluginId - The `manifest.id` of the plugin that created the attachment, or `null` when it could
   * not be identified.
   * @returns `true` when the attachment should be renamed.
   */
  public shouldRenameAttachmentCreatedByPlugin(pluginId: null | string): boolean {
    const mode = this.renameAttachmentsCreatedByOtherPluginsMode;
    if (mode === RenameAttachmentsCreatedByOtherPluginsMode.None) {
      return false;
    }

    if (mode === RenameAttachmentsCreatedByOtherPluginsMode.All) {
      return true;
    }

    /*
     * Ifs rather than an exhaustive `switch`: `default-case` demands a branch no enum value can reach, and
     * an unreachable branch is exactly what the coverage bar forbids.
     */
    const isListed = pluginId !== null && this.otherPluginIdsForAttachmentRename.includes(pluginId);
    return mode === RenameAttachmentsCreatedByOtherPluginsMode.OnlyListedPlugins ? isListed : !isListed;
  }
}
