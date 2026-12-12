import { INFINITE_TIMEOUT } from '@mnaoumov/typescript-lib/abort-controller';
import {
  describe,
  expect,
  it
} from 'vitest';

import { NewAttachmentOperation } from '../attachment-saving/new-attachment-operation.ts';
import {
  AttachmentRenameMode,
  CollectAttachmentUsedByMultipleNotesMode,
  ConvertImagesToJpegMode,
  DefaultImageSizeDimension,
  MoveAttachmentToProperFolderUsedByMultipleNotesMode,
  OrphanAttachmentScanMode,
  PluginSettings,
  PropertyImageDownloadsMode,
  RenameAttachmentsCreatedByOtherPluginsMode
} from './plugin-settings.ts';

describe('PluginSettings', () => {
  describe('defaults', () => {
    it('should have the expected default values', () => {
      const settings = new PluginSettings();
      expect(settings.attachmentRenameMode).toBe(AttachmentRenameMode.OnlyPastedImages);
      expect(settings.collectAttachmentUsedByMultipleNotesMode).toBe(CollectAttachmentUsedByMultipleNotesMode.Skip);
      expect(settings.convertImagesToJpegMode).toBe(ConvertImagesToJpegMode.None);
      expect(settings.defaultImageSizeDimension).toBe(DefaultImageSizeDimension.Width);
      expect(settings.moveAttachmentToProperFolderUsedByMultipleNotesMode).toBe(MoveAttachmentToProperFolderUsedByMultipleNotesMode.CopyAll);
      expect(settings.duplicateNameSeparator).toBe(' ');
      expect(settings.jpegQuality).toBe(0.8);
      expect(settings.shouldSkipCollectingAttachmentsReferencedByRawPath).toBe(false);
      expect(settings.specialCharacters).toBe(String.raw`#^[]|*\<>:?/"`);
      expect(settings.specialCharactersReplacement).toBe('-');
      expect(settings.proposedRenameDeleteSettings).toBeNull();
      expect(settings.timeoutInSeconds).toBe(5);
      expect(settings.customTokensStr).toBe('');
      expect(settings.excludePathsFromAttachmentCollecting).toStrictEqual([]);
      expect(settings.excludeExtensionsFromMultipleNotesCheck).toStrictEqual([]);
      expect(settings.excludePathsFromMultipleNotesCheck).toStrictEqual([]);
      expect(settings.attachmentUnitFolderPaths).toStrictEqual([]);
      expect(settings.renameAttachmentsCreatedByOtherPluginsMode).toBe(RenameAttachmentsCreatedByOtherPluginsMode.None);
      expect(settings.otherPluginIdsForAttachmentRename).toStrictEqual([]);
      expect(settings.orphanAttachmentScanMode).toBe(OrphanAttachmentScanMode.None);
      expect(settings.orphanAttachmentScanPaths).toStrictEqual([]);
    });
  });

  describe('orphanAttachmentScanMode', () => {
    it('should get and set the scan paths', () => {
      const settings = new PluginSettings();
      settings.orphanAttachmentScanPaths = ['Books/!!files'];
      expect(settings.orphanAttachmentScanPaths).toStrictEqual(['Books/!!files']);
    });

    it('should admit nothing while the mode is off, whatever the paths say', () => {
      const settings = new PluginSettings();
      settings.orphanAttachmentScanPaths = ['Books/!!files'];
      expect(settings.isOrphanAttachmentScanCandidate('Books/!!files/cover.png')).toBe(false);
      expect(settings.needsOrphanAttachmentScanPaths()).toBe(false);
    });

    it('should admit only the listed paths under the listed-paths mode', () => {
      const settings = new PluginSettings();
      settings.orphanAttachmentScanMode = OrphanAttachmentScanMode.ListedPaths;
      settings.orphanAttachmentScanPaths = ['Books/!!files'];
      expect(settings.isOrphanAttachmentScanCandidate('Books/!!files/cover.png')).toBe(true);
      expect(settings.isOrphanAttachmentScanCandidate('elsewhere/cover.png')).toBe(false);
      expect(settings.needsOrphanAttachmentScanPaths()).toBe(true);
    });

    it('should match a folder name anywhere via a regular expression', () => {
      // The form the vault that surfaced this needs: its attachment folders are named, not rooted.
      const settings = new PluginSettings();
      settings.orphanAttachmentScanMode = OrphanAttachmentScanMode.ListedPaths;
      settings.orphanAttachmentScanPaths = [String.raw`/\/!!files\//`];
      expect(settings.isOrphanAttachmentScanCandidate('Books/!!files/cover.png')).toBe(true);
      expect(settings.isOrphanAttachmentScanCandidate('Notes/deep/!!files/scan.pdf')).toBe(true);
      expect(settings.isOrphanAttachmentScanCandidate('Books/files/cover.png')).toBe(false);
    });

    it('should match a folder name anywhere via a glob, ignoring case', () => {
      const settings = new PluginSettings();
      settings.orphanAttachmentScanMode = OrphanAttachmentScanMode.ListedPaths;
      settings.orphanAttachmentScanPaths = ['**/!!files'];
      expect(settings.isOrphanAttachmentScanCandidate('!!files/cover.png')).toBe(true);
      expect(settings.isOrphanAttachmentScanCandidate('Notes/deep/!!FILES/scan.pdf')).toBe(true);
      expect(settings.isOrphanAttachmentScanCandidate('Books/files/cover.png')).toBe(false);
    });

    it('should admit everything under the entire-vault mode, listing nothing', () => {
      const settings = new PluginSettings();
      settings.orphanAttachmentScanMode = OrphanAttachmentScanMode.EntireVault;
      expect(settings.isOrphanAttachmentScanCandidate('anywhere/at/all.png')).toBe(true);
      // The list is not consulted, so it does not gate the row that edits it either.
      expect(settings.needsOrphanAttachmentScanPaths()).toBe(false);
    });
  });

  describe('renameAttachmentsCreatedByOtherPluginsMode', () => {
    function createSettings(mode: RenameAttachmentsCreatedByOtherPluginsMode): PluginSettings {
      const settings = new PluginSettings();
      settings.renameAttachmentsCreatedByOtherPluginsMode = mode;
      settings.otherPluginIdsForAttachmentRename = ['media-extended'];
      return settings;
    }

    it('should need the creating plugin only for the two list modes', () => {
      expect(createSettings(RenameAttachmentsCreatedByOtherPluginsMode.None).needsCreatingPluginAttribution()).toBe(false);
      expect(createSettings(RenameAttachmentsCreatedByOtherPluginsMode.All).needsCreatingPluginAttribution()).toBe(false);
      expect(createSettings(RenameAttachmentsCreatedByOtherPluginsMode.OnlyListedPlugins).needsCreatingPluginAttribution()).toBe(true);
      expect(createSettings(RenameAttachmentsCreatedByOtherPluginsMode.AllExceptListedPlugins).needsCreatingPluginAttribution()).toBe(true);
    });

    it('should rename nothing in None mode', () => {
      const settings = createSettings(RenameAttachmentsCreatedByOtherPluginsMode.None);
      expect(settings.shouldRenameAttachmentCreatedByPlugin('media-extended')).toBe(false);
      expect(settings.shouldRenameAttachmentCreatedByPlugin('excalidraw')).toBe(false);
      expect(settings.shouldRenameAttachmentCreatedByPlugin(null)).toBe(false);
    });

    it('should rename everything in All mode, list or no list', () => {
      const settings = createSettings(RenameAttachmentsCreatedByOtherPluginsMode.All);
      expect(settings.shouldRenameAttachmentCreatedByPlugin('media-extended')).toBe(true);
      expect(settings.shouldRenameAttachmentCreatedByPlugin('excalidraw')).toBe(true);
      expect(settings.shouldRenameAttachmentCreatedByPlugin(null)).toBe(true);
    });

    it('should rename only the listed plugins in OnlyListedPlugins mode', () => {
      const settings = createSettings(RenameAttachmentsCreatedByOtherPluginsMode.OnlyListedPlugins);
      expect(settings.shouldRenameAttachmentCreatedByPlugin('media-extended')).toBe(true);
      expect(settings.shouldRenameAttachmentCreatedByPlugin('excalidraw')).toBe(false);
      // An unattributable file is not one of the named plugins, so the mode leaves it alone.
      expect(settings.shouldRenameAttachmentCreatedByPlugin(null)).toBe(false);
    });

    it('should rename everything but the listed plugins in AllExceptListedPlugins mode', () => {
      const settings = createSettings(RenameAttachmentsCreatedByOtherPluginsMode.AllExceptListedPlugins);
      expect(settings.shouldRenameAttachmentCreatedByPlugin('media-extended')).toBe(false);
      expect(settings.shouldRenameAttachmentCreatedByPlugin('excalidraw')).toBe(true);
      // An unattributable file is not one of the excluded plugins, so the mode renames it.
      expect(settings.shouldRenameAttachmentCreatedByPlugin(null)).toBe(true);
    });
  });

  describe('propertyImageDownloadsMode', () => {
    it('should be Off by default, excluding the page-link properties for All properties', () => {
      const settings = new PluginSettings();
      expect(settings.propertyImageDownloadsMode).toBe(PropertyImageDownloadsMode.Off);
      expect(settings.propertyImageDownloadsExcludedProperties).toEqual(['source', 'url']);
      expect(settings.propertyImageDownloadsIncludedProperties).toEqual([]);
      expect(settings.shouldDownloadImagesFromProperty('cover')).toBe(false);
    });

    it('should admit every property but the excluded ones in All properties mode', () => {
      const settings = new PluginSettings();
      settings.propertyImageDownloadsMode = PropertyImageDownloadsMode.AllProperties;
      expect(settings.shouldDownloadImagesFromProperty('cover')).toBe(true);
      expect(settings.shouldDownloadImagesFromProperty('source')).toBe(false);
      expect(settings.shouldDownloadImagesFromProperty('Source')).toBe(true);
    });

    it('should admit only the listed properties in Only listed properties mode', () => {
      const settings = new PluginSettings();
      settings.propertyImageDownloadsMode = PropertyImageDownloadsMode.OnlyListedProperties;
      settings.propertyImageDownloadsIncludedProperties = ['cover', 'gallery'];
      expect(settings.shouldDownloadImagesFromProperty('gallery')).toBe(true);
      expect(settings.shouldDownloadImagesFromProperty('poster')).toBe(false);
    });
  });

  describe('customTokensStr', () => {
    it('should get and set the custom tokens string', () => {
      const settings = new PluginSettings();
      expect(settings.customTokensStr).toBe('');
      // eslint-disable-next-line unicorn/name-replacements -- `customTokensStr` is a persisted `data.json` settings key; renaming it would silently drop the user's custom tokens.
      settings.customTokensStr = 'foo';
      expect(settings.customTokensStr).toBe('foo');
    });
  });

  describe('attachmentUnitFolderPaths', () => {
    it('should get and set the attachment unit folder paths', () => {
      const settings = new PluginSettings();
      expect(settings.attachmentUnitFolderPaths).toStrictEqual([]);
      settings.attachmentUnitFolderPaths = ['assets/page_files'];
      expect(settings.attachmentUnitFolderPaths).toStrictEqual(['assets/page_files']);
    });
  });

  describe('isAttachmentUnitFolder', () => {
    it('should designate nothing while the setting is empty', () => {
      const settings = new PluginSettings();
      expect(settings.isAttachmentUnitFolder('assets/page_files')).toBe(false);
    });

    it('should match a plain entry from the vault root', () => {
      const settings = new PluginSettings();
      settings.attachmentUnitFolderPaths = ['assets/page_files'];
      expect(settings.isAttachmentUnitFolder('assets/page_files')).toBe(true);
      expect(settings.isAttachmentUnitFolder('elsewhere/assets/page_files')).toBe(false);
    });

    it('should match a folder name anywhere via a regular expression', () => {
      // This is the form the feature request asked for -- designating a folder by NAME. A plain entry
      // is anchored at the vault root, so a name-anywhere match has to be written as a regexp.
      const settings = new PluginSettings();
      settings.attachmentUnitFolderPaths = [String.raw`/(^|\/)[^/]+_files(\/|$)/`];
      expect(settings.isAttachmentUnitFolder('assets/page_files')).toBe(true);
      expect(settings.isAttachmentUnitFolder('deeply/nested/other_files')).toBe(true);
      expect(settings.isAttachmentUnitFolder('assets/plain')).toBe(false);
    });

    it('should match a folder name anywhere via a glob, ignoring case', () => {
      const settings = new PluginSettings();
      settings.attachmentUnitFolderPaths = ['*_files'];
      expect(settings.isAttachmentUnitFolder('assets/page_files')).toBe(true);
      expect(settings.isAttachmentUnitFolder('deeply/nested/Other_FILES')).toBe(true);
      expect(settings.isAttachmentUnitFolder('assets/plain')).toBe(false);
    });

    it('should match the folder itself with a folder-only glob, since the path asked about is always a folder', () => {
      const settings = new PluginSettings();
      settings.attachmentUnitFolderPaths = ['*_files/'];
      expect(settings.isAttachmentUnitFolder('assets/page_files')).toBe(true);
    });
  });

  describe('excludePathsFromAttachmentCollecting', () => {
    it('should get and set the exclude paths from attachment collecting', () => {
      const settings = new PluginSettings();
      expect(settings.excludePathsFromAttachmentCollecting).toStrictEqual([]);
      settings.excludePathsFromAttachmentCollecting = ['attachments'];
      expect(settings.excludePathsFromAttachmentCollecting).toStrictEqual(['attachments']);
    });
  });

  describe('excludePathsFromMultipleNotesCheck', () => {
    it('should get and set the exclude paths from multiple notes check', () => {
      const settings = new PluginSettings();
      expect(settings.excludePathsFromMultipleNotesCheck).toStrictEqual([]);
      settings.excludePathsFromMultipleNotesCheck = [String.raw`/\.excalidraw\.md$/`];
      expect(settings.excludePathsFromMultipleNotesCheck).toStrictEqual([String.raw`/\.excalidraw\.md$/`]);
    });
  });

  describe('specialCharactersRegExp', () => {
    it('should build a global unicode regular expression from the special characters', () => {
      const settings = new PluginSettings();
      settings.specialCharacters = 'ab';
      const regExp = settings.specialCharactersRegExp;
      expect(regExp.flags).toBe('gu');
      expect('xaby'.replace(regExp, '-')).toBe('x-y');
    });
  });

  describe('per-operation new-attachment templates', () => {
    it('should default every operation template to empty', () => {
      const settings = new PluginSettings();
      for (const operation of [NewAttachmentOperation.DroppedFile, NewAttachmentOperation.Other, NewAttachmentOperation.PastedFile, NewAttachmentOperation.PastedImage]) {
        expect(settings.getNewAttachmentFileName(operation)).toBe('');
        expect(settings.getNewAttachmentFolderPath(operation)).toBe('');
      }
    });

    it('should answer each operation with its own templates', () => {
      const settings = new PluginSettings();
      settings.droppedFileAttachmentFileName = 'drop-name';
      settings.droppedFileAttachmentFolderPath = 'drop-folder';
      settings.otherNewAttachmentFileName = 'other-name';
      settings.otherNewAttachmentFolderPath = 'other-folder';
      settings.pastedFileAttachmentFileName = 'file-name';
      settings.pastedFileAttachmentFolderPath = 'file-folder';
      settings.pastedImageAttachmentFileName = 'image-name';
      settings.pastedImageAttachmentFolderPath = 'image-folder';

      expect(settings.getNewAttachmentFileName(NewAttachmentOperation.DroppedFile)).toBe('drop-name');
      expect(settings.getNewAttachmentFolderPath(NewAttachmentOperation.DroppedFile)).toBe('drop-folder');
      expect(settings.getNewAttachmentFileName(NewAttachmentOperation.Other)).toBe('other-name');
      expect(settings.getNewAttachmentFolderPath(NewAttachmentOperation.Other)).toBe('other-folder');
      expect(settings.getNewAttachmentFileName(NewAttachmentOperation.PastedFile)).toBe('file-name');
      expect(settings.getNewAttachmentFolderPath(NewAttachmentOperation.PastedFile)).toBe('file-folder');
      expect(settings.getNewAttachmentFileName(NewAttachmentOperation.PastedImage)).toBe('image-name');
      expect(settings.getNewAttachmentFolderPath(NewAttachmentOperation.PastedImage)).toBe('image-folder');
    });
  });

  describe('getTimeoutInMilliseconds', () => {
    it('should return the infinite timeout when the timeout is zero', () => {
      const settings = new PluginSettings();
      settings.timeoutInSeconds = 0;
      expect(settings.getTimeoutInMilliseconds()).toBe(INFINITE_TIMEOUT);
    });

    it('should convert the timeout from seconds to milliseconds', () => {
      const settings = new PluginSettings();
      settings.timeoutInSeconds = 3;
      expect(settings.getTimeoutInMilliseconds()).toBe(3000);
    });
  });

  describe('getNetworkImageDownloadTimeoutInMilliseconds', () => {
    it('should convert the network image download timeout from seconds to milliseconds', () => {
      const settings = new PluginSettings();
      settings.networkImageDownloadTimeoutInSeconds = 7;
      expect(settings.getNetworkImageDownloadTimeoutInMilliseconds()).toBe(7000);
    });
  });

  describe('isExcludedFromAttachmentCollecting', () => {
    it('should exclude paths matching the attachment-collecting exclude paths', () => {
      const settings = new PluginSettings();
      settings.excludePathsFromAttachmentCollecting = ['skip'];
      expect(settings.isExcludedFromAttachmentCollecting('skip/file.png')).toBe(true);
      expect(settings.isExcludedFromAttachmentCollecting('other/file.png')).toBe(false);
    });
  });

  describe('isExcludedFromMultipleNotesCheck', () => {
    it('should exclude notes matching the multiple-notes-check exclude paths', () => {
      const settings = new PluginSettings();
      settings.excludePathsFromMultipleNotesCheck = [String.raw`/\.excalidraw\.md$/`];
      expect(settings.isExcludedFromMultipleNotesCheck('drawings/diagram.excalidraw.md')).toBe(true);
      expect(settings.isExcludedFromMultipleNotesCheck('notes/note.md')).toBe(false);
    });
  });

  describe('isExtensionExcludedFromMultipleNotesCheck', () => {
    it('should exempt nothing while the list is empty', () => {
      const settings = new PluginSettings();
      expect(settings.isExtensionExcludedFromMultipleNotesCheck('shared/project.af')).toBe(false);
    });

    it('should accept an entry with or without the leading dot', () => {
      const bare = new PluginSettings();
      bare.excludeExtensionsFromMultipleNotesCheck = ['af'];
      const dotted = new PluginSettings();
      dotted.excludeExtensionsFromMultipleNotesCheck = ['.af'];
      expect(bare.isExtensionExcludedFromMultipleNotesCheck('shared/project.af')).toBe(true);
      expect(dotted.isExtensionExcludedFromMultipleNotesCheck('shared/project.af')).toBe(true);
    });

    it('should ignore case on both sides', () => {
      const settings = new PluginSettings();
      settings.excludeExtensionsFromMultipleNotesCheck = ['.AF'];
      expect(settings.isExtensionExcludedFromMultipleNotesCheck('shared/project.af')).toBe(true);
      expect(settings.isExtensionExcludedFromMultipleNotesCheck('shared/PROJECT.Af')).toBe(true);
    });

    it('should tolerate the stray whitespace a pasted list carries', () => {
      const settings = new PluginSettings();
      settings.excludeExtensionsFromMultipleNotesCheck = ['  af  '];
      expect(settings.isExtensionExcludedFromMultipleNotesCheck('shared/project.af')).toBe(true);
    });

    it('should match the whole dotted segment rather than any suffix of it', () => {
      const settings = new PluginSettings();
      settings.excludeExtensionsFromMultipleNotesCheck = ['af'];
      // `.gif` ends with `f` and with `if`, and neither is the extension `af`.
      expect(settings.isExtensionExcludedFromMultipleNotesCheck('shared/picture.gif')).toBe(false);
      // A file merely NAMED `af`, with a different extension, is not an `.af` file.
      expect(settings.isExtensionExcludedFromMultipleNotesCheck('shared/af.png')).toBe(false);
    });

    it('should let a compound extension be named outright', () => {
      const settings = new PluginSettings();
      settings.excludeExtensionsFromMultipleNotesCheck = ['excalidraw.md'];
      expect(settings.isExtensionExcludedFromMultipleNotesCheck('drawings/diagram.excalidraw.md')).toBe(true);
      expect(settings.isExtensionExcludedFromMultipleNotesCheck('notes/note.md')).toBe(false);
    });

    it('should exempt an attachment matching any one of several entries', () => {
      const settings = new PluginSettings();
      settings.excludeExtensionsFromMultipleNotesCheck = ['af', '.psd'];
      expect(settings.isExtensionExcludedFromMultipleNotesCheck('shared/project.af')).toBe(true);
      expect(settings.isExtensionExcludedFromMultipleNotesCheck('shared/artwork.psd')).toBe(true);
      expect(settings.isExtensionExcludedFromMultipleNotesCheck('shared/photo.png')).toBe(false);
    });

    it('should exempt nothing for a blank or dots-only entry, so a stray line cannot disable the check', () => {
      const settings = new PluginSettings();
      settings.excludeExtensionsFromMultipleNotesCheck = ['', ' ', '.', '..'];
      expect(settings.isExtensionExcludedFromMultipleNotesCheck('shared/project.af')).toBe(false);
      expect(settings.isExtensionExcludedFromMultipleNotesCheck('shared/photo.png')).toBe(false);
    });
  });
});
