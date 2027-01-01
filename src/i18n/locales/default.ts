import type { DefaultTranslationsBase } from '@mnaoumov/obsidian-lib/i18n/default-translations';

import { en as obsidianLibEn } from '@mnaoumov/obsidian-lib/i18n/locales/en';

export const defaultTranslations = {
  ...obsidianLibEn,
  attachmentCollector: {
    confirm: 'Do you want to collect attachments for all notes in folders recursively?\n{{folders}}\nThis operation cannot be undone.',
    plan: {
      conflict: {
        destinationTaken: '{{target}} is taken by another file, so {{attachment}} will get a duplicate-name suffix.',
        sameDestination: '{{attachment}} and {{otherAttachment}} are both planned for {{target}}, so the later one will get a duplicate-name suffix.'
      },
      conflictsHeading: 'Conflicts: {{count}}',
      kind: {
        copy: 'Copy',
        merge: 'Merge into the identical file',
        move: 'Move',
        rename: 'Rename',
        shared: 'Referenced by several notes, asked when the plan applies',
        skip: 'Skip'
      },
      moreEntries: 'And {{count}} more, not shown.',
      noChanges: 'No attachment would move, rename or copy.',
      ownerNote: 'collected into {{note}}, the note of highest priority',
      planningNotice: 'Planning the collect of {{count}} notes...',
      previewNote: 'This is a preview. The collect decides each attachment again when it runs, so a file another plugin or a sync changes in the meantime can end up elsewhere.',
      skipReason: {
        excluded: 'excluded from collecting',
        rawPath: 'referenced by a raw path',
        shared: 'referenced by several notes',
        unitFolderShared: 'its attachment unit folder is referenced by several notes'
      },
      summary: 'Plan: {{moveCount}} to move, {{renameCount}} to rename, {{copyCount}} to copy, {{mergeCount}} to merge, {{sharedCount}} to ask about, {{keepCount}} already in place, {{skipCount}} skipped.',
      title: 'Collect plan'
    },
    progressBar: {
      message: 'Collecting attachments {{iterationString}} - \'{{noteFilePath}}\'.',
      title: 'Collecting attachments...'
    }
  },
  buttons: {
    applyPlan: 'Apply plan',
    copy: 'Copy',
    copyAll: 'Copy all',
    create: 'Create',
    move: 'Move',
    previewAttachmentFile: 'Preview attachment file',
    select: 'Select',
    skip: 'Skip'
  },
  collectAttachmentUsedByMultipleNotesModal: {
    content: 'Attachment {{attachment}} is referenced by multiple notes.',
    heading: 'Collecting attachment used by multiple notes',
    noPriorityWinnerReason: {
      EmptyList: 'It was not moved because the {{settingName}} setting is empty, so nothing decides which of these notes owns it.',
      NoMatch: 'It was not moved because none of these notes matches any entry in the {{settingName}} setting.',
      Tie: 'It was not moved because several of these notes match the {{settingName}} setting equally well, so it names no single owner.'
    },
    shouldUseSameActionForOtherProblematicAttachmentsToggle: 'Should use the same action for other problematic attachments'
  },
  commands: {
    collectAttachmentsCurrentFolder: 'Collect attachments in current folder',
    collectAttachmentsCurrentNote: 'Collect attachments in current note',
    collectAttachmentsEntireVault: 'Collect attachments in entire vault',
    copyOriginalFileName: 'Copy original file name',
    deleteUnusedAttachmentsCurrentNote: 'Delete unused attachments in current note',
    deleteUnusedAttachmentsEntireVault: 'Delete unused attachments in entire vault',
    downloadNetworkImagesCurrentNote: 'Download network images in current note',
    goToAttachmentFolder: 'Go to attachment folder',
    goToOwningNote: 'Go to owning note',
    moveAttachmentToProperFolder: 'Move attachment to proper folder',
    pruneOriginalAttachmentNames: 'Prune original attachment names',
    rememberCurrentNameAsOriginal: 'Remember current name as original',
    renameAttachmentsCurrentNote: 'Rename attachments in current note',
    showOriginalAttachmentNames: 'Show original attachment names'
  },
  coreFilesSettingTab: {
    controlledByPlugin: 'Controlled by {{pluginName}}, so the value stored here is not in effect. To let this setting decide again, turn on Follow Obsidian attachment location in that plugin.',
    openPluginSettings: 'Open'
  },
  deleteUnusedAttachments: {
    confirm: {
      andMore: '... and {{count}} more.',
      attachments: 'The following unused attachments will be moved to the trash:',
      cannotBeUndone: 'This operation cannot be undone.',
      count: '{{count}} attachment(s) will be moved to the trash.',
      unitFolderCount: '{{count}} attachment unit folder(s) will be moved to the trash with everything inside them.',
      unitFolders: 'Nothing outside the following attachment unit folders references anything inside them, so each of them will be moved to the trash whole:'
    },
    orphanProgressBar: {
      message: 'Scanning for attachments no note owns {{iterationString}} - \'{{attachmentFilePath}}\'.',
      title: 'Scanning for attachments no note owns...'
    },
    progressBar: {
      message: 'Scanning for unused attachments {{iterationString}} - \'{{noteFilePath}}\'.',
      title: 'Scanning for unused attachments...'
    }
  },
  downloadNetworkImages: {
    done: 'Downloaded {{downloadedCount}} network image(s) of \'{{noteFilePath}}\'.',
    doneWithFailed: 'Downloaded {{downloadedCount}} network image(s) of \'{{noteFilePath}}\'. {{failedCount}} could not be downloaded, or were not images, and were left as they were. The console names each one.'
  },
  goToAttachmentFolder: {
    doesNotExist: 'The attachment folder {{folder}} does not exist yet.'
  },
  goToOwningNote: {
    noPriorityWinnerReason: {
      EmptyList: 'The {{settingName}} setting is empty, so nothing decides which of them owns it.',
      NoMatch: 'None of them matches any entry in the {{settingName}} setting.',
      Tie: 'Several of them match the {{settingName}} setting equally well, so it names no single owner.'
    },
    selectPlaceholder: 'Which note owns \'{{attachmentPath}}\'?'
  },
  links: {
    documentation: 'documentation',
    tokens: 'tokens'
  },
  menuItems: {
    collectAttachmentsInFile: 'Collect attachments in file',
    collectAttachmentsInFiles: 'Collect attachments in files',
    deleteUnusedAttachmentsInFile: 'Delete unused attachments in file',
    deleteUnusedAttachmentsInFiles: 'Delete unused attachments in files',
    downloadNetworkImagesInFile: 'Download network images in file',
    goToAttachmentFolder: 'Go to attachment folder',
    goToOwningNote: 'Go to owning note',
    rememberCurrentNameAsOriginal: 'Remember current name as original',
    rememberCurrentNamesAsOriginals: 'Remember current names as originals',
    renameAttachmentsInFile: 'Rename attachments in file',
    showOriginalFileName: 'Show original file name'
  },
  moveAttachmentToProperFolder: {
    progressBar: {
      message: 'Moving attachment to proper folder {{iterationString}} - \'{{attachmentFilePath}}\'.',
      title: 'Moving attachment to proper folder...'
    },
    unusedAttachment: 'Attachment {{attachmentPath}} is not used by any note. It will not be moved.'
  },
  moveAttachmentToProperFolderUsedByMultipleNotesModal: {
    content: 'Attachment {{attachment}} is referenced by multiple notes.\nSelect notes to copy the attachment to.',
    heading: 'Collecting attachment used by multiple notes',
    shouldUseSameActionForOtherProblematicAttachmentsToggle: 'Should use the same action for other problematic attachments'
  },
  notice: {
    attachmentFileNameShortened: 'The attachment file name was too long for the file system, so it was shortened to \'{{fileName}}\'. To choose how a long name is shortened, use the `trim` format option in your file name template.',
    attachmentFolderDependsOnAttachment: 'The attachment folder for \'{{notePath}}\' depends on the attachment being saved, so there is no single folder to navigate to.',
    attachmentReferencedByHigherPriorityNotes: 'Attachment {{attachment}} is also referenced by notes of higher priority:',
    attachmentReferencedByRawPath: 'Skipping collecting attachment \'{{attachmentPath}}\' because it is referenced by a raw path in \'{{noteFilePath}}\'.',
    attachmentUnitFolderUsedByMultipleNotes: 'Skipping collecting attachment \'{{attachmentPath}}\' because its attachment unit folder \'{{unitFolderPath}}\' is referenced by multiple notes.',
    collectingAttachments: 'Collecting attachments for \'{{noteFilePath}}\'',
    collectingAttachmentsCancelled: 'Collecting attachments cancelled. See console for details.',
    couldNotResolveTemplatePath: 'Could not resolve template path \'{{template}}\'. See console for details.',
    fileExplorerDisabled: 'Cannot reveal \'{{path}}\' because the File explorer core plugin is disabled.',
    generatedAttachmentFileNameIsInvalid: 'Generated attachment file name \'{{path}}\' is invalid.\n{{validationMessage}}\nCheck your {{settingName}} setting.',
    noOwningNote: 'No note references the attachment \'{{attachmentPath}}\'.',
    notePathIsIgnored: 'Note path is ignored',
    nothingToCollect: {
      emptyFileNameTemplate: 'Collected attachments are set to be renamed, but {{settingName}} is empty, which keeps each attachment\'s current name, so there is nothing left for the collect to change.',
      message: 'Nothing to collect in \'{{noteFilePath}}\': every attachment it could move is already in its destination folder.'
    },
    noUnusedAttachments: 'No unused attachments found.',
    sidecarBaseMissing: 'Keeping sidecar \'{{path}}\' unchanged: its base file is missing or ambiguous.',
    sidecarDestinationExists: 'Cannot move the attachment group: sidecar destination \'{{path}}\' already exists.'
  },
  originalAttachmentNames: {
    forgotAllNotice: 'Forgot {{count}} original attachment name(s).',
    originalFileNameModal: {
      close: 'Close',
      copiedNotice: 'Copied the original file name: {{name}}',
      copy: 'Copy the original file name',
      copyFailed: 'Could not copy the original file name to the clipboard. Select it in the box and copy it by hand.',
      description: 'The attachment {{path}} arrived with this name:',
      title: 'Original file name'
    },
    prunedNotice: 'Removed {{count}} original attachment name(s) whose file no longer exists.',
    pruneModal: {
      forgetAll: 'Forget all',
      forgetAllConfirm: {
        message: 'All {{count}} remembered original attachment name(s) will be forgotten. {{token}} will then fall back to each attachment\'s current name, with a warning, the next time a template reads it.',
        title: 'Forget all original attachment names?'
      },
      noStale: 'Every remembered name belongs to a file that still exists, so there is nothing to prune.',
      prune: 'Prune',
      staleCount: '{{count}} remembered name(s) belong to a path that no longer exists, and will be removed:',
      title: 'Prune original attachment names'
    },
    rememberedNotice: 'Remembered the current name of {{count}} attachment(s) as the original.',
    showModal: {
      copiedNotice: 'Copied {{count}} record(s) as CSV.',
      copyAsCsv: 'Copy as CSV',
      edit: 'Edit',
      empty: 'No original attachment names are remembered yet.',
      filterPlaceholder: 'Filter by path or name',
      forget: 'Forget',
      forgetSelected: 'Forget selected',
      missingBadge: 'missing',
      missingTooltip: 'No file exists at this path any more.',
      noMatches: 'No record matches the filter.',
      save: 'Save',
      title: 'Original attachment names',
      totals: '{{count}} record(s), {{missingCount}} of them missing.',
      useCurrentName: 'Use current name',
      useCurrentNameForSelected: 'Use current name for selected'
    },
    storage: {
      advice: {
        enabledWithoutObsidianSync: 'This device was set up to synchronize original names through Obsidian Sync, but Obsidian Sync is not connected to a remote vault here, so nothing reaches your other devices. Reconnect it in Settings → Sync, or disable sync on this device if you stopped using Obsidian Sync.',
        notNeeded: 'Obsidian Sync is connected, but no template reads {{originalAttachmentFileName}}, so other devices do not need these names yet. Set up Obsidian Sync once a template uses it.',
        obsidianSyncNotConnected: 'Obsidian Sync is not connected to a remote vault on this device, so original names stay here and no folder is created. Set up external sync only if another tool (Git, Syncthing, iCloud, a WebDAV client) carries this vault to your other devices and a template reads {{originalAttachmentFileName}}.',
        recommended: 'Recommended: this vault uses Obsidian Sync and a template reads {{originalAttachmentFileName}}. Without synchronization, your other devices compute names from whatever an attachment is called by then. Choose Set up Obsidian Sync.'
      },
      applied: 'Original name storage updated. All existing history is preserved.',
      apply: 'Apply folder',
      completeSetupBeforeRelocating: 'Complete synchronization setup on this device before changing its history location.',
      description: 'Original names are kept on this device. Synchronize them only when another device uses the vault and a template reads {{originalAttachmentFileName}}. Each device opts in on its own. Existing device history keeps legacy Markdown sync until setup explicitly approves JSON. Update every device before switching.',
      destinationInsideHistory: 'The destination {{folder}} is inside the history folder itself. Choose a folder outside it.',
      destinationOccupied: '{{folder}} already holds a separate original name history, so this one cannot be moved there. Move or delete that folder first, after checking which history you want to keep.',
      disable: 'Disable sync on this device',
      enableBeforeRelocating: 'Enable synchronization on this device before relocating shared history.',
      enabled: 'Sync enabled on this device',
      errorTitle: 'Original name storage could not be changed',
      externalChecklist: 'Confirm that your external sync tool includes JSON files and ALL history locations shown below, on every participating device. Update the plugin and repeat setup on each device before relocating. Hidden folders require explicit support from your sync tool. The first device can enroll without a peer.',
      externalSync: 'Set up external sync',
      folder: 'Plugin data folder',
      folderDescription: 'Static vault-relative folder, without tokens. Save a destination, then apply it below. Synced settings never move the active store automatically. Apply folder moves the history there, and every other device follows the move once its sync tool delivers it. If the history was copied into several folders by earlier versions, Apply folder gathers it into this one and removes the others, so only one folder is left.',
      hidden: 'Allow hidden plugin data folders',
      hiddenDescription: 'For externally managed sync only. Obsidian Sync excludes arbitrary hidden folders, including custom files inside the vault configuration folder.',
      hiddenFolderPermission: 'Enable Allow hidden plugin data folders before using a hidden segment.',
      hiddenObsidianSync: 'Obsidian Sync cannot carry this hidden history location. Use a visible destination and include all retained roots, or choose an external sync provider.',
      invalidFolder: 'Enter a nonempty vault-relative folder without traversal, tokens, backslashes or invalid path characters.',
      local: 'Local only',
      movedHistoryCannotBeFollowed: 'Original name history was moved from {{previousFolder}} to {{folder}}, but its records of earlier relocations were written by an older version and do not show which folder it left, so the move cannot be followed. Synchronization is paused on this device, and names are still kept here. Move the folder back to {{previousFolder}} to resume.',
      obsidianChecklist: 'This device is connected to an Obsidian Sync remote vault, and its Sync settings carry the history. Every other participating device needs the same: connect the same remote vault, enable Sync all other types and keep the history locations out of Excluded folders in Settings → Sync, restart Obsidian, update this plugin and run this setup there too. This plugin cannot check other devices or change Sync settings. Arbitrary hidden folders are excluded. The first device can enroll without a peer.',
      obsidianSync: 'Set up Obsidian Sync',
      obsidianSyncNotCarried: 'Obsidian Sync on this device would not carry {{path}}. The history is stored as JSON files, so turn on Sync all other types in Settings → Sync, and make sure the folder is not in its Excluded folders. Restart Obsidian after changing Sync settings, then try again.',
      obsidianSyncUnavailable: 'Obsidian Sync is not connected to a remote vault on this device. Connect it in Settings → Sync first, or set up external sync if another tool carries this vault.',
      roots: 'History locations: {{roots}}. Keep all these locations synchronized. Apply folder gathers them into one.',
      setupTitle: 'Enable original name synchronization?',
      sharedFolder: '{{folder}} already holds other files. The history will go into its {{subfolder}} subfolder, and only that subfolder will be added to Excluded files. Nothing else in {{folder}} is excluded, moved or overwritten. Apply this folder?',
      sharedFolderTitle: 'Use a folder that holds other files?',
      title: 'Original name storage'
    },
    unknownDetails: {
      explanation: 'These attachments had no remembered original name: they predate the record, were renamed outside Obsidian, or were synced from another device. Their current name was used, and is now remembered as their original. To change one, run Show original attachment names.',
      title: 'Attachments whose original name is unknown'
    },
    unknownNotice: {
      details: 'Details',
      message: ': the original name of {{count}} attachment(s) is unknown, so their current name was used.'
    }
  },
  pluginConflict: {
    consistentAttachmentsAndLinks: {
      reason: 'Both plugins add the same attachment collecting commands, under the same names:'
        + ' Collect attachments in entire vault, Collect attachments in current folder,'
        + ' Collect attachments in current note and Move attachment to proper folder.'
        + ' Each one appears twice in the command palette, so pick one plugin and use its commands.'
        + ' Both plugins can also collect attachments automatically. Turn that on in only one of them:'
        + ' if your collected attachments have a folder of their own here, the two plugins move the same attachment in and out of it.'
    }
  },
  pluginDependency: {
    advancedRenameAndDeleteHandler: {
      reason: '{{pluginName}} no longer handles renames and deletions itself.'
        + ' {{dependencyPluginName}} does: it moves a note\'s attachments with the note and cleans up after'
        + ' a deleted one, and it holds the settings this plugin\'s commands read, such as which paths to skip.'
    }
  },
  pluginSettings: {
    attachmentRenameMode: {
      all: {
        description: 'all files are renamed.',
        displayText: 'All'
      },
      none: {
        description: 'their names are preserved.',
        displayText: 'None'
      },
      onlyPastedImages: {
        description: 'only pasted images are renamed, typically screenshots. That is image content pasted from the clipboard, or an image file pasted from it. An image file you drag in keeps its name, and so does an old image file you copy in a file manager and paste, if Keep the names of pasted image files that are not screenshots is on.',
        displayText: 'Only pasted images'
      }
    },
    collectAttachmentUsedByMultipleNotesMode: {
      cancel: {
        description: 'cancel the attachment collecting.',
        displayText: 'Cancel'
      },
      copy: {
        description: 'copy the attachment to the new location.',
        displayText: 'Copy'
      },
      move: {
        description: 'move the attachment to the new location.',
        displayText: 'Move'
      },
      prompt: {
        description: 'prompt the user to choose the action.',
        displayText: 'Prompt'
      },
      skip: {
        description: 'skip the attachment and proceed to the next one.',
        displayText: 'Skip'
      }
    },
    convertImagesToJpegMode: {
      allImages: {
        description: 'all images are converted to JPEG.',
        displayText: 'All images'
      },
      allImagesExceptAlreadyJpeg: {
        description: 'all images except already JPEG files are converted to JPEG.',
        displayText: 'All images except already JPEG'
      },
      none: {
        description: 'do not convert images to JPEG.',
        displayText: 'None'
      },
      onlyPastedClipboardPngImages: {
        description: 'only convert pasted clipboard PNG images to JPEG.',
        displayText: 'Only pasted clipboard PNG images'
      }
    },
    defaultImageSizeDimension: {
      height: 'Height',
      width: 'Width'
    },
    moveAttachmentToProperFolderUsedByMultipleNotesMode: {
      cancel: {
        description: 'cancel the attachment collecting.',
        displayText: 'Cancel'
      },
      copyAll: {
        description: 'copy the attachment to the new location for all notes.',
        displayText: 'Copy all'
      },
      prompt: {
        description: 'prompt the user to choose the action.',
        displayText: 'Prompt'
      },
      skip: {
        description: 'skip the attachment and proceed to the next one.',
        displayText: 'Skip'
      }
    },
    orphanAttachmentScanMode: {
      entireVault: {
        description: 'every file in the vault that is not a note is checked. The widest reach, and the one to read the confirmation dialog carefully for: a file you keep deliberately without linking it anywhere is an unused attachment by this definition.',
        displayText: 'Entire vault'
      },
      listedPaths: {
        description: 'only files under the paths listed below are checked.',
        displayText: 'Listed paths'
      },
      none: {
        description: 'no extra pass. Attachments are found only through the notes that own them, so an attachment folder whose note has been deleted is never looked at.',
        displayText: 'None'
      }
    },
    propertyImageDownloadsMode: {
      allProperties: {
        description: 'every property is read, except those listed below.',
        displayText: 'All properties'
      },
      off: {
        description: 'properties are not read.',
        displayText: 'Off'
      },
      onlyListedProperties: {
        description: 'only the properties listed below are read.',
        displayText: 'Only listed properties'
      }
    },
    renameAttachmentsCreatedByOtherPluginsMode: {
      all: {
        description: 'attachments created by any plugin are renamed.',
        displayText: 'All'
      },
      allExceptListedPlugins: {
        description: 'attachments created by any plugin are renamed, except those created by the plugins listed below.',
        displayText: 'All except listed plugins'
      },
      none: {
        description: 'attachments created by other plugins are left alone.',
        displayText: 'None'
      },
      onlyListedPlugins: {
        description: 'only attachments created by the plugins listed below are renamed.',
        displayText: 'Only listed plugins'
      }
    }
  },
  pluginSettingsManager: {
    customToken: {
      codeComment: '// Custom tokens were commented out as they have to be updated to the new format introduced in plugin version 9.0.0.\n// Refer to the documentation ({{customTokensDocumentationUrl}}) for more information.',
      deprecated: 'The format of custom token registration changed. Please update your tokens accordingly. Refer to the {{documentation}} for more information.'
    },
    legacyRenameAttachmentsToLowerCase: 'The {{setting}} setting is deprecated. Use the {{format}} format instead. See the {{documentation}} for more information.',
    markdownUrlFormat: {
      deprecated: 'You have potentially incorrect value set for the {{setting}} format. Please refer to the {{documentation}} for more information. This message will not be shown again.'
    },
    specialCharacters: 'The {{setting}} default setting value was changed. Your setting value was updated to the new default value.',
    validation: {
      defaultImageSizeMustBePercentageOrPixels: 'Default image size must be in pixels or percentage',
      invalidCustomTokensCode: 'Invalid custom tokens code',
      invalidRegularExpression: 'Invalid regular expression {{regExp}}',
      multipleNotesCheckExtensionMustNotBeAPath: 'Extension {{extension}} must not contain a path separator. List a file extension, e.g. af, not a path - paths belong in "Exclude paths from multiple notes check".',
      specialCharactersMustNotContainSlash: 'Special characters must not contain /',
      specialCharactersReplacementMustNotContainInvalidFileNamePathCharacters: 'Special character replacement must not contain invalid file name path characters.'
    }
  },
  pluginSettingsTab: {
    attachmentOperationTemplates: {
      collect: {
        description: 'The Collect attachments commands, which move each attachment to where its note says it belongs.',
        name: 'Collect attachments'
      },
      customized: 'Custom',
      default: 'Default',
      downloadedNetworkImage: {
        description: 'A network image downloaded from a note body or from a property.',
        fileName: 'Downloaded network image: file name',
        folderPath: 'Downloaded network image: folder path',
        name: 'Downloaded network image'
      },
      droppedFile: {
        description: 'A file dropped into a note, a canvas, the file explorer or a base.',
        fileName: 'Dropped file: file name',
        folderPath: 'Dropped file: folder path',
        name: 'Dropped file'
      },
      fileNameDescription: 'Leave empty to use the generated attachment file name. Whether the attachment is renamed at all is still decided by the rename attachments mode.',
      folderPathDescription: 'Leave empty to use the location for new attachments. A template here wins over following Obsidian\'s attachment location.',
      noteRename: {
        description: 'The note an attachment belongs to was renamed or moved.',
        name: 'Note renamed or moved'
      },
      other: {
        description: 'An attachment saved with no paste or drop: another plugin, or a core feature such as the audio recorder.',
        fileName: 'Other new attachment: file name',
        folderPath: 'Other new attachment: folder path',
        name: 'Other new attachment'
      },
      pastedFile: {
        description: 'A pasted file that is not a screenshot, such as one copied in a file manager.',
        fileName: 'Pasted file: file name',
        folderPath: 'Pasted file: folder path',
        name: 'Pasted file'
      },
      pastedImage: {
        description: 'A pasted screenshot: image data on the clipboard, or an image file that counts as pasted.',
        fileName: 'Pasted screenshot: file name',
        folderPath: 'Pasted screenshot: folder path',
        name: 'Pasted screenshot'
      },
      renameCommand: {
        description: 'The Rename attachments in current note command, which renames attachments where they are.',
        name: 'Rename attachments command'
      },
      tokens: 'See available tokens'
    },
    attachmentPathPreview: {
      description: 'A new attachment {{attachment}} in the note {{note}} would be saved as:\n{{path}}\nWhether it is renamed at all is still decided by the rename attachments mode.',
      error: 'The templates cannot be resolved for the note {{note}}:\n{{error}}',
      name: 'Preview'
    },
    attachmentRenameMode: {
      description: 'When attaching files:',
      name: 'Attachment rename mode'
    },
    attachmentUnitFolderPaths: {
      description: 'Treat the following folders as a single attachment. When {{command}} moves an attachment from one of them, the whole folder moves along with it.\nUse this for attachments that are really a folder: a saved page next to its files folder, a drawing next to the images it references.\nInsert each path on a new line.\n{{pathSyntax}}\nIf the setting is empty, every attachment is moved on its own, which is the behavior without this setting.',
      name: 'Attachment unit folders'
    },
    collectAttachmentUsedByMultipleNotesMode: {
      description: 'When the collected attachment is used by multiple notes:',
      name: 'Collect attachment used by multiple notes mode'
    },
    collectedAttachmentFileName: {
      description: 'See available {{tokens}}.\nLeave empty to keep the current attachment file name.',
      name: 'Collected attachment file name'
    },
    collectedAttachmentFolderPath: {
      description: 'Where the {{command}} commands put an attachment. Start with {{relativePrefix}} for paths relative to parent folder of note.\nSee available {{tokens}}.\nLeave empty to use the same folder as new attachments.',
      name: 'Collected attachment folder path'
    },
    convertImagesToJpegMode: {
      description: 'Which images to convert to JPEG:',
      name: 'Convert images to JPEG mode'
    },
    customTokens: {
      description: 'Custom tokens to be used.\nSee the {{documentation}} for more information.\n⚠️ Custom tokens can be an arbitrary JavaScript code. If poorly written, it can cause the data loss. Use it at your own risk.',
      name: 'Custom tokens'
    },
    defaultImageSize: {
      description: 'The default image size.\nCan be specified in pixels ({{pixels}}) or percentage of the full image size ({{percentage}}).\nLeave blank to use the original image size.',
      name: 'Default image size'
    },
    downloadNetworkImages: {
      description: 'When collecting attachments, automatically download network images referenced in markdown and save them locally.',
      name: 'Download network images'
    },
    duplicateNameSeparator: {
      description: 'When you are pasting/dragging a file with the same name as an existing file, this separator will be added to the file name.\nE.g., when you are dragging file {{existingFile}}, it will be renamed to {{firstAvailableName}}, {{secondAvailableName}}, etc, getting the first name available.',
      name: 'Duplicate name separator'
    },
    excludeExtensionsFromMultipleNotesCheck: {
      description: 'Skip the multiple notes check entirely for attachments with the following file extensions, during the {{collectCommand}} and {{moveCommand}} commands. Use it for file types that are shared between notes on purpose, so they are collected like any other attachment instead of asking every time.\nInsert each extension on a new line, with or without the leading dot. Matching ignores case, and a compound extension such as {{compoundExtension}} works too.\nThe Delete unused attachments command is deliberately not affected: it keeps counting every note that references the attachment, so a shared file is never trashed. If the setting is empty, no attachments are exempt.',
      name: 'Exclude extensions from multiple notes check'
    },
    excludePathsFromAttachmentCollecting: {
      description: 'Exclude attachments from the following paths when the {{command}} command is executed.\nInsert each path on a new line.\n{{pathSyntax}}\nIf the setting is empty, no paths are excluded from attachment collecting.',
      name: 'Exclude paths from attachment collecting'
    },
    excludePathsFromMultipleNotesCheck: {
      description: 'Ignore notes from the following paths when checking whether an attachment is used by multiple notes during the {{collectCommand}} and {{moveCommand}} commands.\nInsert each path on a new line.\n{{pathSyntax}}\nIf the setting is empty, no notes are ignored.',
      name: 'Exclude paths from multiple notes check'
    },
    generatedAttachmentFileName: {
      description: 'See available {{tokens}}.',
      name: 'Generated attachment file name'
    },
    groups: {
      advanced: 'Advanced',
      attachmentOperations: 'Templates by operation',
      collectedAttachments: 'Collected attachments',
      core: 'Core',
      customTokens: 'Custom tokens',
      images: 'Images',
      moveRenames: 'Move/renames',
      path: 'Path',
      specialCharacters: 'Special characters'
    },
    insertedLinkText: {
      description: 'Display text for inserted links to non-image attachments. Use {{attachmentFileName}} to show the attachment name, or {{originalAttachmentFileName}} to show the arrival name. Leave blank for the default. Explicit aliases and image sizes take priority; link delimiters use full width equivalents.',
      name: 'Inserted link text'
    },
    jpegQuality: {
      description: 'The smaller the quality, the greater the compression ratio.',
      name: 'JPEG Quality'
    },
    locationForNewAttachments: {
      description: 'Start with {{relativePrefix}} for paths relative to parent folder of note.\nSee available {{tokens}}.\nDot-folders like {{dotFolder}} are not recommended, because Obsidian does not track them. You might need to use the {{unhidePlugin}} plugin to manage them.',
      name: 'Location for new attachments'
    },
    manuallyRenamedAttachmentFileName: {
      description: 'The name pattern the {{command}} command gives each attachment of the note, in the folder it already sits in. See available {{tokens}}.\nLeave empty to use the generated attachment file name.',
      name: 'Manually renamed attachment file name'
    },
    markdownUrlFormat: {
      description: 'Format for the URL that will be inserted into Markdown when an attachment is added. It is applied at that moment only: a link Obsidian rewrites later, when a note or an attachment is renamed or moved, gets the default format.\nSee available {{tokens}}.\nLeave blank to use the default format.',
      name: 'Markdown URL format'
    },
    moveAttachmentToProperFolderUsedByMultipleNotesMode: {
      description: 'When the attachment is used by multiple notes:',
      name: 'Move attachment to proper folder used by multiple notes mode'
    },
    networkImageDownloadTimeoutInSeconds: {
      description: 'The timeout in seconds for downloading each network image.',
      name: 'Network image download timeout in seconds'
    },
    notePriorities: {
      name: 'Note priorities'
    },
    orphanAttachmentScanMode: {
      description: 'Whether {{command}} also looks for attachments no note owns at all.\nThe sweep normally reaches an attachment folder through the note that owns it, so a folder whose note has been deleted - by a sync client, say, which fires no event this plugin can see - is never visited and its files stay forever.\nThe folders to look in have to be named, because the attachment folder setting is a template that cannot be run backwards: there is no single place attachments live that this plugin could work out on its own.\n{{modes}}\nApplies only to the whole-vault command. Nothing is ever deleted without the confirmation dialog first listing it.',
      name: 'Find attachments no note owns'
    },
    orphanAttachmentScanPaths: {
      description: 'The folders the pass above looks in.\nInsert each path on a new line.\n{{pathSyntax}}\nIf the setting is empty, nothing is checked and the pass does nothing.',
      name: 'Paths to look in'
    },
    otherPluginIdsForAttachmentRename: {
      description: 'The plugins the mode above is scoped to. Pick them by name; only plugins currently installed can be picked.\nA plugin that is disabled or uninstalled keeps its place in the list, shown by its id, so re-enabling it needs no change here.',
      name: 'Plugins'
    },
    pages: {
      advanced: {
        description: 'Link format, display text, and the operation timeout.'
      },
      attachmentOperations: {
        description: 'A folder and a file name of their own for each operation: pasting, dropping, downloading a network image, collecting, a note rename and the Rename command. An empty template means the default from Core.'
      },
      collectedAttachments: {
        description: 'How attachments are gathered into a note\'s folder, including network images and shared attachments.'
      },
      customTokens: {
        description: 'JavaScript tokens you define yourself for use in the path and file name templates.'
      },
      images: {
        description: 'Default size, JPEG conversion, and metadata handling for images.'
      },
      moveRenames: {
        description: 'How attachments follow their note when it is renamed or moved.'
      },
      path: {
        description: 'Which notes and folders the plugin acts on, and which extensions count as attachments.'
      },
      specialCharacters: {
        description: 'Characters stripped from generated names, and what replaces them.'
      }
    },
    pathEntrySyntax: {
      escape: 'To use *, ? or [ literally, put a backslash before it.',
      glob: 'are globs: * matches within a name, ** across folders, ? one character and [abc] one of a set. A glob without a / matches a file or folder name at any depth, a glob with a / is matched from the vault root, and a trailing / matches folders only.',
      intro: 'Each line is a plain path, a glob or a regular expression. Matching ignores case.',
      plainPath: 'is a plain path: it matches that path from the vault root, and everything inside it.',
      regularExpression: 'is a regular expression, tested against the full path. Its flags are honored.'
    },
    propertyImageDownloadsExcludedProperties: {
      description: 'The properties the mode above leaves alone, one name per line, matched exactly.',
      name: 'Excluded properties'
    },
    propertyImageDownloadsIncludedProperties: {
      description: 'The properties the mode above reads, one name per line, matched exactly.',
      name: 'Properties to download from'
    },
    propertyImageDownloadsMode: {
      description: 'Whether network images are also downloaded from image URLs in the note\'s properties, a single value or a list.\nEach URL whose response is an image is replaced with a link to the downloaded file. Anything else, such as a page link, is left as it is.\n{{modes}}\nApplies when collecting attachments and to the {{command}} command.',
      name: 'Property image downloads'
    },
    renameAttachmentsCreatedByOtherPluginsMode: {
      description: 'Whether to apply the attachment folder and file name settings to attachments that OTHER plugins create.\nSome plugins write an attachment into the vault under a name of their own, without asking Obsidian where it belongs. When this is on, such a file is moved and renamed right after it appears.\nOnly files created while a note is open, and linked from a note, are touched: a file no note links to is data another plugin keeps for itself and stays where it was written. Files arriving from a sync or a vault import are never touched.\n{{modes}}\nThe creating plugin is identified from the call stack of the write. That is best-effort: no plugin is identified for a file written by Obsidian itself, by a sync client, or by a plugin that defers its write. Such a file counts as NOT being in the list below.',
      name: 'Rename attachments created by other plugins'
    },
    renameAttachmentsToLowerCase: 'Rename attachments to lower case',
    renamedAttachmentFileName: {
      description: 'See available {{tokens}}.\nLeave empty to keep the current attachment file name.',
      name: 'Renamed attachment file name'
    },
    resetToSampleCustomTokens: {
      message: 'Are you sure you want to reset the custom tokens to the sample custom tokens? Your changes will be lost.',
      title: 'Reset to sample custom tokens'
    },
    screenshotFilePaths: {
      description: 'Used only while Keep the names of pasted image files that are not screenshots is on. Some screenshot tools copy the capture to the clipboard as a file, for example PixPin with Copy images as files, or the Windows Snipping Tool. A pasted image file on one of these paths counts as a pasted image. So does any image file written less than a minute before it is pasted.\nInsert each path on a new line.\nYou can use a folder path, or {{regularExpression}}.\nA folder path is a full path on your computer, not a vault path; on macOS and Linux, leave off its trailing slash. A regular expression is tested against the full path of the file, ignoring case.\nAn image you drag in is never a pasted image, whatever its path.',
      name: 'Screenshot file paths'
    },
    shouldCollectAttachmentsAutomatically: {
      description: 'Collect a note\'s attachments each time the note changes, as if Collect attachments in current note had been run on it. This moves files without asking, on every save of the note, so it is off by default.',
      name: 'Collect attachments automatically'
    },
    shouldCommitBulkOperations: {
      description: 'If enabled and the vault is in a git repository, each run of Collect attachments, Delete unused attachments, Move attachment to proper folder and Prune original attachment names is recorded as its own commit, so Undo a bulk operation, or git revert, can undo it. Whatever was pending before the run is committed first, separately. Desktop only.',
      name: 'Commit bulk operations to git'
    },
    shouldConvertPastedImagesToJpeg: {
      description: 'Whether to convert pasted images to JPEG. Applies only when the PNG image content is pasted from the clipboard directly. Typically, for pasting screenshots.',
      name: 'Should convert pasted images to JPEG'
    },
    shouldDeduplicateIdenticalAttachments: {
      description: 'When an attachment is collected, moved to its proper folder, or renamed after another plugin created it, and its destination already holds a file with exactly the same content, keep only that file: every link to the incoming attachment is pointed at it, and the incoming attachment is moved to the trash. A destination holding different content still gets the duplicate-name suffix.',
      name: 'Deduplicate identical attachments'
    },
    shouldFollowObsidianAttachmentLocation: {
      description: 'If enabled, new attachments go wherever Obsidian\'s own Files and links > Default location for new attachments says, and Location for new attachments below is not used. The file name settings still apply.',
      name: 'Follow Obsidian attachment location'
    },
    shouldKeepNamesOfPastedNonScreenshotFiles: {
      description: 'If enabled, Only pasted images keeps the name of a pasted image file unless it looks like a screenshot: it was written less than a minute before it is pasted, or it matches Screenshot file paths. Turn it on if you copy real image files in a file manager and want their names kept. If disabled, every pasted image is renamed, whichever screenshot tool copied it.',
      name: 'Keep the names of pasted image files that are not screenshots'
    },
    shouldPreserveImageMetadata: {
      description: 'If enabled, the EXIF, GPS, XMP and ICC profile data of a converted image is carried into the JPEG. Only works when the original is already a JPEG; nothing else stores that data in a form that can be copied across.\nEnable it if you rely on the geolocation of your photos, for example to plot them on a map. Leave it off if you share your vault, since the same data also carries camera serial numbers and the times and places the photos were taken.\nThe orientation is always reset, because the conversion has already rotated the pixels.',
      name: 'Should preserve image metadata'
    },
    shouldRenameCollectedAttachments: {
      description: 'If enabled, attachments processed via the {{command}} commands will be renamed according to the {{setting}} setting.',
      name: 'Should rename collected attachments'
    },
    shouldSkipCollectingAttachmentsReferencedByRawPath: {
      description: 'When collecting an attachment, also scan every note\'s raw text for the attachment\'s path or file name. If another note references it in a format Obsidian does not index (e.g. via other plugins\' custom syntaxes or raw HTML), the attachment is treated as still used and is left in place. This prevents losing attachments referenced by non-standard syntaxes, at the cost of a slower collect.',
      name: 'Skip collecting attachments referenced by a raw path'
    },
    shouldWarnWhenOriginalAttachmentNameIsUnknown: {
      description: '{{originalNameToken}} is the name an attachment arrived with, remembered across every rename this plugin sees. When it is not known — the file predates the record, was renamed outside Obsidian, or was synced from another device — the current name is used instead, and this warns once per operation. A template that wants the current name uses {{currentNameToken}} and never warns.',
      name: 'Warn when an original attachment name is unknown'
    },
    sidecarExtensions: {
      description: 'Companion file extensions, one per line (with or without a leading dot). For example, document.html.p7s follows document.html, and video.srt follows a unique video.mkv. Missing or ambiguous bases keep their sidecar names. Clear the list to disable pairing, and use the reset button to restore the default extensions.',
      name: 'Sidecar extensions',
      resetToDefault: 'Restore the default extensions'
    },
    specialCharacters: {
      description: 'Special characters in attachment folder and file name to be replaced or removed.\nLeave blank to preserve special characters.',
      name: 'Special characters'
    },
    specialCharactersReplacement: {
      description: 'Replacement string for special characters in attachment folder and file name.\nLeave blank to remove special characters.',
      name: 'Special characters replacement'
    },
    timeoutInSeconds: {
      description: 'The timeout in seconds for all operations.\nIf {{zero}} is set, the operations execution timeout is disabled.',
      name: 'Timeout in seconds'
    }
  },
  promptWithPreviewModal: {
    fileNameTitle: 'Rename attachment file',
    folderTitle: 'Choose attachment folder',
    previewModal: {
      title: 'Preview attachment file \'{{fullFileName}}\''
    },
    title: 'Provide a value for the prompt token'
  },
  regularExpression: '/regular expression/',
  releaseNotes: {
    versionMismatch: {
      message: 'Your settings file {{settingsFile}} has version {{storedVersion}}, which is newer than the current plugin version {{pluginVersion}}. The plugin might not work as expected. Please update the plugin to the latest version or ensure that the settings are correct.',
      title: '{{pluginName}} version mismatch'
    },
    versions: {
      '10.0.0': 'The format of tokens has been changed. Please update your tokens accordingly. See the {{documentation}} for more information.',
      '11.0.0': 'Custom tokens that read the attachment content must be updated. The synchronous {{oldProperty}} property was replaced with the deferred {{newMethod}} method. See the {{documentation}} for migration details.',
      '17.7.0': 'Your settings may have been reset to their defaults. Please check them.\n\nIn earlier versions, if Obsidian could not read this plugin\'s {{settingsFile}} (a very busy vault, or a locked file), the plugin could save its defaults over your settings without telling you.\n\n1. Open the plugin\'s settings and look at {{followSetting}} first. If you had turned it off and it is on again, your settings were probably reset, and new attachments have been going to Obsidian\'s own location.\n2. To get the other settings back, use the {{recoveryCopies}} button in the plugin\'s settings, if it is there. It appears only when this device kept a copy, and a reset did not always leave one. Otherwise, restore {{settingsFile}} from a backup or from your sync tool\'s version history.\n\nFrom this version on, a settings file that cannot be read is left untouched, and a notice tells you.'
    }
  },
  renameAttachments: {
    done: 'Renamed {{renamedCount}} attachment(s) of \'{{noteFilePath}}\'.',
    doneWithSkipped: 'Renamed {{renamedCount}} attachment(s) of \'{{noteFilePath}}\'. Left {{skippedCount}} alone: shared with other notes, inside an attachment unit folder, a sidecar, or ignored. The console names each one.',
    progressBar: {
      message: 'Renaming attachment {{iterationString}} - \'{{attachmentFilePath}}\'.',
      title: 'Renaming attachments...'
    }
  },
  settingsMigrationModal: {
    currentValue: 'Currently: {{value}}',
    disabled: 'Disabled',
    emptyList: '(empty)',
    enabled: 'Enabled',
    explanation: '{{sourcePluginName}} used to collect attachments itself and no longer does. It proposes the settings it held, so this vault keeps behaving the way it did.\n\nEach row shows what this plugin holds now and what is proposed. Edit a suggested value, or reset a row to keep the current one. Nothing is written until you press OK.',
    resetTooltip: 'Reset to the current value, leaving this setting as it is',
    title: 'Settings proposed by {{sourcePluginName}}'
  },
  settingsPresets: {
    firstRunNotice: 'Installed. New attachments still go where Obsidian puts them, and only pasted images get a new name.\nUse the recommended settings to save each note\'s attachments in a folder of its own, {{attachmentFolderPath}}, or choose your own settings.',
    folderPerNote: {
      description: 'New attachments go into a folder of their note, {{attachmentFolderPath}}.',
      name: 'A folder per note'
    },
    sameAsObsidian: {
      description: 'New attachments go wherever Obsidian\'s own Files and links > Default location for new attachments says.',
      name: 'Same place as Obsidian'
    }
  }
} as const satisfies DefaultTranslationsBase;
