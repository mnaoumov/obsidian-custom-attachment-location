# Settings

Open **Settings -> Community plugins -> `Custom Attachment Location`** to configure the plugin. Each option below lists the setting key stored in the plugin's `data.json`. Many of these accept **patterns with tokens** - see [03 Tokens and patterns](<./03 Tokens and patterns.md>).

## Quick setup

The row at the top of the settings. It holds two presets, `A folder per note` and `Same place as Obsidian`. A preset sets `shouldFollowObsidianAttachmentLocation` and, for the first one, `attachmentFolderPath`; it changes nothing else. **Apply** shows the changes and asks first, and **Undo** puts the earlier values back. See [01 Attachment folder location](<./01 Attachment folder location.md#quick-setup>).

## Location for new attachments

- `shouldFollowObsidianAttachmentLocation`
  - **On by default since 13.0.0.** New attachments go wherever Obsidian's own **Files and links -> Default location for new attachments** says, and `attachmentFolderPath` is not used. So a fresh install does not move your attachments until you turn it off and pick a pattern, or apply the `A folder per note` preset. This vault has it off, so the pattern demos work. See [01 Attachment folder location](<./01 Attachment folder location.md>).
- `attachmentFolderPath`
  - the folder each new attachment is saved into (a pattern), while `shouldFollowObsidianAttachmentLocation` is off. Start it with `./` for a path relative to the note; otherwise it is relative to the vault root. Defaults to `./assets/{{noteFileName}}`, the location every release before 13.0.0 used out of the box.

## Templates by operation

Every operation that names or places an attachment has a folder and a file name template of its own, named `<operation>AttachmentFolderPath` and `<operation>AttachmentFileName`. Every one is empty by default, and empty means the default, so nothing changes until you fill one in. The defaults are the **Core** rows: `attachmentFolderPath` (or Obsidian's location while `shouldFollowObsidianAttachmentLocation` is on) and `generatedAttachmentFileName`. They sit on the settings page **Templates by operation**, which has one page per operation. Each page's entry reads `Default` until something on it departs from the default, and `Custom` after that.

| Operation page | Keys | What an empty template means |
| --- | --- | --- |
| Pasted screenshot | `pastedImageAttachmentFolderPath`, `pastedImageAttachmentFileName` | The default folder and the generated name. A pasted screenshot is image data on the clipboard, or an image file that counts as pasted (see `shouldKeepNamesOfPastedNonScreenshotFiles` below). |
| Pasted file | `pastedFileAttachmentFolderPath`, `pastedFileAttachmentFileName` | The same, for a pasted file that is not a screenshot, such as one copied in a file manager. |
| Dropped file | `droppedFileAttachmentFolderPath`, `droppedFileAttachmentFileName` | The same, for a file dropped into a note, a canvas, the file explorer or a base. |
| Other new attachment | `otherNewAttachmentFolderPath`, `otherNewAttachmentFileName` | The same, for an attachment saved with no paste or drop: another plugin that saves through Obsidian, or a core feature such as the audio recorder. |
| Downloaded network image | `downloadedNetworkImageAttachmentFolderPath`, `downloadedNetworkImageAttachmentFileName` | The same, for a network image the plugin downloads, from a note body or from a property. `{{propertyName}}` and `{{propertyIndex}}` name where a property image came from. A downloaded image is always named by its template, whatever `attachmentRenameMode` says. |
| Collect attachments | `shouldRenameCollectedAttachments`, `collectedAttachmentFileName`, `collectedAttachmentFolderPath` | The folder: `attachmentFolderPath`, exactly as collecting has always used it. The name: `{{originalAttachmentFileName}}`, the name the attachment arrived with, and only while `shouldRenameCollectedAttachments` is on. |
| Note renamed or moved | `renamedAttachmentFileName` | `{{originalAttachmentFileName}}`. There is no folder template: where an attachment goes when its note moves is `Advanced Rename and Delete Handler`'s decision. |
| Rename attachments command | `manuallyRenamedAttachmentFileName` | `generatedAttachmentFileName`, so the command renames without any setup. There is no folder template, because the command never moves a file. |

A folder template on a new-attachment page wins over `shouldFollowObsidianAttachmentLocation`, as `collectedAttachmentFolderPath` does for collecting. A file name template only says *how* to name an attachment. *Whether* it is renamed is still a switch: `attachmentRenameMode` for new attachments, and `shouldRenameCollectedAttachments` for collecting. So under the default `Only pasted images` a dropped file keeps its name, whatever `droppedFileAttachmentFileName` says. Under `All`, set `droppedFileAttachmentFileName` to `{{originalAttachmentFileName}}` to keep the names of dropped files while everything else is renamed.

## Attachment file naming

- `generatedAttachmentFileName`
  - the name pattern for a newly created attachment.
- `renamedAttachmentFileName`
  - the name pattern used when an attachment is renamed alongside its note.
- `manuallyRenamedAttachmentFileName`
  - the name pattern the `Rename attachments in current note` command gives each attachment of the note, in the folder it already sits in. Empty by default, which means `generatedAttachmentFileName`. See [02 Attachment file naming](<./02 Attachment file naming.md#rename-a-notes-attachments-where-they-are>).
- `attachmentRenameMode`
  - which attachments get renamed on paste: none, only pasted images, or all.
- `shouldKeepNamesOfPastedNonScreenshotFiles`
  - **Off by default.** Off, `Only pasted images` renames every image you paste, whether the clipboard held image data or an image file, so a capture from any screenshot tool is renamed. On, a pasted image file keeps its name unless it looks like a screenshot: it was written less than a minute ago, or `screenshotFilePaths` recognizes its path. Turn it on if you copy real image files in a file manager and want their names kept. Anything you drag in keeps its name either way.
- `screenshotFilePaths`
  - used only while `shouldKeepNamesOfPastedNonScreenshotFiles` is on: where screenshot tools leave the files they copy to the clipboard, so that `Only pasted images` renames a pasted capture from PixPin (with `Copy images as files`), Snipaste or the Windows Snipping Tool. Each entry is a folder on your computer or a `/regular expression/` tested against the file's full path; the defaults cover those tools and the system temp folders. A pasted image file written less than a minute ago counts as a screenshot too. An old image file you copy in a file manager keeps its name, and so does anything you drag in.
- `renameAttachmentsCreatedByOtherPluginsMode`
  - **`None` by default.** Apply the attachment folder and file name settings to attachments **other plugins** create. Some plugins write an attachment into the vault under a name of their own rather than asking Obsidian where it belongs — Media Extended's video screenshots, for instance, or an image you paste into an `Excalidraw` drawing, which `Excalidraw` writes itself rather than Obsidian — which puts them out of this plugin's reach until the file already exists. `attachmentRenameMode` cannot help there, not even on `All`: that setting only governs attachments that go through Obsidian's own save. Once this is not `None`, such a file is moved and renamed just after it appears, and the link the creating plugin inserted is repointed at it — including when that link is still sitting unsaved in the editor, which is the usual case. Only files created while a note is open, and created within the last few seconds, are touched — never files arriving from a sync or a vault import. The note does not have to be the focused one: Media Extended's screenshot command runs in its own player pane, so the active file at that moment is the video, and the most recently used note is used instead. The four values are `None` (leave them alone), `All` (every plugin), `Only listed plugins` and `All except listed plugins` — the last two scoped by `otherPluginIdsForAttachmentRename`.
- `otherPluginIdsForAttachmentRename`
  - the plugins the two list modes of `renameAttachmentsCreatedByOtherPluginsMode` are scoped to, picked by name from the plugins you have installed. Empty by default, and ignored entirely under `None` and `All`. A plugin you disable or uninstall keeps its place in the list, shown by its id, so re-enabling it needs no change here.
  - **Which plugin created a file is worked out from the call stack of the write, and that is best-effort.** Obsidian runs each community plugin's code under a marker naming it, so a write made from that code can be traced back. Nothing names Obsidian's own writes, a sync client's, or a plugin that defers its write past the moment it was asked for — such a file counts as *not* being in the list, so `Only listed plugins` leaves it alone and `All except listed plugins` renames it. If a plugin you listed is not being caught, `All` still works as it always did.
- `duplicateNameSeparator`
  - the separator inserted before the counter when a name already exists (e.g. `file 1.png`).
- `shouldDeduplicateIdenticalAttachments`
  - **Off by default.** When an attachment is collected, moved to its proper folder, or renamed after another plugin created it, and its destination already holds a file with exactly the same content, keep only that file: links to the incoming attachment are pointed at it, and the incoming attachment goes to the trash. Different content still gets the counter. See [05 Collect attachments](<05 Collect attachments.md>).
- `specialCharacters`
  - characters stripped/replaced from generated folder and file names, and from the name a new attachment keeps when it is not renamed (a file dropped under `Only pasted images`, say), so a `#` in it does not break the link.
- `specialCharactersReplacement`
  - the string that replaces those special characters.

## Markdown URL

- `markdownUrlFormat`
  - a pattern for the link text inserted into the note. Leave blank for the default; setting it forces Markdown links even when Obsidian is configured for wikilinks.
  - it applies **when the attachment is added, and only then**. A link that is rewritten later, because the note or the attachment was renamed or moved, gets the default format. A rename cannot rebuild the URL: the pattern may use what existed only at insert time (the pasted content, a `{{prompt}}` answer), and a link carries no mark saying the pattern produced it, so reapplying it would also rewrite links you wrote by hand.

## Link display text

- `insertedLinkText`
  - a token template for the display text of links to non-image attachments, empty by default. Use `{{attachmentFileName}}` to show the attachment's base name, or `{{originalAttachmentFileName}}` to keep the arrival name visible after renaming. Templates made only of these name and extension tokens also apply when linking an existing attachment; other tokens need the asynchronous import preparation. Notes are left alone, and an explicit alias or a cached image size still wins. It replaces the `shouldSetLinkDisplayTextToAttachmentFileName` toggle of 17.1.0 and earlier, which is migrated into `{{attachmentFileName}}`. See [07 Link display text](<./07 Link display text.md>).

## Custom tokens

- `customTokensStr`
  - JavaScript that registers your own tokens (see [04 Custom tokens](<./04 Custom tokens.md>)).

## Collecting attachments

- `shouldCollectAttachmentsAutomatically`
  - collect a note's attachments each time the note changes, without asking. Default off. See [05 Collect attachments](<./05 Collect attachments.md>).
- `shouldRenameCollectedAttachments`
  - rename attachments processed by the `Collect attachments` commands.
- `collectedAttachmentFileName`
  - the name pattern used for collected attachments. `{{originalAttachmentFileName}}` in it is the name the attachment arrived with, so a pattern that prepends the note name does not stack on the next collect; `{{attachmentFileName}}` is the current name. See [05 Collect attachments](<./05 Collect attachments.md#original-attachment-names>).
- `shouldWarnWhenOriginalAttachmentNameIsUnknown`
  - **On by default.** When a pattern reads `{{originalAttachmentFileName}}` for an attachment whose arrival name was never recorded - it predates the record, was renamed outside Obsidian, or was synced from another device - its current name is used and remembered from then on. This setting shows one notice per operation saying how many attachments that was, with a **Details** list. Turn it off to keep the fallback and lose the notice. Each fallback is still logged to the debug console.
- `collectedAttachmentFolderPath`
  - the folder the `Collect attachments` commands put an attachment into (a pattern), when that is not where *new* attachments go. Empty by default, which means collecting uses `attachmentFolderPath` exactly as it always has. Set it to decouple the two destinations - a shared `_Attachments` folder while you are working on a note, and `./{{noteFileName}}.assets` beside the note once you collect it for export. Only the collecting commands read it; **Move attachment to proper folder** keeps using `attachmentFolderPath`, because it answers where an attachment *belongs*, which is the new-attachment location. See [05 Collect attachments](<./05 Collect attachments.md>).
- `collectAttachmentUsedByMultipleNotesMode`
  - what to do when a collected attachment is referenced by several notes: cancel, copy, move, prompt, or skip.
- `moveAttachmentToProperFolderUsedByMultipleNotesMode`
  - the same choice for the `Move attachment to proper folder` command.
- `attachmentUnitFolderPaths`
  - folders whose whole hierarchy is one attachment, so collecting moves the entire folder rather than the single linked file. Use it for a saved page next to its `_files/` folder or a drawing next to the images it references. See [05 Collect attachments](<./05 Collect attachments.md>).
- `excludePathsFromAttachmentCollecting`
  - paths ignored by the collecting commands.
- `excludePathsFromMultipleNotesCheck`
  - notes on these paths are ignored when deciding whether a collected attachment is used by multiple notes, so a shared embed (e.g. an `.excalidraw` drawing) does not block collecting.
- `excludeExtensionsFromMultipleNotesCheck`
  - the same question from the other side: attachments with these file extensions skip the multiple-notes check entirely, however many notes reference them. Use it for file types that are shared between notes on purpose. Write one extension per line, with or without the leading dot; matching ignores case, and a compound extension such as `excalidraw.md` works. It is read by **Collect attachments** and **Move attachment to proper folder**, and deliberately not by **Delete unused attachments** - see [08 Delete unused attachments](<./08 Delete unused attachments.md>).
- `orphanAttachmentScanMode`
  - whether **Delete unused attachments in entire vault** also looks for attachments no note owns at all — the case where a note was deleted and its attachment folder was left behind, which nothing leads to any more. `None` (default), `Listed paths`, or `Entire vault`. Applies to the whole-vault command only. See [08 Delete unused attachments](<./08 Delete unused attachments.md>).
- `orphanAttachmentScanPaths`
  - the folders `Listed paths` looks in. Same vocabulary as `attachmentUnitFolderPaths`, matched ignoring case: a plain entry is matched from the vault root, a glob such as `**/!!files` matches a folder name wherever it appears, and `/pattern/flags` is a regular expression. See [05 Collect attachments](<./05 Collect attachments.md>) for the full syntax.
- `shouldSkipCollectingAttachmentsReferencedByRawPath`
  - a safety net for attachments referenced by other plugins' non-standard syntaxes. When on, before collecting an attachment the plugin also scans every note's raw text for the attachment's path or file name; if a note references it in a format Obsidian does not index, the attachment is treated as still used and left in place (it is not moved or renamed). Default off. See [05 Collect attachments](<./05 Collect attachments.md>).

## Renames and deletions — moved to another plugin in 12.0.0

Renames and deletions are handled by **[Advanced Rename and Delete Handler](https://obsidian.md/plugins?id=advanced-rename-and-delete-handler)**, not by this plugin. Two plugins handling one rename corrupt links and move attachments twice, so exactly one plugin owns it, and these settings live there:

- `shouldHandleRenames`, `shouldHandleDeletions` (spelled `shouldDeleteOrphanAttachments` here before 12.0.0), `shouldRenameAttachmentFiles`, `shouldRenameAttachmentFolder`, `shouldRescueSharedAttachments`, `emptyFolderBehavior`, `treatAsAttachmentExtensions`, `notePriorities`, `includePaths` and `excludePaths`.

Upgrading offers to move whatever you had set into that plugin, once. Until you accept, your values are kept in `proposedRenameDeleteSettings` below and the offer returns; cancelling does not throw them away.

Five of those settings still matter to **this** plugin's own commands — Collect attachments, Delete unused attachments and Go to owning note all need to know what an attachment is, which paths to skip, which note owns a shared attachment and what to do with an emptied folder. This plugin reads them back from `Advanced Rename and Delete Handler` rather than keeping a second copy, so there is one place to set them.

Two things follow:

- **`includePaths` / `excludePaths` now scope both plugins.** Excluding a folder from rename handling also excludes it from this plugin's Collect attachments and Delete unused attachments.
- **This plugin needs `Advanced Rename and Delete Handler`, and does nothing without it.** While it is missing, disabled, or older than 1.2.0 — the version that first hands these values back — this plugin loads nothing, says why in a notice and in its settings tab, and installs it in one click. It finishes loading the moment the other plugin appears, with no restart. Installing it changes nothing on its own: its defaults do nothing until you turn renames or deletions on, and the values you had set here are offered in its migration dialog. This vault installs it for you on first open.

## Image conversion and size

- `convertImagesToJpegMode`
  - convert pasted/dragged images to JPEG (none, only clipboard PNGs, all, or all except existing JPEGs).
- `jpegQuality`
  - the JPEG quality (0-1) used for conversion.
- `shouldPreserveImageMetadata`
  - carry the original's EXIF, GPS, XMP and ICC profile data into the converted JPEG, so photos keep the geolocation that mapping plugins read. Only works when the original is already a JPEG, since nothing else stores that data in a copyable form, and the orientation is always reset because the conversion has already rotated the pixels. Default off: the same data also carries camera serial numbers and the times and places the photos were taken, which matters if you share your vault.
- `defaultImageSize`
  - a default size applied to inserted images (blank leaves them untouched).
- `defaultImageSizeDimension`
  - whether `defaultImageSize` sets the width or the height.

## Network images

- `downloadNetworkImages`
  - download remote images referenced in a note into the vault.
- `networkImageDownloadTimeoutInSeconds`
  - how long to wait for each network image download.
- `propertyImageDownloadsMode`
  - whether image URLs in the note's properties are downloaded too: `Off` (the default), `All properties` or `Only listed properties`. A single value and every string in a list are read; nested objects are not. A URL is saved only when its response is `image/*`, so a page link such as `source` stays as it is. Each saved URL is replaced with a wikilink without `!`, such as `cover: "[[Movie.jpg]]"`, even when **`Use [[Wikilinks]]`** is off, because Obsidian reads only wikilinks in properties as links. The path inside it follows **New link format**.
- `propertyImageDownloadsExcludedProperties`
  - the properties `All properties` leaves alone. Default `source` and `url`.
- `propertyImageDownloadsIncludedProperties`
  - the properties `Only listed properties` reads, such as `cover` and `gallery`.

Both kinds of download run when a note is collected. The command **Download network images in current note** runs them on their own, collecting nothing else: it downloads every body image whatever `downloadNetworkImages` says, and the property images `propertyImageDownloadsMode` admits.

## Original name storage

Synchronizing original names is worth it only when another device uses this vault and a template reads `{{originalAttachmentFileName}}`. The page says which case this device is in: with Obsidian Sync not connected to a remote vault, the names stay on this device and no folder is created; with it connected and a template reading the name, it recommends **Set up Obsidian Sync**. **Set up Obsidian Sync** refuses when Sync is not connected, or when Sync's own settings would skip the history (it is JSON, so **Sync all other types** must be on). **Set up external sync** is always there for Git, Syncthing, iCloud or a WebDAV client, which the plugin cannot see.

- `pluginDataFolder`
  - the vault folder that should hold the synchronized original-name records, `@Plugin sync data (DO NOT REMOVE)` by default. Changing the value only proposes a destination: nothing moves until you run the relocation action under **Original name storage**, which copies and verifies the full history first. Keep every folder the records have lived in included in your sync tool. See [05 Collect attachments](<./05 Collect attachments.md#original-attachment-names>).
- `shouldAllowHiddenPluginDataFolder`
  - **Off by default.** Allows a hidden folder (one whose name starts with `.`) as `pluginDataFolder`. Obsidian Sync does not carry arbitrary hidden folders, so turn it on only when another tool synchronizes the vault.

## Undoing bulk commands with git

- `shouldCommitBulkOperations`
  - **Off by default, desktop only.** When the vault is in a `git` repository, each run of **Collect attachments**, **Delete unused attachments**, **Move attachment to proper folder** and **Prune original attachment names** is recorded as its own commit: whatever was pending first, as `chore: before OP<n>`, then the run itself, as `OP<n>: <command> in <scope>`. `Undo a bulk operation...` lists those runs and reverts the one you pick, and plain `git revert` does the same. A revert that conflicts is left for you to finish with `git revert --continue` or `git revert --abort`. Outside a `git` repository the setting does nothing, and the commands run as before. Add `.obsidian/` to your `.gitignore` if you do not keep it in `git`, so the workspace layout Obsidian rewrites on its own does not land in the commits.

## Timing and bookkeeping

- `timeoutInSeconds`
  - timeout for the plugin's longer operations (0 means wait indefinitely).
- `version`
  - the settings schema version; managed by the plugin, not edited by hand.
- `proposedRenameDeleteSettings`
  - the rename/delete values this plugin held before 12.0.0, waiting to be offered to `Advanced Rename and Delete Handler`. `null` once the migration is applied, and `null` on a fresh install, which is how the plugin knows never to offer a migration of values you never set. Managed by the plugin, not edited by hand.

## Sidecar extensions

`sidecarExtensions` lists companion extensions. Defaults: `p7s`, `sig`, `asc`, `srt`, `vtt`. An empty list disables pairing. See [02 Attachment file naming](<./02 Attachment file naming.md#sidecar-files>) for matching, imports and grouped renames.
