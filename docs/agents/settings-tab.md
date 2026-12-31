# The settings tab

## The settings `Preview` rows resolve under `ActionContext.PreviewTemplates`, which is silent

A `Preview` row under the core templates, and one on each new-attachment operation page, shows where a new attachment would be saved, through `AttachmentPathManager.previewNewAttachmentPath`. It recomputes on every keystroke: each row's render registers an updater with the tab, and the template rows on the same page call `updateAttachmentPathPreviews` from their `onChanged`. A row on another page needs no call, because Obsidian renders it afresh when that page opens.

- **The context must stay non-interactive AND silent.** `isNonInteractiveActionContext` includes it, so `{{prompt}}` answers its placeholder (shown as `{{prompt}}`) and nothing is reported about an unknown original name. `resolvePathTemplate` and `getGeneratedAttachmentFileBaseName` rethrow under it without a notice or a console error, because a notice per keystroke is what a half-typed template would produce; the row shows the error instead.
- **It is a query in every sense.** It claims no self-write path, expects no arrival, prepares no link text, creates no folder and skips the duplicate check. The name-length fit still runs, silently, so a too-long template previews its shortened name.
- **The note is the open one, else `Example folder/Example note.md`,** which need not exist. A token that reads the note itself, such as `{{noteFileCreationDate}}`, shows its error for the example note. The rename mode is not consulted: the row previews what the templates produce, and its text says the mode still decides whether a file is renamed.

## A settings sub-page renders outside the tab's container, so scope classes go on the element

Obsidian renders a `SettingDefinitionPage` into its own `.setting-page` beside the plugin tab's `containerEl`, so a `src/styles/main.scss` rule written as a descendant of `.obsidian-custom-attachment-location` never matches anything on a sub-page. 17.2.0's storage-page rules were that shape and none of them applied, which left the description one word wide beside four buttons (#99). Mark the element itself with `addPluginCssClasses(el, '<class>')` and write the rule as a compound `&.<class>` (`original-name-storage-controls`, `default-image-size-dimension-setting-control`). `original-name-sync-advice.desktop.integration.test.ts` measures the storage page's description width, so it fails if the styles stop reaching it.
