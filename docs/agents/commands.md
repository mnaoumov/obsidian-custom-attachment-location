# Commands

## A command gate belongs on `canExecuteAbstractFile`; `canExecuteAbstractFiles` answers one surface out of three

`AbstractFileCommandHandler` exposes two overridable gates, and they are not interchangeable:

- `canExecuteAbstractFile(abstractFile)` is the per-file predicate. The **command palette** reaches it through `canExecute()` (`shouldAddToCommandPalette() && !!activeFile && this.canExecuteAbstractFile(activeFile)`), the **single-file menu** calls it directly, and the base's `canExecuteAbstractFiles` composes it over every entry.
- `canExecuteAbstractFiles(abstractFiles)` is reached by the **multi-select menu alone**.

So a handler that overrides only the second, leaving the first at its base `return true`, gates one surface out of three — and the other two offer a command that then walks its own filter and does nothing. All three of this repo's gated handlers were that shape, and it was caught only because `excalidraw-source-note-skip.desktop.integration.test.ts` asks `checkCallback(true)` — the same availability question Obsidian asks before listing a command. Every unit test passed while the palette was still offering it, because the unit tests called the override.

Two consequences for anyone adding or changing one:

- **Put the predicate on `canExecuteAbstractFile` and let the base compose it.** All three gated handlers are worked examples: `collect-attachments-in-file-command-handler.ts` (plain `isNote`, so a drawing is still collected from), `delete-unused-attachments-in-file-command-handler.ts` and `move-attachment-to-proper-folder-command-handler.ts` (both `isNoteEx`).
- **Do not open such an override with `super.canExecute()`.** The three handlers used to, and it tests the ACTIVE file — a condition with nothing to do with a menu built from the files the user clicked, and one that turns into a real false negative the moment `canExecuteAbstractFile` is implemented, hiding the multi-select item whenever an unrelated file is open.

## Bulk commands are wrapped in git commits from OUTSIDE the operation queue

The collect, delete-unused, move-to-proper-folder and prune commands run their work inside `BulkOperationCommitComponent.runBulkOperation` (`@mnaoumov/obsidian-lib`), which records each run as `chore: before OP<n>` plus `OP<n>: <summary>` when `shouldCommitBulkOperations` is on, the app is desktop and the vault is in a `git` work tree. The summary is English on purpose (`src/bulk-operations/bulk-operation-summary.ts`): it is a commit subject.

- **Wrap at the command, never inside a queued operation.** The component's settle step calls `flushQueue()`, so a wrap inside an `addToQueue` operation would wait on itself. That is why `collectAttachmentsEntireVault`, `deleteUnusedAttachmentsEntireVault` and `deleteUnusedAttachmentsInAbstractFiles` await the queue (`addToQueueAndWait`), and the file and folder collect commands call `collectAttachmentsInAbstractFilesAndWait`. The automatic collect and the published API are not user-triggered bulk commands and stay unwrapped.
- **Prune flushes the original-name store inside the operation.** The store writes its Markdown files on a debounce, so without `flush()` the run's commit would hold nothing.
- **The heartbeat comes from `loop()`.** Every wrapped command except prune iterates through `loop()`, which reports progress to the lease lock since `obsidian-lib` 10.4.0. A dialog the run opens and leaves waiting, such as the delete confirmation, reports none, so after two minutes the lock reads as stale.
- **`src/bulk-operations/bulk-operation-commit.desktop.integration.test.ts` runs `git` asynchronously, and turns `core.autocrlf` off in its repository.** A blocking `execFileSync` stalls the renderer while `git` rewrites `.git`, and on Windows Obsidian's watcher then drops the events for the files a revert puts back, so the vault never sees them. The machine's `core.autocrlf` rewrites the note's line endings on the revert's checkout. Read an `OP<n>` commit's files with `--no-renames`: `git` otherwise reports the move's copy and delete as one rename.

## `Rename attachments in current note` renames in place, and its empty template is the generated one

`src/rename-attachments/rename-attachments-in-file-command-handler.ts` renames each attachment a Markdown note links, through `AttachmentPathManager.getRenamedAttachmentPath` under `ActionContext.RenameAttachments`. It never changes a folder: that is collecting's job, and an attachment kept in a shared folder on purpose stays there. A template's subfolder part is dropped, a taken name gets the duplicate suffix, and an attachment parked under that suffix beside its taken name stays put, so a rerun converges.

- **`manuallyRenamedAttachmentFileName` empty means `generatedAttachmentFileName`**, unlike the collect and note-rename templates, whose empty value keeps the name. Keeping the name would make the command do nothing by default.
- **It skips four kinds**, each counted in the closing notice and named in the console: a path the handler ignores, a file inside an attachment unit folder, a sidecar with a base (`findSidecarBase`; the base's rename carries it), and an attachment another note links too (notes the multiple-notes check excludes do not count).
- **Canvas is out**: its text-node embeds are not in the metadata cache, so `renameSafe` would leave them on the old name.
- It is wrapped in `runBulkOperation` from outside `addToQueueAndWait`, like the other bulk commands.
