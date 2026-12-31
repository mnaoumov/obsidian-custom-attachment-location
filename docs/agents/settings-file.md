# `data.json`, the defaults of a fresh install and the release notes

## A `data.json` that cannot be read is never a missing one, and an empty `version` is what a reset left

Until 17.7.0 (issue #115) a failed read of `data.json` was taken for a missing file, and the defaults were saved over the user's settings. The guard lives in `@mnaoumov/obsidian-lib` 15 (`data-handler.ts`), and `src/settings/unreadable-data-json.desktop.integration.test.ts` holds this plugin to it: every read fails, once with the busy-vault timeout and once with the permission error a locked file gives, for a start and for a reload followed by a save. It fails against library 14.1.0.

- **The reload route leaves `version` empty.** The defaults stayed in memory and the next save wrote them, so `data.json` held the defaults, `version: ""` and no `__obsidianLib` record. That is the reporter's file exactly. `src/release-notes-component.ts` therefore shows the 17.7.0 note, and only that one, to an existing `data.json` with an empty version, where a fresh install is told nothing.
- **A `data.json` written by hand with no version looks like a reset.** So the integration seed and the demo vault's committed `data.json` set the library's `Show changelog on` to `never`. A new vault that ships or seeds one needs the same, or it opens with the reset warning.
- **Release notes are announced in the update notice, not in a modal at start.** Only `What's new` opens them. The key of a note in `buildReleaseNotes` must be the version that ships it. The version write-back in `shouldShowReleaseNotes` runs on every start, under `never` too.

## A fresh install follows Obsidian's attachment location, so every test vault seeds pattern mode

Since 13.0.0 `shouldFollowObsidianAttachmentLocation` defaults to on. While it is on, `attachmentFolderPath` is not consulted at all, so an integration vault with no `data.json` of ours quietly turns every pattern suite into a test of Obsidian's own setting. `scripts/helpers/plugin-settings-seed.ts` seeds `{ shouldFollowObsidianAttachmentLocation: false }`. The desktop/Android, demo-vault and performance setups all compose it, and a new project that opens a vault needs it too. The demo vault commits a full `data.json` in pattern mode for the same reason: notes 01 and 08 demonstrate patterns and hard-code `assets/<note>`.

**The default stays, and a new user is told about it** (issue #115). `FirstRunNoticeComponent` of `@mnaoumov/obsidian-lib` shows once, only when `data.json` is proven missing, and its `Use recommended settings` button applies the recommended preset. `PluginSettingsComponent.getPresets()` declares both presets, `A folder per note` (recommended) and `Same place as Obsidian`, for the notice and for the `Quick setup` row at the top of the settings tab.

- **A preset sets only the default location.** A folder template of a single operation wins over it and is left alone, because the user wrote it on purpose. A preset is copied into the settings, never linked, so editing one here changes nobody's saved settings.
- **The defaults are not quite a no-op:** `attachmentRenameMode` is `Only pasted images`, so a pasted image gets the generated name. The notice says so; keep its text true when a default changes.
- **A test that deletes `data.json` gets the notice**, and a notice covers controls. `settings-presets.desktop.integration.test.ts` does it on purpose and removes it. The seeded vaults never see it.

The `@mnaoumov/obsidian-lib` base `loadFromFile` writes the full default record to `data.json` when none exists (since `obsidian-dev-utils` 107.0.0, which it was split from; this plugin used to override it to do so). Without that write, nothing on disk tells a fresh install apart from a user who never saved a setting, and a default change moves both.
