# Custom Attachment Location

[![Buy Me a Coffee](https://img.shields.io/badge/Buy%20Me%20a%20Coffee-ffdd00?logo=buy-me-a-coffee&logoColor=black)](https://www.buymeacoffee.com/mnaoumov) [![GitHub release](https://img.shields.io/github/v/release/mnaoumov/obsidian-custom-attachment-location)](https://github.com/mnaoumov/obsidian-custom-attachment-location/releases) [![Obsidian downloads](https://img.shields.io/badge/dynamic/json?url=https%3A%2F%2Fraw.githubusercontent.com%2Fobsidianmd%2Fobsidian-releases%2Fmaster%2Fcommunity-plugin-stats.json&query=%24%5B%27obsidian-custom-attachment-location%27%5D.downloads&label=Obsidian%20downloads)](https://community.obsidian.md/plugins/obsidian-custom-attachment-location) [![Minimum Obsidian version](https://img.shields.io/github/manifest-json/minAppVersion/mnaoumov/obsidian-custom-attachment-location?label=Obsidian)](https://github.com/mnaoumov/obsidian-custom-attachment-location/blob/main/manifest.json) [![Coverage: 100%](https://img.shields.io/badge/coverage-100%25-brightgreen)](https://github.com/mnaoumov/obsidian-custom-attachment-location)

Paste a screenshot into [Obsidian](https://obsidian.md/) and it lands in one shared folder as `Pasted image 20250101120000`. A year later that folder holds a thousand files whose names say nothing about which note they belong to.

This plugin decides **where** each attachment is stored and **what** it is called, from a pattern of tokens such as `{{noteFileName}}` and `{{date:{momentJsFormat:'YYYYMMDD'}}}`. It also tidies the attachments you already have: it renames them in place, collects them into the folder your pattern names and deletes the ones nothing links any more. Keeping that true as notes are renamed, moved and deleted is the job of its companion, [Advanced Rename and Delete Handler](https://obsidian.md/plugins?id=advanced-rename-and-delete-handler), which this plugin requires and installs for you in one click.

<!-- markdownlint-disable MD033 -->

<a href="https://github.com/mnaoumov/obsidian-custom-attachment-location/blob/HEAD/images/screenshots/screenshot-desktop-1.png"><img src="images/screenshots/screenshot-desktop-1.png" alt="Every pasted screenshot in one heap, named by the clock" width="600"></a>

<details>
<summary>More screenshots</summary>

<div>
<a href="https://github.com/mnaoumov/obsidian-custom-attachment-location/blob/HEAD/images/screenshots/screenshot-desktop-2.png"><img src="images/screenshots/screenshot-desktop-2.png" alt="With the plugin: a folder of its own, beside the note" width="600"></a>
<a href="https://github.com/mnaoumov/obsidian-custom-attachment-location/blob/HEAD/images/screenshots/screenshot-desktop-3.png"><img src="images/screenshots/screenshot-desktop-3.png" alt="And named after the note it belongs to, not the clock" width="600"></a>
<a href="https://github.com/mnaoumov/obsidian-custom-attachment-location/blob/HEAD/images/screenshots/screenshot-desktop-4.png"><img src="images/screenshots/screenshot-desktop-4.png" alt="Rename the note and its attachments move with it" width="600"></a>
<a href="https://github.com/mnaoumov/obsidian-custom-attachment-location/blob/HEAD/images/screenshots/screenshot-desktop-5.png"><img src="images/screenshots/screenshot-desktop-5.png" alt="The embed still resolves — no broken links" width="600"></a>
<a href="https://github.com/mnaoumov/obsidian-custom-attachment-location/blob/HEAD/images/screenshots/screenshot-mobile-1.png"><img src="images/screenshots/screenshot-mobile-1.png" alt="Every pasted screenshot in one heap, named by the clock" width="270"></a>
<a href="https://github.com/mnaoumov/obsidian-custom-attachment-location/blob/HEAD/images/screenshots/screenshot-mobile-2.png"><img src="images/screenshots/screenshot-mobile-2.png" alt="With the plugin: a folder of its own, beside the note" width="270"></a>
<a href="https://github.com/mnaoumov/obsidian-custom-attachment-location/blob/HEAD/images/screenshots/screenshot-mobile-3.png"><img src="images/screenshots/screenshot-mobile-3.png" alt="And named after the note it belongs to, not the clock" width="270"></a>
<a href="https://github.com/mnaoumov/obsidian-custom-attachment-location/blob/HEAD/images/screenshots/screenshot-mobile-4.png"><img src="images/screenshots/screenshot-mobile-4.png" alt="Rename the note and its attachments move with it" width="270"></a>
<a href="https://github.com/mnaoumov/obsidian-custom-attachment-location/blob/HEAD/images/screenshots/screenshot-mobile-5.png"><img src="images/screenshots/screenshot-mobile-5.png" alt="The embed still resolves — no broken links" width="270"></a>
</div>

</details>

<!-- markdownlint-enable MD033 -->

## Demo vault

**The documentation is a demo vault.** Every feature has a note that explains what it does and why you would want it, and walks you through it with a file you supply.

**[Start reading here](<./demo-vault/00 Start.md>)** — it is plain markdown, so it works on `GitHub` with nothing installed.

A copy of the vault ships with every release. You can access it via any of the following:

1. Running the `Custom Attachment Location: Open demo vault` command, on desktop. The command is not available on mobile, so use the next option there.
2. Downloading `obsidian-custom-attachment-location-demo-vault.zip` from the [Releases](https://github.com/mnaoumov/obsidian-custom-attachment-location/releases). It unzips into a single `obsidian-custom-attachment-location-demo-vault-<version>` folder.
3. Browsing its source in [`demo-vault/`](./demo-vault/README.md) in this repository.

## What it does

- **Choose the folder** each new attachment goes into, from a pattern: beside the note, a folder per note, a folder per year. A fresh install follows Obsidian's own setting until you pick a pattern. [01 Attachment folder location](<./demo-vault/01 Attachment folder location.md>)
- **Choose the file name**, so an attachment says where it came from; by default only pasted images are renamed. Paired signatures and subtitles follow their base through copies and stay protected while the group is used. [02 Attachment file naming](<./demo-vault/02 Attachment file naming.md>)
- **Patterns and tokens**, the vocabulary both are written in, including prompting at paste time, reading frontmatter and your own JavaScript tokens. [03 Tokens and patterns](<./demo-vault/03 Tokens and patterns.md>) · [04 Custom tokens](<./demo-vault/04 Custom tokens.md>) · [09 Token reference](<./demo-vault/09 Token reference.md>)
- **Catch attachments other plugins create**, such as an image pasted into an `Excalidraw` drawing, and move and rename them too. [06 Settings](<./demo-vault/06 Settings.md>)
- **Rename a note's attachments where they are**, by a pattern of their own, with the links following: one command, no folder moves. [02 Attachment file naming](<./demo-vault/02 Attachment file naming.md#rename-a-notes-attachments-where-they-are>)
- **Collect attachments** a note already has into the folder your settings say, for a note, a folder or the whole vault, optionally merging identical files. A folder or vault run shows its plan first (each move, rename and copy, and every conflict), and applies it only when you say so. [05 Collect attachments](<./demo-vault/05 Collect attachments.md>)
- **Delete unused attachments**, after a confirmation, optionally including folders whose note is gone. [08 Delete unused attachments](<./demo-vault/08 Delete unused attachments.md>)
- **Undo a bulk command with `git`**: in a vault kept in `git`, each collect, delete, move or prune run can be recorded as its own commit, so one revert undoes it. Off by default, desktop only. [06 Settings](<./demo-vault/06 Settings.md#undoing-bulk-commands-with-git>)
- **Keep it true over time**: attachments follow their note on rename, move and delete, through `Advanced Rename and Delete Handler`. [06 Settings](<./demo-vault/06 Settings.md>)
- **Link display text**: show an attachment's name or its original arrival name after renaming, using a token template. [07 Link display text](<./demo-vault/07 Link display text.md>)
- **Jump between a note and its attachments**, both ways. [10 Navigation](<./demo-vault/10 Navigation.md>)
- **Remember original file names**, locally by default, with optional cross-device synchronization in a configurable `@Plugin sync data (DO NOT REMOVE)` folder, which the plugin explains with a `README.md` and lists in Obsidian's **Excluded files**. [Original name storage](./docs/original-name-storage.md) covers setup, hidden folders and safe relocation. **Show original file name** on an attachment's menu shows it, and the `Copy original file name` command copies it for a hotkey you bind, from an open attachment or a link under the cursor. [05 Collect attachments](<./demo-vault/05 Collect attachments.md#original-attachment-names>)

## Tokens

Moved to [09 Token reference](<./demo-vault/09 Token reference.md>). For what a pattern is, start at [03 Tokens and patterns](<./demo-vault/03 Tokens and patterns.md>).

### Custom tokens

Moved to [04 Custom tokens](<./demo-vault/04 Custom tokens.md>).

### Markdown URL format

Moved to [06 Settings](<./demo-vault/06 Settings.md>), under `markdownUrlFormat`.

## See also

[My other Obsidian resources](https://mnaoumov.dev/obsidian/)

| Plugin | Features | How `Custom Attachment Location` differs |
| --- | --- | --- |
| [`Attachment Location Manager`](https://community.obsidian.md/plugins/attachment-location-manager) | Global, folder and note destinations; nearest-match rules; extension exceptions | Same routing goal; one token pattern can read paths and frontmatter |
| [`Attachment Management`](https://community.obsidian.md/plugins/attachment-management) | Attachment path/name patterns; collection; follows note renames | Overlaps on naming and collection; delegates note moves/renames to `Advanced Rename and Delete Handler` |
| [`Attachment Manager`](https://community.obsidian.md/plugins/attachment-manager) | One attachment folder per note; rename, delete and visibility handling | Overlaps on per-note folders; supports other layouts through patterns |
| [`Attachment Organizer`](https://community.obsidian.md/plugins/attachment-organizer) | Previewed plan of moves, staging and conflicts; apply; undo the last batch | Overlaps on tidying existing attachments; patterns also place new ones |
| [`Attachment Placement`](https://community.obsidian.md/plugins/attachment-placement) | Routes new attachments by usage and insertion rules | Overlaps on routing; also chooses file names |
| [`Attachment Renamer`](https://community.obsidian.md/plugins/attachment-renamer) | Templated names for new and existing attachments | Overlaps on naming; also chooses the folder |
| [`Attachment Steward`](https://community.obsidian.md/plugins/attachment-steward) | Templated folders/names; original-name retention; bulk imports | Overlaps on templating; also collects existing attachments and deletes unused ones |
| [`Attachmenter`](https://community.obsidian.md/plugins/attachmenter) | Per-note folders; automatic names; remote image download; path check and repair | Overlaps on paths, names and downloads; one token pattern for folders and names |
| [`Consistent Attachments`](https://community.obsidian.md/plugins/consistent-attachments) | Moves attachments when notes move; shared-file handling; misplaced scan | Complementary: chooses new attachment folders and names |
| [`Consistent Attachments and Links`](https://community.obsidian.md/plugins/consistent-attachments-and-links) (maintained by me) | Moves attachments with notes; vault-wide link consistency | Complementary: chooses new attachment folders and names |
| [`Foldwise`](https://community.obsidian.md/plugins/foldwise) | Per-folder asset rules; saved-assets page | Same routing goal; token patterns; no assets page |
| [`Image Renamer`](https://community.obsidian.md/plugins/image-renamer) | Pasted-image templates; frontmatter-based names and folders | Broader scope: every attachment type |
| [`Load Image`](https://community.obsidian.md/plugins/load-image) | Pasted images beside the note, in a relative folder or under the root | Same routing goal for every attachment type; token patterns |
| [`Note Attachment Folder`](https://community.obsidian.md/plugins/note-attachment-folder) | Same-name folder per note, synced on rename, move and delete | Overlaps on per-note folders; supports other pattern-based layouts too |
| [`Note Companion Folder`](https://community.obsidian.md/plugins/note-companion-folder) | Separate attachment folder for each note | Overlaps on per-note folders; supports other pattern-based layouts too |
| [`Note-named attachments`](https://community.obsidian.md/plugins/note-named-attachments) | Adds a note-named sibling folder to Obsidian's own location setting | Overlaps on per-note folders; supports other pattern-based layouts too |
| [`Paste image rename`](https://community.obsidian.md/plugins/obsidian-paste-image-rename) | Pasted-image names from a pattern or prompt | Broader scope: every attachment type; folder patterns too |
| [`Unique attachments`](https://community.obsidian.md/plugins/unique-attachments) | Names derived from content hashes | Overlaps on hash naming; also chooses folders and other name patterns |
| [`Vaultkeeper`](https://community.obsidian.md/plugins/vaultkeeper) | Date and type folder rules; pasted-file renames; unlinked cleanup; OCR | Overlaps on routing, renames and cleanup; no OCR |

Last searched for similar plugins on 2026-11-26.

## For plugin developers

This plugin publishes an API another plugin can call: attachment folder and path reads, a collect action, its full path resolver and a collect-settings handover. It is declared in [api.d.ts](./api.d.ts), with its contract in [api-contract.ts](./api-contract.ts). [Plugin API](./docs/plugin-api.md) explains how to reach it, with or without `@mnaoumov/obsidian-lib`, and why `vault.getConfig('attachmentFolderPath')` is not a seam to read.

## Installation

The plugin is available in [the official Community Plugins repository](https://community.obsidian.md/plugins/obsidian-custom-attachment-location).

### Beta versions

To install the latest beta release of this plugin (regardless if it is available in [the official Community Plugins repository](https://community.obsidian.md) or not), follow these steps:

1. Ensure you have the [BRAT plugin](https://community.obsidian.md/plugins/obsidian42-brat) installed and enabled.
2. Click [Install via BRAT](https://intradeus.github.io/http-protocol-redirector?r=obsidian://brat?plugin=https://github.com/mnaoumov/obsidian-custom-attachment-location).
3. An Obsidian pop-up window should appear. In the window, click the `Add plugin` button once and wait a few seconds for the plugin to install.

## Debugging

By default, debug messages for this plugin (id: `obsidian-custom-attachment-location`) are hidden.

If you need to enable them, refer to the [documentation](https://mnaoumov.dev/obsidian-lib/guides/debugging/).

## Attributions

[In Oct 2021](https://github.com/RainCat1998/obsidian-custom-attachment-location/commit/1c92b85f7a5eba71cf54e20452eb8f3c2404a273), the plugin was created by [RainCat1998](https://github.com/RainCat1998).

[From July 2024](https://github.com/RainCat1998/obsidian-custom-attachment-location/issues/59), the plugin is maintained by [Michael Naumov](https://github.com/mnaoumov/).

From December 2025, the project repository is hosted at [mnaoumov/obsidian-custom-attachment-location](https://github.com/mnaoumov/obsidian-custom-attachment-location).

The original author's repository is preserved as an archive of issues/PRs/discussions/releases at [RainCat1998/obsidian-custom-attachment-location](https://github.com/RainCat1998/obsidian-custom-attachment-location).

## Changelog

All notable changes to this project will be documented in the [CHANGELOG](./CHANGELOG.md).

## Contributing

Contributions are welcome — see [CONTRIBUTING](./CONTRIBUTING.md) to get set up.

## Support

<!-- markdownlint-disable MD033 -->

<a href="https://www.buymeacoffee.com/mnaoumov" target="_blank"><img src="https://cdn.buymeacoffee.com/buttons/v2/default-yellow.png" alt="Buy Me A Coffee" height="60" width="217"></a>

<!-- markdownlint-enable MD033 -->

### Filing an issue (for AI agents and humans)

Open issues through the [issue forms](https://github.com/mnaoumov/obsidian-custom-attachment-location/issues/new/choose), not as blank issues.

To report a bug from inside Obsidian, run the `Custom Attachment Location: Report a bug` command. It opens the bug form with the plugin version, the Obsidian version and your operating system already filled in.

Filing from the CLI or the API (`gh issue create --body`, or an AI agent filing for you) skips the form, and `gh issue create --template` cannot load an issue form. In that case, open the matching form in [`.github/ISSUE_TEMPLATE/`](https://github.com/mnaoumov/obsidian-custom-attachment-location/tree/HEAD/.github/ISSUE_TEMPLATE), copy every field as a `### <label>` heading in the form's order, and fill in each one. Always state the plugin version, the Obsidian version and your operating system.

## License

Copyright (c) [RainCat1998](https://github.com/RainCat1998), [Michael Naumov](https://github.com/mnaoumov/).
