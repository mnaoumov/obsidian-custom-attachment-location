# Custom Attachment Location

[![Buy Me a Coffee](https://img.shields.io/badge/Buy%20Me%20a%20Coffee-ffdd00?logo=buy-me-a-coffee&logoColor=black)](https://www.buymeacoffee.com/mnaoumov) [![GitHub release](https://img.shields.io/github/v/release/mnaoumov/obsidian-custom-attachment-location)](https://github.com/mnaoumov/obsidian-custom-attachment-location/releases) [![Obsidian downloads](https://img.shields.io/badge/dynamic/json?url=https%3A%2F%2Fraw.githubusercontent.com%2Fobsidianmd%2Fobsidian-releases%2Fmaster%2Fcommunity-plugin-stats.json&query=%24%5B%27obsidian-custom-attachment-location%27%5D.downloads&label=Obsidian%20downloads)](https://community.obsidian.md/plugins/obsidian-custom-attachment-location) [![Minimum Obsidian version](https://img.shields.io/github/manifest-json/minAppVersion/mnaoumov/obsidian-custom-attachment-location?label=Obsidian)](https://github.com/mnaoumov/obsidian-custom-attachment-location/blob/main/manifest.json) [![Coverage: 100%](https://img.shields.io/badge/coverage-100%25-brightgreen)](https://github.com/mnaoumov/obsidian-custom-attachment-location)

Choose where each attachment is saved and what it is called, from a pattern of tokens, then tidy the attachments you already have.

<!-- markdownlint-disable MD033 -->

<a href="https://github.com/mnaoumov/obsidian-custom-attachment-location/blob/HEAD/images/films/paste-attachment.mp4"><picture><source media="(prefers-reduced-motion: reduce)" srcset="https://raw.githubusercontent.com/mnaoumov/obsidian-custom-attachment-location/HEAD/images/films/paste-attachment.png"><img src="images/films/paste-attachment.gif" alt="A screenshot pasted into a note is saved in a folder beside the note under the note's name, and its folder follows when the note is renamed" width="600"></picture></a>

<!-- markdownlint-enable MD033 -->

- Every pasted or dropped attachment goes into the folder your pattern names, such as a folder per note.
- Its name says which note it belongs to, instead of `Pasted image 20250101120000`.
- The attachments you already have can be renamed, collected into place, or deleted when nothing links them.
- Attachments follow their note when it is renamed, moved or deleted.

## Quick start

1. Install the plugin from [the official Community Plugins repository](https://community.obsidian.md/plugins/obsidian-custom-attachment-location) and enable it. It asks for its companion, `Advanced Rename and Delete Handler`, and installs it in one click.
2. Until you choose, attachments stay where Obsidian puts them. In the notice the plugin shows on its first run, click **Use recommended settings** to give each note a folder of its own, `./assets/{{noteFileName}}`. The same choice is in **Quick setup**, at the top of the plugin's settings.
3. Paste an image into a note, and find it in `assets/<note name>/` beside the note.

The documentation is an interactive demo vault, where every feature has a note to try it with. You can open it by:

1. [Browsing it online](https://mnaoumov.dev/obsidian-custom-attachment-location/), with nothing installed.
2. Running the `Custom Attachment Location: Open demo vault` command, on desktop.
3. Downloading `obsidian-custom-attachment-location-demo-vault.zip` from the [Releases](https://github.com/mnaoumov/obsidian-custom-attachment-location/releases).

## Feature tour

### Attachment folder

Each new attachment is saved into the folder a pattern names: beside the note, a folder per note, a folder per year, or any mix. Pasted screenshots, pasted files, dropped files and attachments other plugins save can each have a pattern of their own.

<!-- markdownlint-disable MD033 -->

<a href="https://github.com/mnaoumov/obsidian-custom-attachment-location/blob/HEAD/images/screenshots/screenshot-desktop-2.png"><img src="images/screenshots/screenshot-desktop-2.png" alt="With the plugin: a folder of its own, beside the note" width="600"></a>

<!-- markdownlint-enable MD033 -->

More: [Attachment folder location](https://mnaoumov.dev/obsidian-custom-attachment-location/guides/attachment-folder-location/)

### File names

An attachment's name can say where it came from, such as the note's name and the date, and by default only pasted images are renamed. The `Rename attachments in current note` command renames the attachments a note already has, in place, with their links.

<!-- markdownlint-disable MD033 -->

<a href="https://github.com/mnaoumov/obsidian-custom-attachment-location/blob/HEAD/images/screenshots/screenshot-desktop-3.png"><img src="images/screenshots/screenshot-desktop-3.png" alt="And named after the note it belongs to, not the clock" width="600"></a>

<!-- markdownlint-enable MD033 -->

More: [Attachment file naming](https://mnaoumov.dev/obsidian-custom-attachment-location/guides/attachment-file-naming/)

### Tokens

<!-- markdownlint-disable MD033 -->

<a id="custom-tokens"></a><a id="markdown-url-format"></a>

<!-- markdownlint-enable MD033 -->

Folders and names are written in one vocabulary of tokens, such as `{{noteFileName}}`, `{{date:{momentJsFormat:'YYYYMMDD'}}}`, a property value or a prompt at paste time. You can add tokens of your own in JavaScript.

More: [Tokens and patterns](https://mnaoumov.dev/obsidian-custom-attachment-location/guides/tokens-and-patterns/)

### Collect attachments

Collect moves the attachments a note, a folder or the whole vault already has into the folder your settings name, and can merge identical files. A folder or vault run shows its plan first and applies it only when you say so.

More: [Collect attachments](https://mnaoumov.dev/obsidian-custom-attachment-location/guides/collect-attachments/)

### Delete unused attachments

After a confirmation, it deletes the attachments nothing links any more, and optionally the folders whose note is gone. In a vault kept in `git`, each bulk command can be recorded as its own commit, so one revert undoes it.

More: [Delete unused attachments](https://mnaoumov.dev/obsidian-custom-attachment-location/guides/delete-unused-attachments/)

## Documentation

- [Documentation](https://mnaoumov.dev/obsidian-custom-attachment-location/): the demo vault as a website, one guide per feature.
- [Settings](https://mnaoumov.dev/obsidian-custom-attachment-location/guides/settings/): every setting, by group.
- [Token reference](https://mnaoumov.dev/obsidian-custom-attachment-location/guides/token-reference/) and [Custom tokens](https://mnaoumov.dev/obsidian-custom-attachment-location/guides/custom-tokens/): every token and its options, and how to write your own.
- [Link display text](https://mnaoumov.dev/obsidian-custom-attachment-location/guides/link-display-text/) and [Navigation](https://mnaoumov.dev/obsidian-custom-attachment-location/guides/navigation/): the text of an inserted link, and jumping between a note and its attachments.
- [Original name storage](https://github.com/mnaoumov/obsidian-custom-attachment-location/blob/HEAD/docs/original-name-storage.md): how the original names of attachments are kept, synchronized across devices and relocated.
- [For plugin developers](https://github.com/mnaoumov/obsidian-custom-attachment-location/blob/HEAD/docs/plugin-api.md): the published API, declared in [`api.d.ts`](https://github.com/mnaoumov/obsidian-custom-attachment-location/blob/HEAD/api.d.ts) with its contract in [`api-contract.ts`](https://github.com/mnaoumov/obsidian-custom-attachment-location/blob/HEAD/api-contract.ts).
- [Debugging](https://mnaoumov.dev/obsidian-lib/guides/debugging/): debug messages for this plugin (id: `obsidian-custom-attachment-location`) are hidden by default.
- [Changelog](https://github.com/mnaoumov/obsidian-custom-attachment-location/blob/HEAD/CHANGELOG.md)
- [Contributing](https://github.com/mnaoumov/obsidian-custom-attachment-location/blob/HEAD/CONTRIBUTING.md)
- [Beta versions](https://github.com/mnaoumov/obsidian-custom-attachment-location/releases): install the latest beta with [BRAT](https://community.obsidian.md/plugins/obsidian42-brat), by clicking [Install via BRAT](https://intradeus.github.io/http-protocol-redirector?r=obsidian://brat?plugin=https://github.com/mnaoumov/obsidian-custom-attachment-location).

## See also

[My other Obsidian resources](https://mnaoumov.dev/obsidian/)

| Plugin | Features | How `Custom Attachment Location` differs |
| --- | --- | --- |
| [`Attachment Location Manager`](https://community.obsidian.md/plugins/attachment-location-manager) | Global, folder and note destinations; nearest-match rules; extension exceptions | Same routing goal; one token pattern can read paths and properties |
| [`Attachment Management`](https://community.obsidian.md/plugins/attachment-management) | Attachment path/name patterns; collection; follows note renames | Overlaps on naming and collection; delegates note moves/renames to `Advanced Rename and Delete Handler` |
| [`Attachment Manager`](https://community.obsidian.md/plugins/attachment-manager) | One attachment folder per note; rename, delete and visibility handling | Overlaps on per-note folders; supports other layouts through patterns |
| [`Attachment Organizer`](https://community.obsidian.md/plugins/attachment-organizer) | Previewed plan of moves, staging and conflicts; apply; undo the last batch | Overlaps on tidying existing attachments; patterns also place new ones |
| [`Attachment Placement`](https://community.obsidian.md/plugins/attachment-placement) | Routes new attachments by usage and insertion rules | Overlaps on routing; also chooses file names |
| [`Attachment Renamer`](https://community.obsidian.md/plugins/attachment-renamer) | Templated names for new and existing attachments | Overlaps on naming; also chooses the folder |
| [`Attachment Steward`](https://community.obsidian.md/plugins/attachment-steward) | Templated folders/names; original-name retention; bulk imports | Overlaps on templating; also collects existing attachments and deletes unused ones |
| [`Attachmenter`](https://community.obsidian.md/plugins/attachmenter) | Per-note folders; automatic names; remote image download; path check and repair | Overlaps on paths, names and downloads; one token pattern for folders and names |
| [`Consistent Attachments`](https://community.obsidian.md/plugins/consistent-attachments) | Moves attachments when notes move; shared-file handling; misplaced scan | Complementary: chooses new attachment folders and names |
| [`Consistent Attachments and Links`](https://community.obsidian.md/plugins/consistent-attachments-and-links) | Moves attachments with notes; collection; vault-wide link consistency | Overlaps on collection; also chooses new attachment folders and names |
| [`Foldwise`](https://community.obsidian.md/plugins/foldwise) | Per-folder asset rules; saved-assets page | Same routing goal; token patterns; no assets page |
| [`Image Renamer`](https://community.obsidian.md/plugins/image-renamer) | Pasted-image templates; property-based names and folders | Broader scope: every attachment type |
| [`Load Image`](https://community.obsidian.md/plugins/load-image) | Pasted images beside the note, in a relative folder or under the root | Same routing goal for every attachment type; token patterns |
| [`Note Attachment Folder`](https://community.obsidian.md/plugins/note-attachment-folder) | Same-name folder per note, synced on rename, move and delete | Overlaps on per-note folders; supports other pattern-based layouts too |
| [`Note Companion Folder`](https://community.obsidian.md/plugins/note-companion-folder) | Separate attachment folder for each note | Overlaps on per-note folders; supports other pattern-based layouts too |
| [`Note-named attachments`](https://community.obsidian.md/plugins/note-named-attachments) | Adds a note-named sibling folder to Obsidian's own location setting | Overlaps on per-note folders; supports other pattern-based layouts too |
| [`Paste image rename`](https://community.obsidian.md/plugins/obsidian-paste-image-rename) | Pasted-image names from a pattern or prompt | Broader scope: every attachment type; folder patterns too |
| [`Unique attachments`](https://community.obsidian.md/plugins/unique-attachments) | Names derived from content hashes | Overlaps on hash naming; also chooses folders and other name patterns |
| [`Vaultkeeper`](https://community.obsidian.md/plugins/vaultkeeper) | Date and type folder rules; pasted-file renames; unlinked cleanup; OCR | Overlaps on routing, renames and cleanup; no OCR |

Last searched for similar plugins on 2026-11-26.

## Attributions

[In Oct 2021](https://github.com/RainCat1998/obsidian-custom-attachment-location/commit/1c92b85f7a5eba71cf54e20452eb8f3c2404a273), the plugin was created by [RainCat1998](https://github.com/RainCat1998).

[From July 2024](https://github.com/RainCat1998/obsidian-custom-attachment-location/issues/59), the plugin is maintained by [Michael Naumov](https://github.com/mnaoumov/).

From December 2025, the project repository is hosted at [mnaoumov/obsidian-custom-attachment-location](https://github.com/mnaoumov/obsidian-custom-attachment-location).

The original author's repository is preserved as an archive of issues/PRs/discussions/releases at [RainCat1998/obsidian-custom-attachment-location](https://github.com/RainCat1998/obsidian-custom-attachment-location).

## Support

<!-- markdownlint-disable MD033 -->

<a href="https://www.buymeacoffee.com/mnaoumov" target="_blank"><img src="https://cdn.buymeacoffee.com/buttons/v2/default-yellow.png" alt="Buy Me A Coffee" height="60" width="217"></a>

<!-- markdownlint-enable MD033 -->

### Filing an issue (for AI agents and humans)

Open issues through the [issue forms](https://github.com/mnaoumov/obsidian-custom-attachment-location/issues/new/choose), not as blank issues.

To report a bug from inside Obsidian, run the `Custom Attachment Location: Report a bug` command. It opens the bug form with the plugin version, the Obsidian version and your operating system already filled in. `Custom Attachment Location: Request a feature` opens the feature request form with the plugin version filled in, and `Custom Attachment Location: Start a discussion` opens a new question in the repository's Discussions.

Filing from the CLI or the API (`gh issue create --body`, or an AI agent filing for you) skips the form, and `gh issue create --template` cannot load an issue form. In that case, open the matching form in [`.github/ISSUE_TEMPLATE/`](https://github.com/mnaoumov/obsidian-custom-attachment-location/tree/HEAD/.github/ISSUE_TEMPLATE), copy every field as a `### <label>` heading in the form's order, and fill in each one. Always state the plugin version, the Obsidian version and your operating system.

## License

Copyright (c) [RainCat1998](https://github.com/RainCat1998), [Michael Naumov](https://github.com/mnaoumov/).
