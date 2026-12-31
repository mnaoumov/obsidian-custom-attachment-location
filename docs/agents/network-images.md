# Downloading network images

## A property image is written back as a plain wikilink, and only an `image/*` response is saved

`NetworkImageDownloader` downloads body `![](https://...)` images and, under `Property image downloads`, the http(s) URLs a note's top-level properties hold, a single string or a string in a list (issue #112). Two choices are deliberate:

- **The link is always a wikilink without `!`** (`generateMarkdownLink` with `LinkSyntax.Wikilink`, `isEmbed: false`), whatever `Use [[Wikilinks]]` says, because core reads only wikilinks in properties as links (`frontmatterLinks`). A Markdown link there leaves the file looking unused to every unused-attachment check. Its path still follows `New link format`.
- **A property URL needs an `image/*` response; a body link does not.** A property such as `source` or `url` usually names a page, while `![](...)` already says it is an image, so a body download keeps saving whatever the server calls it. A refused or failed URL stays as it was, and the write-back in `processFrontMatter` replaces a value only while it still equals its URL.

Both kinds name and place their file through the `Downloaded network image` row of `ATTACHMENT_OPERATION_TEMPLATE_KEYS`, under `ActionContext.SaveAttachment`, so a collect's own folder template never applies to them. `{{propertyName}}` and `{{propertyIndex}}` (1-based, empty for a single value) are empty for a body image. A collect downloads body images under `downloadNetworkImages` and property images under the mode, each on its own; the `Download network images in current note` command always downloads body images. `property-image-downloads.desktop.integration.test.ts` covers it end to end, ending on core's `frontmatterLinks`.
