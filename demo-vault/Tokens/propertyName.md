# `{{propertyName}}`

The name of the property a downloaded network image came from, when **Property image downloads** reads the note's properties. Empty for every other attachment, including an image linked in the note body.

One of the tokens in [09 Token reference](<../09 Token reference.md>), which also covers the format syntax and validation every token shares.

## Format schema

```ts
{
  case?: 'lower' | 'title' | 'upper';
  collapseWhitespace?: boolean; // default: false
  slugify?: boolean; // default: false
  trim?: {
    length: number;
    side: 'left' | 'right';
  };
}
```

## Default (omitted) format

`null`, equivalent to `{}`.

## Examples

For an image downloaded from `cover: https://example.com/poster.jpg` in the note `12 Angry Men.md`:

- `{{propertyName}}`: `cover`.
- `{{propertyName:{case:'title'}}}`: `Cover`.
- `{{noteFileName}} -- {{propertyName:{case:'title'}}}`: `12 Angry Men -- Cover`.
