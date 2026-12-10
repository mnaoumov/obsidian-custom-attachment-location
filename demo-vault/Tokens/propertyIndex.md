# `{{propertyIndex}}`

The 1-based position of a downloaded network image URL in its list property, when **Property image downloads** reads the note's properties. Empty for a property's single value, and for every attachment that did not come from a property.

One of the tokens in [09 Token reference](<../09 Token reference.md>), which also covers the format syntax and validation every token shares.

## Format schema

```ts
{
  length?: number; // default: 1
}
```

## Default (omitted) format

`null`, equivalent to `{}`.

## Examples

For the second image of `gallery:` in the note `12 Angry Men.md`:

- `{{propertyIndex}}`: `2`.
- `{{propertyIndex:{length:2}}}`: `02`.
- `{{noteFileName}}.{{propertyName}}_{{propertyIndex}}`: `12 Angry Men.gallery_2`.
