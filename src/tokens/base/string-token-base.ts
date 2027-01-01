import { extractDefaultExportInterop } from '@mnaoumov/typescript-lib/object-utils';
import { ensureNonNullable } from '@mnaoumov/typescript-lib/type-guards';
import slugify_ from 'slugify';
import { z } from 'zod';

import {
  collapseWhitespace,
  toTitleCase
} from './title-case.ts';

const slugify = extractDefaultExportInterop(slugify_);

export const stringFormatSchema = z.strictObject({
  case: z.enum(['lower', 'title', 'upper']).optional(),
  collapseWhitespace: z.boolean().optional(),
  slugify: z.boolean().optional(),
  trim: z.strictObject({
    length: z.int().positive(),
    side: z.enum(['left', 'right'])
  }).optional()
});

type StringFormat = z.infer<typeof stringFormatSchema>;

export function formatString(value: string, format: StringFormat): string {
  // First, because it normalizes the raw value: truncating or converting to a slug a name whose whitespace has
  // not been collapsed yet would carry the ragged spacing into the result.
  if (format.collapseWhitespace) {
    value = collapseWhitespace(value);
  }

  const trim = format.trim;
  switch (trim?.side) {
    case 'left': {
      value = value.slice(0, trim.length);
      break;
    }
    case 'right': {
      value = value.slice(-trim.length);
      break;
    }
    case undefined: {
      break;
    }
    default: {
      throw new Error(`Invalid trim side: ${ensureNonNullable(trim).side as string}`);
    }
  }

  if (format.slugify) {
    value = slugify(value);
  }

  switch (format.case) {
    case 'lower': {
      return value.toLowerCase();
    }
    case 'title': {
      return toTitleCase(value);
    }
    case undefined: {
      return value;
    }
    case 'upper': {
      return value.toUpperCase();
    }
    default: {
      // eslint-disable-next-line @typescript-eslint/no-unsafe-never -- The `default` of an exhaustive `switch`: the value can still be anything at run time.
      throw new Error(`Invalid case: ${format.case as string}`);
    }
  }
}
