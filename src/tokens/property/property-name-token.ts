import { z } from 'zod';

import type { TokenEvaluatorContext } from '../token-evaluator-context.ts';

import {
  formatString,
  stringFormatSchema
} from '../base/string-token-base.ts';
import { TokenBase } from '../base/token-base.ts';

const formatSchema = z.strictObject({
  ...stringFormatSchema.shape
});
type Format = z.infer<typeof formatSchema>;

/**
 * The name of the property a downloaded image URL came from, empty for every other attachment (issue #112).
 */
export class PropertyNameToken extends TokenBase<Format> {
  public constructor() {
    super('propertyName', formatSchema);
  }

  protected override evaluateImpl(context: TokenEvaluatorContext, format: Format): string {
    return formatString(context.propertyName, format);
  }
}
