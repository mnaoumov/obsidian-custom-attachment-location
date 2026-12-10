import { z } from 'zod';

import type { TokenEvaluatorContext } from '../token-evaluator-context.ts';

import { TokenBase } from '../base/token-base.ts';

const formatSchema = z.strictObject({
  length: z.number().optional().default(1)
});
type Format = z.infer<typeof formatSchema>;

/**
 * The 1-based position of a downloaded image URL in its list property (issue #112).
 *
 * Empty for a property's single value and for every attachment that did not come from a property, so a template such
 * as `{{noteFileName}}.{{propertyName}}_{{propertyIndex}}` stays usable for both.
 */
export class PropertyIndexToken extends TokenBase<Format> {
  public constructor() {
    super('propertyIndex', formatSchema);
  }

  protected override evaluateImpl(context: TokenEvaluatorContext, format: Format): string {
    return context.propertyIndex === null ? '' : String(context.propertyIndex).padStart(format.length, '0');
  }
}
