import {
  drainCollectedUnhandledAsyncErrors,
  errorToString,
  registerAsyncErrorEventHandler
} from '@mnaoumov/typescript-lib/error';
import { castTo } from '@mnaoumov/typescript-lib/object-utils';
import { loadPrism } from '@obsidian-typings/obsidian-public-latest/implementations';
import { App } from 'obsidian-test-mocks/obsidian';
import {
  beforeEach,
  describe,
  expect,
  it,
  vi
} from 'vitest';

vi.mock('@obsidian-typings/obsidian-public-latest/implementations', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@obsidian-typings/obsidian-public-latest/implementations')>()),
  loadPrism: vi.fn()
}));

// eslint-disable-next-line import-x/first -- vi.mock must precede imports.
import {
  createTokenizedStringLanguageComponent,
  TOKENIZED_STRING_FORMAT_PATTERN,
  TOKENIZED_STRING_LANGUAGE
} from './tokenized-string-language.ts';

interface LayoutReadyTrigger {
  readonly setLayoutReady__: () => void;
}

interface PrismLike {
  readonly languages: Record<string, unknown>;
}

interface PrismTokenWithInside {
  readonly alias?: string;
  readonly inside: unknown;
  readonly pattern: RegExp;
}

interface PrismTokenWithNestedInside {
  readonly inside: Record<string, PrismTokenWithInside | undefined>;
  readonly pattern: RegExp;
}

type RegisteredGrammar = Record<string, PrismTokenWithNestedInside | undefined>;

const mockLoadPrism = vi.mocked(loadPrism);

/**
 * Creates the Prism module the mocked `loadPrism` resolves with.
 *
 * Deliberately a plain object rather than a `strictProxy`: `SyntaxHighlightingComponent` READS
 * `prism.languages[language]` before writing it (it restores the previous grammar on unload), and a strict
 * proxy throws on an absent key — so proxying it would fail the registration it is meant to observe.
 *
 * @param isJavascriptRegistered - Whether the built-in `javascript` grammar the factory nests is registered.
 * @returns The Prism-like module.
 */
function createPrism(isJavascriptRegistered: boolean): PrismLike {
  return {
    languages: isJavascriptRegistered ? { javascript: { keyword: /\bif\b/ } } : {}
  };
}

function isWholeMatch(pattern: RegExp, text: string): boolean {
  return new RegExp(`^(?:${pattern.source})$`).test(text);
}

function loadGrammar(): void {
  const app = App.createConfigured__().asOriginalType__();
  createTokenizedStringLanguageComponent(app).load();
  castTo<LayoutReadyTrigger>(app.workspace).setLayoutReady__();
}

async function registerGrammar(prism: PrismLike): Promise<RegisteredGrammar> {
  mockLoadPrism.mockResolvedValue(castTo<Awaited<ReturnType<typeof loadPrism>>>(prism));
  loadGrammar();
  await vi.waitFor(() => {
    expect(prism.languages[TOKENIZED_STRING_LANGUAGE]).toBeDefined();
  });
  return castTo<RegisteredGrammar>(prism.languages[TOKENIZED_STRING_LANGUAGE]);
}

describe('tokenized-string language', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it('should keep the language id the settings tab highlights with', () => {
    expect(TOKENIZED_STRING_LANGUAGE).toBe('custom-attachment-location-tokenized-string');
  });

  it('should throw when the javascript language is not available', async () => {
    const prism = createPrism(false);
    mockLoadPrism.mockResolvedValue(castTo<Awaited<ReturnType<typeof loadPrism>>>(prism));
    const asyncErrors: unknown[] = [];
    const handler = registerAsyncErrorEventHandler((asyncError) => {
      asyncErrors.push(asyncError);
    });
    try {
      loadGrammar();
      await vi.waitFor(() => {
        expect(asyncErrors).toHaveLength(1);
      });
      expect(errorToString(asyncErrors[0])).toContain('Prism language "javascript" is not registered.');
      expect(prism.languages[TOKENIZED_STRING_LANGUAGE]).toBeUndefined();
    } finally {
      handler.dispose();
      // The collector the test setup installs would fail this test for the very error it asserts.
      drainCollectedUnhandledAsyncErrors();
    }
  });

  it('should nest the javascript grammar into an object format and read a scalar format as a string', async () => {
    const prism = createPrism(true);
    const grammar = await registerGrammar(prism);
    const formatInside = castTo<Record<string, PrismTokenWithInside | undefined>>(
      grammar['expressionWithFormat']?.inside['format']?.inside
    );
    expect(Object.keys(formatInside)).toStrictEqual(['objectFormat', 'scalarFormat']);
    expect(formatInside['objectFormat']?.inside).toBe(prism.languages['javascript']);
    expect(formatInside['objectFormat']?.alias).toBe('language-javascript');
    expect(formatInside['scalarFormat']?.alias).toBe('string');
  });

  it('should anchor every part inside a placeholder with a format, so an object format is never split', async () => {
    const grammar = await registerGrammar(createPrism(true));
    const inside = grammar['expressionWithFormat']?.inside ?? {};
    expect(Object.keys(inside)).toStrictEqual(['prefix', 'token', 'formatDelimiter', 'format', 'suffix']);
    for (const key of ['prefix', 'token', 'formatDelimiter', 'format']) {
      expect(inside[key]?.pattern.source.startsWith('^'), key).toBe(true);
    }
    expect(inside['suffix']?.pattern.source.endsWith('$')).toBe(true);
    const formatInside = castTo<Record<string, PrismTokenWithInside | undefined>>(inside['format']?.inside);
    for (const key of ['objectFormat', 'scalarFormat']) {
      expect(formatInside[key]?.pattern.source.startsWith('^'), key).toBe(true);
    }
  });

  it('should add the two path tokens', async () => {
    const grammar = await registerGrammar(createPrism(true));
    expect(grammar['important']).toBeDefined();
    expect(grammar['operator']).toBeDefined();
  });

  it.each([
    '{{date:YYYY-MM-DD}}',
    '{{date:{momentJsFormat:\'YYYY\'}}}',
    '{{prompt:{defaultValueTemplate:\'{{originalAttachmentFileName}}\'}}}',
    '{{prompt:{defaultValueTemplate:\'{{date:{momentJsFormat:"YYYY"}}}\'}}}'
  ])('should match the whole of %s as one token with a format', async (text) => {
    const grammar = await registerGrammar(createPrism(true));
    const pattern = grammar['expressionWithFormat']?.pattern;
    expect(pattern).toBeDefined();
    expect(isWholeMatch(castTo<RegExp>(pattern), text)).toBe(true);
  });

  it('should match a token without a format', async () => {
    const grammar = await registerGrammar(createPrism(true));
    expect(isWholeMatch(castTo<RegExp>(grammar['expression']?.pattern), '{{noteFileName}}')).toBe(true);
  });

  it('should not match the retired dollar-brace syntax', async () => {
    const grammar = await registerGrammar(createPrism(true));
    // eslint-disable-next-line no-template-curly-in-string -- The retired plugin token syntax, not a JS template literal.
    expect(castTo<RegExp>(grammar['expression']?.pattern).test('${noteFileName}')).toBe(false);
  });

  it('should take a scalar format as text free of braces', () => {
    expect(TOKENIZED_STRING_FORMAT_PATTERN.exec('YYYY-MM-DD}}')?.[0]).toBe('YYYY-MM-DD');
  });

  it('should take an object format up to its own closing brace', () => {
    expect(TOKENIZED_STRING_FORMAT_PATTERN.exec('{a:{b:1}}}}')?.[0]).toBe('{a:{b:1}}');
  });
});
