import { ensureNonNullable } from '@mnaoumov/typescript-lib/type-guards';
import {
  describe,
  expect,
  it
} from 'vitest';

import type { OriginalAttachmentNameOperation } from './original-attachment-name-history.ts';

import {
  isRetiredSourcePathOperation,
  OriginalAttachmentNameHistory
} from './original-attachment-name-history.ts';

const FOLDERS = ['a', 'a/b', 'ab', 'c', 'c/d/e'];
const FILE_NAMES = ['1.pdf', '2.pdf', '3.pdf'];

type Entry = readonly [string, OriginalAttachmentNameOperation];
type KnownPath = readonly [path: string, name: string, observed: readonly string[]];

function compareEntries([firstKey, first]: Entry, [secondKey, second]: Entry): number {
  return first.time - second.time || (firstKey < secondKey ? -1 : 1);
}

/**
 * Creates a repeatable source of numbers.
 *
 * @param seed - The seed.
 * @returns A function returning an integer from 0 up to, not including, its argument.
 */
function createRandom(seed: number): (limit: number) => number {
  const MODULUS = 2_147_483_647;
  const MULTIPLIER = 48_271;
  let state = seed;
  return (limit) => {
    state = state * MULTIPLIER % MODULUS;
    return state % limit;
  };
}

function createRandomEntries(random: (limit: number) => number): Entry[] {
  const OPERATION_COUNT = 120;
  const TIME_LIMIT = 80;
  const OBSERVED_ODDS = 3;
  const KEYS = Array.from({ length: OPERATION_COUNT }, (_, index) => `${String(random(OPERATION_COUNT))}-${String(index)}`);
  return KEYS.map((key) => {
    const time = random(TIME_LIMIT);
    const observed = random(OBSERVED_ODDS) === 0 ? { observed: [pick(KEYS), pick(KEYS), pick(KEYS)] } : {};
    const operations: readonly OriginalAttachmentNameOperation[] = [
      { fileName: `${key}.pdf`, kind: 'arrival', path: pickFile(), time },
      { fileName: `${key}.pdf`, kind: 'arrival', path: pickFile(), time },
      { fileName: `${key}-edited.pdf`, kind: 'edit', path: pickFile(), time },
      { ...observed, kind: 'remove', path: pickFile(), time },
      { ...observed, kind: 'rename', path: pickFile(), target: pickFile(), time },
      { ...observed, isFolder: true, kind: 'remove', path: pickFolder(), time },
      { ...observed, isFolder: true, kind: 'rename', path: pickFolder(), target: pickFolder(), time }
    ];
    return [key, ensureNonNullable(operations[random(operations.length)])];
  });

  function pick(values: readonly string[]): string {
    return ensureNonNullable(values[random(values.length)]);
  }

  function pickFile(): string {
    return `${pick(FOLDERS)}/${pick(FILE_NAMES)}`;
  }

  function pickFolder(): string {
    return `${pick(FOLDERS)}${pick(['', '-moved', '/c'])}`;
  }
}

function readHistory(history: OriginalAttachmentNameHistory): KnownPath[] {
  return [...history.names].map(([path, name]) => [path, name, history.getObserved(path)]);
}

/**
 * The full replay that every merge ran up to 17.8.0, kept as the reference for what a merge must add up to.
 *
 * @param entries - Every operation.
 * @returns The known paths in the order of the lookup.
 */
function replayInFull(entries: readonly Entry[]): KnownPath[] {
  const names = new Map<string, string>();
  const identities = new Map<string, Set<string>>();
  for (const [key, operation] of [...entries].sort(compareEntries)) {
    if (operation.fileName !== undefined) {
      identities.set(operation.path, new Set([...(identities.get(operation.path) ?? []), key]));
      if (operation.kind === 'edit' || !names.has(operation.path)) {
        names.set(operation.path, operation.fileName);
      }
      continue;
    }
    const paths = operation.isFolder ? [...names.keys()].filter((path) => path.startsWith(`${operation.path}/`)) : [operation.path];
    for (const path of paths) {
      const known = identities.get(path);
      if (operation.observed?.every((id) => !(known?.has(id) ?? false))) {
        continue;
      }
      const name = names.get(path);
      identities.delete(path);
      names.delete(path);
      if (known === undefined || name === undefined || operation.target === undefined) {
        continue;
      }
      const target = operation.target + path.slice(operation.path.length);
      identities.set(target, new Set([...(identities.get(target) ?? []), ...known]));
      if (!names.has(target)) {
        names.set(target, name);
      }
    }
  }
  return [...names].map(([path, name]) => [path, name, [...(identities.get(path) ?? [])]]);
}

describe('OriginalAttachmentNameHistory', () => {
  it.each(Array.from({ length: 40 }, (_, index) => index + 1))('adds up to the full replay whatever order the operations arrive in (seed %i)', (seed) => {
    const MAX_BATCH_LENGTH = 6;
    const random = createRandom(seed);
    const entries = createRandomEntries(random);
    for (const delivery of [entries, [...entries].sort(compareEntries)]) {
      const history = new OriginalAttachmentNameHistory();
      let count = 0;
      while (count < delivery.length) {
        // A batch starts with operations the history may already have.
        const start = Math.max(0, count - random(MAX_BATCH_LENGTH));
        count += 1 + random(MAX_BATCH_LENGTH);
        history.merge(delivery.slice(start, count));
        const expected = replayInFull(delivery.slice(0, count));
        expect(readHistory(history)).toStrictEqual(expected);
        for (const folder of FOLDERS) {
          expect(history.getKnownPathsInFolder(folder)).toStrictEqual(expected.map(([path]) => path).filter((path) => path.startsWith(`${folder}/`)));
        }
      }
    }
  });

  it.each(Array.from({ length: 20 }, (_, index) => index + 1))('names every rename and removal the lookup needs, whatever order they arrive in (seed %i)', (seed) => {
    const MAX_BATCH_LENGTH = 6;
    const random = createRandom(seed);
    const entries = createRandomEntries(random);
    const history = new OriginalAttachmentNameHistory();
    for (let start = 0; start < entries.length; start += MAX_BATCH_LENGTH) {
      history.merge(entries.slice(start, start + MAX_BATCH_LENGTH));
    }
    const needed = entries.filter(([key, operation]) => operation.fileName !== undefined || history.matchedKeys.has(key));
    expect(needed.length).toBeLessThan(entries.length);
    expect(replayInFull(needed)).toStrictEqual(replayInFull(entries));
  });

  it('replays the history when a known record arrives with another value', () => {
    const history = new OriginalAttachmentNameHistory();
    history.merge([['a', { fileName: 'first.pdf', kind: 'arrival', path: 'a.pdf', time: 1 }]]);
    history.merge([['a', { fileName: 'first.pdf', kind: 'arrival', path: 'b.pdf', time: 1 }]]);
    expect([...history.names]).toStrictEqual([['b.pdf', 'first.pdf']]);
  });

  it('merges into a long history without replaying it, and replays it without reading every name per folder operation', () => {
    const HISTORY_LENGTH = 50_000;
    const NAME_COUNT = 10_000;
    const MERGE_COUNT = 2000;
    const MAX_DURATION_IN_MILLISECONDS = 5000;
    const history = new OriginalAttachmentNameHistory();
    const start = performance.now();
    history.merge(Array.from({ length: HISTORY_LENGTH }, (_, index) => {
      const folder = `folder-${String(index % NAME_COUNT)}`;
      return [
        String(index),
        index < NAME_COUNT
          ? { fileName: 'first.pdf', kind: 'arrival', path: `${folder}/a.pdf`, time: index + 1 }
          : { isFolder: true, kind: 'rename', path: folder, target: folder, time: index + 1 }
      ];
    }));
    for (let index = 0; index < MERGE_COUNT; index++) {
      history.merge([[`new-${String(index)}`, { isFolder: true, kind: 'rename', path: 'folder-0', target: 'folder-0', time: HISTORY_LENGTH + index + 1 }]]);
    }
    history.merge([['late', { fileName: 'late.pdf', kind: 'arrival', path: 'folder-0/a.pdf', time: 0 }]]);
    // A replay per merge, or a scan of every name per folder operation, takes minutes.
    expect(performance.now() - start).toBeLessThan(MAX_DURATION_IN_MILLISECONDS);
    expect(history.names.size).toBe(NAME_COUNT);
    expect(history.names.get('folder-0/a.pdf')).toBe('late.pdf');
  });

  it('ignores unrecognized or damaged shared records while retaining valid metadata', () => {
    const history = new OriginalAttachmentNameHistory();
    history.merge([
      ['null', null],
      ['primitive', 4],
      ['empty', {}],
      ['time', { kind: 'remove', path: 'a.pdf', time: NaN }],
      ['folder', { isFolder: 'yes', kind: 'remove', path: 'a.pdf', time: 2 }],
      ['observed', { kind: 'remove', observed: [4], path: 'a.pdf', time: 2 }],
      ['kind', { kind: 'unsupported', path: 'a.pdf', time: 2 }],
      ['valid', { fileName: 'first.pdf', kind: 'arrival', path: 'a.pdf', time: 1 }]
    ]);
    expect([...history.names]).toStrictEqual([['a.pdf', 'first.pdf']]);
  });

  it('preserves the destination metadata when concurrent histories move another file onto it', () => {
    const history = new OriginalAttachmentNameHistory();
    history.merge([
      ['source', { fileName: 'source.pdf', kind: 'arrival', path: 'a.pdf', time: 1 }],
      ['target', { fileName: 'target.pdf', kind: 'arrival', path: 'b.pdf', time: 2 }],
      ['rename', { kind: 'rename', path: 'a.pdf', target: 'b.pdf', time: 3 }]
    ]);
    expect([...history.names]).toStrictEqual([['b.pdf', 'target.pdf']]);
  });
  it('does not apply a delayed duplicate rename to a reused path', () => {
    const history = new OriginalAttachmentNameHistory();
    history.merge([
      ['old', { fileName: 'old.pdf', kind: 'arrival', path: 'a.pdf', time: 1 }],
      ['rename', { kind: 'rename', observed: ['old'], path: 'a.pdf', target: 'b.pdf', time: 2 }],
      ['new', { fileName: 'new.pdf', kind: 'arrival', path: 'a.pdf', time: 3 }],
      ['duplicate', { kind: 'rename', observed: ['old'], path: 'a.pdf', target: 'b.pdf', time: 4 }]
    ]);
    expect([...history.names]).toStrictEqual([['b.pdf', 'old.pdf'], ['a.pdf', 'new.pdf']]);
  });

  it('moves the earliest concurrent arrival even when a rename observed the later arrival', () => {
    const history = new OriginalAttachmentNameHistory();
    history.merge([
      ['first', { fileName: 'first.pdf', kind: 'arrival', path: 'a.pdf', time: 1 }],
      ['later', { fileName: 'later.pdf', kind: 'arrival', path: 'a.pdf', time: 2 }],
      ['rename', { kind: 'rename', observed: ['later'], path: 'a.pdf', target: 'b.pdf', time: 3 }]
    ]);
    expect([...history.names]).toStrictEqual([['b.pdf', 'first.pdf']]);
  });

  it('keeps explicit edits through rename and late migration, and ignores retired source-path observations', () => {
    const history = new OriginalAttachmentNameHistory();
    history.merge([
      ['arrival', { fileName: 'first.pdf', kind: 'arrival', path: 'a.pdf', time: 1 }],
      ['source', { kind: 'source', originalPath: '/Downloads/first.pdf', path: 'a.pdf', time: 2 }],
      ['source-edit', { kind: 'source-edit', originalPath: '/Downloads/other.pdf', path: 'c.pdf', time: 2 }],
      ['edit', { fileName: 'corrected.pdf', kind: 'edit', path: 'a.pdf', time: 3 }],
      ['rename', { kind: 'rename', path: 'a.pdf', target: 'b.pdf', time: 4 }],
      ['legacy', { fileName: 'legacy.pdf', kind: 'arrival', path: 'a.pdf', time: 0 }]
    ]);
    expect([...history.names]).toStrictEqual([['b.pdf', 'corrected.pdf']]);
  });
  it('skips a lifecycle observation for a path that holds none of the arrivals it saw', () => {
    const history = new OriginalAttachmentNameHistory();
    history.merge([
      ['rename', { kind: 'rename', observed: ['gone'], path: 'a.pdf', target: 'b.pdf', time: 1 }],
      ['arrival', { fileName: 'b.pdf', kind: 'arrival', path: 'b.pdf', time: 2 }]
    ]);
    expect([...history.names]).toStrictEqual([['b.pdf', 'b.pdf']]);
    expect(history.getObserved('a.pdf')).toStrictEqual([]);
  });

  it('keeps the earliest arrival when devices deliver records in reverse order', () => {
    const history = new OriginalAttachmentNameHistory();
    history.merge([
      ['later', { fileName: 'later.pdf', kind: 'arrival', path: 'a.pdf', time: 20 }],
      ['earlier', { fileName: 'first.pdf', kind: 'arrival', path: 'a.pdf', time: 10 }]
    ]);
    expect(history.names.get('a.pdf')).toBe('first.pdf');
  });

  it('replays a rename delivered before its arrival and accepts a new file at the old path', () => {
    const history = new OriginalAttachmentNameHistory();
    history.merge([['rename', { kind: 'rename', path: 'a.pdf', target: 'b.pdf', time: 20 }]]);
    history.merge([
      ['arrival', { fileName: 'first.pdf', kind: 'arrival', path: 'a.pdf', time: 10 }],
      ['reuse', { fileName: 'second.pdf', kind: 'arrival', path: 'a.pdf', time: 30 }]
    ]);
    expect([...history.names]).toStrictEqual([['b.pdf', 'first.pdf'], ['a.pdf', 'second.pdf']]);
  });

  it('keeps removals when a legacy migration arrives late and permits later reuse', () => {
    const history = new OriginalAttachmentNameHistory();
    history.merge([
      ['remove', { kind: 'remove', path: 'a.pdf', time: 20 }],
      ['legacy', { fileName: 'old.pdf', kind: 'arrival', path: 'a.pdf', time: 0 }]
    ]);
    expect(history.names.has('a.pdf')).toBe(false);
    history.merge([['reuse', { fileName: 'new.pdf', kind: 'arrival', path: 'a.pdf', time: 30 }]]);
    expect(history.names.get('a.pdf')).toBe('new.pdf');
  });

  it('moves folder descendants without touching a similarly named sibling', () => {
    const history = new OriginalAttachmentNameHistory();
    history.merge([
      ['a', { fileName: 'first.pdf', kind: 'arrival', path: 'old/a.pdf', time: 1 }],
      ['b', { fileName: 'second.pdf', kind: 'arrival', path: 'older/a.pdf', time: 2 }],
      ['move', { isFolder: true, kind: 'rename', path: 'old', target: 'new', time: 3 }],
      ['delete', { isFolder: true, kind: 'remove', path: 'new', time: 4 }]
    ]);
    expect([...history.names]).toStrictEqual([['older/a.pdf', 'second.pdf']]);
  });

  it('ignores malformed operations and resolves equal-time arrivals deterministically', () => {
    const first = new OriginalAttachmentNameHistory();
    const second = new OriginalAttachmentNameHistory();
    const entries: [string, unknown][] = [
      ['b', { fileName: 'b.pdf', kind: 'arrival', path: 'a.pdf', time: 1 }],
      ['a', { fileName: 'a.pdf', kind: 'arrival', path: 'a.pdf', time: 1 }],
      ['bad', { kind: 'rename', path: 'a.pdf', time: 2 }]
    ];
    first.merge(entries);
    second.merge([...entries].reverse());
    expect([...first.names]).toStrictEqual([['a.pdf', 'a.pdf']]);
    expect([...second.names]).toStrictEqual([...first.names]);
  });
});

describe('isRetiredSourcePathOperation', () => {
  it.each([
    [{ kind: 'source' }, true],
    [{ kind: 'source-edit' }, true],
    [{ kind: 'arrival' }, false],
    [null, false],
    ['source', false]
  ])('should detect %j as %s', (value, expected) => {
    expect(isRetiredSourcePathOperation(value)).toBe(expected);
  });
});
