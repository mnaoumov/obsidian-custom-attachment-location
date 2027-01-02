import {
  describe,
  expect,
  it
} from 'vitest';

import { FolderPathIndex } from './folder-path-index.ts';

describe('FolderPathIndex', () => {
  it('lists the paths at any depth of a folder, without a similarly named sibling', () => {
    const index = new FolderPathIndex();
    for (const path of ['root.pdf', 'a/b/2.pdf', 'a/1.pdf', 'ab/3.pdf', 'a/1.pdf']) {
      index.add(path);
    }
    expect(index.getPathsInFolder('a')).toStrictEqual(['a/b/2.pdf', 'a/1.pdf']);
    expect(index.getPathsInFolder('a/b')).toStrictEqual(['a/b/2.pdf']);
    expect(index.getPathsInFolder('b')).toStrictEqual([]);
  });

  it('forgets a path in every folder above it, and ignores an unknown one', () => {
    const index = new FolderPathIndex();
    index.add('a/b/1.pdf');
    index.add('a/2.pdf');
    index.delete('a/b/1.pdf');
    index.delete('c/3.pdf');
    expect(index.getPathsInFolder('a')).toStrictEqual(['a/2.pdf']);
    expect(index.getPathsInFolder('a/b')).toStrictEqual([]);
    index.clear();
    expect(index.getPathsInFolder('a')).toStrictEqual([]);
  });
});
