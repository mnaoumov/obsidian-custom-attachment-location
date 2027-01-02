import {
  afterEach,
  describe,
  expect,
  it
} from 'vitest';

import { templateRenameRegistry } from './template-rename-registry.ts';

const NEW_PATH = 'assets/x1.pdf';
const NOTE_PATH = 'note.md';
const OLD_PATH = 'assets/Statement.pdf';
const RENAME = { newPath: NEW_PATH, notePath: NOTE_PATH, oldPath: OLD_PATH };
// Mirrors MAX_EXPECTED_RENAMES in the registry.
const MAX_EXPECTED_RENAMES = 1000;

describe('templateRenameRegistry', () => {
  afterEach(() => {
    templateRenameRegistry.delete(OLD_PATH);
  });

  it.each([NEW_PATH, 'assets/x1 1.pdf', 'assets/x1_2.pdf'])('should find an announced rename that ended at %s', (newPath) => {
    templateRenameRegistry.register(RENAME);
    expect(templateRenameRegistry.find({ newPath, oldPath: OLD_PATH })).toBe(RENAME);
  });

  it.each(['other/x1.pdf', 'assets/Typed.pdf', 'assets/x1 map.pdf', 'assets/x1.png'])('should not take a rename to %s for the announced one', (newPath) => {
    templateRenameRegistry.register(RENAME);
    expect(templateRenameRegistry.find({ newPath, oldPath: OLD_PATH })).toBeNull();
  });

  it('should find nothing for a rename nobody announced', () => {
    expect(templateRenameRegistry.find({ newPath: NEW_PATH, oldPath: OLD_PATH })).toBeNull();
  });

  it('should forget a rename', () => {
    templateRenameRegistry.register(RENAME);
    templateRenameRegistry.delete(OLD_PATH);
    expect(templateRenameRegistry.find({ newPath: NEW_PATH, oldPath: OLD_PATH })).toBeNull();
  });

  it('should drop an earlier announcement when the later one keeps the name', () => {
    templateRenameRegistry.register(RENAME);
    templateRenameRegistry.register({ newPath: 'other/Statement.pdf', notePath: NOTE_PATH, oldPath: OLD_PATH });
    expect(templateRenameRegistry.find({ newPath: NEW_PATH, oldPath: OLD_PATH })).toBeNull();
  });

  it('should forget the oldest announcements first', () => {
    templateRenameRegistry.register(RENAME);
    const laterPaths = Array.from({ length: MAX_EXPECTED_RENAMES }, (_value, index) => `many/${String(index)}.pdf`);
    for (const oldPath of laterPaths) {
      templateRenameRegistry.register({ newPath: 'many/x.pdf', notePath: NOTE_PATH, oldPath });
    }
    expect(templateRenameRegistry.find({ newPath: NEW_PATH, oldPath: OLD_PATH })).toBeNull();
    expect(templateRenameRegistry.find({ newPath: 'many/x.pdf', oldPath: 'many/0.pdf' })).not.toBeNull();
    for (const oldPath of laterPaths) {
      templateRenameRegistry.delete(oldPath);
    }
  });
});
