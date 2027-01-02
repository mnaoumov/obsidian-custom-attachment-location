/**
 * @file
 *
 * Finds the indexed paths under a folder without looking at any other path.
 */

/**
 * Indexes paths by every folder above them.
 */
export class FolderPathIndex {
  private readonly pathsByFolder = new Map<string, Set<string>>();

  /**
   * Indexes a path. Costs its depth.
   *
   * @param path - The path. An indexed one keeps its place.
   */
  public add(path: string): void {
    for (const folderPath of getAncestorPaths(path)) {
      const paths = this.pathsByFolder.get(folderPath);
      if (paths) {
        paths.add(path);
      } else {
        this.pathsByFolder.set(folderPath, new Set([path]));
      }
    }
  }

  /**
   * Forgets every path.
   */
  public clear(): void {
    this.pathsByFolder.clear();
  }

  /**
   * Forgets a path. Costs its depth.
   *
   * @param path - The path.
   */
  public delete(path: string): void {
    for (const folderPath of getAncestorPaths(path)) {
      const paths = this.pathsByFolder.get(folderPath);
      paths?.delete(path);
      if (paths?.size === 0) {
        this.pathsByFolder.delete(folderPath);
      }
    }
  }

  /**
   * Lists the indexed paths under a folder, at any depth, in the order they were added.
   *
   * @param folderPath - The folder's path.
   * @returns The paths, detached from the index.
   */
  public getPathsInFolder(folderPath: string): string[] {
    return [...(this.pathsByFolder.get(folderPath) ?? [])];
  }
}

function getAncestorPaths(path: string): string[] {
  const folderPaths: string[] = [];
  for (let index = path.indexOf('/'); index !== -1; index = path.indexOf('/', index + 1)) {
    folderPaths.push(path.slice(0, index));
  }
  return folderPaths;
}
