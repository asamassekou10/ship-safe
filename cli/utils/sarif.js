import path from 'node:path';

export function artifactUri(rootPath, file) {
  // Encode filename characters without escaping the path separators.
  return path.relative(rootPath, file).split(path.sep).map(encodeURIComponent).join('/');
}
