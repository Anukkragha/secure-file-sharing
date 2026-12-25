'use strict';

const fs = require('fs');
const path = require('path');
const { execFileSync } = require('child_process');

const projectRoot = path.resolve(__dirname, '..');
const parentDir = path.dirname(projectRoot);
const projectFolderName = path.basename(projectRoot);
const zipOutputPath = path.join(parentDir, `${projectFolderName}.zip`);

const EXCLUDE_PATTERNS = [
  `${projectFolderName}/node_modules/*`,
  `${projectFolderName}/.git/*`,
  `${projectFolderName}/.env`,
  `${projectFolderName}/.env.local`,
  `${projectFolderName}/storage/*.db`,
  `${projectFolderName}/storage/*.db-wal`,
  `${projectFolderName}/storage/*.db-shm`,
  `${projectFolderName}/storage/*.sqlite`,
  `${projectFolderName}/storage/uploads/*.enc`,
  `${projectFolderName}/*.zip`,
  `${projectFolderName}/*.pem`,
  `${projectFolderName}/*.key`
];

if (fs.existsSync(zipOutputPath)) {
  fs.unlinkSync(zipOutputPath);
}

console.log(`Packaging clean source archive -> ${zipOutputPath}`);

try {
  execFileSync(
    'zip',
    ['-r', '-q', zipOutputPath, projectFolderName, '-x', ...EXCLUDE_PATTERNS],
    { cwd: parentDir, stdio: 'inherit' }
  );
} catch {
  // Fallback using Python built-in zipfile module
  const pyScript = `
import os, zipfile, fnmatch
root = ${JSON.stringify(projectRoot)}
parent = ${JSON.stringify(parentDir)}
out_zip = ${JSON.stringify(zipOutputPath)}
skip_dirs = {'node_modules', '.git', '.vscode', '.idea'}
skip_files = {'.env', '.env.local', '.DS_Store', 'Thumbs.db'}
skip_exts = {'.db', '.db-wal', '.db-shm', '.sqlite', '.sqlite3', '.zip', '.pem', '.key', '.enc', '.log'}

with zipfile.ZipFile(out_zip, 'w', zipfile.ZIP_DEFLATED) as zf:
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in skip_dirs]
        for fname in filenames:
            if fname in skip_files:
                continue
            ext = os.path.splitext(fname)[1].lower()
            if fname.endswith('.db-wal') or fname.endswith('.db-shm') or ext in skip_exts:
                continue
            full_path = os.path.join(dirpath, fname)
            rel_path = os.path.relpath(full_path, parent)
            zf.write(full_path, rel_path)
print("Created archive using Python zipfile.")
`;
  execFileSync('python3', ['-c', pyScript], { stdio: 'inherit' });
}

const stat = fs.statSync(zipOutputPath);
console.log(`ZIP archive ready: ${zipOutputPath} (${(stat.size / 1024).toFixed(1)} KB)`);
