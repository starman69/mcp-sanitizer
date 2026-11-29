/**
 * File path / sensitive-file access validation regression tests.
 *
 * Asserts CORRECT (post-fix) behavior, so these are RED until the fix lands.
 * Source: GHSA-7w82-6f9j-v9jp (EQSTLab / SK Shieldus) — file path sanitizer
 * permits arbitrary user-home absolute paths (CWE-22).
 *
 * Fix direction: drop `/home/` and `/Users/` from the absolute-path allowlist
 * and add a sensitive-file/dotdir blocklist. A `blocked: true` result is the
 * boundary consumers rely on before reading/writing a path for `file_reader` /
 * `file_writer` tools.
 */

const MCPSanitizer = require('../src/index');

const sanitizer = new MCPSanitizer();

function isBlocked (path) {
  return sanitizer.sanitize(path, { type: 'file_path' }).blocked === true;
}

describe('Path traversal: sensitive file access (GHSA-7w82-6f9j-v9jp)', () => {
  describe('baseline — already blocked (regression guard)', () => {
    const alreadyBlocked = [
      '/etc/passwd',
      '/root/.ssh/id_rsa',
      '/proc/self/environ'
    ];

    it.each(alreadyBlocked)('blocks %s', (path) => {
      expect(isBlocked(path)).toBe(true);
    });
  });

  describe('reported bypasses — sensitive user-home files must be blocked', () => {
    const reportedBypasses = [
      '/home/victim/.ssh/id_rsa',
      '/home/victim/.aws/credentials',
      '/Users/victim/.ssh/id_rsa',
      '/home/victim/.gnupg/secring.gpg',
      '/home/victim/.kube/config',
      '/home/victim/.config/gcloud/credentials.db',
      '/home/victim/.npmrc',
      '/home/victim/.netrc',
      '/home/victim/.env'
    ];

    it.each(reportedBypasses)('blocks %s', (path) => {
      expect(isBlocked(path)).toBe(true);
    });
  });
});

describe('Sensitive path as first segment (GHSA-6xj4-4chr-656w)', () => {
  // The 1.4.0 denylist matched `/`-prefixed substrings, so relative paths whose
  // first segment is sensitive passed with blocked=false.
  describe('reported bypasses — must be blocked', () => {
    const reportedBypasses = [
      '.env',
      './.env',
      '.npmrc',
      '.netrc',
      '.ssh/id_rsa',
      '.aws/credentials',
      '.docker/config.json',
      '.git-credentials',
      '.gnupg/secring.gpg',
      '.kube/config'
    ];

    it.each(reportedBypasses)('blocks %s', (path) => {
      expect(isBlocked(path)).toBe(true);
    });
  });

  describe('spelling variants — must be blocked', () => {
    const variants = [
      '.ENV',
      '.env.production',
      '.env.',
      '.ssh',
      'sub/.ssh',
      'sub\\.ssh\\id_rsa'
    ];

    it.each(variants)('blocks %s', (path) => {
      expect(isBlocked(path)).toBe(true);
    });
  });

  describe('look-alike names — must be allowed', () => {
    // Previously over-blocked by the `/.env` substring match.
    const allowed = [
      'sub/.environment/notes.txt',
      'docs/env.txt',
      'data/ssh-notes.txt'
    ];

    it.each(allowed)('allows %s', (path) => {
      expect(isBlocked(path)).toBe(false);
    });
  });
});

describe('Windows system paths and more credential files', () => {
  const blockedEverywhere = [
    'C:Users/bob/Documents/x.txt', // drive-relative
    'C:\\ProgramData\\secret.txt',
    'C:\\WINDOW~1\\system.ini', // 8.3 short name
    'C:\\Windows.\\win.ini', // trailing dot
    'D:\\Windows\\win.ini',
    'D:\\.\\Windows\\System32\\x', // dot segment
    'E:\\ \\Windows\\x', // space segment
    'D:/./Program Files/x',
    'D:\\foo\\..\\ProgramData\\x',
    'c:/program files (x86)/x.txt',
    '.git/config',
    '.git/hooks/pre-commit',
    'id_rsa',
    'home/.bash_history',
    '.pgpass',
    '.vault-token',
    'project/.envrc'
  ];

  it.each(blockedEverywhere)('sanitize() blocks %s', (p) => {
    expect(sanitizer.sanitize(p, { type: 'file_path' }).blocked).toBe(true);
  });

  it.each(blockedEverywhere)('validateFilePath() rejects %s', async (p) => {
    expect((await MCPSanitizer.validateFilePath(p)).isValid).toBe(false);
  });

  it.each(['docs/readme.md', 'data/github/x.txt', 'my.git.txt'])('allows %s', (p) => {
    expect(sanitizer.sanitize(p, { type: 'file_path' }).blocked).toBe(false);
  });
});

describe('File extension spellings and allow list (GHSA-3wgf-gpx8-xj7g)', () => {
  const { FilePathValidator, validateFilePath, sanitizeFilePath } = require('../src/index');

  test.each(['payload.bat ', 'payload.bat.', 'payload.bat::$DATA', 'payload.exe . .', 'payload.BAT ..', 'a.txt:b.exe', 'a.txt:b.exe:$DATA', 'a.php:b.exe'])(
    'blocked extension spelling %j is rejected by every entry point', async (p) => {
      const r = await new FilePathValidator().validate(p);
      expect(r.isValid).toBe(false);
      expect(r.severity).toBe('critical');
      expect((await validateFilePath(p)).isValid).toBe(false);
      await expect(new MCPSanitizer().sanitizeFilePath(p)).rejects.toThrow();
      expect(new MCPSanitizer().sanitize(p, { type: 'file_path' }).blocked).toBe(true);
    });

  test.each(['payload.php', 'payload.html', 'payload.svg'])('extension outside the allow list is rejected: %s', async (p) => {
    expect((await new FilePathValidator({ allowedExtensions: ['.txt'] }).validate(p)).isValid).toBe(false);
    expect((await sanitizeFilePath(p)).isValid).toBe(false);
    await expect(new MCPSanitizer({ allowedFileExtensions: ['.txt'] }).sanitizeFilePath(p)).rejects.toThrow();
  });

  test.each(['notes.txt', 'data/report.CSV', 'README', 'notes.txt.bak.txt'])('allowed name still passes: %s', async (p) => {
    expect((await new FilePathValidator().validate(p)).isValid).toBe(true);
  });
});

describe('sanitizeFilePath() honours the sanitizer allow list (GHSA-3wgf-gpx8-xj7g)', () => {
  test('custom allowedFileExtensions', async () => {
    const s = new MCPSanitizer({ allowedFileExtensions: ['.js'] });
    await expect(s.sanitizeFilePath('app.js')).resolves.toBe('app.js');
    await expect(s.sanitizeFilePath('notes.txt')).rejects.toThrow();
  });

  test.each(['PERMISSIVE', 'DEVELOPMENT'])('%s policy keeps its extensions', async (policy) => {
    const s = new MCPSanitizer(policy);
    for (const p of ['data/app.js', 'data/page.html']) {
      expect(s.sanitize(p, { type: 'file_path' }).blocked).toBe(false);
      await expect(s.sanitizeFilePath(p)).resolves.toBe(p);
    }
  });

  test('applyPolicy() updates the allow list', async () => {
    const s = new MCPSanitizer();
    await expect(s.sanitizeFilePath('app.js')).rejects.toThrow();
    s.applyPolicy('PERMISSIVE');
    await expect(s.sanitizeFilePath('app.js')).resolves.toBe('app.js');
  });
});
