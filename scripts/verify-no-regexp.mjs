import fs from 'node:fs';
import path from 'node:path';

function walk(dir) {
  return fs.readdirSync(dir, { withFileTypes: true }).flatMap((entry) => {
    const res = path.join(dir, entry.name);
    return entry.isDirectory() ? walk(res) : [res];
  });
}

function stripCommentsAndStrings(src) {
  let out = '';
  let i = 0;
  while (i < src.length) {
    if (src[i] === '/' && src[i + 1] === '/') {
      while (i < src.length && src[i] !== '\n') i++;
    } else if (src[i] === '/' && src[i + 1] === '*') {
      i += 2;
      while (i < src.length && !(src[i] === '*' && src[i + 1] === '/')) i++;
      i += 2;
    } else if (src[i] === "'" || src[i] === '"' || src[i] === '`') {
      const quote = src[i];
      i++;
      while (i < src.length && src[i] !== quote) {
        if (src[i] === '\\') i++;
        i++;
      }
      i++;
    } else {
      out += src[i++];
    }
  }
  return out;
}

const files = walk('packages/core/src').filter((f) => f.endsWith('.ts'));
let errors = 0;

for (const file of files) {
  const content = fs.readFileSync(file, 'utf8');
  const code = stripCommentsAndStrings(content);

  if (/\bnew\s+RegExp\b/.test(code)) {
    console.error('BANNED: new RegExp found in', file);
    errors++;
  }

  // Regex literal test on code outside strings/comments
  const regexLit = /(?:[=(:,[!&|?;]\s*|^)\s*\/([^\n\/\\]|\\.)+\/[gimsuyd]*/m;
  if (regexLit.test(code)) {
    console.error('BANNED: RegExp literal found in', file);
    errors++;
  }
}

if (errors > 0) {
  process.exit(1);
} else {
  console.log(`PASS: Zero native RegExp confirmed across all ${files.length} packages/core/src files!`);
}
