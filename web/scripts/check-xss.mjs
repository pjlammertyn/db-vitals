import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join, extname } from 'node:path';

const FORBIDDEN = [
  'unsafeHTML',
  'innerHTML',
  'outerHTML',
  'insertAdjacentHTML',
  'document.write',
  'document.writeln',
  'createContextualFragment',
  'dangerouslySetInnerHTML',
  'srcdoc=',
  'javascript:',
  "setTimeout('",
  'setTimeout("',
  "setInterval('",
  'setInterval("',
  'eval(',
  'new Function',
  'localStorage',
  'sessionStorage',
  '?token=',
];

function walk(dir) {
  const out = [];
  for (const name of readdirSync(dir)) {
    const p = join(dir, name);
    const st = statSync(p);
    if (st.isDirectory()) out.push(...walk(p));
    else if (['.ts', '.js', '.html'].includes(extname(name))) out.push(p);
  }
  return out;
}

const files = [...walk('src'), 'index.html', 'loadsim/index.html'];
let violations = 0;
for (const file of files) {
  const content = readFileSync(file, 'utf8');
  for (const pat of FORBIDDEN) {
    if (content.includes(pat)) {
      console.error(`XSS/storage violation in ${file}: found forbidden pattern "${pat}"`);
      violations++;
    }
  }
}

if (violations > 0) {
  console.error(`check-xss failed with ${violations} violation(s).`);
  process.exit(1);
}
console.log('check-xss passed: zero unsafe DOM or token storage patterns found.');
