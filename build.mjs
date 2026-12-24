// 빌드: src/template.html + src/knowledge.js + data/guideline_pages.json → index.html (평문 단일 파일, 비공개 저장소용)
// 공개 배포본: 관리데스크 비밀번호로 암호화한 로그인 화면 → public/index.html
//   PowerShell:  $env:MFG_PASSWORD = Read-Host -MaskInput; node build.mjs --encrypt; Remove-Item Env:MFG_PASSWORD
//   bash:        read -s MFG_PASSWORD && MFG_PASSWORD="$MFG_PASSWORD" node build.mjs --encrypt
// 비밀번호는 파일이나 커밋에 절대 넣지 말 것. 관리데스크 비밀번호가 바뀌면 다시 암호화해서 배포해야 함.
import { readFile, writeFile, mkdir } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import { gzipSync } from 'node:zlib';
import { webcrypto as wc } from 'node:crypto';

const root = dirname(fileURLToPath(import.meta.url));
const tpl = await readFile(join(root, 'src', 'template.html'), 'utf8');
const kb = await readFile(join(root, 'src', 'knowledge.js'), 'utf8');
const pages = JSON.parse(await readFile(join(root, 'data', 'guideline_pages.json'), 'utf8'));

const safe = s => s.replace(/<\/(script)/gi, '<\\/$1');
const out = tpl
  .replace('/*__KNOWLEDGE__*/', () => safe(kb))
  .replace('/*__PAGES__*/', () => safe(JSON.stringify(pages)));

await writeFile(join(root, 'index.html'), out, 'utf8');
console.log(`index.html 생성 완료 (${(out.length / 1024).toFixed(0)} KB, 원문 ${pages.length}쪽)`);

if (process.argv.includes('--encrypt')) {
  const pw = process.env.MFG_PASSWORD;
  if (!pw) { console.error('MFG_PASSWORD 환경변수가 없습니다.'); process.exit(1); }
  const it = 600000;
  const salt = wc.getRandomValues(new Uint8Array(16)), iv = wc.getRandomValues(new Uint8Array(12));
  const m = await wc.subtle.importKey('raw', new TextEncoder().encode(pw.normalize('NFC')), 'PBKDF2', false, ['deriveKey']);
  const key = await wc.subtle.deriveKey({ name: 'PBKDF2', salt, iterations: it, hash: 'SHA-256' }, m, { name: 'AES-GCM', length: 256 }, false, ['encrypt']);
  const ct = await wc.subtle.encrypt({ name: 'AES-GCM', iv }, key, gzipSync(Buffer.from(out, 'utf8')));
  const b64 = u => Buffer.from(u).toString('base64');
  const payload = JSON.stringify({ v: 1, kdf: 'PBKDF2-SHA256', it, s: b64(salt), i: b64(iv), c: b64(ct) });
  const gate = (await readFile(join(root, 'src', 'gate.html'), 'utf8')).replace('/*__PAYLOAD__*/', () => payload);
  await mkdir(join(root, 'public'), { recursive: true });
  await writeFile(join(root, 'public', 'index.html'), gate, 'utf8');
  console.log(`public/index.html (암호화 로그인 화면) 생성 완료 (${(gate.length / 1024).toFixed(0)} KB)`);
}
