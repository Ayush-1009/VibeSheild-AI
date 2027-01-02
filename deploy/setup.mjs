import { randomBytes } from 'node:crypto';
import { copyFileSync, existsSync, readFileSync, renameSync, writeFileSync } from 'node:fs';

// Persist per-installation values across rebuilds. Don't put credentials in images.
for (const name of ['django', 'internal', 'postgres']) {
  const path = '/run/' + name + '/key';
  if (!existsSync(path)) {
    writeFileSync(path + '.tmp', randomBytes(48).toString('hex'), { mode: 0o400 });
    renameSync(path + '.tmp', path);
  }
}
// The postgres entrypoint also reads the password after dropping root privileges.
writeFileSync('/run/postgres/password.tmp',
  process.env.POSTGRES_PASSWORD || readFileSync('/run/postgres/key'),
  { mode: 0o444 });
renameSync('/run/postgres/password.tmp', '/run/postgres/password');
copyFileSync('static/css/app.css', '/css/app.css.tmp');
renameSync('/css/app.css.tmp', '/css/app.css');
