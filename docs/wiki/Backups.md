# Backups

NotToday backs itself up every day to the `backups` volume and keeps the last 14. Change that under *Settings → Backups*, or with `BACKUP_EVERY` and `BACKUP_KEEP`.

**What is in one:** servers, sharing, block lists, the never-block list, the software you run, settings, people and the history. It is a gzipped SQLite file.

**What is left out:** saved keys and passwords (API tokens, client secrets, the mail password), people's passwords, authenticator codes, who is signed in, and the visitor counts of the [Traffic](Traffic) page. A backup can't be used to get in. The email addresses and network addresses in it are still private, so keep it where others can't read it.

## Going back

Press *Restore* next to a backup. NotToday first makes a backup of how things are now, then puts the old one back. It doesn't need a restart.

- Everyone is signed out.
- Saved keys stay as they are now. People who are still here keep their password, passkeys and authenticator app.
- Someone who was removed since then comes back without a password or passkey. Send them a new link under *Settings → People*.
- The Cloudflare tunnel stays as it is now.

## On a new server

1. Install NotToday and sign in once with `APP_PASSWORD`. Don't add people yet: once there are any, passkeys in the backup are left out.
2. Copy the backup file into the `backups` volume, with its name unchanged. Use this rather than `docker compose cp`, which makes a file that NotToday may not read:

   ```bash
   f=nottoday-2026-01-31T040000-daily.db.gz   # your file
   docker compose exec -T app sh -c "umask 077; cat > /backups/$f" < "$f"
   ```

3. Restore it under *Settings → Backups*.
4. Enter the keys and passwords again, or carry them over with the [env file](Env-file). The engines are in `.env`, not in the backup.
5. If NotToday's address changed, change `NOTTODAY_URL` in the `.env` of every blocker and run `docker compose -f linux.yaml up -d` there (or the file that blocker uses, such as `cloudflare.yaml`). The keys still work. Until then those servers keep their last list for 4 hours, and then block nobody.
6. If it reads a [honeypot](Honeypot), add the new line there.

To keep copies on another machine, back up the `backups` volume with whatever you use for the rest of that server.

If a backup fails, NotToday shows it as a warning on the Decisions page and tries again an hour later.
