import { createHash } from 'node:crypto';
import { beforeEach, describe, expect, it } from 'vitest';
import { AuthError, AuthService } from './auth';
import { FakeDatabase } from './fake-db';

describe('AuthService', () => {
  let db: FakeDatabase;
  let auth: AuthService;

  beforeEach(() => {
    db = new FakeDatabase();
    auth = new AuthService(db);
  });

  it('signs up a new user', async () => {
    const user = await auth.signup('ana@example.com', 'correct horse battery staple');
    expect(user).toEqual({ id: 1, email: 'ana@example.com' });
  });

  it('does not store the plain-text password', async () => {
    await auth.signup('ana@example.com', 'correct horse battery staple');
    expect(db.users[0].password_hash).not.toContain('correct horse');
  });

  it('rejects an invalid email', async () => {
    await expect(auth.signup('not-an-email', 'secret123')).rejects.toBeInstanceOf(AuthError);
  });

  it('rejects a duplicate signup', async () => {
    await auth.signup('ana@example.com', 'secret123');
    await expect(auth.signup('ana@example.com', 'another-secret')).rejects.toBeInstanceOf(AuthError);
  });

  it('logs in with the right password', async () => {
    await auth.signup('ana@example.com', 'secret123');
    const user = await auth.login('ana@example.com', 'secret123');
    expect(user.email).toBe('ana@example.com');
  });

  it('rejects a wrong password', async () => {
    await auth.signup('ana@example.com', 'secret123');
    await expect(auth.login('ana@example.com', 'wrong')).rejects.toBeInstanceOf(AuthError);
  });

  it('rejects an unknown user', async () => {
    await expect(auth.login('nobody@example.com', 'secret123')).rejects.toBeInstanceOf(AuthError);
  });

  it('does not put user input into SQL text (SQL injection)', async () => {
    await auth.signup('ana@example.com', 'secret123');
    await expect(auth.login("x' OR '1'='1", 'secret123')).rejects.toBeInstanceOf(AuthError);
    for (const { sql } of db.log) expect(sql).not.toContain('ana@example.com');
  });

  const legacy = (pw: string) => createHash('sha256').update(pw).digest('hex');

  it('salts hashes: same password gives different hashes', async () => {
    await auth.signup('a@example.com', 'secret123');
    await auth.signup('b@example.com', 'secret123');
    expect(db.users[0].password_hash).not.toBe(db.users[1].password_hash);
    expect(db.users[0].password_hash).not.toBe(legacy('secret123'));
  });

  it('logs in existing users with legacy SHA-256 hashes and upgrades them', async () => {
    db.users.push({ id: 1, email: 'jon.silva@example.com', password_hash: legacy('old-password') });
    await expect(auth.login('jon.silva@example.com', 'old-password')).resolves.toMatchObject({ id: 1 });
    expect(db.users[0].password_hash).toMatch(/^scrypt\$/);
    await expect(auth.login('jon.silva@example.com', 'old-password')).resolves.toMatchObject({ id: 1 });
  });

  it('does not upgrade a legacy hash on a wrong password', async () => {
    db.users.push({ id: 1, email: 'jon.silva@example.com', password_hash: legacy('old-password') });
    await expect(auth.login('jon.silva@example.com', 'wrong')).rejects.toBeInstanceOf(AuthError);
    expect(db.users[0].password_hash).toBe(legacy('old-password'));
  });

  it('matches emails case-insensitively, including mixed-case existing rows', async () => {
    db.users.push({ id: 2, email: 'Marta.Lopez@Example.com', password_hash: legacy('pw-marta-1') });
    await expect(auth.login('marta.lopez@example.com', 'pw-marta-1')).resolves.toMatchObject({ id: 2 });
    await expect(auth.signup('MARTA.LOPEZ@example.com', 'another-pw')).rejects.toBeInstanceOf(AuthError);
  });

  it('stores new emails normalised', async () => {
    expect((await auth.signup('  Ana@Example.COM ', 'secret123')).email).toBe('ana@example.com');
  });

  it('gives the same error for unknown email and wrong password', async () => {
    await auth.signup('ana@example.com', 'secret123');
    const wrong = await auth.login('ana@example.com', 'nope').catch((e) => e.message);
    const unknown = await auth.login('nobody@example.com', 'nope').catch((e) => e.message);
    expect(wrong).toBe(unknown);
  });

  it('rejects short passwords on signup', async () => {
    await expect(auth.signup('ana@example.com', 'short')).rejects.toBeInstanceOf(AuthError);
  });
});
