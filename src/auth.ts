import { createHash, randomBytes, scrypt, timingSafeEqual } from 'node:crypto';
import { promisify } from 'node:util';

const scryptAsync = promisify(scrypt) as (password: string, salt: Buffer, keylen: number) => Promise<Buffer>;

export type Row = Record<string, unknown>;

export interface Database {
  query(sql: string, params?: unknown[]): Promise<Row[]>;
}

export interface User {
  id: number;
  email: string;
}

export class AuthError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'AuthError';
  }
}

const EMAIL_PATTERN = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

async function hashPassword(password: string): Promise<string> {
  const salt = randomBytes(16);
  const key = await scryptAsync(password, salt, 64);
  return `scrypt$${salt.toString('hex')}$${key.toString('hex')}`;
}

// Accepts new scrypt hashes and the unsalted SHA-256 hashes already in the users table.
async function verifyPassword(password: string, stored: string): Promise<boolean> {
  let actual: Buffer;
  let expected: Buffer;
  if (stored.startsWith('scrypt$')) {
    const [, salt, key] = stored.split('$');
    expected = Buffer.from(key, 'hex');
    actual = await scryptAsync(password, Buffer.from(salt, 'hex'), expected.length);
  } else {
    expected = Buffer.from(stored, 'hex');
    actual = createHash('sha256').update(password).digest();
  }
  return actual.length === expected.length && timingSafeEqual(actual, expected);
}

// Same message for unknown email and wrong password, so attackers can't list accounts.
const INVALID_CREDENTIALS = 'Invalid email or password';
// Hashed against on unknown emails so response time doesn't reveal whether the account exists.
const DUMMY_HASH = hashPassword('timing-equaliser');

export class AuthService {
  constructor(private readonly db: Database) {}

  private async findByEmail(email: string): Promise<Row | undefined> {
    const rows = await this.db.query(
      'SELECT id, email, password_hash FROM users WHERE LOWER(email) = LOWER($1) LIMIT 1',
      [email],
    );
    return rows[0];
  }

  async signup(email: string, password: string): Promise<User> {
    email = email.trim().toLowerCase();
    if (!EMAIL_PATTERN.test(email)) {
      throw new AuthError('Invalid email address');
    }
    if (password.length < 8 || password.length > 1024) {
      throw new AuthError('Password must be 8 to 1024 characters');
    }

    const existing = await this.findByEmail(email);
    if (existing) {
      throw new AuthError('An account with this email already exists');
    }

    const rows = await this.db.query(
      'INSERT INTO users (email, password_hash) VALUES ($1, $2) RETURNING id, email',
      [email, await hashPassword(password)],
    );

    return { id: Number(rows[0].id), email: String(rows[0].email) };
  }

  async login(email: string, password: string): Promise<User> {
    if (password.length > 1024) throw new AuthError(INVALID_CREDENTIALS); // cap hashing cost
    const user = await this.findByEmail(email.trim());
    if (!user) {
      await verifyPassword(password, await DUMMY_HASH);
      throw new AuthError(INVALID_CREDENTIALS);
    }

    const stored = String(user.password_hash);
    if (!(await verifyPassword(password, stored))) {
      throw new AuthError(INVALID_CREDENTIALS);
    }

    // Upgrade legacy SHA-256 hashes on successful login.
    if (!stored.startsWith('scrypt$')) {
      await this.db.query('UPDATE users SET password_hash = $1 WHERE id = $2', [await hashPassword(password), user.id]);
    }

    return { id: Number(user.id), email: String(user.email) };
  }
}
