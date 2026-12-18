import { describe, expect, test } from 'bun:test';
import { generatePassword } from '../public/src/vault.js';

const CLASSES = [
  [/[a-z]/, 'lowercase'],
  [/[A-Z]/, 'uppercase'],
  [/[0-9]/, 'digit'],
  [/[^A-Za-z0-9]/, 'symbol'],
];

describe('password generator', () => {
  test('criterion 1: defaults to 20 characters and clamps to 12-64', () => {
    expect(generatePassword().length).toBe(20);
    expect(generatePassword(12).length).toBe(12);
    expect(generatePassword(64).length).toBe(64);
    expect(generatePassword(5).length).toBe(12);
    expect(generatePassword(999).length).toBe(64);
    expect(generatePassword('30').length).toBe(30);
    expect(generatePassword(Number.NaN).length).toBe(20);
  });

  test('criterion 2: every password carries all four classes and nothing else', () => {
    for (let run = 0; run < 300; run += 1) {
      const password = generatePassword(12);
      for (const [pattern, name] of CLASSES) expect(password).toMatch(pattern);
      for (const character of password) {
        expect(/[A-Za-z0-9!@#$%^&*()\-_=+[\]{}:,.?/]/.test(character)).toBe(true);
      }
      expect(password).toHaveLength(12);
    }
  });

  test('criterion 3: draws from crypto.getRandomValues, never Math.random', () => {
    const original = Math.random;
    let called = false;
    Math.random = () => { called = true; return 0.5; };
    try {
      const password = generatePassword(32);
      expect(called).toBe(false);
      expect(password).toHaveLength(32);
    } finally {
      Math.random = original;
    }
  });

  test('criterion 3: repeated generation does not repeat values', () => {
    const seen = new Set();
    for (let run = 0; run < 200; run += 1) seen.add(generatePassword(32));
    expect(seen.size).toBe(200);
  });

  test('criterion 1: an absurd length cannot hang generation', () => {
    expect(generatePassword(5000)).toHaveLength(64);
    expect(generatePassword(1e9)).toHaveLength(64);
  }, 2000);

  test('criterion 2: characters are not positionally predictable', () => {
    const firsts = new Set();
    const lasts = new Set();
    for (let run = 0; run < 120; run += 1) {
      const password = generatePassword(20);
      firsts.add(password[0]);
      lasts.add(password[19]);
    }
    expect(firsts.size).toBeGreaterThan(20);
    expect(lasts.size).toBeGreaterThan(20);
  });
});
