/**
 * @license
 * SPDX-License-Identifier: MIT
 *
 * HISN 2.0 Identity Validator.
 */

import { constantTimeEqual, utf8ToBytes } from '../crypto.ts';
import { AccountPublicKeys, HisnError } from '../types.ts';

export const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
export const USERNAME_PATTERN = /^[a-z0-9._-]{3,32}$/;
export const DEVICE_ID_PATTERN = /^[a-zA-Z0-9._-]{3,64}$/;

export function assertSafeKey(key: string, label: string): string {
  if (typeof key !== 'string') {
    throw new HisnError('INVALID_INPUT', `${label} غير صالح.`);
  }
  if (key.length > 512) {
    throw new HisnError('INVALID_INPUT', `${label} يتجاوز الحد الأقصى قبل التطبيع.`);
  }
  const trimmed = key.normalize('NFC').trim();
  if (!trimmed || FORBIDDEN_KEYS.has(trimmed)) {
    throw new HisnError('INVALID_INPUT', `${label} غير مسموح به.`);
  }
  return trimmed;
}

export function normalizeUsername(raw: string): string {
  if (typeof raw !== 'string') {
    throw new HisnError('INVALID_INPUT', 'اسم المستخدم غير صالح.');
  }
  if (raw.length > 256) {
    throw new HisnError('INVALID_INPUT', 'اسم المستخدم أطول من الحد المسموح قبل التطبيع.');
  }
  const normalized = raw.normalize('NFC').trim().toLowerCase();
  if (!USERNAME_PATTERN.test(normalized) || FORBIDDEN_KEYS.has(normalized)) {
    throw new HisnError(
      'INVALID_INPUT',
      'يجب أن يتكون اسم المستخدم من 3 إلى 32 حرفاً إنجليزياً صغيراً أو أرقاماً أو (._-).',
    );
  }
  return normalized;
}

export function normalizeDeviceId(raw: string): string {
  if (typeof raw !== 'string') {
    throw new HisnError('INVALID_INPUT', 'معرّف الجهاز غير صالح.');
  }
  if (raw.length > 128) {
    throw new HisnError('INVALID_INPUT', 'معرّف الجهاز أطول من الحد المسموح قبل التطبيع.');
  }
  const trimmed = raw.trim();
  if (!DEVICE_ID_PATTERN.test(trimmed) || FORBIDDEN_KEYS.has(trimmed)) {
    throw new HisnError('INVALID_INPUT', 'معرّف الجهاز يجب أن يكون 3 إلى 64 حرفاً من (A-Z a-z 0-9 . _ -).');
  }
  return trimmed;
}

export function publicKeysEqual(a: AccountPublicKeys, b: AccountPublicKeys): boolean {
  return (
    constantTimeEqual(utf8ToBytes(a.ed25519), utf8ToBytes(b.ed25519)) &&
    constantTimeEqual(utf8ToBytes(a.mlDsa87), utf8ToBytes(b.mlDsa87)) &&
    constantTimeEqual(utf8ToBytes(a.x25519), utf8ToBytes(b.x25519)) &&
    constantTimeEqual(utf8ToBytes(a.mlKem1024), utf8ToBytes(b.mlKem1024))
  );
}
