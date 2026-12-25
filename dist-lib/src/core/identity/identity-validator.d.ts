/**
 * @license
 * SPDX-License-Identifier: MIT
 *
 * HISN 2.0 Identity Validator.
 */
import { AccountPublicKeys } from '../types.ts';
export declare const FORBIDDEN_KEYS: Set<string>;
export declare const USERNAME_PATTERN: RegExp;
export declare const DEVICE_ID_PATTERN: RegExp;
export declare function assertSafeKey(key: string, label: string): string;
export declare function normalizeUsername(raw: string): string;
export declare function normalizeDeviceId(raw: string): string;
export declare function publicKeysEqual(a: AccountPublicKeys, b: AccountPublicKeys): boolean;
