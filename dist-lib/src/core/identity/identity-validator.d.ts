/**
 * @license
 * SPDX-License-Identifier: MIT
 *
 * HISN 2.0 Identity Validator.
 */
import { AccountPublicKeys } from '../types.ts';
export declare const FORBIDDEN_KEYS: ReadonlySet<string>;
export declare function assertSafeKey(key: string, label: string): string;
export declare function normalizeUsername(raw: string): string;
export declare function normalizeDeviceId(raw: string): string;
export declare function publicKeysEqual(a: AccountPublicKeys, b: AccountPublicKeys): boolean;
