/**
 * @license
 * SPDX-License-Identifier: MIT
 */
import { SelfTestResult } from './types.ts';
/**
 * Executes 39 real cryptographic & attack-resistance verification tests in isolated memory vaults,
 * covering every core cipher, PQ primitive, KDF bounds, and all P0/P1 HISN 2.0 security hardening fixes.
 * (FileStorageAdapter symlink/size-cap/multi-process locking & IndexedDB tests live in tests/integration.mjs.)
 */
export declare function runSecuritySelfTests(): Promise<SelfTestResult[]>;
