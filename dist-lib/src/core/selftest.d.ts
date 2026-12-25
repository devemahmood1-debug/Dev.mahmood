/**
 * @license
 * SPDX-License-Identifier: MIT
 */
import { SelfTestResult } from './types.ts';
/**
 * Executes 21 real cryptographic & attack-resistance verification tests in an isolated memory vault,
 * covering every core cipher, PQ primitive, and all v2/v3 security hardening fixes.
 * (Cross-process live-PID lockfile race protection is verified separately in Node against FileStorageAdapter.)
 */
export declare function runSecuritySelfTests(): Promise<SelfTestResult[]>;
