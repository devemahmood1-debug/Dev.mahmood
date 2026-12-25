/**
 * @license
 * SPDX-License-Identifier: MIT
 */
import { SelfTestResult } from './types.ts';
/**
 * Executes 18 real cryptographic & attack-resistance verification tests in an isolated memory vault,
 * covering every core cipher, PQ primitive, and all 7 security hardening fixes.
 */
export declare function runSecuritySelfTests(): Promise<SelfTestResult[]>;
