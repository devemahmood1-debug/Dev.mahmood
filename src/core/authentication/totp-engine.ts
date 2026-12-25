/**
 * @license
 * SPDX-License-Identifier: MIT
 *
 * HISN 2.0 TOTP Engine (RFC 6238).
 * Relies SOLELY on encrypted `payload.totpSecret` and `payload.totpLastStepUsed`.
 */

import { buildOtpAuthUri, generateTotpSecret, verifyTotpCode } from '../crypto.ts';
import { AccountPrivatePayload, HisnError } from '../types.ts';

export class TotpEngine {
  generateEnrollment(username: string): { secret: string; otpAuthUri: string } {
    const secret = generateTotpSecret();
    return { secret, otpAuthUri: buildOtpAuthUri(secret, username) };
  }

  /**
   * Verifies a TOTP code strictly against the encrypted payload secret & replay counter.
   * Returns `{ mfaVerified: false }` if TOTP is not enabled on the account.
   * Throws `TOTP_REQUIRED` or `TOTP_INVALID` when TOTP IS enabled and verification fails.
   */
  verifyIfEnabled(
    payload: AccountPrivatePayload,
    totpCode: string | undefined,
    nowMs: number,
  ): { required: boolean; valid: boolean; matchedStep: number } {
    if (!payload.totpSecret) {
      return { required: false, valid: true, matchedStep: -1 };
    }
    if (!totpCode || !totpCode.trim()) {
      throw new HisnError('TOTP_REQUIRED', 'يرجى إدخال رمز التحقق الثنائي (TOTP) المكون من 6 أرقام.');
    }
    const encryptedLastStep =
      typeof payload.totpLastStepUsed === 'number' && Number.isInteger(payload.totpLastStepUsed)
        ? payload.totpLastStepUsed
        : -1;
    const check = verifyTotpCode(payload.totpSecret, totpCode, encryptedLastStep, nowMs);
    return { required: true, valid: check.valid, matchedStep: check.matchedStep };
  }
}
