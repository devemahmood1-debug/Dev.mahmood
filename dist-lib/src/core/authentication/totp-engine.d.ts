/**
 * @license
 * SPDX-License-Identifier: MIT
 *
 * HISN 2.0 TOTP Engine (RFC 6238).
 * Relies SOLELY on encrypted `payload.totpSecret` and `payload.totpLastStepUsed`.
 */
import { AccountPrivatePayload } from '../types.ts';
export declare class TotpEngine {
    generateEnrollment(username: string): {
        secret: string;
        otpAuthUri: string;
    };
    /**
     * Verifies a TOTP code strictly against the encrypted payload secret & replay counter.
     * Returns `{ mfaVerified: false }` if TOTP is not enabled on the account.
     * Throws `TOTP_REQUIRED` or `TOTP_INVALID` when TOTP IS enabled and verification fails.
     */
    verifyIfEnabled(payload: AccountPrivatePayload, totpCode: string | undefined, nowMs: number): {
        required: boolean;
        valid: boolean;
        matchedStep: number;
    };
}
