/**
 * Fake mail transport. Records successful sends; can be configured to fail the next N
 * attempts (or every attempt) with realistic provider errors containing fake secrets.
 */
export function createFakeMail(options = {}) {
  const sent = [];
  const attempts = [];
  let failuresLeft = options.failNext || 0;
  let alwaysFail = Boolean(options.alwaysFail);
  const errorMessage = options.errorMessage
    || "Resend API 500: upstream failed for Bearer re_test_secret_value and pdl_live_apikey_test_secret_value";

  return {
    sent,
    attempts,
    failNext(n = 1) {
      failuresLeft = n;
      alwaysFail = false;
    },
    failAlways(enabled = true) {
      alwaysFail = Boolean(enabled);
    },
    async send(message) {
      attempts.push(message);
      if (alwaysFail || failuresLeft > 0) {
        if (failuresLeft > 0) failuresLeft -= 1;
        throw new Error(errorMessage);
      }
      const record = { ...message, id: `re_fake_${sent.length + 1}` };
      sent.push(record);
      return { id: record.id };
    },
  };
}
