/**
 * Fake Paddle API client matching createPaddleClient's surface. Fixtures are cloned on
 * read so handler mutations can never leak between calls.
 */
export function createFakePaddle(options = {}) {
  const transactions = { ...(options.transactions || {}) };
  const customers = { ...(options.customers || {}) };
  const subscriptions = { ...(options.subscriptions || {}) };
  const cancelCalls = [];
  let failTransactionFetch = Boolean(options.failTransactionFetch);
  let failCustomerFetch = Boolean(options.failCustomerFetch);
  let failSubscriptionFetch = Boolean(options.failSubscriptionFetch);
  let failCancel = Boolean(options.failCancel);
  let errorMessage = options.errorMessage
    || "Paddle API 500 /transactions/txn_1: Bearer pdl_live_apikey_test_secret_value re_test_secret_value";

  const clone = (value) => (value === undefined ? undefined : structuredClone(value));

  return {
    transactions,
    customers,
    subscriptions,
    cancelCalls,
    failTransaction(enabled = true, message) {
      failTransactionFetch = Boolean(enabled);
      if (message) errorMessage = message;
    },
    failCustomer(enabled = true, message) {
      failCustomerFetch = Boolean(enabled);
      if (message) errorMessage = message;
    },
    failSubscription(enabled = true, message) {
      failSubscriptionFetch = Boolean(enabled);
      if (message) errorMessage = message;
    },
    failCancel(enabled = true, message) {
      failCancel = Boolean(enabled);
      if (message) errorMessage = message;
    },
    async getTransaction(id) {
      if (failTransactionFetch) throw new Error(errorMessage);
      if (!transactions[id]) throw new Error(`Paddle API 404 /transactions/${id}: not found`);
      return clone(transactions[id]);
    },
    async getCustomer(id) {
      if (failCustomerFetch) throw new Error(errorMessage);
      if (!customers[id]) throw new Error(`Paddle API 404 /customers/${id}: not found`);
      return clone(customers[id]);
    },
    async getSubscription(id) {
      if (failSubscriptionFetch) throw new Error(errorMessage);
      if (!subscriptions[id]) throw new Error(`Paddle API 404 /subscriptions/${id}: not found`);
      return clone(subscriptions[id]);
    },
    async cancelSubscription(id) {
      cancelCalls.push(id);
      if (failCancel) throw new Error(errorMessage);
      return { id, status: "canceled" };
    },
  };
}
