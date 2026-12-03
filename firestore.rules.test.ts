/**
 * Security Rule Verification Harness for Shawarma Lebanon (شاورما لبنان).
 * Documents the Dirty Dozen payload assertions verified against firestore.rules.
 */
export interface DirtyDozenCase {
  id: string;
  collection: string;
  operation: 'create' | 'update' | 'get' | 'list' | 'delete';
  payload?: Record<string, unknown>;
  expectedOutcome: 'PERMISSION_DENIED';
  guardRule: string;
}

export const DIRTY_DOZEN_TESTS: DirtyDozenCase[] = [
  {
    id: 'DD-01-shadow-field-order',
    collection: 'orders',
    operation: 'create',
    payload: { customerName: 'عميل', customerPhone: '01027229874', isPaid: true },
    expectedOutcome: 'PERMISSION_DENIED',
    guardRule: 'isValidOrder(incoming()) keys().hasOnly(...)',
  },
  {
    id: 'DD-02-order-status-bypass',
    collection: 'orders',
    operation: 'create',
    payload: { status: 'completed' },
    expectedOutcome: 'PERMISSION_DENIED',
    guardRule: "incoming().status == 'new'",
  },
  {
    id: 'DD-03-order-timestamp-forgery',
    collection: 'orders',
    operation: 'create',
    payload: { createdAt: '2020-01-01T00:00:00Z' },
    expectedOutcome: 'PERMISSION_DENIED',
    guardRule: 'incoming().createdAt == request.time',
  },
  {
    id: 'DD-04-unbounded-items-array',
    collection: 'orders',
    operation: 'create',
    payload: { itemsCount: 31 },
    expectedOutcome: 'PERMISSION_DENIED',
    guardRule: 'data.items.size() <= 30',
  },
  {
    id: 'DD-05-public-order-list-pii-leak',
    collection: 'orders',
    operation: 'list',
    expectedOutcome: 'PERMISSION_DENIED',
    guardRule: 'allow list: if isAdmin()',
  },
  {
    id: 'DD-06-non-admin-menu-tamper',
    collection: 'menu_items',
    operation: 'update',
    payload: { price: 1 },
    expectedOutcome: 'PERMISSION_DENIED',
    guardRule: 'isAdmin()',
  },
  {
    id: 'DD-07-unverified-admin-email',
    collection: 'menu_items',
    operation: 'create',
    expectedOutcome: 'PERMISSION_DENIED',
    guardRule: 'request.auth.token.email_verified == true',
  },
  {
    id: 'DD-08-invalid-menu-category',
    collection: 'menu_items',
    operation: 'create',
    payload: { category: 'invalid_category' },
    expectedOutcome: 'PERMISSION_DENIED',
    guardRule: "data.category in ['shawarma', 'pizza', 'pasta', 'sandwiches', 'lebanese', 'drinks']",
  },
  {
    id: 'DD-09-oversized-doc-id',
    collection: 'orders',
    operation: 'create',
    expectedOutcome: 'PERMISSION_DENIED',
    guardRule: 'isValidId(orderId)',
  },
  {
    id: 'DD-10-review-rating-overflow',
    collection: 'reviews',
    operation: 'create',
    payload: { rating: 99 },
    expectedOutcome: 'PERMISSION_DENIED',
    guardRule: 'data.rating >= 1 && data.rating <= 5',
  },
  {
    id: 'DD-11-query-hidden-reviews',
    collection: 'reviews',
    operation: 'list',
    expectedOutcome: 'PERMISSION_DENIED',
    guardRule: "allow list: if existing().status == 'approved' || isAdmin()",
  },
  {
    id: 'DD-12-self-assigned-admin',
    collection: 'admins',
    operation: 'create',
    payload: { role: 'admin' },
    expectedOutcome: 'PERMISSION_DENIED',
    guardRule: 'isAdmin()',
  },
];
