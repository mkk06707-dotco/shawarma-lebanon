# Security Specification & Payload TDD — Shawarma Lebanon

## 1. Data Invariants
1. **Menu & Restaurant Info Integrity**: Public visitors can read `/restaurant_info/main` and `/menu_items/*`, but only verified admins (`request.auth.token.email_verified == true` and bootstrapped admin email or `/admins/{uid}`) may create, update, or delete menu items or restaurant info.
2. **Order PII Isolation**: `/orders/{orderId}` contains customer PII (`customerName`, `customerPhone`, `deliveryAddress`). Public guests may `create` an order ONLY with `status == 'new'`, `createdAt == request.time`, bounded `items` (`size <= 30`), and strict field allowlists (`hasOnly`). Public `get`, `list`, `update`, and `delete` on `/orders/*` are strictly denied (`if isAdmin()`).
3. **Review Moderation & Query Enforcement**: `/reviews/{reviewId}` has no PII. Public `get` and `list` are strictly restricted to `resource.data.status == 'approved'` (unless `isAdmin()`). Public `create` forces `status == 'approved'` with rating `1..5` and bounded text length. Moderation (`update`/`delete`) is restricted to `isAdmin()`.
4. **Path ID & Payload Boundary Hardening**: All single-document operations validate `isValidId(id)` (`^[a-zA-Z0-9_-]+$`, `<= 128`), and every string and list field enforces strict `.size()` bounds.

## 2. Dirty Dozen Attack Payloads (Must All Return PERMISSION_DENIED)
1. **Shadow Field on Order Create**: `{ ..., "isPaid": true }` -> Blocked by `keys().hasOnly(...)`.
2. **Pre-approved Status Injection on Order Create**: `{ ..., "status": "completed" }` -> Blocked by `data.status == 'new'`.
3. **Client Timestamp Forgery on Order Create**: `{ ..., "createdAt": "2020-01-01T00:00:00Z" }` -> Blocked by `data.createdAt == request.time`.
4. **Unbounded Items Array (Denial of Wallet)**: `{ ..., "items": [ ...31 items... ] }` -> Blocked by `data.items.size() <= 30`.
5. **Public Order List Scraping (PII Leak)**: Guest or non-admin calls `getDocs(collection(db, 'orders'))` -> Blocked by `allow read: if isAdmin()`.
6. **Non-Admin Menu Price Tampering**: Non-admin calls `updateDoc(doc(db, 'menu_items', 'x'), { price: 1 })` -> Blocked by `isAdmin()`.
7. **Unverified Email Admin Spoof**: User with matching email but `email_verified: false` attempts admin write -> Blocked by `request.auth.token.email_verified == true`.
8. **Invalid Category Injection on Menu Item**: Admin or user sends `category: "hacked"` -> Blocked by `category in [...]`.
9. **Oversized ID Poisoning**: Document ID of 200 chars or containing spaces/slashes -> Blocked by `isValidId(id)`.
10. **Review Rating Out of Bounds**: `{ ..., "rating": 99 }` -> Blocked by `rating >= 1 && rating <= 5`.
11. **Public Query of Hidden Reviews**: Non-admin calls `getDocs(collection(db, 'reviews'))` without `where('status', '==', 'approved')` -> Blocked by `allow list: if resource.data.status == 'approved' || isAdmin()`.
12. **Self-Assigned Admin Escalation**: Non-admin attempts `setDoc(doc(db, 'admins', uid), { role: 'admin' })` -> Blocked by `isAdmin()`.
