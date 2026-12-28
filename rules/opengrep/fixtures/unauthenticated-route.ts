// Synthetic Opengrep fixture (positive + sanitized cases).
interface RouterLike {
  post(path: string, ...handlers: unknown[]): void;
  delete(path: string, ...handlers: unknown[]): void;
}

const requireAuth = () => {};
const deleteUserHandler = () => {};
const rotateKeyHandler = () => {};

export function registerRoutes(app: RouterLike): void {
  // ruleid: oxi-redline.ts.unauthenticated-sensitive-route
  app.delete("/admin/users/:id", deleteUserHandler);

  // ok: oxi-redline.ts.unauthenticated-sensitive-route
  app.post("/admin/rotate-key", requireAuth, rotateKeyHandler);
}
