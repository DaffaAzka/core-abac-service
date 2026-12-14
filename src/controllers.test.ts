import { describe, expect, it } from "bun:test";
import { Elysia } from "elysia";
import { app } from "./index";
import {
  AccessManager,
  createAccessController,
  createAccessPlugin,
  MemoryAccessStore,
  subject,
} from "./modules/access";
import { createUserController } from "./modules/user";

const createRoleRevokeTestApp = async () => {
  const accessManager = new AccessManager({ store: new MemoryAccessStore() });
  await accessManager.rbac.defineRole({
    name: "admin",
    rules: [{ action: "manage", subject: "all" }],
  });
  await accessManager.rbac.assign("admin", "admin");
  await accessManager.rbac.assign("other-user", "admin");

  const accessPlugin = createAccessPlugin(accessManager, {
    resolvePrincipal: ({ request }) => {
      const id = request.headers.get("x-user-id");
      return id ? { id } : null;
    },
  });

  return {
    app: new Elysia().use(createUserController(accessManager, accessPlugin)),
    accessManager,
  };
};

describe("Elysia Feature Controllers Integration", () => {
  it("GET / returns root API metadata", async () => {
    const res = await app.handle(new Request("http://localhost/"));
    expect(res.status).toBe(200);
    const body = await res.json();
    expect(body.name).toBe("Find Cat Elysia API");
    expect(body.modules.auth).toBe("/auth");
    expect(body.modules.posts).toBe("/posts");
  });

  it("GET /health returns health check", async () => {
    const res = await app.handle(new Request("http://localhost/health"));
    expect(res.status).toBe(200);
    const body = await res.json();
    expect(body.status).toBe("ok");
  });

  it("GET /posts allows anonymous read (viewer role)", async () => {
    const res = await app.handle(new Request("http://localhost/posts"));
    expect(res.status).toBe(200);
    const posts = await res.json();
    expect(Array.isArray(posts)).toBe(true);
    expect(posts.length).toBeGreaterThan(0);
  });

  it("POST /posts requires authentication (401)", async () => {
    const res = await app.handle(
      new Request("http://localhost/posts", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          title: "New Post",
          content: "Post content",
        }),
      })
    );
    expect(res.status).toBe(401);
  });

  it("GET /users/me requires authentication (401)", async () => {
    const res = await app.handle(new Request("http://localhost/users/me"));
    expect(res.status).toBe(401);
  });

  it("prevents an admin from revoking their own role", async () => {
    const { app: userApp, accessManager } = await createRoleRevokeTestApp();
    const res = await userApp.handle(
      new Request("http://localhost/users/admin/roles/admin", {
        method: "DELETE",
        headers: { "x-user-id": "admin" },
      })
    );

    expect(res.status).toBe(403);
    expect(await res.json()).toMatchObject({
      error: "Forbidden",
      message: "You cannot revoke your own role",
    });
    expect(await accessManager.rbac.rolesOf("admin")).toEqual(["admin"]);
  });

  it("allows an admin to revoke another user's role", async () => {
    const { app: userApp, accessManager } = await createRoleRevokeTestApp();
    const res = await userApp.handle(
      new Request("http://localhost/users/other-user/roles/admin", {
        method: "DELETE",
        headers: { "x-user-id": "admin" },
      })
    );

    expect(res.status).toBe(200);
    expect(await res.json()).toMatchObject({ success: true });
    expect(await accessManager.rbac.rolesOf("other-user")).toEqual([]);
  });

  it("creates a policy from permission-builder input and evaluates its conditions", async () => {
    const accessManager = new AccessManager({ store: new MemoryAccessStore() });
    await accessManager.rbac.defineRole({
      name: "admin",
      rules: [{ action: "manage", subject: "all" }],
    });
    const accessPlugin = createAccessPlugin(accessManager, {
      resolvePrincipal: () => ({ id: "admin", roles: ["admin"] }),
    });
    const policyApp = new Elysia().use(
      createAccessController(accessManager, accessPlugin)
    );

    const response = await policyApp.handle(
      new Request("http://localhost/access/policies", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          name: "Authors edit published posts",
          appliesWhen: [
            {
              attribute: "isBusinessHours",
              value: { kind: "boolean", value: true },
            },
          ],
          permissions: [
            {
              action: "update",
              subject: "Post",
              effect: "allow",
              scope: "owned",
              ownerField: "authorId",
              conditions: [
                {
                  field: "status",
                  value: { kind: "text", value: "published" },
                },
              ],
            },
          ],
        }),
      })
    );

    expect(response.status).toBe(200);
    const policy = await response.json();
    expect(policy.target).toEqual({ "env.isBusinessHours": true });
    expect(policy.rules).toEqual([
      {
        action: "update",
        subject: "Post",
        conditions: {
          authorId: "${user.id}",
          status: "published",
        },
      },
    ]);

    const ability = await accessManager.abilityFor(
      { id: "author" },
      { isBusinessHours: true }
    );
    expect(ability.rules).toEqual([
      {
        action: "update",
        subject: "Post",
        conditions: {
          authorId: "author",
          status: "published",
        },
      },
    ]);
    expect(
      ability.can(
        "update",
        subject("Post", { authorId: "author", status: "published" })
      )
    ).toBe(true);
    expect(
      ability.can(
        "update",
        subject("Post", { authorId: "someone-else", status: "published" })
      )
    ).toBe(false);
    expect(
      ability.can(
        "update",
        subject("Post", { authorId: "author", status: "draft" })
      )
    ).toBe(false);

    const outsideEnvironment = await accessManager.abilityFor(
      { id: "author" },
      { isBusinessHours: false }
    );
    expect(
      outsideEnvironment.can(
        "update",
        subject("Post", { authorId: "author", status: "published" })
      )
    ).toBe(false);

    const legacyResponse = await policyApp.handle(
      new Request("http://localhost/access/policies", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          name: "Legacy policy input",
          target: { "env.isBusinessHours": true },
          rules: [{ action: "read", subject: "Post" }],
        }),
      })
    );
    expect(legacyResponse.status).toBe(200);
    expect(await legacyResponse.json()).toMatchObject({
      name: "Legacy policy input",
      target: { "env.isBusinessHours": true },
      rules: [{ action: "read", subject: "Post" }],
    });
  });

  it("OPTIONS /auth/sign-in handles CORS preflight with 204 or 200", async () => {
    const res = await app.handle(
      new Request("http://localhost/auth/sign-in", {
        method: "OPTIONS",
        headers: {
          Origin: "http://localhost:5173",
          "Access-Control-Request-Method": "POST",
          "Access-Control-Request-Headers": "Content-Type",
        },
      })
    );
    expect([200, 204]).toContain(res.status);
    expect(res.headers.get("access-control-allow-origin")).toBe("http://localhost:5173");
  });
});
