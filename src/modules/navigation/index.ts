import { Elysia } from "elysia";
import type { AccessPlugin } from "../access";
import { listNavigation } from "./service";

export const createNavigationController = (accessPlugin: AccessPlugin) =>
  new Elysia({ prefix: "/navigation" })
    .use(accessPlugin)
    .get(
      "/",
      async ({ ability }) => listNavigation(ability),
      {
        auth: true,
        detail: {
          tags: ["Navigation"],
          summary: "List navigation items visible to the current user",
        },
      }
    );

export * from "./service";
