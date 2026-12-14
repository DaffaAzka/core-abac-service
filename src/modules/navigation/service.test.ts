import { describe, expect, it } from "bun:test";
import { createMongoAbility } from "@casl/ability";
import { buildNavigationTree, type NavigationRecord } from "./service";

const records: NavigationRecord[] = [
  {
    id: "system-data",
    key: "system-data",
    labelKey: "navigation.systemData",
    icon: "Database",
    href: null,
    parentId: null,
    order: 10,
    permission: null,
    isActive: true,
  },
  {
    id: "users",
    key: "users",
    labelKey: "navigation.users",
    icon: "Users",
    href: "/users",
    parentId: "system-data",
    order: 20,
    permission: "read:User",
    isActive: true,
  },
  {
    id: "access-control",
    key: "access-control",
    labelKey: "navigation.accessControl",
    icon: "ShieldCheck",
    href: "/access/roles",
    parentId: "system-data",
    order: 30,
    permission: "manage:all",
    isActive: true,
  },
  {
    id: "empty-group",
    key: "empty-group",
    labelKey: "navigation.empty",
    icon: "Database",
    href: null,
    parentId: null,
    order: 40,
    permission: null,
    isActive: true,
  },
  {
    id: "linked-group",
    key: "linked-group",
    labelKey: "navigation.linkedGroup",
    icon: "Database",
    href: "/group",
    parentId: null,
    order: 50,
    permission: null,
    isActive: true,
  },
  {
    id: "linked-group-child",
    key: "linked-group-child",
    labelKey: "navigation.linkedGroupChild",
    icon: "Users",
    href: "/group/child",
    parentId: "linked-group",
    order: 10,
    permission: "manage:all",
    isActive: true,
  },
];

describe("buildNavigationTree", () => {
  it("filters forbidden children and hides empty groups", () => {
    const ability = createMongoAbility([
      { action: "read", subject: "User" },
    ]);

    expect(buildNavigationTree(records, ability)).toEqual([
      {
        ...records[0],
        children: [{ ...records[1], children: [] }],
      },
    ]);
  });

  it("includes children allowed by the manage-all permission", () => {
    const ability = createMongoAbility([
      { action: "manage", subject: "all" },
    ]);

    expect(buildNavigationTree(records, ability)[0]?.children).toHaveLength(2);
  });
});
