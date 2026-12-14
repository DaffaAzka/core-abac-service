import type { AppAbility } from "../access";
import { prisma } from "../../lib/prisma";
import { navigationSeedItems } from "./seed-data";

export interface NavigationRecord {
  id: string;
  key: string;
  labelKey: string;
  icon: string;
  href: string | null;
  parentId: string | null;
  order: number;
  permission: string | null;
  isActive: boolean;
}

export interface NavigationNode extends NavigationRecord {
  children: NavigationNode[];
}

function hasPermission(item: NavigationRecord, ability: AppAbility): boolean {
  if (!item.permission) return true;

  const separator = item.permission.indexOf(":");
  if (separator <= 0 || separator === item.permission.length - 1) return false;

  const action = item.permission.slice(0, separator);
  const subject = item.permission.slice(separator + 1);
  return ability.can(action, subject);
}

export function buildNavigationTree(
  records: NavigationRecord[],
  ability: AppAbility
): NavigationNode[] {
  const ordered = [...records].sort(
    (a, b) => a.order - b.order || a.key.localeCompare(b.key)
  );

  const buildChildren = (
    parentId: string | null,
    ancestors: Set<string>
  ): NavigationNode[] =>
    ordered.flatMap((item) => {
      if (
        item.parentId !== parentId ||
        !item.isActive ||
        ancestors.has(item.id) ||
        !hasPermission(item, ability)
      ) {
        return [];
      }

      const nextAncestors = new Set(ancestors).add(item.id);
      const children = buildChildren(item.id, nextAncestors);
      const isGroup =
        !item.href || ordered.some((candidate) => candidate.parentId === item.id);
      if (isGroup && children.length === 0) return [];

      return [{ ...item, children }];
    });

  return buildChildren(null, new Set());
}

function getDefaultNavigation(): NavigationRecord[] {
  const ids = new Map(
    navigationSeedItems.map((item) => [item.key, item.key])
  );

  return navigationSeedItems.map((item) => ({
    id: ids.get(item.key)!,
    key: item.key,
    labelKey: item.labelKey,
    icon: item.icon,
    href: item.href,
    parentId: item.parentKey ? ids.get(item.parentKey)! : null,
    order: item.order,
    permission: item.permission,
    isActive: item.isActive,
  }));
}

export async function listNavigation(
  ability: AppAbility
): Promise<NavigationNode[]> {
  const records = prisma
    ? await prisma.navItem.findMany({
        where: { isActive: true },
        orderBy: [{ order: "asc" }, { key: "asc" }],
      })
    : getDefaultNavigation();

  return buildNavigationTree(records, ability);
}
