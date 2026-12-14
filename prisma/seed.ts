import "dotenv/config";
import { createPrismaClient } from "../src/lib/prisma";
import { navigationSeedItems } from "../src/modules/navigation/seed-data";

const prisma = createPrismaClient();

async function seedNavigation() {
  const ids = new Map<string, string>();

  for (const item of navigationSeedItems) {
    const parentId = item.parentKey ? ids.get(item.parentKey) : null;
    if (item.parentKey && !parentId) {
      throw new Error(`Missing navigation parent: ${item.parentKey}`);
    }

    const saved = await prisma.navItem.upsert({
      where: { key: item.key },
      update: {
        labelKey: item.labelKey,
        icon: item.icon,
        href: item.href,
        parentId,
        order: item.order,
        permission: item.permission,
        isActive: item.isActive,
      },
      create: {
        key: item.key,
        labelKey: item.labelKey,
        icon: item.icon,
        href: item.href,
        parentId,
        order: item.order,
        permission: item.permission,
        isActive: item.isActive,
      },
    });

    ids.set(item.key, saved.id);
  }
}

seedNavigation()
  .catch((error) => {
    console.error("Navigation seed failed:", error);
    process.exitCode = 1;
  })
  .finally(async () => {
    await prisma.$disconnect();
  });
