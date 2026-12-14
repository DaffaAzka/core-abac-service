CREATE TABLE "nav_items" (
    "id" TEXT NOT NULL,
    "key" TEXT NOT NULL,
    "label_key" TEXT NOT NULL,
    "icon" TEXT NOT NULL,
    "href" TEXT,
    "parent_id" TEXT,
    "order" INTEGER NOT NULL DEFAULT 0,
    "permission" TEXT,
    "is_active" BOOLEAN NOT NULL DEFAULT true,

    CONSTRAINT "nav_items_pkey" PRIMARY KEY ("id")
);

CREATE UNIQUE INDEX "nav_items_key_key" ON "nav_items"("key");
CREATE INDEX "nav_items_parent_id_order_idx" ON "nav_items"("parent_id", "order");

ALTER TABLE "nav_items"
ADD CONSTRAINT "nav_items_parent_id_fkey"
FOREIGN KEY ("parent_id") REFERENCES "nav_items"("id")
ON DELETE CASCADE ON UPDATE CASCADE;
